#include "arm_branch.h"
#include "qemu_plugin_compat.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct { uint32_t pc, word; uint8_t size; } Instruction;
enum { MAX_TRANSLATED = 8192, ARM_READ = 3 };

static ArmBranchTrace trace;
static bool observe;
static ArmRegisterObservation observation;
static Instruction *translated;
static GMutex translation_lock;
static guint translated_count;
static gint translation_full, extra_vcpu, stopped;
static struct qemu_plugin_register *handles[16]; /* r0..r14, then CPSR */
static uint32_t available, requested_pc, requested_bytes;
static GByteArray *scratch;
static FILE *report;
static pid_t owner;
static const char *failure;
static bool pending, active, complete;

static void fail(const char *reason) {
    failure = reason;
    g_atomic_int_set(&stopped, 1);
}

static int reg_index(const char *name) {
    static const char *const names[] = {"r0","r1","r2","r3","r4","r5","r6","r7","r8",
                                        "r9","r10","r11","r12","sp","lr","cpsr"};
    for (unsigned i = 0; i < G_N_ELEMENTS(names); i++)
        if (!g_ascii_strcasecmp(names[i], name)) return (int)i;
    static const char *const aliases[] = {"sb","sl","fp","ip","r13","r14"};
    for (unsigned i = 0; i < G_N_ELEMENTS(aliases); i++)
        if (!g_ascii_strcasecmp(aliases[i], name)) return (int)i + 9;
    return -1;
}

static void init_cpu(qemu_plugin_id_t id, unsigned cpu) {
    (void)id;
    if (cpu) { g_atomic_int_set(&extra_vcpu, 1); return; }
    GArray *regs = qemu_plugin_get_registers();
    for (guint i = 0; regs && i < regs->len; i++) {
        qemu_plugin_reg_descriptor reg = g_array_index(regs, qemu_plugin_reg_descriptor, i);
        int n = reg.name ? reg_index(reg.name) : -1;
        if (n >= 0) {
            handles[n] = reg.handle;
            available |= 1U << n;
        }
    }
    if (regs) g_array_free(regs, true);
}

static bool read_reg(unsigned i, uint32_t *out) {
    if (!(available & (1U << i)) || !tf_qemu_read_register_exact(handles[i], scratch, 4))
        return false;
    uint32_t le;
    memcpy(&le, scratch->data, sizeof(le));
    *out = GUINT32_FROM_LE(le);
    return true;
}

static void execute(unsigned cpu, void *data) {
    if (cpu || !active || g_atomic_int_get(&stopped)) return;
    const Instruction *op = data;
    uint32_t cpsr;
    if (!read_reg(15, &cpsr)) { fail("missing_cpsr"); return; }
    bool thumb = (cpsr & (1u << 5)) != 0;
    if ((cpsr & ((1u << 24) | (1u << 9))) || thumb != trace.thumb ||
        (op->size != 4 && !(thumb && op->size == 2)) || (op->pc & (thumb ? 1u : 3u))) {
        fail(trace.thumb ? "requires_little_endian_thumb" : "requires_little_endian_a32");
        return;
    }
    if ((uint64_t)op->pc < (uint64_t)trace.address + trace.length &&
        (uint64_t)trace.address < (uint64_t)op->pc + op->size) {
        fail("stdin_overlaps_code"); return;
    }
    bool at_boundary = observe ? op->pc == requested_pc :
                                 (trace.count && trace.steps[trace.count - 1].pc == requested_pc);
    if (at_boundary) {
        if (observe) {
            for (unsigned i = 0; i < G_N_ELEMENTS(trace.final); i++)
                if (!read_reg(i, &trace.final[i])) { fail("missing_boundary_register"); return; }
        }
        trace.successor = op->pc;
        complete = true;
        g_atomic_int_set(&stopped, 1);
        return;
    }
    /* A predicate from before the read has no producer in this trace. */
    if (thumb && !trace.count && (cpsr & ((3u << 25) | (63u << 10)))) {
        fail("thumb_it_before_read"); return;
    }
    if (trace.count == ARM_BRANCH_STEPS) { fail("trace_limit"); return; }
    if (!trace.count) {
        for (unsigned i = 0; i < G_N_ELEMENTS(trace.initial); i++)
            if (!read_reg(i, &trace.initial[i])) { fail("missing_boundary_register"); return; }
    }
    trace.steps[trace.count++] = (ArmBranchStep){
        .pc = op->pc, .insn = op->word, .size = op->size, .zero_flag = !!(cpsr & (1u << 30))};
}

static void memory(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t address, void *data) {
    if (cpu || !active || g_atomic_int_get(&stopped)) return;
    const Instruction *op = data;
    if (!trace.count || trace.steps[trace.count - 1].pc != op->pc) {
        fail("memory_event_order"); return;
    }
    ArmBranchStep *s = &trace.steps[trace.count - 1];
    qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
    if (s->load_size || qemu_plugin_mem_is_store(info) || address > UINT32_MAX) {
        fail("unsupported_memory_access"); return;
    }
    if (qemu_plugin_mem_size_shift(info) == 0 && value.type == QEMU_PLUGIN_MEM_VALUE_U8) {
        s->load_size = 1;
        s->load_value = value.data.u8;
    } else if (observe && qemu_plugin_mem_size_shift(info) == 2 &&
               value.type == QEMU_PLUGIN_MEM_VALUE_U32 && address <= UINT32_MAX - 3) {
        s->load_size = 4;
        s->load_value = value.data.u32;
    } else {
        fail("unsupported_memory_access"); return;
    }
    s->address = address;
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    (void)id;
    if (g_atomic_int_get(&stopped)) return;
    size_t count = qemu_plugin_tb_n_insns(tb);
    g_mutex_lock(&translation_lock);
    if (count > MAX_TRANSLATED - translated_count) {
        g_atomic_int_set(&translation_full, 1);
        g_mutex_unlock(&translation_lock);
        return;
    }
    Instruction *ops = translated + translated_count;
    translated_count += count;
    g_mutex_unlock(&translation_lock);
    for (size_t i = 0; i < count; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint32_t word = 0;
        size_t size = qemu_plugin_insn_size(insn);
        if ((size != 2 && size != 4) || qemu_plugin_insn_data(insn, &word, size) != size)
            size = 0;
        ops[i] = (Instruction){qemu_plugin_insn_vaddr(insn), GUINT32_FROM_LE(word), size};
        qemu_plugin_register_vcpu_insn_exec_cb(insn, execute, QEMU_PLUGIN_CB_R_REGS, &ops[i]);
        qemu_plugin_register_vcpu_mem_cb(insn, memory, QEMU_PLUGIN_CB_NO_REGS,
                                         QEMU_PLUGIN_MEM_RW, &ops[i]);
    }
}

static void syscall_in(qemu_plugin_id_t id, unsigned cpu, int64_t nr, uint64_t fd, uint64_t buf,
                       uint64_t size, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    (void)id; (void)d; (void)e; (void)f; (void)g; (void)h;
    if (cpu || g_atomic_int_get(&stopped)) return;
    if (nr != ARM_READ || fd || active || pending || buf > UINT32_MAX || size > UINT32_MAX) {
        fail("requires_one_stdin_read"); return;
    }
    pending = true;
    trace.address = buf;
    requested_bytes = size;
}

static void syscall_out(qemu_plugin_id_t id, unsigned cpu, int64_t nr, int64_t result) {
    (void)id;
    if (cpu || g_atomic_int_get(&stopped)) return;
    if (!pending || nr != ARM_READ || result <= 0 || result > ARM_BRANCH_BYTES ||
        (uint64_t)result > requested_bytes || (uint64_t)trace.address + result > (UINT64_C(1) << 32)) {
        fail("stdin_read_outside_profile"); return;
    }
    if (!qemu_plugin_read_memory_vaddr(trace.address, scratch, result) ||
        scratch->len != (guint)result) { fail("stdin_bytes_unavailable"); return; }
    trace.length = result;
    memcpy(trace.bytes, scratch->data, trace.length);
    pending = false;
    active = true;
}

static void hex_bytes(const uint8_t *bytes, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) fprintf(report, "%02x", bytes[i]);
}

static void write_offsets(uint64_t offsets) {
    bool any = false;
    fputc('[', report);
    for (unsigned i = 0; i < trace.length; i++) {
        if (!(offsets & (UINT64_C(1) << i))) continue;
        fprintf(report, "%s%u", any ? "," : "", i);
        any = true;
    }
    fputc(']', report);
}

static void write_sources(ArmSources s) {
    fputs("\"data_offsets\":", report);
    write_offsets(s.data);
    fputs(",\"predicate_offsets\":", report);
    write_offsets(s.predicate);
    fputs(",\"address_offsets\":", report);
    write_offsets(s.address);
}

static void write_observation(void) {
    fputs(",\"registers\":{", report);
    for (unsigned i = 0; i < G_N_ELEMENTS(trace.final); i++) {
        fprintf(report, "%s\"r%u\":{\"value\":%u,", i ? "," : "", i, trace.final[i]);
        write_sources(observation.registers[i]);
        fputc('}', report);
    }
    fputs("},\"it_predicates\":[", report);
    for (unsigned i = 0; i < observation.count; i++) {
        const ArmItPredicate *p = &observation.predicates[i];
        fprintf(report, "%s{\"pc\":%u,\"compare_pc\":%u,\"z\":%s,",
                i ? "," : "", p->pc, p->compare_pc, p->zero ? "true" : "false");
        write_sources(p->sources);
        fputc('}', report);
    }
    fputc(']', report);
}

static void finish(qemu_plugin_id_t id, void *data) {
    (void)id; (void)data;
    if (getpid() != owner) return;
    if (g_atomic_int_get(&extra_vcpu)) failure = "multiple_vcpus";
    if (g_atomic_int_get(&translation_full)) failure = "translation_limit";
    ArmBranchResult r = {.status = "unsupported", .reason = failure ? failure : "target_not_reached"};
    if (complete && !failure)
        r = observe ? tf_arm_observe_registers(&trace, &observation) : tf_arm_branch_solve(&trace);
    fprintf(report, "{\"schema\":1,\"profile\":\"%s\",\"status\":\"%s\",\"reason\":\"%s\","
            "\"requested_pc\":%u,\"first_pc\":%u,\"last_pc\":%u,\"steps\":%u,"
            "\"stdin_address\":%u,\"stdin_hex\":\"",
            observe ? "thumb-registers" : (trace.thumb ? "thumb-stdin" : "a32-stdin"), r.status, r.reason, requested_pc,
            trace.count ? trace.steps[0].pc : 0,
            trace.count ? trace.steps[trace.count - 1].pc : 0,
            trace.count, trace.address);
    hex_bytes(trace.bytes, trace.length);
    fputs("\",\"loads\":[", report);
    bool any = false;
    for (unsigned i = 0; i < trace.count; i++) {
        const ArmBranchStep *s = &trace.steps[i];
        if (s->load_size) {
            fprintf(report, "%s{\"pc\":%u,\"address\":%u,\"value\":%u",
                    any ? "," : "", s->pc, s->address, s->load_value);
            if (observe) fprintf(report, ",\"width\":%u", (unsigned)s->load_size);
            fputc('}', report);
            any = true;
        }
    }
    fputc(']', report);
    if (observe) {
        if (!strcmp(r.status, "observed_registers")) write_observation();
    } else {
        fputs(",\"taint_offsets\":", report);
        write_offsets(r.offsets);
    }
    if (trace.thumb && r.pc) {
        fprintf(report, ",\"it_blocks\":%u,\"it_slots\":%u,\"it_executed\":%u,"
                "\"observed_taint_offsets\":", r.it_blocks, r.it_slots, r.it_executed);
        write_offsets(r.observed_offsets);
    }
    if (r.pc) {
        const ArmBranchStep *branch = &trace.steps[trace.count - 1];
        uint32_t raw = GUINT32_TO_LE(branch->insn);
        unsigned narrow = 0;
        for (unsigned i = 0; i < trace.count; i++) narrow += trace.steps[i].size == 2;
        fprintf(report, ",\"branch_pc\":%u,\"compare_pc\":%u,\"target\":%u,\"fallthrough\":%u,"
                "\"observed_next\":%u,\"taken\":%s,\"prefix_branches\":%u,"
                "\"steps_16\":%u,\"steps_32\":%u,\"branch_size\":%u,\"branch_hex\":\"",
                r.pc, r.compare_pc, r.destination, r.fallthrough, trace.successor,
                r.taken ? "true" : "false", r.prefix_branches, narrow, trace.count - narrow,
                (unsigned)branch->size);
        hex_bytes((const uint8_t *)&raw, branch->size);
        fputc('"', report);
    }
    if (!strcmp(r.status, "boundary_witness")) {
        fputs(",\"candidate_hex\":\"", report);
        hex_bytes(r.candidate, trace.length);
        fputc('"', report);
    }
    fputs("}\n", report);
    if (fclose(report)) perror("ARM branch report");
    g_byte_array_unref(scratch);
    g_free(translated);
}

int tf_arm_branch_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
    observe = argc > 0 && g_str_has_prefix(argv[0], "tf-thumb-observe=");
    const char *prefix = observe ? "tf-thumb-observe=" : "tf-arm-branch=";
    trace.thumb = observe;
    if (!info || info->system_emulation || g_strcmp0(info->target_name, "arm") ||
        (argc != 2 && (observe || argc != 3)) ||
        !g_str_has_prefix(argv[0], prefix) || !argv[0][strlen(prefix)] ||
        !g_str_has_prefix(argv[1], "pc=")) return -1;
    if (argc == 3) {
        if (!strcmp(argv[2], "isa=thumb")) trace.thumb = true;
        else if (strcmp(argv[2], "isa=a32")) return -1;
    }
    const char *number = argv[1] + 3;
    char *end;
    errno = 0;
    guint64 pc = g_ascii_strtoull(number, &end, 0);
    if (!g_ascii_isdigit(*number) || *end || errno || !pc || pc > UINT32_MAX ||
        (pc & (trace.thumb ? 1u : 3u)))
        return -1;
    requested_pc = pc;
    report = fopen(argv[0] + strlen(prefix), "wx");
    if (!report) { perror("ARM branch report"); return -1; }
    owner = getpid();
    scratch = g_byte_array_new();
    translated = g_new(Instruction, MAX_TRANSLATED);
    TfQemuPluginCallbacks callbacks = {.vcpu_init = init_cpu, .translate = translate,
        .syscall = syscall_in, .syscall_ret = syscall_out, .finish = finish};
    tf_qemu_register_callbacks(id, &callbacks);
    return 0;
}
