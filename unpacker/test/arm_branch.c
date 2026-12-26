#include "arm_branch.h"
#include "stdin_startup.h"
#include "qemu_plugin_compat.h"
#include "dta_scalar.h"

#include <capstone/capstone.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct { uint32_t pc, word; uint8_t size; } Instruction;
enum { MAX_TRANSLATED = 8192, ARM_READ = 3, ARM_WRITE = 4 };
enum { ARM_EXIT = 1, ARM_FORK = 2, ARM_EXECVE = 11, ARM_CLONE = 120, ARM_VFORK = 190,
       ARM_EXIT_GROUP = 248, ARM_EXECVEAT = 387, ARM_CLONE3 = 435 };
/* ARM EABI statx writes the fixed 256-byte Linux UAPI structure at arg5. */
enum { ARM_STATX = 397, ARM_STATX_BYTES = 256, MAX_VISITS = 64 };
enum { MAX_STREAM_VISITS = 8192, MAX_STREAM_READS = 64 };
typedef struct {
    uint32_t first_pc, steps, values[15], read_number;
    uint64_t offsets[15];
    ArmSourceMap sources;
    uint16_t external_data;
    uint8_t nzcv;
} RegisterVisit;

static ArmBranchTrace trace;
static bool observe;
static ArmRegisterObservation observation;
static Instruction *translated;
static GMutex translation_lock;
static guint translated_count;
static gint translation_full, extra_vcpu, stopped;
enum { CPSR_REG = 15, THREAD_POINTER_REG };
static struct qemu_plugin_register *handles[THREAD_POINTER_REG + 1];
static uint32_t available, requested_pc, requested_bytes;
/* Branch occurrences are one-based within the single post-read window.
 * Register observation has its own independent window protocol. */
static uint32_t occurrence = 1, occurrences_seen;
static GByteArray *scratch;
static FILE *report;
static pid_t owner;
static const char *failure;
static bool pending, active, complete;
static TfStdinStartup startup;
static unsigned stack_pops, stack_pushes, word_loads, literal_loads, double_loads, word_stores;
static uint32_t resume_pc, requested_visits, gap_statx_calls;
static GArray *visits;
static bool until_eof, eof_seen;
static uint32_t eof_address, eof_request;
static uint32_t after_eof_pc, stop_pc, stop_count, stops;
static ArmCarriedByte carried[ARM_BRANCH_BYTES];
static ArmByteMap byte_map;
static int exit_code = -1;
static bool between_windows;
static int pending_gap_syscall;
static uint32_t pending_write_length, gap_stdout_writes;

typedef struct {
    uint32_t address, offset, length, refill_steps;
    uint16_t untouched;
    uint64_t data[8]; /* r4..r11 at the preceding refill checkpoint */
    ArmSourceMap sources;
} StdinRead;

static uint32_t refill_pc, pending_address, stream_length, read_count, refill_steps;
static uint16_t untouched;
static bool in_refill, at_read_svc, absolute_offsets;
static uint8_t *stream_bytes;
static StdinRead reads[MAX_STREAM_READS];
static csh refill_decoder;
static cs_insn *refill_insn;

static void fail(const char *reason) {
    failure = reason;
    g_atomic_int_set(&stopped, 1);
}

static int reg_index(const char *name) {
    static const char *const names[] = {"r0","r1","r2","r3","r4","r5","r6","r7","r8",
                                        "r9","r10","r11","r12","sp","lr","cpsr","TPIDRURO"};
    for (unsigned i = 0; i < G_N_ELEMENTS(names); i++)
        if (!g_ascii_strcasecmp(names[i], name)) return (int)i;
    static const char *const aliases[] = {"sb","sl","fp","ip","r13","r14"};
    for (unsigned i = 0; i < G_N_ELEMENTS(aliases); i++)
        if (!g_ascii_strcasecmp(aliases[i], name)) return (int)i + 9;
    return -1;
}

static void init_cpu(qemu_plugin_id_t id, unsigned cpu) {
    (void)id;
    if (tf_scalar_enabled) tf_scalar_vcpu(cpu);
    if (cpu) { g_atomic_int_set(&extra_vcpu, 1); return; }
    GArray *regs = qemu_plugin_get_registers();
    for (guint i = 0; regs && i < regs->len; i++) {
        qemu_plugin_reg_descriptor reg = g_array_index(regs, qemu_plugin_reg_descriptor, i);
        int n = reg.name ? reg_index(reg.name) : -1;
        if (n == THREAD_POINTER_REG && g_strcmp0(reg.feature, "org.qemu.gdb.arm.sys.regs")) continue;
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

static bool read_overlap(uint64_t address, uint64_t length) {
    return address < (uint64_t)trace.address + trace.length &&
           trace.address < address + length;
}

static void invalidate_carried(uint64_t address, uint64_t length) {
    /* A write in a skipped interval invalidates provenance even for the same value. */
    unsigned kept = 0;
    for (unsigned i = 0; i < trace.carried_count; i++) {
        if (carried[i].address < address || carried[i].address - address >= length)
            carried[kept++] = carried[i];
    }
    trace.carried_count = kept;
}

static bool same_input(void) {
    return qemu_plugin_read_memory_vaddr(trace.address, scratch, trace.length) &&
           scratch->len == trace.length && !memcmp(scratch->data, tf_arm_read_bytes(&trace), trace.length);
}

static void record_visit(void) {
    if (visits->len == MAX_STREAM_VISITS) { fail("stream_visit_limit"); return; }
    g_array_set_size(visits, visits->len + 1);
    RegisterVisit *v = &g_array_index(visits, RegisterVisit, visits->len - 1);
    v->first_pc = trace.steps[0].pc;
    v->steps = trace.count;
    v->read_number = read_count;
    v->nzcv = trace.final_nzcv;
    v->external_data = observation.external_data;
    if (absolute_offsets) v->sources = observation.source_map;
    memcpy(v->values, trace.final, sizeof(v->values));
    for (unsigned i = 0; i < G_N_ELEMENTS(v->values); i++)
        v->offsets[i] = observation.registers[i].data;
    if (!until_eof && visits->len == requested_visits) {
        complete = true;
        g_atomic_int_set(&stopped, 1);
    } else {
        between_windows = true;
    }
}

static uint16_t tracked_register(unsigned reg) {
    return reg >= ARM_REG_R4 && reg <= ARM_REG_R11 ? 1u << (reg - ARM_REG_R0) : 0;
}

/* During the libc refill we carry only r4..r11 that no instruction can
 * have overwritten. For these scalar forms every changed GPR in that range
 * is explicit. Include read operands as well, even in a skipped IT slot. */
static void check_refill_step(const Instruction *op) {
    if (++refill_steps > ARM_BRANCH_STEPS) { fail("refill_step_limit"); return; }
    uint32_t raw = GUINT32_TO_LE(op->word);
    const uint8_t *bytes = (const uint8_t *)&raw;
    size_t size = op->size;
    uint64_t pc = op->pc;
    if (!cs_disasm_iter(refill_decoder, &bytes, &size, &pc, refill_insn) ||
        size || !refill_insn->detail) { fail("refill_decode_failed"); return; }
    at_read_svc = op->size == 2 && op->word == 0xdf00;
    switch (refill_insn->id) {
    case ARM_INS_SVC:
        if (!at_read_svc) fail("unsupported_refill_svc");
        return;
    case ARM_INS_ADD: case ARM_INS_SUB: case ARM_INS_LSL: case ARM_INS_BIC:
    case ARM_INS_MOV: case ARM_INS_MOVW: case ARM_INS_CMP: case ARM_INS_TST:
    case ARM_INS_B: case ARM_INS_BL: case ARM_INS_BLX: case ARM_INS_BX:
    case ARM_INS_CBZ: case ARM_INS_CBNZ: case ARM_INS_IT:
    case ARM_INS_PUSH: case ARM_INS_POP: case ARM_INS_LDR: case ARM_INS_LDRB:
    case ARM_INS_LDRD: case ARM_INS_STR: case ARM_INS_STRD: case ARM_INS_MRC:
        break;
    default:
        fail("unsupported_refill_instruction"); return;
    }
    const cs_detail *detail = refill_insn->detail;
    for (unsigned i = 0; i < detail->regs_write_count; i++)
        untouched &= ~tracked_register(detail->regs_write[i]);
    const cs_arm *a = &detail->arm;
    for (unsigned i = 0; i < a->op_count; i++) {
        const cs_arm_op *operand = &a->operands[i];
        if (operand->type == ARM_OP_REG) untouched &= ~tracked_register(operand->reg);
        if (operand->shift.type >= ARM_SFT_ASR_REG && operand->shift.type <= ARM_SFT_RRX_REG)
            untouched &= ~tracked_register(operand->shift.value);
        if (operand->type == ARM_OP_MEM)
            untouched &= ~(tracked_register(operand->mem.base) | tracked_register(operand->mem.index));
    }
}

/* Reconcile every transferred word and the implicit writeback before
 * accepting the successor, including when a later instruction is unsupported. */
static const char *check_pop(const ArmBranchStep *s, unsigned list, uint32_t next, uint8_t nzcv) {
    const char *error = tf_arm_pop_effect(s, list, trace.thumb, next, nzcv);
    if (error) return error;
    uint32_t actual;
    if (!read_reg(13, &actual) || actual != s->address + 4u * s->load_count)
        return "stack_pop_writeback_mismatch";
    unsigned word = 0;
    for (unsigned reg = 0; reg < 15; reg++) {
        if (!(list & (1u << reg))) continue;
        if (!read_reg(reg, &actual) || actual != s->load_values[word++])
            return "stack_pop_register_mismatch";
    }
    return NULL;
}

/* Each PUSH leaves its source registers intact. Compare them with both
 * the memory events and the actual stack after the transfer. */
static const char *check_push(const ArmBranchStep *s, unsigned list, uint32_t next, uint8_t nzcv) {
    const char *error = tf_arm_push_effect(s, list, next, nzcv);
    if (error) return error;
    uint32_t actual;
    if (!read_reg(13, &actual) || actual != s->address) return "stack_push_writeback_mismatch";
    unsigned word = 0;
    for (unsigned reg = 0; reg < 15; reg++) {
        if (!(list & (1u << reg))) continue;
        if (!read_reg(reg, &actual) || actual != s->store_words[word++])
            return "stack_push_register_mismatch";
    }
    if (!qemu_plugin_read_memory_vaddr(s->address, scratch, 4 * word) || scratch->len != 4 * word)
        return "stack_push_readback_missing";
    for (unsigned i = 0; i < word; i++) {
        uint32_t le = GUINT32_TO_LE(s->store_words[i]);
        if (memcmp(scratch->data + 4 * i, &le, 4)) return "stack_push_readback_mismatch";
    }
    return NULL;
}

static void execute(unsigned cpu, void *data) {
    if (cpu) return;
    const Instruction *op = data;
    if (g_atomic_int_get(&stopped)) {
        if (tf_flow_extended()) tf_scalar_step(cpu, op->pc);
        return;
    }
    if (tf_scalar_enabled) tf_scalar_step(cpu, op->pc);
    if (!observe && !active) {
        if (startup.pending || pending) { fail("startup_identity"); return; }
        if (startup.steps == TF_STARTUP_STEPS) { fail("startup_instruction_budget"); return; }
        ++startup.steps;
        return;
    }
    if (active && eof_seen && after_eof_pc && !trace.after_eof && op->pc == after_eof_pc) {
        trace.after_eof = true;
        if (byte_map.bits) trace.byte_map = &byte_map;
        trace.count = 0;
        trace.retained = 0;
        between_windows = in_refill = false;
    }
    if (!active || (eof_seen && !trace.after_eof)) {
        if (until_eof && op->pc == requested_pc)
            fail(eof_seen ? "visit_after_stdin_eof" : "visit_before_stdin");
        return;
    }
    if (between_windows) {
        if (op->pc == requested_pc) { fail("visit_without_resume"); return; }
        if (op->pc != resume_pc) return;
        if (pending_gap_syscall || !same_input()) { fail("stdin_changed_between_windows"); return; }
        between_windows = false;
        trace.count = 0;
        trace.retained = 0;
        trace.prior_map.count = 0;
    } else if (!trace.after_eof && visits && visits->len && op->pc == resume_pc) {
        fail("unexpected_window_start"); return;
    }
    uint32_t cpsr;
    if (!read_reg(CPSR_REG, &cpsr)) { fail("missing_cpsr"); return; }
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
    if (in_refill) {
        if (op->pc == requested_pc || op->pc == refill_pc) { fail("refill_without_read"); return; }
        check_refill_step(op);
        return;
    }
    if (trace.count) {
        ArmBranchStep *previous = &trace.steps[trace.count - 1];
        if (previous->byte.started) {
            ArmByteLoad b;
            if (tf_arm_ldrb(previous, thumb, &b) && previous->load_count == 1 &&
                previous->load_size == 1 && read_reg(b.rt, &previous->byte.result) &&
                read_reg(b.rn, &previous->byte.base_after)) {
                /* Bind an external byte only with a matching independent
                 * memory read. An in-range byte still needs the stdin oracle. */
                previous->byte.checked = read_overlap(previous->address, 1) ||
                    (qemu_plugin_read_memory_vaddr(previous->address, scratch, 1) &&
                     scratch->len == 1 && scratch->data[0] == previous->load_values[0]);
            }
        }
        unsigned list = observe ? 0 : tf_arm_pop_list(previous, thumb, false);
        if (list) {
            const char *error = check_pop(previous, list, op->pc, cpsr >> 28);
            if (error) { fail(error); return; }
            ++stack_pops;
        }
        unsigned push = observe ? 0 : tf_arm_push_list(previous, thumb, false);
        if (push) {
            const char *error = check_push(previous, push, op->pc, cpsr >> 28);
            if (error) { fail(error); return; }
            ++stack_pushes;
        }
        ArmTransfer x;
        if (!observe && tf_arm_transfer(previous, thumb, &x)) {
            bool exec = tf_arm_transfer_executes(previous, x);
            uint32_t first, second, base;
            if (op->pc != previous->pc + previous->size || previous->nzcv != cpsr >> 28 ||
                (!exec && (previous->load_count || previous->load_size)) ||
                (exec && !((previous->load_size == 4 && previous->load_count == x.words) ||
                           (x.form == TF_WORD_PAIR && previous->load_size == 8 && previous->load_count == 1))) ||
                (exec && (!read_reg(x.rt, &first) || first != previous->load_values[0])) ||
                (exec && x.words == 2 && (!read_reg(x.rt2, &second) || second != previous->load_values[1])) ||
                (x.advance && (!read_reg(x.rn, &base) || base != previous->address + x.advance))) {
                fail("transfer_readback_mismatch"); return;
            }
            if (exec && x.words == 2) ++double_loads;
            else if (exec) ++word_loads;
        }
        ArmWordLoad load;
        if (!observe && tf_arm_ldr_imm(previous, thumb, &load)) {
            uint32_t actual;
            if (previous->load_count != 1 || previous->load_size != 4 ||
                op->pc != previous->pc + previous->size || previous->nzcv != cpsr >> 28 ||
                !read_reg(load.rt, &actual) || actual != previous->load_values[0]) {
                fail("word_load_readback_mismatch"); return;
            }
            ++word_loads;
            if (load.rn == 15) ++literal_loads;
        }
        ThumbPair pair;
        if (!observe && thumb && tf_thumb_ldrd_offset(previous, &pair)) {
            uint32_t first, second;
            if (!((previous->load_count == 2 && previous->load_size == 4) ||
                  (previous->load_count == 1 && previous->load_size == 8)) ||
                op->pc != previous->pc + 4 || previous->nzcv != cpsr >> 28 ||
                !read_reg(pair.rt, &first) || first != previous->load_values[0] ||
                !read_reg(pair.rt2, &second) || second != previous->load_values[1]) {
                fail("double_load_readback_mismatch"); return;
            }
            ++double_loads;
        }
        ArmStore store;
        ArmExtraStore write;
        bool extra_store = !observe && tf_extra_store(previous, thumb, &write);
        if (extra_store && write.ne && (previous->nzcv & 4)) {
            if (previous->has_store || op->pc != previous->pc + 4 || previous->nzcv != cpsr >> 28) {
                fail("unexpected_predicated_store"); return;
            }
        } else if (!observe && tf_branch_store(previous, thumb, &store)) {
            uint32_t advance = extra_store && write.post ? previous->store_index : 0;
            uint32_t base, source, le = GUINT32_TO_LE(previous->store_value);
            uint32_t mask = store.width == 1 ? 255u : UINT32_MAX;
            if (!previous->has_store || op->pc != previous->pc + previous->size || previous->nzcv != cpsr >> 28 ||
                !read_reg(store.rn, &base) || base != previous->store_base + advance ||
                !read_reg(store.rt, &source) || (source & mask) != previous->store_value ||
                !qemu_plugin_read_memory_vaddr(previous->address, scratch, store.width) ||
                scratch->len != store.width || memcmp(scratch->data, &le, store.width)) {
                fail("word_store_readback_mismatch"); return;
            }
            if (store.width == 4) ++word_stores;
        }
        if (!observe && tf_branch_strd(previous, thumb, &pair)) {
            uint32_t base, first, second;
            if (!previous->has_store || previous->store_count != 2 || op->pc != previous->pc + 4 ||
                previous->nzcv != cpsr >> 28 || !read_reg(pair.rn, &base) || base != previous->store_base ||
                !read_reg(pair.rt, &first) || first != previous->store_words[0] ||
                !read_reg(pair.rt2, &second) || second != previous->store_words[1] ||
                !qemu_plugin_read_memory_vaddr(previous->address, scratch, 8) || scratch->len != 8 ||
                memcmp(scratch->data, (uint32_t[]){GUINT32_TO_LE(first), GUINT32_TO_LE(second)}, 8)) {
                fail("doubleword_store_readback_mismatch"); return;
            }
            word_stores += 2;
        }
        if (previous->has_thread_pointer) {
            uint32_t value;
            int rt = tf_thumb_tpidruro_dest(previous);
            if (rt < 0 || op->pc != previous->pc + previous->size || !read_reg(rt, &value) ||
                value != previous->thread_pointer) {
                fail("thread_pointer_readback_mismatch"); return;
            }
        }
    }
    bool at_refill = !trace.after_eof && refill_pc && op->pc == refill_pc;
    bool at_boundary = observe ? (op->pc == requested_pc || at_refill) :
                                 (trace.count && trace.steps[trace.count - 1].pc == requested_pc &&
                                  occurrences_seen == occurrence);
    if (trace.after_eof) at_boundary = op->pc == stop_pc && ++stops == stop_count;
    if (at_boundary) {
        /* The branch model also validates live flags at the successor. */
        trace.final_nzcv = cpsr >> 28;
        if (observe) {
            for (unsigned i = 0; i < G_N_ELEMENTS(trace.final); i++)
                if (!read_reg(i, &trace.final[i])) { fail("missing_boundary_register"); return; }
        }
        trace.successor = op->pc;
        if (visits) {
            ArmBranchResult result = tf_arm_observe_registers(&trace, &observation);
            if (strcmp(result.status, "observed_registers")) { fail(result.reason); return; }
            if (!trace.after_eof) {
                if (trace.carried) {
                    trace.carried_count = observation.carried_count;
                    memcpy(carried, observation.carried, trace.carried_count * sizeof(*carried));
                }
                if (at_refill) {
                    in_refill = true;
                    untouched = 0x0ff0; /* r4..r11 */
                    refill_steps = 0;
                    check_refill_step(op);
                } else {
                    record_visit();
                }
                return;
            }
        }
        complete = true;
        g_atomic_int_set(&stopped, 1);
        return;
    }
    /* A predicate from before the read has no producer in this trace. */
    if (thumb && !trace.count && (cpsr & ((3u << 25) | (63u << 10)))) {
        fail("thumb_it_before_read"); return;
    }
    if (trace.count >= tf_arm_window_limit(&trace, observe)) { fail("trace_limit"); return; }
    if (!trace.count) {
        for (unsigned i = 0; i < G_N_ELEMENTS(trace.initial); i++) {
            if (!read_reg(i, &trace.initial[i])) { fail("missing_boundary_register"); return; }
            if ((trace.retained & (1u << i)) && trace.initial[i] != trace.final[i]) {
                fail("retained_register_changed"); return;
            }
        }
    }
    ArmBranchStep *s = &trace.steps[trace.count++];
    *s = (ArmBranchStep){
        .pc = op->pc, .insn = op->word, .size = op->size, .nzcv = cpsr >> 28};
    if (!observe && s->pc == requested_pc) ++occurrences_seen;
    ArmByteLoad byte;
    if (!observe && tf_arm_ldrb(s, thumb, &byte) &&
        !(thumb && (cpsr & ((3u << 25) | (63u << 10))))) {
        s->byte.started = read_reg(byte.rn, &s->byte.base) &&
            (byte.rm < 0 || read_reg(byte.rm, &s->byte.index));
    }
    unsigned list = observe ? 0 : tf_arm_pop_list(s, thumb, false);
    if (list) {
        unsigned bytes = 4 * __builtin_popcount(list);
        if (thumb && (cpsr & ((3u << 25) | (63u << 10)))) { fail("predicated_stack_pop"); return; }
        if (!read_reg(13, &s->address) || (s->address & 3) || s->address > UINT32_MAX - bytes) {
            fail("stack_pop_address"); return;
        }
        if (read_overlap(s->address, bytes)) { fail("stack_pop_overlaps_stdin"); return; }
    }
    unsigned push = observe ? 0 : tf_arm_push_list(s, thumb, false);
    if (push) {
        unsigned bytes = 4u * __builtin_popcount(push);
        if (thumb && (cpsr & ((3u << 25) | (63u << 10)))) { fail("predicated_stack_push"); return; }
        if (!read_reg(13, &s->store_base) || (s->store_base & 3) || s->store_base < bytes) {
            fail("stack_push_address"); return;
        }
        s->has_store_base = true;
        s->address = s->store_base - bytes;
        if (read_overlap(s->address, bytes)) { fail("stack_push_overlaps_stdin"); return; }
    }
    ArmWordLoad load;
    if (!observe && tf_arm_ldr_imm(s, thumb, &load)) {
        uint32_t base;
        if (thumb && (cpsr & ((3u << 25) | (63u << 10)))) { fail("predicated_word_load"); return; }
        if (load.rn == 15) base = tf_arm_literal_base(s, thumb);
        else if (!read_reg(load.rn, &base)) { fail("missing_word_load_base"); return; }
        /* Read before the transfer since Rt may be Rn. */
        s->address = base + (uint32_t)load.disp;
        if (s->address & 3) { fail("word_load_range"); return; }
    }
    if (!observe) {
        ThumbPair pair;
        ArmStore store;
        ArmTransfer x;
        bool in_it = thumb && (cpsr & ((3u << 25) | (63u << 10)));
        if (tf_arm_transfer(s, thumb, &x)) {
            if (in_it) { fail("predicated_word_load"); return; }
            if (tf_arm_transfer_executes(s, x)) {
                uint32_t base, offset = 0;
                if (!read_reg(x.rn, &base) || (x.form == TF_WORD_MINUS_REG && !read_reg(x.rm, &offset))) {
                    fail("missing_word_load_base"); return;
                }
                s->address = base + x.displacement - offset;
                if ((s->address & 3) || s->address > UINT32_MAX - (4*x.words - 1)) {
                    fail("word_load_range"); return;
                }
            }
        } else if (thumb && tf_thumb_ldrd_offset(s, &pair)) {
            uint32_t base;
            if (cpsr & ((3u << 25) | (63u << 10))) { fail("predicated_double_load"); return; }
            if (!read_reg(pair.rn, &base)) { fail("missing_word_load_base"); return; }
            s->address = base + pair.displacement;
            if ((s->address & 3) || s->address > UINT32_MAX - 7) { fail("word_load_range"); return; }
        } else if (tf_branch_strd(s, thumb, &pair)) {
            if (in_it || !read_reg(pair.rn, &s->store_base)) { fail("invalid_doubleword_store_base"); return; }
            s->has_store_base = true;
            s->address = s->store_base + pair.displacement;
            if ((s->address & 3) || s->address > UINT32_MAX - 7 || read_overlap(s->address, 8)) {
                fail("store_range"); return;
            }
        } else if (tf_branch_store(s, thumb, &store)) {
            ArmExtraStore write;
            bool extra = tf_extra_store(s, thumb, &write);
            if (extra && write.ne && (s->nzcv & 4)) return;
            if (in_it) { fail("predicated_store"); return; }
            if (extra && write.index >= 0 && !read_reg(write.index, &s->store_index)) {
                fail("missing_store_register"); return;
            }
            if (extra && write.post && write.index < 0) s->store_index = 1;
            if (!read_reg(store.rn, &s->store_base) || !read_reg(store.rt, &s->store_value)) {
                fail("missing_store_register"); return;
            }
            s->has_store_base = true;
            s->address = s->store_base + store.displacement;
            if (extra && !write.post) s->address += s->store_index;
            if (store.width == 1) s->store_value &= 255;
            if ((s->address & (store.width - 1)) || read_overlap(s->address, store.width)) {
                fail("store_range"); return;
            }
        }
    }
    if (trace.byte_map && s->pc == trace.byte_map->result_pc &&
        !read_reg(trace.byte_map->reg, &s->byte_map_result)) {
        fail("byte_map_register_unavailable"); return;
    }
    /* A predicated-off STR has no memory callback. Its base still identifies
     * the word whose previous value the predicate preserved. */
    if (observe && thumb) {
        ArmStore store;
        ThumbPair pair;
        int base = -1;
        if (tf_thumb_push_list(s)) base = 13;
        else if (tf_thumb_store(s, &store)) base = store.rn;
        else if (tf_thumb_strd_offset(s, &pair)) base = pair.rn;
        if (base >= 0) {
            s->has_store_base = read_reg(base, &s->store_base);
            if (!s->has_store_base) fail("missing_store_base");
        }
        if (tf_thumb_tpidruro_dest(s) >= 0) {
            if (cpsr & ((3u << 25) | (63u << 10))) { fail("predicated_thread_pointer_read"); return; }
            s->has_thread_pointer = read_reg(THREAD_POINTER_REG, &s->thread_pointer);
            if (!s->has_thread_pointer) fail("thread_pointer_unavailable");
        }
    }
}

static void memory(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t address, void *data) {
    if (cpu || !active || (eof_seen && !after_eof_pc) || g_atomic_int_get(&stopped)) return;
    if (between_windows || in_refill || (eof_seen && !trace.after_eof)) {
        unsigned shift = qemu_plugin_mem_size_shift(info);
        if (qemu_plugin_mem_is_store(info)) {
            if (shift >= 32 || address > UINT32_MAX) { fail("invalid_gap_store"); return; }
            uint64_t width = UINT64_C(1) << shift;
            if (address + width > (UINT64_C(1) << 32)) { fail("invalid_gap_store"); return; }
            if (!eof_seen && read_overlap(address, width)) fail("write_to_stdin_between_windows");
            invalidate_carried(address, width);
        }
        return;
    }
    const Instruction *op = data;
    if (!trace.count || trace.steps[trace.count - 1].pc != op->pc) {
        fail("memory_event_order"); return;
    }
    ArmBranchStep *s = &trace.steps[trace.count - 1];
    qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
    unsigned push = tf_arm_push_list(s, trace.thumb, observe);
    bool store_pair = observe ? trace.thumb && tf_thumb_strd_offset(s, NULL) :
                                tf_branch_strd(s, trace.thumb, NULL);
    if (address > UINT32_MAX || (s->has_store && !push && !store_pair)) {
        fail("unsupported_memory_access"); return;
    }
    unsigned shift = qemu_plugin_mem_size_shift(info);
    if (push || store_pair) {
        unsigned n = s->store_count;
        const char *reason = store_pair ? "invalid_doubleword_store_event" : "invalid_stack_push_event";
        if (!qemu_plugin_mem_is_store(info) || qemu_plugin_mem_is_big_endian(info) || (address & 3) || s->load_count) {
            fail(reason); return;
        }
        if (!observe && store_pair && address != (uint64_t)s->address + 4*n) { fail(reason); return; }
        if (store_pair && shift == 3) {
            if (n || value.type != QEMU_PLUGIN_MEM_VALUE_U64 || address > UINT32_MAX - 7) {
                fail(reason); return;
            }
            s->address = address;
            s->store_words[0] = (uint32_t)value.data.u64;
            s->store_words[1] = (uint32_t)(value.data.u64 >> 32);
            s->store_count = 2;
        } else {
            unsigned limit = store_pair ? 2 : (unsigned)__builtin_popcount(push);
            if (shift != 2 || value.type != QEMU_PLUGIN_MEM_VALUE_U32 || address > UINT32_MAX - 3 ||
                n >= G_N_ELEMENTS(s->store_words) || n >= limit || (n && address != (uint64_t)s->address + 4*n)) {
                fail(reason); return;
            }
            if (!n && !observe && push && address != s->address) { fail(reason); return; }
            if (!n) s->address = address;
            s->store_words[s->store_count++] = value.data.u32;
        }
        s->has_store = true;
        return;
    }
    if (qemu_plugin_mem_is_store(info)) {
        ArmStore store;
        bool supported = observe ? trace.thumb && tf_thumb_store(s, &store) :
                                   tf_branch_store(s, trace.thumb, &store);
        if (!supported || s->load_count ||
            qemu_plugin_mem_is_big_endian(info) || address + store.width > (UINT64_C(1) << 32) ||
            (store.width == 1 ? (shift != 0 || value.type != QEMU_PLUGIN_MEM_VALUE_U8) :
                                (shift != 2 || value.type != QEMU_PLUGIN_MEM_VALUE_U32))) {
            fail("unsupported_memory_access"); return;
        }
        if (!observe && !s->has_store_base) { fail("unexpected_predicated_store"); return; }
        if (!observe && (address != s->address || (store.width == 1 ? value.data.u8 : value.data.u32) != s->store_value)) {
            fail("word_store_event_mismatch"); return;
        }
        s->has_store = true;
        s->address = address;
        s->store_value = store.width == 1 ? value.data.u8 : value.data.u32;
        return;
    }
    unsigned list = tf_arm_pop_list(s, trace.thumb, observe);
    if (list && !observe && address != (uint64_t)s->address + 4u * s->load_count) {
        fail("stack_pop_event_address"); return;
    }
    ArmTransfer x;
    bool extra = !observe && tf_arm_transfer(s, trace.thumb, &x);
    if (extra && !tf_arm_transfer_executes(s, x)) { fail("unexpected_predicated_load"); return; }
    bool scalar = !observe && (extra || tf_arm_ldr_imm(s, trace.thumb, NULL));
    bool pair = (trace.thumb && tf_thumb_ldrd_offset(s, NULL)) || (extra && x.words == 2);
    if (!observe && (scalar || pair) && address != (uint64_t)s->address + 4u * s->load_count) {
        fail("word_load_event_address"); return;
    }
    if ((pair || list || scalar) && ((address & 3) || qemu_plugin_mem_is_big_endian(info))) {
        fail("unsupported_memory_access"); return;
    }
    if (pair && shift == 3 && value.type == QEMU_PLUGIN_MEM_VALUE_U64) {
        if ((extra && x.form != TF_WORD_PAIR) || s->load_count || address > UINT32_MAX - 7) { fail("unsupported_memory_access"); return; }
        s->address = address;
        s->load_size = 8;
        s->load_count = 1;
        s->load_values[0] = (uint32_t)value.data.u64;
        s->load_values[1] = (uint32_t)(value.data.u64 >> 32);
        return;
    }
    unsigned limit = pair ? 2 : (list ? (unsigned)__builtin_popcount(list) : 1);
    if (s->load_count >= limit ||
        (s->load_count && (s->load_size != 4 || address != (uint64_t)s->address + 4u * s->load_count))) {
        fail("unsupported_memory_access"); return;
    }
    if (!list && !pair && !scalar && shift == 0 && value.type == QEMU_PLUGIN_MEM_VALUE_U8) {
        s->load_size = 1;
        s->load_values[s->load_count] = value.data.u8;
    } else if ((observe || list || scalar || pair) && shift == 2 &&
               value.type == QEMU_PLUGIN_MEM_VALUE_U32 && address <= UINT32_MAX - 3) {
        s->load_size = 4;
        s->load_values[s->load_count] = value.data.u32;
    } else {
        fail("unsupported_memory_access"); return;
    }
    if (!s->load_count) s->address = address;
    s->load_count++;
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    (void)id;
    if (g_atomic_int_get(&stopped) && !tf_flow_extended()) return;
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
    (void)id; (void)d; (void)f; (void)g; (void)h;
    if (cpu || g_atomic_int_get(&stopped)) return;
    if (eof_seen && after_eof_pc) { fail("syscall_before_consumer_stop"); return; }
    if (until_eof) {
        if (nr == ARM_EXIT || nr == ARM_EXIT_GROUP) {
            exit_code = fd & 255; /* first argument is the guest's exit status */
            if (!eof_seen) fail("exit_before_stdin_eof");
            else if (exit_code) fail("nonzero_guest_exit");
            else complete = true;
            return;
        }
        if (nr == ARM_FORK || nr == ARM_VFORK || nr == ARM_CLONE || nr == ARM_CLONE3 ||
            nr == ARM_EXECVE || nr == ARM_EXECVEAT) {
            fail("requires_one_guest_image"); return;
        }
        if (eof_seen) {
            /* The process can still flush stdout or close files. A later
             * positive stdin read would invalidate the first EOF boundary. */
            pending = nr == ARM_READ && fd == 0;
            return;
        }
    }
    if (between_windows) {
        if (pending_gap_syscall) { fail("syscall_between_windows"); return; }
        if (absolute_offsets && nr == ARM_WRITE && fd == 1 && buf <= UINT32_MAX &&
            size <= UINT32_MAX && buf + size <= (UINT64_C(1) << 32)) {
            pending_write_length = size;
        } else if (nr == ARM_STATX && e <= UINT32_MAX - (ARM_STATX_BYTES - 1) &&
                   !read_overlap(e, ARM_STATX_BYTES)) {
            invalidate_carried(e, ARM_STATX_BYTES);
        } else { fail("syscall_between_windows"); return; }
        pending_gap_syscall = (int)nr;
        return;
    }
    if (observe && !active && !pending && (nr != ARM_READ || fd)) return;
    if (!observe && !active && !pending) {
        if (startup.pending) { fail("syscall_return_identity"); return; }
        if (nr != ARM_READ && tf_startup_call(&startup, true, nr, fd)) return;
    }
    if (in_refill && (!at_read_svc || nr != ARM_READ || fd)) { fail("unexpected_refill_syscall"); return; }
    if (nr != ARM_READ || fd || (active && !in_refill) || pending || buf > UINT32_MAX || size > UINT32_MAX) {
        fail("requires_one_stdin_read"); return;
    }
    /* Exclude SVC itself even if the kernel reports EOF or an error. */
    if (!observe && !active && startup.steps) --startup.steps;
    pending = true;
    pending_address = buf;
    if (!active) trace.address = buf;
    requested_bytes = size;
}

static void syscall_out(qemu_plugin_id_t id, unsigned cpu, int64_t nr, int64_t result) {
    (void)id;
    if (cpu || g_atomic_int_get(&stopped)) return;
    if (!observe && startup.pending) {
        if (pending || active || nr != startup.pending) fail("syscall_return_identity");
        startup.pending = 0;
        return;
    }
    if (eof_seen) {
        if (nr == ARM_EXIT || nr == ARM_EXIT_GROUP) fail("guest_exit_returned");
        if (pending && nr == ARM_READ && result > 0) fail("stdin_resumed_after_eof");
        pending = false;
        return;
    }
    if (until_eof && pending && nr == ARM_READ && !result && requested_bytes) {
        eof_seen = true;
        eof_address = pending_address;
        eof_request = requested_bytes;
        pending = false;
        if (!active) trace.address = 0;
        return;
    }
    if (between_windows) {
        if (!pending_gap_syscall || pending_gap_syscall != nr) { fail("syscall_between_windows"); return; }
        pending_gap_syscall = 0;
        if (nr == ARM_WRITE) {
            if (result < 0 || (uint64_t)result > pending_write_length) { fail("stdout_write_failed"); return; }
            gap_stdout_writes++;
        } else gap_statx_calls++;
        return;
    }
    if (observe && !active) {
        if (!pending) return;
        if (nr == ARM_READ && result <= 0) {
            pending = false;
            trace.address = 0;
            return;
        }
    }
    if (in_refill && pending && nr == ARM_READ && result <= 0) {
        pending = false;
        at_read_svc = false;
        if (!result && requested_bytes) fail("refill_eof");
        return;
    }
    unsigned limit = absolute_offsets ? ARM_OBSERVE_STREAM_BYTES : ARM_BRANCH_BYTES;
    if (!pending || nr != ARM_READ || result <= 0 || result > limit - stream_length ||
        (uint64_t)result > requested_bytes || (uint64_t)pending_address + result > (UINT64_C(1) << 32)) {
        fail("stdin_read_outside_profile"); return;
    }
    if (refill_pc && read_count == MAX_STREAM_READS) { fail("stream_read_limit"); return; }
    if (!qemu_plugin_read_memory_vaddr(pending_address, scratch, result) ||
        scratch->len != (guint)result) { fail("stdin_bytes_unavailable"); return; }
    invalidate_carried(pending_address, result);
    trace.address = pending_address;
    trace.length = result;
    if (absolute_offsets) trace.read_snapshot = stream_bytes + stream_length;
    else memcpy(trace.bytes, scratch->data, trace.length);
    if (refill_pc) {
        trace.stream_offset = stream_length;
        memcpy(stream_bytes + stream_length, scratch->data, trace.length);
        StdinRead *r = &reads[read_count++];
        *r = (StdinRead){.address = trace.address, .offset = stream_length, .length = trace.length};
        stream_length += trace.length;
        if (in_refill) {
            r->refill_steps = refill_steps;
            r->untouched = trace.retained = untouched;
            trace.external_at_refill = observation.external_data;
            if (absolute_offsets) r->sources = trace.prior_map = observation.source_map;
            memcpy(trace.prior_sources, observation.registers, sizeof(trace.prior_sources));
            for (unsigned i = 4; i <= 11; i++)
                if (untouched & (1u << i)) r->data[i-4] = observation.registers[i].data;
            trace.count = 0;
            in_refill = false;
            at_read_svc = false;
        }
    }
    pending = false;
    active = true;
}

static void hex_bytes(const uint8_t *bytes, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) fprintf(report, "%02x", bytes[i]);
}

static int compare_offset(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static void write_mapped_offsets(uint64_t offsets, const ArmSourceMap *map) {
    uint32_t positions[ARM_BRANCH_BYTES];
    unsigned count = 0;
    while (offsets) {
        unsigned slot = __builtin_ctzll(offsets);
        positions[count++] = map ? map->offsets[slot] : slot;
        offsets &= offsets - 1;
    }
    if (map && count > 1) qsort(positions, count, sizeof(positions[0]), compare_offset);
    fputc('[', report);
    for (unsigned i = 0; i < count; i++) fprintf(report, "%s%u", i ? "," : "", positions[i]);
    fputc(']', report);
}

static void write_offsets(uint64_t offsets) { write_mapped_offsets(offsets, NULL); }

static void write_sources(ArmSources s, const ArmSourceMap *map) {
    fputs("\"data_offsets\":", report);
    write_mapped_offsets(s.data, map);
    fputs(",\"predicate_offsets\":", report);
    write_mapped_offsets(s.predicate, map);
    fputs(",\"address_offsets\":", report);
    write_mapped_offsets(s.address, map);
}

static void write_observation(void) {
    static const char *const compound[] = {[4] = "mi", [8] = "hi", [10] = "ge", [12] = "gt"};
    fprintf(report, ",\"observed_pc\":%u,\"boundary_nzcv\":%u,\"registers\":{",
            trace.successor, (unsigned)trace.final_nzcv);
    for (unsigned i = 0; i < G_N_ELEMENTS(trace.final); i++) {
        fprintf(report, "%s\"r%u\":{\"value\":%u,", i ? "," : "", i, trace.final[i]);
        write_sources(observation.registers[i], NULL);
        fputc('}', report);
    }
    fputs("},\"it_predicates\":[", report);
    for (unsigned i = 0; i < observation.count; i++) {
        const ArmItPredicate *p = &observation.predicates[i];
        fprintf(report, "%s{\"pc\":%u,\"compare_pc\":%u,\"z\":%s,",
                i ? "," : "", p->pc, p->compare_pc, p->zero ? "true" : "false");
        if (p->uses_carry) fprintf(report, "\"c\":%s,", p->carry ? "true" : "false");
        if (p->base_condition < G_N_ELEMENTS(compound) && compound[p->base_condition])
            fprintf(report, "\"%s\":%s,", compound[p->base_condition], p->base_taken ? "true" : "false");
        write_sources(p->sources, NULL);
        fputc('}', report);
    }
    fputs("],\"cmn_flags\":[", report);
    for (unsigned i = 0; i < observation.cmn_count; i++) {
        const ArmCmnFlags *f = &observation.cmn[i];
        fprintf(report, "%s{\"pc\":%u,\"nzcv\":%u,\"operand\":{",
                i ? "," : "", f->pc, (unsigned)f->nzcv);
        write_sources(f->operand, NULL);
        fputs("}}", report);
    }
    fputc(']', report);
}

static void write_visits(ArmBranchResult r) {
    fprintf(report, ",\"resume_pc\":%u,\"requested_visits\":", resume_pc);
    if (until_eof) {
        fprintf(report, "null,\"completion\":\"%s\",\"eof\":", after_eof_pc ? "after_eof_prefix" : "stdin_eof_and_exit");
        if (eof_seen) fprintf(report, "{\"address\":%u,\"requested\":%u,\"offset\":%u}",
                              eof_address, eof_request, stream_length);
        else fputs("null", report);
        fputs(",\"guest_exit_code\":", report);
        if (exit_code >= 0) fprintf(report, "%d", exit_code);
        else fputs("null", report);
    } else fprintf(report, "%u", requested_visits);
    fprintf(report, ",\"completed_visits\":%u,\"gap_statx_calls\":%u", visits->len, gap_statx_calls);
    if (refill_pc) {
        if (absolute_offsets) fprintf(report, ",\"offset_mode\":\"absolute\",\"gap_stdout_writes\":%u", gap_stdout_writes);
        fprintf(report, ",\"refill_pc\":%u,\"reads\":[", refill_pc);
        for (unsigned j = 0; j < read_count; j++) {
            const StdinRead *read = &reads[j];
            fprintf(report, "%s{\"address\":%u,\"offset\":%u,\"length\":%u,"
                    "\"refill_steps\":%u,\"untouched_mask\":%u,\"carried_data\":{",
                    j ? "," : "", read->address, read->offset, read->length,
                    read->refill_steps, (unsigned)read->untouched);
            bool any = false;
            for (unsigned i = 0; i < G_N_ELEMENTS(read->data); i++) {
                if (!read->data[i]) continue;
                fprintf(report, "%s\"r%u\":", any ? "," : "", i+4);
                write_mapped_offsets(read->data[i], absolute_offsets ? &read->sources : NULL);
                any = true;
            }
            fputs("}}", report);
        }
        fputc(']', report);
    }
    if (strcmp(r.status, "observed_windows")) return;
    fputs(",\"visits\":[", report);
    for (unsigned k = 0; k < visits->len; k++) {
        const RegisterVisit *v = &g_array_index(visits, RegisterVisit, k);
        fprintf(report, "%s{\"first_pc\":%u,\"steps\":%u,\"nzcv\":%u",
                k ? "," : "", v->first_pc, v->steps, (unsigned)v->nzcv);
        if (refill_pc) fprintf(report, ",\"read_number\":%u", v->read_number);
        fputs(",\"registers\":{", report);
        for (unsigned i = 0; i < G_N_ELEMENTS(v->values); i++) {
            fprintf(report, "%s\"r%u\":{\"value\":%u,\"external_data\":%s,\"data_offsets\":",
                    i ? "," : "", i, v->values[i], (v->external_data & (1u << i)) ? "true" : "false");
            write_mapped_offsets(v->offsets[i], absolute_offsets ? &v->sources : NULL);
            fputc('}', report);
        }
        fputs("}}", report);
    }
    fputc(']', report);
    if (trace.after_eof) {
        fprintf(report, ",\"after_eof\":{\"entry_pc\":%u,\"stop_pc\":%u,\"steps\":%u",
                after_eof_pc, stop_pc, trace.count);
        if (trace.byte_map) fprintf(report, ",\"byte_map_matches\":%u", observation.byte_map_matches);
        fputs(",\"byte_accesses\":[", report);
        for (unsigned i = 0; i < observation.byte_access_count; i++) {
            const ArmByteAccess *a = &observation.byte_accesses[i];
            fprintf(report, "%s{\"pc\":%u,\"address\":%u,\"value\":%u,\"store\":%s,\"external_data\":%s,",
                    i ? "," : "", a->pc, a->address, a->value, a->store ? "true" : "false",
                    a->external_data ? "true" : "false");
            write_sources(a->sources, &observation.source_map);
            fputc('}', report);
        }
        fputs("]}", report);
    }
}

static void finish(qemu_plugin_id_t id, void *data) {
    (void)id; (void)data;
    if (getpid() != owner) return;
    if (g_atomic_int_get(&extra_vcpu)) failure = "multiple_vcpus";
    if (g_atomic_int_get(&translation_full)) failure = "translation_limit";
    const char *reason = observe && !active ? "no_completed_stdin_read" : "target_not_reached";
    if (until_eof) reason = eof_seen ? (after_eof_pc ? "after_eof_stop_not_reached" : "guest_exit_not_observed") :
                                       "stdin_eof_not_observed";
    ArmBranchResult r = {.status = "unsupported", .reason = failure ? failure : reason};
    if (complete && !failure) {
        if (visits) r = (ArmBranchResult){.status = "observed_windows",
            .reason = trace.after_eof ? "after_eof_prefix_verified" :
                      until_eof ? "stdin_eof_and_exit_verified" : "all_visits_verified"};
        else r = observe ? tf_arm_observe_registers(&trace, &observation) : tf_arm_branch_solve(&trace);
    }
    fprintf(report, "{\"schema\":1,\"profile\":\"%s\",\"status\":\"%s\",\"reason\":\"%s\","
            "\"requested_pc\":%u,\"first_pc\":%u,\"last_pc\":%u,\"steps\":%u,"
            "\"stdin_address\":%u,\"stdin_hex\":\"",
            refill_pc ? "thumb-stream-registers" : visits ? "thumb-register-windows" : (observe ? "thumb-registers" :
            (trace.thumb ? "thumb-stdin" : "a32-stdin")), r.status, r.reason, requested_pc,
            trace.count ? trace.steps[0].pc : 0,
            trace.count ? trace.steps[trace.count - 1].pc : 0,
            trace.count, refill_pc && read_count ? reads[0].address : trace.address);
    if (refill_pc) hex_bytes(stream_bytes, stream_length);
    else hex_bytes(trace.bytes, trace.length);
    if (visits) {
        fputc('"', report);
        write_visits(r);
        goto close_report;
    }
    fputc('"', report);
    if (!observe)
        fprintf(report, ",\"startup\":{\"steps\":%u,\"calls\":%u}",
                startup.steps, startup.calls);
    if (!observe && occurrence > 1)
        fprintf(report, ",\"occurrence\":%u,\"occurrences_seen\":%u", occurrence, occurrences_seen);
    if (stack_pops) fprintf(report, ",\"stack_pops\":%u", stack_pops);
    if (stack_pushes) fprintf(report, ",\"stack_pushes\":%u", stack_pushes);
    if (literal_loads) fprintf(report, ",\"literal_loads\":%u", literal_loads);
    if (word_loads) fprintf(report, ",\"word_loads\":%u", word_loads);
    if (double_loads) fprintf(report, ",\"double_loads\":%u", double_loads);
    if (word_stores) fprintf(report, ",\"word_stores\":%u", word_stores);
    fputs(",\"loads\":[", report);
    bool any = false;
    for (unsigned i = 0; i < trace.count; i++) {
        const ArmBranchStep *s = &trace.steps[i];
        for (unsigned j = 0; j < s->load_count; j++) {
            uint64_t value = s->load_values[j];
            if (s->load_size == 8) value |= (uint64_t)s->load_values[1] << 32;
            fprintf(report, "%s{\"pc\":%u,\"address\":%u,\"value\":%" PRIu64,
                    any ? "," : "", s->pc, s->address + j * s->load_size, value);
            if (observe || s->load_size > 1) fprintf(report, ",\"width\":%u", (unsigned)s->load_size);
            fputc('}', report);
            any = true;
        }
    }
    fputc(']', report);
    if (observe || word_stores || stack_pushes) {
        fputs(",\"stores\":[", report);
        any = false;
        for (unsigned i = 0; i < trace.count; i++) {
            const ArmBranchStep *s = &trace.steps[i];
            if (!s->has_store) continue;
            unsigned count = s->store_count ? s->store_count : 1;
            ArmStore store;
            unsigned width = trace.thumb && !s->store_count && tf_thumb_store(s, &store) ? store.width : 4;
            for (unsigned j = 0; j < count; j++) {
                fprintf(report, "%s{\"pc\":%u,\"address\":%u,\"width\":%u,\"value\":%u}",
                        any ? "," : "", s->pc, s->address + width*j, width, s->store_words[j]);
                any = true;
            }
        }
        fputc(']', report);
    }
    if (observe) {
        bool tls_reads = false;
        for (unsigned i = 0; i < trace.count; i++) {
            const ArmBranchStep *s = &trace.steps[i];
            if (!s->has_thread_pointer) continue;
            fputs(tls_reads ? "," : ",\"thread_pointer_reads\":[", report);
            fprintf(report, "{\"pc\":%u,\"rt\":%d,\"value\":%u}", s->pc, tf_thumb_tpidruro_dest(s), s->thread_pointer);
            tls_reads = true;
        }
        if (tls_reads) fputc(']', report);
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
close_report:
    fputs("}\n", report);
    if (fclose(report)) perror("ARM branch report");
    g_byte_array_unref(scratch);
    g_free(translated);
    if (visits) g_array_free(visits, true);
    g_free(stream_bytes);
    if (refill_insn) cs_free(refill_insn, 1);
    if (refill_decoder) cs_close(&refill_decoder);
}

static bool option_number(const char *arg, const char *prefix, uint32_t maximum, uint32_t *out) {
    if (!g_str_has_prefix(arg, prefix)) return false;
    const char *number = arg + strlen(prefix);
    char *end;
    errno = 0;
    guint64 n = g_ascii_strtoull(number, &end, 0);
    if (!g_ascii_isdigit(*number) || *end || errno || !n || n > maximum) return false;
    *out = n;
    return true;
}

static bool parse_byte_map(const char *arg, ArmByteMap *map) {
    const char prefix[] = "byte-map=";
    if (!g_str_has_prefix(arg, prefix)) return false;
    g_auto(GStrv) fields = g_strsplit(arg + sizeof(prefix) - 1, ":", 4);
    if (g_strv_length(fields) != 4 ||
        !option_number(fields[0], "", UINT32_MAX, &map->load_pc) ||
        !option_number(fields[1], "", UINT32_MAX, &map->result_pc) ||
        ((map->load_pc | map->result_pc) & 1u) || map->load_pc == map->result_pc)
        return false;
    uint32_t reg = 0;
    if (strcmp(fields[2], "0") && !option_number(fields[2], "", 14, &reg)) return false;
    if (reg == 13) return false;
    size_t chars = strlen(fields[3]), size = chars / 2;
    if (chars % 2 || size < 2 || size > G_N_ELEMENTS(map->values) || (size & (size - 1))) return false;
    for (unsigned byte = 0; byte < G_N_ELEMENTS(map->values); byte++) map->values[byte] = UINT16_MAX;
    for (unsigned i = 0; i < size; i++) {
        int hi = g_ascii_xdigit_value(fields[3][2*i]), lo = g_ascii_xdigit_value(fields[3][2*i+1]);
        if (hi < 0 || lo < 0) return false;
        unsigned byte = 16*hi + lo;
        if (map->values[byte] != UINT16_MAX) return false;
        map->values[byte] = i;
    }
    map->reg = reg;
    map->bits = __builtin_ctz((unsigned)size);
    return true;
}

int tf_arm_branch_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
    observe = argc > 0 && g_str_has_prefix(argv[0], "tf-thumb-observe=");
    const char *prefix = observe ? "tf-thumb-observe=" : "tf-arm-branch=";
    trace.thumb = observe;
    if (!info || info->system_emulation || g_strcmp0(info->target_name, "arm") ||
        (argc != 2 && !(observe ? ((argc >= 3 && argc <= 6) || argc == 9 || argc == 10) : (argc == 3 || argc == 4))) ||
        !g_str_has_prefix(argv[0], prefix) || !argv[0][strlen(prefix)] ||
        !g_str_has_prefix(argv[1], "pc=")) return -1;
    if (observe && argc == 3) {
        if (!option_number(argv[2], "steps=", ARM_OBSERVE_MAX_STEPS, &trace.observation_steps)) return -1;
    } else if (!observe && argc >= 3) {
        if (argc == 4 && !option_number(argv[3], "occurrence=", ARM_BRANCH_STEPS, &occurrence)) return -1;
        if (!strcmp(argv[2], "isa=thumb")) trace.thumb = true;
        else if (strcmp(argv[2], "isa=a32")) return -1;
    }
    if (!option_number(argv[1], "pc=", UINT32_MAX, &requested_pc) ||
        (requested_pc & (trace.thumb ? 1u : 3u))) return -1;
    if (observe && argc >= 4) {
        absolute_offsets = argc >= 6;
        if (absolute_offsets && strcmp(argv[5], "offsets=absolute")) return -1;
        until_eof = absolute_offsets && !strcmp(argv[3], "visits=eof");
        if (!option_number(argv[2], "resume=", UINT32_MAX, &resume_pc) || (resume_pc & 1u) ||
            resume_pc == requested_pc || (!until_eof && !option_number(argv[3], "visits=",
                absolute_offsets ? MAX_STREAM_VISITS : MAX_VISITS, &requested_visits)) ||
            (argc == 4 && requested_visits < 2)) return -1;
        trace.mark_window_inputs = true;
    }
    if (argc >= 5 && (!option_number(argv[4], "refill=", UINT32_MAX, &refill_pc) ||
        (refill_pc & 1u) || refill_pc == requested_pc || refill_pc == resume_pc)) return -1;
    if (argc >= 9) {
        if (!until_eof || !option_number(argv[6], "after-eof=", UINT32_MAX, &after_eof_pc) ||
            !option_number(argv[7], "stop=", UINT32_MAX, &stop_pc) ||
            !option_number(argv[8], "stops=", ARM_OBSERVE_STEPS, &stop_count) ||
            ((after_eof_pc | stop_pc) & 1u) || after_eof_pc == stop_pc) return -1;
        trace.carried = carried;
    }
    if (argc == 10 && !parse_byte_map(argv[9], &byte_map)) return -1;
    report = fopen(argv[0] + strlen(prefix), "wx");
    if (!report) { perror("ARM branch report"); return -1; }
    if (refill_pc && (cs_open(CS_ARCH_ARM, CS_MODE_THUMB, &refill_decoder) != CS_ERR_OK ||
        cs_option(refill_decoder, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK ||
        !(refill_insn = cs_malloc(refill_decoder)))) {
        if (refill_decoder) cs_close(&refill_decoder);
        fclose(report);
        return -1;
    }
    owner = getpid();
    scratch = g_byte_array_new();
    if (refill_pc) stream_bytes = g_malloc(absolute_offsets ? ARM_OBSERVE_STREAM_BYTES : ARM_BRANCH_BYTES);
    translated = g_new(Instruction, MAX_TRANSLATED);
    if (requested_visits || until_eof)
        visits = g_array_sized_new(false, true, sizeof(RegisterVisit), requested_visits);
    TfQemuPluginCallbacks callbacks = {.vcpu_init = init_cpu, .translate = translate,
        .syscall = syscall_in, .syscall_ret = syscall_out, .finish = finish};
    tf_qemu_register_callbacks(id, &callbacks);
    return 0;
}
