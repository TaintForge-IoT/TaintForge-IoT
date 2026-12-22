/* Opt-in, single-threaded stdin provenance. No guest addresses or content
 * leave the plugin. Only labels, byte counts and channel digests are emitted. */
#include "dta_stream.h"
#include "dta_stream_internal.h"
#include "qemu_plugin_compat.h"
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <inttypes.h>

enum { INPUT = 128, OUTPUT = 4096, VECTORS = 64, MAX_INSNS = 131072,
       MAX_STEPS = 4000000, MAX_PAGES = 1024, PAGE = 256 };

typedef struct {
    uint32_t pc;
    uint8_t bytes[16], size;
    cs_insn *decoded[2];
} Instruction;

typedef struct {
    Tag byte[PAGE];
    unsigned generation[PAGE];
} Shadow;

static struct {
    State state;
    bool arm, active, psr_found, pending, reading, source;
    gint other_cpu;
    unsigned nread, nwritten, reads, writes, calls, carried, steps, unknown, skipped;
    const char *failure;
    char unsupported[48];
    struct qemu_plugin_register *psr, *gpr[16];
    unsigned gpr_mask;
    unsigned it;
    GByteArray *scratch;
    GHashTable *pages;
    GPtrArray *code;
    csh cs[2];
    const cs_insn *last;
    FILE *fd;
    GChecksum *in_hash, *out_hash;
    Tag outputs[OUTPUT];
    GChecksum *trace; /* v2 only, independent of the selected input window */
    unsigned window, branches, tagged_branches, selects, tagged_selects, accesses;
    Tag branch_mask, select_mask;
    struct {uint32_t addr, size;} vec[VECTORS];
    unsigned count, capacity;
    uint8_t buffer[OUTPUT];
} stream;

static void fail(const char *error) {
    if (!stream.failure) stream.failure = error;
}

Tag tf_stream_load(uint32_t addr) {
    Shadow *m = g_hash_table_lookup(stream.pages, GUINT_TO_POINTER(addr / PAGE));
    if (!m) return 0;
    unsigned i = addr % PAGE;
    if (m->byte[i] && m->generation[i] < stream.calls) ++stream.carried;
    return m->byte[i];
}

void tf_stream_store(uint32_t addr, Tag value) {
    gpointer key = GUINT_TO_POINTER(addr / PAGE);
    Shadow *m = g_hash_table_lookup(stream.pages, key);
    if (!m) {
        if (!value) return;
        if (g_hash_table_size(stream.pages) >= MAX_PAGES) { fail("shadow_limit"); return; }
        m = g_new0(Shadow, 1);
        g_hash_table_insert(stream.pages, key, m);
    }
    m->byte[addr % PAGE] = value;
    m->generation[addr % PAGE] = stream.calls;
}

static void retire(void) {
    const cs_insn *ins = stream.last;
    stream.last = NULL;
    if (!ins || stream.failure) return;
    if (!(stream.arm ? tf_stream_arm(&stream.state, ins) : tf_stream_x86(&stream.state, ins))) {
        if (!stream.unknown) {
            unsigned i = 0;
            for (; ins->mnemonic[i] && i + 1 < sizeof(stream.unsupported); ++i) {
                char c = ins->mnemonic[i];
                stream.unsupported[i] = g_ascii_isalnum(c) ? c : '_';
            }
            stream.unsupported[i] = 0;
        }
        stream.unknown++;
    }
    if (stream.arm ? (ins->id == ARM_INS_BL || ins->id == ARM_INS_BLX) : ins->id == X86_INS_CALL)
        ++stream.calls;
}

static bool passes(unsigned cc, uint32_t flags) {
    bool n = flags >> 31, z = (flags >> 30) & 1, c = (flags >> 29) & 1, v = (flags >> 28) & 1;
    const bool test[] = {z, c, n, v, c && !z, n == v, n == v && !z, true};
    return cc >= 14 || (test[cc >> 1] != (bool)(cc & 1));
}

/* Conditions are measured at use. They do not become output labels. */
static void condition(bool branch, Tag mask) {
    if (branch) {
        ++stream.branches;
        stream.tagged_branches += mask != 0;
        stream.branch_mask |= mask;
    } else {
        ++stream.selects;
        stream.tagged_selects += mask != 0;
        stream.select_mask |= mask;
    }
}

static void record_condition(const cs_insn *ins, bool thumb, bool predicated) {
    if (!stream.arm) {
        tf_stream_x86_condition(&stream.state, ins, condition);
        return;
    }
    const cs_arm *a = &ins->detail->arm;
    if (ins->id == ARM_INS_CBZ || ins->id == ARM_INS_CBNZ) {
        if (!a->op_count || a->operands[0].type != ARM_OP_REG ||
            a->operands[0].reg < ARM_REG_R0 || a->operands[0].reg > ARM_REG_R7) {
            fail("condition_register");
            return;
        }
        Tag *r = stream.state.reg[a->operands[0].reg - ARM_REG_R0];
        condition(true, r[0] | r[1] | r[2] | r[3]);
    } else if (predicated || (thumb && ins->id == ARM_INS_B &&
                              a->cc > ARM_CC_INVALID && a->cc < ARM_CC_AL)) {
        bool branch = ins->id == ARM_INS_B || ins->id == ARM_INS_BL ||
                      ins->id == ARM_INS_BX || ins->id == ARM_INS_BLX;
        condition(branch, stream.state.flags);
    }
}

/* Fixed fields, no host pointers, padding or source labels. */
static void trace_record(uint8_t kind, uint32_t address, uint32_t detail) {
    uint32_t words[] = {GUINT32_TO_LE(address), GUINT32_TO_LE(detail)};
    g_checksum_update(stream.trace, &kind, 1);
    g_checksum_update(stream.trace, (const guchar *)words, sizeof(words));
}

/* The execution callback runs before the instruction. A failed sample must
 * never be treated as a concrete zero or reused from an earlier step. */
bool tf_stream_sample(unsigned n) {
    State *s = &stream.state;
    if (n >= G_N_ELEMENTS(stream.gpr) || !(stream.gpr_mask & (1u << n))) return false;
    if (!(s->known & (1u << n))) {
        if (!tf_qemu_read_register_exact(stream.gpr[n],stream.scratch,4)) return false;
        uint32_t raw;
        memcpy(&raw,stream.scratch->data,sizeof(raw));
        s->concrete[n] = GUINT32_FROM_LE(raw);
        s->known |= 1u << n;
    }
    return true;
}

static void execute(unsigned cpu, void *userdata) {
    if (cpu || !stream.active || stream.failure) return;
    retire();
    if (stream.failure) return;
    if (++stream.steps > MAX_STEPS) { fail("step_limit"); return; }
    Instruction *i = userdata;
    stream.state.nmem = 0;
    stream.accesses = 0;
    bool thumb = false, predicated = false, taken = true;
    uint32_t flags = 0;
    if (stream.arm) {
        if (!stream.psr_found || !tf_qemu_read_register_exact(stream.psr, stream.scratch, 4)) {
            fail("processor_state"); return;
        }
        flags = GUINT32_FROM_LE(*(uint32_t *)stream.scratch->data);
        thumb = (flags & 32) != 0;
        if (thumb && stream.it) {
            unsigned cc = stream.it >> 4;
            stream.it = (stream.it & 7) ? ((stream.it & 0xe0) | ((stream.it << 1) & 31)) : 0;
            predicated = true;
            taken = passes(cc, flags);
        }
        if (!thumb) {
            stream.it = 0;
            if (i->size != 4) { fail("arm_mode"); return; }
            predicated = (i->bytes[3] >> 4) < 14;
            taken = passes(i->bytes[3] >> 4, flags);
        }
    }
    if (stream.trace) {
        trace_record('I', i->pc, i->size | (thumb << 8) | (taken << 9));
        g_checksum_update(stream.trace, i->bytes, i->size);
    } else if (!taken && !stream.state.select) {
        ++stream.skipped;
        return;
    }
    if (!i->decoded[thumb] &&
        (!cs_disasm(stream.cs[thumb], i->bytes, i->size, i->pc, 1, &i->decoded[thumb]) ||
         i->decoded[thumb]->size != i->size)) {
        fail("decode"); return;
    }
    if (stream.trace) record_condition(i->decoded[thumb], thumb, predicated);
    stream.state.known = 0;
    if (stream.arm) tf_stream_arm_prepare(&stream.state, i->decoded[thumb], taken);
    else tf_stream_x86_prepare(&stream.state, i->decoded[thumb]);
    if (!taken) { ++stream.skipped; return; }
    stream.last = i->decoded[thumb];
    if (thumb && stream.last->id == ARM_INS_IT) stream.it = i->bytes[0];
    if (stream.arm) {
        unsigned n = tf_stream_count_register(stream.last);
        stream.state.shift_known = n < 15 && tf_stream_sample(n);
        if (stream.state.shift_known) stream.state.shift_count = stream.state.concrete[n] & 255;
        if (stream.trace && n < 15)
            trace_record('K', n, stream.state.shift_known ? stream.state.shift_count : 256u);
    }
}

static void memory_event(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t addr, void *userdata) {
    (void)userdata;
    if (cpu || !stream.active || stream.failure) return;
    State *s = &stream.state;
    unsigned shift = qemu_plugin_mem_size_shift(info);
    /* QEMU may report an entire REP as one instruction. Drain complete
     * iterations in order, preserving overlapping memory copies. */
    if (stream.trace && !stream.arm && stream.last && s->nmem == G_N_ELEMENTS(s->mem)) {
        const cs_x86 *x = &stream.last->detail->x86;
        unsigned op = x->opcode[0];
        if (x->prefix[0] == X86_PREFIX_REP &&
            (op == 0xa4 || op == 0xa5 || op == 0xaa || op == 0xab || op == 0xac || op == 0xad)) {
            if (!tf_stream_x86(s, stream.last)) { fail("rep_access"); return; }
            s->nmem = 0;
        }
    }
    if (!stream.last || ++stream.accesses > 2 * OUTPUT ||
        s->nmem >= G_N_ELEMENTS(s->mem) || shift > 6 ||
        addr > UINT32_MAX - ((UINT64_C(1) << shift) - 1)) {
        fail("memory_event"); return;
    }
    if (stream.trace) trace_record(qemu_plugin_mem_is_store(info) ? 'W' : 'R', addr, 1u << shift);
    s->mem[s->nmem++] = (Access){(uint32_t)addr, 1u << shift, qemu_plugin_mem_is_store(info)};
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    (void)id;
    if (g_atomic_int_get(&stream.other_cpu)) return;
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t j = 0; j < n && !stream.failure; ++j) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, j);
        if (stream.code->len >= MAX_INSNS) { fail("translation_limit"); return; }
        size_t length = qemu_plugin_insn_size(insn);
        if (!length || length > 16) { fail("instruction_size"); return; }
        Instruction *i = g_new0(Instruction, 1);
        g_ptr_array_add(stream.code, i);
        i->pc = qemu_plugin_insn_vaddr(insn);
        i->size = length;
        if (qemu_plugin_insn_data(insn, i->bytes, length) != length) { fail("instruction_bytes"); return; }
        qemu_plugin_register_vcpu_insn_exec_cb(insn, execute,
            QEMU_PLUGIN_CB_R_REGS, i);
        qemu_plugin_register_vcpu_mem_cb(insn, memory_event, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, NULL);
    }
}

static void init(qemu_plugin_id_t id, unsigned cpu) {
    (void)id;
    if (cpu) { g_atomic_int_set(&stream.other_cpu, 1); return; }
    GArray *list = qemu_plugin_get_registers();
    if (!list) { fail("processor_state"); return; }
    for (unsigned j = 0; j < list->len; ++j) {
        qemu_plugin_reg_descriptor r = g_array_index(list, qemu_plugin_reg_descriptor, j);
        if (!stream.arm) {
            /* Keep this order in sync with the x86 slots in dta_stream_x86.c. */
            static const char *names[] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi"};
            for (unsigned k=0; k<G_N_ELEMENTS(names); ++k) {
                if (g_ascii_strcasecmp(r.name,names[k])) continue;
                stream.gpr[k] = r.handle;
                stream.gpr_mask |= 1u << k;
            }
            continue;
        }
        if (!g_ascii_strcasecmp(r.name,"cpsr")) { stream.psr = r.handle; stream.psr_found = true; }
        static const char *names[] = {"r0","r1","r2","r3","r4","r5","r6","r7",
                                      "r8","r9","r10","r11","r12","r13","r14"};
        for (unsigned k=0; k<G_N_ELEMENTS(names); ++k) {
            if (!g_ascii_strcasecmp(r.name,names[k]) || (k==12 && !g_ascii_strcasecmp(r.name,"ip")) ||
                (k==13 && !g_ascii_strcasecmp(r.name,"sp")) || (k==14 && !g_ascii_strcasecmp(r.name,"lr"))) {
                stream.gpr[k] = r.handle;
                stream.gpr_mask |= 1u << k;
            }
        }
    }
    g_array_free(list, true);
}

static bool copy_bytes(uint64_t addr, void *dst, unsigned n) {
    if (!n) return true;
    if (addr > UINT32_MAX - (n - 1)) return false;
    g_byte_array_set_size(stream.scratch, 0);
    if (!qemu_plugin_read_memory_vaddr(addr, stream.scratch, n) || stream.scratch->len != n) return false;
    memcpy(dst,stream.scratch->data,n);
    return true;
}

/* A byte table can change between loads. Inspect this snapshot only and do
 * not count the shadow check as a load performed by the guest. */
bool tf_stream_uniform_sign(uint32_t base, unsigned count) {
    uint8_t bytes[256];
    if (!count || count > sizeof(bytes) || !copy_bytes(base,bytes,count)) return false;
    for (unsigned j = 0; j < count; ++j) {
        if ((bytes[j] ^ bytes[0]) & 0x80) return false;
        uint32_t addr = base + j;
        Shadow *m = g_hash_table_lookup(stream.pages, GUINT_TO_POINTER(addr / PAGE));
        if (m && m->byte[addr % PAGE]) return false;
    }
    return true;
}

/* The labels belong to the initial input and output streams, not to the
 * current holders of fd 0 and 1. All aliases share nread and nwritten.
 * A successful duplication outside the bounded table invalidates the run
 * if it would make a stream alias unobservable. */
enum { CHANNEL_NONE, CHANNEL_IN, CHANNEL_OUT };
static uint8_t channels[4096] = { [0] = CHANNEL_IN, [1] = CHANNEL_OUT };
static struct {
    int64_t number;
    uint32_t fd, argument, flags;
} fdop;

static unsigned channel_of(uint32_t fd) {
    return fd < G_N_ELEMENTS(channels) ? channels[fd] : CHANNEL_NONE;
}

static bool changes_fd(int64_t num, uint32_t cmd) {
    /* Target syscall numbers, not host SYS_* values. */
    return num == 6 || num == 41 || num == 63 || num == 436 ||
           num == (stream.arm ? 358 : 330) ||
           ((num == 55 || num == 221) && (cmd == 0 || cmd == 1030));
}

static void finish_fd(int64_t num, int64_t ret) {
    if (fdop.number != num) { fail("fd_sequence"); return; }
    fdop.number = 0;
    unsigned from = channel_of(fdop.fd);
    if (ret < 0) {
        /* Linux can release the descriptor even when close reports an I/O
         * error. Never attribute subsequent reuse to an uncertain stream. */
        if (num == 6 && from) fail("fd_close");
        return;
    }
    if (num == 6) {
        if (from) channels[fdop.fd] = CHANNEL_NONE;
    } else if (num == 436) {
        /* CLOSE_RANGE_CLOEXEC marks descriptors without closing them. */
        if (!(fdop.flags & 4u)) {
            for (uint32_t j = fdop.fd; j < G_N_ELEMENTS(channels) && j <= fdop.argument; ++j)
                channels[j] = CHANNEL_NONE;
        }
    } else {
        /* dup2 and dup3 can also overwrite a tracked fd with an unrelated
         * descriptor. Update only on success, including the dup2(x,x) case. */
        if (ret < (int64_t)G_N_ELEMENTS(channels)) channels[ret] = from;
        else if (from) fail("fd_limit");
    }
}

/* Linux i386 and ARM EABI share the four syscall numbers and 32-bit iovecs.
 * Commit only the successful prefix, including a partial final vector. */
static void enter_io(qemu_plugin_id_t id, unsigned cpu, int64_t num, uint64_t fd, uint64_t ptr,
                     uint64_t size, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    (void)id; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    if (cpu || stream.failure) return;
    retire();
    if (stream.pending) { fail("nested_io"); return; }
    if (changes_fd(num, (uint32_t)ptr)) {
        stream.pending = true;
        fdop.number = num;
        fdop.fd = (uint32_t)fd;
        fdop.argument = (uint32_t)ptr;
        fdop.flags = (uint32_t)size;
        return;
    }
    unsigned channel = channel_of((uint32_t)fd);
    bool reading = num == 3 || num == 145;
    if (!reading && !((num == 4 || num == 146) && channel == CHANNEL_OUT)) return;
    if (reading && channel != CHANNEL_IN && !stream.active) return;
    stream.pending = true;
    stream.reading = reading;
    stream.source = reading && channel == CHANNEL_IN;
    stream.capacity = 0;
    bool vector = num == 145 || num == 146;
    if ((vector && size > VECTORS) || size > UINT32_MAX || ptr > UINT32_MAX) { fail("io_range"); return; }
    stream.count = vector ? (unsigned)size : 1;
    for (unsigned i = 0; i < stream.count; ++i) {
        uint32_t base = ptr, len = size;
        if (vector) {
            uint32_t v[2];
            if (!copy_bytes(ptr + 8*i,v,8)) { fail("iovec"); return; }
            base = GUINT32_FROM_LE(v[0]); len = GUINT32_FROM_LE(v[1]);
        }
        if (len > UINT32_MAX - stream.capacity || (len && base > UINT32_MAX - (len-1))) {
            fail("io_range"); return;
        }
        stream.vec[i].addr = base;
        stream.vec[i].size = len;
        if (!reading) {
            if (len > OUTPUT-stream.nwritten-stream.capacity) { fail("output_limit"); return; }
            if (!copy_bytes(base,stream.buffer + stream.capacity,len)) { fail("write_memory"); return; }
        }
        stream.capacity += len;
    }
}

static void leave_io(qemu_plugin_id_t id, unsigned cpu, int64_t num, int64_t ret) {
    (void)id;
    if (cpu || stream.failure || !stream.pending) return;
    stream.pending = false;
    if (fdop.number) {
        finish_fd(num, ret);
        return;
    }
    if (stream.trace) {
        trace_record(stream.source ? 'S' : stream.reading ? 'F' : 'O', num, ret);
        for (unsigned i = 0; i < stream.count; ++i)
            trace_record('V', stream.vec[i].addr, stream.vec[i].size);
    }
    if (ret <= 0) return;
    if (ret > stream.capacity || ret > OUTPUT ||
        (stream.source && ret > (stream.trace ? OUTPUT : INPUT)-stream.nread)) { fail("input_limit"); return; }
    unsigned offset = 0;
    for (unsigned i=0; i<stream.count && offset < (unsigned)ret; ++i) {
        uint32_t base = stream.vec[i].addr;
        unsigned n = MIN(stream.vec[i].size,(unsigned)ret-offset);
        if (stream.source && !copy_bytes(base,stream.buffer+offset,n)) { fail("read_memory"); return; }
        for (unsigned j=0; j<n; ++j) {
            if (stream.reading) {
                unsigned bit = stream.nread + offset + j - stream.window;
                tf_stream_store(base+j, stream.source && bit < INPUT ? (Tag)1 << bit : 0);
            } else stream.outputs[stream.nwritten+offset+j] = tf_stream_load(base+j);
        }
        offset += n;
    }
    if (stream.source) {
        g_checksum_update(stream.in_hash, stream.buffer, offset);
        stream.nread += offset;
        ++stream.reads;
        stream.active = true;
    } else if (!stream.reading) {
        g_checksum_update(stream.out_hash, stream.buffer, offset);
        stream.nwritten += offset;
        ++stream.writes;
    }
}

static void free_instruction(gpointer p) {
    Instruction *i=p;
    for (unsigned j=0; j<2; ++j) if (i->decoded[j]) cs_free(i->decoded[j],1);
    g_free(i);
}

static void finish(qemu_plugin_id_t id, void *unused) {
    (void)id; (void)unused;
    retire();
    if (g_atomic_int_get(&stream.other_cpu)) fail("multiple_cpus");
    if (stream.pending) fail("incomplete_io");
    const char *status = stream.failure ? stream.failure : stream.unknown ? "partial" : "observed";
    fprintf(stream.fd,"{\"version\":%d,\"arch\":\"%s\",\"policy\":\"%s\",\"status\":\"%s\","
            "\"stdin\":\"%s\",\"stdout\":\"%s\",\"consumed\":%u,\"produced\":%u,"
            "\"reads\":%u,\"writes\":%u,\"calls\":%u,\"across_calls\":%u,\"steps\":%u,"
            "\"unsupported\":%u,\"first\":\"%s\",\"skipped\":%u,\"labels\":[",
            stream.trace ? 2 : 1, stream.arm?"arm":"i386",stream.state.select?"select":
            stream.state.address?"address":"data",status,
            g_checksum_get_string(stream.in_hash),g_checksum_get_string(stream.out_hash),
            stream.nread,stream.nwritten,stream.reads,stream.writes,stream.calls,stream.carried,
            stream.steps,stream.unknown,stream.unsupported,stream.skipped);
    if (!stream.failure && !stream.unknown)
        for (unsigned i=0; i<stream.nwritten; ++i)
            fprintf(stream.fd,"%s\"%016" PRIx64 "%016" PRIx64 "\"",i?",":"",
                    (uint64_t)(stream.outputs[i] >> 64), (uint64_t)stream.outputs[i]);
    fputc(']', stream.fd);
    if (stream.trace) {
        fprintf(stream.fd, ",\"window\":%u,\"fingerprint\":\"%s\","
                "\"branches\":%u,\"tagged_branches\":%u,\"branch_mask\":\"%016" PRIx64 "%016" PRIx64 "\","
                "\"selects\":%u,\"tagged_selects\":%u,\"select_mask\":\"%016" PRIx64 "%016" PRIx64 "\"",
                stream.window, g_checksum_get_string(stream.trace),
                stream.branches, stream.tagged_branches,
                (uint64_t)(stream.branch_mask >> 64), (uint64_t)stream.branch_mask,
                stream.selects, stream.tagged_selects,
                (uint64_t)(stream.select_mask >> 64), (uint64_t)stream.select_mask);
        g_checksum_free(stream.trace);
    }
    fputs("}\n",stream.fd);
    fclose(stream.fd);
    g_byte_array_free(stream.scratch,true);
    g_checksum_free(stream.in_hash);
    g_checksum_free(stream.out_hash);
    g_hash_table_destroy(stream.pages);
    g_ptr_array_free(stream.code,true);
    for (unsigned i=0; i<2; ++i) if (stream.cs[i]) cs_close(&stream.cs[i]);
}

int tf_stream_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
    const char *prefix = "tf-stream-fd=";
    if ((argc != 2 && argc != 3) || !info || info->system_emulation || !info->target_name ||
        !g_str_has_prefix(argv[0],prefix) || (strcmp(argv[1],"tf-stream=data") && strcmp(argv[1],"tf-stream=address")
         && strcmp(argv[1],"tf-stream=select")))
        return -1;
    stream.arm = !strcmp(info->target_name,"arm");
    if (!stream.arm && strcmp(info->target_name,"i386")) return -1;
    const char *arg = argv[0]+strlen(prefix);
    if (!g_ascii_isdigit(*arg)) return -1;
    char *end;
    uint64_t fd = g_ascii_strtoull(arg,&end,10);
    struct stat st;
    if (*end || fd < 3 || fd > 1023 || fstat((int)fd,&st) || !S_ISREG(st.st_mode) ||
        st.st_size != 0 || (fcntl((int)fd,F_GETFL)&O_ACCMODE) == O_RDONLY) return -1;
    if (argc == 3) {
        const char *opt = "tf-window=";
        if (!g_str_has_prefix(argv[2], opt)) return -1;
        const char *number = argv[2] + strlen(opt);
        if (!g_ascii_isdigit(*number)) return -1;
        uint64_t window = g_ascii_strtoull(number, &end, 10);
        if (*end || window >= OUTPUT || window % INPUT) return -1;
        stream.window = window;
    }
    stream.fd = fdopen((int)fd,"w");
    if (!stream.fd) return -1;
    stream.state.select = !strcmp(argv[1],"tf-stream=select");
    stream.state.address = !strcmp(argv[1],"tf-stream=address");
    for (unsigned j=0; j<=(unsigned)stream.arm; ++j) {
        if (cs_open(stream.arm?CS_ARCH_ARM:CS_ARCH_X86, stream.arm?(j?CS_MODE_THUMB:CS_MODE_ARM):CS_MODE_32,
                    &stream.cs[j]) != CS_ERR_OK ||
            cs_option(stream.cs[j],CS_OPT_DETAIL,CS_OPT_ON) != CS_ERR_OK) return -1;
    }
    stream.scratch = g_byte_array_new();
    if (argc == 3) stream.trace = g_checksum_new(G_CHECKSUM_SHA256);
    stream.in_hash = g_checksum_new(G_CHECKSUM_SHA256);
    stream.out_hash = g_checksum_new(G_CHECKSUM_SHA256);
    stream.pages = g_hash_table_new_full(g_direct_hash,g_direct_equal,NULL,g_free);
    stream.code = g_ptr_array_new_with_free_func(free_instruction);
    TfQemuPluginCallbacks callbacks = {.vcpu_init=init,.translate=translate,.syscall=enter_io,
                                       .syscall_ret=leave_io,.finish=finish};
    tf_qemu_register_callbacks(id,&callbacks);
    return 0;
}
