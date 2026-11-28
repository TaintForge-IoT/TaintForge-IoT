/* ARM linux-user pilot: follow the handoff out of a released unpacking stage.
 * No ELF headers or expected entry addresses are inputs to this observer. */
#include "arm_oep.h"
#include "qemu_plugin_compat.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { PAGE = 4096, MAX_SHADOW_PAGES = 4096 };
enum { ARM_EXIT = 1, ARM_FORK = 2, ARM_WRITE = 4, ARM_OPEN = 5, ARM_CLOSE = 6,
       ARM_EXECVE = 11, ARM_BRK = 45, ARM_READLINK = 85, ARM_MUNMAP = 91,
       ARM_FTRUNCATE = 93, ARM_CLONE = 120, ARM_MPROTECT = 125, ARM_MSYNC = 144,
       ARM_VFORK = 190, ARM_MMAP2 = 192, ARM_EXIT_GROUP = 248, ARM_MEMFD_CREATE = 385,
       ARM_EXECVEAT = 387, ARM_CLONE3 = 435, ARM_CACHEFLUSH = 0xf0002 };
enum { SHARED_MAP = 1, PRIVATE_MAP = 2, ANONYMOUS_MAP = 0x20 };

typedef struct {
    uint64_t seq;
    uint32_t writer;
    uint8_t value;
} Store;

typedef struct {
    uint64_t base, end, born, offset;
    GHashTable *pages; /* private anonymous mapping, or a shared memfd's store history */
    bool shared;
} Mapping;

typedef struct {
    uint64_t base, end, born, unmapped;
} Stage;

typedef struct {
    uint32_t pc, branch, cpsr, successor;
    bool saw_successor;
    unsigned size;
    uint64_t seq, mapping_born;
    Stage cleanup, producer;
    bool shared;
    Store bytes[4];
} Candidate;

static GArray *maps;
static GHashTable *fds;
static FILE *report;
static GByteArray *buffer;
static struct qemu_plugin_register *cpsr;
static bool found_cpsr;
static gint unsupported;
static size_t shadow_pages;
static uint64_t seq, next_pc, unmap_seq;
static uint32_t prev_pc, args[6];
static Stage released, packed_text;
static pid_t owner;
static Candidate selected;
static bool ambiguous;
static unsigned handoffs;

static void free_page(gpointer page) {
    g_free(page);
    shadow_pages--;
}

static GHashTable *new_history(void) {
    return g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, free_page);
}

static Mapping *mapping_at(uint64_t address) {
    for (guint i = 0; i < maps->len; i++) {
        Mapping *m = &g_array_index(maps, Mapping, i);
        if (m->base <= address && address < m->end)
            return m;
    }
    return NULL;
}

static uint64_t page_end(uint64_t start, uint32_t len) {
    return (start + len + PAGE - 1) & ~(uint64_t)(PAGE - 1);
}

/* Forget whole records on partial replacement: a surviving fragment cannot
 * serve as proof that the complete writer stage was retired. */
static void forget_maps(uint64_t start, uint64_t end) {
    for (guint i = maps->len; i-- > 0;) {
        Mapping *m = &g_array_index(maps, Mapping, i);
        if (start < m->end && m->base < end) {
            if (m->pages)
                g_hash_table_unref(m->pages);
            g_array_remove_index_fast(maps, i);
        }
    }
}

static Store *byte_at(Mapping *m, uint64_t addr, bool create) {
    uint64_t offset = m->offset + addr - m->base;
    if (offset / PAGE > G_MAXSIZE) {
        g_atomic_int_set(&unsupported, 1);
        return NULL;
    }
    gpointer key = GSIZE_TO_POINTER((gsize)(offset / PAGE));
    Store *page = g_hash_table_lookup(m->pages, key);
    if (!page && create) {
        if (shadow_pages == MAX_SHADOW_PAGES) {
            g_atomic_int_set(&unsupported, 1);
            return NULL;
        }
        page = g_new0(Store, PAGE);
        g_hash_table_insert(m->pages, key, page);
        shadow_pages++;
    }
    return page ? &page[offset % PAGE] : NULL;
}

static void store(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t addr, void *data) {
    if (cpu || g_atomic_int_get(&unsupported)) return;
    unsigned size = 1u << qemu_plugin_mem_size_shift(info);
    Mapping *m = mapping_at(addr);
    if ((!m || !m->pages) && (addr % PAGE) + size <= PAGE) return;
    qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
    uint64_t lo = 0, hi = 0;
    switch (value.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8: lo = value.data.u8; break;
    case QEMU_PLUGIN_MEM_VALUE_U16: lo = value.data.u16; break;
    case QEMU_PLUGIN_MEM_VALUE_U32: lo = value.data.u32; break;
    case QEMU_PLUGIN_MEM_VALUE_U64: lo = value.data.u64; break;
    case QEMU_PLUGIN_MEM_VALUE_U128: lo = value.data.u128.low; hi = value.data.u128.high; break;
    default: g_atomic_int_set(&unsupported, 1); return;
    }
    bool big = qemu_plugin_mem_is_big_endian(info);
    for (unsigned i = 0; i < size; i++) {
        if (i && ((addr + i) % PAGE == 0)) m = mapping_at(addr + i);
        if (!m || !m->pages) continue;
        Store *s = byte_at(m, addr + i, true);
        if (!s) return;
        unsigned b = big ? size - 1 - i : i;
        *s = (Store){seq, GPOINTER_TO_UINT(data), (uint8_t)((b < 8 ? lo : hi) >> (8 * (b % 8)))};
    }
}

static bool written_by(const Store *s, const Stage *stage) {
    return s && s->seq > stage->born && s->seq < stage->unmapped &&
           s->writer >= stage->base && s->writer < stage->end;
}

static void consider(uint32_t pc, unsigned size) {
    Mapping *m = mapping_at(pc);
    if (!m || !m->pages || (uint64_t)pc + size > m->end) return;
    Candidate c = {.pc = pc, .size = size, .seq = seq, .branch = prev_pc,
                   .cleanup = released, .mapping_born = m->born, .shared = m->shared};
    /* The earlier packed text can contain the decompressor while a second
     * stage owns the final handoff. Both lifetimes must end before the jump. */
    const Store *first = byte_at(m, pc, false);
    c.producer = written_by(first, &released) ? released : packed_text;
    for (unsigned i = 0; i < size; i++) {
        Store *s = byte_at(m, (uint64_t)pc + i, false);
        if (!written_by(s, &c.producer)) return;
        c.bytes[i] = *s;
    }
    if (!qemu_plugin_read_memory_vaddr(pc, buffer, size) || buffer->len != size) return;
    for (unsigned i = 0; i < size; i++)
        if (buffer->data[i] != c.bytes[i].value) return;
    if (!found_cpsr || !tf_qemu_read_register_exact(cpsr, buffer, 4)) {
        g_atomic_int_set(&unsupported, 1);
        return;
    }
    c.cpsr = (uint32_t)buffer->data[0] | (uint32_t)buffer->data[1] << 8 |
             (uint32_t)buffer->data[2] << 16 | (uint32_t)buffer->data[3] << 24;
    if (selected.size && (selected.pc != pc || selected.mapping_born != m->born ||
                          ((selected.cpsr ^ c.cpsr) & 32))) ambiguous = true;
    if (!selected.size) selected = c;
}

static void exec_insn(unsigned cpu, void *data) {
    if (cpu || g_atomic_int_get(&unsupported)) return;
    uint32_t tag = GPOINTER_TO_UINT(data), pc = tag & ~1u;
    unsigned size = (tag & 1) ? 4 : 2;
    if (++seq == 1) {
        packed_text.base = qemu_plugin_start_code();
        packed_text.end = qemu_plugin_end_code();
    }
    if (selected.size && !selected.saw_successor) {
        selected.saw_successor = true;
        selected.successor = pc;
    }
    if (unmap_seq && pc != next_pc) {
        handoffs++;
        consider(pc, size);
        unmap_seq = 0;
    }
    prev_pc = pc;
    next_pc = (uint64_t)pc + size;
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    (void)id;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        unsigned size = qemu_plugin_insn_size(insn);
        uint32_t pc = qemu_plugin_insn_vaddr(insn);
        if ((size != 2 && size != 4) || (pc & 1)) {
            g_atomic_int_set(&unsupported, 1);
            return;
        }
        qemu_plugin_register_vcpu_insn_exec_cb(insn, exec_insn, QEMU_PLUGIN_CB_R_REGS,
                                                GUINT_TO_POINTER(pc | (size == 4)));
        qemu_plugin_register_vcpu_mem_cb(insn, store, QEMU_PLUGIN_CB_NO_REGS,
                                         QEMU_PLUGIN_MEM_W, GUINT_TO_POINTER(pc));
    }
}

static void init_cpu(qemu_plugin_id_t id, unsigned cpu) {
    (void)id;
    if (cpu) {
        g_atomic_int_set(&unsupported, 1);
        return;
    }
    GArray *regs = qemu_plugin_get_registers();
    for (guint i = 0; regs && i < regs->len; i++) {
        qemu_plugin_reg_descriptor r = g_array_index(regs, qemu_plugin_reg_descriptor, i);
        if (r.name && !g_ascii_strcasecmp(r.name, "cpsr")) {
            cpsr = r.handle;
            found_cpsr = true;
            break;
        }
    }
    if (regs) g_array_free(regs, true);
}

static void syscall_in(qemu_plugin_id_t id, unsigned cpu, int64_t n, uint64_t a, uint64_t b,
                       uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    (void)id; (void)g; (void)h;
    if (cpu || g_atomic_int_get(&unsupported)) return;
    unmap_seq = 0;
    if (n == ARM_FORK || n == ARM_VFORK || n == ARM_CLONE || n == ARM_CLONE3 ||
        n == ARM_EXECVE || n == ARM_EXECVEAT) {
        g_atomic_int_set(&unsupported, 1);
        return;
    }
    args[0] = a; args[1] = b; args[2] = c;
    args[3] = d; args[4] = e; args[5] = f;
}

static void clear_history(gpointer key, gpointer value, gpointer unused) {
    (void)key; (void)unused;
    g_hash_table_remove_all(value);
}

/* An unrecognised fd may refer to a previously tracked memfd via /proc/self/fd. */
static void forget_shared_writes(void) {
    g_hash_table_foreach(fds, clear_history, NULL);
    for (guint i = 0; i < maps->len; i++) {
        Mapping *m = &g_array_index(maps, Mapping, i);
        if (m->shared) g_hash_table_remove_all(m->pages);
    }
}

static void syscall_out(qemu_plugin_id_t id, unsigned cpu, int64_t n, int64_t result) {
    (void)id;
    if (cpu || g_atomic_int_get(&unsupported)) return;
    uint32_t ret = result;
    if (ret >= (uint32_t)-4095) return;
    uint64_t start = args[0], end = page_end(start, args[1]);
    gpointer fd = GUINT_TO_POINTER(args[0]);
    GHashTable *hist;
    switch (n) {
    case ARM_MEMFD_CREATE:
        g_hash_table_replace(fds, GUINT_TO_POINTER(ret), new_history());
        break;
    case ARM_CLOSE:
        g_hash_table_remove(fds, fd);
        break;
    case ARM_WRITE: case ARM_FTRUNCATE:
        hist = g_hash_table_lookup(fds, fd);
        if (hist) g_hash_table_remove_all(hist);
        else forget_shared_writes();
        break;
    case ARM_MMAP2: {
        Mapping m = {.base = ret, .end = page_end(ret, args[1]), .born = seq};
        if (!packed_text.unmapped && m.base < packed_text.end && packed_text.base < m.end)
            packed_text = (Stage){0};
        forget_maps(m.base, m.end);
        unsigned type = args[3] & 0xf;
        if (type == PRIVATE_MAP && (args[3] & ANONYMOUS_MAP))
            m.pages = new_history();
        if (type == SHARED_MAP && !(args[3] & ANONYMOUS_MAP)) {
            hist = g_hash_table_lookup(fds, GUINT_TO_POINTER(args[4]));
            if (hist) {
                m.shared = true;
                m.offset = (uint64_t)args[5] * PAGE;
                m.pages = g_hash_table_ref(hist);
            } else if (args[2] & 2) {
                /* Writes via an untracked shared alias would escape the history. */
                g_atomic_int_set(&unsupported, 1);
            }
        }
        g_array_append_val(maps, m);
        break;
    }
    case ARM_MUNMAP: {
        Mapping *m = mapping_at(start);
        if (packed_text.end && !packed_text.unmapped && start < packed_text.end &&
            packed_text.base < end) {
            if (start <= packed_text.base && end >= packed_text.end) packed_text.unmapped = seq;
            else packed_text = (Stage){0};
        }
        if (m && m->base == start && m->end == end) {
            released = (Stage){.base = m->base, .end = m->end, .born = m->born, .unmapped = seq};
            unmap_seq = seq;
        }
        forget_maps(start, end);
        break;
    }
    case ARM_READLINK:
        if (ret) {
            uint64_t dest = args[1], stop = dest + ret;
            for (uint64_t p = dest; p < stop; p = (p & ~(uint64_t)(PAGE - 1)) + PAGE) {
                Mapping *m = mapping_at(p);
                if (m && m->pages) g_hash_table_remove_all(m->pages);
            }
        }
        break;
    case ARM_OPEN:
        g_hash_table_remove(fds, GUINT_TO_POINTER(ret));
        if (args[1] & O_TRUNC) forget_shared_writes();
        break;
    case ARM_BRK: case ARM_MPROTECT: case ARM_MSYNC:
    case ARM_CACHEFLUSH: case ARM_EXIT: case ARM_EXIT_GROUP:
        break;
    default:
        /* Unmodelled successful syscalls may replace mappings, mutate a file
         * through another fd or copy bytes from the kernel. Forget prior evidence. */
        forget_maps(0, UINT64_C(1) << 32);
        g_hash_table_remove_all(fds);
        packed_text = (Stage){0};
        break;
    }
}

static void finish(qemu_plugin_id_t id, void *data) {
    (void)id; (void)data;
    if (getpid() != owner) return;
    const char *status = g_atomic_int_get(&unsupported) ? "unsupported_profile" :
                         ambiguous ? "ambiguous" : selected.saw_successor ? "selected" : "no_candidate";
    fprintf(report, "{\"schema_version\":1,\"status\":\"%s\",\"handoffs_checked\":%u,"
                    "\"selected_oep\":", status, handoffs);
    if (strcmp(status, "selected")) {
        fputs("null", report);
    } else {
        Candidate *c = &selected;
        bool thumb = (c->cpsr & 32) != 0;
        fprintf(report, "\"0x%x\",\"runtime_pc\":\"0x%x\",\"isa\":\"%s\","
                "\"cpsr\":\"0x%x\",\"branch_pc\":\"0x%x\",\"exec_seq\":%" PRIu64
                ",\"successor_pc\":\"0x%x\",\"unmap_seq\":%" PRIu64 ",\"retired_range\":[\"0x%" PRIx64 "\",\"0x%" PRIx64
                "\"],\"writer_range\":[\"0x%" PRIx64 "\",\"0x%" PRIx64 "\"],\"writer_unmap_seq\":%" PRIu64
                ",\"backing\":\"%s\",\"entry_bytes\":[", c->pc | thumb, c->pc,
                thumb ? "thumb" : "arm", c->cpsr, c->branch, c->seq, c->successor, c->cleanup.unmapped,
                c->cleanup.base, c->cleanup.end, c->producer.base, c->producer.end,
                c->producer.unmapped, c->shared ? "shared_memfd" : "private_anonymous");
        for (unsigned i = 0; i < c->size; i++) {
            Store *s = &c->bytes[i];
            fprintf(report, "%s{\"value\":%u,\"writer_pc\":\"0x%x\",\"write_seq\":%" PRIu64 "}",
                    i ? "," : "", s->value, s->writer, s->seq);
        }
        fputc(']', report);
    }
    fputs("}\n", report);
    if (fclose(report)) perror("ARM OEP report");
    forget_maps(0, UINT64_C(1) << 32);
    g_array_free(maps, true);
    g_hash_table_unref(fds);
    g_byte_array_unref(buffer);
}

int tf_arm_oep_install(qemu_plugin_id_t id, const qemu_info_t *info, const char *output) {
    if (!info || !info->target_name || info->system_emulation || strcmp(info->target_name, "arm") ||
        !output || !*output) return -1;
    owner = getpid();
    report = fopen(output, "wxe");
    if (!report) { perror("ARM OEP report"); return -1; }
    maps = g_array_new(false, false, sizeof(Mapping));
    fds = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)g_hash_table_unref);
    buffer = g_byte_array_new();
    const TfQemuPluginCallbacks callbacks = {.vcpu_init = init_cpu, .translate = translate,
        .syscall = syscall_in, .syscall_ret = syscall_out, .finish = finish};
    tf_qemu_register_callbacks(id, &callbacks);
    return 0;
}
