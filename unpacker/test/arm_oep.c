/* ARM linux-user: observe a released writer stage or a rewrite of mapped text. */
#include "arm_oep.h"
#include "elf_image.h"
#include "qemu_plugin_compat.h"
#include "process_event.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "arm_inplace.h"

enum { PAGE = 4096, MAX_SHADOW_PAGES = 4096 };
enum { MAX_IMAGE_BYTES = 64 * 1024 * 1024 };
enum { ARM_EXIT = 1, ARM_FORK = 2, ARM_WRITE = 4, ARM_OPEN = 5, ARM_CLOSE = 6,
       ARM_EXECVE = 11, ARM_BRK = 45, ARM_READLINK = 85, ARM_MUNMAP = 91,
       ARM_FTRUNCATE = 93, ARM_CLONE = 120, ARM_MPROTECT = 125, ARM_MSYNC = 144,
       ARM_VFORK = 190, ARM_MMAP2 = 192, ARM_EXIT_GROUP = 248, ARM_MEMFD_CREATE = 385,
       ARM_EXECVEAT = 387, ARM_CLONE3 = 435, ARM_CACHEFLUSH = 0xf0002 };
enum { ARM_ENOSYS = 38 };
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
    bool shared_mapping;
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
    TfArmRange rewritten;
    uint32_t changed;
    uint8_t before[4];
    bool sectionless;
    unsigned successor_size;
    TfArmRange changed_range;
    char rewritten_sha256[65];
} Candidate;

static GArray *maps;
static GHashTable *fds;
static FILE *report;
static GByteArray *buffer;
static struct qemu_plugin_register *cpsr;
static bool found_cpsr;
/* Only vCPU 0 mutates the candidate and its private image. Arm the boundary
 * before clone enters QEMU: a new vCPU can execute before the caller returns. */
enum { TRACKING, THREAD_PENDING, THREADED, UNSUPPORTED };
static gint phase;
/* A clone3 call with no return yet cannot be treated as an ENOSYS probe. */
static gint pending_clone3;
static size_t shadow_pages;
static uint64_t seq, next_pc, unmap_seq;
static uint32_t prev_pc, args[6];
static Stage released, packed_text;
static pid_t owner;
static pid_t root_pid, child_pid;
static int fork_channel = -1;
static uint64_t fork_seq;
static int64_t fork_syscall;
static char *report_path;
static Candidate selected;
static gint64 started_us, observed_us, captured_us;
static bool ambiguous;
static unsigned handoffs;
static char *image_path;
static uint64_t image_budget = MAX_IMAGE_BYTES;
static const char *image_status;
static uint8_t *image_bytes;
static size_t image_size, image_loads, image_bss;

static void free_page(gpointer page) {
    g_free(page);
    shadow_pages--;
}

static GHashTable *new_history(void) {
    return g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, free_page);
}

static TfArmInplace inplace;
static Mapping text_history;
static uint8_t *initial_text;
static TfArmRange text_writes;

static void discard_inplace(void) {
    g_clear_pointer(&text_history.pages, g_hash_table_unref);
    g_clear_pointer(&initial_text, g_free);
    text_writes = (TfArmRange){0};
    g_clear_pointer(&inplace.code_sections, g_array_unref);
}

static void init_inplace(uint32_t pc, unsigned width) {
    g_autofree char *path = (char *)qemu_plugin_path_to_binary();
    if (!tf_arm_inplace_read(path, pc, width, &inplace)) return;
    size_t size = inplace.text.end - inplace.text.start;
    if (!qemu_plugin_read_memory_vaddr(inplace.header_load.start, buffer, inplace.header_size) ||
        buffer->len != inplace.header_size || memcmp(buffer->data, inplace.packed_header, inplace.header_size) ||
        size > (uint64_t)MAX_SHADOW_PAGES * PAGE || !(initial_text = g_try_malloc(size))) {
        discard_inplace();
        return;
    }
    for (size_t pos = 0; pos < size;) {
        size_t take = MIN(PAGE, size - pos);
        if (!qemu_plugin_read_memory_vaddr(inplace.text.start + pos, buffer, take) || buffer->len != take) {
            discard_inplace();
            return;
        }
        memcpy(initial_text + pos, buffer->data, take);
        pos += take;
    }
    text_history = (Mapping){.base = inplace.text.start, .end = inplace.text.end, .pages = new_history()};
}

static void invalidate_inplace(uint64_t start, uint64_t end) {
    if (!text_history.pages) return;
    for (size_t i = 0; i < inplace.layout.load_count; i++) {
        const TfElfLoad *load = &inplace.layout.loads[i];
        if (start < load->address + load->memory_size && load->address < end) {
            discard_inplace();
            return;
        }
    }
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
    invalidate_inplace(start, end);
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
        g_atomic_int_set(&phase, UNSUPPORTED);
        return NULL;
    }
    gpointer key = GSIZE_TO_POINTER((gsize)(offset / PAGE));
    Store *page = g_hash_table_lookup(m->pages, key);
    if (!page && create) {
        if (shadow_pages == MAX_SHADOW_PAGES) {
            g_atomic_int_set(&phase, UNSUPPORTED);
            return NULL;
        }
        page = g_new0(Store, PAGE);
        g_hash_table_insert(m->pages, key, page);
        shadow_pages++;
    }
    return page ? &page[offset % PAGE] : NULL;
}

static Mapping *store_mapping(uint64_t addr) {
    if (text_history.pages && text_history.base <= addr && addr < text_history.end)
        return &text_history;
    return mapping_at(addr);
}

static void store(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t addr, void *data) {
    if (cpu || g_atomic_int_get(&phase) != TRACKING) return;
    unsigned size = 1u << qemu_plugin_mem_size_shift(info);
    Mapping *m = store_mapping(addr);
    if ((!m || !m->pages) && (addr % PAGE) + size <= PAGE) return;
    qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
    uint64_t lo = 0, hi = 0;
    switch (value.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8: lo = value.data.u8; break;
    case QEMU_PLUGIN_MEM_VALUE_U16: lo = value.data.u16; break;
    case QEMU_PLUGIN_MEM_VALUE_U32: lo = value.data.u32; break;
    case QEMU_PLUGIN_MEM_VALUE_U64: lo = value.data.u64; break;
    case QEMU_PLUGIN_MEM_VALUE_U128: lo = value.data.u128.low; hi = value.data.u128.high; break;
    default: g_atomic_int_set(&phase, UNSUPPORTED); return;
    }
    bool big = qemu_plugin_mem_is_big_endian(info);
    for (unsigned i = 0; i < size; i++) {
        if (i && ((addr + i) % PAGE == 0 || (m && addr + i == m->end)))
            m = store_mapping(addr + i);
        if (!m || !m->pages) continue;
        Store *s = byte_at(m, addr + i, true);
        if (!s) return;
        if (m == &text_history && inplace.sectionless) {
            uint64_t address = addr + i;
            if (!text_writes.end || address < text_writes.start) text_writes.start = address;
            text_writes.end = MAX(text_writes.end, address + 1);
        }
        unsigned b = big ? size - 1 - i : i;
        *s = (Store){seq, GPOINTER_TO_UINT(data), (uint8_t)((b < 8 ? lo : hi) >> (8 * (b % 8)))};
    }
}

static bool written_by(const Store *s, const Stage *stage) {
    return s && s->seq > stage->born && s->seq < stage->unmapped &&
           s->writer >= stage->base && s->writer < stage->end;
}

/* Called before executing the first candidate instruction. Keep a private
 * copy until the successor and uniqueness checks in finish() are settled. */
static const char *capture_image(const Candidate *candidate) {
    TfElfImage layout, match;
    uint8_t header_page[PAGE];
    bool found = false;
    uint32_t entry = candidate->pc | ((candidate->cpsr & 32) != 0);
    if (candidate->rewritten.end) {
        /* When section headers are absent, rebuilt_header still holds the
         * packed program headers. Capture their live bytes at the handoff. */
        size_t take = MIN(PAGE, inplace.header_load.end - inplace.header_load.start);
        if (!tf_elf_arm_payload(inplace.rebuilt_header, inplace.header_load.start, entry, candidate->size, &layout) ||
            !qemu_plugin_read_memory_vaddr(inplace.header_load.start, buffer, take) || buffer->len != take ||
            memcmp(buffer->data, inplace.packed_header, inplace.header_size)) return "inplace_header_changed";
        memcpy(header_page, buffer->data, buffer->len);
        found = true;
    }
    for (guint i = 0; !candidate->rewritten.end && i < maps->len; i++) {
        Mapping *m = &g_array_index(maps, Mapping, i);
        if (!qemu_plugin_read_memory_vaddr(m->base, buffer, PAGE) || buffer->len != PAGE ||
            !tf_elf_arm_payload(buffer->data, m->base, entry, candidate->size, &match))
            continue;
        if (found) return "ambiguous_header";
        layout = match;
        memcpy(header_page, buffer->data, PAGE);
        found = true;
    }
    if (!found) return "no_mapped_header";

    size_t length = 0, memory = 0;
    for (size_t i = 0; i < layout.load_count; i++) {
        const TfElfLoad *load = &layout.loads[i];
        uint64_t end = load->file_offset + load->file_size;
        if (load->memory_size > image_budget - memory ||
            (load->file_size && end > image_budget)) return "image_budget";
        memory += load->memory_size;
        if (load->file_size && end > length) length = end;
    }
    uint8_t *bytes = g_try_malloc0(length);
    if (!bytes) return "allocation_failed";
    const char *error = NULL;
    size_t entry_offset = 0;
    static const uint8_t zeros[PAGE];
    for (size_t i = 0; i < layout.load_count && !error; i++) {
        const TfElfLoad *load = &layout.loads[i];
        if (candidate->pc >= load->address && candidate->pc < load->address + load->file_size)
            entry_offset = load->file_offset + candidate->pc - load->address;
        for (size_t pos = 0; pos < load->memory_size;) {
            uint64_t addr = load->address + pos;
            size_t take = MIN(PAGE, load->memory_size - pos);
            if (!candidate->rewritten.end) {
                Mapping *m = mapping_at(addr);
                take = m ? MIN(m->end - addr, take) : 0;
            }
            if (!take || !qemu_plugin_read_memory_vaddr(addr, buffer, take) || buffer->len != take) {
                error = "unreadable_load";
                break;
            }
            size_t file = pos < load->file_size ? MIN(take, load->file_size - pos) : 0;
            if (file) memcpy(bytes + load->file_offset + pos, buffer->data, file);
            if (memcmp(buffer->data + file, zeros, take - file)) {
                error = "nonzero_bss";
                break;
            }
            pos += take;
        }
        if (!error && !load->file_offset && load->file_size &&
            memcmp(bytes, header_page, MIN(PAGE, load->file_size)))
            error = "header_page_changed";
    }
    if (!error) {
        if (candidate->rewritten.end) memcpy(bytes, inplace.rebuilt_header, inplace.header_size);
        uint32_t encoded = GUINT32_TO_LE(entry);
        memcpy(bytes + offsetof(Elf32_Ehdr, e_entry), &encoded, sizeof(encoded));
        /* Section tables outside the load image have no guest bytes. */
        memset(bytes + offsetof(Elf32_Ehdr, e_shoff), 0, sizeof(Elf32_Off));
        memset(bytes + offsetof(Elf32_Ehdr, e_shentsize), 0, 3 * sizeof(Elf32_Half));
        for (unsigned i = 0; i < candidate->size; i++)
            if (bytes[entry_offset + i] != candidate->bytes[i].value) error = "entry_bytes_changed";
    }
    if (error) {
        g_free(bytes);
        return error;
    }
    image_bytes = bytes;
    image_size = length;
    image_bss = memory - layout.file_bytes;
    image_loads = layout.load_count;
    return "captured";
}

static const char *publish_image(void) {
    char *temp = g_strconcat(image_path, ".XXXXXX", NULL);
    int fd = g_mkstemp_full(temp, O_WRONLY | O_CLOEXEC, 0700);
    const char *status = "output_error";
    if (fd >= 0) {
        size_t written = 0;
        while (written < image_size) {
            ssize_t n = write(fd, image_bytes + written, image_size - written);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            written += (size_t)n;
        }
        if (close(fd) == 0 && written == image_size) {
            if (link(temp, image_path) == 0) status = "rebuilt";
            else if (errno == EEXIST) status = "output_exists";
        }
        if (unlink(temp)) perror("ARM image temporary file");
    }
    g_free(temp);
    return status;
}

/* Stop before the target instruction. With no section table, verify every
 * byte between the first and last observed text store, including unchanged
 * edge bytes. A hole or an intervening producer invalidates that span. */
static bool verify_rewrite(Candidate *c) {
    if (inplace.sectionless) {
        if (text_writes.start < text_history.base + inplace.header_size ||
            c->pc < text_writes.start || (uint64_t)c->pc + c->size > text_writes.end)
            return false;
        c->sectionless = true;
        c->rewritten = text_writes;
    } else {
        for (guint i = 0; i < inplace.code_sections->len; i++) {
            TfArmRange r = g_array_index(inplace.code_sections, TfArmRange, i);
            if (r.start <= c->pc && (uint64_t)c->pc + c->size <= r.end) {
                if (c->rewritten.end) return false;
                c->rewritten = r;
            }
        }
        if (!c->rewritten.end) return false;
    }
    g_autoptr(GChecksum) digest = c->sectionless ? g_checksum_new(G_CHECKSUM_SHA256) : NULL;
    c->producer = (Stage){.base = inplace.stub.start, .end = inplace.stub.end};
    memcpy(c->before, initial_text + (c->pc - text_history.base), c->size);
    for (uint64_t addr = c->rewritten.start; addr < c->rewritten.end;) {
        size_t n = MIN(PAGE - (addr - text_history.base) % PAGE, c->rewritten.end - addr);
        const Store *stores = byte_at(&text_history, addr, false);
        if (!stores || !qemu_plugin_read_memory_vaddr(addr, buffer, n) || buffer->len != n) return false;
        for (size_t i = 0; i < n; i++) {
            const Store *s = &stores[i];
            if (!s->seq || s->seq >= seq || s->writer < inplace.stub.start ||
                s->writer >= inplace.stub.end || s->value != buffer->data[i]) return false;
            if (s->value != initial_text[addr + i - text_history.base]) {
                if (!c->changed) c->changed_range.start = addr + i;
                c->changed_range.end = addr + i + 1;
                c->changed++;
            }
            if (addr + i >= c->pc && addr + i < (uint64_t)c->pc + c->size)
                c->bytes[addr + i - c->pc] = *s;
        }
        if (digest) g_checksum_update(digest, buffer->data, n);
        addr += n;
    }
    if (digest) g_strlcpy(c->rewritten_sha256, g_checksum_get_string(digest), sizeof(c->rewritten_sha256));
    for (unsigned i = 0; i < c->size; i++)
        if (c->bytes[i].value != c->before[i]) return true;
    return false;
}

static void consider(uint32_t pc, unsigned size, bool original_mapping) {
    Mapping *m = original_mapping ? &text_history : mapping_at(pc);
    if (!m || !m->pages || pc < m->base || (uint64_t)pc + size > m->end) return;
    Candidate c = {.pc = pc, .size = size, .seq = seq, .branch = prev_pc,
                   .cleanup = released, .mapping_born = m->born, .shared = m->shared};
    if (original_mapping) {
        if (!verify_rewrite(&c)) return;
    } else {
        /* The earlier packed text can contain the decompressor while a second
         * stage owns the final handoff. Both lifetimes must end before the jump. */
        const Store *first = byte_at(m, pc, false);
        c.producer = written_by(first, &released) ? released : packed_text;
        for (unsigned i = 0; i < size; i++) {
            Store *s = byte_at(m, (uint64_t)pc + i, false);
            if (!written_by(s, &c.producer)) return;
            c.bytes[i] = *s;
        }
    }
    if (!qemu_plugin_read_memory_vaddr(pc, buffer, size) || buffer->len != size) return;
    for (unsigned i = 0; i < size; i++)
        if (buffer->data[i] != c.bytes[i].value) return;
    if (!found_cpsr || !tf_qemu_read_register_exact(cpsr, buffer, 4)) {
        g_atomic_int_set(&phase, UNSUPPORTED);
        return;
    }
    c.cpsr = (uint32_t)buffer->data[0] | (uint32_t)buffer->data[1] << 8 |
             (uint32_t)buffer->data[2] << 16 | (uint32_t)buffer->data[3] << 24;
    if (selected.size && (selected.pc != pc || selected.mapping_born != m->born ||
                          ((selected.cpsr ^ c.cpsr) & 32))) ambiguous = true;
    if (!selected.size) {
        selected = c;
        if (image_path) {
            observed_us = g_get_monotonic_time();
            image_status = capture_image(&c);
            captured_us = g_get_monotonic_time();
        }
    }
}

static bool sectionless_successor(const Candidate *c, uint32_t pc, unsigned size) {
    if (!text_history.pages || pc == c->pc || pc < c->rewritten.start ||
        (uint64_t)pc + size > c->rewritten.end ||
        !qemu_plugin_read_memory_vaddr(pc, buffer, size) || buffer->len != size) return false;
    for (unsigned i = 0; i < size; i++) {
        const Store *store = byte_at(&text_history, (uint64_t)pc + i, false);
        if (!store || !store->seq || store->seq >= c->seq || store->writer < c->producer.base ||
            store->writer >= c->producer.end || store->value != buffer->data[i]) return false;
    }
    return true;
}

static void exec_insn(unsigned cpu, void *data) {
    if (cpu || g_atomic_int_get(&phase) != TRACKING) return;
    uint32_t tag = GPOINTER_TO_UINT(data), pc = tag & ~1u;
    unsigned size = (tag & 1) ? 4 : 2;
    if (++seq == 1) {
        packed_text.base = qemu_plugin_start_code();
        packed_text.end = qemu_plugin_end_code();
        init_inplace(pc, size);
    }
    if (selected.size && !selected.saw_successor) {
        selected.saw_successor = true;
        selected.successor = pc;
        selected.successor_size = size;
        if (selected.sectionless) {
            if (!sectionless_successor(&selected, pc, size)) ambiguous = true;
        } else if (selected.rewritten.end && (pc < selected.rewritten.start || pc >= selected.rewritten.end)) {
            ambiguous = true;
        }
    }
    if (unmap_seq && pc != next_pc) {
        handoffs++;
        consider(pc, size, false);
        unmap_seq = 0;
    }
    if (text_history.pages && prev_pc >= inplace.stub.start && prev_pc < inplace.stub.end &&
        (pc < inplace.stub.start || pc >= inplace.stub.end)) {
        handoffs++;
        if (selected.sectionless && pc != selected.pc && pc >= text_history.base && pc < text_history.end)
            ambiguous = true;
        if (pc != next_pc) consider(pc, size, true);
        if (!selected.rewritten.end) discard_inplace();
    }
    prev_pc = pc;
    next_pc = (uint64_t)pc + size;
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    (void)id;
    int state = g_atomic_int_get(&phase);
    if (state == THREADED || state == UNSUPPORTED) return;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        unsigned size = qemu_plugin_insn_size(insn);
        uint32_t pc = qemu_plugin_insn_vaddr(insn);
        if ((size != 2 && size != 4) || (pc & 1)) {
            g_atomic_int_compare_and_exchange(&phase, TRACKING, UNSUPPORTED);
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
        g_atomic_int_compare_and_exchange(&phase, TRACKING, UNSUPPORTED);
        return;
    }
    if (g_atomic_int_get(&phase) != TRACKING) return;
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

static bool thread_clone(int64_t nr, uint64_t flags) {
    return nr == ARM_CLONE && (flags & (CLONE_VM | CLONE_THREAD | CLONE_VFORK)) ==
                              (CLONE_VM | CLONE_THREAD);
}

static void syscall_in(qemu_plugin_id_t id, unsigned cpu, int64_t n, uint64_t a, uint64_t b,
                       uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    (void)id; (void)g; (void)h;
    if (fork_channel >= 0 && (n == ARM_EXIT || n == ARM_EXIT_GROUP) &&
        !tf_process_event(fork_channel, 'X', a & 255, 0)) _exit(125);
    int state = g_atomic_int_get(&phase);
    if (n == ARM_CLONE3 && fork_channel < 0) {
        /* glibc probes clone3 before falling back to clone on ENOSYS. */
        g_atomic_int_inc(&pending_clone3);
        if (!cpu && state == TRACKING) unmap_seq = 0;
        return;
    }
    if (state == UNSUPPORTED) return;
    if (cpu && state == THREAD_PENDING) {
        /* A worker may reach exit_group before the parent's syscall return. */
        g_atomic_int_compare_and_exchange(&phase, THREAD_PENDING, THREADED);
    }
    if (!cpu && state == TRACKING) unmap_seq = 0;
    /* The exit observer used by --follow-fork accounts for processes only. */
    if (fork_channel < 0 && thread_clone(n, a)) {
        if (state != TRACKING) return;
        if (!cpu && selected.saw_successor && !ambiguous && (!image_path || image_bytes || selected.sectionless)) {
            g_atomic_int_compare_and_exchange(&phase, TRACKING, THREAD_PENDING);
            return;
        }
    }
    if (fork_channel >= 0 && (n == ARM_FORK || (n == ARM_CLONE && a == 17 && b == 0))) {
        bool shared = g_hash_table_size(fds) != 0;
        for (guint i = 0; i < maps->len; ++i)
            shared |= g_array_index(maps, Mapping, i).shared_mapping;
        if (!shared && !child_pid && !selected.size) return;
    }
    if (n == ARM_FORK || n == ARM_VFORK || n == ARM_CLONE || n == ARM_CLONE3 ||
        n == ARM_EXECVE || n == ARM_EXECVEAT) {
        g_atomic_int_set(&phase, UNSUPPORTED);
        if (fork_channel >= 0) {
            tf_process_event(fork_channel, '!', n, 0);
            _exit(125);
        }
        return;
    }
    if (cpu || state != TRACKING) return;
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
    if (n == ARM_CLONE3 && fork_channel < 0) {
        if ((int32_t)result != -ARM_ENOSYS)
            g_atomic_int_set(&phase, UNSUPPORTED);
        g_atomic_int_add(&pending_clone3, -1);
        return;
    }
    if (cpu) return;
    int state = g_atomic_int_get(&phase);
    if (n == ARM_CLONE && state == THREAD_PENDING) {
        /* If QEMU rejected the call, keep looking for competing handoffs. */
        int next = UNSUPPORTED;
        if (result > 0 && (uint32_t)result < (uint32_t)-4095) next = THREADED;
        else if ((uint32_t)result >= (uint32_t)-4095) next = TRACKING;
        g_atomic_int_compare_and_exchange(&phase, THREAD_PENDING, next);
        return;
    }
    if (state != TRACKING) return;
    uint32_t ret = result;
    if (ret >= (uint32_t)-4095) return;
    uint64_t start = args[0], end = page_end(start, args[1]);
    gpointer fd = GUINT_TO_POINTER(args[0]);
    GHashTable *hist;
    switch (n) {
    case ARM_FORK: case ARM_CLONE:
        if (fork_channel < 0) break;
        child_pid = ret ? (pid_t)ret : getpid();
        fork_seq = seq;
        fork_syscall = n;
        if (!ret) {
            owner = child_pid;
            fclose(report);
            char *child_report = g_strconcat(report_path, ".child", NULL);
            report = fopen(child_report, "wxe");
            g_free(child_report);
            if (!report) _exit(125);
            if (image_path) {
                char *path = g_strconcat(image_path, ".child", NULL);
                g_free(image_path);
                image_path = path;
            }
        }
        if (!tf_process_event(fork_channel, ret ? 'F' : 'C', ret, child_pid)) _exit(125);
        break;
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
        m.shared_mapping = type != PRIVATE_MAP;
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
                g_atomic_int_set(&phase, UNSUPPORTED);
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
            invalidate_inplace(dest, stop);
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
    /* Concurrent exit_group calls can each enter QEMU's user-mode atexit
     * callback. Both must wait for the same completed image and report. */
    static gsize finished;
    if (!g_once_init_enter(&finished)) return;
    int state = g_atomic_int_get(&phase);
    bool incomplete = state == UNSUPPORTED || state == THREAD_PENDING || g_atomic_int_get(&pending_clone3);
    const char *status = incomplete ? "unsupported_profile" :
                         ambiguous ? "ambiguous" : selected.saw_successor ? "selected" : "no_candidate";
    gint64 decision_us = g_get_monotonic_time();
    fprintf(report, "{\"schema_version\":1,\"status\":\"%s\",\"handoffs_checked\":%u,"
                    "\"selected_oep\":", status, handoffs);
    if (strcmp(status, "selected")) {
        fputs("null", report);
    } else {
        Candidate *c = &selected;
        bool thumb = (c->cpsr & 32) != 0;
        fprintf(report, "\"0x%x\",\"runtime_pc\":\"0x%x\",\"isa\":\"%s\","
                "\"cpsr\":\"0x%x\",\"branch_pc\":\"0x%x\",\"exec_seq\":%" PRIu64
                ",\"successor_pc\":\"0x%x\",\"writer_range\":[\"0x%" PRIx64 "\",\"0x%" PRIx64 "\"]",
                c->pc | thumb, c->pc, thumb ? "thumb" : "arm", c->cpsr, c->branch, c->seq,
                c->successor, c->producer.base, c->producer.end);
        if (c->rewritten.end) {
            fprintf(report, ",\"backing\":\"%s\",\"rewritten_range\":[\"0x%" PRIx64
                    "\",\"0x%" PRIx64 "\"],\"verified_store_bytes\":%" PRIu64
                    ",\"changed_bytes\":%u,\"entry_before\":\"", c->sectionless ? "initial_elf_write_span" : "initial_elf_text",
                    c->rewritten.start, c->rewritten.end,
                    c->rewritten.end - c->rewritten.start, c->changed);
            for (unsigned i = 0; i < c->size; i++) fprintf(report, "%02x", c->before[i]);
            fputc('"', report);
            if (c->sectionless)
                fprintf(report, ",\"changed_range\":[\"0x%" PRIx64 "\",\"0x%" PRIx64
                        "\"],\"rewritten_sha256\":\"%s\",\"successor_size\":%u",
                        c->changed_range.start, c->changed_range.end, c->rewritten_sha256, c->successor_size);
        } else {
            fprintf(report, ",\"unmap_seq\":%" PRIu64 ",\"retired_range\":[\"0x%" PRIx64
                    "\",\"0x%" PRIx64 "\"],\"writer_unmap_seq\":%" PRIu64 ",\"backing\":\"%s\"",
                    c->cleanup.unmapped, c->cleanup.base, c->cleanup.end, c->producer.unmapped,
                    c->shared ? "shared_memfd" : "private_anonymous");
        }
        fputs(",\"entry_bytes\":[", report);
        for (unsigned i = 0; i < c->size; i++) {
            Store *s = &c->bytes[i];
            fprintf(report, "%s{\"value\":%u,\"writer_pc\":\"0x%x\",\"write_seq\":%" PRIu64 "}",
                    i ? "," : "", s->value, s->writer, s->seq);
        }
        fputc(']', report);
        if (state == THREADED)
            fprintf(report, ",\"handoff_scope\":\"before_first_thread_clone\","
                            "\"first_thread_clone_seq\":%" PRIu64, seq);
    }
    if (image_path) {
        if (strcmp(status, "selected")) image_status = "no_selected_oep";
        else {
            fprintf(report, ",\"timing_us\":{\"oep_observed\":%" G_GINT64_FORMAT
                    ",\"oep_selected\":%" G_GINT64_FORMAT,
                    observed_us - started_us, decision_us - started_us);
            if (image_bytes) {
                gint64 start = g_get_monotonic_time();
                image_status = publish_image();
                fprintf(report, ",\"image_captured\":%" G_GINT64_FORMAT ",\"elf_write\":%" G_GINT64_FORMAT,
                        captured_us - started_us, g_get_monotonic_time() - start);
            }
            fputc('}', report);
        }
        fprintf(report, ",\"image_status\":\"%s\"", image_status);
        if (strcmp(image_status, "rebuilt") == 0) {
            fprintf(report, ",\"image_size\":%zu,\"load_count\":%zu,\"bss_bytes\":%zu",
                    image_size, image_loads, image_bss);
            if (selected.sectionless) fputs(",\"layout_source\":\"packed_program_headers\"", report);
        }
        g_free(image_bytes);
        g_free(image_path);
    }
    if (fork_channel >= 0) {
        fprintf(report, ",\"pid\":%d,\"root_pid\":%d,\"child_pid\":%d,"
                "\"fork_syscall\":%" PRId64 ",\"fork_seq\":%" PRIu64,
                (int)owner, (int)root_pid, (int)child_pid, fork_syscall, fork_seq);
    }
    fputs("}\n", report);
    if (fclose(report)) perror("ARM OEP report");
    forget_maps(0, UINT64_C(1) << 32);
    g_array_free(maps, true);
    g_hash_table_unref(fds);
    g_byte_array_unref(buffer);
    g_free(report_path);
    g_once_init_leave(&finished, 1);
}

int tf_arm_oep_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
    const char *output = NULL, *image = NULL;
    bool budget_set = false;
    for (int i = 0; i < argc; i++) {
        if (!output && g_str_has_prefix(argv[i], "tf-arm-oep="))
            output = argv[i] + strlen("tf-arm-oep=");
        else if (!image && g_str_has_prefix(argv[i], "tf-arm-image="))
            image = argv[i] + strlen("tf-arm-image=");
        else if (fork_channel < 0 && g_str_has_prefix(argv[i], "tf-arm-follow-fork=")) {
            guint64 fd;
            if (!g_ascii_string_to_unsigned(argv[i] + strlen("tf-arm-follow-fork="),
                                            10, 3, G_MAXINT, &fd, NULL)) return -1;
            fork_channel = (int)fd;
        }
        else if (!budget_set && g_str_has_prefix(argv[i], "tf-max-capture-bytes=")) {
            guint64 value;
            if (!g_ascii_string_to_unsigned(argv[i] + strlen("tf-max-capture-bytes="),
                                            10, 1, MAX_IMAGE_BYTES, &value, NULL)) return -1;
            image_budget = value;
            budget_set = true;
        }
        else return -1;
    }
    if (!info || !info->target_name || info->system_emulation || strcmp(info->target_name, "arm") ||
        !output || !*output || (image && !*image)) return -1;
    started_us = g_get_monotonic_time();
    owner = root_pid = getpid();
    if (fork_channel >= 0) {
        if (!tf_process_event(fork_channel, 'S', 0, 0)) return -1;
        report_path = g_canonicalize_filename(output, NULL);
    }
    report = fopen(output, "wxe");
    if (!report) { perror("ARM OEP report"); return -1; }
    if (image) image_path = g_canonicalize_filename(image, NULL);
    maps = g_array_new(false, false, sizeof(Mapping));
    fds = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)g_hash_table_unref);
    buffer = g_byte_array_new();
    const TfQemuPluginCallbacks callbacks = {.vcpu_init = init_cpu, .translate = translate,
        .syscall = syscall_in, .syscall_ret = syscall_out, .finish = finish};
    tf_qemu_register_callbacks(id, &callbacks);
    return 0;
}
