#include "arm_inplace.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool read_at(int fd, uint64_t offset, void *buf, size_t count) {
    uint8_t *p = buf;
    while (count) {
        ssize_t got = pread(fd, p, count, (off_t)offset);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        p += got;
        offset += got;
        count -= got;
    }
    return true;
}

static bool inside(TfArmRange outer, TfArmRange inner) {
    return outer.start <= inner.start && inner.start < inner.end && inner.end <= outer.end;
}

static gint compare_ranges(gconstpointer a, gconstpointer b) {
    const TfArmRange *left = a, *right = b;
    return (left->start > right->start) - (left->start < right->start);
}

static const TfElfLoad *section_load(const TfElfImage *layout, TfArmRange range) {
    for (size_t i = 0; i < layout->load_count; i++) {
        const TfElfLoad *load = &layout->loads[i];
        if (inside((TfArmRange){load->address, load->address + load->memory_size}, range))
            return load;
    }
    return NULL;
}

static bool restore_loads(TfArmInplace *out, const Elf32_Shdr *sections, unsigned shnum,
                          uint32_t pc, unsigned width, Elf32_Phdr *text, Elf32_Phdr *data) {
    uint64_t file_end = 0, memory_end = 0, first_bss = UINT64_MAX;
    bool writable = false;
    g_autoptr(GArray) allocated = g_array_new(false, false, sizeof(TfArmRange));
    for (unsigned i = 0; i < shnum; i++) {
        const Elf32_Shdr *s = &sections[i];
        uint32_t flags = GUINT32_FROM_LE(s->sh_flags), type = GUINT32_FROM_LE(s->sh_type);
        uint64_t start = GUINT32_FROM_LE(s->sh_addr), size = GUINT32_FROM_LE(s->sh_size);
        TfArmRange range = {start, start + size};
        if (!(flags & SHF_ALLOC) || !size) continue;
        const TfElfLoad *load = section_load(&out->layout, range);
        if (!load || ((flags & SHF_WRITE) && !(load->flags & PF_W)) ||
            ((flags & SHF_EXECINSTR) && !(load->flags & PF_X))) return false;
        bool in_text = load->address == out->text.start;
        uint64_t relative = start - load->address;
        uint64_t offset = load->file_offset + relative;
        if (type != SHT_NOBITS && (offset < out->header_size ||
            GUINT32_FROM_LE(s->sh_offset) != offset || relative + size > load->file_size)) return false;
        /* TLS NOBITS occupies per-thread storage and may overlap ordinary
         * linked sections at the same virtual address. */
        if (type == SHT_NOBITS && (flags & SHF_TLS) && !in_text) continue;
        g_array_append_val(allocated, range);
        if (in_text) {
            if ((flags & SHF_WRITE) || type == SHT_NOBITS) return false;
            if (flags & SHF_EXECINSTR) {
                if (type != SHT_PROGBITS) return false;
                g_array_append_val(out->code_sections, range);
            }
        } else if (load->address != out->data.start) {
            continue;
        } else if (flags & SHF_EXECINSTR) {
            if (out->stub.end || type != SHT_PROGBITS || (flags & SHF_WRITE) ||
                !inside(range, (TfArmRange){pc, (uint64_t)pc + width})) return false;
            out->stub = range;
        } else {
            writable |= (flags & SHF_WRITE) != 0 && type != SHT_NOBITS;
            if (type == SHT_NOBITS) first_bss = MIN(first_bss, start);
            else file_end = MAX(file_end, range.end);
            memory_end = MAX(memory_end, range.end);
        }
    }
    g_array_sort(allocated, compare_ranges);
    for (guint i = 1; i < allocated->len; i++) {
        if (g_array_index(allocated, TfArmRange, i - 1).end > g_array_index(allocated, TfArmRange, i).start)
            return false;
    }
    uint64_t packed_bss = GUINT32_FROM_LE(data->p_memsz) - GUINT32_FROM_LE(data->p_filesz);
    if (!out->code_sections->len || !writable || !packed_bss ||
        first_bss == UINT64_MAX || file_end > first_bss ||
        memory_end - file_end != packed_bss || memory_end > out->stub.start ||
        file_end <= out->data.start) return false;

    text->p_flags = GUINT32_TO_LE(PF_R | PF_X);
    data->p_flags = GUINT32_TO_LE(PF_R | PF_W);
    data->p_filesz = GUINT32_TO_LE((uint32_t)(file_end - out->data.start));
    data->p_memsz = GUINT32_TO_LE((uint32_t)(memory_end - out->data.start));
    return true;
}

static bool plan(int fd, uint64_t disk_size, uint32_t pc, unsigned width, TfArmInplace *out) {
    Elf32_Ehdr eh;
    if (!read_at(fd, 0, &eh, sizeof(eh)) || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
        eh.e_ident[EI_CLASS] != ELFCLASS32 || eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        GUINT16_FROM_LE(eh.e_machine) != EM_ARM || GUINT16_FROM_LE(eh.e_type) != ET_EXEC)
        return false;
    uint32_t entry = GUINT32_FROM_LE(eh.e_entry);
    uint64_t phoff = GUINT32_FROM_LE(eh.e_phoff), shoff = GUINT32_FROM_LE(eh.e_shoff);
    unsigned phnum = GUINT16_FROM_LE(eh.e_phnum), shnum = GUINT16_FROM_LE(eh.e_shnum);
    unsigned shentsize = GUINT16_FROM_LE(eh.e_shentsize);
    bool sectionless = !shoff && !shnum && eh.e_shstrndx == 0 &&
                       (!shentsize || shentsize == sizeof(Elf32_Shdr));
    uint64_t header_size = phoff + phnum * sizeof(Elf32_Phdr);
    if ((entry & ~1u) != pc || !phnum || phoff < sizeof(eh) ||
        GUINT16_FROM_LE(eh.e_phentsize) != sizeof(Elf32_Phdr) ||
        header_size > sizeof(out->packed_header) ||
        (!sectionless && (!shnum || shnum > 4096 || shentsize != sizeof(Elf32_Shdr) ||
                          shoff < header_size || shoff + shnum * sizeof(Elf32_Shdr) > disk_size)) ||
        !read_at(fd, 0, out->packed_header, header_size) ||
        memcmp(out->packed_header, &eh, sizeof(eh))) return false;
    out->header_size = header_size;
    memcpy(out->rebuilt_header, out->packed_header, header_size);

    Elf32_Phdr text = {0}, data = {0};
    size_t text_pos = 0, data_pos = 0;
    for (unsigned i = 0; i < phnum; i++) {
        size_t pos = phoff + i * sizeof(Elf32_Phdr);
        Elf32_Phdr ph;
        memcpy(&ph, out->packed_header + pos, sizeof(ph));
        if (GUINT32_FROM_LE(ph.p_type) != PT_LOAD) continue;
        uint64_t off = GUINT32_FROM_LE(ph.p_offset), va = GUINT32_FROM_LE(ph.p_vaddr);
        uint64_t filesz = GUINT32_FROM_LE(ph.p_filesz), memsz = GUINT32_FROM_LE(ph.p_memsz);
        uint32_t flags = GUINT32_FROM_LE(ph.p_flags);
        if (off + filesz > disk_size || va + memsz > (UINT64_C(1) << 32)) return false;
        if (!off && filesz >= header_size) {
            if (out->header_load.end) return false;
            out->header_load = (TfArmRange){va, va + filesz};
        }
        if (!(flags & PF_X)) continue;
        if (inside((TfArmRange){va, va + filesz}, (TfArmRange){pc, (uint64_t)pc + width})) {
            if (!off || data_pos || flags != (PF_R | PF_W | PF_X)) return false;
            data = ph;
            data_pos = pos;
            out->data = (TfArmRange){va, va + memsz};
        } else {
            if (text_pos || !filesz || memsz != filesz ||
                (flags | PF_W) != (PF_R | PF_W | PF_X)) return false;
            text = ph;
            text_pos = pos;
            out->text = (TfArmRange){va, va + filesz};
        }
    }
    if (!out->header_load.end || !text_pos || !data_pos || out->text.end > out->data.start ||
        !tf_elf_arm_payload(out->packed_header, out->header_load.start, entry, width, &out->layout))
        return false;

    if (sectionless) {
        if (out->layout.load_count != 2 || out->header_load.start != out->text.start) return false;
        out->sectionless = true;
        out->stub = (TfArmRange){out->data.start, out->data.start + GUINT32_FROM_LE(data.p_filesz)};
        return true;
    }
    Elf32_Shdr *sections = g_try_new(Elf32_Shdr, shnum);
    if (!sections) return false;
    bool ok = read_at(fd, shoff, sections, shnum * sizeof(*sections)) &&
              restore_loads(out, sections, shnum, pc, width, &text, &data);
    g_free(sections);
    if (!ok) return false;
    memcpy(out->rebuilt_header + text_pos, &text, sizeof(text));
    memcpy(out->rebuilt_header + data_pos, &data, sizeof(data));
    return true;
}

bool tf_arm_inplace_read(const char *path, uint32_t pc, unsigned width, TfArmInplace *out) {
    if (!path) return false;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    out->code_sections = g_array_new(false, false, sizeof(TfArmRange));
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
              plan(fd, st.st_size, pc, width, out);
    close(fd);
    if (!ok) g_clear_pointer(&out->code_sections, g_array_unref);
    return ok;
}
