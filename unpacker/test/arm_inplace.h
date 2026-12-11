#ifndef TF_ARM_INPLACE_H
#define TF_ARM_INPLACE_H

#include "elf_image.h"
#include <glib.h>

typedef struct {
    uint64_t start, end;
} TfArmRange;

typedef struct {
    TfArmRange header_load, text, data, stub;
    TfElfImage layout;
    GArray *code_sections;
    bool sectionless;
    size_t header_size;
    uint8_t packed_header[TF_ELF_I386_PAGE_SIZE], rebuilt_header[TF_ELF_I386_PAGE_SIZE];
} TfArmInplace;

/* Identify two distinct executable LOADs. With section headers, isolate the
 * trailing entry stub and reconstruct the layout. Without them, bound the
 * producer by its file-backed LOAD and use the packed program headers. */
bool tf_arm_inplace_read(const char *path, uint32_t first_pc, unsigned width, TfArmInplace *out);

#endif
