#ifndef TF_DTA_FLOW_H
#define TF_DTA_FLOW_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

enum {
    TF_FLOW_CODE = 4096,
    TF_FLOW_STEPS = 512,
    TF_FLOW_STACK = 512,
    TF_FLOW_BYTES = 16,
    TF_FLOW_DEPTH = 8,
    TF_FLOW_BUFFERS = 4,
    TF_FLOW_WIDE_BYTES = 256,
    TF_FLOW_WIDE_STEPS = 16384,
    /* The number of byte positions is independent of the 256 values
     * per position. Keep the original :batch and :full limits. */
    TF_FLOW_MEMORY_BYTES = 4096,
    TF_FLOW_MEMORY_STEPS = 65536
};

typedef struct {
    uint32_t ptr;
    unsigned size, frozen; /* trailing read-only bytes held constant */
    char role; /* r = input, m = in/out, w = output, b = scalar low byte */
} TfFlowBuffer;

/* Multiple arguments may name the same physical byte. A view has
 * no separate storage or label namespace. */
typedef struct {
    uint32_t value;
    unsigned buffer, offset;
    char kind; /* r/m/w define storage, p aliases it, i/b are scalars */
} TfFlowArgument;

/* The optional helper is a second, disjoint executable interval. Its
 * bytes follow the primary region in the snapshot, never the gap. */
typedef struct {
    uint32_t base, length;
} TfFlowHelper;

static inline bool tf_flow_overlaps(TfFlowHelper h, uint32_t begin, uint32_t end) {
    return h.length && begin < h.base + h.length && h.base < end;
}

static inline bool tf_flow_valid_helper(TfFlowHelper h, uint32_t base, unsigned length,
                                        uint32_t exit_pc, bool thumb, unsigned argc) {
    if (!h.length)
        return !h.base;
    return argc && h.base && length <= TF_FLOW_CODE && h.length <= TF_FLOW_CODE - length &&
           base <= UINT32_MAX - length && h.base <= UINT32_MAX - h.length &&
           !(thumb && ((h.base | h.length) & 1)) &&
           !tf_flow_overlaps(h, base, base + length) && exit_pc - h.base >= h.length;
}

/* The immutable table follows both code spans in the snapshot. Its
 * bytes may be read as data but cannot be decoded as instructions. */
static inline bool tf_flow_valid_table(TfFlowHelper table, TfFlowHelper helper, uint32_t base,
                                       unsigned length, uint32_t exit_pc, unsigned argc) {
    if (!table.length)
        return !table.base;
    return tf_flow_valid_helper(table, base, length, exit_pc, false, argc) &&
           helper.length <= TF_FLOW_CODE - length - table.length &&
           !tf_flow_overlaps(helper, table.base, table.base + table.length);
}

/* A zero buffer count selects the original single-input model. Otherwise
 * input and output are concatenated entry and exit snapshots in ABI order. */
typedef struct {
    bool thumb, extended, batch;
    uint32_t entry, exit_pc, base, sp, ptr, value;
    unsigned code_size, size, steps;
    const uint8_t *code, *input;
    const uint32_t *path;
    unsigned buffers;
    TfFlowBuffer buffer[TF_FLOW_BUFFERS];
    const uint8_t *output;
    unsigned argc; /* zero retains the one-pointer-per-buffer convention */
    TfFlowArgument argv[TF_FLOW_BUFFERS];
    FILE *report;
    TfFlowHelper helper, table;
    bool ecx_edx, word_tail, ecx, match_caller;
    unsigned skipped_callers;
    uint8_t tail[3]; /* fixed bytes in the last aligned word, outside the input */
} TfFlowCall;

void tf_flow_report(const TfFlowCall *call);

#endif
