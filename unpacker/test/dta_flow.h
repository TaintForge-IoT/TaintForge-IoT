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
} TfFlowCall;

void tf_flow_report(const TfFlowCall *call);

#endif
