#ifndef TF_DTA_FLOW_H
#define TF_DTA_FLOW_H

#include <stdbool.h>
#include <stdint.h>

enum {
    TF_FLOW_CODE = 4096,
    TF_FLOW_STEPS = 512,
    TF_FLOW_STACK = 512,
    TF_FLOW_BYTES = 16,
    TF_FLOW_DEPTH = 8,
    TF_FLOW_WIDE_BYTES = 256,
    TF_FLOW_WIDE_STEPS = 16384
};

/* One isolated read-only numeric call. All memory and PCs are snapshots. */
typedef struct {
    bool thumb, extended, batch;
    uint32_t entry, exit_pc, base, sp, ptr, value;
    unsigned code_size, size, steps;
    const uint8_t *code, *input;
    const uint32_t *path;
} TfFlowCall;

void tf_flow_report(const TfFlowCall *call);

#endif
