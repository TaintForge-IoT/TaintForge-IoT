/* Validate flag-only additions and contradictory snapshots on fixed inputs. */
#include "arm_branch.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace trace;
static unsigned checked;

static uint8_t expected(uint32_t x, uint32_t y) {
    uint64_t add = (uint64_t)x + y;
    uint32_t sum = (uint32_t)add;
    int64_t signed_sum = (int64_t)(int32_t)x + (int32_t)y;
    return ((sum >> 31) << 3) | ((!sum) << 2) | ((add >> 32) << 1) |
           (signed_sum < INT32_MIN || signed_sum > INT32_MAX);
}

static void setup(bool thumb, uint32_t x, uint32_t y, bool immediate) {
    memset(&trace, 0, sizeof(trace));
    trace.length = 1;
    trace.address = 0x4000;
    trace.thumb = thumb;
    trace.count = 2;
    trace.initial[2] = x;
    trace.initial[4] = y;
    trace.final_nzcv = expected(x, y);
    /* CMN r2, #6 or CMN r2, r4. BEQ skips the next instruction. */
    trace.steps[0] = (ArmBranchStep){
        .pc = 0x1000, .size = 4, .nzcv = 9,
        .insn = immediate ? (thumb ? 0x0f06f112u : 0xe3720006u) :
                            (thumb ? 0x0f04eb12u : 0xe1720004u)
    };
    trace.steps[1] = (ArmBranchStep){
        .pc = 0x1004, .size = thumb ? 2 : 4,
        .insn = thumb ? 0xd000 : 0x0a000000, .nzcv = trace.final_nzcv
    };
    trace.successor = (trace.final_nzcv & 4) ? (thumb ? 0x1008 : 0x100c) : (thumb ? 0x1006 : 0x1008);
}

static void check(const char *status, const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&trace);
    if (strcmp(r.status, status) || (reason && strcmp(r.reason, reason))) {
        fprintf(stderr, "CMN check %u expected %s, got %s (%s)\n", checked + 1, status, r.status, r.reason);
        exit(1);
    }
    ++checked;
}

int main(void) {
    static const uint32_t pairs[][2] = {
        {0, 0}, {7, 0}, {UINT32_MAX, 0}, {0x7fffffff, 1}, {0xffffffff, 2},
        {0xffffffff, 1}, {0x80000000, 0x80000000}, {0x80000000, 0x80000001},
        {0xffffffff, 0xffffffff}
    };
    for (unsigned thumb = 0; thumb < 2; ++thumb) {
        for (unsigned i = 0; i < sizeof(pairs) / sizeof(*pairs); ++i) {
            setup(thumb, pairs[i][0], pairs[i][1], false);
            check("no_input_dependency", "fixed_condition");
            for (unsigned bit = 1; bit <= 8; bit <<= 1) {
                setup(thumb, pairs[i][0], pairs[i][1], false);
                /* Alter a flag even if BEQ never consumes it. */
                trace.steps[1].nzcv ^= bit;
                trace.final_nzcv ^= bit;
                check("unsupported", "cmn_flags_mismatch");
            }
        }
        setup(thumb, -6u, 6, true);
        check("no_input_dependency", "fixed_condition");
        trace.final_nzcv ^= 1;
        check("unsupported", "cmn_flags_mismatch");
        setup(thumb, 12, 6, true);
        trace.steps[1].pc += 4;
        check("unsupported", "nonsequential_instruction");
        setup(thumb, 12, 6, true);
        trace.steps[1].nzcv = 16;
        check("unsupported", "invalid_nzcv");
        setup(thumb, 12, 6, true);
        trace.steps[0].nzcv = 16;
        check("unsupported", "invalid_nzcv");
        setup(thumb, 12, 6, true);
        trace.steps[0].load_count = trace.steps[0].load_size = 1;
        check("unsupported", "unexpected_load");
    }
    printf("PASS %u CMN trace consistency controls\n", checked);
    return 0;
}
