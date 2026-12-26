/* Standalone checks for trace inconsistencies that real QEMU cannot emit.
 * Build with the same arm_branch_model.c and IR sources as the plugin. */
#include "arm_branch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace trace;
static unsigned checks;

static void expect(const char *reason) {
    ArmBranchResult result = tf_arm_branch_solve(&trace);
    if (strcmp(result.status, "unsupported") || strcmp(result.reason, reason)) {
        fprintf(stderr, "case %u expected %s, got %s (%s)\n",
                checks + 1, reason, result.status, result.reason);
        exit(1);
    }
    ++checks;
}

static void setup(bool thumb, uint32_t pc, uint32_t insn, uint8_t size,
                  uint32_t next, uint8_t before, uint8_t after) {
    memset(&trace, 0, sizeof(trace));
    trace.thumb = thumb;
    trace.address = 0x4000;
    trace.length = 1;
    trace.count = 2;
    trace.steps[0] = (ArmBranchStep){.pc = pc, .insn = insn, .size = size, .nzcv = before};
    /* Deliberately select NOP. Reaching it means the preceding instruction passed. */
    trace.steps[1] = (ArmBranchStep){.pc = next, .insn = thumb ? 0xbf00 : 0xe320f000,
                                     .size = thumb ? 2 : 4, .nzcv = after};
    trace.successor = next + trace.steps[1].size;
    trace.final_nzcv = after;
}

static void calls(bool thumb) {
    uint32_t pc = thumb ? 0x80000002u : 0x80000000u;
    uint32_t target = pc + (thumb ? 4 : 8);
    setup(thumb, pc, thumb ? 0xf800f000u : 0xeb000000u, 4, target, 7, 7);
    expect("selected_pc_is_not_conditional_branch");
    trace.steps[1].pc += 4;
    expect("direct_call_target_mismatch");
    trace.steps[1].pc = target | (thumb ? 1u : 2u);
    expect("unsupported_direct_call");
    trace.steps[1].pc = target;
    trace.steps[1].nzcv ^= 1;
    expect("direct_call_changed_flags");
    trace.steps[1].nzcv = 7;
    trace.steps[0].load_count = 1;
    trace.steps[0].load_size = 4;
    expect("unexpected_load");
    trace.steps[0].load_count = trace.steps[0].load_size = 0;
    trace.count = 1;
    trace.successor = target;
    expect("selected_pc_is_not_conditional_branch");
}

int main(void) {
    calls(false);
    calls(true);
    /* MOVS r7, #0 must clear N, set Z and preserve both C and V. */
    setup(true, 0x2002, 0x2700, 2, 0x2004, 11, 7);
    expect("selected_pc_is_not_conditional_branch");
    for (unsigned bit = 0; bit < 4; ++bit) {
        trace.steps[1].nzcv = 7 ^ (1u << bit);
        expect("movs_flags_mismatch");
    }
    setup(true, 0x2002, 0x27ff, 2, 0x2004, 7, 7);
    expect("movs_flags_mismatch");
    trace.steps[1].nzcv = 3;
    trace.steps[1].pc += 2;
    expect("nonsequential_instruction");
    /* MOVS r7, #255 followed by BNE. The final snapshot must agree. */
    trace.steps[1].pc = 0x2004;
    trace.steps[1].insn = 0xd100;
    trace.successor = 0x2008;
    trace.final_nzcv = 0;
    expect("movs_flags_mismatch");
    printf("PASS %u ARM trace consistency controls\n", checks);
    return 0;
}
