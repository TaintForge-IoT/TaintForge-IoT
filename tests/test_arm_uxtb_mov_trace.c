/* Concrete data paths plus inconsistent snapshots, independent of QEMU. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace trace;
static unsigned count;

static void setup(bool thumb) {
    memset(&trace, 0, sizeof(trace));
    trace.address = 0x4000;
    trace.length = 1;
    trace.thumb = thumb;
}

static void step(uint32_t insn, unsigned size, unsigned flags) {
    uint32_t pc = trace.count ? trace.successor : 0x1000;
    trace.steps[trace.count++] = (ArmBranchStep){.pc=pc, .insn=insn, .size=size, .nzcv=flags};
    trace.successor = pc + size;
}

static void finish(bool equal) {
    trace.final_nzcv = equal ? 6 : 2;
    step(trace.thumb ? 0xd000 : 0x0a000000, trace.thumb ? 2 : 4, trace.final_nzcv);
    if (equal) trace.successor += trace.thumb ? 2 : 4;
}

static void check(const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&trace);
    const char *status = reason ? "unsupported" : "no_input_dependency";
    if (!reason) reason = "fixed_condition";
    if (strcmp(r.status, status) || strcmp(r.reason, reason)) {
        fprintf(stderr, "check %u expected %s/%s, got %s/%s\n",
                count + 1, status, reason, r.status, r.reason);
        exit(1);
    }
    ++count;
}

static void uxtb(int rotation, uint32_t value) {
    setup(true);
    bool narrow = rotation < 0;
    unsigned byte = (value >> (narrow ? 0 : rotation)) & 255;
    trace.initial[narrow ? 3 : 9] = value;
    /* UXTB r2,r3 or UXTB.W r8,r9,ROR #rotation. Compare the entire word. */
    if (narrow) step(0xb2da, 2, 9);
    else step(0xf889fa5fu | ((uint32_t)rotation << 17), 4, 9);
    step((narrow ? 0x2a00u : 0x0f00f1b8u) | (narrow ? byte : byte << 16), narrow ? 2 : 4, 9);
    finish(true);
}

static void move(bool wide, bool zero) {
    setup(false);
    trace.initial[0] = 1;
    trace.initial[2] = zero ? 0 : 1;
    trace.initial[14] = 0xabcd0001;
    unsigned flags = zero ? 6 : 2;
    step(0xe3520000, 4, 0); /* CMP r2,#0 */
    step(wide ? 0x1300e001 : 0x03a00000, 4, flags);
    step(wide ? 0xe35e0001 : 0xe3500000, 4, flags);
    finish(wide != zero);
    if (wide && zero) trace.final_nzcv = trace.steps[3].nzcv = 10;
}

int main(void) {
    const int rotations[] = {-1, 0, 8, 16, 24};
    for (unsigned k = 0; k < sizeof(rotations) / sizeof(*rotations); ++k) {
        int rot = rotations[k];
        uxtb(rot, 0x80ff007fu);
        check(NULL);
        uxtb(rot, ~0u);
        check(NULL);
        for (unsigned bit = 1; bit <= 8; bit <<= 1) {
            uxtb(rot, 0);
            trace.steps[1].nzcv ^= bit;
            check("uxtb_flags_mismatch");
        }
        uxtb(rot, 0);
        trace.steps[1].pc += 2;
        check("nonsequential_instruction");
        uxtb(rot, 0);
        trace.steps[0].load_size = trace.steps[0].load_count = 1;
        check("unexpected_load");
    }
    for (int wide = 0; wide < 2; ++wide) {
        for (int zero = 0; zero < 2; ++zero) {
            move(wide, zero);
            check(NULL);
            for (unsigned bit = 1; bit <= 8; bit <<= 1) {
                move(wide, zero);
                trace.steps[2].nzcv ^= bit;
                check("conditional_move_flags_mismatch");
                /* Even an internally consistent snapshot must match CMP. */
                trace.steps[1].nzcv ^= bit;
                check("conditional_move_flags_mismatch");
            }
            move(wide, zero);
            trace.steps[2].pc += 4;
            check("nonsequential_instruction");
            move(wide, zero);
            trace.steps[0].insn = 0xe1a02002; /* MOV r2,r2 leaves flags unknown */
            check("unknown_conditional_move_flags");
            move(wide, zero);
            trace.steps[1].nzcv = trace.steps[2].nzcv = 16;
            check("conditional_move_flags_mismatch");
        }
    }
    printf("PASS %u UXTB and conditional move trace controls\n", count);
    return 0;
}
