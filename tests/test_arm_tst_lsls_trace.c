/* Fixed register and flag snapshots for A32 TST and Thumb LSLS T1. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace trace;
static unsigned checked;

static void setup(bool thumb, uint32_t insn, unsigned before, unsigned after) {
    memset(&trace, 0, sizeof(trace));
    trace.length = 1;
    trace.address = 0x4000;
    trace.thumb = thumb;
    trace.count = 2;
    trace.steps[0] = (ArmBranchStep){
        .pc = 0x1000, .insn = insn, .size = thumb ? 2 : 4, .nzcv = before
    };
    trace.final_nzcv = after;
}

/* Conditional branch with displacement zero skips one instruction when taken. */
static void branch(unsigned cc, bool taken) {
    unsigned size = trace.thumb ? 2 : 4;
    uint32_t pc = trace.steps[0].pc + (trace.count - 1) * size;
    trace.steps[trace.count - 1] = (ArmBranchStep){
        .pc = pc, .size = size, .nzcv = trace.final_nzcv,
        .insn = trace.thumb ? 0xd000u | (cc << 8) : 0x0a000000u | (cc << 28)
    };
    trace.successor = pc + (taken ? 2 : 1) * size;
}

static void check(const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&trace);
    const char *status = reason ? "unsupported" : "no_input_dependency";
    if (!reason) reason = "fixed_condition";
    if (strcmp(r.status, status) || (*reason && strcmp(r.reason, reason))) {
        fprintf(stderr, "check %u insn %#x expected %s/%s, got %s/%s\n",
                checked + 1, trace.steps[0].insn, status, reason, r.status, r.reason);
        exit(1);
    }
    ++checked;
}

static const char *mismatch(void) {
    return trace.thumb ? "lsls_flags_mismatch" : "tst_flags_mismatch";
}

static void flags(bool writes_carry) {
    unsigned expected = trace.final_nzcv;
    branch(4, expected & 8);  /* BMI */
    check(NULL);
    if (writes_carry) {
        branch(2, expected & 2);  /* BCS */
        check(NULL);
    }
    branch(0, expected & 4);  /* BEQ */
    check(NULL);
    for (unsigned bit = 1; bit <= 8; bit <<= 1) {
        /* Two identical but incorrect snapshots must still contradict the result. */
        trace.steps[1].nzcv = trace.final_nzcv = expected ^ bit;
        check(mismatch());
    }
}

static void tst(void) {
    /* These constants are expanded independently of the model. For a rotated
     * immediate, C comes from the mask even when the AND result is zero. */
    static const struct {
        uint32_t insn, x, mask;
        unsigned before;
        bool rotated;
    } cases[] = {
        {0xe3100003, 0x1000, 3, 2, false},
        {0xe31300ff, 0x41, 0xff, 6, false},
        /* Same mask as the first test, but rotate makes carry zero. */
        {0xe310010c, 0x1000, 3, 2, true},
        {0xe3100100, 0xffffffff, 0, 3, true},
        {0xe1100002, 0x80000000, 0x80000000, 3, false},
        {0xe1100002, 0xf0, 0x0f, 1, false},
        {0xe3100102, 0, 0x80000000, 1, true},
        {0xe3100102, 0xffffffff, 0x80000000, 0, true},
        {0xe3100101, 0x40000000, 0x40000000, 3, true},
        {0xe3100101, 1, 0x40000000, 2, true}
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        uint32_t result = cases[i].x & cases[i].mask;
        unsigned cv = cases[i].before & 3;
        if (cases[i].rotated) cv = (cv & 1) | ((cases[i].mask >> 31) << 1);
        setup(false, cases[i].insn, cases[i].before, ((result >> 31) << 3) | (!result << 2) | cv);
        trace.initial[(cases[i].insn >> 16) & 15] = cases[i].x;
        trace.initial[2] = cases[i].mask;
        flags(cases[i].rotated);
    }
}

static void lsls(unsigned shift, unsigned rm, uint32_t x, unsigned before) {
    uint64_t full = (uint64_t)x << shift;
    uint32_t word = (uint32_t)full;
    unsigned carry = (full >> 32) & 1;
    unsigned after = ((word >> 31) << 3) | (!word << 2) | (carry << 1) | (before & 1);
    setup(true, (shift << 6) | (rm << 3) | 3, before, after);
    trace.initial[rm] = x;
    flags(true);
}

/* A subsequent CMP checks writeback and supersedes the earlier flags. */
static void writeback(bool thumb) {
    setup(thumb, thumb ? 0x07db : 0xe3100003, 1, thumb ? 11 : 5);
    trace.initial[0] = 0x1234;
    trace.initial[3] = 3;
    trace.initial[4] = thumb ? 0x80000000 : trace.initial[0];
    trace.steps[1] = (ArmBranchStep){
        .pc = thumb ? 0x1002 : 0x1004, .size = thumb ? 2 : 4, .nzcv = trace.final_nzcv,
        .insn = thumb ? 0x42a3 : 0xe1500004  /* CMP r3,r4 or CMP r0,r4 */
    };
    trace.count = 3;
    trace.final_nzcv = 6;
    branch(0, true);
    check(NULL);
    trace.steps[1].nzcv ^= 8;
    check(mismatch());
}

static void invalid(bool thumb) {
    setup(thumb, thumb ? 0x0783 : 0xe3100003, 2, thumb ? 4 : 6);
    branch(0, true);
    check(NULL);
    trace.final_nzcv ^= 1;
    check(mismatch());
    trace.final_nzcv ^= 1;
    trace.steps[1].pc += 4;
    check("nonsequential_instruction");
    trace.steps[1].pc -= 4;
    trace.steps[0].nzcv = 16;
    check("invalid_nzcv");
    trace.steps[0].nzcv = 2;
    trace.steps[1].nzcv = 16;
    check("invalid_nzcv");
    trace.steps[1].nzcv = trace.final_nzcv;
    trace.steps[0].load_size = trace.steps[0].load_count = 1;
    check("unexpected_load");
    trace.steps[0].load_size = trace.steps[0].load_count = 0;
    trace.steps[0].insn = thumb ? 0x4083 : 0x03100003; /* Register shift or TSTEQ */
    check("");
    trace.steps[0].insn = thumb ? 0x6302ea5f : 0xe1100082; /* Wide shift or shifted TST */
    trace.steps[0].size = 4;
    trace.steps[1].pc = 0x1004;
    trace.successor = thumb ? 0x1008 : 0x100c;
    check("");
}

int main(void) {
    tst();
    for (unsigned n = 1; n <= 31; ++n)
        lsls(n, 2, 0x89abcdef, n & 3);
    lsls(1, 3, 0x80000000, 1);
    lsls(24, 2, 0x41, 6);
    lsls(30, 0, 0x1000, 2);
    lsls(31, 3, 0, 3);
    lsls(31, 3, 1, 2);
    lsls(31, 3, 2, 1);
    lsls(31, 3, 3, 0);
    writeback(false);
    writeback(true);
    invalid(false);
    invalid(true);
    printf("PASS %u TST and LSLS trace controls\n", checked);
    return 0;
}
