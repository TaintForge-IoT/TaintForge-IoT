/* Concrete ARM snapshots, including deliberately inconsistent flag histories. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace trace;
static unsigned checked;

static void setup(bool thumb) {
    memset(&trace, 0, sizeof(trace));
    trace.thumb = thumb;
    trace.length = 1;
    trace.address = 0x4000;
    trace.successor = 0x1000;
}

static void step(uint32_t insn, unsigned size, unsigned nzcv) {
    trace.steps[trace.count++] = (ArmBranchStep){
        .pc = trace.successor, .insn = insn, .size = size, .nzcv = nzcv
    };
    trace.successor += size;
}

static void check(const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&trace);
    const char *status = reason ? "unsupported" : "no_input_dependency";
    if (!reason) reason = "fixed_condition";
    if (strcmp(r.status, status) || strcmp(r.reason, reason)) {
        fprintf(stderr, "check %u expected %s/%s, got %s/%s\n",
                checked + 1, status, reason, r.status, r.reason);
        exit(1);
    }
    ++checked;
}

static void extract(unsigned rd, unsigned lane, uint32_t value) {
    setup(false);
    trace.initial[3] = value;
    /* UXTB Rd,r3,ROR #8*lane followed by a full word comparison. */
    step(0xe6ef0073u | (rd << 12) | (lane << 10), 4, 9);
    step(0xe3500000u | (rd << 16) | ((value >> (8 * lane)) & 255u), 4, 9);
    step(0x0a000000, 4, 6); /* BEQ */
    trace.final_nzcv = 6;
    trace.successor += 4;
}

static void uxtb(void) {
    for (unsigned rd = 3; rd <= 12; rd += 9) {
        for (unsigned lane = 0; lane < 4; ++lane) {
            extract(rd, lane, 0x80ff007f);
            check(NULL);
            extract(rd, lane, 0xffffffff);
            check(NULL);
            for (unsigned bit = 1; bit <= 8; bit <<= 1) {
                trace.steps[1].nzcv ^= bit;
                check("uxtb_flags_mismatch");
                trace.steps[1].nzcv ^= bit;
            }
            trace.steps[0].pc += 2;
            trace.steps[1].pc += 2;
            check("nonsequential_instruction");
            extract(rd, lane, 0);
            trace.steps[0].load_count = trace.steps[0].load_size = 1;
            check("unexpected_load");
        }
    }
    const uint32_t bad[] = {
        0xe6efd073, 0xe6eff073, 0xe6efc07d, 0xe6efc07f, /* SP and PC */
        0x06efc073  /* UXTBEQ */
    };
    extract(12, 0, 0x3a);
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        trace.steps[0].insn = bad[i];
        check("unsupported_uxtb_form");
    }
    trace.steps[0].insn = 0xe6e2c073; /* UXTAB ip,r2,r3 */
    check("unsupported_instruction");
    extract(3, 0, 0x76);
    trace.steps[0].nzcv = trace.steps[1].nzcv = 16;
    check("uxtb_flags_mismatch");
    extract(3, 0, 0x76);
    trace.steps[1].pc += 4;
    check("nonsequential_instruction");
}

/* Both Thumb branch encodings skip a single halfword on the taken edge. */
static void blo(bool wide, unsigned flags) {
    step(wide ? 0x8001f0c0 : 0xd300, wide ? 4 : 2, flags);
    trace.final_nzcv = flags;
    if (!(flags & 2)) trace.successor += 2;
}

static void cmp(bool wide, uint32_t x, uint32_t y, bool overwrite) {
    setup(true);
    trace.initial[3] = x;
    trace.initial[4] = y;
    uint32_t d = x - y;
    unsigned v = ((x ^ y) & (x ^ d)) >> 31;
    unsigned flags = ((d >> 31) << 3) | (!d << 2) | ((x >= y) << 1) | v;
    step(0x42a3, 2, 0); /* CMP r3,r4 */
    if (overwrite) {
        /* Both compared registers change, while the original NZCV stays live. */
        step(0x462b, 2, flags); /* MOV r3,r5 */
        step(0x4634, 2, flags); /* MOV r4,r6 */
        step(0x463d, 2, flags); /* MOV r5,r7 */
    }
    blo(wide, flags);
}

static void thumb(bool wide) {
    const uint32_t edge[][2] = {
        {0, 0}, {0, 1}, {1, 0}, {8, 4}, {4, 4}, {3, 4},
        {0x7fffffff, 0x80000000}, {0x80000000, 0x7fffffff},
        {0, 0xffffffff}, {0xffffffff, 0}, {0x80000000, 1}, {0xffffffff, 0xffffffff}
    };
    for (unsigned i = 0; i < sizeof(edge) / sizeof(*edge); ++i) {
        cmp(wide, edge[i][0], edge[i][1], false);
        check(NULL);
    }
    for (unsigned x = 3; x <= 4; ++x) {
        cmp(wide, x, 4, true);
        check(NULL);
        /* Even consistent snapshots and a matching successor may contradict CMP. */
        for (unsigned bit = 1; bit <= 8; bit <<= 1) {
            cmp(wide, x, 4, true);
            for (unsigned i = 1; i < trace.count; ++i) trace.steps[i].nzcv ^= bit;
            trace.final_nzcv ^= bit;
            if (bit == 2) trace.successor += x < 4 ? -2 : 2;
            check("blo_flags_mismatch");
        }
        cmp(wide, x, 4, false);
        blo(!wide, trace.final_nzcv); /* First BLO is now a prefix branch. */
        check(NULL);
    }
    cmp(wide, 8, 4, true);
    for (unsigned bit = 1; bit <= 8; bit <<= 1) {
        for (unsigned i = 1; i < trace.count; ++i) {
            trace.steps[i].nzcv ^= bit;
            check("blo_flags_mismatch");
            trace.steps[i].nzcv ^= bit;
        }
        trace.final_nzcv ^= bit;
        check("blo_flags_mismatch");
        trace.final_nzcv ^= bit;
    }
    for (unsigned c = 0; c < 2; ++c) {
        setup(true);
        trace.initial[2] = c << 31;
        trace.initial[3] = c ? 3 : 8;
        step(0x2b04, 2, 0); /* CMP r3,#4 sets the opposite carry. */
        step(0x0052, 2, c ? 8 : 2); /* LSLS r2,r2,#1 */
        blo(wide, 4 | (c << 1));
        check(NULL);
    }
    setup(true);
    trace.initial[3] = 8;
    step(0x2b04, 2, 0); /* CMP r3,#4 */
    step(0x2b09, 2, 2); /* CMP r3,#9 replaces the first CMP. */
    blo(wide, 8);
    check(NULL);
    trace.steps[1].insn = 0x2200; /* MOVS r2,#0 is not a new CMP. */
    trace.final_nzcv = trace.steps[2].nzcv = 6;
    trace.successor -= 2;
    check("unsupported_flags_or_condition");
    cmp(wide, 8, 4, false);
    trace.successor += 2;
    check("blo_flags_mismatch");
    trace.successor += 2;
    check("branch_successor");
    cmp(wide, 8, 4, false);
    trace.steps[0].pc++;
    trace.steps[1].pc++;
    trace.successor++;
    check("blo_flags_mismatch");
    cmp(wide, 8, 4, false);
    trace.steps[1].load_count = trace.steps[1].load_size = 1;
    check("unexpected_load");
}

int main(void) {
    uxtb();
    thumb(false);
    thumb(true);
    printf("PASS %u A32 UXTB and Thumb BLO trace controls\n", checked);
    return 0;
}
