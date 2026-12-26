/* Thumb integer operations and IT with explicit original-input snapshots.
 * No QEMU runtime, libc fixtures or program-specific addresses are required. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace trace;
static unsigned checked;

static void setup(void) {
    memset(&trace, 0, sizeof(trace));
    trace.thumb = true;
    trace.length = 1;
    trace.address = 0x4000;
    trace.successor = 0x1000;
    trace.initial[14] = 0x2001;
}

static ArmBranchStep *step(uint32_t insn, unsigned flags) {
    ArmBranchStep *s = &trace.steps[trace.count++];
    *s = (ArmBranchStep){.pc = trace.successor, .insn = insn, .size = insn > 0xffff ? 4 : 2,
                         .nzcv = flags};
    trace.successor += s->size;
    trace.final_nzcv = flags;
    return s;
}

static ArmBranchResult expect(const char *status, const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&trace);
    if (strcmp(r.status, status) || strcmp(r.reason, reason)) {
        fprintf(stderr, "control %u, first opcode %#x: expected %s/%s, got %s/%s\n",
                checked + 1, trace.steps[0].insn, status, reason, r.status, r.reason);
        exit(1);
    }
    checked++;
    return r;
}

static void reject(const char *reason) { expect("unsupported", reason); }
static void fixed(void) { expect("no_input_dependency", "fixed_condition"); }

/* Comparing the entire word before BLO also independently checks register
 * writeback. The original flag producer is checked despite the newer CMP. */
static void word(unsigned rd, uint32_t expected, unsigned flags) {
    trace.initial[7] = expected;
    step(0x42b8 | rd, flags); /* CMP Rd,r7 */
    step(0xd300, 6);          /* BLO, not taken */
    fixed();
}

static void arithmetic(void) {
    const uint32_t cases[][2] = {
        {0, 0}, {0, 1}, {1, 0}, {1, 1}, {0x7fffffff, 1}, {0x80000000, 1},
        {0x7fffffff, 0xffffffff}, {0x80000000, 0x80000000}, {0xffffffff, 1}
    };
    for (unsigned sub = 0; sub <= 1; ++sub) {
        for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
            uint32_t x = cases[i][0], y = cases[i][1];
            int64_t sx = (int32_t)x, sy = (int32_t)y;
            int64_t signed_result = sub ? sx - sy : sx + sy;
            uint32_t result = (uint32_t)signed_result;
            bool c = sub ? x >= y : (uint64_t)x + y > UINT32_MAX;
            bool v = signed_result < INT32_MIN || signed_result > INT32_MAX;
            unsigned nzcv = ((result >> 31) << 3) | (!result << 2) | (c << 1) | v;
            uint32_t forms[] = {sub ? 0x1a53 : 0x1853, sub ? 0x1e53 : 0x1c53, sub ? 0x3b01 : 0x3301};
            for (unsigned j = 0; j < (y == 1 ? 3u : 1u); j++) {
                setup();
                trace.initial[j == 2 ? 3 : 2] = x;
                trace.initial[1] = y;
                step(forms[j], 0);
                word(3, result, nzcv);
                for (unsigned bit = 1; bit <= 8; bit <<= 1) {
                    trace.steps[1].nzcv = nzcv ^ bit;
                    reject(sub ? "subs_flags_mismatch" : "adds_flags_mismatch");
                }
            }
        }
        setup();
        trace.initial[3] = 0xffffffff;
        trace.initial[4] = 0xffffffff;
        step(sub ? 0x3b01 : 0x3301, 0);
        step(0x0600f144, sub ? 10 : 6); /* ADC.W r6,r4,#0, S=0 */
        word(6, 0, sub ? 10 : 6);
        trace.steps[2].nzcv ^= 2;
        reject("register_changed_flags");
    }
    setup();
    step(0x0600f144, 2);
    step(0xd000, 2);
    reject("unknown_adc_carry");
}

static void logical(void) {
    const uint32_t forms[] = {0x434b, 0x404b, 0x430b}; /* MULS, EORS, ORRS r3,r1 */
    for (unsigned i = 0; i < 3; i++) {
        for (unsigned cv = 0; cv < 4; cv++) {
            setup();
            uint32_t x = trace.initial[3] = 0x80000000;
            uint32_t y = trace.initial[1] = cv % 2 ? 2 : x;
            uint32_t result = i == 0 ? x * y : i == 1 ? x ^ y : x | y;
            unsigned nzcv = ((result >> 31) << 3) | (!result << 2) | cv;
            step(forms[i], cv);
            word(3, result, nzcv);
            for (unsigned bit = 1; bit <= 8; bit <<= 1) {
                trace.steps[1].nzcv = nzcv ^ bit;
                reject("logical_flags_mismatch");
            }
        }
    }
    setup();
    trace.initial[1] = 0x80000001;
    trace.initial[2] = 3;
    trace.initial[4] = 0x80808080;
    step(0xfe02fb01, 11); /* MUL.W lr,r1,r2 */
    step(0x040eea84, 11); /* EOR.W r4,r4,lr */
    word(4, 0x00808083, 11);
    trace.steps[1].nzcv ^= 4;
    reject("register_changed_flags");
    setup();
    trace.initial[2] = 0xff07aafb;
    step(0x327ff022, 6); /* BIC.W r2,r2,#0x7f7f7f7f */
    word(2, 0x80008080, 6);
    trace.steps[1].nzcv ^= 2;
    reject("register_changed_flags");
}

/* Load an observed one-byte value into r0 and compare it with one. */
static unsigned input(unsigned byte) {
    setup();
    trace.bytes[0] = byte;
    trace.initial[1] = trace.address;
    ArmBranchStep *s = step(0x7808, 0);
    s->byte.started = s->byte.checked = true;
    s->byte.base = s->byte.base_after = s->address = trace.address;
    s->byte.result = s->load_values[0] = byte;
    s->load_count = s->load_size = 1;
    step(0x2801, 0);
    return byte == 1 ? 6 : byte ? 2 : 8;
}

static void predicates(void) {
    for (unsigned byte = 0; byte <= 1; ++byte) {
        unsigned flags = input(byte);
        trace.initial[4] = 3;
        step(0xbf28, flags); /* IT HS */
        step(0x4623, flags); /* MOVHS r3,r4 */
        step(0x2b03, flags);
        step(0xd000, byte ? 6 : 8);
        if (byte) trace.successor += 2;
        ArmBranchResult r = expect("boundary_witness", "external_replay_required");
        if ((r.candidate[0] >= 1) == (byte >= 1) || r.it_executed != byte) exit(1);
        for (unsigned bit = 1; bit <= 8; bit <<= 1) {
            for (unsigned j = 2; j <= 4; j++) trace.steps[j].nzcv = flags ^ bit;
            reject("it_compare_flags");
        }
        flags = input(byte);
        trace.initial[6] = 1;
        step(0xbf18, flags); /* IT NE */
        step(0x2e00, flags); /* CMPNE r6,#0 */
        step(0xd000, byte ? 6 : 2);
        if (byte) trace.successor += 2;
        r = expect("boundary_witness", "external_replay_required");
        if ((r.candidate[0] == 1) == (byte == 1)) exit(1);
        trace.final_nzcv = trace.steps[4].nzcv ^= 1;
        reject("it_cmp_flags_mismatch");
    }
}

static void returns(void) {
    for (unsigned byte = 0; byte <= 1; ++byte) {
        unsigned flags = input(byte);
        step(0xbf1c, flags); /* ITT NE */
        step(0x2303, flags); /* MOVNE r3,#3, S suppressed */
        step(0x4770, flags); /* BXNE lr */
        if (!byte) trace.successor = 0x2000;
        ArmBranchResult r = expect("boundary_witness", "external_replay_required");
        if (r.destination != 0x2000 || r.fallthrough != 0x100a || r.taken != !byte ||
            r.it_slots != 2 || r.it_executed != 2 * !byte ||
            (r.candidate[0] == 1) == (byte == 1)) exit(1);
        trace.successor += 2;
        reject("branch_successor");
        trace.successor -= 2;
        trace.initial[14] = 0x2000;
        reject("indirect_target_unknown");
        trace.initial[14] = 0x2001;
        trace.steps[2].insn = 0xbf1e; /* BX before final IT slot */
        reject("unsupported_it_return");
        trace.steps[2].insn = 0xbf1c;
        /* Reusing the same condition after BX must preserve its outcome. */
        step(0xd100, flags);
        if (!byte) trace.successor += 2;
        r = expect("unsat", "no_witness_preserving_prefix");
        if (r.prefix_branches != 1) exit(1);
    }
}

int main(void) {
    arithmetic();
    logical();
    predicates();
    returns();
    printf("PASS %u Thumb integer and IT controls\n", checked);
    return 0;
}
