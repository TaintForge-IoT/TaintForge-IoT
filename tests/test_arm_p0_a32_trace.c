/* Synthetic A32 traces with independent register and flag oracles. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace t;
static unsigned checks;

static void start(void) {
    memset(&t, 0, sizeof(t));
    t.address = 0x4000;
    t.length = 1;
    t.successor = 0x1000;
    t.initial[14] = 0x8000;
}

static void step(uint32_t word, unsigned flags) {
    t.steps[t.count++] = (ArmBranchStep){.pc=t.successor, .size=4, .insn=word, .nzcv=flags};
    t.successor += 4;
}

static void input(unsigned byte) {
    start();
    t.bytes[0] = byte;
    t.initial[0] = t.address;
    step(0xe5d03000, 0); /* LDRB r3,[r0] */
    ArmBranchStep *s = &t.steps[0];
    s->address = s->byte.base = s->byte.base_after = t.address;
    s->load_count = s->load_size = 1;
    s->byte.checked = s->byte.started = true;
    s->load_values[0] = s->byte.result = byte;
}

static unsigned diff_flags(uint32_t x, uint32_t y) {
    int64_t diff = (int64_t)(int32_t)x - (int32_t)y;
    return (((x-y) >> 31) << 3) | ((x == y) << 2) | ((x >= y) << 1) |
           (diff < INT32_MIN || diff > INT32_MAX);
}

static void beq(unsigned flags) {
    step(0x0a000000, flags);
    t.final_nzcv = flags;
    if (flags & 4) t.successor += 4;
}

static void equals(unsigned reg, uint32_t expected, unsigned flags) {
    t.initial[10] = expected;
    step(0xe150000au | (reg << 16), flags); /* CMP Rn,r10 */
    beq(6);
}

static ArmBranchResult expect(const char *status, const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&t);
    if (strcmp(r.status, status) || strcmp(r.reason, reason)) {
        fprintf(stderr, "A32 control %u: expected %s/%s, got %s/%s\n",
                checks+1, status, reason, r.status, r.reason);
        exit(1);
    }
    ++checks;
    return r;
}

static void fixed(void) { expect("no_input_dependency", "fixed_condition"); }
static void reject(const char *reason) { expect("unsupported", reason); }

static void integer(void) {
    const uint32_t edges[] = {0, 1, 2, 0x80000000u, 0x7fffffffu, UINT32_MAX};
    for (unsigned i = 0; i < sizeof(edges)/sizeof(edges[0]); ++i) {
        uint32_t x = edges[i];
        start();
        t.initial[2] = x;
        step(0xe2622000, 9); /* RSB r2,r2,#0 */
        equals(2, 0u-x, 9);
        fixed();
        for (unsigned b = 1; b <= 8; b <<= 1) {
            t.steps[1].nzcv ^= b;
            reject("a32_integer_changed_flags");
            t.steps[1].nzcv ^= b;
        }
        start();
        t.initial[2] = x;
        t.initial[12] = UINT32_MAX;
        unsigned flags = diff_flags(x, 1);
        step(0xe2522001, 0); /* SUBS r2,r2,#1 */
        step(0xe2ac3000, flags); /* ADC r3,ip,#0 */
        equals(3, UINT32_MAX + (x >= 1u), flags);
        fixed();
        for (unsigned b = 1; b <= 8; b <<= 1) {
            t.steps[1].nzcv = t.steps[2].nzcv = flags ^ b;
            reject("subs_flags_mismatch");
        }
        start();
        t.initial[2] = x;
        step(0xe2522001, 0);
        equals(2, x-1, flags);
        fixed();
    }
    start();
    t.initial[14] = 0x01010100;
    t.initial[12] = 0x83;
    t.initial[5] = 0x800303ff;
    t.initial[4] = 0x80808080;
    step(0xe38e2001, 6); /* ORR r2,lr,#1 */
    step(0xe002029c, 6); /* MUL r2,ip,r2 */
    step(0xe0255002, 6); /* EOR r5,r5,r2 */
    step(0xe04e6005, 6); /* SUB r6,lr,r5 */
    step(0xe1865005, 6); /* ORR r5,r6,r5 */
    step(0xe0055004, 6); /* AND r5,r5,r4 */
    uint32_t y = t.initial[5] ^ (t.initial[12] * (t.initial[14] | 1));
    equals(5, ((t.initial[14]-y) | y) & t.initial[4], 6);
    fixed();
    const uint32_t bad[] = {
        0xe262d000, 0xe26d2000, 0xe2722000, /* RSB to/from SP or with S */
        0xe2bc3000, 0xe1822083, 0xe02d5002, 0xe005500f, 0xe002029d
    };
    for (unsigned i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
        t.steps[0].insn = bad[i];
        reject("unsupported_a32_integer");
    }
    t.steps[0].insn = 0xe2ac3000;
    reject("unknown_a32_flags");
    t.steps[1].pc += 4;
    reject("nonsequential_instruction");
}

static void conditional(void) {
    for (unsigned x = 9; x <= 11; ++x) {
        unsigned flags = diff_flags(x,10);
        const uint32_t words[] = {0x21a04006, 0x11a04006, 0x10434006};
        for (unsigned i = 0; i < 3; ++i) {
            start();
            t.initial[3] = x;
            t.initial[4] = 0xa5;
            t.initial[6] = 0x28;
            step(0xe353000a, 0); /* CMP r3,#10 */
            step(words[i], flags); /* MOVHS/MOVNE r4,r6 or SUBNE r4,r3,r6 */
            bool written = i == 0 ? x >= 10 : x != 10;
            equals(4, written ? (i == 2 ? x-0x28u : 0x28u) : 0xa5u, flags);
            fixed();
            for (unsigned b = 1; b <= 8; b <<= 1) {
                t.steps[1].nzcv = t.steps[2].nzcv = flags ^ b;
                reject(i == 2 ? "subne_input_flags_mismatch" : "conditional_move_flags_mismatch");
            }
        }
        start();
        t.initial[3] = x;
        step(0xe353000a, 0);
        step(0x3a000000, flags); /* BLO */
        t.final_nzcv = flags;
        if (x < 10) t.successor += 4;
        fixed();
        for (unsigned b = 1; b <= 8; b <<= 1) {
            t.steps[1].nzcv = t.final_nzcv = flags ^ b;
            reject("blo_flags_mismatch");
        }
    }
    start();
    step(0xe353000a, 0);
    step(0xe3a03000, 8); /* overwrite the source of CMP */
    step(0x21a04006, 8);
    equals(4, 0, 8);
    fixed();
    t.steps[1].nzcv ^= 1;
    reject("conditional_move_flags_mismatch");
    t.steps[2].insn = 0x21a0400d; /* MOVHS r4,sp */
    reject("unsupported_conditional_move");
}

static void compare(void) {
    for (unsigned zero = 0; zero < 2; ++zero) {
        for (unsigned x = 0; x <= 2; ++x) {
            start();
            t.initial[3] = !zero;
            t.initial[2] = x;
            unsigned old = zero ? 6 : 2;
            unsigned flags = zero ? old : diff_flags(x, 1);
            step(0xe3530000, 0);
            step(0x13520001, old); /* CMPNE r2,#1 */
            beq(flags);
            ArmBranchResult r = expect("no_input_dependency", "fixed_condition");
            if (r.compare_pc != t.steps[!zero].pc) exit(1);
            for (unsigned b = 1; b <= 8; b <<= 1) {
                t.steps[2].nzcv = t.final_nzcv = flags ^ b;
                reject("cmpne_flags_mismatch");
            }
        }
        start();
        t.initial[3] = !zero;
        step(0xe3130001, 3); /* TST with C,V from outside the trace */
        step(0x13520000, zero ? 7 : 3);
        beq(zero ? 7 : 6);
        fixed();
        t.steps[2].insn = 0x2a000000; /* BHS cannot consume a snapshot-only C */
        reject("unsupported_flags_or_condition");
        t.steps[2].insn = 0x6a000000; /* BVS requires a known V */
        reject("unsupported_flags_or_condition");
    }
    start();
    step(0x13520000, 0);
    beq(6);
    reject("unknown_a32_flags");
    t.steps[0].insn = 0x135d0000;
    reject("unsupported_cmpne_form");
}

static void returns(void) {
    for (unsigned ne = 0; ne < 2; ++ne) {
        for (unsigned x = 0; x < 2; ++x) {
            start();
            t.initial[3] = x;
            step(0xe3530000, 0);
            step(ne ? 0x112fff1e : 0x012fff1e, x ? 2 : 6);
            bool taken = x == ne;
            if (taken) t.successor = t.initial[14];
            t.final_nzcv = x ? 2 : 6;
            ArmBranchResult r = expect("no_input_dependency", "fixed_condition");
            if (r.destination != 0x8000 || r.fallthrough != 0x1008 || r.taken != taken) exit(1);
            t.successor = taken ? 0x1008 : 0x8000;
            reject("branch_successor");
            t.successor = taken ? 0x8000 : 0x1008;
            t.final_nzcv ^= 1;
            reject("conditional_return_flags_mismatch");
            t.steps[1].nzcv ^= 1;
            reject("conditional_return_flags_mismatch");
            t.initial[14] |= 1;
            reject("conditional_return_target");
            t.steps[1].insn = 0x012fff13;
            reject("unsupported_conditional_return");
        }
    }
}

static void symbolic(void) {
    for (unsigned x = 0; x <= 1; ++x) {
        input(x);
        step(0xe3530000, 0); /* CMP r3,#0 */
        step(0x13520001, x ? 2 : 6); /* CMPNE r2,#1 */
        beq(x ? 8 : 6);
        ArmBranchResult r = expect("boundary_witness", "external_replay_required");
        if (r.offsets != 1 || (r.candidate[0] != 0) == (x != 0)) exit(1);
        input(x);
        t.initial[6] = 1;
        step(0xe3530001, 0); /* CMP r3,#1 */
        step(0x21a04006, x ? 6 : 8);
        step(0xe3540000, x ? 6 : 8);
        beq(x ? 2 : 6);
        r = expect("boundary_witness", "external_replay_required");
        if (r.offsets != 1 || (r.candidate[0] != 0) == (x != 0)) exit(1);
        input(x);
        step(0xe3530000, 0);
        step(0x112fff1e, x ? 2 : 6); /* BXNE LR */
        if (x) t.successor = t.initial[14];
        t.final_nzcv = x ? 2 : 6;
        r = expect("boundary_witness", "external_replay_required");
        if (r.offsets != 1 || (r.candidate[0] != 0) == (x != 0)) exit(1);
        beq(t.final_nzcv); /* same flags: the earlier BXNE outcome must survive */
        r = expect("unsat", "no_witness_preserving_prefix");
        if (r.prefix_branches != 1) exit(1);
    }
}

int main(void) {
    integer();
    conditional();
    compare();
    returns();
    symbolic();
    printf("PASS %u A32 P0 arithmetic, conditional flags and return controls\n", checks);
    return 0;
}
