/* Wrong addresses and predicates can leave all final register values equal. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmRegisterObservation out;
static unsigned cases;

static void expect(const ArmBranchTrace *t, const char *reason) {
    ArmBranchResult result = tf_arm_observe_registers(t, &out);
    bool ok = !strcmp(reason, "concrete_prefix_verified");
    if (strcmp(result.reason, reason) || strcmp(result.status, ok ? "observed_registers" : "unsupported")) {
        fprintf(stderr, "case %u: expected %s, got %s/%s\n", cases + 1, reason, result.status, result.reason);
        exit(1);
    }
    if (!ok) {
        if (out.count) exit(1);
        for (unsigned i = 0; i < 15; i++)
            if (out.registers[i].data || out.registers[i].predicate || out.registers[i].address) exit(1);
    }
    cases++;
}

static void literal(void) {
    ArmBranchTrace t = {.thumb = true, .length = 1, .address = 0x20000, .count = 1,
                        .successor = 0x110a8, .final = {[3] = 0x20000},
                        .steps = {{.pc = 0x110a6, .size = 2, .insn = 0x4b2b, /* ldr r3,[pc,#172] */
                                   .load_size = 4, .address = 0x11154, .load_value = 0x20000}}};
    expect(&t, "concrete_prefix_verified");
    t.final[3]++;
    expect(&t, "observed_prefix_mismatch");
    t.final[3]--;
    t.steps[0].address += 4;
    expect(&t, "literal_address_mismatch");
    t.steps[0].address -= 4;
    t.address = t.steps[0].address + 3;
    expect(&t, "literal_overlaps_stdin");
    t.address = 0x20000;
    t.steps[0].insn = 0x680b; /* ldr r3,[r1] */
    expect(&t, "unsupported_word_load");
}

static void indexed(void) {
    ArmBranchTrace t = {.thumb = true, .length = 3, .address = 0x20000, .count = 2,
                        .successor = 0x1004, .bytes = {1, 7, 7}, .initial = {[1] = 0x20000},
                        .final = {[0] = 7, [1] = 0x20000, [3] = 1}, .steps = {
                            {.pc = 0x1000, .size = 2, .insn = 0x780b, /* ldrb r3,[r1] */
                             .load_size = 1, .address = 0x20000, .load_value = 1},
                            {.pc = 0x1002, .size = 2, .insn = 0x5cc8, /* ldrb r0,[r1,r3] */
                             .load_size = 1, .address = 0x20001, .load_value = 7}}};
    expect(&t, "concrete_prefix_verified");
    if (out.registers[0].data != 2 || out.registers[0].address != 1 || out.registers[0].predicate) exit(1);
    t.steps[1].address++; /* the other byte is also 7 */
    expect(&t, "observed_prefix_mismatch");
}

static void predicate(void) {
    ArmBranchTrace t = {.thumb = true, .length = 1, .address = 0x20000, .count = 4, .successor = 0x1008,
                        .bytes = {1}, .initial = {[1] = 0x20000}, .final = {[1] = 0x20000, [2] = 1},
                        .steps = {{.pc = 0x1000, .size = 2, .insn = 0x780a, /* ldrb r2,[r1] */
                                   .load_size = 1, .address = 0x20000, .load_value = 1},
                                  {.pc = 0x1002, .size = 2, .insn = 0x2a01}, /* cmp r2,#1 */
                                  {.pc = 0x1004, .size = 2, .insn = 0xbf08, .zero_flag = true}, /* it eq */
                                  {.pc = 0x1006, .size = 2, .insn = 0x2000, .zero_flag = true}}};
    expect(&t, "concrete_prefix_verified");
    if (out.count != 1 || out.predicates[0].sources.data != 1 || !out.predicates[0].zero) exit(1);
    t.steps[2].zero_flag = t.steps[3].zero_flag = false; /* moveq r0,#0 would preserve the prior zero */
    expect(&t, "observed_prefix_mismatch");
}

int main(void) {
    literal();
    indexed();
    predicate();
    printf("{\"status\":\"PASS\",\"cases\":%u}\n", cases);
    return 0;
}
