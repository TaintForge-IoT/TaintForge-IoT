/* Native model tests for inconsistent snapshots that a normal guest cannot emit. */
#include "arm_branch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ArmBranchTrace t;
static unsigned checks;

static void expect(const char *reason) {
    ArmBranchResult r = tf_arm_branch_solve(&t);
    if (strcmp(r.status, "unsupported") || strcmp(r.reason, reason)) {
        fprintf(stderr, "LDRB case %u expected %s, got %s (%s)\n",
                checks + 1, reason, r.status, r.reason);
        exit(1);
    }
    ++checks;
}

static void setup(bool thumb) {
    memset(&t, 0, sizeof(t));
    t.address = 0x4000;
    t.length = 1;
    t.bytes[0] = 0x80;
    t.initial[0] = 0x5000;
    t.thumb = thumb;
    t.count = 2;
    /* LDRB r1, [r0], #1 followed by a deliberately selected NOP. */
    t.steps[0] = (ArmBranchStep){
        .pc = 0x1000, .size = 4, .insn = thumb ? 0x1b01f810u : 0xe4d01001u, .nzcv = 3,
        .address = t.initial[0], .load_count = 1, .load_size = 1, .load_values = {0xff},
        .byte = {.base = t.initial[0], .base_after = t.initial[0] + 1, .result = 0xff,
                 .started = true, .checked = true}
    };
    t.steps[1] = (ArmBranchStep){.pc = 0x1004, .size = thumb ? 2 : 4,
                                .insn = thumb ? 0xbf00 : 0xe320f000, .nzcv = 3};
    t.successor = t.steps[1].pc + t.steps[1].size;
    t.final_nzcv = 3;
}

static void test(bool thumb) {
    ArmBranchStep *s = t.steps;
    setup(thumb);
    expect("selected_pc_is_not_conditional_branch");
    s->byte.checked = false;
    expect("byte_load_readback_mismatch");
    setup(thumb);
    s->byte.started = false;
    expect("byte_load_readback_mismatch");
    setup(thumb);
    s->byte.result = 0xffffffff;
    expect("byte_load_readback_mismatch");
    setup(thumb);
    s->byte.result = s->load_values[0] = 0x1ff;
    expect("byte_load_readback_mismatch");
    setup(thumb);
    s->byte.base_after--;
    expect("byte_load_base_mismatch");
    setup(thumb);
    s->address++;
    expect("byte_load_event_address");
    setup(thumb);
    t.steps[1].nzcv ^= 2;
    expect("byte_load_successor");
    setup(thumb);
    t.steps[1].pc += 4;
    expect("byte_load_successor");
    setup(thumb);
    t.address = s->address;
    expect("load_outside_stdin_snapshot");
    t.bytes[0] = 0xff;
    expect("selected_pc_is_not_conditional_branch");
    setup(thumb);
    /* The same byte without a store between the two reads cannot change. */
    s->insn = thumb ? 0x1000f890u : 0xe5d01000u;
    s->byte.base_after = s->byte.base;
    t.steps[2] = t.steps[1];
    t.steps[2].pc += 4;
    t.successor += 4;
    t.steps[1] = *s;
    t.steps[1].pc += 4;
    t.count = 3;
    expect("selected_pc_is_not_conditional_branch");
    t.steps[1].byte.result = t.steps[1].load_values[0] = 0;
    expect("store_readback_mismatch");
    /* No writeback when Rn == Rt, no unprivileged or signed loads. */
    const uint32_t bad[][2] = {
        {0xe4d00001u, 0x0b01f810u}, {0xe4f01001u, 0x1e01f810u},
        {0xe1d010d0u, 0x1000f990u}, {0xe5d0f000u, 0xf000f890u}
    };
    for (unsigned i = 0; i < sizeof(bad)/sizeof(*bad); ++i) {
        ArmByteLoad op;
        s->insn = bad[i][thumb];
        if (tf_arm_ldrb(s, thumb, &op)) exit(1);
        ++checks;
    }
}

int main(void) {
    test(false);
    test(true);
    printf("PASS %u LDRB trace consistency controls\n", checks);
    return 0;
}
