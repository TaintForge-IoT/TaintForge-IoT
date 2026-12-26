/* Model-only regression checks for the post-read ARM window. */
#include "arm_branch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checked;
static ArmBranchTrace t;

static void reset(bool thumb) {
    memset(&t, 0, sizeof(t));
    t.address = 0x4000;
    t.length = 1;
    t.thumb = thumb;
    t.successor = 0x1000;
}

static ArmBranchStep *step(uint32_t op, unsigned flags) {
    ArmBranchStep *s = &t.steps[t.count++];
    *s = (ArmBranchStep){.pc=t.successor, .size=t.thumb && op < 65536 ? 2 : 4,
                         .insn=op, .nzcv=flags};
    t.successor += s->size;
    return s;
}

static void compare(unsigned reg, unsigned value, unsigned flags) {
    step(t.thumb ? 0x2800u | (reg << 8) | value : 0xe3500000u | (reg << 16) | value, flags);
    step(t.thumb ? 0xd000 : 0x0a000000, 6);
    t.final_nzcv = 6;
    t.successor += t.thumb ? 2 : 4;
}

static void expect(const char *error) {
    ArmBranchResult r = tf_arm_branch_solve(&t);
    const char *status = error ? "unsupported" : "no_input_dependency";
    const char *reason = error ? error : "fixed_condition";
    if (strcmp(r.status, status) || strcmp(r.reason, reason)) {
        fprintf(stderr, "memory check %u expected %s/%s got %s/%s\n",
                checked + 1, status, reason, r.status, r.reason);
        exit(1);
    }
    ++checked;
}

static void loads(void) {
    const struct { bool thumb; unsigned op, rn, rt, count; } cases[] = {
        {false, 0xe4923004, 2, 3, 1}, /* LDR r3,[r2],#4 */
        {true, 0x1b04f85c, 12, 1, 1}, /* LDR.W r1,[ip],#4 */
        {true, 0xc910, 1, 4, 1},      /* LDM r1!,{r4} */
        {false, 0xe8994001, 9, 0, 2}, /* LDM r9,{r0,lr} */
        {false, 0xe1c000d0, 0, 0, 2}, /* LDRD r0,r1,[r0] */
        {false, 0xe7106003, 0, 6, 1}, /* LDR r6,[r0,-r3] */
    };
    for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) {
        reset(cases[i].thumb);
        ArmBranchStep *s=step(cases[i].op, 0);
        t.initial[cases[i].rn] = s->address = 0x5000;
        if (i==5) { t.initial[0] += 4; t.initial[3] = 4; }
        s->load_count = cases[i].count;
        s->load_size = 4;
        s->load_values[0] = 7;
        s->load_values[1] = 17;
        compare(cases[i].rt, 7, 0);
        expect(NULL);
        s->address++;
        expect("word_load_range");
        s->address--;
        --s->load_count;
        expect("incomplete_word_load");
        ++s->load_count;
        t.steps[1].nzcv = 2;
        expect("transfer_successor_mismatch");
        t.steps[1].nzcv = 0;
        if (i==4) {
            s->load_count=1;
            s->load_size=8;
            expect(NULL);
        }
    }
}

static void stores(void) {
    const struct { bool thumb; unsigned op, rn, rt, disp, index, width; } cases[] = {
        {true, 0x60a2, 4, 2, 8, 0, 4},
        {true, 0x9400, 13, 4, 0, 0, 4},
        {true, 0x0ff8f8cc, 12, 0, 4088, 0, 4},
        {true, 0x7001, 0, 1, 0, 0, 1},
        {true, 0x5101, 0, 1, 4, 4, 4},
        {true, 0x54a3, 4, 3, 4, 4, 1},
        {false, 0xe6c31002, 3, 1, 0, 4, 1},
        {true, 0x0b01f803, 3, 0, 0, 1, 1},
    };
    for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) {
        reset(cases[i].thumb);
        ArmBranchStep *s=step(cases[i].op, 0);
        s->has_store = s->has_store_base = true;
        t.initial[cases[i].rn] = s->store_base = 0x5000;
        t.initial[cases[i].rt] = 0x107;
        s->store_index = cases[i].index;
        if (s->store_index==4) t.initial[i==4 ? 4 : 2] = 4;
        s->store_value = cases[i].width == 1 ? 7 : 0x107;
        s->address = s->store_base + cases[i].disp;
        compare(6,0,0);
        expect(NULL);
        s->store_value ^= 1;
        expect("word_store_value_mismatch");
        s->store_value ^= 1;
        s->address += 4;
        expect("store_address_mismatch");
        s->address -= 4;
        t.address = s->address;
        expect("store_range");
    }
    reset(true);
    ArmBranchStep *s=step(0x2206e9cd,0);
    t.initial[13]=s->store_base=0x5000;
    s->address=0x5018;
    s->has_store=s->has_store_base=true;
    s->store_count=2;
    compare(6,0,0);
    expect(NULL);
    s->store_words[1]++;
    expect("word_store_value_mismatch");
    s->store_count=1;
    expect("incomplete_doubleword_store");
}

static void predicate(void) {
    for (unsigned exec=0; exec<2; ++exec) {
        reset(false);
        t.initial[4]=0x5000;
        t.initial[0]=exec;
        step(0xe3500000,0);
        unsigned flags=exec ? 2 : 6;
        ArmBranchStep *load=step(0x15943004,flags);
        ArmBranchStep *store=step(0x15842004,flags);
        if (exec) {
            load->address=store->address=0x5004;
            load->load_size=4;
            load->load_count=1;
            store->has_store=store->has_store_base=true;
            store->store_base=0x5000;
        }
        compare(3,0,flags);
        expect(NULL);
        store->has_store=!exec;
        expect(exec ? "missing_or_mixed_store" : "unexpected_predicated_store");
        store->has_store=exec;
        load->load_count=!exec;
        expect(exec ? "incomplete_word_load" : "unexpected_predicated_load");
    }
}

static ArmBranchStep *read_byte(unsigned op, uint32_t address, unsigned data) {
    ArmBranchStep *s = step(op, 0);
    s->address = s->byte.base = s->byte.base_after = address;
    s->load_size = s->load_count = 1;
    s->byte.started = s->byte.checked = true;
    s->load_values[0] = s->byte.result = data;
    return s;
}

static void write_byte(unsigned op, uint32_t address, unsigned data) {
    ArmBranchStep *s = step(op, 0);
    s->address = s->store_base = address;
    s->has_store = s->has_store_base = true;
    s->store_value = data;
    if (!t.thumb) s->store_index = 1;
}

static void byte_reload(void) {
    /* LDRB r1,[r0] reads stdin. STRB r1,[r3] writes a separate byte.
     * Reload through r4, checking both symbolic data and a fixed overwrite. */
    for (unsigned thumb=0; thumb<2; ++thumb) {
        for (unsigned overwrite=0; overwrite<2; ++overwrite) {
            reset(thumb);
            t.initial[0] = t.address;
            t.initial[2] = 1;
            t.initial[3] = t.initial[4] = t.initial[7] = 0x5000;
            t.initial[6] = 7;
            t.bytes[0] = 7;
            read_byte(thumb ? 0x7801 : 0xe5d01000, t.address, 7);
            write_byte(thumb ? 0x7019 : 0xe6c31002, 0x5000, 7);
            if (overwrite) write_byte(thumb ? 0x701e : 0xe6c76002, 0x5000, 7);
            ArmBranchStep *load = read_byte(thumb ? 0x7825 : 0xe5d45000, 0x5000, 7);
            compare(5, 7, 0);
            if (overwrite) expect(NULL);
            else {
                ArmBranchResult r = tf_arm_branch_solve(&t);
                if (strcmp(r.status, "boundary_witness") || r.offsets != 1 || r.candidate[0] == 7) {
                    fprintf(stderr, "%s STRB reload lost the input byte, got %s/%s\n",
                            thumb ? "Thumb" : "A32", r.status, r.reason);
                    exit(1);
                }
                ++checked;
            }
            load->load_values[0] = load->byte.result = 8;
            expect("store_readback_mismatch");
        }
    }
}

int main(void) {
    loads();
    stores();
    predicate();
    byte_reload();
    printf("PASS %u ARM P1 transfer controls\n", checked);
    return 0;
}
