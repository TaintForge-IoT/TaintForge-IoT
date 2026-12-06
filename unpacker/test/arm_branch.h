#ifndef TF_ARM_BRANCH_H
#define TF_ARM_BRANCH_H

#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>

/* One completed stdin read per single-vCPU, single-ISA model segment. */
enum { ARM_BRANCH_BYTES = 64, ARM_BRANCH_STEPS = 256 };
enum { ARM_OBSERVE_STEPS = 512, ARM_OBSERVE_STREAM_BYTES = 64 * 1024 };

static inline unsigned tf_arm_trace_limit(bool observe) {
    return observe ? ARM_OBSERVE_STEPS : ARM_BRANCH_STEPS;
}
enum { THUMB_POP_MAX_WORDS = 9, THUMB_PUSH_MAX_WORDS = 14, THUMB_POP_PC = 1u << 15, THUMB_STACK_LR = 1u << 14 };
typedef struct {
    uint32_t pc, insn, address;
    /* In ascending address order. A single U64 event fills two slots. */
    uint32_t load_values[THUMB_POP_MAX_WORDS];
    union {
        uint32_t store_value;
        uint32_t store_words[THUMB_PUSH_MAX_WORDS]; /* PUSH, in ascending address order */
    };
    uint32_t store_base;
    bool has_store, has_store_base;
    uint8_t push_count;
    uint8_t nzcv; /* CPSR[31:28] before this instruction */
    uint8_t load_count, load_size, size; /* event count, event width, instruction width */
} ArmBranchStep;

static inline unsigned tf_thumb_pop_list(const ArmBranchStep *s) {
    if (s->size == 2 && (s->insn & ~0x1ffu) == 0xbc00) {
        unsigned list = s->insn & 0xffu;
        return list | (s->insn & 0x100u ? THUMB_POP_PC : 0);
    }
    /* Thumb LDMIA with SP writeback, low registers and LR. */
    unsigned list = s->insn >> 16;
    if (s->size == 4 && (s->insn & 0xffffu) == 0xe8bd &&
        (list & THUMB_STACK_LR) && (list & 0xffu) && !(list & ~(THUMB_STACK_LR | 0xffu)))
        return list;
    return 0;
}

static inline unsigned tf_thumb_push_list(const ArmBranchStep *s) {
    if (s->size == 2 && (s->insn & ~0x1ffu) == 0xb400)
        return (s->insn & 0xffu) | (s->insn & 0x100u ? THUMB_STACK_LR : 0);
    /* T2 aliases STMDB sp!, with at least two of R0-R12 and LR. */
    unsigned list = s->insn >> 16;
    if (s->size == 4 && (s->insn & 0xffffu) == 0xe92d &&
        !(list & ~(THUMB_STACK_LR | 0x1fffu)) && __builtin_popcount(list) >= 2)
        return list;
    return 0;
}

static inline bool tf_thumb_ldrd_offset(const ArmBranchStep *s) {
    /* T1 immediate, P=1, W=0, L=1 and a register base (not a PC literal). */
    return s->size == 4 && (s->insn & 0xff70) == 0xe950 && (s->insn & 15) != 15;
}

typedef struct { unsigned rt, rn, displacement; } ThumbWordStore;

static inline bool tf_thumb_word_store(const ArmBranchStep *s, ThumbWordStore *store) {
    if (s->size == 4 && (s->insn & 0xffffu) == 0xf8cd) {
        unsigned rt = s->insn >> 28;
        if (rt == 13 || rt == 15) return false;
        if (store) *store = (ThumbWordStore){rt, 13, (s->insn >> 16) & 0xfff};
        return true;
    }
    if (s->size != 2) return false;
    switch (s->insn & ~0x7ffu) {
    case 0x6000: /* T1: imm5, Rn, Rt */
        if (store) *store = (ThumbWordStore){s->insn & 7, (s->insn >> 3) & 7, ((s->insn >> 6) & 31) * 4};
        return true;
    case 0x9000: /* T2: Rt, imm8; the base is SP */
        if (store) *store = (ThumbWordStore){(s->insn >> 8) & 7, 13, (s->insn & 255) * 4};
        return true;
    default:
        return false;
    }
}

/* Byte offsets of explicit operands, IT predicates and effective addresses. */
typedef struct { uint64_t data, predicate, address; } ArmSources;
/* In a long stream a bit names one input byte used by this model segment.
 * The table makes that bit meaningful after the input buffer is refilled. */
typedef struct {
    uint32_t count, offsets[ARM_BRANCH_BYTES];
} ArmSourceMap;

typedef struct {
    uint32_t address, length, initial[15], final[15], count, successor;
    bool thumb, mark_window_inputs;
    uint32_t stream_offset;
    uint16_t retained, external_at_refill;
    ArmSources prior_sources[15];
    ArmSourceMap prior_map;
    const uint8_t *read_snapshot; /* observation only, length bytes */
    uint8_t final_nzcv;
    uint8_t bytes[ARM_BRANCH_BYTES];
    ArmBranchStep steps[ARM_OBSERVE_STEPS];
} ArmBranchTrace;

static inline const uint8_t *tf_arm_read_bytes(const ArmBranchTrace *t) {
    return t->read_snapshot ? t->read_snapshot : t->bytes;
}

typedef struct {
    const char *status, *reason;
    uint32_t pc, compare_pc, destination, fallthrough, prefix_branches;
    bool taken;
    uint64_t offsets, observed_offsets;
    uint32_t it_blocks, it_slots, it_executed;
    uint8_t candidate[ARM_BRANCH_BYTES];
} ArmBranchResult;

typedef struct {
    uint32_t pc, compare_pc;
    bool zero, uses_carry, carry;
    uint8_t base_condition; /* even ARM condition code for this IT block */
    bool base_taken;
    ArmSources sources;
} ArmItPredicate;
typedef struct {
    uint32_t pc;
    uint8_t nzcv;
    ArmSources operand;
} ArmCmnFlags;
typedef struct {
    ArmSources registers[15];
    ArmSourceMap source_map;
    ArmItPredicate predicates[ARM_OBSERVE_STEPS];
    ArmCmnFlags cmn[ARM_OBSERVE_STEPS];
    uint32_t count, cmn_count;
    uint16_t external_data; /* register bits with data from before the window */
} ArmRegisterObservation;

/* An unsupported observation clears the result buffer. */
ArmBranchResult tf_arm_observe_registers(const ArmBranchTrace *trace, ArmRegisterObservation *out);
ArmBranchResult tf_arm_branch_solve(const ArmBranchTrace *trace);
int tf_arm_branch_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv);

#endif
