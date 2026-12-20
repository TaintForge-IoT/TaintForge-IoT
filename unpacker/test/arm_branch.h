#ifndef TF_ARM_BRANCH_H
#define TF_ARM_BRANCH_H

#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>

/* One completed stdin read per single-vCPU, single-ISA model segment. */
enum { ARM_BRANCH_BYTES = 64, ARM_BRANCH_STEPS = 256 };
enum { ARM_OBSERVE_STEPS = 512, ARM_OBSERVE_MAX_STEPS = 4096, ARM_OBSERVE_STREAM_BYTES = 64 * 1024 };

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
        uint32_t store_words[THUMB_PUSH_MAX_WORDS]; /* PUSH or STRD, in ascending address order */
    };
    uint32_t store_base;
    uint32_t thread_pointer;
    uint32_t byte_map_result;
    bool has_store, has_store_base, has_thread_pointer;
    uint8_t store_count;
    uint8_t nzcv; /* CPSR[31:28] before this instruction */
    uint8_t load_count, load_size, size; /* event count, event width, instruction width */
} ArmBranchStep;

static inline int tf_thumb_tpidruro_dest(const ArmBranchStep *s) {
    /* MRC p15, 0, Rt, c13, c0, 3. Rt=PC updates flags instead of a GPR. */
    unsigned rt = s->insn >> 28;
    if (s->size != 4 || (s->insn & 0x0fffffffu) != 0x0f70ee1du || rt == 13 || rt == 15)
        return -1;
    return rt;
}

static inline unsigned tf_thumb_pop_list(const ArmBranchStep *s) {
    if (s->size == 2 && (s->insn & ~0x1ffu) == 0xbc00) {
        unsigned list = s->insn & 0xffu;
        return list | (s->insn & 0x100u ? THUMB_POP_PC : 0);
    }
    /* POP of PC alone aliases LDR.W pc,[sp],#4. Multi-register T2
     * admits high registers, but not SP or a simultaneous LR and PC. */
    if (s->size == 4 && s->insn == 0xfb04f85du) return THUMB_POP_PC;
    unsigned list = s->insn >> 16;
    if (s->size == 4 && (s->insn & 0xffffu) == 0xe8bd &&
        !(list & (1u << 13)) && !((list & THUMB_STACK_LR) && (list & THUMB_POP_PC)) &&
        __builtin_popcount(list) >= 2 && __builtin_popcount(list) <= THUMB_POP_MAX_WORDS)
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

typedef struct { unsigned rt, rt2, rn, displacement; } ThumbStorePair;

static inline bool tf_thumb_strd_offset(const ArmBranchStep *s, ThumbStorePair *store) {
    /* Immediate offset (P=1, W=0, L=0). U selects the sign. */
    if (s->size != 4 || (s->insn & 0xff70u) != 0xe940) return false;
    unsigned rn = s->insn & 15, rt = s->insn >> 28, rt2 = (s->insn >> 24) & 15;
    if (rn == 15 || rt == 13 || rt == 15 || rt2 == 13 || rt2 == 15) return false;
    unsigned offset = ((s->insn >> 16) & 255) * 4;
    if (store) *store = (ThumbStorePair){rt, rt2, rn, (s->insn & 0x80) ? offset : 0u - offset};
    return true;
}

typedef struct { unsigned rt, rn, displacement, width; } ThumbStore;

static inline bool tf_thumb_word_store(const ArmBranchStep *s, ThumbStore *store) {
    if (s->size == 4 && (s->insn & 0xffffu) == 0xf8cd) {
        unsigned rt = s->insn >> 28;
        if (rt == 13 || rt == 15) return false;
        if (store) *store = (ThumbStore){rt, 13, (s->insn >> 16) & 0xfff, 4};
        return true;
    }
    if (s->size != 2) return false;
    switch (s->insn & ~0x7ffu) {
    case 0x6000: /* T1: imm5, Rn, Rt */
        if (store) *store = (ThumbStore){s->insn & 7, (s->insn >> 3) & 7, ((s->insn >> 6) & 31) * 4, 4};
        return true;
    case 0x9000: /* T2: Rt, imm8; the base is SP */
        if (store) *store = (ThumbStore){(s->insn >> 8) & 7, 13, (s->insn & 255) * 4, 4};
        return true;
    default:
        return false;
    }
}

static inline bool tf_thumb_store(const ArmBranchStep *s, ThumbStore *store) {
    if (tf_thumb_word_store(s, store)) return true;
    if (s->size == 2 && (s->insn & ~0x7ffu) == 0x7000) {
        if (store) *store = (ThumbStore){s->insn & 7, (s->insn >> 3) & 7, (s->insn >> 6) & 31, 1};
        return true;
    }
    /* STRB immediate with a negative imm8 and no writeback (P=1,U=W=0). */
    if (s->size != 4 || (s->insn & 0x0f00fff0u) != 0x0c00f800u) return false;
    unsigned rn = s->insn & 15, rt = s->insn >> 28;
    if (rn == 15 || rt == 13 || rt == 15) return false;
    if (store) *store = (ThumbStore){rt, rn, 0u - ((s->insn >> 16) & 255), 1};
    return true;
}

/* Byte offsets of explicit operands, IT predicates and effective addresses. */
typedef struct { uint64_t data, predicate, address; } ArmSources;
/* In a long stream a bit names one input byte used by this model segment.
 * The table makes that bit meaningful after the input buffer is refilled. */
typedef struct {
    uint32_t count, offsets[ARM_BRANCH_BYTES];
} ArmSourceMap;

/* A verified byte write with one absolute input source, retained at its address. */
typedef struct { uint32_t address, offset; uint8_t value; } ArmCarriedByte;
/* A byte-to-bits function at a verified decoder boundary. Unmapped bytes have UINT16_MAX. */
typedef struct {
    uint32_t load_pc, result_pc;
    uint16_t values[256];
    uint8_t reg, bits;
} ArmByteMap;
typedef struct {
    uint32_t pc, address;
    ArmSources sources;
    uint8_t value;
    bool store, external_data;
} ArmByteAccess;

typedef struct {
    uint32_t address, length, initial[15], final[15], count, successor;
    bool thumb, mark_window_inputs;
    uint32_t observation_steps; /* zero retains the normal 512-step window */
    uint32_t stream_offset;
    uint16_t retained, external_at_refill;
    ArmSources prior_sources[15];
    ArmSourceMap prior_map;
    const uint8_t *read_snapshot; /* observation only, length bytes */
    const ArmCarriedByte *carried;
    uint32_t carried_count;
    bool after_eof;
    const ArmByteMap *byte_map;
    uint8_t final_nzcv;
    uint8_t bytes[ARM_BRANCH_BYTES];
    ArmBranchStep steps[ARM_OBSERVE_MAX_STEPS];
} ArmBranchTrace;

static inline unsigned tf_arm_window_limit(const ArmBranchTrace *t, bool observe) {
    if (observe && t->observation_steps) {
        if (!t->thumb || t->mark_window_inputs || t->observation_steps > ARM_OBSERVE_MAX_STEPS) return 0;
        return t->observation_steps;
    }
    return tf_arm_trace_limit(observe);
}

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
    ArmItPredicate predicates[ARM_OBSERVE_MAX_STEPS];
    ArmCmnFlags cmn[ARM_OBSERVE_MAX_STEPS];
    uint32_t count, cmn_count;
    uint16_t external_data; /* register bits with data from before the window */
    uint32_t carried_count, byte_access_count, byte_map_matches;
    ArmCarriedByte carried[ARM_BRANCH_BYTES];
    ArmByteAccess byte_accesses[ARM_OBSERVE_MAX_STEPS];
} ArmRegisterObservation;

/* An unsupported observation clears the result buffer. */
ArmBranchResult tf_arm_observe_registers(const ArmBranchTrace *trace, ArmRegisterObservation *out);
ArmBranchResult tf_arm_branch_solve(const ArmBranchTrace *trace);
int tf_arm_branch_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv);

#endif
