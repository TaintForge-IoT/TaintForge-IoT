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
enum { ARM_POP_MAX_WORDS = 14, ARM_PUSH_MAX_WORDS = 14, ARM_POP_PC = 1u << 15, ARM_STACK_LR = 1u << 14 };
typedef struct {
    uint32_t pc, insn, address;
    /* LDRB operands before the access, followed by the two readbacks. */
    struct {
        uint32_t base, index, result, base_after;
        bool started, checked;
    } byte;
    /* In ascending address order. A single U64 event fills two slots. */
    uint32_t load_values[ARM_POP_MAX_WORDS];
    union {
        uint32_t store_value;
        uint32_t store_words[ARM_PUSH_MAX_WORDS]; /* PUSH or STRD, in ascending address order */
    };
    uint32_t store_base, store_index;
    uint32_t thread_pointer;
    uint32_t byte_map_result;
    bool has_store, has_store_base, has_thread_pointer;
    uint8_t store_count;
    uint8_t nzcv; /* CPSR[31:28] before this instruction */
    uint8_t load_count, load_size, size; /* event count, event width, instruction width */
} ArmBranchStep;

/* Only unconditional, same-ISA LDRB with immediate or unshifted positive
 * register offset. The address of a post-indexed access is the old Rn. */
typedef struct {
    unsigned rt, rn;
    int rm;  /* -1 for an immediate */
    int32_t displacement;
    bool writeback, post;
} ArmByteLoad;

static inline bool tf_arm_ldrb(const ArmBranchStep *s, bool thumb, ArmByteLoad *out) {
    uint32_t op = s->insn;
    ArmByteLoad b = {.rm = -1};
    if (!thumb && s->size == 4 && (op & 0xfc500000u) == 0xe4500000u) {
        b.rn = (op >> 16) & 15;
        b.rt = (op >> 12) & 15;
        b.post = !(op & (1u << 24));
        if (b.post && (op & (1u << 21))) return false; /* LDRBT */
        b.writeback = b.post || (op & (1u << 21));
        if (op & (1u << 25)) {
            if (b.writeback || (op & 0xff0u) || !(op & (1u << 23))) return false;
            b.rm = op & 15;
        } else {
            b.displacement = op & 4095;
            if (!(op & (1u << 23))) b.displacement = -b.displacement;
        }
    } else if (thumb && s->size == 2 && (op & 0xf800u) == 0x7800u) {
        b.rt = op & 7;
        b.rn = (op >> 3) & 7;
        b.displacement = (op >> 6) & 31;
    } else if (thumb && s->size == 2 && (op & 0xfe00u) == 0x5c00u) {
        b.rt = op & 7;
        b.rn = (op >> 3) & 7;
        b.rm = (op >> 6) & 7;
    } else if (thumb && s->size == 4 && (op & 0xff70u) == 0xf810u) {
        b.rt = op >> 28;
        b.rn = op & 15;
        if (op & 0x80u) {
            b.displacement = (op >> 16) & 4095;
        } else if (op & (1u << 27)) {
            b.post = !(op & (1u << 26));
            b.writeback = op & (1u << 24);
            bool add = op & (1u << 25);
            if (!b.writeback && (b.post || add)) return false;
            b.displacement = (op >> 16) & 255;
            if (!add) b.displacement = -b.displacement;
        } else {
            if (op & 0x0ff00000u) return false;
            b.rm = (op >> 16) & 15;
        }
    } else return false;
    if (b.rn == 15 || b.rt == 13 || b.rt == 15 || b.rm == 13 || b.rm == 15 ||
        (b.writeback && b.rt == b.rn)) return false;
    *out = b;
    return true;
}

static inline int tf_thumb_tpidruro_dest(const ArmBranchStep *s) {
    /* MRC p15, 0, Rt, c13, c0, 3. Rt=PC updates flags instead of a GPR. */
    unsigned rt = s->insn >> 28;
    if (s->size != 4 || (s->insn & 0x0fffffffu) != 0x0f70ee1du || rt == 13 || rt == 15)
        return -1;
    return rt;
}

/* Decode only unconditional LDMIA sp! and post-increment LDR aliases.
 * Reject loading SP itself or simultaneous LR and PC. */
static inline unsigned tf_arm_pop_list(const ArmBranchStep *s, bool thumb, bool observe) {
    if (observe && !thumb) return 0;
    if (thumb && s->size == 2 && (s->insn & ~0x1ffu) == 0xbc00) {
        unsigned list = s->insn & 0xffu;
        return list | (s->insn & 0x100u ? ARM_POP_PC : 0);
    }
    if (s->size != 4) return 0;
    /* Single-register aliases of LDR Rt,[sp],#4. */
    if (thumb ? (s->insn & 0x0fffffffu) == 0x0b04f85du :
                (s->insn & 0xffff0fffu) == 0xe49d0004u) {
        unsigned rt = thumb ? s->insn >> 28 : (s->insn >> 12) & 15;
        if (rt == 13 || (observe && rt != 15)) return 0;
        return 1u << rt;
    }
    /* LDMIA sp!,{...} (A1 AL or T2). Preserve the register-observation
     * profile's nine-word bound, including its PC-only alias above. */
    if (thumb ? (s->insn & 0xffffu) != 0xe8bdu : (s->insn >> 16) != 0xe8bdu) return 0;
    unsigned list = thumb ? s->insn >> 16 : s->insn & 0xffffu;
    unsigned count = __builtin_popcount(list);
    if ((list & (1u << 13)) || ((list & ARM_STACK_LR) && (list & ARM_POP_PC)) ||
        count < (thumb ? 2u : 1u) || count > (observe ? 9u : ARM_POP_MAX_WORDS))
        return 0;
    return list;
}

/* The callback and the standalone model must agree on the same-ISA edge.
 * An instruction callback reports the aligned PC, without the Thumb tag. */
static inline const char *tf_arm_pop_effect(const ArmBranchStep *s, unsigned list, bool thumb,
                                            uint32_t next, uint8_t next_nzcv) {
    unsigned count = __builtin_popcount(list);
    if (!count || count > ARM_POP_MAX_WORDS || s->load_size != 4 || s->load_count != count)
        return "incomplete_stack_pop";
    if ((s->address & 3) || s->address > UINT32_MAX - 4 * count) return "stack_pop_address";
    if (list & ARM_POP_PC) {
        if ((next & (thumb ? 1u : 3u)) || s->load_values[count - 1] != (next | (uint32_t)thumb))
            return "stack_pop_successor_mismatch";
    } else if (next != s->pc + s->size) {
        return "nonsequential_instruction";
    }
    return s->nzcv != next_nzcv ? "stack_pop_changed_flags" : NULL;
}

typedef struct { unsigned rt, rn; int32_t disp; } ArmWordLoad;

/* ARM uses the address of the current instruction plus eight. Thumb uses
 * Align(PC,4), including when a 32-bit instruction starts at offset two. */
static inline uint32_t tf_arm_literal_base(const ArmBranchStep *s, bool thumb) {
    return thumb ? (s->pc + 4u) & ~3u : s->pc + 8u;
}

/* Unconditional LDR with immediate displacement, without writeback.
 * Rn == 15 denotes a literal pool, never an index into the GPR array. */
static inline bool tf_arm_ldr_imm(const ArmBranchStep *s, bool thumb, ArmWordLoad *out) {
    uint32_t op = s->insn;
    ArmWordLoad load;
    if (!thumb && s->size == 4 && (op & 0xff700000u) == 0xe5100000u) {
        /* A1, P=1, W=0, U selects the sign. */
        load = (ArmWordLoad){(op >> 12) & 15, (op >> 16) & 15, op & 0xfff};
        if (!(op & (1u << 23))) load.disp = -load.disp;
    } else if (thumb && s->size == 2 && (op & ~0x7ffu) == 0x4800) {
        load = (ArmWordLoad){(op >> 8) & 7, 15, (op & 255) * 4};
    } else if (thumb && s->size == 4 && (op & 0xff7fu) == 0xf85fu) {
        /* Literal T2 has an unsigned imm12 and a separate U bit. */
        load = (ArmWordLoad){op >> 28, 15, (op >> 16) & 0xfff};
        if (!(op & 0x80u)) load.disp = -load.disp;
    } else if (thumb && s->size == 2 && (op & ~0x7ffu) == 0x6800) {
        load = (ArmWordLoad){op & 7, (op >> 3) & 7, ((op >> 6) & 31) * 4};
    } else if (thumb && s->size == 2 && (op & ~0x7ffu) == 0x9800) {
        load = (ArmWordLoad){(op >> 8) & 7, 13, (op & 255) * 4};
    } else if (thumb && s->size == 4 && (op & 0xfff0u) == 0xf8d0) {
        load = (ArmWordLoad){op >> 28, op & 15, (op >> 16) & 0xfff};
    } else if (thumb && s->size == 4 && (op & 0x0f00fff0u) == 0x0c00f850u) {
        /* T4, P=1, U=W=0. */
        load = (ArmWordLoad){op >> 28, op & 15, -(int32_t)((op >> 16) & 255)};
    } else {
        return false;
    }
    if (load.rt == 13 || load.rt == 15) return false;
    if (out) *out = load;
    return true;
}

static inline unsigned tf_thumb_push_list(const ArmBranchStep *s) {
    if (s->size == 2 && (s->insn & ~0x1ffu) == 0xb400)
        return (s->insn & 0xffu) | (s->insn & 0x100u ? ARM_STACK_LR : 0);
    /* T2 aliases STMDB sp!, with at least two of R0-R12 and LR. */
    unsigned list = s->insn >> 16;
    if (s->size == 4 && (s->insn & 0xffffu) == 0xe92d &&
        !(list & ~(ARM_STACK_LR | 0x1fffu)) && __builtin_popcount(list) >= 2)
        return list;
    return 0;
}

/* Keep register observation on the original Thumb subset. The stdin
 * trace additionally accepts A32 STMDB sp! and STR Rt,[sp,#-4]! aliases. */
static inline unsigned tf_arm_push_list(const ArmBranchStep *s, bool thumb, bool observe) {
    unsigned list = thumb ? tf_thumb_push_list(s) : 0;
    if (list || observe || s->size != 4) return list;
    if (!thumb && (s->insn >> 16) == 0xe92du) {
        list = s->insn & 0xffffu;
        return list & ~0x5fffu ? 0 : list;
    }
    if (thumb ? (s->insn & 0x0fffffffu) == 0x0d04f84du :
                (s->insn & 0xffff0fffu) == 0xe52d0004u) {
        unsigned rt = thumb ? s->insn >> 28 : (s->insn >> 12) & 15u;
        if (rt != 13 && rt != 15) return 1u << rt;
    }
    return 0;
}

static inline const char *tf_arm_push_effect(const ArmBranchStep *s, unsigned list,
                                             uint32_t next, uint8_t next_nzcv) {
    unsigned count = __builtin_popcount(list), bytes = count * 4;
    if (!count || count > ARM_PUSH_MAX_WORDS || !s->has_store || s->store_count != count ||
        s->load_size || s->load_count) return "incomplete_stack_push";
    if (!s->has_store_base || (s->store_base & 3) || s->store_base < bytes ||
        s->address != s->store_base - bytes) return "stack_push_address";
    if (next != s->pc + s->size || s->nzcv != next_nzcv) return "stack_push_successor";
    return NULL;
}

typedef struct { unsigned rt, rt2, rn, displacement; } ThumbPair;

/* T1 immediate offset (P=1, W=0), U selects the sign. */
static inline bool tf_thumb_pair_offset(const ArmBranchStep *s, bool load, ThumbPair *out) {
    if (s->size != 4 || (s->insn & 0xff70u) != (load ? 0xe950u : 0xe940u)) return false;
    unsigned rn = s->insn & 15, rt = s->insn >> 28, rt2 = (s->insn >> 24) & 15;
    if (rn == 15 || rt == 13 || rt == 15 || rt2 == 13 || rt2 == 15 || (load && rt == rt2))
        return false;
    unsigned offset = ((s->insn >> 16) & 255) * 4;
    if (out) *out = (ThumbPair){rt, rt2, rn, (s->insn & 0x80) ? offset : 0u - offset};
    return true;
}

static inline bool tf_thumb_ldrd_offset(const ArmBranchStep *s, ThumbPair *out) {
    return tf_thumb_pair_offset(s, true, out);
}

static inline bool tf_thumb_strd_offset(const ArmBranchStep *s, ThumbPair *out) {
    return tf_thumb_pair_offset(s, false, out);
}

typedef struct { unsigned rt, rn, displacement, width; } ArmStore;

static inline bool tf_a32_str_imm(const ArmBranchStep *s, ArmStore *out) {
    /* STR A1, AL, immediate displacement, no writeback. */
    if (s->size != 4 || (s->insn & 0xff700000u) != 0xe5000000u) return false;
    unsigned rt = (s->insn >> 12) & 15, rn = (s->insn >> 16) & 15;
    if (rt == 15 || rn == 15) return false;
    unsigned offset = s->insn & 0xfffu;
    if (out) *out = (ArmStore){rt, rn, (s->insn & (1u << 23)) ? offset : 0u - offset, 4};
    return true;
}

static inline bool tf_thumb_word_store(const ArmBranchStep *s, ArmStore *store) {
    if (s->size == 4 && (s->insn & 0xffffu) == 0xf8cd) {
        unsigned rt = s->insn >> 28;
        if (rt == 13 || rt == 15) return false;
        if (store) *store = (ArmStore){rt, 13, (s->insn >> 16) & 0xfff, 4};
        return true;
    }
    if (s->size != 2) return false;
    switch (s->insn & ~0x7ffu) {
    case 0x6000: /* T1: imm5, Rn, Rt */
        if (store) *store = (ArmStore){s->insn & 7, (s->insn >> 3) & 7, ((s->insn >> 6) & 31) * 4, 4};
        return true;
    case 0x9000: /* T2: Rt, imm8; the base is SP */
        if (store) *store = (ArmStore){(s->insn >> 8) & 7, 13, (s->insn & 255) * 4, 4};
        return true;
    default:
        return false;
    }
}

static inline bool tf_thumb_store(const ArmBranchStep *s, ArmStore *store) {
    if (tf_thumb_word_store(s, store)) return true;
    if (s->size == 2 && (s->insn & ~0x7ffu) == 0x7000) {
        if (store) *store = (ArmStore){s->insn & 7, (s->insn >> 3) & 7, (s->insn >> 6) & 31, 1};
        return true;
    }
    /* STRB immediate with a negative imm8 and no writeback (P=1,U=W=0). */
    if (s->size != 4 || (s->insn & 0x0f00fff0u) != 0x0c00f800u) return false;
    unsigned rn = s->insn & 15, rt = s->insn >> 28;
    if (rn == 15 || rt == 13 || rt == 15) return false;
    if (store) *store = (ArmStore){rt, rn, 0u - ((s->insn >> 16) & 255), 1};
    return true;
}

/* Extra transfers for the branch profile. Decode exact encodings here so
 * the collector and the model agree on width, predicate and writeback. */
typedef enum {
    TF_WORD_NE, TF_WORD_POST, TF_WORD_MINUS_REG, TF_WORD_PAIR, TF_WORD_LDM
} ArmTransferForm;
typedef struct {
    ArmTransferForm form;
    unsigned rn, rt, rt2, rm, words, advance;
    uint32_t displacement;
} ArmTransfer;

static inline bool tf_arm_transfer(const ArmBranchStep *s, bool thumb, ArmTransfer *out) {
    uint32_t op = s->insn;
    ArmTransfer t = {.rn = (op >> 16) & 15, .rt = (op >> 12) & 15, .words = 1};
    if (!thumb && s->size == 4) {
        if ((op & 0xfff00000u) == 0x15900000u) {
            t.form = TF_WORD_NE; /* LDRNE Rt,[Rn,#imm12] */
            t.displacement = op & 4095;
        } else if ((op & 0xfff00fffu) == 0xe4900004u) {
            t.form = TF_WORD_POST;
            t.advance = 4;
        } else if ((op & 0xfff00ff0u) == 0xe7100000u) {
            t.form = TF_WORD_MINUS_REG;
            t.rm = op & 15;
            if (t.rm == 13 || t.rm == 15) return false;
        } else if ((op & 0xfff00fffu) == 0xe1c000d0u) {
            /* A1 immediate LDRD with zero offset. */
            if (t.rt & 1) return false;
            t.form = TF_WORD_PAIR;
            t.words = 2;
            t.rt2 = t.rt + 1;
        } else if ((op & 0xfff00000u) == 0xe8900000u && __builtin_popcount(op & 65535) == 2) {
            t.form = TF_WORD_LDM;
            t.words = 2;
            t.rt = __builtin_ctz(op & 65535);
            t.rt2 = __builtin_ctz((op & 65535) & (op - 1));
        } else return false;
    } else if (thumb && s->size == 4 && (op & 0x0ffffff0u) == 0x0b04f850u) {
        t.form = TF_WORD_POST;
        t.rn = op & 15;
        t.rt = op >> 28;
        t.advance = 4;
    } else if (thumb && s->size == 2 && (op & 0xf800u) == 0xc800u &&
               __builtin_popcount(op & 255) == 1) {
        t.form = TF_WORD_LDM;
        t.rn = (op >> 8) & 7;
        t.rt = __builtin_ctz(op & 255);
        t.advance = 4;
    } else return false;
    if (t.rn == 15 || t.rt == 13 || t.rt == 15 || t.rt2 == 13 || t.rt2 == 15 ||
        (t.advance && (t.rn == 13 || t.rn == t.rt))) return false;
    if (out) *out = t;
    return true;
}

static inline bool tf_arm_transfer_executes(const ArmBranchStep *s, ArmTransfer t) {
    return t.form != TF_WORD_NE || !(s->nzcv & 4);
}

static inline bool tf_branch_strd(const ArmBranchStep *s, bool thumb, ThumbPair *out) {
    ThumbPair p;
    if (!thumb || !tf_thumb_strd_offset(s, &p) || p.rn != 13) return false;
    if (out) *out = p;
    return true;
}

typedef struct {
    ArmStore store;
    int index;
    bool post, ne;
} ArmExtraStore;

static inline bool tf_extra_store(const ArmBranchStep *s, bool thumb, ArmExtraStore *out) {
    uint32_t op = s->insn;
    ArmExtraStore x = {.index = -1};
    if (!thumb && s->size == 4 && (op & 0xfff00000u) == 0x15800000u) {
        x.store = (ArmStore){(op >> 12) & 15, (op >> 16) & 15, op & 4095, 4};
        x.ne = true;
    } else if (thumb && s->size == 4 && (op & 0xfff0u) == 0xf8c0u) {
        x.store = (ArmStore){op >> 28, op & 15, (op >> 16) & 4095, 4};
    } else if (!thumb && s->size == 4 && (op & 0xfff00ff0u) == 0xe6c00000u) {
        x.store = (ArmStore){(op >> 12) & 15, (op >> 16) & 15, 0, 1};
        x.index = op & 15;
        if (x.index >= 13) return false;
        x.post = true;
    } else if (thumb && s->size == 2 && ((op & ~511u) == 0x5000u || (op & ~511u) == 0x5400u)) {
        x.store = (ArmStore){op & 7, (op >> 3) & 7, 0, (op & 1024) ? 1 : 4};
        x.index = (op >> 6) & 7;
    } else if (thumb && s->size == 4 && (op & 0x0ffffff0u) == 0x0b01f800u) {
        x.store = (ArmStore){op >> 28, op & 15, 0, 1};
        x.post = true;
    } else return false;
    if (x.store.rn == 15 || x.store.rt == 15 || x.store.rt == 13 ||
        (x.post && (x.store.rn == x.store.rt || x.store.rn == 13))) return false;
    if (out) *out = x;
    return true;
}

static inline bool tf_branch_store(const ArmBranchStep *s, bool thumb, ArmStore *out) {
    ArmExtraStore x;
    if (tf_extra_store(s, thumb, &x)) {
        if (out) *out = x.store;
        return true;
    }
    return thumb ? tf_thumb_store(s, out) : tf_a32_str_imm(s, out);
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
