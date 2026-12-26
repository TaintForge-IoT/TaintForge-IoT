#include "arm_branch.h"
#include "ir_branches.h"

#include <capstone/capstone.h>
#include <string.h>

typedef struct {
    IrValueId id;
    uint64_t offsets; /* source bits in the current segment */
    ArmSources live;
    bool external_data;
} Value;

/* A skipped store can leave a predicate label on a byte whose value has
 * never been read. The next actual read supplies that byte. */
typedef struct {
    ArmSources live;
    uint64_t offsets;
    bool known;
    bool written_here, external_data;
    uint8_t byte, lane;
    IrValueId spill; /* previous register value for a data-dependent stack word */
    IrValueId byte_value; /* low byte of a register written by STRB */
} StoredByte;

typedef struct { Value result, n, z, c, v; } FlagValues;

typedef struct {
    IrModule *ir;
    IrBlockId block;
    IrOrigin origin;
    Value regs[15], left, right, cmn_hi, result_zero, result_carry, shift_negative;
    uint8_t result_nzcv;
    FlagValues flags;
    Value result_overflow;
    bool check_flags, check_cmp;
    IrValueId cmp_snapshot[ARM_BRANCH_STEPS];
    IrValueId flag_nzcv[ARM_BRANCH_STEPS];
    const char *flag_error[ARM_BRANCH_STEPS];
    const char *active_flag_error;
    uint32_t compare_pc;
    const ArmBranchStep *cmp_step;
    Value it_flag;
    uint8_t itstate;
    bool it_flag_set;
    bool source_map_full;
    const ArmBranchTrace *trace;
    ArmBranchResult result;
    ArmRegisterObservation *observation;
    GHashTable *written_bytes;
    GHashTable *bit_origins; /* SSA value to source slot + 1, or an unmodelled boundary value */
    unsigned projection_visits;
    bool opaque_reload;
    uint64_t mapped_source;
    uint8_t mapped_byte;
    IrValueId predicate_ids[ARM_OBSERVE_MAX_STEPS];
    /* At most one store instruction per step, with one value per word. */
    IrValueId store_values[ARM_BRANCH_STEPS][ARM_PUSH_MAX_WORDS];
} Model;

static uint64_t all_sources(ArmSources s) {
    return s.data | s.predicate | s.address;
}

static ArmSources merge_sources(ArmSources a, ArmSources b) {
    return (ArmSources){a.data | b.data, a.predicate | b.predicate, a.address | b.address};
}

static Value emit(Model *m, IrOpcode op, unsigned width, uint64_t immediate, Value a, Value b) {
    IrInstSpec spec = {.op = op, .type = ir_type_bv(width), .immediate = immediate,
                       .args = {a.id, b.id}, .origin = m->origin};
    return (Value){ir_emit_value(m->ir, m->block, spec), a.offsets | b.offsets,
                   merge_sources(a.live, b.live), a.external_data || b.external_data};
}

static Value constant(Model *m, uint32_t number) {
    return emit(m, IR_OP_CONST, 32, number, (Value){0}, (Value){0});
}

static bool guard(Model *m, Value cond) {
    return ir_emit_effect(m->ir, m->block, (IrInstSpec){.op = IR_OP_GUARD,
        .type = ir_type_void(), .args = {cond.id}, .immediate = IR_REASON_GUARD,
        .origin = m->origin});
}

static int index_of(int reg) {
    if (reg >= ARM_REG_R0 && reg <= ARM_REG_R12) return reg - ARM_REG_R0;
    if (reg == ARM_REG_SP) return 13;
    if (reg == ARM_REG_LR) return 14;
    return -1;
}

static Value operand(Model *m, const cs_arm_op *op) {
    if (op->shift.type != ARM_SFT_INVALID || op->subtracted) return (Value){0};
    if (op->type == ARM_OP_IMM) return constant(m, op->imm);
    int n = op->type == ARM_OP_REG ? index_of(op->reg) : -1;
    return n >= 0 ? m->regs[n] : (Value){0};
}

/* C or V may be preserved from outside the modelled window. A snapshot
 * is sufficient to check preservation, but cannot supply a branch input. */
static Value flag_condition(Model *m, arm_cc cc) {
    FlagValues f = m->flags;
    Value value;
    switch (cc) {
    case ARM_CC_EQ: case ARM_CC_NE: value = f.z; break;
    case ARM_CC_HS: case ARM_CC_LO: value = f.c; break;
    case ARM_CC_MI: case ARM_CC_PL: value = f.n; break;
    case ARM_CC_VS: case ARM_CC_VC: value = f.v; break;
    case ARM_CC_HI: case ARM_CC_LS:
        if (!f.c.id) return (Value){0};
        value = emit(m, IR_OP_AND, 1, 0, f.c, emit(m, IR_OP_NOT, 1, 0, f.z, (Value){0}));
        break;
    case ARM_CC_GE: case ARM_CC_LT: case ARM_CC_GT: case ARM_CC_LE:
        if (!f.v.id) return (Value){0};
        value = emit(m, IR_OP_EQ, 1, 0, f.n, f.v);
        if (cc == ARM_CC_GT || cc == ARM_CC_LE)
            value = emit(m, IR_OP_AND, 1, 0, value, emit(m, IR_OP_NOT, 1, 0, f.z, (Value){0}));
        break;
    default: return (Value){0};
    }
    if (!value.id) return (Value){0};
    if (cc == ARM_CC_NE || cc == ARM_CC_LO || cc == ARM_CC_PL || cc == ARM_CC_VC ||
        cc == ARM_CC_LS || cc == ARM_CC_LT || cc == ARM_CC_LE)
        value = emit(m, IR_OP_NOT, 1, 0, value, (Value){0});
    return value;
}

static Value condition(Model *m, arm_cc cc) {
    if (m->flags.z.id) return flag_condition(m, cc);
    if (m->result_zero.id) {
        if (cc == ARM_CC_MI && m->shift_negative.id) return m->shift_negative;
        if (cc == ARM_CC_PL && m->shift_negative.id)
            return emit(m, IR_OP_NOT, 1, 0, m->shift_negative, (Value){0});
        if (cc == ARM_CC_EQ) return m->result_zero;
        if (cc == ARM_CC_NE) return emit(m, IR_OP_NOT, 1, 0, m->result_zero, (Value){0});
        return (Value){0};
    }
    if (m->cmn_hi.id) return cc == ARM_CC_HI ? m->cmn_hi : (Value){0};
    Value a = m->left, b = m->right;
    if (!a.id || !b.id) return (Value){0};
    switch (cc) {
    case ARM_CC_EQ: return emit(m, IR_OP_EQ, 1, 0, a, b);
    case ARM_CC_NE: return emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_EQ, 1, 0, a, b), (Value){0});
    case ARM_CC_LO:
        if (m->observation) return emit(m, IR_OP_ULT, 1, 0, a, b);
        return (Value){0};
    case ARM_CC_HS: /* CS after a CMP */
        if (m->observation) return emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_ULT, 1, 0, a, b), (Value){0});
        return (Value){0};
    case ARM_CC_LS:
        if (m->observation) return emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_ULT, 1, 0, b, a), (Value){0});
        return (Value){0};
    case ARM_CC_GE:
        if (m->observation) return emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_SLT, 1, 0, a, b), (Value){0});
        return (Value){0};
    case ARM_CC_LT:
        if (m->observation) return emit(m, IR_OP_SLT, 1, 0, a, b);
        return (Value){0};
    case ARM_CC_GT:
        if (m->observation) return emit(m, IR_OP_SLT, 1, 0, b, a);
        return (Value){0};
    case ARM_CC_HI: return emit(m, IR_OP_ULT, 1, 0, b, a);
    case ARM_CC_LE: return emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_SLT, 1, 0, b, a), (Value){0});
    default: return (Value){0};
    }
}

static void record_cmp_snapshot(Model *m, const ArmBranchStep *s);

static const char *conditional_edge(Model *m, Value cond, uint32_t pc, uint32_t compare_pc,
                                    uint32_t target, uint32_t fallthrough, uint32_t next, bool last) {
    bool taken = next == target;
    if (!cond.id) return "unsupported_flags_or_condition";
    if (!last) {
        /* All preceding branches retain the outcomes observed by QEMU. */
        m->result.prefix_branches++;
        if (!taken) cond = emit(m, IR_OP_NOT, 1, 0, cond, (Value){0});
        return guard(m, cond) ? NULL : "guard_build";
    }
    m->result.pc = pc;
    m->result.compare_pc = compare_pc;
    m->result.offsets = cond.offsets;
    m->result.observed_offsets = all_sources(cond.live);
    m->result.taken = taken;
    m->result.destination = target;
    m->result.fallthrough = fallthrough;
    IrTerminator term = {.kind = IR_TERM_CJUMP, .condition = cond.id, .origin = m->origin,
        .successors = {{.kind = IR_TARGET_ADDRESS, .address = target},
                       {.kind = IR_TARGET_ADDRESS, .address = fallthrough}},
        .has_observation = true, .observed_taken = taken, .observed_target = next};
    return ir_block_terminate(m->ir, m->block, term) ? NULL : "branch_build";
}

static const char *branch(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                          uint32_t next, uint8_t next_nzcv, bool last) {
    const cs_arm *a = &insn->detail->arm;
    bool tests_register = insn->id == ARM_INS_CBZ || insn->id == ARM_INS_CBNZ;
    unsigned dest = tests_register ? 1 : 0;
    if (a->op_count != dest + 1 || a->operands[dest].type != ARM_OP_IMM) return "branch_form";
    uint32_t pc = insn->address, fallthrough = pc + insn->size, target = a->operands[dest].imm;
    if (!tests_register && a->cc == ARM_CC_AL)
        return (!last && next == target) ? NULL : "unconditional_branch";
    bool taken = next == target;
    if (target == fallthrough || (!taken && next != fallthrough)) return "branch_successor";
    Value cond;
    if (tests_register) {
        Value value = operand(m, a->operands);
        if (!m->trace->thumb || a->operands[0].type != ARM_OP_REG || !value.id)
            return "compare_branch_operand";
        cond = emit(m, IR_OP_EQ, 1, 0, value, constant(m, 0));
        if (insn->id == ARM_INS_CBNZ) cond = emit(m, IR_OP_NOT, 1, 0, cond, (Value){0});
    } else if (!m->observation && a->cc == ARM_CC_LO &&
               m->left.id && m->right.id) {
        /* CMP sets C on no borrow. BLO (BCC) is the unsigned less-than
         * case. Keep the original NZCV check separate from the branch:
         * only a prefix branch should restrict a different input. */
        if ((pc & (m->trace->thumb ? 1u : 3u)) || s->nzcv > 15 || next_nzcv != s->nzcv ||
            taken != ((s->nzcv & 2u) == 0)) return "blo_flags_mismatch";
        /* A non-flag-setting instruction can overwrite either register.
         * Its incoming NZCV must still agree with the comparison. */
        if (!m->cmp_step || m->cmp_step >= s) return "unsupported_flags_or_condition";
        for (const ArmBranchStep *p = m->cmp_step + 1; p < s; ++p)
            if (p->nzcv != s->nzcv) return "blo_flags_mismatch";
        record_cmp_snapshot(m, s);
        cond = emit(m, IR_OP_ULT, 1, 0, m->left, m->right);
    } else {
        cond = condition(m, a->cc);
    }
    return conditional_edge(m, cond, pc, tests_register ? pc : m->compare_pc,
                            target, fallthrough, next, last);
}

static uint64_t source_bit(Model *m, uint32_t absolute) {
    if (!m->trace->read_snapshot) return UINT64_C(1) << absolute;
    ArmSourceMap *map = &m->observation->source_map;
    for (unsigned i = 0; i < map->count; i++)
        if (map->offsets[i] == absolute) return UINT64_C(1) << i;
    if (map->count == ARM_BRANCH_BYTES) {
        m->source_map_full = true;
        return 0;
    }
    unsigned slot = map->count++;
    map->offsets[slot] = absolute;
    return UINT64_C(1) << slot;
}

static bool import_offsets(Model *m, uint64_t prior, uint64_t *result) {
    const ArmSourceMap *map = &m->trace->prior_map;
    *result = 0;
    while (prior) {
        unsigned slot = __builtin_ctzll(prior);
        if (slot >= map->count || map->offsets[slot] >= m->trace->stream_offset) return false;
        *result |= source_bit(m, map->offsets[slot]);
        prior &= prior - 1;
    }
    return true;
}

static Value stdin_byte(Model *m, uint32_t offset) {
    Value byte = emit(m, IR_OP_INPUT, 8, offset + 1, (Value){0}, (Value){0});
    byte.live.data = source_bit(m, m->trace->stream_offset + offset);
    byte.offsets = byte.live.data;
    return byte;
}

enum { BIT_ONE = ARM_BRANCH_BYTES + 1, BIT_ORIGIN_UNKNOWN };

static const IrInstSpec *value_definition(const Model *m, IrValueId id, unsigned *width) {
    const IrValue *value = ir_module_value(m->ir, id);
    if (!value || value->type.kind != IR_TYPE_BV || value->type.bits > 32) return NULL;
    const IrInst *definition = ir_module_inst(m->ir, value->definition);
    *width = value->type.bits;
    return definition ? &definition->spec : NULL;
}

/* A projected bit is zero, one, or owned by a single input slot. */
static bool project_bits(Model *m, IrValueId id, uint8_t bits[32], unsigned depth) {
    if (depth >= ARM_OBSERVE_STEPS) return false;
    if (!m->bit_origins && ++m->projection_visits > ARM_OBSERVE_STEPS) return false;
    unsigned width;
    const IrInstSpec *spec = value_definition(m, id, &width);
    if (!spec) return false;
    memset(bits, 0, 32);
    if (!m->bit_origins && spec->op == IR_OP_INPUT && width == 8 &&
        spec->immediate && spec->immediate <= ARM_BRANCH_BYTES) {
        memset(bits, (int)spec->immediate, width);
        return true;
    }
    unsigned origin = m->bit_origins
        ? GPOINTER_TO_UINT(g_hash_table_lookup(m->bit_origins, GUINT_TO_POINTER(id))) : 0;
    if (origin == BIT_ORIGIN_UNKNOWN) return false;
    if (origin) {
        memset(bits, origin, width);
        return true;
    }
    if (spec->op == IR_OP_CONST) {
        for (unsigned i = 0; i < width; i++)
            if (spec->immediate & (UINT64_C(1) << i)) bits[i] = BIT_ONE;
        return true;
    }
    uint8_t left[32], right[32];
    int start = 0;
    switch (spec->op) {
    case IR_OP_OR: case IR_OP_AND: case IR_OP_ADD: {
        if (!project_bits(m, spec->args[0], left, depth+1) ||
            !project_bits(m, spec->args[1], right, depth+1)) return false;
        bool carry = false;
        for (unsigned i = 0; i < width; i++) {
            if (spec->op == IR_OP_OR) {
                if (!m->bit_origins && (left[i] == BIT_ONE || right[i] == BIT_ONE)) {
                    bits[i] = BIT_ONE;
                    continue;
                }
                if (left[i] && right[i]) return false;
                bits[i] = left[i] | right[i];
            } else if (spec->op == IR_OP_AND) {
                if (left[i] == BIT_ONE) bits[i] = right[i];
                else if (right[i] == BIT_ONE) bits[i] = left[i];
                else if (left[i] && right[i]) return false;
            } else {
                /* The decoder's group counter uses only constant additions. */
                if ((left[i] && left[i] != BIT_ONE) || (right[i] && right[i] != BIT_ONE)) return false;
                unsigned sum = (left[i] == BIT_ONE) + (right[i] == BIT_ONE) + carry;
                bits[i] = sum & 1 ? BIT_ONE : 0;
                carry = sum > 1;
            }
        }
        return true;
    }
    case IR_OP_SHL: case IR_OP_LSHR: {
        unsigned shift_width;
        const IrInstSpec *shift = value_definition(m, spec->args[1], &shift_width);
        if (!shift || shift->op != IR_OP_CONST || shift->immediate > 32) return false;
        start = spec->op == IR_OP_SHL ? -(int)shift->immediate : (int)shift->immediate;
        break;
    }
    case IR_OP_CONCAT: {
        unsigned low;
        if (m->bit_origins || !value_definition(m, spec->args[1], &low) || low >= width ||
            !project_bits(m, spec->args[0], left, depth+1) ||
            !project_bits(m, spec->args[1], right, depth+1)) return false;
        memcpy(bits, right, low);
        memcpy(bits + low, left, width - low);
        return true;
    }
    case IR_OP_EXTRACT:
        start = spec->immediate;
        break;
    case IR_OP_ZEXT:
        break;
    default:
        return false;
    }
    if (!project_bits(m, spec->args[0], left, depth+1)) return false;
    for (unsigned i = 0; i < width; i++) {
        int from = start + (int)i;
        if (from >= 0 && from < 32) bits[i] = left[from];
    }
    return true;
}

static ArmSources register_sources(Model *m, Value value) {
    ArmSources live = value.live;
    /* Only project direct inputs. Refills may use a different input numbering. */
    if ((!m->trace->thumb && m->observation) || m->trace->mark_window_inputs || m->trace->retained || m->bit_origins ||
        m->opaque_reload ||
        !live.data || live.address || live.predicate || value.external_data) return live;
    uint8_t bits[32];
    m->projection_visits = 0;
    if (!project_bits(m, value.id, bits, 0)) return live;
    uint64_t data = 0;
    for (unsigned i = 0; i < 32; i++) {
        if (bits[i] && bits[i] <= ARM_BRANCH_BYTES) data |= UINT64_C(1) << (bits[i] - 1);
    }
    if (!(data & ~live.data)) live.data = data;
    return live;
}

/* Only narrow offsets if every source is direct data and the projection
 * succeeds. Conditional or opaque inputs retain their conservative mask. */
static Value project_direct(Model *m, Value value) {
    if (value.offsets == value.live.data) {
        value.live = register_sources(m, value);
        value.offsets = value.live.data;
    }
    return value;
}

static bool record_byte_access(Model *m, const ArmBranchStep *s, Value v, bool store) {
    if (!m->trace->after_eof) return true;
    if (store && m->bit_origins) {
        uint8_t bits[32];
        if (v.external_data || v.live.predicate || v.live.address || !project_bits(m, v.id, bits, 0)) return false;
        v.live.data = 0;
        for (unsigned i = 0; i < 8; i++)
            if (bits[i] && bits[i] != BIT_ONE) v.live.data |= UINT64_C(1) << (bits[i] - 1);
    }
    ArmRegisterObservation *out = m->observation;
    out->byte_accesses[out->byte_access_count++] = (ArmByteAccess){
        .pc = s->pc, .address = s->address, .sources = v.live,
        .value = store ? s->store_value : s->load_values[0], .store = store, .external_data = v.external_data,
    };
    return true;
}

static const char *apply_byte_map(Model *m, const ArmBranchStep *s) {
    const ArmByteMap *map = m->trace->byte_map;
    if (!m->mapped_source) return "byte_map_missing_input";
    uint16_t mapped = map->values[m->mapped_byte];
    Value value = m->regs[map->reg];
    if (mapped >= (1u << map->bits) || mapped != s->byte_map_result || value.external_data ||
        (all_sources(value.live) & ~m->mapped_source)) return "byte_map_mismatch";
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, value, constant(m, mapped)))) return "byte_map_guard";
    /* A bijective table gives each bit in the result a source, including
     * when the recorded path selected the result through branches. */
    Value mapped_bits = emit(m, IR_OP_EXTRACT, map->bits, 0, value, (Value){0});
    mapped_bits.live = (ArmSources){.data = m->mapped_source};
    mapped_bits.offsets = m->mapped_source;
    g_hash_table_insert(m->bit_origins, GUINT_TO_POINTER(mapped_bits.id),
                        GUINT_TO_POINTER(__builtin_ctzll(m->mapped_source)+1));
    m->regs[map->reg] = emit(m, IR_OP_ZEXT, 32, 0, mapped_bits, (Value){0});
    m->mapped_source = 0;
    m->observation->byte_map_matches++;
    return NULL;
}

static Value with_stored_sources(Model *m, Value value, uint32_t address, unsigned width) {
    if (!m->written_bytes) return value;
    for (unsigned i = 0; i < width; i++) {
        const StoredByte *byte = g_hash_table_lookup(m->written_bytes, GUINT_TO_POINTER(address + i));
        if (byte) {
            value.offsets |= byte->offsets;
            value.live = merge_sources(value.live, byte->live);
        }
    }
    return value;
}

static Value restored_word(Model *m, uint32_t address, Value value) {
    /* A register or an untouched memory byte at the start of a window
     * may depend on earlier input, even when its concrete value matches.
     * A local write replaces this uncertainty on each lane it covers. */
    if (m->trace->mark_window_inputs) {
        for (unsigned i = 0; i < 4; i++) {
            uint32_t at = address + i;
            StoredByte *byte = m->written_bytes ?
                g_hash_table_lookup(m->written_bytes, GUINT_TO_POINTER(at)) : NULL;
            bool in_read = !m->trace->after_eof && at >= m->trace->address && at - m->trace->address < m->trace->length;
            value.external_data |= byte && byte->written_here ? byte->external_data : !in_read;
        }
    }
    if (!m->written_bytes) return value;
    const StoredByte *first = g_hash_table_lookup(m->written_bytes, GUINT_TO_POINTER(address));
    /* check_readback verified that all four lanes are intact. Reuse the
     * original register expression, including its inputs, on the read. */
    if (first && first->spill) value.id = first->spill;
    value = with_stored_sources(m, value, address, 4);
    /* Scalar stores with no recoverable SSA expression may still carry
     * data labels. Never prune them based on the observed literal. */
    if ((!first || !first->spill) && value.live.data &&
        with_stored_sources(m, (Value){0}, address, 4).live.data)
        m->opaque_reload = true;
    if (m->bit_origins && value.offsets && (!first || !first->spill))
        g_hash_table_insert(m->bit_origins, GUINT_TO_POINTER(value.id), GUINT_TO_POINTER(BIT_ORIGIN_UNKNOWN));
    return value;
}

/* The branch solver requires a fixed address. Observation can bind a dynamic
 * address after checking it against the trace, retaining the index's sources. */
static const char *load_byte(Model *m, const cs_arm_op *op, const ArmBranchStep *s, int rd, bool writeback) {
    if (op->type != ARM_OP_MEM || op->shift.type != ARM_SFT_INVALID || op->mem.lshift)
        return "address_form";
    int base = index_of(op->mem.base);
    if (base < 0 || s->load_size != 1) return "load_without_address";
    if (writeback && (!m->observation || rd == base || op->mem.index != ARM_REG_INVALID))
        return "unsupported_writeback";
    Value address = m->regs[base];
    if (op->mem.index != ARM_REG_INVALID) {
        int index = index_of(op->mem.index);
        if (index < 0 || op->mem.disp || op->subtracted || op->mem.scale != 1)
            return "address_form";
        address = emit(m, IR_OP_ADD, 32, 0, address, m->regs[index]);
    } else {
        address = emit(m, IR_OP_ADD, 32, 0, address, constant(m, op->mem.disp));
    }
    if (!m->observation && address.offsets) return "input_dependent_address";
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, address, constant(m, s->address))))
        return "load_address_guard";
    const StoredByte *stored = m->written_bytes ?
        g_hash_table_lookup(m->written_bytes, GUINT_TO_POINTER(s->address)) : NULL;
    Value byte;
    /* STRB already holds the exact 8-bit expression. Use it before
     * falling back to the concrete byte of an untainted word store. */
    if (stored && stored->byte_value) {
        byte = (Value){stored->byte_value, stored->offsets, stored->live, stored->external_data};
    } else if (!m->observation && stored && stored->written_here) {
        if (stored->spill) {
            Value word = {stored->spill, stored->offsets, stored->live, stored->external_data};
            byte = emit(m, IR_OP_EXTRACT, 8, 8 * stored->lane, word, (Value){0});
        } else {
            byte = emit(m, IR_OP_CONST, 8, stored->byte, (Value){0}, (Value){0});
        }
    } else {
        if (m->trace->after_eof) return "load_outside_carried_bytes";
        uint32_t offset = s->address - m->trace->address;
        if (s->address >= m->trace->address && offset < m->trace->length) {
            if (s->load_values[0] != tf_arm_read_bytes(m->trace)[offset])
                return "load_outside_stdin_snapshot";
            byte = stdin_byte(m, offset);
        } else {
            /* Only a fixed-address DSE read can bind a concrete boundary
             * byte. Keep observation windows and tracked stores separate. */
            if (m->observation || !s->byte.checked) return "load_outside_stdin_snapshot";
            if (!stored) {
                if (!m->written_bytes)
                    m->written_bytes = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
                StoredByte *entry = g_new0(StoredByte, 1);
                entry->known = true;
                entry->byte = s->load_values[0];
                g_hash_table_insert(m->written_bytes, GUINT_TO_POINTER(s->address), entry);
            }
            byte = emit(m, IR_OP_CONST, 8, s->load_values[0], (Value){0}, (Value){0});
        }
    }
    byte.live.address |= all_sources(address.live);
    byte.offsets |= address.offsets;
    if (m->trace->byte_map && s->pc == m->trace->byte_map->load_pc) {
        uint64_t source = byte.live.data;
        if (m->mapped_source || !source || (source & (source-1)) ||
            byte.external_data || byte.live.predicate || byte.live.address) return "invalid_byte_map_input";
        m->mapped_source = source;
        m->mapped_byte = s->load_values[0];
    }
    if (!record_byte_access(m, s, byte, false)) return "unsupported_bit_projection";
    if (writeback) m->regs[base] = address;
    m->regs[rd] = emit(m, IR_OP_ZEXT, 32, 0, byte, (Value){0});
    return NULL;
}

static const char *branch_byte_load(Model *m, const cs_arm *a, const ArmBranchStep *s,
                                    uint32_t next, uint8_t next_nzcv) {
    ArmByteLoad b;
    const cs_arm_op *op = a->operands;
    if (!tf_arm_ldrb(s, m->trace->thumb, &b) || a->cc != ARM_CC_AL || a->update_flags ||
        a->op_count != (b.post ? 3 : 2) || a->writeback != b.writeback ||
        op[0].type != ARM_OP_REG || index_of(op[0].reg) != (int)b.rt ||
        op[1].type != ARM_OP_MEM || index_of(op[1].mem.base) != (int)b.rn ||
        (b.rm < 0 ? op[1].mem.index != ARM_REG_INVALID : index_of(op[1].mem.index) != b.rm) ||
        op[1].mem.disp != (b.post ? 0 : b.displacement)) return "unsupported_byte_load";
    /* A32 commonly represents subtraction with a flag, Thumb with a
     * signed immediate. Normalize in unsigned arithmetic, including -0. */
    if (b.post && (op[2].type != ARM_OP_IMM || op[2].shift.type != ARM_SFT_INVALID ||
        (op[2].subtracted ? 0u - (uint32_t)op[2].imm : (uint32_t)op[2].imm) !=
        (uint32_t)b.displacement)) return "byte_load_post_offset";
    if (!s->byte.started || !s->byte.checked || s->load_count != 1 || s->load_size != 1 ||
        s->load_values[0] > 255 || s->byte.result != s->load_values[0])
        return "byte_load_readback_mismatch";
    if (next != s->pc + s->size || s->nzcv > 15 || next_nzcv != s->nzcv)
        return "byte_load_successor";
    uint32_t adjusted = s->byte.base + (b.rm < 0 ? (uint32_t)b.displacement : s->byte.index);
    if (s->address != (b.post ? s->byte.base : adjusted)) return "byte_load_event_address";
    if (s->byte.base_after != (b.writeback ? adjusted : b.rt == b.rn ? s->byte.result : s->byte.base))
        return "byte_load_base_mismatch";
    Value base = m->regs[b.rn];
    const char *error = load_byte(m, op + 1, s, b.rt, false);
    if (error || !b.writeback) return error;
    /* A post-indexed address uses the old base, but both forms write Rn+imm. */
    m->regs[b.rn] = emit(m, IR_OP_ADD, 32, 0, base, constant(m, (uint32_t)b.displacement));
    return NULL;
}

static const char *load_literal(Model *m, const cs_arm_op *op, const ArmBranchStep *s, int rd) {
    if (s->load_size != 4 || op->type != ARM_OP_MEM || op->mem.base != ARM_REG_PC ||
        op->mem.index != ARM_REG_INVALID || op->shift.type != ARM_SFT_INVALID || op->mem.lshift)
        return "unsupported_word_load";
    uint32_t address = tf_arm_literal_base(s, m->trace->thumb) + (uint32_t)op->mem.disp;
    if (address != s->address) return "literal_address_mismatch";
    if ((uint64_t)address < (uint64_t)m->trace->address + m->trace->length &&
        (uint64_t)m->trace->address < (uint64_t)address + 4) return "literal_overlaps_stdin";
    m->regs[rd] = restored_word(m, address, constant(m, s->load_values[0]));
    return NULL;
}

/* Stores into the selected read are rejected. Reconstruct each little-endian
 * word from the snapshot for overlapping bytes and from the event elsewhere. */
static Value observed_word(Model *m, uint32_t address, uint32_t word) {
    uint64_t end = (uint64_t)m->trace->address + m->trace->length;
    if (m->trace->after_eof || (uint64_t)address + 4 <= m->trace->address || address >= end)
        return constant(m, word);
    Value result = {0};
    for (int i = 3; i >= 0; i--) {
        uint32_t at = address + i;
        uint8_t raw = word >> (8 * i);
        Value byte;
        if (at >= m->trace->address && at < end) {
            uint32_t offset = at - m->trace->address;
            if (tf_arm_read_bytes(m->trace)[offset] != raw) return (Value){0};
            byte = stdin_byte(m, offset);
        } else {
            byte = emit(m, IR_OP_CONST, 8, raw, (Value){0}, (Value){0});
        }
        result = i == 3 ? byte : emit(m, IR_OP_CONCAT, 8 * (4 - i), 0, result, byte);
    }
    return result;
}

static const char *word_load(Model *m, const cs_arm *a, const ArmBranchStep *s,
                             bool pair, uint8_t next_nzcv) {
    unsigned words = pair ? 2 : 1;
    ThumbPair transfer = {0};
    if (a->op_count != words + 1 || (pair && !tf_thumb_ldrd_offset(s, &transfer)))
        return "unsupported_word_load";
    const cs_arm_op *mem = &a->operands[words];
    bool indexed = !pair && m->trace->thumb && s->size == 2 && (s->insn & 0xfe00u) == 0x5800;
    if (mem->type != ARM_OP_MEM || mem->mem.lshift || mem->shift.type != ARM_SFT_INVALID ||
        (indexed ? mem->mem.disp != 0 : mem->mem.index != ARM_REG_INVALID)) return "unsupported_word_load";
    bool literal = !pair && !m->observation && mem->mem.base == ARM_REG_PC;
    int base = literal ? 15 : index_of(mem->mem.base);
    if (base < 0) return "unsupported_word_load";
    int dest[2];
    for (unsigned i = 0; i < words; i++) {
        dest[i] = a->operands[i].type == ARM_OP_REG ? index_of(a->operands[i].reg) : -1;
        if (dest[i] < 0 || (pair && dest[i] == 13)) return "unsupported_word_load";
    }
    if (pair && dest[0] == dest[1]) return "unsupported_word_load";
    if (!m->observation) {
        if (pair) {
            if (transfer.rn != (unsigned)base || transfer.rt != (unsigned)dest[0] ||
                transfer.rt2 != (unsigned)dest[1] || transfer.displacement != (uint32_t)mem->mem.disp)
                return "unsupported_word_load";
        } else {
            ArmWordLoad load;
            if (!tf_arm_ldr_imm(s, m->trace->thumb, &load) ||
                load.rn != (unsigned)base || load.rt != (unsigned)dest[0] || load.disp != mem->mem.disp)
                return "unsupported_word_load";
        }
        if (!literal && m->regs[base].offsets) return "input_dependent_address";
    }
    bool wide = pair && s->load_size == 8 && s->load_count == 1;
    if (!wide && !(s->load_size == 4 && s->load_count == words)) return "incomplete_word_load";
    if (((pair || !m->observation) && (s->address & 3)) || (uint64_t)s->address + 4 * words > (UINT64_C(1) << 32))
        return "word_load_range";
    if (s->nzcv != next_nzcv) return "word_load_changed_flags";
    int index = indexed ? index_of(mem->mem.index) : -1;
    if (indexed && index < 0) return "unsupported_word_load";
    Value offset = indexed ? m->regs[index] : constant(m, (uint32_t)mem->mem.disp);
    Value base_value = literal ? constant(m, tf_arm_literal_base(s, m->trace->thumb)) : m->regs[base];
    Value address = emit(m, IR_OP_ADD, 32, 0, base_value, offset);
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, address, constant(m, s->address)))) return "load_address_guard";
    /* Capture the original base before either destination (possibly Rn) changes. */
    for (unsigned i = 0; i < words; i++) {
        Value value = observed_word(m, s->address + 4 * i, s->load_values[i]);
        if (!value.id) return "word_stdin_snapshot_mismatch";
        value = restored_word(m, s->address + 4 * i, value);
        value.live.address |= all_sources(address.live);
        value.offsets |= address.offsets;
        m->regs[dest[i]] = value;
    }
    return NULL;
}

static const char *stack_pop(Model *m, const ArmBranchStep *s, unsigned list,
                             uint32_t next, uint8_t next_nzcv) {
    const char *error = tf_arm_pop_effect(s, list, m->trace->thumb, next, next_nzcv);
    if (error) return error;
    unsigned bytes = 4 * __builtin_popcount(list);
    if ((uint64_t)s->address < (uint64_t)m->trace->address + m->trace->length &&
        (uint64_t)m->trace->address < (uint64_t)s->address + bytes) return "stack_pop_overlaps_stdin";
    if ((list & ARM_POP_PC) && with_stored_sources(m, (Value){0}, s->address + bytes - 4, 4).offsets)
        return "input_dependent_stack_return";

    Value sp = m->regs[13];
    if (sp.offsets) return "input_dependent_stack_address";
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, sp, constant(m, s->address))))
        return "stack_pop_address_guard";
    unsigned word = 0;
    for (unsigned reg = 0; reg < G_N_ELEMENTS(m->regs); reg++) {
        if (!(list & (1u << reg))) continue;
        m->regs[reg] = restored_word(m, s->address + 4 * word, constant(m, s->load_values[word]));
        word++;
    }
    m->regs[13] = emit(m, IR_OP_ADD, 32, 0, sp, constant(m, bytes));
    return NULL;
}

static Value with_predicate(Value value, Value pred) {
    value.offsets |= pred.offsets;
    value.live.predicate |= pred.live.data | pred.live.predicate;
    value.live.address |= pred.live.address;
    return value;
}

static void remember_store(Model *m, uint32_t address, unsigned width, uint32_t concrete,
                           Value value, Value pred, bool keep_word, bool executes) {
    if (!m->written_bytes)
        m->written_bytes = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    for (unsigned i = 0; i < width; i++) {
        gpointer key = GUINT_TO_POINTER(address + i);
        StoredByte *byte = g_hash_table_lookup(m->written_bytes, key);
        if (!byte) {
            byte = g_new0(StoredByte, 1);
            g_hash_table_insert(m->written_bytes, key, byte);
        }
        Value selected = {.live = byte->live, .offsets = byte->offsets};
        if (executes) {
            byte->known = true;
            byte->written_here = true;
            byte->external_data = value.external_data;
            byte->byte = concrete >> (8 * i);
            byte->spill = width == 4 && keep_word && value.offsets ? value.id : 0;
            byte->byte_value = width == 1 ? value.id : 0;
            byte->lane = i;
            selected = value;
        }
        selected = with_predicate(selected, pred);
        byte->live = selected.live;
        byte->offsets = selected.offsets;
    }
}

static const char *stack_push(Model *m, const ArmBranchStep *s, unsigned list, uint32_t next, uint8_t next_nzcv) {
    const char *error = tf_arm_push_effect(s, list, next, next_nzcv);
    if (error) return error;
    unsigned bytes = 4u * s->store_count;
    if ((uint64_t)s->address < (uint64_t)m->trace->address + m->trace->length &&
        m->trace->address < s->store_base) return "stack_push_overlaps_stdin";
    if (next != s->pc + s->size || s->nzcv != next_nzcv) return "stack_push_successor";
    Value sp = m->regs[13];
    if (sp.offsets) return "input_dependent_stack_address";
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, sp, constant(m, s->store_base)))) return "stack_push_guard";
    unsigned word = 0;
    for (unsigned regno = 0; regno < G_N_ELEMENTS(m->regs); regno++) {
        if (!(list & (1u << regno))) continue;
        Value reg = m->regs[regno];
        uint32_t concrete = s->store_words[word];
        if (m->observation) {
            if (!guard(m, emit(m, IR_OP_EQ, 1, 0, reg, constant(m, concrete)))) return "stack_push_guard";
        } else {
            /* Validate the original execution in stores_match. A later load
             * still refers to the saved expression, including stdin bytes. */
            m->store_values[s - m->trace->steps][word] = reg.id;
        }
        remember_store(m, s->address + 4*word, 4, concrete, reg, (Value){0}, true, true);
        word++;
    }
    m->regs[13] = emit(m, IR_OP_SUB, 32, 0, sp, constant(m, bytes));
    return NULL;
}

static bool supported_store_range(Model *m, uint32_t address, unsigned width) {
    uint64_t end = (uint64_t)address + width;
    return end <= (UINT64_C(1) << 32) &&
           (end <= m->trace->address || address >= (uint64_t)m->trace->address + m->trace->length);
}

static const char *store_doubleword(Model *m, const ArmBranchStep *s, uint8_t next_nzcv, ThumbPair store) {
    if (!s->has_store || s->store_count != 2 || s->load_count || s->load_size) return "incomplete_doubleword_store";
    if (!s->has_store_base || s->address != s->store_base + store.displacement || (s->address & 3))
        return "doubleword_store_address";
    if (!supported_store_range(m, s->address, 8)) return "store_range";
    if (s->nzcv != next_nzcv) return "store_changed_flags";
    bool stack = store.rn == 13;
    Value base = m->regs[store.rn], regs[] = {m->regs[store.rt], m->regs[store.rt2]};
    if (base.offsets || (!stack && (regs[0].offsets || regs[1].offsets))) return "input_dependent_store";
    Value effective = emit(m, IR_OP_ADD, 32, 0, base, constant(m, store.displacement));
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, effective, constant(m, s->address)))) return "store_guard";
    for (unsigned i = 0; i < G_N_ELEMENTS(regs); i++) {
        uint32_t observed = s->store_words[i];
        if (m->observation) {
            if (!guard(m, emit(m, IR_OP_EQ, 1, 0, regs[i], constant(m, observed)))) return "store_guard";
        } else m->store_values[s - m->trace->steps][i] = regs[i].id;
        remember_store(m, s->address + 4*i, 4, observed, regs[i], (Value){0}, stack, true);
    }
    return NULL;
}

/* Preserve staged bytes, stack spills and aligned ordinary A32 word stores. */
static const char *scalar_store(Model *m, const ArmBranchStep *s, uint8_t next_nzcv,
                                 ArmStore store, Value pred, bool executes) {
    if (s->has_store != executes || s->load_count || s->load_size) return "missing_or_mixed_store";
    bool stack = store.rn == 13;
    if ((!executes || stack || store.width == 1) && !s->has_store_base) return "missing_store_base";
    uint32_t disp = store.displacement;
    uint32_t address = executes ? s->address : s->store_base + disp;
    if (s->has_store_base && address != s->store_base + disp) return "store_address_mismatch";
    if (!supported_store_range(m, address, store.width)) return "store_range";
    if (s->nzcv != next_nzcv) return "store_changed_flags";
    Value base = m->regs[store.rn], value = m->regs[store.rt];
    /* A frame pointer copied from the current SP is a stack base as well.
     * Keep the same address, range, value and complete readback guards. */
    if (!stack && executes && !pred.id && store.width == 4 && !(address & 3) &&
        (uint64_t)address + 4 <= m->trace->initial[13] && m->trace->thumb) {
        unsigned width;
        const IrInstSpec *def = value_definition(m, base.id, &width);
        if (base.id == m->regs[13].id) stack = true;
        else if (def && def->op == IR_OP_ADD && def->args[0] == m->regs[13].id) {
            const IrInstSpec *disp_def = value_definition(m, def->args[1], &width);
            stack = disp_def && disp_def->op == IR_OP_CONST && !disp_def->immediate;
        }
    }
    if (base.offsets || (m->observation && store.width == 4 && !stack && executes &&
        (pred.id ? (value.live.data | value.live.address) : value.offsets)))
        return "input_dependent_store";
    Value effective = emit(m, IR_OP_ADD, 32, 0, base, constant(m, disp));
    if (store.width == 1) {
        if (s->store_value > UINT8_MAX) return "invalid_byte_store_value";
        value = emit(m, IR_OP_EXTRACT, 8, 0, value, (Value){0});
    }
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, effective, constant(m, address)))) return "store_guard";
    if (!m->observation) {
        /* Verify symbolic data on the original input without pinning a later reload. */
        m->store_values[s - m->trace->steps][0] = value.id;
    } else if (executes) {
        Value concrete = emit(m, IR_OP_CONST, 8 * store.width, s->store_value, (Value){0}, (Value){0});
        if (!guard(m, emit(m, IR_OP_EQ, 1, 0, value, concrete))) return "store_guard";
    }
    if (!executes && !pred.offsets) return NULL;
    remember_store(m, address, store.width, s->store_value, value, pred, stack || !m->observation, executes);
    if (store.width == 1 && executes && !record_byte_access(m, s, value, true))
        return "unsupported_bit_projection";
    return NULL;
}

static bool import_carried(Model *m) {
    for (unsigned i = 0; i < m->trace->carried_count; i++) {
        ArmCarriedByte byte = m->trace->carried[i];
        if (byte.offset >= m->trace->stream_offset + m->trace->length ||
            !supported_store_range(m, byte.address, 1) ||
            (m->written_bytes && g_hash_table_contains(m->written_bytes, GUINT_TO_POINTER(byte.address))))
            return false;
        /* Bind the verified concrete byte in the new replay, retaining its label separately. */
        Value v = emit(m, IR_OP_CONST, 8, byte.value, (Value){0}, (Value){0});
        v.offsets = v.live.data = source_bit(m, byte.offset);
        if (m->bit_origins)
            g_hash_table_insert(m->bit_origins, GUINT_TO_POINTER(v.id), GUINT_TO_POINTER(BIT_ORIGIN_UNKNOWN));
        remember_store(m, byte.address, 1, byte.value, v, (Value){0}, false, true);
    }
    return !m->source_map_full;
}

static bool export_carried(Model *m) {
    if (!m->trace->carried || m->trace->after_eof || !m->written_bytes) return true;
    ArmRegisterObservation *out = m->observation;
    GHashTableIter iter;
    gpointer address, entry;
    g_hash_table_iter_init(&iter, m->written_bytes);
    while (g_hash_table_iter_next(&iter, &address, &entry)) {
        const StoredByte *byte = entry;
        uint64_t data = byte->live.data;
        if (!byte->byte_value || !data || (data & (data - 1)) ||
            (byte->live.predicate | byte->live.address) || byte->external_data) continue;
        if (out->carried_count == G_N_ELEMENTS(out->carried)) return false;
        out->carried[out->carried_count++] = (ArmCarriedByte){
            GPOINTER_TO_UINT(address), out->source_map.offsets[__builtin_ctzll(data)], byte->byte,
        };
    }
    return true;
}

/* A first read can also bind the value left by a skipped store. */
static const char *check_readback(Model *m, const ArmBranchStep *s) {
    if (!m->written_bytes || !s->load_count) return NULL;
    unsigned size = s->load_size, bytes = size * s->load_count;
    if ((size != 1 && size != 4 && size != 8) || (size == 8 && s->load_count != 1) ||
        s->load_count > ARM_POP_MAX_WORDS || (uint64_t)s->address + bytes > (UINT64_C(1) << 32))
        return "store_readback_mismatch";
    IrValueId spill = 0;
    unsigned lanes = 0;
    for (unsigned i = 0; i < bytes; i++) {
        unsigned lane = i % 4;
        if (lane == 0) { spill = 0; lanes = 0; }
        StoredByte *entry = g_hash_table_lookup(m->written_bytes, GUINT_TO_POINTER(s->address + i));
        uint32_t word = s->load_values[size == 1 ? i : i / 4];
        unsigned byte = size == 1 ? word : (word >> (8 * (i % 4))) & 255;
        if (entry) {
            if (entry->known && entry->byte != byte) return "store_readback_mismatch";
            entry->byte = byte;
            entry->known = true;
            if (entry->spill && (m->observation || size != 1)) {
                if (size == 1 || entry->lane != lane || (spill && entry->spill != spill))
                    return "partial_stack_spill";
                spill = entry->spill;
                lanes++;
            }
        }
        /* There are only word-level source labels on the register. A partial
         * refill cannot attribute a subset of its original input bytes. */
        if (lane == 3 && lanes && lanes != 4) return "partial_stack_spill";
    }
    return NULL;
}

/* The barrel shifter is part of the second operand. A register-controlled
 * shift or a carry-consuming rotation still needs a separate model. */
static Value arithmetic_operand(Model *m, const cs_arm_op *op) {
    if (!m->observation || !m->trace->thumb || op->shift.type == ARM_SFT_INVALID)
        return operand(m, op);
    int reg = op->type == ARM_OP_REG ? index_of(op->reg) : -1;
    unsigned n = op->shift.value;
    if (reg < 0 || reg == 13 || op->subtracted || !n || n > 32) return (Value){0};
    IrOpcode code;
    switch (op->shift.type) {
    case ARM_SFT_LSL: code = IR_OP_SHL; break;
    case ARM_SFT_LSR: code = IR_OP_LSHR; break;
    case ARM_SFT_ASR: code = IR_OP_ASHR; break;
    default: return (Value){0};
    }
    if (n == 32 && code != IR_OP_ASHR) return constant(m, 0);
    return emit(m, code, 32, 0, m->regs[reg], constant(m, MIN(n, 31u)));
}

static const char *register_write(Model *m, const cs_insn *insn, int rd, Value *out) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    if (m->observation && m->itstate && m->trace->thumb && insn->size == 2 &&
        (insn->id == ARM_INS_LSR || insn->id == ARM_INS_LSL) && a->op_count == 3 &&
        op[1].type == ARM_OP_REG && op[2].type == ARM_OP_IMM && op[2].imm > 0 && op[2].imm <= 32) {
        Value src = operand(m, op+1);
        if (!src.id || index_of(op[1].reg) >= 8) return "it_shift_source";
        *out = op[2].imm == 32 ? constant(m, 0) :
            emit(m, insn->id == ARM_INS_LSR ? IR_OP_LSHR : IR_OP_SHL, 32, 0, src, constant(m, op[2].imm));
        return NULL;
    }
    if ((insn->id == ARM_INS_MOV || insn->id == ARM_INS_MOVW) && a->op_count == 2) {
        *out = operand(m, op + 1);
        return out->id ? NULL : "move_operand";
    }
    if (m->observation && m->itstate && insn->id == ARM_INS_AND && insn->size == 4 &&
        !a->update_flags && a->op_count == 3 && op[1].type == ARM_OP_REG &&
        op[2].type == ARM_OP_IMM && op[2].imm == 1) {
        Value source = operand(m, op + 1);
        if (!source.id || rd >= 13 || index_of(op[1].reg) >= 13) return "and_operands";
        *out = emit(m, IR_OP_AND, 32, 0, source, constant(m, 1));
        return NULL;
    }
    if (m->observation && m->trace->thumb && insn->id == ARM_INS_MVN && a->op_count == 2 &&
        rd != 13 && (op[1].type != ARM_OP_REG || op[1].reg != ARM_REG_SP)) {
        Value rhs = arithmetic_operand(m, op + 1);
        if (!rhs.id) return "mvn_operand";
        *out = emit(m, IR_OP_NOT, 32, 0, rhs, (Value){0});
        return NULL;
    }
    if (insn->id == ARM_INS_MOVT && a->op_count == 2 && op[1].type == ARM_OP_IMM) {
        Value low = emit(m, IR_OP_AND, 32, 0, m->regs[rd], constant(m, 0xffff));
        *out = emit(m, IR_OP_OR, 32, 0, low, constant(m, (uint32_t)op[1].imm << 16));
        return NULL;
    }
    if ((insn->id == ARM_INS_ADD || insn->id == ARM_INS_SUB ||
         (m->itstate && insn->id == ARM_INS_EOR)) &&
        (a->op_count == 3 || (m->trace->thumb && a->op_count == 2))) {
        Value left = a->op_count == 2 ? m->regs[rd] : operand(m, op + 1);
        Value right = arithmetic_operand(m, op + a->op_count - 1);
        if (!left.id || !right.id) return "arithmetic_operands";
        IrOpcode opcode = insn->id == ARM_INS_ADD ? IR_OP_ADD :
                          insn->id == ARM_INS_SUB ? IR_OP_SUB : IR_OP_XOR;
        if (m->observation && m->trace->thumb && !m->itstate && opcode == IR_OP_SUB &&
            left.id == right.id) {
            *out = constant(m, 0);
            return NULL;
        }
        *out = emit(m, opcode, 32, 0, left, right);
        return NULL;
    }
    return "unsupported_instruction";
}

static Value pack_nzcv(Model *m, Value n, Value z, Value c, Value v) {
    Value nz = emit(m, IR_OP_CONCAT, 2, 0, n, z);
    Value cv = emit(m, IR_OP_CONCAT, 2, 0, c, v);
    return emit(m, IR_OP_CONCAT, 4, 0, nz, cv);
}

static bool guard_flags(Model *m, Value flags, uint8_t nzcv) {
    if (nzcv > 15) return false;
    Value snapshot = emit(m, IR_OP_CONST, 4, nzcv, (Value){0}, (Value){0});
    return guard(m, emit(m, IR_OP_EQ, 1, 0, flags, snapshot));
}

static bool guard_nzcv(Model *m, Value n, Value z, Value c, Value v, uint8_t nzcv) {
    return guard_flags(m, pack_nzcv(m, n, z, c, v), nzcv);
}

static FlagValues cmp_flags(Model *m, Value lhs, Value rhs) {
    Value diff = emit(m, IR_OP_SUB, 32, 0, lhs, rhs);
    Value n = emit(m, IR_OP_EXTRACT, 1, 31, diff, (Value){0});
    Value z = emit(m, IR_OP_EQ, 1, 0, lhs, rhs);
    Value c = emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_ULT, 1, 0, lhs, rhs), (Value){0});
    Value overflow = emit(m, IR_OP_AND, 32, 0, emit(m, IR_OP_XOR, 32, 0, lhs, rhs),
                          emit(m, IR_OP_XOR, 32, 0, lhs, diff));
    Value v = emit(m, IR_OP_EXTRACT, 1, 31, overflow, (Value){0});
    return (FlagValues){diff, n, z, c, v};
}

static Value cmp_nzcv(Model *m, Value lhs, Value rhs) {
    FlagValues f = cmp_flags(m, lhs, rhs);
    return pack_nzcv(m, f.n, f.z, f.c, f.v);
}

/* Record the comparison at its consumer. Registers may have changed
 * since CMP, so reuse the captured operands rather than reading them again. */
static void record_cmp_snapshot(Model *m, const ArmBranchStep *s) {
    m->cmp_snapshot[s - m->trace->steps] = cmp_nzcv(m, m->left, m->right).id;
    m->check_cmp = true;
}

static bool guard_cmp(Model *m, Value lhs, Value rhs, uint8_t nzcv) {
    return guard_flags(m, cmp_nzcv(m, lhs, rhs), nzcv);
}

/* Adjacent IT condition codes are complements. The mask switches slots
 * between them while the flag producer remains the same. */
static bool it_base_taken(unsigned base, uint8_t nzcv) {
    switch (base) {
    case 0: return (nzcv & 4) != 0;                    /* EQ */
    case 2: return (nzcv & 2) != 0;
    case 4: return (nzcv & 8) != 0;                    /* HS */
    case 8: return (nzcv & 6) == 2;                    /* HI: C && !Z */
    case 10: return !!(nzcv & 8) == !!(nzcv & 1);       /* GE: N == V */
    case 12: return !(nzcv & 4) && !!(nzcv & 8) == !!(nzcv & 1); /* GT */
    default: return false;
    }
}

/* The IT predicate may change on another input. Check original CMP flags
 * without inserting an equality constraint on the entire NZCV snapshot. */
static bool check_thumb_cmp(Model *m, const ArmBranchStep *s, const char *error) {
    if (!m->cmp_step || m->cmp_step >= s) return false;
    for (const ArmBranchStep *p = m->cmp_step + 1; p < s; ++p)
        if (p->nzcv != s->nzcv) return false;
    unsigned i = m->cmp_step - m->trace->steps;
    m->flag_nzcv[i] = cmp_nzcv(m, m->left, m->right).id;
    m->flag_error[i] = error;
    m->check_flags = true;
    return m->flag_nzcv[i] != 0;
}

static const char *start_it(Model *m, const ArmBranchStep *s, uint32_t next, uint8_t next_nzcv, bool last) {
    unsigned base = (s->insn >> 4) & 14;
    if (m->itstate || s->load_size || last || next != s->pc + 2 ||
        (!m->observation && (base > 2 || s->load_count || (s->pc & 1) || s->insn > 0xffff)))
        return "unsupported_it_header";
    arm_cc cc;
    switch (base) {
    case 0: cc = ARM_CC_EQ; break;
    case 2: cc = ARM_CC_HS; break;
    case 4: cc = ARM_CC_MI; break;
    case 8: cc = ARM_CC_HI; break;
    case 10: cc = ARM_CC_GE; break;
    case 12: cc = ARM_CC_GT; break;
    default: return "unsupported_it_header";
    }
    if (base >= 8 && s->nzcv != next_nzcv) return "it_header_changed_flags";
    if (!m->observation) {
        if (s->nzcv > 15 || s->nzcv != next_nzcv) return "it_header_changed_flags";
        bool cmp = m->left.id && m->right.id;
        if (cmp && !check_thumb_cmp(m, s, "it_compare_flags")) return "it_compare_flags";
        m->it_flag = cmp && base == 2 ? cmp_flags(m, m->left, m->right).c : condition(m, cc);
    } else {
        m->it_flag = condition(m, cc);
    }
    if (!m->it_flag.id) return "unknown_it_flags";
    if (base == 4 && (!m->shift_negative.id || s->nzcv != next_nzcv)) return "it_negative_flags";
    if (m->observation && base && base != 4 && (!m->left.id || !m->right.id || !guard_cmp(m, m->left, m->right, s->nzcv)))
        return "it_compare_flags";
    m->itstate = s->insn & 255;
    m->it_flag_set = it_base_taken(base, s->nzcv);
    if (m->observation) {
        unsigned i = m->observation->count++;
        m->observation->predicates[i] = (ArmItPredicate){
            .pc = s->pc, .compare_pc = m->compare_pc, .zero = (s->nzcv & 4) != 0,
            .uses_carry = base == 2, .carry = (s->nzcv & 2) != 0, .sources = m->it_flag.live,
            .base_condition = base, .base_taken = m->it_flag_set};
        m->predicate_ids[i] = m->it_flag.id;
    }
    m->result.it_blocks++;
    return NULL;
}

static Value select_value(Model *m, Value pred, bool executed, Value written, Value old, unsigned width) {
    if (written.id == old.id) return old;
    Value live = executed ? written : old;
    IrInstSpec select = {.op = IR_OP_ITE, .type = ir_type_bv(width),
                         .args = {pred.id, written.id, old.id}, .origin = m->origin};
    live = with_predicate(live, pred);
    live.id = ir_emit_value(m->ir, m->block, select);
    if (pred.offsets) live.offsets = pred.offsets | written.offsets | old.offsets;
    return live;
}

static Value select_register(Model *m, Value pred, bool executed, Value written, Value old) {
    return select_value(m, pred, executed, written, old, 32);
}

static const char *it_memory(Model *m, const cs_arm *a, const ArmBranchStep *s,
                             Value pred, bool executed, uint8_t next_nzcv) {
    unsigned form = s->insn & ~0x7ffu;
    ArmStore store;
    bool is_store = tf_thumb_word_store(s, &store);
    if (s->size != 2 || a->op_count != 2 || (!is_store && form != 0x6800 && form != 0x7800))
        return "unsupported_it_slot";
    if (s->nzcv != next_nzcv) return "it_memory_changed_flags";
    if (is_store) return scalar_store(m, s, next_nzcv, store, pred, executed);
    unsigned width = form == 0x6800 ? 4 : 1;
    if (s->has_store || s->load_count != (unsigned)executed ||
        s->load_size != (executed ? width : 0)) return "it_memory_event_mismatch";
    unsigned rd = s->insn & 7;
    Value old = m->regs[rd];
    if (!executed) {
        /* No address is evaluated and no memory value is available. */
        m->regs[rd] = with_predicate(old, pred);
        return NULL;
    }
    const char *err = form == 0x6800 ? word_load(m, a, s, false, next_nzcv) :
                                      load_byte(m, &a->operands[1], s, rd, false);
    if (!err) m->regs[rd] = select_register(m, pred, true, m->regs[rd], old);
    return err;
}

static void save_branch_flags(Model *m, const ArmBranchStep *s, uint8_t next_nzcv,
                              FlagValues f, const char *error);
static FlagValues prior_flags(Model *m);

/* BX LR T1 in the final IT slot is a conditional return. Even when skipped,
 * both possible successors must be known, distinct and in Thumb state. */
static const char *it_return(Model *m, const cs_arm *a, const ArmBranchStep *s,
                             uint32_t next, uint8_t next_nzcv, bool last, Value pred, bool executed) {
    if ((m->itstate & 7) || s->size != 2 || s->insn != 0x4770 || (s->pc & 1) ||
        a->op_count != 1 || a->operands[0].reg != ARM_REG_LR || a->update_flags ||
        s->load_size || s->load_count || s->has_store) return "unsupported_it_return";
    if (s->nzcv != next_nzcv) return "it_slot_changed_flags";
    unsigned width;
    Value lr = m->regs[14];
    const IrInstSpec *def = value_definition(m, lr.id, &width);
    if (lr.offsets || !def || def->op != IR_OP_CONST || width != 32 || !(def->immediate & 1))
        return "indirect_target_unknown";
    uint32_t target = (uint32_t)def->immediate & ~1u, fallthrough = s->pc + 2u;
    if (target == fallthrough || next != (executed ? target : fallthrough))
        return "branch_successor";
    m->result.it_slots++;
    m->result.it_executed += executed;
    m->itstate = 0;
    return conditional_edge(m, pred, s->pc, m->compare_pc, target, fallthrough, next, last);
}

/* CMP (immediate) T1 writes all four flags if executed. Retain the old
 * flag expressions in the skipped arm, including C and V. */
static const char *it_cmp_imm(Model *m, const cs_arm *a, const ArmBranchStep *s,
                              uint8_t next_nzcv, Value pred, bool executed, int rn) {
    if ((m->itstate & 7) || !a->update_flags || s->size != 2 || (s->insn & ~0x7ffu) != 0x2800 ||
        rn != (int)((s->insn >> 8) & 7) || a->op_count != 2 ||
        a->operands[1].type != ARM_OP_IMM || a->operands[1].imm != (int)(s->insn & 255))
        return "unsupported_it_flags";
    if (next_nzcv > 15 || (!executed && s->nzcv != next_nzcv)) return "it_cmp_flags_mismatch";
    FlagValues old = prior_flags(m);
    if (!old.n.id || !old.z.id || !old.c.id || !old.v.id) return "unknown_it_flags";
    FlagValues f = cmp_flags(m, m->regs[rn], constant(m, s->insn & 255));
    f.n = select_value(m, pred, executed, f.n, old.n, 1);
    f.z = select_value(m, pred, executed, f.z, old.z, 1);
    f.c = select_value(m, pred, executed, f.c, old.c, 1);
    f.v = select_value(m, pred, executed, f.v, old.v, 1);
    f.result = (Value){0};
    uint32_t prior_pc = m->compare_pc;
    save_branch_flags(m, s, next_nzcv, f, "it_cmp_flags_mismatch");
    if (!executed) m->compare_pc = prior_pc;
    return NULL;
}

static const char *it_slot(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                           uint32_t next, uint8_t next_nzcv, bool last) {
    const cs_arm *a = &insn->detail->arm;
    bool flag_set = it_base_taken((m->itstate >> 4) & 14, s->nzcv);
    if (flag_set != m->it_flag_set ||
        a->writeback || a->cc != ARM_CC_AL || !a->op_count || a->operands[0].type != ARM_OP_REG)
        return "unsupported_it_slot";
    /* Even conditions test the flag, odd conditions test its complement. */
    bool positive = !(m->itstate & 16);
    bool executed = positive == m->it_flag_set;
    Value pred = m->it_flag;
    if (!positive) pred = emit(m, IR_OP_NOT, 1, 0, pred, (Value){0});
    if (!m->observation && insn->id == ARM_INS_BX)
        return it_return(m, a, s, next, next_nzcv, last, pred, executed);
    if (last || next != s->pc + s->size) return "unsupported_it_slot";
    int rd = index_of(a->operands[0].reg);
    bool lr_result = m->observation && rd == 14 && insn->id == ARM_INS_EOR &&
                     insn->size == 4 && !a->update_flags;
    if (rd < 0 || (rd >= 13 && !lr_result)) return "unsupported_it_destination";
    if (m->observation && (insn->id == ARM_INS_LDR || insn->id == ARM_INS_LDRB || insn->id == ARM_INS_STR)) {
        const char *err = it_memory(m, a, s, pred, executed, next_nzcv);
        if (err) return err;
    } else if (m->observation && insn->id == ARM_INS_STRB && s->size == 2 &&
               (s->insn & 0xf800u) == 0x7000) {
        /* The slow stdio path skips this STRB. An executed byte store needs a memory model. */
        if (executed || s->has_store || s->load_count || s->load_size) return "unsupported_it_byte_store";
        if (s->nzcv != next_nzcv) return "it_slot_changed_flags";
    } else if (s->load_count || s->load_size || s->has_store) {
        return "unsupported_it_slot";
    } else if (!m->observation && insn->id == ARM_INS_CMP) {
        const char *err = it_cmp_imm(m, a, s, next_nzcv, pred, executed, rd);
        if (err) return err;
    } else if (m->observation && insn->id == ARM_INS_CMP) {
        /* CMP (immediate) T1 carries an unmodified imm8. T2 uses
         * ThumbExpandImm, which forbids replicated all-zero imm8 forms. */
        bool narrow = s->size == 2 && (s->insn & 0xf800) == 0x2800;
        if ((m->itstate & 7) || !a->update_flags || (!narrow && s->size != 4) ||
            a->op_count != 2 || a->operands[1].type != ARM_OP_IMM ||
            (!narrow && !a->operands[1].imm && ((s->insn >> 28) & 3))) return "unsupported_it_flags";
        Value rhs = operand(m, a->operands + 1);
        if (!rhs.id || !m->left.id || !m->right.id || !guard_cmp(m, m->left, m->right, s->nzcv))
            return "it_compare_flags";
        m->left = select_register(m, pred, executed, m->regs[rd], m->left);
        m->right = select_register(m, pred, executed, rhs, m->right);
        if (!guard_cmp(m, m->left, m->right, next_nzcv)) return "it_compare_flags";
        if (executed) m->compare_pc = s->pc;
    } else {
        /* A narrow data-processing write suppresses its implicit flag update
         * inside IT. Explicit wide flag writes need their own semantics. */
        if (a->update_flags && s->size != 2) return "unsupported_it_flags";
        unsigned base = (m->itstate >> 4) & 14;
        if ((!m->observation || insn->id == ARM_INS_AND || base >= 8) &&
            s->nzcv != next_nzcv) return "it_slot_changed_flags";
        Value written = {0};
        if (register_write(m, insn, rd, &written)) return "unsupported_it_slot";
        m->regs[rd] = select_register(m, pred, executed, written, m->regs[rd]);
    }
    m->result.it_slots++;
    m->result.it_executed += executed;
    /* ARM ITAdvance: shift the mask unless the current slot was the last. */
    m->itstate = (m->itstate & 7) ? ((m->itstate & 0xe0) | ((m->itstate << 1) & 31)) : 0;
    return NULL;
}

static FlagValues add_flags(Model *m, Value lhs, Value rhs) {
    Value sum = emit(m, IR_OP_ADD, 32, 0, lhs, rhs);
    Value n = emit(m, IR_OP_EXTRACT, 1, 31, sum, (Value){0});
    Value z = emit(m, IR_OP_EQ, 1, 0, sum, constant(m, 0));
    Value c = emit(m, IR_OP_ULT, 1, 0, sum, lhs);
    Value lhs_change = emit(m, IR_OP_XOR, 32, 0, lhs, sum);
    Value rhs_change = emit(m, IR_OP_XOR, 32, 0, rhs, sum);
    Value v = emit(m, IR_OP_EXTRACT, 1, 31, emit(m, IR_OP_AND, 32, 0, lhs_change, rhs_change), (Value){0});
    return (FlagValues){sum, n, z, c, v};
}

static uint32_t rotate_right32(uint32_t value, unsigned rotation) {
    return rotation ? (value >> rotation) | (value << (32 - rotation)) : value;
}

/* Validate the modified immediate against the instruction bytes, independent
 * of Capstone. Only the unshifted register form is supported here. */
static bool cmn_operands(const cs_arm *a, const ArmBranchStep *s, bool thumb) {
    const cs_arm_op *op = a->operands;
    if (s->size != 4 || !a->update_flags || a->cc != ARM_CC_AL || a->writeback ||
        a->op_count != 2 || op[0].type != ARM_OP_REG || op[0].subtracted || op[1].subtracted ||
        op[0].shift.type != ARM_SFT_INVALID || op[1].shift.type != ARM_SFT_INVALID) return false;
    uint32_t bits = s->insn;
    int rn = (bits >> (thumb ? 0 : 16)) & 15;
    if (rn == 15 || rn == 13 || index_of(op[0].reg) != rn) return false;
    if (op[1].type == ARM_OP_REG) {
        int rm = (bits >> (thumb ? 16 : 0)) & 15;
        return rm != 15 && rm != 13 && index_of(op[1].reg) == rm &&
            (bits & 0xfff0fff0u) == (thumb ? 0x0f00eb10u : 0xe1700000u);
    }
    if (op[1].type != ARM_OP_IMM) return false;
    uint32_t imm;
    if (thumb) {
        if ((bits & 0x8f00fbf0u) != 0x0f00f110u) return false;
        unsigned high = ((bits >> 7) & 8) | ((bits >> 28) & 7);
        uint32_t low = (bits >> 16) & 255;
        if (high < 4) {
            static const uint32_t expand[] = {1, 0x00010001u, 0x01000100u, 0x01010101u};
            if (high && !low) return false;
            imm = low * expand[high];
        } else {
            imm = rotate_right32(128 | (low & 127), (high << 1) | (low >> 7));
        }
    } else {
        if ((bits & 0xfff0f000u) != 0xe3700000u) return false;
        imm = rotate_right32(bits & 255, ((bits >> 8) & 15) * 2);
    }
    return (uint32_t)op[1].imm == imm;
}

/* Check each flag write on the original input, even if a later instruction
 * overwrites NZCV. Do not constrain a different input to the same flags. */
static void save_branch_flags(Model *m, const ArmBranchStep *s, uint8_t next_nzcv,
                              FlagValues f, const char *error) {
    unsigned i = s - m->trace->steps;
    m->flags = f;
    /* Fill unknown, preserved bits for concrete checking only. */
    if (!f.c.id) f.c = emit(m, IR_OP_CONST, 1, (s->nzcv >> 1) & 1, (Value){0}, (Value){0});
    if (!f.v.id) f.v = emit(m, IR_OP_CONST, 1, s->nzcv & 1, (Value){0}, (Value){0});
    m->flag_nzcv[i] = pack_nzcv(m, f.n, f.z, f.c, f.v).id;
    m->active_flag_error = m->flag_error[i] = error;
    m->check_flags = true;
    m->left = m->right = m->result_zero = m->result_carry = (Value){0};
    m->result_overflow = m->shift_negative = (Value){0};
    m->result_nzcv = next_nzcv;
    m->compare_pc = s->pc;
}

static FlagValues prior_flags(Model *m) {
    if (m->flags.z.id) return m->flags;
    if (m->left.id && m->right.id) return cmp_flags(m, m->left, m->right);
    if (m->result_zero.id)
        return (FlagValues){.c = m->result_carry, .v = m->result_overflow};
    return (FlagValues){0};
}

static const char *branch_cmn(Model *m, const cs_arm *a, const ArmBranchStep *s,
                              uint32_t next, uint8_t next_nzcv) {
    if (!cmn_operands(a, s, m->trace->thumb)) return "unsupported_cmn_form";
    if ((s->pc & (m->trace->thumb ? 1u : 3u)) || next != s->pc + 4u)
        return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv > 15) return "invalid_nzcv";
    Value lhs = operand(m, a->operands);
    Value rhs = operand(m, a->operands + 1);
    if (!lhs.id || !rhs.id) return "cmn_operands";
    save_branch_flags(m, s, next_nzcv, add_flags(m, lhs, rhs), "cmn_flags_mismatch");
    return NULL;
}

/* ADDS (register, imm3 or imm8) writes the sum. CMN immediate only writes flags. */
static const char *observe_add_flags(Model *m, const cs_arm *a, const ArmBranchStep *s, uint8_t next_nzcv,
                                     bool cmn) {
    Value lhs, rhs;
    bool imm8 = s->size == 2 && (s->insn & 0xf800u) == 0x3000;
    unsigned rd = imm8 ? (s->insn >> 8) & 7 : s->insn & 7;
    unsigned operand_field = imm8 ? s->insn & 255 : (s->insn >> 6) & 7;
    bool immediate = imm8 || (s->insn & 0x400);
    if (cmn) {
        if (s->size != 4 || !a->update_flags || a->op_count != 2 || a->operands[0].type != ARM_OP_REG ||
            a->operands[1].type != ARM_OP_IMM) return "unsupported_cmn_form";
        lhs = operand(m, &a->operands[0]);
        uint32_t imm = (uint32_t)a->operands[1].imm;
        /* Replicating an all-zero imm8 is unpredictable in ThumbExpandImm. */
        if (!lhs.id || a->operands[1].shift.type != ARM_SFT_INVALID || a->operands[1].subtracted ||
            (!imm && ((s->insn >> 28) & 3))) return "unsupported_cmn_form";
        rhs = constant(m, imm);
    } else {
        lhs = m->regs[imm8 ? rd : (s->insn >> 3) & 7];
        rhs = immediate ? constant(m, operand_field) : m->regs[operand_field];
    }
    if (next_nzcv > 15) return "invalid_nzcv";
    FlagValues f = add_flags(m, lhs, rhs);
    Value sum = f.result, n = f.n, z = f.z, c = f.c, v = f.v;
    if (!guard_nzcv(m, n, z, c, v, next_nzcv)) return cmn ? "cmn_flag_guard" : "adds_flag_guard";
    m->left = m->right = (Value){0};
    m->compare_pc = s->pc;
    m->shift_negative = (Value){0};
    if (cmn) {
        m->result_zero = (Value){0};
        m->cmn_hi = emit(m, IR_OP_AND, 1, 0, c, emit(m, IR_OP_NOT, 1, 0, z, (Value){0}));
        ArmRegisterObservation *out = m->observation;
        out->cmn[out->cmn_count++] = (ArmCmnFlags){.pc = s->pc, .nzcv = next_nzcv, .operand = lhs.live};
    } else {
        m->cmn_hi = (Value){0};
        if (immediate && operand_field) {
            const IrValue *value = ir_module_value(m->ir, lhs.id);
            const IrInst *definition = value ? ir_module_inst(m->ir, value->definition) : NULL;
            if (definition && definition->spec.op == IR_OP_ZEXT) {
                const IrValue *source = ir_module_value(m->ir, definition->spec.args[0]);
                /* At most 0x7fffffff + 255, so this sum cannot wrap to zero. */
                if (source && source->type.bits < 32)
                    z = emit(m, IR_OP_CONST, 1, 0, (Value){0}, (Value){0});
            }
        }
        m->result_zero = z;
        m->result_carry = c;
        m->result_nzcv = next_nzcv;
        m->regs[rd] = sum;
    }
    return NULL;
}

static const char *observe_shift_flags(Model *m, const ArmBranchStep *s, uint8_t next_nzcv, bool right) {
    /* LSL 1..31 or LSR 1..32. V is preserved. */
    unsigned shift = (s->insn >> 6) & 31, src = (s->insn >> 3) & 7, dst = s->insn & 7;
    if (s->size == 4) {
        unsigned second = s->insn >> 16;
        src = second & 15;
        dst = (second >> 8) & 15;
        shift = ((second >> 10) & 28) | ((second >> 6) & 3);
        if (src == 13 || src == 15 || dst == 13 || dst == 15 || (!right && !shift))
            return "unsupported_shift_register";
    }
    if (!shift) shift = 32; /* LSR encodes #32 as zero. */
    Value source = m->regs[src];
    Value result = emit(m, right ? IR_OP_LSHR : IR_OP_SHL, 32, 0, source, constant(m, shift));
    Value n = emit(m, IR_OP_EXTRACT, 1, 31, result, (Value){0});
    Value z = emit(m, IR_OP_EQ, 1, 0, result, constant(m, 0));
    Value c = emit(m, IR_OP_EXTRACT, 1, right ? shift-1 : 32-shift, source, (Value){0});
    Value v = emit(m, IR_OP_CONST, 1, s->nzcv & 1, (Value){0}, (Value){0});
    if (next_nzcv > 15 || !guard_nzcv(m, n, z, c, v, next_nzcv)) return "shift_flag_guard";
    m->left = m->right = m->cmn_hi = (Value){0};
    m->compare_pc = s->pc;
    m->result_zero = z;
    m->result_carry = c;
    m->shift_negative = n;
    m->result_nzcv = next_nzcv;
    m->regs[dst] = result;
    return NULL;
}

static const char *observe_logical_flags(Model *m, const ArmBranchStep *s, uint8_t next_nzcv, Value result) {
    Value n = emit(m, IR_OP_EXTRACT, 1, 31, result, (Value){0});
    Value z = emit(m, IR_OP_EQ, 1, 0, result, constant(m, 0));
    /* These unshifted forms preserve C and V. Reuse carry with a known producer. */
    Value carry = m->result_zero.id ? m->result_carry : (Value){0};
    Value c = carry.id ? carry : emit(m, IR_OP_CONST, 1, (s->nzcv >> 1) & 1, (Value){0}, (Value){0});
    Value v = emit(m, IR_OP_CONST, 1, s->nzcv & 1, (Value){0}, (Value){0});
    if (next_nzcv > 15 || !guard_nzcv(m, n, z, c, v, next_nzcv)) return "logical_flag_guard";
    m->left = m->right = m->cmn_hi = m->shift_negative = (Value){0};
    m->compare_pc = s->pc;
    m->result_zero = z;
    m->result_carry = carry;
    m->result_nzcv = next_nzcv;
    return NULL;
}

static const char *observe_bitwise(Model *m, const cs_insn *insn) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    if (a->op_count != 3 || op[0].type != ARM_OP_REG || op[1].type != ARM_OP_REG)
        return "bitwise_operands";
    int rd = index_of(op[0].reg), rn = index_of(op[1].reg);
    if (rd < 0 || rn < 0 || rd == 13 || rn == 13 ||
        (op[2].type == ARM_OP_REG && op[2].reg == ARM_REG_SP)) return "bitwise_register";
    Value lhs = operand(m, op + 1), rhs = arithmetic_operand(m, op + 2);
    if (!lhs.id || !rhs.id) return "bitwise_operand";
    IrOpcode code = insn->id == ARM_INS_EOR ? IR_OP_XOR :
                    insn->id == ARM_INS_AND ? IR_OP_AND : IR_OP_OR;
    m->regs[rd] = code == IR_OP_XOR && lhs.id == rhs.id ?
        constant(m, 0) : emit(m, code, 32, 0, lhs, rhs);
    return NULL;
}

static const char *observe_integer(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                                   uint8_t nzcv) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    if (a->op_count < 2 || a->op_count > 4 || op[0].type != ARM_OP_REG) return "integer_operands";
    int rd = index_of(op[0].reg);
    if (rd < 0 || rd == 13) return "integer_destination";
    for (unsigned i = 1; i < a->op_count; i++)
        if (op[i].shift.type != ARM_SFT_INVALID || op[i].subtracted ||
            (op[i].type == ARM_OP_REG && (index_of(op[i].reg) < 0 || op[i].reg == ARM_REG_SP)))
            return "integer_operand";
    bool narrow = s->size == 2;
    if (a->update_flags ? !narrow : s->nzcv != nzcv) return "integer_flags";
    Value v = {0};
    if (insn->id == ARM_INS_UBFX || insn->id == ARM_INS_SBFX) {
        if (a->op_count != 4 || op[1].type != ARM_OP_REG ||
            op[2].type != ARM_OP_IMM || op[3].type != ARM_OP_IMM) return "extract_operands";
        unsigned lsb = op[2].imm, len = op[3].imm;
        if (!len || lsb >= 32 || len > 32-lsb || a->update_flags) return "extract_range";
        v = emit(m, IR_OP_EXTRACT, len, lsb, operand(m, op+1), (Value){0});
        if (len < 32)
            v = emit(m, insn->id == ARM_INS_SBFX ? IR_OP_SEXT : IR_OP_ZEXT, 32, 0, v, (Value){0});
    } else if (insn->id == ARM_INS_REV) {
        if (a->op_count != 2 || op[1].type != ARM_OP_REG || a->update_flags) return "rev_form";
        Value source = operand(m, op+1);
        for (unsigned i = 0; i < 4; i++) {
            Value b = emit(m, IR_OP_EXTRACT, 8, 8*i, source, (Value){0});
            v = i ? emit(m, IR_OP_CONCAT, 8*(i+1), 0, v, b) : b;
        }
    } else if (insn->id == ARM_INS_MUL || insn->id == ARM_INS_MLA) {
        bool acc = insn->id == ARM_INS_MLA;
        if (acc ? (a->op_count != 4 || a->update_flags) :
            (a->op_count != 3 && !(narrow && a->op_count == 2))) return "multiply_form";
        for (unsigned i = 1; i < a->op_count; i++)
            if (op[i].type != ARM_OP_REG) return "multiply_operands";
        Value lhs = a->op_count == 2 ? m->regs[rd] : operand(m, op+2);
        v = emit(m, IR_OP_MUL, 32, 0, lhs, operand(m, op+1));
        if (acc) v = emit(m, IR_OP_ADD, 32, 0, v, operand(m, op+3));
    } else {
        /* Two-register Thumb logical instructions update only N and Z. */
        if (!narrow || a->op_count != 2 || op[1].type != ARM_OP_REG ||
            !a->update_flags) return "logical_form";
        Value lhs = m->regs[rd], rhs = operand(m, op+1);
        IrOpcode code = insn->id == ARM_INS_EOR ? IR_OP_XOR :
                        insn->id == ARM_INS_AND ? IR_OP_AND : IR_OP_OR;
        if (insn->id == ARM_INS_MVN) v = emit(m, IR_OP_NOT, 32, 0, rhs, (Value){0});
        else v = code == IR_OP_XOR && lhs.id == rhs.id ? constant(m, 0) : emit(m, code, 32, 0, lhs, rhs);
    }
    m->regs[rd] = v;
    return a->update_flags ? observe_logical_flags(m, s, nzcv, v) : NULL;
}

/* MOVS (immediate) T1 outside IT writes a zero-extended imm8. Both N and
 * Z are fixed, even if the old destination or CMP depended on input. */
static const char *thumb_movs_imm(Model *m, const cs_arm *a, const ArmBranchStep *s,
                                  uint32_t next, uint8_t next_nzcv) {
    const cs_arm_op *op = a->operands;
    unsigned rd = (s->insn >> 8) & 7;
    unsigned imm = s->insn & 0xff;
    if (!a->update_flags || a->op_count != 2 || op[0].type != ARM_OP_REG ||
        index_of(op[0].reg) != (int)rd || op[1].type != ARM_OP_IMM || (uint32_t)op[1].imm != imm)
        return "unsupported_movs_immediate";
    if ((s->pc & 1) || next != s->pc + 2u) return "nonsequential_instruction";
    /* C and V are preserved. Never infer a symbolic carry from a snapshot. */
    if (s->nzcv > 15 || next_nzcv != ((s->nzcv & 3u) | (imm ? 0u : 4u)))
        return "movs_flags_mismatch";
    m->regs[rd] = constant(m, imm);
    FlagValues prior = prior_flags(m);
    m->flags = (FlagValues){0};
    m->result_carry = prior.c;
    m->result_overflow = prior.v;
    m->left = m->right = m->cmn_hi = (Value){0};
    m->result_zero = emit(m, IR_OP_CONST, 1, imm == 0, (Value){0}, (Value){0});
    m->shift_negative = emit(m, IR_OP_CONST, 1, 0, (Value){0}, (Value){0});
    m->result_nzcv = next_nzcv;
    m->compare_pc = s->pc;
    return NULL;
}

/* UXTB A1 and Thumb T1/T2 outside IT. The rotation is a whole number of
 * bytes, so the low byte of ROR(Rm, rotation) is a slice of the old Rm. */
static const char *branch_uxtb(Model *m, const cs_arm *a, const ArmBranchStep *s,
                              uint32_t next, uint8_t next_nzcv) {
    uint32_t bits = s->insn;
    int rd, rm;
    unsigned rotation = 0;
    if (!m->trace->thumb) {
        /* AL, Rn = 1111. Other Rn values select UXTAB. */
        if (s->size != 4 || (bits & 0xffff03f0u) != 0xe6ef0070u)
            return "unsupported_uxtb_form";
        rd = (bits >> 12) & 15;
        rm = bits & 15;
        rotation = ((bits >> 10) & 3) * 8;
    } else if (s->size == 2 && (bits & ~0x3fu) == 0xb2c0u) {
        rd = bits & 7;
        rm = (bits >> 3) & 7;
    } else if (s->size == 4 && (bits & 0xf0c0ffffu) == 0xf080fa5fu) {
        rd = (bits >> 24) & 15;
        rm = (bits >> 16) & 15;
        rotation = ((bits >> 20) & 3) * 8;
    } else return "unsupported_uxtb_form";
    const cs_arm_op *op = a->operands;
    if (rd == 13 || rd == 15 || rm == 13 || rm == 15 || a->op_count != 2 ||
        a->cc != ARM_CC_AL || a->writeback || a->update_flags ||
        op[0].type != ARM_OP_REG || index_of(op[0].reg) != rd ||
        op[1].type != ARM_OP_REG || index_of(op[1].reg) != rm ||
        op[1].shift.type != (rotation ? ARM_SFT_ROR : ARM_SFT_INVALID) ||
        op[1].shift.value != rotation) return "unsupported_uxtb_form";
    if ((s->pc & (m->trace->thumb ? 1u : 3u)) || next != s->pc + s->size)
        return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv != s->nzcv) return "uxtb_flags_mismatch";
    Value byte = emit(m, IR_OP_EXTRACT, 8, rotation, m->regs[rm], (Value){0});
    Value result = emit(m, IR_OP_ZEXT, 32, 0, byte, (Value){0});
    /* A direct word load can expose four distinct stdin bytes. Only the
     * selected byte contributes. Keep the wider set for mixed sources
     * or expressions the bit projection cannot resolve. */
    m->regs[rd] = project_direct(m, result);
    return NULL;
}

/* A consumer may be separated from its CMP by ordinary register writes.
 * Check every intervening snapshot and the original comparison operands.
 * A flag check is specific to the recorded input, never a path guard. */
static const char *a32_read_flags(Model *m, const ArmBranchStep *s, FlagValues *f,
                                   const char *mismatch) {
    *f = prior_flags(m);
    if (m->flags.z.id) return NULL; /* save_branch_flags already recorded the write */
    if (!m->cmp_step || m->cmp_step >= s || !f->z.id) return "unknown_a32_flags";
    for (const ArmBranchStep *p = m->cmp_step + 1; p < s; ++p)
        if (p->nzcv != s->nzcv) return mismatch;
    unsigned i = m->cmp_step - m->trace->steps;
    if (!m->flag_nzcv[i]) {
        m->flag_nzcv[i] = pack_nzcv(m, f->n, f->z, f->c, f->v).id;
        m->flag_error[i] = mismatch;
        m->check_flags = true;
    }
    return NULL;
}

/* Conditional BX LR is a two-way edge only for a known, same-ISA link.
 * In particular, do not use the observed successor as a guessed return PC. */
static const char *a32_return(Model *m, const cs_arm *a, const ArmBranchStep *s,
                              uint32_t next, uint8_t next_nzcv, bool last) {
    if (s->size != 4 || (s->pc & 3) || a->op_count != 1 || a->update_flags || a->writeback ||
        a->operands[0].type != ARM_OP_REG || a->operands[0].reg != ARM_REG_LR ||
        s->insn != (a->cc == ARM_CC_EQ ? 0x012fff1eu : 0x112fff1eu))
        return "unsupported_conditional_return";
    unsigned width;
    Value lr = m->regs[14];
    const IrInstSpec *link = value_definition(m, lr.id, &width);
    if (!link || link->op != IR_OP_CONST || width != 32 || (link->immediate & 3) || lr.offsets)
        return "conditional_return_target";
    uint32_t target = link->immediate, fallthrough = s->pc + 4u;
    bool taken = ((s->nzcv & 4) != 0) == (a->cc == ARM_CC_EQ);
    if (s->nzcv > 15 || next_nzcv != s->nzcv) return "conditional_return_flags_mismatch";
    if (target == fallthrough || next != (taken ? target : fallthrough)) return "branch_successor";
    FlagValues f;
    const char *err = a32_read_flags(m, s, &f, "conditional_return_flags_mismatch");
    if (err) return err;
    Value pred = a->cc == ARM_CC_EQ ? f.z : emit(m, IR_OP_NOT, 1, 0, f.z, (Value){0});
    return conditional_edge(m, pred, s->pc, m->compare_pc, target, fallthrough, next, last);
}

/* CMPNE (immediate) can follow TST. When Z is set the old N,Z,C,V survive
 * individually. The previous producer need not itself be a subtraction. */
static const char *a32_cmpne(Model *m, const cs_arm *a, const ArmBranchStep *s,
                              uint32_t next, uint8_t next_nzcv) {
    const cs_arm_op *op = a->operands;
    int rn = (s->insn >> 16) & 15;
    uint32_t imm = rotate_right32(s->insn & 255, ((s->insn >> 8) & 15) * 2);
    if (s->size != 4 || (s->insn & 0xfff0f000u) != 0x13500000u || a->op_count != 2 ||
        !a->update_flags || a->writeback || rn == 13 || rn == 15 || op[0].type != ARM_OP_REG ||
        index_of(op[0].reg) != rn || op[1].type != ARM_OP_IMM || (uint32_t)op[1].imm != imm)
        return "unsupported_cmpne_form";
    if ((s->pc & 3) || next != s->pc + 4u) return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv > 15) return "invalid_nzcv";
    bool executed = !(s->nzcv & 4);
    if (!executed && next_nzcv != s->nzcv) return "cmpne_flags_mismatch";
    FlagValues old;
    const char *err = a32_read_flags(m, s, &old, "cmpne_input_flags_mismatch");
    if (err) return err;
    if (!old.n.id || !old.z.id) return "unknown_a32_flags";
    /* TST can preserve C or V from outside the trace. Use these bits only
     * for the recorded NZCV check. A later branch cannot depend on them. */
    bool known_c = old.c.id != 0, known_v = old.v.id != 0;
    if (!known_c) old.c = emit(m, IR_OP_CONST, 1, (s->nzcv >> 1) & 1, (Value){0}, (Value){0});
    if (!known_v) old.v = emit(m, IR_OP_CONST, 1, s->nzcv & 1, (Value){0}, (Value){0});
    Value pred = emit(m, IR_OP_NOT, 1, 0, old.z, (Value){0});
    FlagValues f = cmp_flags(m, m->regs[rn], constant(m, imm));
    f.n = select_value(m, pred, executed, f.n, old.n, 1);
    f.z = select_value(m, pred, executed, f.z, old.z, 1);
    f.c = select_value(m, pred, executed, f.c, old.c, 1);
    f.v = select_value(m, pred, executed, f.v, old.v, 1);
    f.result = (Value){0};
    uint32_t previous_pc = m->compare_pc;
    save_branch_flags(m, s, next_nzcv, f, "cmpne_flags_mismatch");
    if (!known_c) m->flags.c = (Value){0};
    if (!known_v) m->flags.v = (Value){0};
    if (!executed) m->compare_pc = previous_pc;
    return NULL;
}

/* These A1 forms have an unshifted register or a modified immediate.
 * Verify S, condition and all three operand positions from the raw word.
 * In MUL the result and both source registers occupy different fields. */
static const char *a32_integer(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                               uint32_t next, uint8_t next_nzcv) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    uint32_t word = s->insn;
    bool mul = insn->id == ARM_INS_MUL;
    bool imm = (word & (1u << 25)) != 0;
    int rd = (word >> (mul ? 16 : 12)) & 15;
    int rn = (word >> (mul ? 0 : 16)) & 15;
    int rm = (word >> (mul ? 8 : 0)) & 15;
    bool subs = insn->id == ARM_INS_SUB && a->cc == ARM_CC_AL;
    if (s->size != 4 || a->op_count != 3 || a->writeback ||
        (insn->id != ARM_INS_ADC && a->update_flags != subs) ||
        rd == 13 || rd == 15 || rn == 13 || rn == 15 ||
        op[0].type != ARM_OP_REG || index_of(op[0].reg) != rd ||
        op[1].type != ARM_OP_REG || index_of(op[1].reg) != rn)
        return "unsupported_a32_integer";
    if (imm) {
        uint32_t value = rotate_right32(word & 255, ((word >> 8) & 15) * 2);
        if (op[2].type != ARM_OP_IMM || (uint32_t)op[2].imm != value)
            return "unsupported_a32_integer";
    } else if (op[2].type != ARM_OP_REG || index_of(op[2].reg) != rm ||
               rm == 13 || rm == 15 || (!mul && (word & 0xff0u)))
        return "unsupported_a32_integer";
    if ((s->pc & 3) || next != s->pc + 4u) return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv > 15) return "invalid_nzcv";
    if (!subs && next_nzcv != s->nzcv) return "a32_integer_changed_flags";
    Value lhs = operand(m, op + 1), rhs = operand(m, op + 2);
    if (!lhs.id || !rhs.id) return "unsupported_a32_integer";
    Value result;
    switch (word >> 20) {
    case 0xe26: /* RSB Rd,Rn,#imm */
        if (insn->id != ARM_INS_RSB) return "unsupported_a32_integer";
        result = emit(m, IR_OP_SUB, 32, 0, rhs, lhs);
        break;
    case 0xe25: { /* SUBS Rd,Rn,#imm */
        if (!subs) return "unsupported_a32_integer";
        FlagValues f = cmp_flags(m, lhs, rhs);
        save_branch_flags(m, s, next_nzcv, f, "subs_flags_mismatch");
        result = f.result;
        break;
    }
    case 0xe2a: { /* ADC Rd,Rn,#imm with S=0. Capstone may still report S=1. */
        if (insn->id != ARM_INS_ADC) return "unsupported_a32_integer";
        FlagValues f;
        const char *err = a32_read_flags(m, s, &f, "adc_input_flags_mismatch");
        if (err) return err;
        if (!f.c.id) return "unknown_adc_carry";
        Value carry = emit(m, IR_OP_ZEXT, 32, 0, f.c, (Value){0});
        result = emit(m, IR_OP_ADD, 32, 0, emit(m, IR_OP_ADD, 32, 0, lhs, rhs), carry);
        break;
    }
    case 0x104: { /* SUBNE Rd,Rn,Rm */
        if (insn->id != ARM_INS_SUB || a->cc != ARM_CC_NE) return "unsupported_a32_integer";
        FlagValues f;
        const char *err = a32_read_flags(m, s, &f, "subne_input_flags_mismatch");
        if (err) return err;
        Value pred = emit(m, IR_OP_NOT, 1, 0, f.z, (Value){0});
        Value diff = emit(m, IR_OP_SUB, 32, 0, lhs, rhs);
        result = select_register(m, pred, !(s->nzcv & 4), diff, m->regs[rd]);
        break;
    }
    case 0xe38: case 0xe18:
        if (insn->id != ARM_INS_ORR) return "unsupported_a32_integer";
        result = emit(m, IR_OP_OR, 32, 0, lhs, rhs);
        break;
    case 0xe02:
        if (insn->id != ARM_INS_EOR) return "unsupported_a32_integer";
        result = emit(m, IR_OP_XOR, 32, 0, lhs, rhs);
        break;
    case 0xe00:
        if (mul && (word & 0xf0f0u) == 0x0090u)
            result = emit(m, IR_OP_MUL, 32, 0, lhs, rhs);
        else if (insn->id == ARM_INS_AND)
            result = emit(m, IR_OP_AND, 32, 0, lhs, rhs);
        else return "unsupported_a32_integer";
        break;
    default: return "unsupported_a32_integer";
    }
    m->regs[rd] = result;
    return NULL;
}

/* MOVEQ, MOVNE and MOVHS (unshifted register), MOVEQ immediate and MOVWNE.
 * A false condition preserves all 32 bits. MOVW clears the upper half. */
static const char *a32_conditional_move(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                                        uint32_t next, uint8_t next_nzcv) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    uint32_t bits = s->insn;
    int rd = (bits >> 12) & 15;
    if (s->size != 4 || rd == 13 || rd == 15 || a->op_count != 2 ||
        a->writeback || a->update_flags || op[0].type != ARM_OP_REG ||
        index_of(op[0].reg) != rd) return "unsupported_conditional_move";
    if (a->cc == ARM_CC_NE && op[1].type == ARM_OP_IMM) {
        uint32_t imm16 = ((bits >> 4) & 0xf000u) | (bits & 0xfffu);
        if ((bits & 0xfff00000u) != 0x13000000u || op[1].type != ARM_OP_IMM ||
            (uint32_t)op[1].imm != imm16) return "unsupported_conditional_move";
    } else if (op[1].type == ARM_OP_IMM) {
        uint32_t imm = rotate_right32(bits & 255, ((bits >> 8) & 15) * 2);
        if ((bits & 0xffff0000u) != 0x03a00000u || (uint32_t)op[1].imm != imm)
            return "unsupported_conditional_move";
    } else {
        int rm = bits & 15;
        uint32_t encoding = a->cc == ARM_CC_HS ? 0x21a00000u :
                            a->cc == ARM_CC_NE ? 0x11a00000u : 0x01a00000u;
        if ((bits & 0xffff0ff0u) != encoding || rm == 13 || rm == 15 ||
            op[1].type != ARM_OP_REG || index_of(op[1].reg) != rm)
            return "unsupported_conditional_move";
    }
    if ((s->pc & 3) || next != s->pc + 4u) return "nonsequential_instruction";
    if (s->nzcv > 15 || s->nzcv != next_nzcv) return "conditional_move_flags_mismatch";
    Value written = operand(m, op + 1);
    if (!written.id) return "unsupported_conditional_move";
    if (!m->flags.z.id && (!m->left.id || !m->right.id)) return "unknown_conditional_move_flags";
    FlagValues f;
    const char *err = a32_read_flags(m, s, &f, "conditional_move_flags_mismatch");
    if (err) return err;
    Value pred = a->cc == ARM_CC_HS ? f.c : f.z;
    if (!pred.id) return "unknown_conditional_move_flags";
    if (a->cc == ARM_CC_NE) pred = emit(m, IR_OP_NOT, 1, 0, pred, (Value){0});
    bool executed = a->cc == ARM_CC_HS ? (s->nzcv & 2) != 0 :
                    ((s->nzcv & 4) != 0) == (a->cc == ARM_CC_EQ);
    m->regs[rd] = select_register(m, pred, executed, written, m->regs[rd]);
    return NULL;
}

/* TST A1 (immediate or unshifted register) only writes flags. A rotated
 * immediate supplies shifter carry even when the AND result is zero. */
static const char *a32_tst(Model *m, const cs_arm *a, const ArmBranchStep *s,
                            uint32_t next, uint8_t next_nzcv) {
    const cs_arm_op *op = a->operands;
    uint32_t bits = s->insn;
    int rn = (bits >> 16) & 15;
    if (s->size != 4 || a->cc != ARM_CC_AL || !a->update_flags || a->writeback ||
        a->op_count < 2 || rn == 13 || rn == 15 || op[0].type != ARM_OP_REG ||
        index_of(op[0].reg) != rn) return "unsupported_tst_form";
    bool rotated = false;
    Value rhs;
    if (op[1].type == ARM_OP_IMM) {
        unsigned rotation = ((bits >> 8) & 15) * 2;
        uint32_t mask = rotate_right32(bits & 255, rotation);
        /* Capstone can spell the same mask as an expanded constant or as
         * imm8, rotate. Only the encoding determines carry preservation. */
        bool expanded = a->op_count == 2 && (uint32_t)op[1].imm == mask;
        bool split = a->op_count == 3 && op[2].type == ARM_OP_IMM &&
                     (uint32_t)op[1].imm == (bits & 255) && (unsigned)op[2].imm == rotation;
        if ((bits & 0xfff0f000u) != 0xe3100000u || (!expanded && !split))
            return "unsupported_tst_form";
        rotated = rotation != 0;
        rhs = constant(m, mask);
    } else {
        int rm = bits & 15;
        if (a->op_count != 2 || (bits & 0xfff0fff0u) != 0xe1100000u || rm == 13 || rm == 15 ||
            op[1].type != ARM_OP_REG || index_of(op[1].reg) != rm) return "unsupported_tst_form";
        rhs = operand(m, op + 1);
    }
    if ((s->pc & 3) || next != s->pc + 4u) return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv > 15) return "invalid_nzcv";
    if ((s->nzcv ^ next_nzcv) & (rotated ? 1u : 3u)) return "tst_flags_mismatch";
    Value lhs = operand(m, op);
    if (!lhs.id || !rhs.id) return "unsupported_tst_form";
    FlagValues f = prior_flags(m);
    f.result = project_direct(m, emit(m, IR_OP_AND, 32, 0, lhs, rhs));
    f.n = project_direct(m, emit(m, IR_OP_EXTRACT, 1, 31, f.result, (Value){0}));
    f.z = emit(m, IR_OP_EQ, 1, 0, f.result, constant(m, 0));
    if (rotated) f.c = emit(m, IR_OP_EXTRACT, 1, 31, rhs, (Value){0});
    save_branch_flags(m, s, next_nzcv, f, "tst_flags_mismatch");
    return NULL;
}

/* LSLS T1 outside IT. Read the last bit shifted out before writing Rd.
 * A zero shift encodes MOVS (register), a separate instruction. */
static const char *thumb_lsls(Model *m, const cs_arm *a, const ArmBranchStep *s,
                               uint32_t next, uint8_t next_nzcv) {
    const cs_arm_op *op = a->operands;
    int rd = s->insn & 7, rm = (s->insn >> 3) & 7;
    unsigned shift = (s->insn >> 6) & 31;
    if (s->size != 2 || s->insn >= 0x800u || !shift || a->cc != ARM_CC_AL ||
        !a->update_flags || a->writeback || a->op_count != 3 ||
        op[0].type != ARM_OP_REG || index_of(op[0].reg) != rd ||
        op[1].type != ARM_OP_REG || index_of(op[1].reg) != rm ||
        op[2].type != ARM_OP_IMM || (unsigned)op[2].imm != shift) return "unsupported_lsls_form";
    if ((s->pc & 1) || next != s->pc + 2u) return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv > 15) return "invalid_nzcv";
    if ((s->nzcv ^ next_nzcv) & 1) return "lsls_flags_mismatch";
    Value source = m->regs[rm];
    FlagValues f = prior_flags(m);
    f.result = project_direct(m, emit(m, IR_OP_SHL, 32, 0, source, constant(m, shift)));
    f.n = project_direct(m, emit(m, IR_OP_EXTRACT, 1, 31, f.result, (Value){0}));
    f.z = emit(m, IR_OP_EQ, 1, 0, f.result, constant(m, 0));
    f.c = project_direct(m, emit(m, IR_OP_EXTRACT, 1, 32 - shift, source, (Value){0}));
    save_branch_flags(m, s, next_nzcv, f, "lsls_flags_mismatch");
    m->regs[rd] = f.result;
    return NULL;
}

static bool plain_thumb_reg(const cs_arm_op *op, int reg) {
    return reg != 13 && reg != 15 && op->type == ARM_OP_REG && index_of(op->reg) == reg &&
           !op->subtracted && op->shift.type == ARM_SFT_INVALID;
}

/* Thumb T1/T2 add/subtract and the register operations used alongside
 * them. Audit every flag write, even if a later CMP replaces the flags. */
static const char *thumb_integer(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                                 uint32_t next, uint8_t next_nzcv) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    uint32_t bits = s->insn;
    if ((s->pc & 1) || next != s->pc + s->size) return "nonsequential_instruction";
    if (s->nzcv > 15 || next_nzcv > 15) return "invalid_nzcv";
    if (a->cc != ARM_CC_AL || a->writeback) return "unsupported_thumb_integer";
    if (s->size == 4) {
        int rd = (bits >> 24) & 15, rn = bits & 15, rm = (bits >> 16) & 15;
        if (a->op_count != 3 || !plain_thumb_reg(op, rd) || !plain_thumb_reg(op + 1, rn))
            return "unsupported_thumb_integer";
        if (next_nzcv != s->nzcv) return "register_changed_flags";
        Value lhs = m->regs[rn];
        /* Capstone reports update_flags on ADC.W even with S=0. Only
         * accept the S=0, immediate-zero encoding and a modelled carry. */
        if (insn->id == ARM_INS_ADC && (bits & 0xf0fffff0u) == 0x0000f140u &&
            op[2].type == ARM_OP_IMM && op[2].imm == 0) {
            if (m->left.id && !check_thumb_cmp(m, s, "adc_compare_flags")) return "adc_compare_flags";
            Value carry = prior_flags(m).c;
            if (!carry.id) return "unknown_adc_carry";
            m->regs[rd] = emit(m, IR_OP_ADD, 32, 0, lhs,
                               emit(m, IR_OP_ZEXT, 32, 0, carry, (Value){0}));
            return NULL;
        }
        if (a->update_flags) return "unsupported_thumb_integer";
        /* BIC.W with an imm8 replicated into all four lanes. */
        if (insn->id == ARM_INS_BIC && (bits & 0xf000fff0u) == 0x3000f020u) {
            unsigned byte = (bits >> 16) & 255;
            uint32_t mask = byte * 0x01010101u;
            if (!byte || op[2].type != ARM_OP_IMM || (uint32_t)op[2].imm != mask)
                return "unsupported_thumb_integer";
            m->regs[rd] = emit(m, IR_OP_AND, 32, 0, lhs, constant(m, ~mask));
            return NULL;
        }
        if (!plain_thumb_reg(op + 2, rm)) return "unsupported_thumb_integer";
        uint32_t form = bits & 0xf0f0fff0u;
        IrOpcode opcode;
        if (insn->id == ARM_INS_MUL && form == 0xf000fb00u) opcode = IR_OP_MUL;
        else if (insn->id == ARM_INS_EOR && form == 0x0000ea80u) opcode = IR_OP_XOR;
        else return "unsupported_thumb_integer";
        m->regs[rd] = emit(m, opcode, 32, 0, lhs, m->regs[rm]);
        return NULL;
    }
    if (!a->update_flags || bits > 0xffffu) return "unsupported_thumb_integer";
    int rd = bits & 7, rn = (bits >> 3) & 7;
    bool imm8 = (bits & 0xf000u) == 0x3000;
    if (imm8 || (bits & 0xf800u) == 0x1800) {
        bool sub = bits & (imm8 ? 0x800u : 0x200u);
        if (imm8) rd = rn = (bits >> 8) & 7;
        if (insn->id != (sub ? ARM_INS_SUB : ARM_INS_ADD) || a->op_count != (imm8 ? 2 : 3) ||
            !plain_thumb_reg(op, rd) || (!imm8 && !plain_thumb_reg(op + 1, rn)))
            return "unsupported_thumb_integer";
        const cs_arm_op *last = &op[a->op_count - 1];
        int arg = imm8 ? (int)(bits & 255) : (int)((bits >> 6) & 7);
        bool imm = imm8 || (bits & 0x400);
        if (imm ? last->type != ARM_OP_IMM || last->imm != arg : !plain_thumb_reg(last, arg))
            return "unsupported_thumb_integer";
        Value lhs = m->regs[rn], rhs = imm ? constant(m, arg) : m->regs[arg];
        FlagValues f = sub ? cmp_flags(m, lhs, rhs) : add_flags(m, lhs, rhs);
        save_branch_flags(m, s, next_nzcv, f, sub ? "subs_flags_mismatch" : "adds_flags_mismatch");
        m->regs[rd] = f.result;
        return NULL;
    }

    /* MULS, EORS and ORRS T1 overwrite N,Z but preserve C,V. */
    IrOpcode opcode;
    uint32_t form = bits & 0xffc0u;
    if (insn->id == ARM_INS_MUL && form == 0x4340) opcode = IR_OP_MUL;
    else if (insn->id == ARM_INS_EOR && form == 0x4040) opcode = IR_OP_XOR;
    else if (insn->id == ARM_INS_ORR && form == 0x4300) opcode = IR_OP_OR;
    else return "unsupported_thumb_integer";
    if (!plain_thumb_reg(op, rd) || !plain_thumb_reg(op + 1, rn) ||
        (a->op_count != 2 && !(opcode == IR_OP_MUL && a->op_count == 3 && plain_thumb_reg(op + 2, rd))))
        return "unsupported_thumb_integer";
    if ((s->nzcv ^ next_nzcv) & 3) return "logical_flags_mismatch";
    if (m->left.id && !check_thumb_cmp(m, s, "logical_compare_flags")) return "logical_compare_flags";
    FlagValues f = prior_flags(m);
    f.result = emit(m, opcode, 32, 0, m->regs[rd], m->regs[rn]);
    f.n = emit(m, IR_OP_EXTRACT, 1, 31, f.result, (Value){0});
    f.z = emit(m, IR_OP_EQ, 1, 0, f.result, constant(m, 0));
    save_branch_flags(m, s, next_nzcv, f, "logical_flags_mismatch");
    m->regs[rd] = f.result;
    return NULL;
}

/* One or two words at a fixed address. Resolve the old base before
 * assigning destinations: LDRD is allowed to overwrite its own base. */
static const char *branch_transfer(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                                   ArmTransfer x, uint32_t next, uint8_t next_nzcv) {
    const cs_arm *a = &insn->detail->arm;
    unsigned id = x.form == TF_WORD_PAIR ? ARM_INS_LDRD : x.form == TF_WORD_LDM ? ARM_INS_LDM : ARM_INS_LDR;
    if (insn->id != id || a->update_flags || a->writeback != (x.advance != 0) ||
        a->cc != (x.form == TF_WORD_NE ? ARM_CC_NE : ARM_CC_AL) || s->has_store || s->store_count)
        return "unsupported_transfer_form";
    if (next != s->pc + s->size || s->nzcv != next_nzcv) return "transfer_successor_mismatch";
    if (x.form == TF_WORD_NE) {
        FlagValues flags;
        const char *err = a32_read_flags(m, s, &flags, "load_condition_mismatch");
        if (err) return err;
        /* A skipped read has no address or value. Preserve the observed
         * predicate, so no alternative can assume a missing read. */
        bool executes = tf_arm_transfer_executes(s, x);
        Value same = executes ? emit(m, IR_OP_NOT, 1, 0, flags.z, (Value){0}) : flags.z;
        if (!same.id || !guard(m, same)) return "load_condition_guard";
        if (!executes) return s->load_count || s->load_size ? "unexpected_predicated_load" : NULL;
    }
    bool wide = x.form == TF_WORD_PAIR && s->load_size == 8 && s->load_count == 1;
    if (!wide && (s->load_size != 4 || s->load_count != x.words)) return "incomplete_word_load";
    if ((s->address & 3) || s->address > UINT32_MAX - (4*x.words - 1)) return "word_load_range";
    Value base = m->regs[x.rn], address;
    if (base.offsets || (x.form == TF_WORD_MINUS_REG && m->regs[x.rm].offsets))
        return "input_dependent_address";
    if (x.form == TF_WORD_MINUS_REG) address = emit(m, IR_OP_SUB, 32, 0, base, m->regs[x.rm]);
    else address = emit(m, IR_OP_ADD, 32, 0, base, constant(m, x.displacement));
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, address, constant(m, s->address)))) return "load_address_guard";
    for (unsigned i = 0; i < x.words; ++i) {
        uint32_t at = s->address + 4*i;
        Value value = observed_word(m, at, s->load_values[i]);
        if (!value.id) return "word_stdin_snapshot_mismatch";
        m->regs[i ? x.rt2 : x.rt] = restored_word(m, at, value);
    }
    if (x.advance) m->regs[x.rn] = emit(m, IR_OP_ADD, 32, 0, base, constant(m, x.advance));
    return NULL;
}

static const char *branch_store_extra(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                                      ArmExtraStore x, uint32_t next, uint8_t next_nzcv) {
    const cs_arm *a = &insn->detail->arm;
    ArmStore store = x.store;
    /* Capstone 5.0.7 omits writeback on A32 STRB [Rn],Rm. Require
     * post-index A1 bytes and all three operands before accepting it. */
    const cs_arm_op *op = a->operands;
    bool register_post = !m->trace->thumb && x.post && x.index >= 0;
    if (register_post && (a->op_count != 3 || op[0].type != ARM_OP_REG ||
        index_of(op[0].reg) != (int)store.rt || op[1].type != ARM_OP_MEM ||
        index_of(op[1].mem.base) != (int)store.rn || op[1].mem.index != ARM_REG_INVALID ||
        op[1].mem.disp || op[2].type != ARM_OP_REG || index_of(op[2].reg) != x.index ||
        op[2].subtracted || op[2].shift.type != ARM_SFT_INVALID)) return "unsupported_store_form";
    if (insn->id != (store.width == 1 ? ARM_INS_STRB : ARM_INS_STR) || a->update_flags ||
        (!register_post && a->writeback != x.post) || a->cc != (x.ne ? ARM_CC_NE : ARM_CC_AL) ||
        next != s->pc + s->size || s->nzcv != next_nzcv || s->store_count || s->load_count || s->load_size)
        return "unsupported_store_form";
    if (x.ne) {
        FlagValues flags;
        const char *err = a32_read_flags(m, s, &flags, "store_condition_mismatch");
        if (err) return err;
        bool executes = !(s->nzcv & 4);
        Value same = executes ? emit(m, IR_OP_NOT, 1, 0, flags.z, (Value){0}) : flags.z;
        if (!same.id || !guard(m, same)) return "store_condition_guard";
        if (!executes) return s->has_store ? "unexpected_predicated_store" : NULL;
    }
    if (!s->has_store_base || (s->address & (store.width - 1))) return "store_address_mismatch";
    if (x.index >= 0) {
        Value index = m->regs[x.index];
        if (index.offsets) return "input_dependent_store";
        if (!guard(m, emit(m, IR_OP_EQ, 1, 0, index, constant(m, s->store_index)))) return "store_guard";
        if (!x.post) store.displacement = s->store_index;
    } else if (x.post && s->store_index != 1) return "store_writeback_mismatch";
    const char *err = scalar_store(m, s, next_nzcv, store, (Value){0}, true);
    if (!err && x.post)
        m->regs[store.rn] = emit(m, IR_OP_ADD, 32, 0, m->regs[store.rn], constant(m, s->store_index));
    return err;
}

static const char *lift(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                        uint32_t next, uint8_t next_nzcv, bool last) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    bool scalar = insn->id == ARM_INS_LDR;
    bool pair = m->trace->thumb && insn->id == ARM_INS_LDRD;
    unsigned list = tf_arm_pop_list(s, m->trace->thumb, m->observation != NULL);
    unsigned push = tf_arm_push_list(s, m->trace->thumb, m->observation != NULL);
    if (push) {
        if (last) return "selected_pc_is_not_conditional_branch";
        return stack_push(m, s, push, next, next_nzcv);
    }
    if (list) {
        if (last) return "selected_pc_is_not_conditional_branch";
        return stack_pop(m, s, list, next, next_nzcv);
    }
    ArmExtraStore write;
    if (!m->observation && tf_extra_store(s, m->trace->thumb, &write)) {
        if (last) return "selected_pc_is_not_conditional_branch";
        return branch_store_extra(m, insn, s, write, next, next_nzcv);
    }
    ArmTransfer x;
    if (!m->observation && tf_arm_transfer(s, m->trace->thumb, &x)) {
        if (last) return "selected_pc_is_not_conditional_branch";
        return branch_transfer(m, insn, s, x, next, next_nzcv);
    }
    if (!pair && (s->load_count != (s->load_size != 0) ||
        (s->load_size && insn->id != ARM_INS_LDRB && !scalar)))
        return "unexpected_load";
    if (!m->observation && !m->trace->thumb && insn->id == ARM_INS_BX &&
        (a->cc == ARM_CC_EQ || a->cc == ARM_CC_NE))
        return a32_return(m, a, s, next, next_nzcv, last);
    if (insn->id == ARM_INS_B || insn->id == ARM_INS_CBZ || insn->id == ARM_INS_CBNZ) {
        if (m->observation && insn->id == ARM_INS_B &&
            (a->cc == ARM_CC_LS || a->cc == ARM_CC_LT || a->cc == ARM_CC_GE || a->cc == ARM_CC_GT) &&
            m->left.id && m->right.id &&
            (s->nzcv != next_nzcv || !guard_cmp(m, m->left, m->right, s->nzcv))) return "compare_branch_flags";
        if (m->cmn_hi.id) {
            const ArmRegisterObservation *out = m->observation;
            if (s->nzcv != out->cmn[out->cmn_count - 1].nzcv || next_nzcv != s->nzcv)
                return "cmn_branch_flags_mismatch";
        }
        return branch(m, insn, s, next, next_nzcv, last);
    }
    if (last) return "selected_pc_is_not_conditional_branch";
    if (!m->observation && m->trace->thumb &&
        ((s->size == 2 && (((s->insn & ~0x7ffu) == 0x1800) || ((s->insn & ~0xfffu) == 0x3000))) ||
         insn->id == ARM_INS_ADC || insn->id == ARM_INS_MUL || insn->id == ARM_INS_EOR ||
         insn->id == ARM_INS_ORR || insn->id == ARM_INS_BIC))
        return thumb_integer(m, insn, s, next, next_nzcv);
    if (!m->observation && !m->trace->thumb && insn->id == ARM_INS_TST)
        return a32_tst(m, a, s, next, next_nzcv);
    if (!m->observation && m->trace->thumb && insn->id == ARM_INS_LSL && a->update_flags)
        return thumb_lsls(m, a, s, next, next_nzcv);
    if (!m->observation && insn->id == ARM_INS_UXTB)
        return branch_uxtb(m, a, s, next, next_nzcv);
    if (!m->observation && !m->trace->thumb) {
        if (insn->id == ARM_INS_CMP && a->cc == ARM_CC_NE)
            return a32_cmpne(m, a, s, next, next_nzcv);
        if (insn->id == ARM_INS_RSB || insn->id == ARM_INS_ADC || insn->id == ARM_INS_ORR ||
            insn->id == ARM_INS_EOR || insn->id == ARM_INS_AND || insn->id == ARM_INS_MUL ||
            (insn->id == ARM_INS_SUB && (a->update_flags || a->cc == ARM_CC_NE)))
            return a32_integer(m, insn, s, next, next_nzcv);
    }
    /* Keep MOVNE (immediate) distinct from MOVWNE even when Capstone
     * spells both as ARM_INS_MOV. */
    if (!m->observation && !m->trace->thumb &&
        ((insn->id == ARM_INS_MOV && (a->cc == ARM_CC_EQ || a->cc == ARM_CC_HS ||
          (a->cc == ARM_CC_NE && a->op_count == 2 && op[1].type == ARM_OP_REG))) ||
         ((insn->id == ARM_INS_MOVW || insn->id == ARM_INS_MOV) && a->cc == ARM_CC_NE &&
          (s->insn & 0xfff00000u) == 0x13000000u)))
        return a32_conditional_move(m, insn, s, next, next_nzcv);
    if (!m->observation && insn->id == ARM_INS_CMN)
        return branch_cmn(m, a, s, next, next_nzcv);
    if (!m->observation && insn->id == ARM_INS_LDRB)
        return branch_byte_load(m, a, s, next, next_nzcv);
    if ((a->writeback && !(m->observation && insn->id == ARM_INS_LDRB)) || a->cc != ARM_CC_AL)
        return "unsupported_side_effect";
    if (!m->observation && m->trace->thumb && s->size == 2 &&
        (s->insn & 0xf800u) == 0x2000u && insn->id == ARM_INS_MOV)
        return thumb_movs_imm(m, a, s, next, next_nzcv);
    if (m->observation && s->size == 2 && insn->id == ARM_INS_TST && (s->insn & 0xffc0u) == 0x4200) {
        if (next != s->pc + s->size) return "nonsequential_instruction";
        Value result = emit(m, IR_OP_AND, 32, 0, m->regs[s->insn & 7], m->regs[(s->insn >> 3) & 7]);
        return observe_logical_flags(m, s, next_nzcv, result);
    }
    if (m->observation && m->trace->thumb && s->size == 4 && insn->id == ARM_INS_AND &&
        (s->insn & 0xf000fff0u) == 0xf010) {
        /* ANDS with a plain imm8, for which ThumbExpandImm preserves C. */
        if (next != s->pc + s->size) return "nonsequential_instruction";
        unsigned rd = (s->insn >> 24) & 15, rn = s->insn & 15;
        if (rd >= 13 || rn >= 13) return "and_operands";
        Value result = emit(m, IR_OP_AND, 32, 0, m->regs[rn], constant(m, (s->insn >> 16) & 255));
        m->regs[rd] = result;
        return observe_logical_flags(m, s, next_nzcv, result);
    }
    if (m->observation && m->trace->thumb && next == s->pc + s->size) {
        /* MOVS.W with an immediate LSL or LSR, including the shift aliases. */
        if (s->size == 4 && (s->insn & 0x8020ffffu) == 0xea5f)
            return observe_shift_flags(m, s, next_nzcv, (s->insn >> 20) & 1);
        if (insn->id == ARM_INS_MUL || insn->id == ARM_INS_MLA || insn->id == ARM_INS_REV ||
            insn->id == ARM_INS_UBFX || insn->id == ARM_INS_SBFX ||
            (s->size == 2 && (insn->id == ARM_INS_AND || insn->id == ARM_INS_EOR ||
                              insn->id == ARM_INS_ORR || insn->id == ARM_INS_MVN)))
            return observe_integer(m, insn, s, next_nzcv);
        /* RSB immediate T1 computes 0 - Rm (the NEG alias), with NZCV. */
        if (s->size == 2 && (s->insn & 0xffc0u) == 0x4240u) {
            Value zero = constant(m, 0), src = m->regs[(s->insn >> 3) & 7];
            if (!guard_cmp(m, zero, src, next_nzcv)) return "negate_flags";
            m->left = zero;
            m->right = src;
            m->compare_pc = s->pc;
            m->cmn_hi = m->result_zero = m->result_carry = m->shift_negative = (Value){0};
            m->regs[s->insn & 7] = emit(m, IR_OP_SUB, 32, 0, zero, src);
            return NULL;
        }
        if (s->size == 2 && (s->insn & 0xf800u) == 0x3800 && insn->id == ARM_INS_SUB) {
            unsigned dst = (s->insn >> 8) & 7;
            Value lhs = m->regs[dst], rhs = constant(m, s->insn & 255);
            if (!guard_cmp(m, lhs, rhs, next_nzcv)) return "subtract_flags";
            m->left = lhs;
            m->right = rhs;
            m->compare_pc = s->pc;
            m->cmn_hi = m->result_zero = m->result_carry = m->shift_negative = (Value){0};
            m->regs[dst] = emit(m, IR_OP_SUB, 32, 0, lhs, rhs);
            return NULL;
        }
    }
    bool cmn = m->observation && insn->id == ARM_INS_CMN;
    bool adds = m->observation && s->size == 2 &&
                ((s->insn & ~0x5ffu) == 0x1800 || (s->insn & 0xf800u) == 0x3000);
    /* Check S=0 in the encoding. Capstone 5 also reports a flags update
     * for this non-flag-setting Thumb ADC when the last operand is shifted. */
    bool adc = m->observation && s->size == 4 && insn->id == ARM_INS_ADC &&
               (s->insn & 0x8000fff0u) == 0xeb40;
    bool lsls = m->observation && insn->id == ARM_INS_LSL && a->update_flags && s->size == 2 &&
                s->insn < 0x800 && (s->insn & 0x7c0);
    bool lsrs = m->observation && insn->id == ARM_INS_LSR && a->update_flags && s->size == 2 &&
                (s->insn & 0xf800u) == 0x0800;
    if (a->update_flags && insn->id != ARM_INS_CMP && !cmn && !adds && !lsls && !lsrs && !adc) {
        if (!m->observation || (insn->id != ARM_INS_MOV && insn->id != ARM_INS_ADD &&
                                insn->id != ARM_INS_SUB)) return "unsupported_side_effect";
        /* A fresh CMP is required before consuming flags after these writes. */
        m->left = m->right = m->cmn_hi = m->result_zero = m->shift_negative = (Value){0};
        m->compare_pc = 0;
    }
    bool blx_reg = m->observation && m->trace->thumb && insn->id == ARM_INS_BLX &&
                   s->size == 2 && (s->insn & 0xff87u) == 0x4780;
    if ((insn->id == ARM_INS_BX || blx_reg) && a->op_count == 1) {
        if (blx_reg && (op->type != ARM_OP_REG || op->reg == ARM_REG_SP || op->reg == ARM_REG_PC))
            return "unsupported_indirect_call";
        Value address = operand(m, op);
        if (!address.id || address.offsets) return "indirect_target_unknown";
        /* The runtime checks the successor's CPSR.T before admitting it.
         * BX consumes bit zero for the ISA; callbacks report the aligned PC. */
        uint32_t tagged_next = next | (uint32_t)m->trace->thumb;
        if (!guard(m, emit(m, IR_OP_EQ, 1, 0, address, constant(m, tagged_next)))) return "return_guard";
        if (blx_reg) {
            if (((s->pc | next) & 1u) || s->nzcv != next_nzcv) return "indirect_call_successor";
            m->regs[14] = constant(m, (s->pc + s->size) | 1u);
        }
        return NULL;
    }
    if (insn->id == ARM_INS_BL) {
        bool thumb = m->trace->thumb;
        /* A1 (AL) or T1, with the first Thumb halfword in the low bits.
         * Capstone resolves the signed displacement at the instruction PC. */
        bool direct = thumb ? (s->insn & 0xd000f800u) == 0xd000f000u
                            : (s->insn >> 24) == 0xebu;
        if (!direct || s->size != 4 || ((s->pc | next) & (thumb ? 1u : 3u)) ||
            a->op_count != 1 || op->type != ARM_OP_IMM || a->update_flags)
            return "unsupported_direct_call";
        if ((uint32_t)op->imm != next) return "direct_call_target_mismatch";
        if (s->nzcv != next_nzcv) return "direct_call_changed_flags";
        /* The return address names the next instruction, tagged only in Thumb. */
        m->regs[14] = constant(m, (s->pc + 4u) | (uint32_t)thumb);
        return NULL;
    }
    if (next != s->pc + s->size) return "nonsequential_instruction";
    int tls_dest = m->observation && m->trace->thumb && insn->id == ARM_INS_MRC ? tf_thumb_tpidruro_dest(s) : -1;
    if (tls_dest >= 0) {
        if (!s->has_thread_pointer) return "thread_pointer_unavailable";
        if (s->nzcv != next_nzcv) return "thread_pointer_changed_flags";
        m->regs[tls_dest] = constant(m, s->thread_pointer);
        m->regs[tls_dest].external_data = m->trace->mark_window_inputs;
        return NULL;
    }
    /* MVN.W (unshifted) and LSR.W (immediate) both leave NZCV intact.
     * The LSR alias may be printed as MOV.W with a shifted source. */
    if (m->observation && s->size == 4) {
        unsigned first = s->insn & 0xffff, second = s->insn >> 16;
        bool invert_reg = first == 0xea6f && !(second & 0xf0f0);
        bool lsr = first == 0xea4f && (second & 0x8030) == 0x0010;
        if (invert_reg || lsr) {
            unsigned rd = (second >> 8) & 15, rm = second & 15;
            if (rd == 13 || rd == 15 || rm == 13 || rm == 15) return "unsupported_shift_register";
            if (s->nzcv != next_nzcv) return "register_changed_flags";
            unsigned shift = ((second >> 10) & 28) | ((second >> 6) & 3);
            Value src = m->regs[rm];
            if (invert_reg) m->regs[rd] = emit(m, IR_OP_NOT, 32, 0, src, (Value){0});
            else if (shift) m->regs[rd] = emit(m, IR_OP_LSHR, 32, 0, src, constant(m, shift));
            else m->regs[rd] = constant(m, 0); /* imm5 = 0 encodes LSR #32. */
            return NULL;
        }
    }
    if (adc) {
        if (a->op_count != 3 || op[2].shift.type != ARM_SFT_ASR || !op[2].shift.value ||
            op[2].shift.value > 32 || op[2].subtracted) return "unsupported_adc_operands";
        unsigned rd = (s->insn >> 24) & 15, rn = s->insn & 15, rm = (s->insn >> 16) & 15;
        if (rd >= 13 || rn >= 13 || rm >= 13) return "unsupported_adc_operands";
        if (!m->result_zero.id || !m->result_carry.id) return "unknown_adc_carry";
        if (s->nzcv != next_nzcv) return "adc_changed_flags";
        Value shifted = emit(m, IR_OP_ASHR, 32, 0, m->regs[rm], constant(m, op[2].shift.value));
        Value sum = emit(m, IR_OP_ADD, 32, 0, m->regs[rn], shifted);
        Value carry = emit(m, IR_OP_ZEXT, 32, 0, m->result_carry, (Value){0});
        m->regs[rd] = emit(m, IR_OP_ADD, 32, 0, sum, carry);
        return NULL;
    }
    unsigned narrow = s->insn & ~0x3fu;
    if (m->observation && m->trace->thumb && s->size == 2 && (narrow == 0xb240 || narrow == 0xb2c0)) {
        if (s->nzcv != next_nzcv) return "register_changed_flags";
        Value source = m->regs[(s->insn >> 3) & 7];
        Value low = emit(m, IR_OP_EXTRACT, 8, 0, source, (Value){0});
        m->regs[s->insn & 7] = emit(m, narrow == 0xb240 ? IR_OP_SEXT : IR_OP_ZEXT, 32, 0, low, (Value){0});
        return NULL;
    }
    if (lsls || lsrs) return observe_shift_flags(m, s, next_nzcv, lsrs);
    ArmStore store;
    if (!m->observation && (insn->id == ARM_INS_STR || insn->id == ARM_INS_STRB)) {
        if (!tf_branch_store(s, m->trace->thumb, &store) || store.width != (insn->id == ARM_INS_STRB ? 1u : 4u) ||
            a->op_count != 2 || op[0].type != ARM_OP_REG ||
            index_of(op[0].reg) != (int)store.rt || op[1].type != ARM_OP_MEM ||
            index_of(op[1].mem.base) != (int)store.rn || op[1].mem.index != ARM_REG_INVALID ||
            (uint32_t)op[1].mem.disp != store.displacement || !s->has_store_base ||
            (s->address & (store.width - 1)) || s->store_count)
            return "unsupported_word_store";
        return scalar_store(m, s, next_nzcv, store, (Value){0}, true);
    }
    if (m->observation && (insn->id == ARM_INS_STR || insn->id == ARM_INS_STRB) && tf_thumb_store(s, &store))
        return scalar_store(m, s, next_nzcv, store, (Value){0}, true);
    ThumbPair store_pair;
    if (insn->id == ARM_INS_STRD && (m->observation ? tf_thumb_strd_offset(s, &store_pair) :
                                    tf_branch_strd(s, m->trace->thumb, &store_pair)))
        return store_doubleword(m, s, next_nzcv, store_pair);
    if (cmn || adds) return observe_add_flags(m, a, s, next_nzcv, cmn);
    if (insn->id == ARM_INS_CMP && a->op_count == 2) {
        m->flags = (FlagValues){0};
        m->cmn_hi = m->result_zero = m->shift_negative = (Value){0};
        m->cmp_step = s;
        m->left = operand(m, op);
        m->right = operand(m, op + 1);
        m->compare_pc = s->pc;
        return m->left.id && m->right.id ? NULL : "comparison_operands";
    }
    int rd = a->op_count && op[0].type == ARM_OP_REG ? index_of(op[0].reg) : -1;
    if (rd < 0) return "unsupported_instruction";
    if (m->observation && insn->id == ARM_INS_ADD && insn->size == 2 && a->op_count == 2 &&
        rd < 13 && op[1].type == ARM_OP_REG && op[1].reg == ARM_REG_PC && !a->update_flags) {
        if (s->nzcv != next_nzcv) return "register_changed_flags";
        m->regs[rd] = emit(m, IR_OP_ADD, 32, 0, m->regs[rd], constant(m, s->pc + 4u));
        return NULL;
    }
    if (m->observation && m->trace->thumb && s->size == 4 && insn->id == ARM_INS_BIC &&
        !a->update_flags && a->op_count == 3 && op[1].type == ARM_OP_REG && op[2].type == ARM_OP_IMM) {
        Value source = operand(m, op + 1), mask = operand(m, op + 2);
        if (!source.id || !mask.id || rd == 13 || op[1].reg == ARM_REG_SP) return "bic_operands";
        if (s->nzcv != next_nzcv) return "register_changed_flags";
        Value keep = emit(m, IR_OP_NOT, 32, 0, mask, (Value){0});
        m->regs[rd] = emit(m, IR_OP_AND, 32, 0, source, keep);
        return NULL;
    }
    if (m->observation && m->trace->thumb && insn->id == ARM_INS_SMLABB) {
        /* SMLABB uses the signed bottom halfwords. Only the GPR result is observed. */
        if (a->op_count != 4 || insn->size != 4 || s->nzcv != next_nzcv)
            return "smlabb_operands";
        for (unsigned i = 0; i < 4; ++i) {
            if (op[i].type != ARM_OP_REG || index_of(op[i].reg) < 0 ||
                op[i].reg == ARM_REG_SP || op[i].shift.type != ARM_SFT_INVALID || op[i].subtracted)
                return "smlabb_register";
        }
        Value lo1 = emit(m, IR_OP_EXTRACT, 16, 0, operand(m, op + 1), (Value){0});
        Value lo2 = emit(m, IR_OP_EXTRACT, 16, 0, operand(m, op + 2), (Value){0});
        Value product = emit(m, IR_OP_MUL, 32, 0,
            emit(m, IR_OP_SEXT, 32, 0, lo1, (Value){0}),
            emit(m, IR_OP_SEXT, 32, 0, lo2, (Value){0}));
        m->regs[rd] = emit(m, IR_OP_ADD, 32, 0, product, operand(m, op + 3));
        return NULL;
    }
    if (m->observation && m->trace->thumb && insn->size == 4 && !a->update_flags &&
        (insn->id == ARM_INS_ORR || insn->id == ARM_INS_EOR || insn->id == ARM_INS_AND)) {
        if (s->nzcv != next_nzcv) return "register_changed_flags";
        return observe_bitwise(m, insn);
    }
    if (insn->id == ARM_INS_LDRB && a->op_count == 2) return load_byte(m, op + 1, s, rd, a->writeback);
    if (m->observation && scalar && a->op_count == 2 && op[1].type == ARM_OP_MEM && op[1].mem.base == ARM_REG_PC)
        return load_literal(m, op + 1, s, rd);
    if (scalar || pair) return word_load(m, a, s, pair, next_nzcv);
    return register_write(m, insn, rd, &m->regs[rd]);
}

static void invert(Model *m) {
    ArmBranchResult *r = &m->result;
    IrSmtParameter params[ARM_BRANCH_BYTES];
    for (unsigned i = 0; i < m->trace->length; i++)
        params[i] = (IrSmtParameter){.key = i + 1, .width = 8,
            .observed = ir_bits_known(m->trace->bytes[i], 8),
            .symbolic = !!(r->offsets & (UINT64_C(1) << i))};
    IrBranches *branches = ir_branches_build(m->ir, NULL, NULL, NULL);
    IrInvertOptions options = ir_invert_default_options();
    options.smt.parameters = params;
    options.smt.parameter_count = m->trace->length;
    IrInvertResult inv = ir_branch_invert(branches, 1, &options);
    r->reason = "ir_inversion_incomplete";
    if (inv.status == IR_INVERT_UNSAT && inv.baseline_verified) {
        r->status = r->offsets ? "unsat" : "no_input_dependency";
        r->reason = r->offsets ? "no_witness_preserving_prefix" : "fixed_condition";
    } else if (inv.status == IR_INVERT_VERIFIED && inv.baseline_verified && inv.candidate_verified) {
        memcpy(r->candidate, m->trace->bytes, m->trace->length);
        uint64_t seen = 0;
        unsigned i = 0;
        for (; i < inv.model.parameter_count; i++) {
            const IrSmtParameterValue *p = &inv.model.parameters[i];
            if (!p->key || p->key > m->trace->length || p->width != 8 || p->value > 255) break;
            uint64_t bit = UINT64_C(1) << (p->key - 1);
            if (!(r->offsets & bit) || (seen & bit)) break;
            seen |= bit;
            r->candidate[p->key - 1] = p->value;
        }
        if (i == inv.model.parameter_count && seen == r->offsets &&
            memcmp(r->candidate, m->trace->bytes, m->trace->length)) {
            r->status = "boundary_witness";
            r->reason = "external_replay_required";
        }
    }
    ir_invert_result_destroy(&inv);
    ir_branches_destroy(branches);
}

static IrBits stdin_value(void *user, IrBindingKind kind, uint64_t key, uint8_t width) {
    const ArmBranchTrace *t = user;
    if (kind == IR_BIND_INPUT && width == 8 && key > 0 && key <= t->length)
        return ir_bits_known(tf_arm_read_bytes(t)[key - 1], 8);
    return ir_bits_unknown(IR_REASON_UNBOUND_INPUT);
}

static const char *verify_baseline(Model *m) {
    IrBindings bindings = {.user = (void *)m->trace, .read_bv = stdin_value};
    IrEval *eval = ir_eval_create(m->ir, &bindings, NULL);
    const char *reason = m->check_flags ? "flag_trace_mismatch" :
                         m->check_cmp ? "blo_trace_mismatch" :
                         "word_store_value_mismatch";
    if (!eval) return reason;
    IrEvalBranch event;
    uint32_t count;
    bool ok = ir_eval_run_to_branch(eval, m->block, &event, 1, &count).status == IR_EVAL_BRANCH;
    for (unsigned i = 0; ok && i < m->trace->count; i++) {
        const ArmBranchStep *s = &m->trace->steps[i];
        if (m->cmp_snapshot[i]) {
            IrBits flags = ir_eval_value(eval, m->cmp_snapshot[i]).bits;
            if (!ir_bits_complete(flags, 4) || flags.value != s->nzcv) {
                reason = "blo_flags_mismatch";
                ok = false;
                break;
            }
        }
        if (m->flag_nzcv[i]) {
            IrBits flags = ir_eval_value(eval, m->flag_nzcv[i]).bits;
            if (!ir_bits_complete(flags, 4) || i + 1 >= m->trace->count ||
                flags.value != m->trace->steps[i + 1].nzcv) {
                reason = m->flag_error[i];
                ok = false;
                break;
            }
        }
        if (!s->has_store) continue;
        reason = "word_store_value_mismatch";
        ArmStore st;
        unsigned bits = tf_branch_store(s, m->trace->thumb, &st) ? st.width * 8 : 32;
        unsigned words = s->store_count ? s->store_count : 1;
        if (words > ARM_PUSH_MAX_WORDS) { ok = false; break; }
        for (unsigned j = 0; ok && j < words; ++j) {
            IrBits value = ir_eval_value(eval, m->store_values[i][j]).bits;
            ok = ir_bits_complete(value, bits) && value.value == s->store_words[j];
        }
    }
    ir_eval_destroy(eval);
    return ok ? NULL : reason;
}

static void observe_registers(Model *m) {
    ArmRegisterObservation *out = m->observation;
    if (m->itstate) { m->result.reason = "observation_inside_it"; return; }
    if (m->trace->byte_map && (m->mapped_source || !out->byte_map_matches)) {
        m->result.reason = "incomplete_byte_map"; return;
    }
    IrTerminator term = {.kind = IR_TERM_FRAGMENT_END, .origin = m->origin};
    if (!ir_block_terminate(m->ir, m->block, term)) { m->result.reason = "fragment_end"; return; }
    IrBindings bindings = {.user = (void *)m->trace, .read_bv = stdin_value};
    IrEval *eval = ir_eval_create(m->ir, &bindings, NULL);
    m->result.reason = "observed_prefix_mismatch";
    if (!eval) return;
    if (ir_eval_run(eval).status != IR_EVAL_FRAGMENT_END) goto done;
    for (unsigned i = 0; i < out->count; i++) {
        IrBits flag = ir_eval_value(eval, m->predicate_ids[i]).bits;
        const ArmItPredicate *p = &out->predicates[i];
        if (!ir_bits_complete(flag, 1) || flag.value != p->base_taken) goto done;
    }
    for (unsigned i = 0; i < G_N_ELEMENTS(m->regs); i++) {
        IrBits value = ir_eval_value(eval, m->regs[i].id).bits;
        if (!ir_bits_complete(value, 32) || value.value != m->trace->final[i]) goto done;
        out->registers[i] = register_sources(m, m->regs[i]);
        if (m->regs[i].external_data) out->external_data |= (uint16_t)(1u << i);
    }
    if (!export_carried(m)) { m->result.reason = "carried_byte_limit"; goto done; }
    m->result.status = "observed_registers";
    m->result.reason = "concrete_prefix_verified";
done:
    ir_eval_destroy(eval);
}

static ArmBranchResult run_model(const ArmBranchTrace *t, ArmRegisterObservation *observation) {
    Model m = {.trace = t, .observation = observation, .result = {.status = "unsupported", .reason = "incomplete_trace"}};
    if (observation) {
        observation->count = observation->cmn_count = 0;
        observation->external_data = 0;
        observation->source_map.count = 0;
        observation->carried_count = observation->byte_access_count = observation->byte_map_matches = 0;
    }
    unsigned limit = t->read_snapshot ? ARM_OBSERVE_STREAM_BYTES : ARM_BRANCH_BYTES;
    if (!t->count || t->count > tf_arm_window_limit(t, observation != NULL) || !t->length || t->length > limit ||
        t->stream_offset > limit - t->length || t->prior_map.count > ARM_BRANCH_BYTES ||
        (uint64_t)t->address + t->length > (UINT64_C(1) << 32) ||
        ((t->read_snapshot || t->stream_offset || t->retained) && !(observation && t->mark_window_inputs)) ||
        ((t->carried || t->after_eof) && !(observation && t->read_snapshot && t->carried)) ||
        (t->byte_map && (!t->after_eof || !t->byte_map->bits || t->byte_map->bits > 8 ||
                       t->byte_map->reg == 13 || t->byte_map->reg >= G_N_ELEMENTS(t->initial))) ||
        (t->carried_count && (!t->carried || t->carried_count > ARM_BRANCH_BYTES)))
        return m.result;
    csh handle;
    if (cs_open(CS_ARCH_ARM, t->thumb ? CS_MODE_THUMB : CS_MODE_ARM, &handle) != CS_ERR_OK)
        return m.result;
    cs_insn *insn = NULL;
    m.ir = ir_module_create(NULL);
    if (!m.ir || cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK ||
        !(insn = cs_malloc(handle))) goto done;
    m.block = ir_block_add(m.ir);
    if (!ir_module_set_entry(m.ir, m.block)) goto done;
    if (t->byte_map) m.bit_origins = g_hash_table_new(g_direct_hash, g_direct_equal);
    if (!import_carried(&m)) { m.result.reason = "invalid_carried_byte"; goto done; }
    for (unsigned i = 0; i < G_N_ELEMENTS(m.regs); i++) {
        m.regs[i] = constant(&m, t->initial[i]);
        m.regs[i].external_data = t->mark_window_inputs;
        if (t->retained & (1u << i)) {
            ArmSources prior = t->prior_sources[i];
            if (t->read_snapshot) {
                if (!import_offsets(&m, prior.data, &prior.data) ||
                    !import_offsets(&m, prior.predicate, &prior.predicate) ||
                    !import_offsets(&m, prior.address, &prior.address)) {
                    m.result.reason = "invalid_refill_source"; goto done;
                }
            } else if (all_sources(prior) >> t->stream_offset) {
                m.result.reason = "invalid_refill_source"; goto done;
            }
            m.regs[i].live = prior;
            m.regs[i].offsets = all_sources(prior);
            m.regs[i].external_data = (t->external_at_refill & (1u << i)) != 0;
        }
    }
    for (unsigned i = 0; i < t->count; i++) {
        const ArmBranchStep *s = &t->steps[i];
        uint32_t le = GUINT32_TO_LE(s->insn);
        const uint8_t *bytes = (const uint8_t *)&le;
        size_t size = s->size;
        uint64_t address = s->pc;
        m.origin = (IrOrigin){.seq_id = i + 1, .pc = s->pc, .descriptor_id = s->insn,
                              .has_trace_identity = true};
        bool at_end = i + 1 == t->count;
        bool last = at_end && !observation;
        uint32_t next = at_end ? t->successor : t->steps[i+1].pc;
        uint8_t next_nzcv = at_end ? t->final_nzcv : t->steps[i+1].nzcv;
        /* Decode slots outside Capstone's implicit IT state. The symbolic
         * predicate covers both executions, including a skipped narrow write. */
        bool is_it = t->thumb && size == 2 && (s->insn & 0xff00) == 0xbf00 && (s->insn & 15);
        const char *err = check_readback(&m, s);
        if (err) { m.result.reason = err; goto done; }
        if (t->byte_map && s->pc == t->byte_map->result_pc) {
            err = m.itstate ? "byte_map_inside_it" : apply_byte_map(&m, s);
            if (err) { m.result.reason = err; goto done; }
        }
        bool push = tf_arm_push_list(s, t->thumb, observation != NULL) != 0;
        bool strd = observation ? tf_thumb_strd_offset(s, NULL) : tf_branch_strd(s, t->thumb, NULL);
        if (m.flags.z.id && m.result_nzcv != s->nzcv) {
            err = m.active_flag_error;
        } else if (m.result_zero.id && m.result_nzcv != s->nzcv) {
            err = !observation ? "movs_flags_mismatch" :
                  m.shift_negative.id ? "shift_flags_mismatch" : "adds_flags_mismatch";
        } else if (s->store_count && !push && !strd) {
            err = "unexpected_stack_push";
        } else if (s->has_store && !push && !strd && (observation ?
                   !tf_thumb_store(s, NULL) : !tf_branch_store(s, t->thumb, NULL))) {
            err = "unexpected_store";
        } else if (with_stored_sources(&m, (Value){0}, s->pc, s->size).offsets) {
            err = "input_dependent_instruction_bytes";
        } else if (is_it) {
            err = start_it(&m, s, next, next_nzcv, last);
        } else if ((size != 4 && !(t->thumb && size == 2)) ||
            !cs_disasm_iter(handle, &bytes, &size, &address, insn) || size || !insn->detail) {
            err = "decode_failed";
        } else {
            err = m.itstate ? it_slot(&m, insn, s, next, next_nzcv, last) : lift(&m, insn, s, next, next_nzcv, last);
        }
        if (m.source_map_full) { m.result.reason = "window_source_limit"; goto done; }
        if (err || ir_module_status(m.ir) != IR_OK) {
            m.result.reason = err ? err : "ir_build_failed"; goto done;
        }
    }
    if (m.flags.z.id && m.result_nzcv != t->final_nzcv)
        m.result.reason = m.active_flag_error;
    else if (m.result_zero.id && m.result_nzcv != t->final_nzcv)
        m.result.reason = !observation ? "movs_flags_mismatch" :
                  m.shift_negative.id ? "shift_flags_mismatch" : "adds_flags_mismatch";
    else if (observation) observe_registers(&m);
    else {
        const char *mismatch = m.written_bytes || m.check_flags || m.check_cmp ? verify_baseline(&m) : NULL;
        if (mismatch) m.result.reason = mismatch;
        else invert(&m);
    }
done:
    if (m.written_bytes) g_hash_table_destroy(m.written_bytes);
    if (m.bit_origins) g_hash_table_destroy(m.bit_origins);
    if (insn) cs_free(insn, 1);
    cs_close(&handle);
    ir_module_destroy(m.ir);
    return m.result;
}

ArmBranchResult tf_arm_branch_solve(const ArmBranchTrace *trace) {
    return run_model(trace, NULL);
}

ArmBranchResult tf_arm_observe_registers(const ArmBranchTrace *trace, ArmRegisterObservation *out) {
    ArmBranchResult r = {.status = "unsupported", .reason = "requires_thumb_observation"};
    if (!out) return r;
    if (trace && trace->thumb) r = run_model(trace, out);
    if (strcmp(r.status, "observed_registers")) memset(out, 0, sizeof(*out));
    return r;
}
