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

typedef struct {
    IrModule *ir;
    IrBlockId block;
    IrOrigin origin;
    Value regs[15], left, right, cmn_hi, result_zero, result_carry, shift_negative;
    uint8_t result_nzcv;
    uint32_t compare_pc;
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

static Value condition(Model *m, arm_cc cc) {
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

static const char *branch(Model *m, const cs_insn *insn, uint32_t next, bool last) {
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
    } else {
        cond = condition(m, a->cc);
    }
    if (!cond.id) return "unsupported_flags_or_condition";
    if (!last) {
        /* All preceding branches retain the outcomes observed by QEMU. */
        m->result.prefix_branches++;
        if (!taken) cond = emit(m, IR_OP_NOT, 1, 0, cond, (Value){0});
        return guard(m, cond) ? NULL : "guard_build";
    }
    m->result.pc = pc;
    m->result.compare_pc = tests_register ? pc : m->compare_pc;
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
    if (!m->trace->thumb || m->trace->mark_window_inputs || m->trace->retained || m->bit_origins ||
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
    if (stored && stored->byte_value) {
        byte = (Value){stored->byte_value, stored->offsets, stored->live, stored->external_data};
    } else {
        if (m->trace->after_eof) return "load_outside_carried_bytes";
        uint32_t offset = s->address - m->trace->address;
        if (s->address < m->trace->address || offset >= m->trace->length ||
            s->load_values[0] != tf_arm_read_bytes(m->trace)[offset]) return "load_outside_stdin_snapshot";
        byte = stdin_byte(m, offset);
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

static const char *load_literal(Model *m, const cs_arm_op *op, const ArmBranchStep *s, int rd) {
    if (s->load_size != 4 || op->type != ARM_OP_MEM || op->mem.base != ARM_REG_PC ||
        op->mem.index != ARM_REG_INVALID || op->shift.type != ARM_SFT_INVALID || op->mem.lshift)
        return "unsupported_word_load";
    uint32_t address = ((s->pc + 4) & ~3u) + (uint32_t)op->mem.disp;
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

static const char *observe_word_load(Model *m, const cs_arm *a, const ArmBranchStep *s,
                                     bool pair, uint8_t next_nzcv) {
    unsigned words = pair ? 2 : 1;
    if (a->op_count != words + 1 || (pair && !tf_thumb_ldrd_offset(s))) return "unsupported_word_load";
    const cs_arm_op *mem = &a->operands[words];
    bool indexed = !pair && m->trace->thumb && s->size == 2 && (s->insn & 0xfe00u) == 0x5800;
    if (mem->type != ARM_OP_MEM || mem->mem.lshift || mem->shift.type != ARM_SFT_INVALID ||
        (indexed ? mem->mem.disp != 0 : mem->mem.index != ARM_REG_INVALID)) return "unsupported_word_load";
    int base = index_of(mem->mem.base);
    if (base < 0) return "unsupported_word_load";
    int dest[2];
    for (unsigned i = 0; i < words; i++) {
        dest[i] = a->operands[i].type == ARM_OP_REG ? index_of(a->operands[i].reg) : -1;
        if (dest[i] < 0 || (pair && dest[i] == 13)) return "unsupported_word_load";
    }
    if (pair && dest[0] == dest[1]) return "unsupported_word_load";
    bool wide = pair && s->load_size == 8 && s->load_count == 1;
    if (!wide && !(s->load_size == 4 && s->load_count == words)) return "incomplete_word_load";
    if ((pair && (s->address & 3)) || (uint64_t)s->address + 4 * words > (UINT64_C(1) << 32))
        return "word_load_range";
    if (s->nzcv != next_nzcv) return "word_load_changed_flags";
    int index = indexed ? index_of(mem->mem.index) : -1;
    if (indexed && index < 0) return "unsupported_word_load";
    Value offset = indexed ? m->regs[index] : constant(m, (uint32_t)mem->mem.disp);
    Value address = emit(m, IR_OP_ADD, 32, 0, m->regs[base], offset);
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

static const char *observe_stack_pop(Model *m, const ArmBranchStep *s, unsigned list,
                                     uint32_t next, uint8_t next_nzcv) {
    unsigned count = __builtin_popcount(list), bytes = 4 * count;
    if (s->load_size != 4 || s->load_count != count) return "incomplete_stack_pop";
    if ((s->address & 3) || s->address > UINT32_MAX - bytes) return "stack_pop_address";
    if ((uint64_t)s->address < (uint64_t)m->trace->address + m->trace->length &&
        (uint64_t)m->trace->address < (uint64_t)s->address + bytes) return "stack_pop_overlaps_stdin";
    if (list & THUMB_POP_PC) {
        if ((next & 1) || s->load_values[count - 1] != (next | 1u)) return "stack_pop_successor_mismatch";
        if (with_stored_sources(m, (Value){0}, s->address + bytes - 4, 4).offsets)
            return "input_dependent_stack_return";
    } else if (next != s->pc + s->size) {
        return "nonsequential_instruction";
    }
    if (s->nzcv != next_nzcv) return "stack_pop_changed_flags";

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
                           Value value, Value pred, bool stack, bool executes) {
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
            byte->spill = width == 4 && stack && value.offsets ? value.id : 0;
            byte->byte_value = width == 1 ? value.id : 0;
            byte->lane = i;
            selected = value;
        }
        selected = with_predicate(selected, pred);
        byte->live = selected.live;
        byte->offsets = selected.offsets;
    }
}

static const char *observe_push(Model *m, const ArmBranchStep *s, unsigned list, uint32_t next, uint8_t next_nzcv) {
    unsigned count = __builtin_popcount(list), bytes = count * 4;
    if (!s->has_store || s->store_count != count || s->load_size || s->load_count) return "incomplete_stack_push";
    if (!s->has_store_base || (s->store_base & 3) || s->store_base < bytes ||
        s->address != s->store_base - bytes) return "stack_push_address";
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
        if (!guard(m, emit(m, IR_OP_EQ, 1, 0, reg, constant(m, concrete)))) return "stack_push_guard";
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

static const char *observe_strd(Model *m, const ArmBranchStep *s, uint8_t next_nzcv, ThumbStorePair store) {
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
        if (!guard(m, emit(m, IR_OP_EQ, 1, 0, regs[i], constant(m, observed)))) return "store_guard";
        remember_store(m, s->address + 4*i, 4, observed, regs[i], (Value){0}, stack, true);
    }
    return NULL;
}

/* Preserve the expression for a staged byte or a data-dependent stack word. */
static const char *observe_store(Model *m, const ArmBranchStep *s, uint8_t next_nzcv,
                                 ThumbStore store, Value pred, bool executes) {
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
    if (base.offsets || (store.width == 4 && !stack && executes &&
        (pred.id ? (value.live.data | value.live.address) : value.offsets)))
        return "input_dependent_store";
    Value effective = emit(m, IR_OP_ADD, 32, 0, base, constant(m, disp));
    if (store.width == 1) {
        if (s->store_value > UINT8_MAX) return "invalid_byte_store_value";
        value = emit(m, IR_OP_EXTRACT, 8, 0, value, (Value){0});
    }
    Value concrete = emit(m, IR_OP_CONST, 8 * store.width, s->store_value, (Value){0}, (Value){0});
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, effective, constant(m, address))) ||
        (executes && !guard(m, emit(m, IR_OP_EQ, 1, 0, value, concrete))))
        return "store_guard";
    if (!executes && !pred.offsets) return NULL;
    remember_store(m, address, store.width, s->store_value, value, pred, stack, executes);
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
        s->load_count > THUMB_POP_MAX_WORDS || (uint64_t)s->address + bytes > (UINT64_C(1) << 32))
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
            if (entry->spill) {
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

static bool guard_nzcv(Model *m, Value n, Value z, Value c, Value v, uint8_t nzcv) {
    if (nzcv > 15) return false;
    Value nz = emit(m, IR_OP_CONCAT, 2, 0, n, z);
    Value cv = emit(m, IR_OP_CONCAT, 2, 0, c, v);
    Value flags = emit(m, IR_OP_CONCAT, 4, 0, nz, cv);
    Value snapshot = emit(m, IR_OP_CONST, 4, nzcv, (Value){0}, (Value){0});
    return guard(m, emit(m, IR_OP_EQ, 1, 0, flags, snapshot));
}

static bool guard_cmp(Model *m, Value lhs, Value rhs, uint8_t nzcv) {
    Value diff = emit(m, IR_OP_SUB, 32, 0, lhs, rhs);
    Value n = emit(m, IR_OP_EXTRACT, 1, 31, diff, (Value){0});
    Value z = emit(m, IR_OP_EQ, 1, 0, lhs, rhs);
    Value c = emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_ULT, 1, 0, lhs, rhs), (Value){0});
    Value overflow = emit(m, IR_OP_AND, 32, 0, emit(m, IR_OP_XOR, 32, 0, lhs, rhs),
                          emit(m, IR_OP_XOR, 32, 0, lhs, diff));
    Value v = emit(m, IR_OP_EXTRACT, 1, 31, overflow, (Value){0});
    return guard_nzcv(m, n, z, c, v, nzcv);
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

static const char *start_it(Model *m, const ArmBranchStep *s, uint32_t next, uint8_t next_nzcv, bool last) {
    unsigned base = (s->insn >> 4) & 14;
    if (m->itstate || s->load_size || last || next != s->pc + 2 || (base && !m->observation))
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
    m->it_flag = condition(m, cc);
    if (!m->it_flag.id) return "unknown_it_flags";
    if (base == 4 && (!m->shift_negative.id || s->nzcv != next_nzcv)) return "it_negative_flags";
    if (base && base != 4 && (!m->left.id || !m->right.id || !guard_cmp(m, m->left, m->right, s->nzcv)))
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

static Value it_select(Model *m, Value pred, bool executed, Value written, Value old) {
    if (written.id == old.id) return old;
    Value live = executed ? written : old;
    IrInstSpec select = {.op = IR_OP_ITE, .type = ir_type_bv(32),
                         .args = {pred.id, written.id, old.id}, .origin = m->origin};
    live = with_predicate(live, pred);
    live.id = ir_emit_value(m->ir, m->block, select);
    if (pred.offsets) live.offsets = pred.offsets | written.offsets | old.offsets;
    return live;
}

static const char *it_memory(Model *m, const cs_arm *a, const ArmBranchStep *s,
                             Value pred, bool executed, uint8_t next_nzcv) {
    unsigned form = s->insn & ~0x7ffu;
    ThumbStore store;
    bool is_store = tf_thumb_word_store(s, &store);
    if (s->size != 2 || a->op_count != 2 || (!is_store && form != 0x6800 && form != 0x7800))
        return "unsupported_it_slot";
    if (s->nzcv != next_nzcv) return "it_memory_changed_flags";
    if (is_store) return observe_store(m, s, next_nzcv, store, pred, executed);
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
    const char *err = form == 0x6800 ? observe_word_load(m, a, s, false, next_nzcv) :
                                      load_byte(m, &a->operands[1], s, rd, false);
    if (!err) m->regs[rd] = it_select(m, pred, true, m->regs[rd], old);
    return err;
}

static const char *it_slot(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                           uint32_t next, uint8_t next_nzcv, bool last) {
    const cs_arm *a = &insn->detail->arm;
    bool flag_set = it_base_taken((m->itstate >> 4) & 14, s->nzcv);
    if (last || next != s->pc + s->size || flag_set != m->it_flag_set ||
        a->writeback || a->cc != ARM_CC_AL || !a->op_count || a->operands[0].type != ARM_OP_REG)
        return "unsupported_it_slot";
    int rd = index_of(a->operands[0].reg);
    bool lr_result = m->observation && rd == 14 && insn->id == ARM_INS_EOR &&
                     insn->size == 4 && !a->update_flags;
    if (rd < 0 || (rd >= 13 && !lr_result)) return "unsupported_it_destination";
    /* Even conditions test the flag, odd conditions test its complement. */
    bool positive = !(m->itstate & 16);
    bool executed = positive == m->it_flag_set;
    Value pred = m->it_flag;
    if (!positive) pred = emit(m, IR_OP_NOT, 1, 0, pred, (Value){0});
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
        m->left = it_select(m, pred, executed, m->regs[rd], m->left);
        m->right = it_select(m, pred, executed, rhs, m->right);
        if (!guard_cmp(m, m->left, m->right, next_nzcv)) return "it_compare_flags";
        if (executed) m->compare_pc = s->pc;
    } else {
        /* A narrow data-processing write suppresses its implicit flag update
         * inside IT. Explicit wide flag writes need their own semantics. */
        if (a->update_flags && s->size != 2) return "unsupported_it_flags";
        unsigned base = (m->itstate >> 4) & 14;
        if (m->observation && (insn->id == ARM_INS_AND || base >= 8) &&
            s->nzcv != next_nzcv) return "it_slot_changed_flags";
        Value written = {0};
        if (register_write(m, insn, rd, &written)) return "unsupported_it_slot";
        m->regs[rd] = it_select(m, pred, executed, written, m->regs[rd]);
    }
    m->result.it_slots++;
    m->result.it_executed += executed;
    /* ARM ITAdvance: shift the mask unless the current slot was the last. */
    m->itstate = (m->itstate & 7) ? ((m->itstate & 0xe0) | ((m->itstate << 1) & 31)) : 0;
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
    Value sum = emit(m, IR_OP_ADD, 32, 0, lhs, rhs);
    Value n = emit(m, IR_OP_EXTRACT, 1, 31, sum, (Value){0});
    Value z = emit(m, IR_OP_EQ, 1, 0, sum, constant(m, 0));
    Value c = emit(m, IR_OP_ULT, 1, 0, sum, lhs);
    Value lhs_change = emit(m, IR_OP_XOR, 32, 0, lhs, sum);
    Value rhs_change = emit(m, IR_OP_XOR, 32, 0, rhs, sum);
    Value v = emit(m, IR_OP_EXTRACT, 1, 31, emit(m, IR_OP_AND, 32, 0, lhs_change, rhs_change), (Value){0});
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

static const char *lift(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                        uint32_t next, uint8_t next_nzcv, bool last) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    bool scalar = m->observation && insn->id == ARM_INS_LDR;
    bool pair = m->observation && insn->id == ARM_INS_LDRD;
    unsigned list = m->observation && m->trace->thumb ? tf_thumb_pop_list(s) : 0;
    unsigned push = m->observation && m->trace->thumb ? tf_thumb_push_list(s) : 0;
    if (push) return observe_push(m, s, push, next, next_nzcv);
    if (list) return observe_stack_pop(m, s, list, next, next_nzcv);
    if (!pair && (s->load_count != (s->load_size != 0) ||
        (s->load_size && insn->id != ARM_INS_LDRB && !scalar)))
        return "unexpected_load";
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
        return branch(m, insn, next, last);
    }
    if (last) return "selected_pc_is_not_conditional_branch";
    if ((a->writeback && !(m->observation && insn->id == ARM_INS_LDRB)) || a->cc != ARM_CC_AL)
        return "unsupported_side_effect";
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
    if (m->observation && insn->id == ARM_INS_BL) {
        if (s->size != 4 || (s->pc & 1) || a->op_count != 1 || op->type != ARM_OP_IMM)
            return "unsupported_direct_call";
        if ((uint32_t)op->imm != next) return "direct_call_target_mismatch";
        if (s->nzcv != next_nzcv) return "direct_call_changed_flags";
        /* Capstone resolves the displacement at this PC. LR names the next
         * halfword with bit zero set for a return to Thumb. */
        m->regs[14] = constant(m, (s->pc + 4u) | 1u);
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
    ThumbStore store;
    if (m->observation && (insn->id == ARM_INS_STR || insn->id == ARM_INS_STRB) && tf_thumb_store(s, &store))
        return observe_store(m, s, next_nzcv, store, (Value){0}, true);
    ThumbStorePair store_pair;
    if (m->observation && insn->id == ARM_INS_STRD && tf_thumb_strd_offset(s, &store_pair))
        return observe_strd(m, s, next_nzcv, store_pair);
    if (cmn || adds) return observe_add_flags(m, a, s, next_nzcv, cmn);
    if (insn->id == ARM_INS_CMP && a->op_count == 2) {
        m->cmn_hi = m->result_zero = m->shift_negative = (Value){0};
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
    if (scalar && a->op_count == 2 && op[1].type == ARM_OP_MEM && op[1].mem.base == ARM_REG_PC)
        return load_literal(m, op + 1, s, rd);
    if (scalar || pair) return observe_word_load(m, a, s, pair, next_nzcv);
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
        if (m.result_zero.id && m.result_nzcv != s->nzcv) {
            err = m.shift_negative.id ? "shift_flags_mismatch" : "adds_flags_mismatch";
        } else if (s->store_count && !tf_thumb_push_list(s) && !tf_thumb_strd_offset(s, NULL)) {
            err = "unexpected_stack_push";
        } else if (s->has_store && (!observation || !t->thumb ||
                   (!tf_thumb_store(s, NULL) && !tf_thumb_push_list(s) && !tf_thumb_strd_offset(s, NULL)))) {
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
    if (m.result_zero.id && m.result_nzcv != t->final_nzcv)
        m.result.reason = m.shift_negative.id ? "shift_flags_mismatch" : "adds_flags_mismatch";
    else if (observation) observe_registers(&m);
    else invert(&m);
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
