#include "arm_branch.h"
#include "ir_branches.h"

#include <capstone/capstone.h>
#include <string.h>

typedef struct {
    IrValueId id;
    uint64_t offsets; /* bit i names the i-th byte of the completed read */
    ArmSources live;
} Value;

typedef struct {
    IrModule *ir;
    IrBlockId block;
    IrOrigin origin;
    Value regs[15], left, right;
    uint32_t compare_pc;
    Value it_equal;
    uint8_t itstate;
    bool it_zero;
    const ArmBranchTrace *trace;
    ArmBranchResult result;
    ArmRegisterObservation *observation;
    IrValueId predicate_ids[ARM_BRANCH_STEPS];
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
    return (Value){ir_emit_value(m->ir, m->block, spec), a.offsets | b.offsets, merge_sources(a.live, b.live)};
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
    Value a = m->left, b = m->right;
    if (!a.id || !b.id) return (Value){0};
    switch (cc) {
    case ARM_CC_EQ: return emit(m, IR_OP_EQ, 1, 0, a, b);
    case ARM_CC_NE: return emit(m, IR_OP_NOT, 1, 0, emit(m, IR_OP_EQ, 1, 0, a, b), (Value){0});
    case ARM_CC_LO:
        if (m->observation) return emit(m, IR_OP_ULT, 1, 0, a, b);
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
    uint32_t offset = s->address - m->trace->address;
    if (s->address < m->trace->address || offset >= m->trace->length ||
        s->load_value != m->trace->bytes[offset]) return "load_outside_stdin_snapshot";
    Value byte = emit(m, IR_OP_INPUT, 8, offset + 1, (Value){0}, (Value){0});
    byte.live.data = UINT64_C(1) << offset;
    byte.live.address = all_sources(address.live);
    byte.offsets = byte.live.data | address.offsets;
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
    m->regs[rd] = constant(m, s->load_value);
    return NULL;
}

static const char *register_write(Model *m, const cs_insn *insn, int rd, Value *out) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    if ((insn->id == ARM_INS_MOV || insn->id == ARM_INS_MOVW) && a->op_count == 2) {
        *out = operand(m, op + 1);
        return out->id ? NULL : "move_operand";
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
        Value right = operand(m, op + a->op_count - 1);
        if (!left.id || !right.id) return "arithmetic_operands";
        IrOpcode opcode = insn->id == ARM_INS_ADD ? IR_OP_ADD :
                          insn->id == ARM_INS_SUB ? IR_OP_SUB : IR_OP_XOR;
        *out = emit(m, opcode, 32, 0, left, right);
        return NULL;
    }
    return "unsupported_instruction";
}

static const char *start_it(Model *m, const ArmBranchStep *s, uint32_t next, bool last) {
    unsigned firstcond = (s->insn >> 4) & 15;
    if (m->itstate || firstcond > 1 || s->load_size || last || next != s->pc + 2)
        return "unsupported_it_header";
    m->it_equal = condition(m, ARM_CC_EQ);
    if (!m->it_equal.id) return "unknown_it_flags";
    m->itstate = s->insn & 255;
    m->it_zero = s->zero_flag;
    if (m->observation) {
        unsigned i = m->observation->count++;
        m->observation->predicates[i] = (ArmItPredicate){
            .pc = s->pc, .compare_pc = m->compare_pc, .zero = s->zero_flag, .sources = m->it_equal.live};
        m->predicate_ids[i] = m->it_equal.id;
    }
    m->result.it_blocks++;
    return NULL;
}

static const char *it_slot(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                           uint32_t next, bool last) {
    const cs_arm *a = &insn->detail->arm;
    if (last || next != s->pc + s->size || s->zero_flag != m->it_zero || s->load_size ||
        a->writeback || a->cc != ARM_CC_AL || !a->op_count || a->operands[0].type != ARM_OP_REG)
        return "unsupported_it_slot";
    /* In these narrow data-processing encodings the implicit flag update is
     * disabled inside IT. An explicit wide S-bit is a different operation. */
    if (a->update_flags && s->size != 2) return "unsupported_it_flags";
    int rd = index_of(a->operands[0].reg);
    if (rd < 0 || rd >= 13) return "unsupported_it_destination";
    Value old = m->regs[rd], written = {0};
    const char *err = register_write(m, insn, rd, &written);
    if (err) return "unsupported_it_slot";
    /* The low condition bit distinguishes EQ from NE in the current slot. */
    bool eq = !(m->itstate & 16);
    bool executed = eq == s->zero_flag;
    Value pred = m->it_equal;
    if (!eq) pred = emit(m, IR_OP_NOT, 1, 0, pred, (Value){0});
    if (written.id != old.id) {
        Value live = executed ? written : old;
        IrInstSpec select = {.op = IR_OP_ITE, .type = ir_type_bv(32),
                             .args = {pred.id, written.id, old.id}, .origin = m->origin};
        ArmSources sources = live.live;
        sources.predicate |= pred.live.data | pred.live.predicate;
        sources.address |= pred.live.address;
        m->regs[rd] = (Value){.id = ir_emit_value(m->ir, m->block, select),
            .offsets = pred.offsets ? (pred.offsets | written.offsets | old.offsets) : live.offsets,
            .live = sources};
    }
    m->result.it_slots++;
    m->result.it_executed += executed;
    /* ARM ITAdvance: shift the mask unless the current slot was the last. */
    m->itstate = (m->itstate & 7) ? ((m->itstate & 0xe0) | ((m->itstate << 1) & 31)) : 0;
    return NULL;
}

static const char *lift(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                        uint32_t next, bool last) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    bool literal = m->observation && insn->id == ARM_INS_LDR;
    if (s->load_size && insn->id != ARM_INS_LDRB && !literal) return "unexpected_load";
    if (insn->id == ARM_INS_B || insn->id == ARM_INS_CBZ || insn->id == ARM_INS_CBNZ)
        return branch(m, insn, next, last);
    if (last) return "selected_pc_is_not_conditional_branch";
    if ((a->writeback && !(m->observation && insn->id == ARM_INS_LDRB)) || a->cc != ARM_CC_AL)
        return "unsupported_side_effect";
    if (a->update_flags && insn->id != ARM_INS_CMP) {
        if (!m->observation || (insn->id != ARM_INS_MOV && insn->id != ARM_INS_ADD &&
                                insn->id != ARM_INS_SUB)) return "unsupported_side_effect";
        /* A fresh CMP is required before consuming flags after these writes. */
        m->left = m->right = (Value){0};
        m->compare_pc = 0;
    }
    if (insn->id == ARM_INS_BX && a->op_count == 1) {
        Value address = operand(m, op);
        if (!address.id || address.offsets) return "indirect_target_unknown";
        /* The runtime checks the successor's CPSR.T before admitting it.
         * BX consumes bit zero for the ISA; callbacks report the aligned PC. */
        uint32_t tagged_next = next | (uint32_t)m->trace->thumb;
        return guard(m, emit(m, IR_OP_EQ, 1, 0, address, constant(m, tagged_next))) ? NULL : "return_guard";
    }
    if (next != s->pc + s->size) return "nonsequential_instruction";
    if (insn->id == ARM_INS_CMP && a->op_count == 2) {
        m->left = operand(m, op);
        m->right = operand(m, op + 1);
        m->compare_pc = s->pc;
        return m->left.id && m->right.id ? NULL : "comparison_operands";
    }
    int rd = a->op_count && op[0].type == ARM_OP_REG ? index_of(op[0].reg) : -1;
    if (rd < 0) return "unsupported_instruction";
    if (insn->id == ARM_INS_LDRB && a->op_count == 2) return load_byte(m, op + 1, s, rd, a->writeback);
    if (literal && a->op_count == 2) return load_literal(m, op + 1, s, rd);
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
        return ir_bits_known(t->bytes[key - 1], 8);
    return ir_bits_unknown(IR_REASON_UNBOUND_INPUT);
}

static void observe_registers(Model *m) {
    ArmRegisterObservation *out = m->observation;
    if (m->itstate) { m->result.reason = "observation_inside_it"; return; }
    IrTerminator term = {.kind = IR_TERM_FRAGMENT_END, .origin = m->origin};
    if (!ir_block_terminate(m->ir, m->block, term)) { m->result.reason = "fragment_end"; return; }
    IrBindings bindings = {.user = (void *)m->trace, .read_bv = stdin_value};
    IrEval *eval = ir_eval_create(m->ir, &bindings, NULL);
    m->result.reason = "observed_prefix_mismatch";
    if (!eval) return;
    if (ir_eval_run(eval).status != IR_EVAL_FRAGMENT_END) goto done;
    for (unsigned i = 0; i < out->count; i++) {
        IrBits z = ir_eval_value(eval, m->predicate_ids[i]).bits;
        if (!ir_bits_complete(z, 1) || z.value != out->predicates[i].zero) goto done;
    }
    for (unsigned i = 0; i < G_N_ELEMENTS(m->regs); i++) {
        IrBits value = ir_eval_value(eval, m->regs[i].id).bits;
        if (!ir_bits_complete(value, 32) || value.value != m->trace->final[i]) goto done;
        out->registers[i] = m->regs[i].live;
    }
    m->result.status = "observed_registers";
    m->result.reason = "concrete_prefix_verified";
done:
    ir_eval_destroy(eval);
}

static ArmBranchResult run_model(const ArmBranchTrace *t, ArmRegisterObservation *observation) {
    Model m = {.trace = t, .observation = observation, .result = {.status = "unsupported", .reason = "incomplete_trace"}};
    if (observation) observation->count = 0;
    if (!t->count || t->count > ARM_BRANCH_STEPS || !t->length || t->length > ARM_BRANCH_BYTES)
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
    for (unsigned i = 0; i < G_N_ELEMENTS(m.regs); i++) m.regs[i] = constant(&m, t->initial[i]);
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
        /* Decode slots outside Capstone's implicit IT state. The symbolic
         * predicate covers both executions, including a skipped narrow write. */
        bool is_it = t->thumb && size == 2 && (s->insn & 0xff00) == 0xbf00 && (s->insn & 15);
        const char *err;
        if (is_it) {
            err = start_it(&m, s, next, last);
        } else if ((size != 4 && !(t->thumb && size == 2)) ||
            !cs_disasm_iter(handle, &bytes, &size, &address, insn) || size || !insn->detail) {
            err = "decode_failed";
        } else {
            err = m.itstate ? it_slot(&m, insn, s, next, last) : lift(&m, insn, s, next, last);
        }
        if (err || ir_module_status(m.ir) != IR_OK) {
            m.result.reason = err ? err : "ir_build_failed"; goto done;
        }
    }
    if (observation) observe_registers(&m);
    else invert(&m);
done:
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
