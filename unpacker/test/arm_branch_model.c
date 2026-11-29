#include "arm_branch.h"
#include "ir_branches.h"

#include <capstone/capstone.h>
#include <string.h>

typedef struct {
    IrValueId id;
    uint64_t offsets; /* bit i names the i-th byte of the completed read */
} Value;

typedef struct {
    IrModule *ir;
    IrBlockId block;
    IrOrigin origin;
    Value regs[15], left, right;
    uint32_t compare_pc;
    const ArmBranchTrace *trace;
    ArmBranchResult result;
} Model;

static Value emit(Model *m, IrOpcode op, unsigned width, uint64_t immediate, Value a, Value b) {
    IrInstSpec spec = {.op = op, .type = ir_type_bv(width), .immediate = immediate,
                       .args = {a.id, b.id}, .origin = m->origin};
    return (Value){ir_emit_value(m->ir, m->block, spec), a.offsets | b.offsets};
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
    m->result.taken = taken;
    m->result.destination = target;
    m->result.fallthrough = fallthrough;
    IrTerminator term = {.kind = IR_TERM_CJUMP, .condition = cond.id, .origin = m->origin,
        .successors = {{.kind = IR_TARGET_ADDRESS, .address = target},
                       {.kind = IR_TARGET_ADDRESS, .address = fallthrough}},
        .has_observation = true, .observed_taken = taken, .observed_target = next};
    return ir_block_terminate(m->ir, m->block, term) ? NULL : "branch_build";
}

/* The effective address must be fixed and must match the QEMU memory callback.
 * Only bytes actually delivered by read(0) can become external IR inputs. */
static const char *load_byte(Model *m, const cs_arm_op *op, const ArmBranchStep *s, Value *out) {
    if (op->type != ARM_OP_MEM || op->shift.type != ARM_SFT_INVALID || op->mem.lshift)
        return "address_form";
    int base = index_of(op->mem.base);
    if (base < 0 || !s->byte_load) return "load_without_address";
    Value address = m->regs[base];
    if (op->mem.index != ARM_REG_INVALID) {
        int index = index_of(op->mem.index);
        if (index < 0 || op->mem.disp || op->subtracted || op->mem.scale != 1)
            return "address_form";
        address = emit(m, IR_OP_ADD, 32, 0, address, m->regs[index]);
    } else {
        address = emit(m, IR_OP_ADD, 32, 0, address, constant(m, op->mem.disp));
    }
    if (address.offsets) return "input_dependent_address";
    if (!guard(m, emit(m, IR_OP_EQ, 1, 0, address, constant(m, s->address))))
        return "load_address_guard";
    uint32_t offset = s->address - m->trace->address;
    if (s->address < m->trace->address || offset >= m->trace->length ||
        s->byte != m->trace->bytes[offset]) return "load_outside_stdin_snapshot";
    Value byte = emit(m, IR_OP_INPUT, 8, offset + 1, (Value){0}, (Value){0});
    byte.offsets = UINT64_C(1) << offset;
    *out = emit(m, IR_OP_ZEXT, 32, 0, byte, (Value){0});
    return NULL;
}

static const char *lift(Model *m, const cs_insn *insn, const ArmBranchStep *s,
                        uint32_t next, bool last) {
    const cs_arm *a = &insn->detail->arm;
    const cs_arm_op *op = a->operands;
    if (s->byte_load && insn->id != ARM_INS_LDRB) return "unexpected_load";
    if (insn->id == ARM_INS_B || insn->id == ARM_INS_CBZ || insn->id == ARM_INS_CBNZ)
        return branch(m, insn, next, last);
    if (last) return "selected_pc_is_not_conditional_branch";
    if (a->writeback || a->cc != ARM_CC_AL || (a->update_flags && insn->id != ARM_INS_CMP))
        return "unsupported_side_effect";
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
    if (insn->id == ARM_INS_LDRB && a->op_count == 2) return load_byte(m, op + 1, s, &m->regs[rd]);
    if ((insn->id == ARM_INS_MOV || insn->id == ARM_INS_MOVW) && a->op_count == 2) {
        m->regs[rd] = operand(m, op + 1);
        return m->regs[rd].id ? NULL : "move_operand";
    }
    if (insn->id == ARM_INS_MOVT && a->op_count == 2 && op[1].type == ARM_OP_IMM) {
        Value low = emit(m, IR_OP_AND, 32, 0, m->regs[rd], constant(m, 0xffff));
        m->regs[rd] = emit(m, IR_OP_OR, 32, 0, low, constant(m, (uint32_t)op[1].imm << 16));
        return NULL;
    }
    if ((insn->id == ARM_INS_ADD || insn->id == ARM_INS_SUB) &&
        (a->op_count == 3 || (m->trace->thumb && a->op_count == 2))) {
        Value left = a->op_count == 2 ? m->regs[rd] : operand(m, op + 1);
        Value right = operand(m, op + a->op_count - 1);
        if (!left.id || !right.id) return "arithmetic_operands";
        m->regs[rd] = emit(m, insn->id == ARM_INS_ADD ? IR_OP_ADD : IR_OP_SUB, 32, 0, left, right);
        return NULL;
    }
    return "unsupported_instruction";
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

ArmBranchResult tf_arm_branch_solve(const ArmBranchTrace *t) {
    Model m = {.trace = t, .result = {.status = "unsupported", .reason = "incomplete_trace"}};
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
        if ((size != 4 && !(t->thumb && size == 2)) ||
            !cs_disasm_iter(handle, &bytes, &size, &address, insn) || size || !insn->detail) {
            m.result.reason = "decode_failed"; goto done;
        }
        m.origin = (IrOrigin){.seq_id = i + 1, .pc = s->pc, .descriptor_id = s->insn,
                              .has_trace_identity = true};
        bool last = i + 1 == t->count;
        const char *err = lift(&m, insn, s, last ? t->successor : t->steps[i+1].pc, last);
        if (err || ir_module_status(m.ir) != IR_OK) {
            m.result.reason = err ? err : "ir_build_failed"; goto done;
        }
    }
    invert(&m);
done:
    if (insn) cs_free(insn, 1);
    cs_close(&handle);
    ir_module_destroy(m.ir);
    return m.result;
}
