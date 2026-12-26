/* Explicit byte flow in 32-bit code. REP follows the observed memory order.
 * See x87_address for extended-real transfers performed by QEMU helpers. */
#include "dta_stream_internal.h"

enum { AX, CX, DX, BX, SP, BP, SI, DI, CF };
typedef struct { Tag b[4]; } Word;

static int slot(x86_reg reg) {
    switch (reg) {
    case X86_REG_AH: return AX;
    case X86_REG_BH: return BX;
    case X86_REG_CH: return CX;
    case X86_REG_DH: return DX;
    case X86_REG_AL: case X86_REG_AX: case X86_REG_EAX: return AX;
    case X86_REG_BL: case X86_REG_BX: case X86_REG_EBX: return BX;
    case X86_REG_CL: case X86_REG_CX: case X86_REG_ECX: return CX;
    case X86_REG_DL: case X86_REG_DX: case X86_REG_EDX: return DX;
    case X86_REG_SP: case X86_REG_ESP: return SP;
    case X86_REG_BP: case X86_REG_EBP: return BP;
    case X86_REG_SI: case X86_REG_ESI: return SI;
    case X86_REG_DI: case X86_REG_EDI: return DI;
    default: return -1;
    }
}

static unsigned high(x86_reg reg) {
    return reg == X86_REG_AH || reg == X86_REG_BH || reg == X86_REG_CH || reg == X86_REG_DH;
}

static Tag *part(State *s, x86_reg reg) {
    int i = slot(reg);
    return i < 0 ? NULL : &s->reg[i][high(reg)];
}

static Tag combine(const Tag *b, unsigned n) {
    Tag t = 0;
    for (unsigned j = 0; j < n; ++j) t |= b[j];
    return t;
}

/* CF survives INC/DEC, so predicates testing both CF and ZF need both slots. */
static Tag predicate_flags(const State *s, unsigned id) {
    switch (id) {
    case X86_INS_JAE: case X86_INS_JB: case X86_INS_SETAE: case X86_INS_SETB:
    case X86_INS_CMOVAE: case X86_INS_CMOVB:
    case X86_INS_FCMOVB: case X86_INS_FCMOVNB:
        return s->reg[CF][0];
    case X86_INS_JA: case X86_INS_JBE: case X86_INS_SETA: case X86_INS_SETBE:
    case X86_INS_CMOVA: case X86_INS_CMOVBE:
        return s->flags | s->reg[CF][0];
    default:
        return s->flags;
    }
}

void tf_stream_x86_condition(const State *s, const cs_insn *ins, void (*emit)(bool, Tag)) {
    unsigned id = ins->id;
    if (id == X86_INS_JCXZ || id == X86_INS_JECXZ) {
        emit(true, combine(s->reg[CX], id == X86_INS_JCXZ ? 2 : 4));
    } else if (id >= X86_INS_JAE && id <= X86_INS_JS && id != X86_INS_JMP) {
        emit(true, predicate_flags(s, id));
    } else if (id == X86_INS_FCMOVE || id == X86_INS_FCMOVB || id == X86_INS_FCMOVNB ||
               (id >= X86_INS_SETAE && id <= X86_INS_SETS && id != X86_INS_SETSSBSY) ||
               (id >= X86_INS_CMOVA && id <= X86_INS_CMOVS && ins->mnemonic[0] == 'c')) {
        emit(false, predicate_flags(s, id));
    }
}

static Tag all(Word w) { return combine(w.b, 4); }

static void flags(State *s, Tag t) {
    s->flags = s->reg[CF][0] = t;
}

static Word address(State *s, const x86_op_mem *m) {
    Tag *a = part(s, m->base), *b = part(s, m->index);
    Word w = {0};
    Tag carry = 0;
    for (unsigned j = 0; j < 4; ++j) {
        Tag t = (a ? a[j] : 0) | (b ? b[j] : 0);
        if (m->disp || (a && b) || (b && m->scale > 1)) carry |= t;
        w.b[j] = t | carry;
    }
    return w;
}

static bool load(const Access *m, unsigned n, Tag addr, Word *v) {
    if (!m || m->store || n != m->size || !n || n > 4) return false;
    for (unsigned j = 0; j < n; ++j) v->b[j] = tf_stream_load(m->addr+j) | addr;
    return true;
}

static bool store(const Access *m, unsigned n, Word v) {
    if (!m || !m->store || n != m->size || !n || n > 4) return false;
    for (unsigned j = 0; j < n; ++j) tf_stream_store(m->addr+j, v.b[j]);
    return true;
}

static const Access *access_of(const State *s, bool writing) {
    for (unsigned j = 0; j < s->nmem; ++j)
        if (s->mem[j].store == writing) return &s->mem[j];
    return NULL;
}

/* QEMU 11.0.1 implements extended-real transfers in helpers without a
 * memory callback. Recover only those addresses, using the pre-instruction
 * GPR samples and the flat Linux i386 address space. Require callbacks
 * for the other widths and reject incomplete or contradictory evidence. */
static bool x87_address(const State *s, const cs_x86 *x, bool store, uint32_t *addr) {
    const cs_x86_op *op = x->operands;
    const x86_op_mem *m = &op->mem;
    unsigned n = op->size;
    if (s->nmem == 1 && s->mem[0].size == n && s->mem[0].store == store) {
        *addr = s->mem[0].addr;
    } else {
        if (n != 10 || s->nmem || x->addr_size != 4 || m->segment != X86_REG_INVALID)
            return false;
        *addr = m->disp;
        if (m->base) {
            int b = slot(m->base);
            if (b < 0 || !(s->known & (1u << b))) return false;
            *addr += s->concrete[b];
        }
        if (m->index) {
            int i = slot(m->index);
            if (i < 0 || !(s->known & (1u << i))) return false;
            *addr += s->concrete[i] * m->scale;
        }
    }
    return *addr <= UINT32_MAX - (n - 1);
}

/* Plain moves retain the source lanes. Integer conversions and arithmetic
 * may mix the entire significand and exponent, including rounding effects. */
static X87Value x87_result(Tag t) {
    X87Value result = { .width = 10 };
    for (unsigned j = 0; j < 10; ++j) result.lane[j] = t;
    return result;
}

static bool x87_memory(State *s, const cs_x86 *x, unsigned id) {
    const cs_x86_op *op = x->operands;
    unsigned n = op->size, depth = s->x87_depth;
    bool real = n == 4 || n == 8 || n == 10;
    bool integer = n == 2 || n == 4 || n == 8;
    bool store = id == X86_INS_FST || id == X86_INS_FSTP || id == X86_INS_FISTP ||
                 id == X86_INS_FNSTCW;
    uint32_t p;
    if (x->op_count != 1 || !(real || integer) || !x87_address(s,x,store,&p)) return false;
    X87Value v = { .width = n };
    if (!store) {
        Tag addr = s->address ? all(address(s, &op->mem)) : 0;
        for (unsigned j = 0; j < n; ++j) v.lane[j] = tf_stream_load(p+j) | addr;
    }
    if (id == X86_INS_FLDCW || id == X86_INS_FNSTCW) {
        if (n != 2) return false;
        for (unsigned j = 0; j < 2; ++j) {
            if (store) tf_stream_store(p+j, s->x87_control[j]);
            else s->x87_control[j] = v.lane[j];
        }
        return true;
    }
    if ((id == X86_INS_FLD && real) || (id == X86_INS_FILD && integer)) {
        if (depth == 8) return false;
        Tag src = combine(v.lane,n);
        s->x87[depth] = id == X86_INS_FLD ? v : x87_result(src);
        ++s->x87_depth;
        s->x87_status |= src;
        return true;
    }
    if (!depth) return false;
    X87Value *top = &s->x87[depth-1];
    Tag src = combine(top->lane,top->width);
    if ((id == X86_INS_FST && real && n != 10) || (id == X86_INS_FSTP && real) ||
        (id == X86_INS_FISTP && integer)) {
        bool fp = id != X86_INS_FISTP;
        if (!fp || n < top->width) src |= combine(s->x87_control,2);
        for (unsigned j = 0; j < n; ++j) {
            Tag t = fp && top->width == n ? top->lane[j] : src;
            /* Widening binary32 to binary64 adds 29 zero bits. */
            if (fp && top->width == 4 && n == 8 && j < 3) t = 0;
            tf_stream_store(p+j,t);
        }
        s->x87_status |= src;
        if (id != X86_INS_FST) --s->x87_depth;
        return true;
    }
    if ((id == X86_INS_FMUL && (n == 4 || n == 8)) ||
        (id == X86_INS_FIMUL && (n == 2 || n == 4)) ||
        (id == X86_INS_FIDIV && (x->modrm & 0x38) == 0x30 &&
         ((n == 2 && x->opcode[0] == 0xde) || (n == 4 && x->opcode[0] == 0xda)))) {
        src |= combine(v.lane,n) | combine(s->x87_control,2);
        *top = x87_result(src);
        s->x87_status |= src;
        return true;
    }
    return false;
}

/* Only entries pushed during this observation are known. Capstone 5
 * reports FADDP as FADD on some builds. The primary opcode determines
 * the destination and whether the arithmetic pops the stack. */
static bool x87_step(State *s, const cs_x86 *x, unsigned id) {
    unsigned depth = s->x87_depth;
    if (depth > 8) return false;
    if (x->op_count && x->operands[0].type == X86_OP_MEM)
        return x87_memory(s,x,id);
    if (s->nmem || x->modrm < 0xc0) return false;
    unsigned op = x->opcode[0], i = x->modrm & 7;
    if (id == X86_INS_FLDZ || id == X86_INS_FLD1 || id == X86_INS_FLD) {
        if (depth == 8 || (id == X86_INS_FLD && i >= depth)) return false;
        s->x87[depth] = id == X86_INS_FLD ? s->x87[depth-1-i] : x87_result(0);
        ++s->x87_depth;
        return true;
    }
    if (id == X86_INS_FNSTSW) {
        if (x->op_count != 1 || x->operands[0].reg != X86_REG_AX) return false;
        s->reg[AX][0] = s->reg[AX][1] = s->x87_status;
        return true;
    }
    if (!depth) return false;
    if (id == X86_INS_FABS || id == X86_INS_FCHS) return true;
    if (id == X86_INS_FPREM) i = 1;
    if (i >= depth) return false;
    X87Value *top = &s->x87[depth-1], *other = &s->x87[depth-1-i];
    Tag t = combine(top->lane,top->width) | combine(other->lane,other->width);
    switch (id) {
    case X86_INS_FCMOVE: case X86_INS_FCMOVB: case X86_INS_FCMOVNB: {
        const cs_x86_op *args = x->operands;
        if (x->op_count != 2 || args[0].type != X86_OP_REG || args[1].type != X86_OP_REG ||
            args[0].size != 10 || args[1].size != 10 ||
            args[0].reg != X86_REG_ST0 || args[1].reg != X86_REG_ST0 + i ||
            op != (id == X86_INS_FCMOVNB ? 0xdb : 0xda) ||
            (x->modrm & 0xf8) != (id == X86_INS_FCMOVE ? 0xc8 : 0xc0))
            return false;
        /* Like CMOV, retain both alternatives and the controlling flag. */
        Tag cond = predicate_flags(s,id);
        if (top->width != other->width) *top = x87_result(t | cond);
        else for (unsigned j = 0; j < top->width; ++j)
            top->lane[j] |= other->lane[j] | cond;
        return true;
    }
    case X86_INS_FXCH: {
        X87Value tmp = *other;
        *other = *top;
        *top = tmp;
        return true;
    }
    case X86_INS_FST: case X86_INS_FSTP:
        *other = *top;
        if (id == X86_INS_FSTP) --s->x87_depth;
        return true;
    case X86_INS_FUCOMI: case X86_INS_FUCOMPI:
        flags(s,t);
        s->x87_status |= t;
        if (id == X86_INS_FUCOMPI) --s->x87_depth;
        return true;
    case X86_INS_FADD: case X86_INS_FMUL: case X86_INS_FMULP:
    case X86_INS_FSUB: case X86_INS_FSUBR: case X86_INS_FSUBP: case X86_INS_FSUBRP:
        if (op != 0xd8 && op != 0xdc && op != 0xde) return false;
        t |= combine(s->x87_control,2);
        *(op == 0xd8 ? top : other) = x87_result(t);
        if (op == 0xde) --s->x87_depth;
        s->x87_status |= t;
        return true;
    case X86_INS_FPREM:
        *top = x87_result(t);
        s->x87_status |= t;
        return true;
    default: return false;
    }
}

/* Only the select policy follows a matched-byte comparison through a
 * conditional pointer return. Discard a pending match on any other path. */
static struct {
    enum { IDLE, COMPARED, BRANCHED, RETURNING } stage;
    uint32_t pointer, equal_pc;
    Tag tag;
} match;

static void match_step(State *s, const cs_insn *ins, const cs_x86 *x) {
    const cs_x86_op *op = x->operands;
    unsigned stage = match.stage;
    match.stage = IDLE;
    if (stage == COMPARED && (ins->id == X86_INS_JNE || ins->id == X86_INS_JE) &&
        x->op_count == 1 && op->type == X86_OP_IMM && s->flags == match.tag) {
        uint32_t fall = ins->address + ins->size;
        if ((uint32_t)op->imm == fall) return;
        match.equal_pc = ins->id == X86_INS_JNE ? fall : (uint32_t)op->imm;
        match.stage = BRANCHED;
        return;
    }
    if (stage == BRANCHED && ins->address == match.equal_pc) {
        if (ins->id == X86_INS_ADD && x->op_count == 2 &&
            op->type == X86_OP_REG && op->reg == X86_REG_ESP && op[1].type == X86_OP_IMM) {
            match.stage = RETURNING;
            return;
        }
        stage = RETURNING;
    }
    if (stage == RETURNING && ins->id == X86_INS_RET && tf_stream_sample(AX) &&
        s->concrete[AX] == match.pointer)
        for (unsigned j = 0; j < 4; ++j) s->reg[AX][j] |= match.tag;
}

static void sample_reg(x86_reg reg) {
    int r = slot(reg);
    if (r >= 0) tf_stream_sample(r);
}

void tf_stream_x86_prepare(State *s, const cs_insn *ins) {
    const cs_x86 *x = &ins->detail->x86;
    if ((ins->id == X86_INS_FLD || ins->id == X86_INS_FSTP) &&
        x->op_count == 1 && x->operands[0].type == X86_OP_MEM && x->operands[0].size == 10) {
        sample_reg(x->operands[0].mem.base);
        sample_reg(x->operands[0].mem.index);
    }
    if (s->select && match.stage != IDLE) match_step(s, ins, x);
    bool arithmetic = ins->id == X86_INS_AND || ins->id == X86_INS_OR || ins->id == X86_INS_ADD;
    for (unsigned j = 0; j < x->op_count; ++j) {
        const cs_x86_op *op = &x->operands[j];
        if (op->type == X86_OP_REG && (arithmetic || (j && op->reg == X86_REG_CL)))
            sample_reg(op->reg);
        if (s->select && op->type == X86_OP_MEM &&
            (op->size == 1 || (x->addr_size == 4 && op->mem.index &&
             (op->size == 2 || op->size == 4) && op->mem.scale == op->size))) {
            sample_reg(op->mem.base);
            sample_reg(op->mem.index);
        }
    }
}

static bool byte_is(const State *s, const cs_x86_op *op, unsigned j, uint8_t value) {
    if (op->type == X86_OP_IMM) return (uint8_t)((uint32_t)op->imm >> (8*j)) == value;
    if (op->type != X86_OP_REG || j + high(op->reg) >= 4) return false;
    int r = slot(op->reg);
    return r >= 0 && (s->known & (1u << r)) &&
           (uint8_t)(s->concrete[r] >> (8 * (j + high(op->reg)))) == value;
}

/* Require one bounded index, a distinct untagged base or displacement
 * and agreement with the actual byte read. */
static Tag byte_index(State *s, const x86_op_mem *m, const Access *access) {
    if (!access || m->segment != X86_REG_INVALID || (m->index && m->scale != 1)) return 0;
    int regs[] = {slot(m->base),slot(m->index)};
    uint32_t addr = m->disp;
    Tag tag = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (!(i ? m->index : m->base)) continue;
        int r = regs[i];
        if (r < 0 || !(s->known & (1u << r))) return 0;
        addr += s->concrete[r];
        Tag t = combine(s->reg[r],4);
        if (t) {
            if (tag || s->concrete[r] > 255) return 0;
            tag = t;
        }
    }
    return addr == access->addr && addr > 255 ? tag : 0;
}

/* A scaled SIB operand can index a table with a fixed base or a
 * displacement. Verify exactly one tagged index and the retired address.
 * Keep fixed_sign() restricted to contiguous byte tables. */
static Tag table_index(State *s, const cs_x86_op *op, const Access *access) {
    const x86_op_mem *m = &op->mem;
    if (op->size == 1 && (!m->index || m->scale == 1))
        return byte_index(s,m,access);
    if (!access || access->store || access->size != op->size ||
        m->segment != X86_REG_INVALID || !m->index) return 0;
    if (op->size == 1) {
        if (m->scale != 2 && m->scale != 4 && m->scale != 8) return 0;
    } else if ((op->size != 2 && op->size != 4) || m->scale != op->size) return 0;
    int i = slot(m->index);
    if (i < 0 || !(s->known & (1u << i)) || s->concrete[i] > 255) return 0;
    if (op->size == 1 && s->concrete[i] * m->scale > 255) return 0;
    int64_t base = (uint32_t)m->disp;
    if (m->base) {
        int b = slot(m->base);
        if (b < 0 || !(s->known & (1u << b)) || combine(s->reg[b],4)) return 0;
        base = (int64_t)s->concrete[b] + (int32_t)m->disp;
    }
    if (base <= 255 || base + s->concrete[i] * m->scale != access->addr) return 0;
    return combine(s->reg[i],4);
}

static bool read_op(State *s, const cs_x86_op *op, Word *v) {
    if (op->type == X86_OP_IMM) return true;
    if (op->type == X86_OP_MEM) {
        const Access *m = access_of(s, false);
        Tag addr = s->address ? all(address(s, &op->mem)) : 0;
        if (s->select) addr = table_index(s,op,m);
        return load(m, op->size, addr, v);
    }
    if (op->type != X86_OP_REG || !op->size || op->size > 4) return false;
    Tag *r = part(s, op->reg);
    if (!r) return false;
    memcpy(v->b, r, op->size * sizeof(Tag));
    return true;
}

static bool write_op(State *s, const cs_x86_op *op, Word v) {
    if (op->type == X86_OP_MEM) return store(access_of(s, true), op->size, v);
    if (op->type != X86_OP_REG || !op->size || op->size > 4) return false;
    Tag *r = part(s, op->reg);
    if (!r) return false;
    memcpy(r, v.b, op->size * sizeof(Tag));
    return true;
}

/* Legacy SSE/SSE2 in i386 mode. MMX aliases the x87 stack, so do not
 * interpret its MOVD, MOVQ or packed instructions as XMM operations. */
static Tag *xmm(State *s, const cs_x86_op *op) {
    if (op->type != X86_OP_REG || op->size != 16 ||
        op->reg < X86_REG_XMM0 || op->reg > X86_REG_XMM7) return NULL;
    return s->xmm[op->reg - X86_REG_XMM0];
}

static Tag *movd_gpr(State *s, const cs_x86_op *op) {
    if (s->nmem || op->type != X86_OP_REG || op->size != 4 ||
        op->reg < X86_REG_EAX || op->reg > X86_REG_ESP) return NULL;
    return part(s,op->reg);
}

/* Require the entire transfer observed in one QEMU memory callback.
 * Capstone's access field is unreliable for some vector stores. */
static bool xmm_memory(const State *s, const cs_x86_op *op, unsigned n, bool writing) {
    return op->type == X86_OP_MEM && op->size == n && s->nmem == 1 &&
           s->mem[0].store == writing && s->mem[0].size == n &&
           s->mem[0].addr <= UINT32_MAX - (n - 1);
}

static bool xmm_step(State *s, const cs_x86 *x, unsigned id) {
    const cs_x86_op *dst = x->operands, *src = dst + 1;
    Tag *d = xmm(s,dst), *b = xmm(s,src);
    if (x->opcode[0] != 0x0f || x->op_count != (id == X86_INS_PSHUFD ? 3 : 2))
        return false;
    unsigned n = 16; /* source width */
    bool move = false;
    switch (id) {
    case X86_INS_MOVD: case X86_INS_MOVSS:
        n = 4; move = true; break;
    case X86_INS_MOVQ: case X86_INS_MOVSD:
        n = 8; move = true; break;
    case X86_INS_MOVAPS: case X86_INS_MOVUPS: case X86_INS_MOVAPD:
    case X86_INS_MOVUPD: case X86_INS_MOVDQA: case X86_INS_MOVDQU:
        move = true; break;
    case X86_INS_CVTSS2SD: case X86_INS_ADDSS: case X86_INS_SUBSS:
    case X86_INS_MULSS: case X86_INS_DIVSS: n = 4; break;
    case X86_INS_CVTSD2SS: case X86_INS_ADDSD: case X86_INS_SUBSD:
    case X86_INS_MULSD: case X86_INS_DIVSD: n = 8; break;
    case X86_INS_XORPS: case X86_INS_XORPD: case X86_INS_PXOR:
    case X86_INS_PAND: case X86_INS_PANDN: case X86_INS_POR:
    case X86_INS_PSHUFD: case X86_INS_PUNPCKLDQ: case X86_INS_PMULUDQ:
    case X86_INS_PSUBD: case X86_INS_PCMPGTD: break;
    default: return false;
    }
    if (!d) {
        if (!move || !b) return false;
        if (id == X86_INS_MOVD && dst->type == X86_OP_REG) {
            Tag *gpr = movd_gpr(s,dst);
            if (!gpr) return false;
            memcpy(gpr,b,4*sizeof(Tag));
            return true;
        }
        if (!xmm_memory(s,dst,n,true)) return false;
        for (unsigned j = 0; j < n; ++j) tf_stream_store(s->mem[0].addr+j,b[j]);
        return true;
    }
    Tag buffer[16];
    if (b) {
        if (s->nmem || id == X86_INS_MOVD) return false;
    } else if (id == X86_INS_MOVD && src->type == X86_OP_REG) {
        b = movd_gpr(s,src);
        if (!b) return false;
    } else {
        if (!xmm_memory(s,src,n,false)) return false;
        Tag addr = s->address ? all(address(s,&src->mem)) : 0;
        if (s->select) addr = table_index(s,src,s->mem);
        for (unsigned j = 0; j < n; ++j) buffer[j] = tf_stream_load(s->mem[0].addr+j) | addr;
        b = buffer;
    }
    if (move) {
        /* Only register-register MOVSS/MOVSD preserve the upper lanes. */
        if (b != d) memcpy(d,b,n*sizeof(Tag));
        if (n < 16 && (id == X86_INS_MOVD || id == X86_INS_MOVQ || src->type == X86_OP_MEM))
            memset(d+n,0,(16-n)*sizeof(Tag));
        return true;
    }
    if (n < 16) {
        /* Scalar arithmetic can mix all bytes of its operands. Widening
         * binary32 to binary64 appends 29 zero fraction bits. */
        Tag t = combine(b,n);
        unsigned out = n;
        if (id == X86_INS_CVTSS2SD) out = 8;
        else if (id == X86_INS_CVTSD2SS) out = 4;
        else t |= combine(d,n);
        for (unsigned j = 0; j < out; ++j)
            d[j] = id == X86_INS_CVTSS2SD && j < 3 ? 0 : t;
        return true;
    }

    /* Snapshot both inputs until all lanes have been computed. */
    Tag r[16] = {0};
    switch (id) {
    case X86_INS_XORPS: case X86_INS_XORPD: case X86_INS_PXOR:
    case X86_INS_PAND: case X86_INS_PANDN: case X86_INS_POR:
        if (d != b || id == X86_INS_PAND || id == X86_INS_POR)
            for (unsigned j = 0; j < 16; ++j) r[j] = d[j] | b[j];
        break;
    case X86_INS_PSHUFD:
        if (dst[2].type != X86_OP_IMM || dst[2].size != 1) return false;
        for (unsigned j = 0; j < 4; ++j) {
            unsigned from = ((uint8_t)dst[2].imm >> (2*j)) & 3;
            memcpy(r+4*j,b+4*from,4*sizeof(Tag));
        }
        break;
    case X86_INS_PUNPCKLDQ:
        for (unsigned j = 0; j < 2; ++j) {
            memcpy(r+8*j,d+4*j,4*sizeof(Tag));
            memcpy(r+8*j+4,b+4*j,4*sizeof(Tag));
        }
        break;
    case X86_INS_PMULUDQ:
        /* Each even dword pair produces a separate eight-byte product. */
        for (unsigned i = 0; i < 16; i += 8) {
            Tag t = 0;
            for (unsigned j = 0; j < 8; ++j) {
                if (j < 4) t |= d[i+j] | b[i+j];
                r[i+j] = t;
            }
        }
        break;
    case X86_INS_PSUBD: case X86_INS_PCMPGTD:
        if (d == b) break;
        for (unsigned i = 0; i < 16; i += 4) {
            Tag t = id == X86_INS_PCMPGTD ? combine(d+i,4) | combine(b+i,4) : 0;
            for (unsigned j = i; j < i + 4; ++j) {
                t |= d[j] | b[j];
                r[j] = t;
            }
        }
        break;
    default: return false;
    }
    memcpy(d,r,sizeof(r));
    return true;
}

static bool string_op(State *s, const cs_x86 *x) {
    unsigned code = x->opcode[0], n = x->operands[0].size;
    bool copy = code == 0xa4 || code == 0xa5;
    bool fill = code == 0xaa || code == 0xab;
    if (!n || n > 4 || (!s->nmem && x->prefix[0] != X86_PREFIX_REP)) return false;
    for (unsigned j = 0; j < s->nmem;) {
        Word v = {0};
        if (fill) memcpy(v.b, s->reg[AX], n*sizeof(Tag));
        else if (!load(&s->mem[j++], n, s->address ? combine(s->reg[SI], 4) : 0, &v)) return false;
        if (copy || fill) {
            if (j == s->nmem || !store(&s->mem[j++], n, v)) return false;
        } else memcpy(s->reg[AX], v.b, n*sizeof(Tag));
    }
    return true;
}

static Word shift(unsigned id, Word a, Word b, unsigned width, unsigned count) {
    Word r = {0};
    bool left = id == X86_INS_SHL || id == X86_INS_SAL || id == X86_INS_ROL || id == X86_INS_SHLD;
    int bits = (int)width * 8;
    for (int i = 0; i < bits; ++i) {
        int k = i + (left ? -(int)count : (int)count);
        if (id == X86_INS_ROL || id == X86_INS_ROR) k = (k % bits + bits) % bits;
        if (id == X86_INS_SAR && k >= bits) k = bits - 1;
        if (k >= 0 && k < bits) r.b[i/8] |= a.b[k/8];
        else if (id == X86_INS_SHLD || id == X86_INS_SHRD)
            r.b[i/8] |= b.b[(k < 0 ? k+bits : k-bits)/8];
    }
    return r;
}

/* Keep range facts only across simple instructions writing one explicit
 * register. Never infer index limits from an observed value alone. */
static void update_bounds(State *s, const cs_insn *ins) {
    const cs_x86 *x = &ins->detail->x86;
    const cs_x86_op *dst = x->operands, *src = dst + 1;
    int d = dst->type == X86_OP_REG ? slot(dst->reg) : -1;
    if (x->op_count != 2 || d < 0 || dst->size != 4) goto forget;
    uint32_t zero = 0;
    switch (ins->id) {
    case X86_INS_MOVZX:
        if (src->size == 1 || src->size == 2) zero = UINT32_MAX << (src->size * 8);
        break;
    case X86_INS_MOV:
        if (src->type == X86_OP_REG && src->size == 4 && slot(src->reg) >= 0)
            zero = s->zero_bits[slot(src->reg)];
        break;
    case X86_INS_AND:
        if (src->type == X86_OP_IMM) {
            uint32_t mask = src->imm;
            if (x->opcode[0] == 0x83 && (mask & 128)) mask |= 0xffffff00u;
            zero = s->zero_bits[d] | ~mask;
        }
        break;
    case X86_INS_SHR:
        if (src->type == X86_OP_IMM) zero = ~((~s->zero_bits[d]) >> (src->imm & 31));
        break;
    case X86_INS_SHL: case X86_INS_SAL: case X86_INS_OR: case X86_INS_MOVSX:
        break;
    default: goto forget;
    }
    s->zero_bits[d] = zero;
    return;
forget:
    memset(s->zero_bits,0,sizeof(s->zero_bits));
}

/* Only omit sign-extension labels if the sign is invariant over every
 * possible index of this untagged table. The low lane keeps its labels. */
static bool fixed_sign(State *s, const cs_x86 *x, const cs_x86_op *src) {
    if (x->addr_size != 4 || src->type != X86_OP_MEM || src->size != 1 || s->nmem != 1)
        return false;
    const x86_op_mem *m = &src->mem;
    if ((m->base && m->index) || !byte_index(s,m,&s->mem[0])) return false;
    int i = slot(m->base ? m->base : m->index);
    if (i < 0) return false;
    uint32_t limit = ~s->zero_bits[i];
    if (limit > 255 || (s->concrete[i] & s->zero_bits[i])) return false;
    return tf_stream_uniform_sign((uint32_t)m->disp,limit+1);
}

static bool propagate(State *s, const cs_insn *ins) {
    if (!ins || !ins->detail || s->nmem > 64) return false;
    const cs_x86 *x = &ins->detail->x86;
    const cs_x86_op *dst = x->operands, *src = dst+1;
    unsigned id = ins->id, n = dst->size;
    Word a = {0}, b = {0}, r = {0};
    if (id >= X86_INS_JAE && id <= X86_INS_JS) return true;
    if (id >= X86_INS_SETAE && id <= X86_INS_SETS && id != X86_INS_SETSSBSY) {
        r.b[0] = (id == X86_INS_SETB || id == X86_INS_SETAE) ? s->reg[CF][0] : s->flags;
        return write_op(s, dst, r);
    }
    if (x->opcode[0] >= 0xd8 && x->opcode[0] <= 0xdf)
        return x87_step(s,x,id);
    if (x->op_count >= 2 && (xmm(s,dst) || xmm(s,src)))
        return xmm_step(s,x,id);
    switch (id) {
    case X86_INS_NOP: case X86_INS_CLD: case X86_INS_STD: case X86_INS_JMP:
    case X86_INS_RET: case X86_INS_ENDBR32: case X86_INS_PAUSE: return true;
    case X86_INS_CLC: case X86_INS_STC: s->reg[CF][0] = 0; return true;
    case X86_INS_INT: case X86_INS_SYSENTER:
        memset(s->reg[AX], 0, sizeof(s->reg[AX]));
        return true;
    case X86_INS_CALL: return store(access_of(s, true), x->prefix[2] == 0x66 ? 2 : 4, r);
    case X86_INS_PUSH:
        return read_op(s, dst, &a) && store(access_of(s, true), n, a);
    case X86_INS_POP:
        return load(access_of(s, false), n, 0, &a) && write_op(s, dst, a);
    case X86_INS_LEAVE:
        if (!load(access_of(s, false), 4, 0, &a)) return false;
        memcpy(s->reg[SP], s->reg[BP], sizeof(a.b));
        memcpy(s->reg[BP], a.b, sizeof(a.b));
        return true;
    case X86_INS_MOVSD: if (x->opcode[0] != 0xa5) return false;
        /* fall through */
    case X86_INS_MOVSB: case X86_INS_MOVSW:
    case X86_INS_STOSB: case X86_INS_STOSW: case X86_INS_STOSD:
    case X86_INS_LODSB: case X86_INS_LODSW: case X86_INS_LODSD:
        return string_op(s, x);
    case X86_INS_CBW: s->reg[AX][1] = s->reg[AX][0]; return true;
    case X86_INS_CWDE: s->reg[AX][2] = s->reg[AX][3] = s->reg[AX][1]; return true;
    case X86_INS_CWD: case X86_INS_CDQ:
        n = id == X86_INS_CWD ? 2 : 4;
        for (unsigned j = 0; j < n; ++j) s->reg[DX][j] = s->reg[AX][n-1];
        return true;
    default: break;
    }
    if (!x->op_count || n > 4 || !n) return false;
    if (id == X86_INS_LEA)
        return src->type == X86_OP_MEM && write_op(s, dst, address(s, &src->mem));
    if (x->op_count > 1 && !read_op(s, src, &b)) return false;
    if (id == X86_INS_MOV || id == X86_INS_MOVZX || id == X86_INS_MOVSX) {
        if (id == X86_INS_MOVSX) {
            if (!src->size || src->size > n) return false;
            Tag sign = b.b[src->size-1];
            if (s->select && sign && fixed_sign(s,x,src)) sign = 0;
            for (unsigned j = src->size; j < n; ++j) b.b[j] = sign;
        }
        return write_op(s, dst, b);
    }
    if (!read_op(s, dst, &a)) return false;
    bool same = src->type == X86_OP_REG && dst->type == X86_OP_REG && dst->reg == src->reg;
    uint32_t imm = src->type == X86_OP_IMM ? (uint32_t)src->imm : 0;
    switch (id) {
    case X86_INS_XCHG:
        return write_op(s, src, a) && write_op(s, dst, b);
    case X86_INS_BSWAP:
        for (unsigned j = 0; j < n; ++j) r.b[j] = a.b[n-1-j];
        break;
    case X86_INS_NOT: return true;
    case X86_INS_CMP: case X86_INS_BT:
        if (s->select && id == X86_INS_CMP && n == 1 && x->op_count == 2) {
            const cs_x86_op *m = dst->type == X86_OP_MEM ? dst : src;
            const cs_x86_op *needle = m == dst ? src : dst;
            Tag tag = m == dst ? all(b) : all(a);
            if (tag && !(tag & (tag-1)) && !(m == dst ? all(a) : all(b)) &&
                needle->type == X86_OP_REG && needle->size == 1 &&
                m->type == X86_OP_MEM && m->mem.base == X86_REG_EAX &&
                !m->mem.index && !m->mem.disp && !combine(s->reg[AX],4) &&
                s->nmem == 1 && (s->known & (1u << AX)) && s->mem[0].addr == s->concrete[AX]) {
                match.pointer = s->mem[0].addr;
                match.tag = tag;
                match.stage = COMPARED;
            }
        }
        flags(s, same && id == X86_INS_CMP ? 0 : all(a) | all(b));
        return true;
    case X86_INS_TEST: case X86_INS_AND: case X86_INS_OR: case X86_INS_XOR:
        for (unsigned j = 0; j < n; ++j) {
            uint8_t mask = imm >> (8*j);
            if (id == X86_INS_XOR && same) continue;
            if (src->type == X86_OP_IMM && (id == X86_INS_OR ? mask == 255 : id != X86_INS_XOR && !mask))
                continue;
            if (id == X86_INS_AND || id == X86_INS_OR) {
                uint8_t fixed = id == X86_INS_AND ? 0 : 255;
                if ((!a.b[j] && byte_is(s,dst,j,fixed)) || (!b.b[j] && byte_is(s,src,j,fixed)))
                    continue;
            }
            r.b[j] = a.b[j] | b.b[j];
        }
        s->flags = all(r);
        s->reg[CF][0] = 0;
        if (id == X86_INS_TEST) return true;
        break;
    case X86_INS_SUB: case X86_INS_ADD: case X86_INS_SBB: case X86_INS_ADC:
    case X86_INS_INC: case X86_INS_DEC: case X86_INS_NEG: case X86_INS_XADD: {
        bool cancels = same && (id == X86_INS_SUB || id == X86_INS_SBB);
        Tag carry = id == X86_INS_ADC || id == X86_INS_SBB ? s->reg[CF][0] : 0;
        for (unsigned j = 0; j < n; ++j) {
            if (!cancels) carry |= a.b[j] | b.b[j];
            r.b[j] = carry;
            /* With no carry-in and one fixed zero low byte the addition
             * cannot carry the other low byte into a higher lane. */
            if (id == X86_INS_ADD && !j &&
                ((!a.b[0] && byte_is(s,dst,0,0)) || (!b.b[0] && byte_is(s,src,0,0))))
                carry = 0;
        }
        if (id == X86_INS_ADD) carry |= all(r);
        if (id == X86_INS_INC || id == X86_INS_DEC) s->flags = carry;
        else flags(s, carry);
        if (id == X86_INS_XADD && !write_op(s, src, a)) return false;
        break;
    }
    case X86_INS_BSF: case X86_INS_BSR:
        flags(s, all(b));
        for (unsigned j = 0; j < n; ++j) r.b[j] = all(b);
        break;
    case X86_INS_SHL: case X86_INS_SAL: case X86_INS_SHR: case X86_INS_SAR:
    case X86_INS_ROL: case X86_INS_ROR: case X86_INS_SHLD: case X86_INS_SHRD: {
        bool dbl = id == X86_INS_SHLD || id == X86_INS_SHRD;
        const cs_x86_op *count = src + dbl;
        bool cl = count->type == X86_OP_REG && count->reg == X86_REG_CL &&
                  (s->known & (1u << CX)) && !s->reg[CX][0];
        if (count->type == X86_OP_IMM || cl) {
            unsigned k = (cl ? s->concrete[CX] : (uint32_t)count->imm) & 31;
            if (!k) return true;
            if (dbl && k > n*8) return false;
            r = shift(id, a, b, n, k);
            flags(s, all(a)|all(b));
        } else {
            Word c = {0};
            if (!read_op(s, count, &c)) return false;
            Tag t = all(a) | all(b) | all(c);
            for (unsigned j = 0; j < n; ++j) r.b[j] = t;
            flags(s, t | s->flags);
        }
        break;
    }
    case X86_INS_IMUL: case X86_INS_MUL: case X86_INS_DIV: case X86_INS_IDIV: {
        if (x->op_count == 1) {
            bool div = id == X86_INS_DIV || id == X86_INS_IDIV;
            Tag t = all(a) | combine(s->reg[AX], n);
            if (div) t |= n == 1 ? s->reg[AX][1] : combine(s->reg[DX], n);
            if (n == 1) s->reg[AX][0] = s->reg[AX][1] = t;
            else for (unsigned j = 0; j < n; ++j) s->reg[AX][j] = s->reg[DX][j] = t;
            flags(s, t);
            return true;
        }
        bool zero = x->op_count == 3 && dst[2].type == X86_OP_IMM && !dst[2].imm;
        Tag t = 0;
        for (unsigned j = 0; j < n && !zero; ++j) {
            t |= b.b[j] | (x->op_count == 2 ? a.b[j] : 0);
            r.b[j] = t;
        }
        flags(s, t);
        break;
    }
    case X86_INS_CMPXCHG: {
        Tag t = all(a) | combine(s->reg[AX], n);
        flags(s, t);
        for (unsigned j = 0; j < n; ++j) {
            r.b[j] = a.b[j] | b.b[j] | t;
            s->reg[AX][j] |= a.b[j] | t;
        }
        if (dst->type == X86_OP_MEM && !access_of(s, true)) return true;
        break;
    }
    case X86_INS_CMOVA: case X86_INS_CMOVAE: case X86_INS_CMOVB: case X86_INS_CMOVBE:
    case X86_INS_CMOVE: case X86_INS_CMOVNE: case X86_INS_CMOVG: case X86_INS_CMOVGE:
    case X86_INS_CMOVL: case X86_INS_CMOVLE: case X86_INS_CMOVNO: case X86_INS_CMOVNP:
    case X86_INS_CMOVNS: case X86_INS_CMOVO: case X86_INS_CMOVP: case X86_INS_CMOVS:
        for (unsigned j = 0; j < n; ++j) r.b[j] = a.b[j] | b.b[j] | s->flags;
        break;
    default: return false;
    }
    return write_op(s, dst, r);
}

bool tf_stream_x86(State *s, const cs_insn *ins) {
    bool ok = propagate(s,ins);
    if (s->select) {
        if (ok) update_bounds(s,ins);
        else memset(s->zero_bits,0,sizeof(s->zero_bits));
    }
    return ok;
}
