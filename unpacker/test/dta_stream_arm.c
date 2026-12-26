/* Little-endian A32/Thumb byte provenance. Accesses are observed by QEMU.
 * Calls preserve the same register/memory state. Predication is resolved
 * before dispatch. Branch conditions never implicitly taint assignments. */
#include "dta_stream_internal.h"

typedef struct { Tag b[4]; } Word;

static int slot(int r) {
    if (r >= ARM_REG_R0 && r <= ARM_REG_R12) return r - ARM_REG_R0;
    if (r == ARM_REG_SP) return 13;
    if (r == ARM_REG_LR) return 14;
    if (r == ARM_REG_PC) return 15;
    return -1;
}

static Word word(const State *s, int r) {
    Word v = {0};
    int i = slot(r);
    if (i >= 0 && i < 15) memcpy(v.b, s->reg[i], sizeof(v.b));
    return v;
}

static bool put(State *s, int r, Word v) {
    int i = slot(r);
    if (i < 0) return false;
    if (i != 15) memcpy(s->reg[i], v.b, sizeof(v.b));
    return true;
}

static Tag all(Word v) { return v.b[0] | v.b[1] | v.b[2] | v.b[3]; }
static Word repeat(Tag x) { return (Word){{x,x,x,x}}; }

/* An immediate replaces the entire destination. Qn aliases D(2n) and
 * D(2n+1). Register sources and partial-lane moves need other semantics. */
static bool vector_constant(State *s, const cs_arm *a) {
    const cs_arm_op *o = a->operands;
    if (s->nmem || a->op_count != 2 || o[0].type != ARM_OP_REG ||
        o[0].vector_index >= 0 || o[0].neon_lane >= 0) return false;
    bool i32 = a->vector_data == ARM_VECTORDATA_I32 && o[1].type == ARM_OP_IMM;
    bool f64 = a->vector_data == ARM_VECTORDATA_F64 && o[1].type == ARM_OP_FP;
    int r = o[0].reg;
    if ((i32 || f64) && r >= ARM_REG_D0 && r <= ARM_REG_D31) {
        memset(s->vector[r - ARM_REG_D0], 0, sizeof(s->vector[0]));
        return true;
    }
    if (i32 && r >= ARM_REG_Q0 && r <= ARM_REG_Q15) {
        int d = 2 * (r - ARM_REG_Q0);
        memset(s->vector[d], 0, sizeof(s->vector[0]));
        memset(s->vector[d+1], 0, sizeof(s->vector[0]));
        return true;
    }
    return false;
}

/* S(2n), S(2n+1) are the low and high halves of Dn. Select only a
 * complete scalar here. VMOV.32 is the one partial-lane case below. */
static Tag *scalar(State *s, const cs_arm_op *o, unsigned bytes) {
    if (o->type != ARM_OP_REG || o->vector_index >= 0 || o->neon_lane >= 0) return NULL;
    int r = o->reg;
    if (bytes == 4 && r >= ARM_REG_S0 && r <= ARM_REG_S31) {
        unsigned i = r - ARM_REG_S0;
        return s->vector[i/2] + 4*(i%2);
    }
    if (bytes == 8 && r >= ARM_REG_D0 && r <= ARM_REG_D31)
        return s->vector[r - ARM_REG_D0];
    return NULL;
}

static Tag *move_word(State *s, const cs_arm_op *o, int bits) {
    if (o->type != ARM_OP_REG || o->neon_lane >= 0) return NULL;
    if (bits == 32 && o->reg >= ARM_REG_D0 && o->reg <= ARM_REG_D31 &&
        (o->vector_index == 0 || o->vector_index == 1))
        return s->vector[o->reg - ARM_REG_D0] + 4*o->vector_index;
    if (o->vector_index >= 0) return NULL;
    int r = slot(o->reg);
    return (unsigned)r < 15 ? s->reg[r] : scalar(s, o, 4);
}

static bool vector_move(State *s, const cs_arm *a) {
    const cs_arm_op *o = a->operands;
    if (s->nmem) return false;
    if (a->op_count == 2) {
        if (o[1].type != ARM_OP_REG) return vector_constant(s, a);
        Tag *dst = scalar(s, o, 8), *src = scalar(s, o+1, 8);
        if (dst && src) {
            memmove(dst, src, 8*sizeof(Tag));
            return true;
        }
        dst = move_word(s, o, a->vector_size);
        src = move_word(s, o+1, a->vector_size);
        if (!dst || !src) return false;
        memmove(dst, src, 4*sizeof(Tag));
        return true;
    }
    if (a->op_count != 3) return false;
    bool to_pair = o[0].type == ARM_OP_REG && slot(o[0].reg) >= 0;
    Tag *d = scalar(s, o+(to_pair ? 2 : 0), 8);
    const cs_arm_op *pair = o+(to_pair ? 0 : 1);
    if (!d || pair[0].type != ARM_OP_REG || pair[1].type != ARM_OP_REG) return false;
    int lo = slot(pair[0].reg), hi = slot(pair[1].reg);
    if ((unsigned)lo >= 15 || (unsigned)hi >= 15 || (to_pair && lo == hi)) return false;
    if (to_pair) {
        memcpy(s->reg[lo], d, 4*sizeof(Tag));
        memcpy(s->reg[hi], d+4, 4*sizeof(Tag));
    } else {
        memcpy(d, s->reg[lo], 4*sizeof(Tag));
        memcpy(d+4, s->reg[hi], 4*sizeof(Tag));
    }
    return true;
}

/* A Q register is two adjacent D registers. Use the actual D subarrays
 * rather than walking off the end of the first one. */
static int vector_base(const cs_arm_op *o, bool quad) {
    if (o->type != ARM_OP_REG || o->vector_index >= 0 || o->neon_lane >= 0) return -1;
    int r = o->reg;
    if (quad && r >= ARM_REG_Q0 && r <= ARM_REG_Q15) return 2*(r-ARM_REG_Q0);
    if (!quad && r >= ARM_REG_D0 && r <= ARM_REG_D31) return r-ARM_REG_D0;
    return -1;
}

/* Snapshot the result before committing either register. VMOVL and VMOVN
 * may legally overlap their source. Each widened lane has a known zero
 * upper half; narrowing discards that half regardless of its labels. */
static bool repack(State *s, const cs_arm *a, unsigned id) {
    const cs_arm_op *o = a->operands;
    if (s->nmem || a->op_count != 2) return false;
    if (id == ARM_INS_VUZP) {
        bool quad = vector_base(o,true) >= 0;
        int regs[] = {vector_base(o,quad),vector_base(o+1,quad)};
        unsigned bits = a->vector_size;
        if (regs[0] < 0 || regs[1] < 0 || regs[0] == regs[1] ||
            (bits != 8 && bits != 16 && !(quad && bits == 32))) return false;
        /* Deinterleave the concatenated input: even elements go to the
         * first destination, odd elements to the second. */
        unsigned width = bits / 8, size = quad ? 16 : 8;
        Tag out[2][16];
        for (unsigned i = 0; i < 2*size; ++i) {
            unsigned lane = i / width, offset = (lane/2)*width + i%width;
            out[lane%2][offset] = s->vector[regs[i/size] + (i%size)/8][i%8];
        }
        for (unsigned r = 0; r < 2; ++r)
            for (unsigned i = 0; i < size; ++i)
                s->vector[regs[r] + i/8][i%8] = out[r][i];
        return true;
    }
    bool widen = id == ARM_INS_VMOVL;
    int dst = vector_base(o,widen), src = vector_base(o+1,!widen);
    if (dst < 0 || src < 0) return false;
    unsigned width;
    switch (a->vector_data) {
    case ARM_VECTORDATA_U8:  width = widen ? 1 : 0; break;
    case ARM_VECTORDATA_U16: width = widen ? 2 : 0; break;
    case ARM_VECTORDATA_U32: width = widen ? 4 : 0; break;
    case ARM_VECTORDATA_I16: width = widen ? 0 : 1; break;
    case ARM_VECTORDATA_I32: width = widen ? 0 : 2; break;
    case ARM_VECTORDATA_I64: width = widen ? 0 : 4; break;
    default: return false;
    }
    if (!width) return false;
    Tag out[16] = {0};
    for (unsigned i = 0; i < 8; ++i) {
        unsigned pos = 2*(i/width)*width + i%width;
        if (widen) out[pos] = s->vector[src][i];
        else out[i] = s->vector[src + pos/8][pos%8];
    }
    memcpy(s->vector[dst],out,8*sizeof(Tag));
    if (widen) memcpy(s->vector[dst+1],out+8,8*sizeof(Tag));
    return true;
}

static bool neon(State *s, const cs_arm *a, unsigned id) {
    const cs_arm_op *o = a->operands;
    if (s->nmem || !a->op_count) return false;
    bool quad = vector_base(o,true) >= 0;
    int dst = vector_base(o,quad);
    if (dst < 0) return false;
    int count = quad ? 2 : 1;
    if (id == ARM_INS_VDUP) {
        int width = a->vector_size;
        if (a->op_count != 2 || o[1].type != ARM_OP_REG || o[1].neon_lane >= 0 ||
            (width != 8 && width != 16 && width != 32)) return false;
        Word x = {0};
        int r = o[1].reg, lane = o[1].vector_index;
        if (lane < 0 && (unsigned)slot(r) < 15) x = word(s,r);
        else if (r >= ARM_REG_D0 && r <= ARM_REG_D31 && (unsigned)lane < 64u/width)
            memcpy(x.b,s->vector[r-ARM_REG_D0] + lane*(width/8),width/8*sizeof(Tag));
        else return false;
        for (int k = 0; k < count; ++k)
            for (int j = 0; j < 8; ++j) s->vector[dst+k][j] = x.b[j % (width/8)];
        return true;
    }
    if (a->op_count != 3) return false;
    int left = vector_base(o+1,quad), right = vector_base(o+2,quad);
    if (left < 0 || right < 0) return false;
    if (id == ARM_INS_VCGT || id == ARM_INS_VBIT) {
        if (a->vector_size || a->vector_data != (id == ARM_INS_VCGT ?
                ARM_VECTORDATA_U32 : ARM_VECTORDATA_INVALID)) return false;
        for (int k = 0; k < count; ++k) {
            Tag *d = s->vector[dst+k], *x = s->vector[left+k], *y = s->vector[right+k];
            if (id == ARM_INS_VBIT) {
                /* Masked bit insertion also reads the old destination. */
                for (int j = 0; j < 8; ++j) d[j] |= x[j] | y[j];
            } else {
                /* Gather a full u32 lane before writing an aliased result. */
                for (int j = 0; j < 8; j += 4) {
                    Tag t = 0;
                    for (int i = j; i < j+4; ++i) t |= x[i] | y[i];
                    for (int i = j; i < j+4; ++i) d[i] = t;
                }
            }
        }
        return true;
    }
    if (id != ARM_INS_VORR && a->vector_data != ARM_VECTORDATA_I32) return false;
    for (int k = 0; k < count; ++k) {
        Tag carry_in = 0;
        for (int j = 0; j < 8; ++j) {
            /* A low product byte cannot depend on a higher byte, nor can
             * a carry cross the boundary of an independent i32 lane. */
            if (id == ARM_INS_VORR || j%4 == 0) carry_in = 0;
            carry_in |= s->vector[left+k][j] | s->vector[right+k][j];
            s->vector[dst+k][j] = carry_in;
        }
    }
    return true;
}

/* Scalar floating arithmetic and conversions mix mantissa, sign and exponent.
 * Conservatively join all bytes of each participating scalar. The VFP
 * comparison reaches integer conditions only through VMRS. */
static bool vfp(State *s, const cs_arm *a, unsigned id) {
    const cs_arm_op *o = a->operands;
    if (s->nmem) return false;
    if (id == ARM_INS_VMRS) {
        if (a->op_count != 2 || o[0].type != ARM_OP_REG || o[1].type != ARM_OP_REG ||
            o[0].reg != ARM_REG_APSR_NZCV || o[1].reg != ARM_REG_FPSCR) return false;
        s->flags = s->fpscr_nzcv;
        return true;
    }
    bool compare = id == ARM_INS_VCMP;
    if (id == ARM_INS_VNEG) {
        if (a->op_count != 2 || a->vector_data != ARM_VECTORDATA_F64) return false;
        Tag *dst = scalar(s,o,8), *src = scalar(s,o+1,8);
        if (!dst || !src) return false;
        /* VNEG toggles the sign bit without mixing bytes. */
        memmove(dst,src,8*sizeof(Tag));
        return true;
    }
    unsigned input = 8, output = 8;
    if (id == ARM_INS_VCVT) {
        if (a->op_count != 2) return false;
        switch (a->vector_data) {
        case ARM_VECTORDATA_F64U32: case ARM_VECTORDATA_F64S32:
        case ARM_VECTORDATA_F64F32: input = 4; break;
        case ARM_VECTORDATA_U32F64: case ARM_VECTORDATA_S32F64:
        case ARM_VECTORDATA_F32F64: output = 4; break;
        case ARM_VECTORDATA_F32U32: case ARM_VECTORDATA_F32S32:
        case ARM_VECTORDATA_U32F32: case ARM_VECTORDATA_S32F32: input = output = 4; break;
        default: return false;
        }
    } else {
        if (a->op_count != (compare ? 2 : 3)) return false;
        if (a->vector_data == ARM_VECTORDATA_F32) input = output = 4;
        else if (a->vector_data != ARM_VECTORDATA_F64) return false;
    }
    Tag tags = 0;
    for (unsigned i = compare ? 0 : 1; i < a->op_count; ++i) {
        if (compare && i == 1 && o[i].type == ARM_OP_IMM && !o[i].imm) continue;
        Tag *src = scalar(s,o+i,input);
        if (!src) return false;
        for (unsigned j = 0; j < input; ++j) tags |= src[j];
    }
    if (compare) s->fpscr_nzcv = tags;
    else {
        Tag *dst = scalar(s,o,output);
        if (!dst) return false;
        /* Widening a binary32 significand to binary64 appends 29 zero
         * bits. Three full bytes are independent of the input. */
        bool widen = id == ARM_INS_VCVT && a->vector_data == ARM_VECTORDATA_F64F32;
        for (unsigned j = 0; j < output; ++j)
            dst[j] = widen && j < 3 ? 0 : tags;
    }
    return true;
}

/* An unknown register shift can select any source byte. Immediate shifts
 * route each output bit to its source, then coalesce within byte lanes. */
static Word shift(const State *s, Word v, unsigned kind, unsigned n) {
    if (kind == ARM_SFT_INVALID) return v;
    if (kind >= ARM_SFT_ASR_REG) return repeat(all(v) | word(s, n).b[0]);
    Word out = {0};
    for (unsigned j = 0; j < 32; ++j) {
        unsigned k;
        switch (kind) {
        case ARM_SFT_LSL: k = j - n; break;
        case ARM_SFT_LSR: k = j + n; break;
        case ARM_SFT_ASR: k = j + n < 32 ? j + n : 31; break;
        case ARM_SFT_ROR: k = (j + n) & 31; break;
        case ARM_SFT_RRX:
            k = j + 1;
            if (j == 31) out.b[3] |= s->flags;
            break;
        default: return repeat(all(v));
        }
        if (k < 32) out.b[j / 8] |= v.b[k / 8];
    }
    return out;
}

static Word operand(const State *s, const cs_arm_op *o) {
    if (o->type != ARM_OP_REG) return (Word){0};
    return shift(s, word(s,o->reg), o->shift.type, o->shift.value);
}

static Word carry(Word a, Word b, Tag in) {
    for (unsigned i = 0; i < 4; ++i) {
        in |= a.b[i] | b.b[i];
        a.b[i] = in;
    }
    return a;
}

/* Each unlabelled operand byte has a concrete upper bound. Unknown or
 * labelled lanes stay unconstrained, including unsupported shifters. */
static uint32_t upper(const State *s, const cs_arm_op *o, Word tags) {
    if (o->type == ARM_OP_IMM) return (uint32_t)o->imm;
    int i = o->type == ARM_OP_REG ? slot(o->reg) : -1;
    if (i < 0 || i >= 15) return UINT32_MAX;
    uint32_t v = (s->known & (1u << i)) ? s->concrete[i] : UINT32_MAX;
    if (o->shift.type == ARM_SFT_LSL && o->shift.value < 32)
        v <<= o->shift.value;
    else if (o->shift.type != ARM_SFT_INVALID) return UINT32_MAX;
    for (unsigned j = 0; j < 4; ++j)
        if (tags.b[j]) v |= 255u << (8*j);
    return v;
}

/* Once a byte cannot overflow, lower labels stop there. This includes
 * packing one byte below an LSL #8 without assuming concrete tagged bits. */
static Word add(Word x, Word y, uint32_t u, uint32_t v) {
    unsigned possible = 0;
    Tag in = 0;
    for (unsigned j = 0; j < 4; ++j, u >>= 8, v >>= 8) {
        x.b[j] |= y.b[j] | in;
        possible = (possible + (u & 255) + (v & 255)) >> 8;
        in = possible ? x.b[j] : 0;
    }
    return x;
}

/* Accept a register-offset read only, with no implicit pointer update.
 * For wide loads the index is in elements. A32 also uses an unscaled
 * byte offset for LDRH. Do not treat an arbitrary pointer as a selector. */
static bool table_read(const cs_arm *a, unsigned id) {
    if (a->op_count != 2 || a->writeback) return false;
    const cs_arm_op *m = &a->operands[1];
    if (m->type != ARM_OP_MEM || m->subtracted || m->mem.disp ||
        m->mem.scale != 1 || (unsigned)slot(m->mem.base) >= 15 ||
        (unsigned)slot(m->mem.index) >= 15 || m->mem.base == m->mem.index)
        return false;
    unsigned kind = m->shift.type, n = m->shift.value;
    if (m->mem.lshift && (kind != ARM_SFT_LSL || m->mem.lshift != (int)n))
        return false;
    if (id == ARM_INS_LDR)
        return kind == ARM_SFT_LSL && n == 2;
    if (id == ARM_INS_LDRH || id == ARM_INS_LDRSH)
        return !kind || (kind == ARM_SFT_LSL && n == 1);
    if (id != ARM_INS_LDRB && id != ARM_INS_LDRSB) return false;
    return !kind || ((kind == ARM_SFT_LSL || kind == ARM_SFT_LSR) && n && n <= 7);
}

/* Use the pre-instruction registers even when the destination aliases
 * the index. Reject wrapped addresses and require the observed read. */
static Tag table_tag(const State *s, const cs_arm *a, Word idx, unsigned width, uint32_t start) {
    const cs_arm_op *m = &a->operands[1];
    int bi = slot(m->mem.base), ii = slot(m->mem.index);
    if (!(s->known & (1u << bi)) || !(s->known & (1u << ii))) return 0;
    uint64_t offset = s->concrete[ii];
    if (width > 1 && offset > 255) return 0;
    if (m->shift.type == ARM_SFT_LSL) offset <<= m->shift.value;
    if (m->shift.type == ARM_SFT_LSR) offset >>= m->shift.value;
    /* A byte lookup must stay within the first 256 bytes after shifting.
     * A shift of at most seven bits cannot discard an entire source byte. */
    if (width == 1 && offset > 255) return 0;
    return s->concrete[bi] + offset == start ? all(idx) : 0;
}

/* One single-threaded stream. Follow just a byte comparison selecting the
 * unchanged return pointer or null. Abort at every unexpected instruction. */
static struct {
    unsigned stage;
    int reg;
    uint32_t pointer;
    Tag source;
} match;

static void pointer_step(State *s, const cs_insn *ins, bool taken) {
    const cs_arm *a = &ins->detail->arm;
    const cs_arm_op *o = a->operands;
    unsigned n = a->op_count, phase = match.stage;
    match.stage = 0;
    if (phase == 1 && taken && ins->id == ARM_INS_CMP && n == 2 &&
        o[0].type == ARM_OP_REG && o[0].reg == match.reg && !o[0].shift.type &&
        o[1].type == ARM_OP_REG && !o[1].shift.type) {
        Word key = word(s,o[1].reg);
        if (key.b[0] && !(key.b[1] | key.b[2] | key.b[3])) {
            match.source = key.b[0];
            match.stage = 2;
        }
    } else if (phase == 2 && !taken && a->cc == ARM_CC_NE && ins->id == ARM_INS_MOV &&
               n == 2 && o[0].type == ARM_OP_REG && o[0].reg == ARM_REG_R0 &&
               o[1].type == ARM_OP_IMM && !o[1].imm) {
        match.stage = 3;
    } else if (phase == 3 && taken && ins->id == ARM_INS_ADD && n == 3 &&
               o[0].type == ARM_OP_REG && o[0].reg == ARM_REG_SP &&
               o[1].type == ARM_OP_REG && o[1].reg == ARM_REG_SP &&
               o[2].type == ARM_OP_IMM) {
        match.stage = 4;
    } else if ((phase == 3 || phase == 4) && taken && n == 1 &&
               o[0].type == ARM_OP_REG &&
               ((ins->id == ARM_INS_POP && o[0].reg == ARM_REG_PC) ||
                (ins->id == ARM_INS_BX && o[0].reg == ARM_REG_LR)) &&
               tf_stream_sample(0) && s->concrete[0] == match.pointer) {
        put(s,ARM_REG_R0,repeat(match.source));
    }
}

void tf_stream_arm_prepare(State *s, const cs_insn *ins, bool taken) {
    if (!ins || !ins->detail) { match.stage = 0; return; }
    const cs_arm *a = &ins->detail->arm;
    const cs_arm_op *o = a->operands;
    unsigned n = a->op_count, id = ins->id;
    if (match.stage) pointer_step(s,ins,taken);
    if (!taken) return;
    if (s->select && table_read(a,id) &&
        !all(word(s,o[1].mem.base)) && all(word(s,o[1].mem.index))) {
        tf_stream_sample(slot(o[1].mem.index));
        tf_stream_sample(slot(o[1].mem.base));
    }
    if (n < 2 || (id != ARM_INS_ADD && id != ARM_INS_ADDW &&
                  id != ARM_INS_AND && id != ARM_INS_UXTAB)) return;
    if (id == ARM_INS_AND && o[n-1].type == ARM_OP_IMM) return;
    if (!(all(operand(s,&o[n-2])) | all(operand(s,&o[n-1])))) return;
    for (unsigned j = n-2; j < n; ++j) {
        int i = o[j].type == ARM_OP_REG ? slot(o[j].reg) : -1;
        if (i >= 0 && i < 15 && !(s->known & (1u << i))) tf_stream_sample(i);
    }
}

/* QEMU may split or coalesce doublewords. Verify the complete ordered
 * range before changing register or memory labels. */
static bool transfer(State *s, const cs_arm *a, unsigned id, bool store,
                     unsigned width, bool sign, unsigned first, unsigned count,
                     int base, int index, int post) {
    bool exclusive = id == ARM_INS_STREX || id == ARM_INS_STREXB || id == ARM_INS_STREXH;
    unsigned required = count * width;
    if (!count || first + count > a->op_count) return false;
    uint32_t start = 0;
    unsigned received = 0;
    for (unsigned j = 0; j < s->nmem; ++j) {
        Access m = s->mem[j];
        if (exclusive && !m.store) continue;
        if (!received) start = m.addr;
        if (store != m.store || m.addr != start + received ||
            !m.size || m.size > required - received) return false;
        received += m.size;
    }
    if (exclusive && !received) return put(s, a->operands[0].reg, (Word){0});
    if (received != required || start > UINT32_MAX - (required-1)) return false;
    Tag *regs[32];
    if (count > 32) return false;
    bool lane = (id == ARM_INS_VLD1 || id == ARM_INS_VST1) && width < 8;
    for (unsigned i = 0; i < count; ++i) {
        const cs_arm_op *o = &a->operands[first+i];
        if (o->type != ARM_OP_REG) return false;
        int r = o->reg;
        if (lane) {
            if (count != 1 || r < ARM_REG_D0 || r > ARM_REG_D31 ||
                o->vector_index >= 0 || (unsigned)o->neon_lane >= 8 / width) return false;
            regs[i] = s->vector[r-ARM_REG_D0] + o->neon_lane*width;
        } else if (width == 8 || id == ARM_INS_VLDR || id == ARM_INS_VSTR ||
                   id == ARM_INS_VSTMIA || id == ARM_INS_VSTMDB ||
                   id == ARM_INS_VLDMIA || id == ARM_INS_VLDMDB) {
            regs[i] = scalar(s,o,width);
            if (!regs[i]) return false;
        } else {
            if (slot(r) < 0) return false;
            regs[i] = s->reg[slot(r)];
        }
    }
    Word b = word(s,base), idx = word(s,index);
    Tag addr = s->address ? all(b) | all(idx) : 0;
    if (s->select && !store && !all(b) && all(idx) && table_read(a,id))
        addr |= table_tag(s,a,idx,width,start);
    for (unsigned i = 0; i < count; ++i) {
        Tag *r = regs[i];
        for (unsigned j = 0; j < width; ++j) {
            uint32_t p = start + i * width + j;
            if (store) tf_stream_store(p,r[j]);
            else r[j] = tf_stream_load(p) | addr;
        }
        /* A lane load preserves every byte outside the selected element. */
        if (!store && !lane) {
            for (unsigned j = width; j < 4; ++j) r[j] = sign ? r[width-1] : 0;
            if (r == s->reg[15]) memset(r,0,sizeof(Word));
        }
    }
    if (s->select && id == ARM_INS_LDRB && a->op_count == 2 && !a->writeback &&
        base == ARM_REG_R0 && !index && !a->operands[1].mem.disp &&
        a->operands[0].reg != ARM_REG_R0 && !all(b) && !regs[0][0] && start) {
        match.stage = 1;
        match.reg = a->operands[0].reg;
        match.pointer = start;
    }
    if (exclusive) return put(s, a->operands[0].reg, (Word){0});
    /* For [Rn], Rm on VLD1/VST1, Capstone 5 exposes the final
     * register separately but can leave the writeback flag clear. */
    if (a->writeback || (post && (id == ARM_INS_VLD1 || id == ARM_INS_VST1)))
        return put(s,base,carry(b,post ? word(s,post) : idx,0));
    return true;
}

static bool memop(State *s, const cs_arm *a, unsigned id, bool store,
                  unsigned width, bool sign) {
    const cs_arm_op *o = a->operands;
    unsigned i = 0;
    while (i < a->op_count && o[i].type == ARM_OP_REG) ++i;
    unsigned first = id == ARM_INS_STREX || id == ARM_INS_STREXB || id == ARM_INS_STREXH;
    if (i <= first || i >= a->op_count || o[i].type != ARM_OP_MEM) return false;
    int post = i+1 < a->op_count && o[i+1].type == ARM_OP_REG ? o[i+1].reg : 0;
    if ((id == ARM_INS_VLD1 || id == ARM_INS_VST1) && o[0].neon_lane >= 0) {
        unsigned bits = a->vector_size;
        if (i != 1 || (bits != 8 && bits != 16 && bits != 32) ||
            (unsigned)slot(o[i].mem.base) >= 15 || o[i].mem.index ||
            (a->op_count != 2 && !(a->op_count == 3 && (unsigned)slot(post) < 15)))
            return false;
        width = bits / 8;
    }
    return transfer(s,a,id,store,width,sign,first,i-first,o[i].mem.base,o[i].mem.index,post);
}

/* VLDM/VSTM transfer a consecutive, homogeneous list in increasing register
 * order for both addressing modes. QEMU supplies the effective byte range. */
static bool vfp_list(State *s, const cs_arm *a, unsigned id) {
    const cs_arm_op *o = a->operands;
    if (a->op_count < 2 || o[0].type != ARM_OP_REG || (unsigned)slot(o[0].reg) >= 15)
        return false;
    unsigned width = scalar(s,o+1,4) ? 4 : 8, count = a->op_count-1;
    if (count > 128 / width) return false;
    for (unsigned i = 1; i <= count; ++i)
        if (!scalar(s,o+i,width) || o[i].reg != o[1].reg + (int)i-1) return false;
    return transfer(s,a,id,id==ARM_INS_VSTMIA || id==ARM_INS_VSTMDB,
                    width,false,1,count,o[0].reg,0,0);
}

static bool bits(State *s, unsigned id, const cs_arm *a) {
    const cs_arm_op *o = a->operands;
    unsigned k = id == ARM_INS_BFC ? 1 : 2;
    if (a->op_count != k+2) return false;
    unsigned pos = o[k].imm, len = o[k+1].imm;
    if (!len || pos >= 32 || len > 32-pos) return false;
    Word old = word(s,o[0].reg), src = operand(s,&o[1]), out = {0};
    for (unsigned j = 0; j < 32; ++j) {
        Tag x = 0;
        if (id == ARM_INS_BFC || id == ARM_INS_BFI)
            x = j < pos || j >= pos+len ? old.b[j/8] : src.b[(j-pos)/8];
        else if (j < len || id == ARM_INS_SBFX)
            x = src.b[(pos + (j < len ? j : len-1))/8];
        out.b[j/8] |= x;
    }
    return put(s,o[0].reg,out);
}

/* Sample only a register shift count, before the destination is written. */
unsigned tf_stream_count_register(const cs_insn *ins) {
    if (!ins || !ins->detail ||
        (ins->id != ARM_INS_LSL && ins->id != ARM_INS_LSR &&
         ins->id != ARM_INS_ASR && ins->id != ARM_INS_ROR)) return 16;
    const cs_arm *a = &ins->detail->arm;
    if (a->op_count < 2) return 16;
    const cs_arm_op *last = &a->operands[a->op_count-1];
    int i = last->type == ARM_OP_REG && last->shift.type == ARM_SFT_INVALID ?
            slot(last->reg) : -1;
    return i >= 0 && i < 15 ? (unsigned)i : 16;
}

bool tf_stream_arm(State *s, const cs_insn *ins) {
    if (!ins || !ins->detail) return false;
    const cs_arm *a = &ins->detail->arm;
    const cs_arm_op *o = a->operands;
    unsigned n = a->op_count, id = ins->id;
    switch (id) {
    case ARM_INS_IT: case ARM_INS_HINT: case ARM_INS_NOP: case ARM_INS_PLD:
    case ARM_INS_B: case ARM_INS_BX: case ARM_INS_CBZ: case ARM_INS_CBNZ:
    case ARM_INS_TBB: case ARM_INS_TBH: case ARM_INS_DMB: case ARM_INS_ISB:
    case ARM_INS_DSB: case ARM_INS_CLREX: return true;
    case ARM_INS_BL: case ARM_INS_BLX: return put(s,ARM_REG_LR,(Word){0});
    case ARM_INS_SVC: return put(s,ARM_REG_R0,(Word){0});
    case ARM_INS_MRC: return n >= 3 && put(s,o[2].reg,(Word){0});
    case ARM_INS_PUSH: case ARM_INS_POP: case ARM_INS_VPUSH: case ARM_INS_VPOP:
        return transfer(s,a,id,id==ARM_INS_PUSH || id==ARM_INS_VPUSH,
            id==ARM_INS_VPUSH || id==ARM_INS_VPOP ? 8 : 4,false,0,n,ARM_REG_SP,0,0);
    case ARM_INS_LDM: case ARM_INS_LDMDB: case ARM_INS_LDMDA: case ARM_INS_LDMIB:
        return n && transfer(s,a,id,false,4,false,1,n-1,o[0].reg,0,0);
    case ARM_INS_STM: case ARM_INS_STMDB: case ARM_INS_STMDA: case ARM_INS_STMIB:
        return n && transfer(s,a,id,true,4,false,1,n-1,o[0].reg,0,0);
    case ARM_INS_LDR: case ARM_INS_LDRD: case ARM_INS_LDREX: return memop(s,a,id,false,4,false);
    case ARM_INS_LDREXB: case ARM_INS_LDRB: case ARM_INS_LDRSB: return memop(s,a,id,false,1,id==ARM_INS_LDRSB);
    case ARM_INS_LDREXH: case ARM_INS_LDRH: case ARM_INS_LDRSH: return memop(s,a,id,false,2,id==ARM_INS_LDRSH);
    case ARM_INS_STR: case ARM_INS_STRD: case ARM_INS_STREX: return memop(s,a,id,true,4,false);
    case ARM_INS_STREXB: case ARM_INS_STRB: return memop(s,a,id,true,1,false);
    case ARM_INS_STREXH: case ARM_INS_STRH: return memop(s,a,id,true,2,false);
    case ARM_INS_VLDR: case ARM_INS_VSTR:
        return n == 2 && memop(s,a,id,id == ARM_INS_VSTR,scalar(s,o,4) ? 4 : 8,false);
    case ARM_INS_VLD1: return memop(s,a,id,false,8,false);
    case ARM_INS_VST1: return memop(s,a,id,true,8,false);
    case ARM_INS_VSTMIA: case ARM_INS_VSTMDB: case ARM_INS_VLDMIA: case ARM_INS_VLDMDB:
        return vfp_list(s,a,id);
    case ARM_INS_VMOVL: case ARM_INS_VMOVN: case ARM_INS_VUZP: return repack(s,a,id);
    case ARM_INS_VMOV:
#if CS_API_MAJOR >= 5
    case ARM_INS_FCONSTD: case ARM_INS_FMDHR: case ARM_INS_FMDLR:
#endif
        return vector_move(s,a);
    case ARM_INS_VCGT: case ARM_INS_VBIT:
    case ARM_INS_VDUP: case ARM_INS_VORR: return neon(s,a,id);
    case ARM_INS_VMUL:
        if (a->vector_data == ARM_VECTORDATA_I32) return neon(s,a,id);
        return vfp(s,a,id);
    case ARM_INS_VADD: case ARM_INS_VSUB: case ARM_INS_VDIV: case ARM_INS_VCVT:
    case ARM_INS_VNEG: case ARM_INS_VCMP: case ARM_INS_VMRS: return vfp(s,a,id);
#if CS_API_MAJOR >= 5
    case ARM_INS_FMSTAT: return vfp(s,a,ARM_INS_VMRS);
#endif
    case ARM_INS_CMP: case ARM_INS_CMN: case ARM_INS_TEQ: case ARM_INS_TST:
        if (n != 2) return false;
        s->flags = all(operand(s,o)) | all(operand(s,o+1));
        return true;
    case ARM_INS_BFC: case ARM_INS_BFI: case ARM_INS_UBFX: case ARM_INS_SBFX:
        return bits(s,id,a);
    default: break;
    }
    if (n < 2 || o[0].type != ARM_OP_REG || slot(o[0].reg) < 0 || s->nmem)
        return false;
    int dst = o[0].reg;
    Word x = operand(s,&o[n-2]), y = operand(s,&o[n-1]), r = {0};
    bool imm = o[n-1].type == ARM_OP_IMM;
    bool same = o[n-2].type == ARM_OP_REG && o[n-1].type == ARM_OP_REG &&
        o[n-2].reg == o[n-1].reg && !o[n-2].shift.type && !o[n-1].shift.type;
    switch (id) {
    case ARM_INS_MOV: case ARM_INS_MVN: case ARM_INS_MOVW: case ARM_INS_ADR:
#if CS_API_MAJOR >= 5
    case ARM_INS_MOVS:
#endif
        r = y;
        break;
    case ARM_INS_MOVT:
        r.b[0] = x.b[0]; r.b[1] = x.b[1];
        break;
    case ARM_INS_UXTB: case ARM_INS_SXTB: case ARM_INS_UXTH: case ARM_INS_SXTH: {
        unsigned len = id==ARM_INS_UXTB || id==ARM_INS_SXTB ? 1 : 2;
        bool sign = id==ARM_INS_SXTB || id==ARM_INS_SXTH;
        for (unsigned j = 0; j < 4; ++j) r.b[j] = j < len ? y.b[j] : sign ? y.b[len-1] : 0;
        break;
    }
    case ARM_INS_REV: case ARM_INS_RBIT: case ARM_INS_REV16: case ARM_INS_REVSH:
        for (unsigned j = 0; j < 4; ++j) {
            if (id == ARM_INS_REVSH) r.b[j] = y.b[j ? 0 : 1];
            else r.b[j] = y.b[j ^ (id==ARM_INS_REV16 ? 1 : 3)];
        }
        break;
    case ARM_INS_CLZ: r.b[0] = all(y); break;
    case ARM_INS_LSL: case ARM_INS_LSR: case ARM_INS_ASR: case ARM_INS_ROR: {
        unsigned mode = id==ARM_INS_LSL ? ARM_SFT_LSL : id==ARM_INS_LSR ? ARM_SFT_LSR :
                        id==ARM_INS_ASR ? ARM_SFT_ASR : ARM_SFT_ROR;
        /* Capstone encodes A32 immediate MOV aliases as Rd, Rm{shift}.
         * operand() already shifted Rm. Rd is not an input, even for flags.
         * Thumb's two-register, variable-count form has no attached shift. */
        if (n == 2 && o[1].type == ARM_OP_REG && o[1].shift.type == mode) {
            x = word(s,o[1].reg);
            r = y;
        } else if (imm) r = shift(s,x,mode,o[n-1].imm);
        else if (s->shift_known && !y.b[0])
            r = shift(s,x,mode,s->shift_count & 255);
        else r = repeat(all(x) | y.b[0]);
        break;
    }
    case ARM_INS_RRX: r = shift(s,y,ARM_SFT_RRX,1); break;
    case ARM_INS_AND: {
        uint32_t u = upper(s,&o[n-2],x), v = upper(s,&o[n-1],y);
        for (unsigned j = 0; j < 4; ++j, u >>= 8, v >>= 8)
            if ((u & 255) && (v & 255)) r.b[j] = x.b[j] | y.b[j];
        break;
    }
    case ARM_INS_EOR: case ARM_INS_ORR: case ARM_INS_ORN: case ARM_INS_BIC:
        if (same && (id==ARM_INS_EOR || id==ARM_INS_BIC || id==ARM_INS_ORN)) break;
        for (unsigned j = 0; j < 4; ++j) {
            if (imm) {
                unsigned m = ((uint32_t)o[n-1].imm >> (8*j)) & 255;
                if ((!m && id==ARM_INS_ORN) ||
                    (m==255 && (id==ARM_INS_ORR || id==ARM_INS_BIC))) continue;
            }
            r.b[j] = x.b[j] | y.b[j];
        }
        break;
    case ARM_INS_ADD: case ARM_INS_ADDW:
        r = add(x,y,upper(s,&o[n-2],x),upper(s,&o[n-1],y));
        break;
    case ARM_INS_UXTAB: {
        /* The shifter selects a byte before zero extension and addition.
         * Only a sampled, unlabelled byte can tighten the carry bound. */
        if (n != 3 || dst == ARM_REG_PC || o[1].type != ARM_OP_REG ||
            (unsigned)slot(o[1].reg) >= 15 || o[1].shift.type ||
            o[2].type != ARM_OP_REG || (unsigned)slot(o[2].reg) >= 15 ||
            (o[2].shift.type && o[2].shift.type != ARM_SFT_ROR)) return false;
        unsigned rot = o[2].shift.value, j = slot(o[2].reg);
        if (rot > 24 || rot % 8 || (rot && !o[2].shift.type)) return false;
        unsigned bound = !y.b[0] && (s->known & (1u << j)) ?
                         (s->concrete[j] >> rot) & 255 : 255;
        r = add(x,(Word){{y.b[0]}},upper(s,o+1,x),bound);
        break;
    }
    case ARM_INS_RSC:
        /* A32 Operand2 - Rn - (1 - C). Capstone 5 reports update_flags
         * even on RSC without S, so read bit 20 of the A32 encoding. */
        if (n != 3 || ins->size != 4 || dst == ARM_REG_PC ||
            o[1].type != ARM_OP_REG || slot(o[1].reg) < 0 ||
            (o[2].type != ARM_OP_IMM &&
             (o[2].type != ARM_OP_REG || slot(o[2].reg) < 0))) return false;
        r = same ? repeat(s->flags) : carry(x,y,s->flags);
        if (ins->bytes[2] & 0x10) s->flags = all(r);
        return put(s,dst,r);
    case ARM_INS_SUB: case ARM_INS_SUBW:
    case ARM_INS_RSB: case ARM_INS_ADC: case ARM_INS_SBC: case ARM_INS_MUL:
        if (same && (id==ARM_INS_SUB || id==ARM_INS_RSB)) break;
        r = carry(x,y,id==ARM_INS_ADC || id==ARM_INS_SBC ? s->flags : 0);
        break;
    case ARM_INS_MLA: case ARM_INS_MLS:
        if (n != 4) return false;
        r = carry(carry(x,y,0),operand(s,o+1),0);
        break;
    case ARM_INS_SMULL: case ARM_INS_UMULL:
        if (n != 4 || !put(s,o[1].reg,repeat(all(x)|all(y)))) return false;
        r = carry(x,y,0);
        break;
    case ARM_INS_UMLAL: case ARM_INS_SMLAL: {
        /* The accumulator is read before either destination is written.
         * Carry may cross into the high word, never the other way round. */
        if (n != 4 || o[0].reg == o[1].reg) return false;
        for (unsigned i = 0; i < 4; ++i)
            if (o[i].type != ARM_OP_REG || (unsigned)slot(o[i].reg) >= 15 ||
                o[i].shift.type) return false;
        Word lo = carry(carry(x,y,0),word(s,dst),0);
        Word hi = carry(word(s,o[1].reg),(Word){0},all(lo));
        if (a->update_flags) s->flags = all(hi);
        return put(s,dst,lo) && put(s,o[1].reg,hi);
    }
    case ARM_INS_SMMUL: case ARM_INS_UDIV: case ARM_INS_SDIV:
        r = repeat(all(x)|all(y));
        break;
    default: return false;
    }
    if (a->update_flags) s->flags = all(r) | all(x) | all(y);
    return put(s,dst,r);
}
