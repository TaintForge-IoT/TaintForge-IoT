#include "dta_scalar.h"
#include "dta_flow.h"
#include "qemu_plugin_compat.h"

#include <capstone/capstone.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* Bounded value-sensitive shadow for pure leaf functions. A value is either
 * an immutable term plus an additive constant, a pointer relative to the
 * input or entry SP, or a masked index. Partial low-byte writes are explicit.
 * Unsupported operations, ambiguous memory and incomplete paths yield no refinement. */
enum { LEAF_MAX_INPUT = 64, LEAF_MAX_CODE = 160, LEAF_MAX_OPS = 48, LEAF_STACK_WORDS = 32 };
typedef enum {
    INVALID, LITERAL, BYTE, LOW_BYTE, LOW_LOOKUP, TERM, FRAME, INPUT, INDEX, INDEX_PTR, LOOKUP
} Kind;
typedef struct {
    Kind kind;
    uint32_t bits;         /* literal, base displacement or constant term */
    unsigned id, mask;     /* input offset or expression ID, index mask */
    bool cancelled, selected, via_address;
} Val;
typedef enum { NONE, LT, GE, GT, LE, EQ, NE } Relation;
typedef struct {
    Val r[16], stack[LEAF_STACK_WORDS];
    Val left, right;
    Relation relation;
    unsigned it, width;
    bool first_odd;
    bool compared, choice;
    unsigned sp;
    uint32_t pc;
} State;
typedef struct {
    const uint8_t *input;
    unsigned size;
    const cs_insn *insns;
    size_t count;
} Block;
typedef struct {
    const char *rule;
    uint64_t data, address, control;
} Result;

static Val literal(uint32_t n) { return (Val){.kind = LITERAL, .bits = n}; }
static bool scalar(Val v) { return v.kind == BYTE || v.kind == LITERAL || v.kind == TERM; }
static bool byte(Val v) { return v.kind == BYTE && !v.bits; }
static Val plus(Val a, Val b, unsigned id) {
    if (!a.kind || !b.kind) return (Val){0};
    if (a.kind == LITERAL) { Val t = a; a = b; b = t; }
    if (b.kind == LITERAL && a.kind != LOW_BYTE && a.kind != LOW_LOOKUP && a.kind != LOOKUP) {
        a.selected |= b.selected;
        a.bits += b.bits;
        return a;
    }
    if (a.kind == INPUT && b.kind == INDEX) { b.kind = INDEX_PTR; b.bits += a.bits; return b; }
    if (b.kind == INPUT && a.kind == INDEX) { a.kind = INDEX_PTR; a.bits += b.bits; return a; }
    if (scalar(a) && scalar(b)) return (Val){.kind = TERM, .id = id};
    return (Val){0};
}

static Val minus(Val a, Val b, unsigned id) {
    if (b.kind == LITERAL) return plus(a, literal(0u - b.bits), id);
    /* Only the same immutable SSA token cancels. Equal values or equal
     * sets of roots do not establish this identity. */
    if ((a.kind == TERM || a.kind == BYTE) && a.kind == b.kind && a.id == b.id)
        return (Val){.kind = LITERAL, .bits = a.bits - b.bits, .cancelled = true};
    if (scalar(a) && scalar(b)) return (Val){.kind = TERM, .id = id};
    return (Val){0};
}

static Val masked(Val v, Val k) {
    if (k.kind == LITERAL && k.bits < LEAF_MAX_INPUT && (byte(v) || v.kind == LOW_BYTE))
        return (Val){.kind = INDEX, .id = v.id, .mask = k.bits};
    return (Val){0};
}

static int slot(Val p) {
    if (p.kind != FRAME || (p.bits & 3) || p.bits == 0 || 0u - p.bits > 4u * LEAF_STACK_WORDS)
        return -1;
    return (int)((0u - p.bits) / 4) - 1;
}

static int local_slot(const State *s, Val p) {
    int i = slot(p);
    return i >= 0 && i <= slot(s->r[s->sp]) ? i : -1;
}

static Val load(const Block *b, const State *s, Val p, unsigned width, bool x86) {
    if (width == 4 && p.kind == FRAME) {
        if (x86 && p.bits == 4) return (Val){.kind = INPUT};
        int i = local_slot(s, p);
        if (i >= 0) return s->stack[i];
    }
    if (width == 1 && p.bits < b->size) {
        if (p.kind == INPUT) return (Val){.kind = BYTE, .id = p.bits, .via_address = p.selected};
        if (p.kind == INDEX_PTR && p.mask < b->size - p.bits)
            return (Val){.kind = LOOKUP, .id = p.id, .bits = p.bits, .mask = p.mask};
    }
    return (Val){0};
}

static bool store(State *s, Val p, Val value) {
    int i = local_slot(s, p);
    if (i < 0 || !value.kind || value.kind == LOW_BYTE || value.kind == LOW_LOOKUP) return false;
    s->stack[i] = value;
    return true;
}

static bool test(Relation rel, unsigned l, unsigned r) {
    switch (rel) {
    case LT: return l < r;
    case GE: return l >= r;
    case GT: return l > r;
    case LE: return l <= r;
    case EQ: return l == r;
    case NE: return l != r;
    default: return false;
    }
}

static bool decide(const Block *b, State *s, Relation rel, bool alternate) {
    if (!rel || s->relation || !s->compared || !byte(s->left) || !byte(s->right) ||
        s->left.id == s->right.id) return false;
    s->relation = rel;
    s->compared = false;
    s->choice = test(rel, b->input[s->left.id], b->input[s->right.id]) != alternate;
    return true;
}

/* The same comparison on two zero-extended bytes can be signed or unsigned. */
static Relation relation_x86(unsigned op, unsigned width) {
    switch (op) {
    case X86_INS_JAE: case X86_INS_SETAE: return GE;
    case X86_INS_JA:  case X86_INS_SETA:  return GT;
    case X86_INS_JB:  case X86_INS_SETB:  return LT;
    case X86_INS_JBE: case X86_INS_SETBE: return LE;
    case X86_INS_JE:  case X86_INS_SETE:  return EQ;
    case X86_INS_JNE: case X86_INS_SETNE: return NE;
    case X86_INS_JGE: case X86_INS_SETGE: return width == 4 ? GE : NONE;
    case X86_INS_JG:  case X86_INS_SETG:  return width == 4 ? GT : NONE;
    case X86_INS_JL:  case X86_INS_SETL:  return width == 4 ? LT : NONE;
    case X86_INS_JLE: case X86_INS_SETLE: return width == 4 ? LE : NONE;
    default: return NONE;
    }
}

static int xr(unsigned reg) {
    switch (reg) {
    case X86_REG_EAX: case X86_REG_AL: return 0;
    case X86_REG_ECX: case X86_REG_CL: return 1;
    case X86_REG_EDX: case X86_REG_DL: return 2;
    case X86_REG_EBX: case X86_REG_BL: return 3;
    case X86_REG_ESP: return 4;
    case X86_REG_EBP: return 5;
    case X86_REG_ESI: return 6;
    case X86_REG_EDI: return 7;
    default: return -1;
    }
}

static Val xaddr(const State *s, const cs_x86_op *op, unsigned id) {
    const x86_op_mem *m = &op->mem;
    int base = xr(m->base), index = xr(m->index);
    if (op->type != X86_OP_MEM || base < 0 || m->segment != X86_REG_INVALID) return (Val){0};
    Val p = s->r[base];
    if (m->index != X86_REG_INVALID) {
        if (index < 0) return (Val){0};
        Val v = s->r[index];
        if (m->scale != 1) {
            if (v.kind != LITERAL) return (Val){0};
            v.bits *= m->scale;
        }
        p = plus(p, v, id);
    }
    return plus(p, literal(m->disp), id);
}

static Val xoperand(const Block *b, const State *s, const cs_x86_op *op, unsigned id) {
    if (op->type == X86_OP_IMM) return literal(op->imm);
    if (op->type == X86_OP_MEM) return load(b, s, xaddr(s, op, id), op->size, true);
    int reg = op->type == X86_OP_REG ? xr(op->reg) : -1;
    if (reg < 0) return (Val){0};
    Val v = s->r[reg];
    if (op->size == 4 && v.kind != LOW_BYTE && v.kind != LOW_LOOKUP) return v;
    if (op->size == 1) {
        if (v.kind == LOW_LOOKUP) { v.kind = LOOKUP; return v; }
        if (v.kind == LOW_BYTE || byte(v)) { v.kind = BYTE; return v; }
        if (v.kind == LITERAL) return literal(v.bits & 255);
    }
    return (Val){0};
}

static bool xstep(const Block *b, State *s, const cs_insn *ins, bool alt) {
    const cs_x86 *x = &ins->detail->x86;
    const cs_x86_op *op = x->operands;
    unsigned n = x->op_count, id = ins->address;
    if (x->addr_size != 4 || x->prefix[0] || x->prefix[1] || x->prefix[2] || x->prefix[3]) return false;
    int dst = n && op->type == X86_OP_REG ? xr(op->reg) : -1;
    if (s->compared) {
        if (n != 1 || !decide(b, s, relation_x86(ins->id, s->width), alt)) return false;
        if (op->type == X86_OP_IMM) {
            if (s->choice) s->pc = op->imm;
        } else {
            if (dst < 0 || op->size != 1 || s->r[dst].kind != LITERAL) return false;
            s->r[dst] = literal((s->r[dst].bits & ~255u) | s->choice);
            s->r[dst].selected = true;
        }
        return true;
    }
    if (ins->id == X86_INS_JMP && n == 1 && op->type == X86_OP_IMM) {
        s->pc = op->imm;
        return true;
    }
    if (ins->id == X86_INS_PUSH && n == 1 && dst >= 0 && op->size == 4) {
        Val v = s->r[dst];
        s->r[4] = minus(s->r[4], literal(4), id);
        int i = slot(s->r[4]);
        if (i < 0) return false;
        s->stack[i] = v;
        return true;
    }
    if (ins->id == X86_INS_POP && n == 1 && dst >= 0 && dst != 4 && op->size == 4) {
        int i = slot(s->r[4]);
        if (i < 0) return false;
        s->r[dst] = s->stack[i];
        s->r[4] = plus(s->r[4], literal(4), id);
        return true;
    }
    if (ins->id == X86_INS_INC && n == 1 && dst >= 0 && op->size == 4) {
        s->r[dst] = plus(s->r[dst], literal(1), id);
        return s->r[dst].kind != INVALID;
    }
    if (n != 2) return false;
    if (ins->id == X86_INS_CMP && op[0].size == op[1].size) {
        s->left = xoperand(b, s, op, id);
        s->right = xoperand(b, s, op+1, id);
        s->width = op->size;
        s->compared = true;
        return true;
    }
    if (ins->id == X86_INS_MOV && op->type == X86_OP_MEM && op->size == 4)
        return store(s, xaddr(s, op, id), xoperand(b, s, op+1, id));
    if (dst < 0) return false;
    Val a = s->r[dst], v = {0};
    Val rhs = ins->id == X86_INS_LEA ? xaddr(s, op+1, id) : xoperand(b, s, op+1, id);
    if (ins->id == X86_INS_MOV && op->size == 1) {
        if (byte(rhs)) rhs.kind = LOW_BYTE;
        else if (rhs.kind == LOOKUP) rhs.kind = LOW_LOOKUP;
        else return false;
        s->r[dst] = rhs;
        return true;
    }
    if (op->size != 4) return false;
    switch (ins->id) {
    case X86_INS_MOV: case X86_INS_LEA: v = rhs; break;
    case X86_INS_MOVZX:
        if (op[1].size != 1) return false;
        v = rhs;
        break;
    case X86_INS_AND: v = masked(a, rhs); break;
    case X86_INS_ADD: v = plus(a, rhs, id); break;
    case X86_INS_SUB: v = minus(a, rhs, id); break;
    case X86_INS_XOR:
        if (op[1].type == X86_OP_REG && op->reg == op[1].reg) v = literal(0);
        else if (scalar(a) && scalar(rhs)) v = (Val){.kind = TERM, .id = id};
        break;
    default: return false;
    }
    if (!v.kind || (dst == 4 && v.kind != FRAME)) return false;
    s->r[dst] = v;
    return true;
}

static int ar(unsigned reg) {
    if (reg == ARM_REG_SP) return 13;
    if (reg >= ARM_REG_R0 && reg <= ARM_REG_R12) return reg - ARM_REG_R0;
    return -1;
}

static Val aoperand(const State *s, const cs_arm_op *op) {
    if (op->shift.type != ARM_SFT_INVALID || op->subtracted) return (Val){0};
    if (op->type == ARM_OP_IMM) return literal(op->imm);
    int reg = op->type == ARM_OP_REG ? ar(op->reg) : -1;
    return reg < 0 ? (Val){0} : s->r[reg];
}

static bool astep(const Block *b, State *s, const cs_insn *ins, bool alt) {
    const cs_arm *a = &ins->detail->arm;
    const cs_arm_op *op = a->operands;
    unsigned n = a->op_count, id = ins->address;
    bool conditional = s->it != 0;
    if (conditional) {
        bool same = ((s->it & 16) != 0) == s->first_odd;
        bool enabled = s->choice == same;
        s->it = (s->it & 7) ? ((s->it << 1) & 31) : 0;
        if ((ins->id != ARM_INS_LDRB && ins->id != ARM_INS_MOV) ||
            a->writeback || (ins->size != 2 && a->update_flags)) return false;
        if (!enabled) return true;
    } else if (s->compared) {
        if (ins->id != ARM_INS_IT && ins->id != ARM_INS_B) return false;
        Relation rel;
        switch (a->cc) {
        case ARM_CC_HS: case ARM_CC_GE: rel = GE; break;
        case ARM_CC_LO: case ARM_CC_LT: rel = LT; break;
        case ARM_CC_HI: case ARM_CC_GT: rel = GT; break;
        case ARM_CC_LS: case ARM_CC_LE: rel = LE; break;
        case ARM_CC_EQ: rel = EQ; break;
        case ARM_CC_NE: rel = NE; break;
        default: return false;
        }
        if (!decide(b, s, rel, alt)) return false;
        if (ins->id == ARM_INS_IT) {
            if (ins->size != 2 || !(ins->bytes[0] & 15)) return false;
            /* ITSTATE bit 4 selects the original condition or its inverse. */
            s->it = ins->bytes[0] & 31;
            s->first_odd = (s->it & 16) != 0;
        } else {
            if (n != 1 || op->type != ARM_OP_IMM) return false;
            if (s->choice) s->pc = op->imm;
        }
        return true;
    } else if (a->cc != ARM_CC_AL) return false;
    if (ins->id == ARM_INS_B && n == 1 && op->type == ARM_OP_IMM) {
        s->pc = op->imm;
        return true;
    }
    int dst = n && op->type == ARM_OP_REG ? ar(op->reg) : -1;
    if (dst < 0) return false;
    if (n == 1 && dst != 13 && (ins->id == ARM_INS_PUSH || ins->id == ARM_INS_POP)) {
        if (ins->id == ARM_INS_PUSH) {
            s->r[13] = minus(s->r[13], literal(4), id);
            int i = slot(s->r[13]);
            if (i < 0) return false;
            s->stack[i] = s->r[dst];
        } else {
            int i = slot(s->r[13]);
            if (i < 0) return false;
            s->r[dst] = s->stack[i];
            s->r[13] = plus(s->r[13], literal(4), id);
        }
        return true;
    }
    if (a->writeback || (n != 2 && n != 3)) return false;
    if (ins->id == ARM_INS_CMP && n == 2) {
        s->left = aoperand(s, op);
        s->right = aoperand(s, op+1);
        s->compared = true;
        return true;
    }
    Val v = {0};
    if (n == 2 && op[1].type == ARM_OP_MEM) {
        const cs_arm_op *mem = op+1;
        int base = ar(mem->mem.base);
        if (base < 0 || mem->shift.type != ARM_SFT_INVALID || mem->mem.lshift ||
            mem->subtracted || mem->mem.scale != 1) return false;
        Val p = plus(s->r[base], literal(mem->mem.disp), id);
        if (mem->mem.index != ARM_REG_INVALID) {
            int idx = ar(mem->mem.index);
            if (idx < 0) return false;
            p = plus(p, s->r[idx], id);
        }
        if (ins->id == ARM_INS_STR) return store(s, p, s->r[dst]);
        if (ins->id != ARM_INS_LDR && ins->id != ARM_INS_LDRB) return false;
        v = load(b, s, p, ins->id == ARM_INS_LDR ? 4 : 1, false);
    } else {
        Val x = aoperand(s, op+n-2), y = aoperand(s, op+n-1);
        switch (ins->id) {
        case ARM_INS_MOV: v = y; v.selected |= conditional; break;
        case ARM_INS_ADD: v = plus(x, y, id); break;
        case ARM_INS_SUB: v = minus(x, y, id); break;
        case ARM_INS_AND: v = masked(x, y); break;
        default: return false;
        }
    }
    if (!v.kind || (dst == 13 && v.kind != FRAME)) return false;
    s->r[dst] = v;
    return true;
}

static bool walk(const Block *b, bool thumb, const uint32_t *path, unsigned length, State *s) {
    unsigned sp = thumb ? 13 : 4;
    s->sp = sp;
    s->r[sp].kind = FRAME;
    if (thumb) s->r[0].kind = INPUT;
    s->pc = b->insns[0].address;
    uint64_t visited = 0;
    for (unsigned step = 0; step < LEAF_MAX_OPS; step++) {
        unsigned i = 0;
        while (i < b->count && b->insns[i].address != s->pc) ++i;
        if (i == b->count || i >= LEAF_MAX_OPS || (visited & (UINT64_C(1) << i))) return false;
        visited |= UINT64_C(1) << i;
        if (path && (step >= length || path[step] != s->pc)) return false;
        const cs_insn *ins = b->insns+i;
        s->pc += ins->size;
        bool ret = thumb ? ins->size == 2 && ins->bytes[0] == 0x70 && ins->bytes[1] == 0x47 :
                           ins->size == 1 && ins->bytes[0] == 0xc3;
        if (ret) {
            return !s->it && !s->compared && s->r[sp].kind == FRAME && !s->r[sp].bits &&
                   (!path || step+1 == length);
        }
        if (thumb ? !astep(b, s, ins, !path) : !xstep(b, s, ins, !path)) return false;
        Val top = s->r[sp];
        if (top.kind != FRAME || (top.bits && slot(top) < 0)) return false;
    }
    return false;
}

static uint64_t bit(unsigned i) { return UINT64_C(1) << i; }

static bool projection(const Block *b, Val v, uint32_t *value, uint64_t *data) {
    if (byte(v)) {
        *data = bit(v.id);
        *value = b->input[v.id];
        return true;
    }
    if (v.kind != LITERAL) return false;
    *data = 0;
    *value = v.bits;
    return true;
}

/* Number of possible values of a single byte that retain the observed
 * comparison outcome. Exactly one value equals the fixed other byte. */
static unsigned retaining(Relation rel, bool left, unsigned fixed, bool choice) {
    unsigned less = left ? fixed : 255 - fixed;
    unsigned greater = 255 - less;
    unsigned yes;
    switch (rel) {
    case LT: yes = less; break;
    case LE: yes = less + 1; break;
    case GT: yes = greater; break;
    case GE: yes = greater + 1; break;
    case EQ: yes = 1; break;
    case NE: yes = 255; break;
    default: return 0;
    }
    return choice ? yes : 256 - yes;
}

static bool summarize(const Block *b, bool thumb, const uint32_t *path, unsigned n,
                      uint32_t result, Result *r) {
    State active = {0};
    if (!walk(b, thumb, path, n, &active)) return false;
    Val v = active.r[0];
    if (!active.relation) {
        if (v.kind == LITERAL && v.cancelled && v.bits == result) {
            r->rule = "cancellation";
            return true;
        }
        if (v.kind != LOOKUP) return false;
        unsigned selected = v.bits + (b->input[v.id] & v.mask);
        if (b->input[selected] != result) return false;
        /* Enumerate distinct cells, not input mutations. Reject a selector
         * which aliases any element: that case has coupled dependencies. */
        for (unsigned i = v.mask;; i = (i-1) & v.mask) {
            if (v.bits+i == v.id) return false;
            if (b->input[v.bits+i] != result) r->address = bit(v.id);
            if (!i) break;
        }
        r->rule = "indexed_load";
        r->data = bit(selected);
        return true;
    }
    /* Static interpretation of the other arm over the immutable terms.
     * No additional guest execution, no solver and no input substitutions. */
    State other = {0};
    uint32_t actual, alternative;
    uint64_t alt_data;
    if (!walk(b, thumb, NULL, 0, &other) || active.relation != other.relation ||
        active.choice == other.choice || active.left.id != other.left.id ||
        active.right.id != other.right.id ||
        !projection(b, v, &actual, &r->data) || actual != result ||
        !projection(b, other.r[0], &alternative, &alt_data)) return false;
    unsigned x = active.left.id, y = active.right.id;
    uint64_t control = 0;
    if (r->data != alt_data || actual != alternative) {
        for (unsigned side = 0; side < 2; side++) {
            uint64_t root = bit(side ? y : x);
            unsigned fixed = b->input[side ? x : y];
            unsigned same = retaining(active.relation, !side, fixed, active.choice);
            if (!same) return false;
            /* A selector can itself be the returned byte. Within the
             * selected arm it varies only if more than one value stays. */
            if (same == 1) r->data &= ~root;
            if (same == 256) continue;
            bool changes = actual != alternative;
            if (alt_data & root) {
                /* In the other arm at most one byte can equal the result. */
                changes = same < 255 || actual > 255 ||
                    test(active.relation, side ? fixed : actual,
                         side ? actual : fixed) == active.choice;
            }
            if (changes) control |= root;
        }
    }
    if (v.via_address || other.r[0].via_address) {
        r->rule = "address_choice";
        r->address = control;
    } else {
        r->rule = "control_choice";
        r->control = control;
    }
    return true;
}

/* Both profiles observe one outer call on a single vCPU. This is
 * separate from general trace/branch processing and never changes flags,
 * raw provenance roots, or guest state. */
bool tf_scalar_enabled;
static struct {
    bool thumb, entered, finished, sp_valid, value_valid, lr_valid, flow, extended, batch;
    bool arg_valid[TF_FLOW_BUFFERS];
    TfFlowHelper helper, table;
    unsigned reg_args;
    bool word_tail, match_caller, stdout_write;
    unsigned skipped_callers;
    uint8_t tail[3];
    gint other_cpu;
    struct qemu_plugin_register *sp_handle, *value_handle, *lr_handle;
    struct qemu_plugin_register *arg_handle[TF_FLOW_BUFFERS];
    TfFlowBuffer buffer[TF_FLOW_BUFFERS];
    unsigned buffers, argc;
    TfFlowArgument argv[TF_FLOW_BUFFERS];
    uint32_t entry, code_size, exit_pc, size, sp, base, path[TF_FLOW_MEMORY_STEPS];
    unsigned count;
    uint8_t input[TF_FLOW_MEMORY_BYTES], code[TF_FLOW_CODE];
    FILE *report;
    struct qemu_plugin_register *cpsr;
} run;

/* A single direct transfer is a separate observation, with no inference
 * about arithmetic, alternate paths, or unobserved writes. */
static struct {
    enum { WAIT_READ, READING, HAVE_READ, WRITING, WROTE } state;
    uint32_t ptr;
    uint8_t bytes[TF_FLOW_MEMORY_BYTES];
} transfer;

/* A longer call can outlive the independent ARM register observer. */
bool tf_flow_extended(void) {
    return tf_scalar_enabled && run.extended;
}

static bool decimal(const char **cursor, unsigned *out) {
    if (!g_ascii_isdigit(**cursor)) return false;
    char *end;
    errno = 0;
    guint64 n = g_ascii_strtoull(*cursor, &end, 10);
    if (errno || n > UINT32_MAX) return false;
    *out = (unsigned)n;
    *cursor = end;
    return true;
}

/* :mem:r8+m8+w8 is the original pointer-only syntax.
 * :abi:m20@4+p0@0+i binds two pointers into one 20-byte object and
 * observes a fixed integer argument. A b argument contributes one
 * source byte. The last four bytes of r20~4 are readable constants. */
static bool configure_buffers(const char *p, bool abi) {
    if (abi && g_str_has_prefix(p, "ecx-edx:")) {
        run.reg_args = 2;
        p += sizeof("ecx-edx:") - 1;
    } else if (abi && g_str_has_prefix(p, "ecx:")) {
        run.reg_args = 1;
        p += sizeof("ecx:") - 1;
    }
    if (abi && g_str_has_prefix(p, "word-tail:")) {
        run.word_tail = true;
        p += sizeof("word-tail:") - 1;
    }
    if (abi && g_str_has_prefix(p, "match-caller:")) {
        run.match_caller = true;
        p += sizeof("match-caller:") - 1;
    }
    if (abi && g_str_has_prefix(p, "helper=")) {
        p += sizeof("helper=") - 1;
        if (!decimal(&p, &run.helper.base) || *p++ != '/' ||
            !decimal(&p, &run.helper.length) || !run.helper.length || *p++ != ':')
            return false;
    }
    if (abi && g_str_has_prefix(p, "stdout-write:")) {
        run.stdout_write = true;
        p += sizeof("stdout-write:") - 1;
    }
    if (abi && g_str_has_prefix(p, "table=")) {
        p += sizeof("table=") - 1;
        if (!decimal(&p, &run.table.base) || *p++ != '/' ||
            !decimal(&p, &run.table.length) || !run.table.length || *p++ != ':')
            return false;
    }
    bool source = false, output = false, storage = false;
    unsigned total = 0;
    for (unsigned j = 0;; ++j) {
        if (j == TF_FLOW_BUFFERS) return false;
        char role = *p++;
        TfFlowArgument *arg = &run.argv[j];
        *arg = (TfFlowArgument){.kind = role};
        if (abi && role == 'p') {
            if (!decimal(&p, &arg->buffer) || arg->buffer >= run.buffers ||
                run.buffer[arg->buffer].role == 'b' || *p != '@') return false;
        } else if (!abi || role != 'i') {
            TfFlowBuffer b = {.role = role};
            if (abi && role == 'b') {
                b.size = 1;
            } else {
                if (role != 'r' && role != 'm' && role != 'w') return false;
                if (!decimal(&p, &b.size) || !b.size) return false;
                storage = true;
                if (abi && role == 'r' && *p == '~') {
                    ++p;
                    if (!decimal(&p, &b.frozen) || !b.frozen || b.frozen >= b.size)
                        return false;
                }
            }
            if (b.size > TF_FLOW_MEMORY_BYTES - total) return false;
            total += b.size;
            source |= role != 'w';
            output |= role == 'm' || role == 'w';
            arg->buffer = run.buffers;
            run.buffer[run.buffers++] = b;
        }
        if (abi && *p == '@') {
            if (role == 'i' || role == 'b') return false;
            ++p;
            if (!decimal(&p, &arg->offset) ||
                arg->offset >= run.buffer[arg->buffer].size) return false;
        }
        if (abi) ++run.argc;
        if (!*p) break;
        if (*p++ != '+') return false;
    }
    if (run.reg_args && (run.thumb || run.argc < run.reg_args)) return false;
    if (run.word_tail && (run.buffers != 1 || run.buffer[0].role != 'r' ||
                          run.buffer[0].frozen != 1)) return false;
    if (run.stdout_write && (run.match_caller || run.reg_args || run.table.length || run.helper.length || run.word_tail ||
        run.argc != 3 || run.argv[0].kind != 'i' || run.argv[1].kind != 'r' ||
        run.argv[1].offset || run.buffer[0].frozen || run.argv[2].kind != 'i'))
        return false;
    return storage && source && (abi || output) && total == run.size &&
           run.code_size <= TF_FLOW_CODE;
}

static unsigned argument_count(void) {
    return run.argc ? run.argc : run.buffers ? run.buffers : 1;
}

bool tf_scalar_configure(const qemu_info_t *info, const char *spec, bool flow) {
    tf_scalar_enabled = false;
    run.buffers = run.argc = 0;
    run.reg_args = 0;
    run.word_tail = false;
    run.helper = run.table = (TfFlowHelper){0};
    run.match_caller = run.stdout_write = false;
    transfer.state = WAIT_READ;
    run.skipped_callers = 0;
    run.extended = run.batch = false;
    run.flow = flow;
    run.report = stderr;
    if (!info || info->system_emulation || !info->target_name || !spec) return false;
    run.thumb = !strcmp(info->target_name, "arm");
    if (!run.thumb && strcmp(info->target_name, "i386")) return false;
    uint32_t *fields[] = {&run.entry, &run.code_size, &run.exit_pc, &run.size, &run.base};
    unsigned n = flow ? 5 : 4;
    for (unsigned i = 0; i < n; ++i) {
        if (!g_ascii_isdigit(*spec)) return false;
        char *end;
        errno = 0;
        guint64 value = g_ascii_strtoull(spec, &end, 0);
        if (errno || !value || value > UINT32_MAX) return false;
        if (i+1 == n) {
            if (flow && (!strcmp(end, ":batch") || !strcmp(end, ":full"))) {
                run.extended = true;
                run.batch = !strcmp(end, ":batch");
            } else if (flow && (g_str_has_prefix(end, ":mem:") ||
                                g_str_has_prefix(end, ":abi:"))) {
                if (!configure_buffers(end + 5, end[1] == 'a')) return false;
                run.extended = true;
            } else if (*end) return false;
        } else if (*end != ':') return false;
        *fields[i] = value;
        if (i+1 < n) spec = end+1;
    }
    if (!flow) run.base = run.entry;
    if (!run.buffers) run.buffer[0] = (TfFlowBuffer){.size = run.size, .role = 'r'};
    unsigned max_bytes = run.buffers ? TF_FLOW_MEMORY_BYTES :
                         run.extended ? TF_FLOW_WIDE_BYTES :
                         flow ? TF_FLOW_BYTES : LEAF_MAX_INPUT;
    if (run.size > max_bytes ||
        !tf_flow_valid_helper(run.helper, run.base, run.code_size, run.exit_pc,
                              run.thumb, run.argc) ||
        !tf_flow_valid_table(run.table, run.helper, run.base, run.code_size, run.exit_pc, run.argc) ||
        run.code_size > UINT32_MAX - run.base || run.entry < run.base ||
        run.entry >= run.base + run.code_size ||
        (run.thumb && ((run.entry | run.base | run.code_size | run.exit_pc) & 1)) ||
        (run.exit_pc >= run.base && run.exit_pc < run.base + run.code_size)) return false;
    tf_scalar_enabled = run.code_size <= (flow ? TF_FLOW_CODE : LEAF_MAX_CODE);
    return true;
}

void tf_scalar_vcpu(unsigned cpu) {
    if (cpu) { g_atomic_int_set(&run.other_cpu, 1); return; }
    GArray *regs = qemu_plugin_get_registers();
    for (unsigned i = 0; regs && i < regs->len; i++) {
        qemu_plugin_reg_descriptor desc = g_array_index(regs, qemu_plugin_reg_descriptor, i);
        if (!desc.name) continue;
        if (!g_ascii_strcasecmp(desc.name, run.thumb ? "sp" : "esp") ||
            (run.thumb && !g_ascii_strcasecmp(desc.name, "r13"))) {
            run.sp_valid = true;
            run.sp_handle = desc.handle;
        }
        if (run.thumb && !g_ascii_strcasecmp(desc.name, "cpsr")) run.cpsr = desc.handle;
        if (run.flow && run.thumb && (!g_ascii_strcasecmp(desc.name, "lr") ||
                                      !g_ascii_strcasecmp(desc.name, "r14"))) {
            run.lr_valid = true;
            run.lr_handle = desc.handle;
        }
        if (!g_ascii_strcasecmp(desc.name, run.thumb ? "r0" : "eax")) {
            run.value_valid = true;
            run.value_handle = desc.handle;
        }
        if ((run.thumb && run.buffers) || run.reg_args) {
            static const char *const arm[] = {"r0", "r1", "r2", "r3"};
            static const char *const x86[] = {"ecx", "edx"};
            unsigned end = run.thumb ? argument_count() : run.reg_args;
            for (unsigned j = run.thumb ? 1 : 0; j < end; ++j)
                if (!g_ascii_strcasecmp(desc.name, run.thumb ? arm[j] : x86[j])) {
                    run.arg_valid[j] = true;
                    run.arg_handle[j] = desc.handle;
                }
        }
    }
    if (regs) g_array_free(regs, true);
}

static bool memory(GByteArray *buf, uint32_t addr, void *data, size_t n) {
    g_byte_array_set_size(buf, 0);
    if (!qemu_plugin_read_memory_vaddr(addr, buf, n) || buf->len != n) return false;
    memcpy(data, buf->data, n);
    return true;
}

static bool reg32(GByteArray *buf, struct qemu_plugin_register *reg, uint32_t *out) {
    if (!tf_qemu_read_register_exact(reg, buf, 4)) return false;
    uint32_t raw;
    memcpy(&raw, buf->data, 4);
    *out = GUINT32_FROM_LE(raw);
    return true;
}

static void capture_failure(const char *reason) {
    run.finished = true;
    if (run.buffers)
        fprintf(run.report, "[DTA-MEM] {\"status\":\"%s\",\"buffers\":[],\"edges\":[]}\n", reason);
}

/* Linux i386 and ARM EABI both use read=3, write=4. Accept only one
 * complete read followed by a single full write from the same buffer.
 * Reject any intervening syscall or guest store touching those bytes. */
static void transfer_syscall(qemu_plugin_id_t id, unsigned cpu, int64_t num,
                             uint64_t fd, uint64_t ptr, uint64_t size, uint64_t a4,
                             uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    (void)id; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    if (cpu || run.finished) return;
    if (transfer.state == WAIT_READ) {
        if (num == 4 && fd == 1) return capture_failure("prior_stdout");
        if (num != 3 || fd != 0) return;
        if (!ptr || ptr > UINT32_MAX - run.size || size < run.size || size > UINT32_MAX)
            return capture_failure("read_range");
        transfer.ptr = ptr;
        transfer.state = READING;
        return;
    }
    if (!run.entered || transfer.state != HAVE_READ || num != 4 ||
        fd != 1 || ptr != transfer.ptr || size != run.size)
        return capture_failure("write_arguments");
    uint8_t bytes[TF_FLOW_MEMORY_BYTES];
    GByteArray *tmp = g_byte_array_new();
    bool ok = memory(tmp, transfer.ptr, bytes, run.size);
    g_byte_array_free(tmp, true);
    if (!ok || memcmp(bytes, transfer.bytes, run.size)) return capture_failure("write_bytes");
    transfer.state = WRITING;
}

static void transfer_result(qemu_plugin_id_t id, unsigned cpu, int64_t num, int64_t ret) {
    (void)id;
    if (cpu || run.finished || transfer.state == WAIT_READ) return;
    if (transfer.state == READING && num == 3 && ret == run.size) {
        GByteArray *tmp = g_byte_array_new();
        bool ok = memory(tmp, transfer.ptr, transfer.bytes, run.size);
        g_byte_array_free(tmp, true);
        if (!ok) return capture_failure("read_bytes");
        transfer.state = HAVE_READ;
    } else if (transfer.state == WRITING && num == 4 && ret == run.size) {
        transfer.state = WROTE;
    } else {
        capture_failure("transfer_result");
    }
}

static void transfer_store(unsigned cpu, qemu_plugin_meminfo_t info, uint64_t addr, void *unused) {
    (void)unused;
    if (cpu || run.finished || transfer.state < HAVE_READ) return;
    unsigned shift = qemu_plugin_mem_size_shift(info);
    if (shift >= 32 || (addr < transfer.ptr + run.size &&
                       addr + (UINT64_C(1) << shift) > transfer.ptr))
        capture_failure("transfer_store");
}

static bool snapshot(GByteArray *buf, uint8_t *dst, bool entry) {
    unsigned count = run.buffers ? run.buffers : 1;
    for (unsigned i = 0; i < count; ++i) {
        const TfFlowBuffer *b = &run.buffer[i];
        if (b->role == 'b') {
            /* The source is an entry argument, never a guest address. */
            for (unsigned j = 0; j < run.argc; ++j)
                if (run.argv[j].kind == 'b' && run.argv[j].buffer == i)
                    *dst = (uint8_t)run.argv[j].value;
        } else if (!memory(buf, b->ptr, dst, b->size)) return false;
        if (run.word_tail) {
            uint32_t end = b->ptr + b->size;
            unsigned n = -end & 3u;
            uint8_t bytes[3];
            if (dst[b->size - 1] || (n && !memory(buf, end, bytes, n))) return false;
            if (entry) memcpy(run.tail, bytes, n);
            else if (memcmp(bytes, run.tail, n)) return false;
        }
        dst += b->size;
    }
    return true;
}

static bool snapshot_code(GByteArray *buf, uint8_t *dst) {
    return memory(buf, run.base, dst, run.code_size) &&
           (!run.helper.length || memory(buf, run.helper.base, dst + run.code_size, run.helper.length)) &&
           (!run.table.length || memory(buf, run.table.base, dst + run.code_size + run.helper.length,
                                        run.table.length));
}

static const char *begin_call(GByteArray *buf) {
    unsigned stack = run.flow ? TF_FLOW_STACK : 4*LEAF_STACK_WORDS;
    unsigned count = argument_count();
    uint32_t values[TF_FLOW_BUFFERS];
    unsigned reg_args = run.reg_args;
    /* ABI profiles on Thumb use only r0..r3 and LR. Memory at and
     * above the entry SP belongs to the caller, including local buffers. */
    unsigned frame = run.thumb ? (run.argc ? 0 : 8) : 4 * (1 + count - reg_args);
    if (!run.sp_valid || !run.value_valid || !reg32(buf, run.sp_handle, &run.sp) ||
        run.sp < stack || run.sp > UINT32_MAX-frame || (run.sp & 3)) return "stack";
    if (run.thumb) {
        uint32_t lr, cpsr;
        /* The standalone observer has no separate ARM instruction monitor. */
        if (run.report != stderr && (!run.cpsr || !reg32(buf, run.cpsr, &cpsr) ||
            !(cpsr & (1u << 5)) || (cpsr & ((1u << 24) | (1u << 9)))))
            return "unsupported_isa";
        if (!reg32(buf, run.value_handle, &values[0])) return "argument_register";
        for (unsigned i = 1; i < count; ++i)
            if (!run.arg_valid[i] || !reg32(buf, run.arg_handle[i], &values[i]))
                return "argument_register";
        if (run.flow) {
            if (!run.lr_valid || !reg32(buf, run.lr_handle, &lr))
                return run.match_caller ? "argument_register" : "return_pc";
            if (lr != (run.exit_pc | 1)) return "return_pc";
        }
    } else {
        uint32_t words[1 + TF_FLOW_BUFFERS];
        if (!memory(buf, run.sp, words, frame)) return "argument_stack";
        if (GUINT32_FROM_LE(words[0]) != run.exit_pc) return "return_pc";
        for (unsigned i = 0; i < reg_args; ++i)
            if (!run.arg_valid[i] || !reg32(buf, run.arg_handle[i], &values[i]))
                return "argument_register";
        for (unsigned i = reg_args; i < count; ++i)
            values[i] = GUINT32_FROM_LE(words[1 + i - reg_args]);
    }
    for (unsigned i = 0; i < count; ++i) {
        if (!run.argc) {
            run.buffer[i].ptr = values[i];
            continue;
        }
        TfFlowArgument *a = &run.argv[i];
        a->value = values[i];
        if (a->kind == 'i' || a->kind == 'b') continue;
        TfFlowBuffer *b = &run.buffer[a->buffer];
        if (a->kind == 'p') {
            if (a->value < a->offset || a->value - a->offset != b->ptr)
                return "alias_mismatch";
        } else {
            if (a->value <= a->offset) return "buffer_range";
            b->ptr = a->value - a->offset;
        }
    }
    if (run.stdout_write && (transfer.state != HAVE_READ || values[0] != 1 ||
        values[1] != transfer.ptr || values[2] != run.size))
        return "transfer_entry";
    count = run.buffers ? run.buffers : 1;
    if ((run.base < run.sp+frame && run.base+run.code_size > run.sp-stack) ||
        tf_flow_overlaps(run.helper, run.sp-stack, run.sp+frame) ||
        tf_flow_overlaps(run.table, run.sp-stack, run.sp+frame)) return "overlap";
    for (unsigned i = 0; i < count; ++i) {
        const TfFlowBuffer *b = &run.buffer[i];
        if (b->role == 'b') continue;
        if (b->ptr > UINT32_MAX-b->size || (run.buffers && !b->ptr)) return "buffer_range";
        uint32_t end = b->ptr + b->size;
        if (run.word_tail) {
            if (end > UINT32_MAX - 3) return "buffer_range";
            end = (end + 3u) & ~3u;
        }
        if ((b->ptr < run.sp+frame && end > run.sp-stack) ||
            tf_flow_overlaps(run.helper, b->ptr, end) ||
            tf_flow_overlaps(run.table, b->ptr, end) ||
            (run.buffers && b->ptr < run.base+run.code_size && end > run.base)) return "overlap";
        for (unsigned j = 0; j < i; ++j) {
            const TfFlowBuffer *prev = &run.buffer[j];
            if (prev->role == 'b') continue;
            if (b->ptr < prev->ptr+prev->size && end > prev->ptr) return "overlap";
        }
    }
    if (!snapshot(buf, run.input, true) || !snapshot_code(buf, run.code))
        return "entry_snapshot";
    if (run.stdout_write && memcmp(run.input, transfer.bytes, run.size))
        return "transfer_input";
    return NULL;
}

static void end_call(GByteArray *buf) {
    uint8_t code[TF_FLOW_CODE], final[TF_FLOW_MEMORY_BYTES];
    uint32_t value, sp;
    if (!reg32(buf, run.value_handle, &value) || !reg32(buf, run.sp_handle, &sp) ||
        sp != run.sp + (run.thumb ? 0 : 4) || !snapshot(buf, final, false) ||
        (!run.buffers && memcmp(final, run.input, run.size)) ||
        !snapshot_code(buf, code) ||
        memcmp(code, run.code, run.code_size + run.helper.length + run.table.length)) {
        capture_failure("exit_snapshot");
        return;
    }
    if (run.stdout_write) {
        if (transfer.state != WROTE || value != run.size || memcmp(final, transfer.bytes, run.size))
            return capture_failure("transfer_exit");
        char *data = g_compute_checksum_for_data(G_CHECKSUM_SHA256, transfer.bytes, run.size);
        char *hash = g_compute_checksum_for_data(G_CHECKSUM_SHA256, code, run.code_size);
        fprintf(run.report, "[DTA-MEM] {\"status\":\"observed_write\",\"entry\":%u,\"pc\":%u,"
                "\"code\":\"%s\",\"input\":\"%s\",\"value\":%u,\"steps\":%u,\"ptr\":%u,"
                "\"read_fd\":0,\"read_size\":%u,\"fd\":1,\"size\":%u,\"accepted\":%u}\n",
                run.entry, run.exit_pc, hash, data, value, run.count, transfer.ptr,
                run.size, run.size, run.size);
        g_free(data);
        g_free(hash);
        return;
    }
    const uint8_t *input = run.input;
    if (run.flow) {
        TfFlowCall call = {
            .extended = run.extended, .batch = run.batch,
            .thumb = run.thumb, .entry = run.entry, .exit_pc = run.exit_pc,
            .base = run.base, .sp = run.sp, .ptr = run.buffer[0].ptr, .value = value,
            .code_size = run.code_size, .size = run.size, .steps = run.count,
            .code = code, .input = input, .path = run.path,
            .buffers = run.buffers, .output = run.buffers ? final : NULL,
            .match_caller = run.match_caller, .skipped_callers = run.skipped_callers,
            .argc = run.argc, .ecx_edx = run.reg_args == 2, .ecx = run.reg_args == 1,
            .helper = run.helper, .table = run.table, .word_tail = run.word_tail, .report = run.report
        };
        memcpy(call.tail, run.tail, sizeof(call.tail));
        memcpy(call.buffer, run.buffer, sizeof(call.buffer));
        memcpy(call.argv, run.argv, sizeof(call.argv));
        tf_flow_report(&call);
        return;
    }
    csh decoder;
    if (cs_open(run.thumb ? CS_ARCH_ARM : CS_ARCH_X86,
                run.thumb ? CS_MODE_THUMB : CS_MODE_32, &decoder) != CS_ERR_OK) return;
    if (cs_option(decoder, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) { cs_close(&decoder); return; }
    cs_insn *ops = NULL;
    size_t count = cs_disasm(decoder, code, run.code_size, run.entry, LEAF_MAX_OPS, &ops);
    Block block = {.input = input, .size = run.size, .insns = ops, .count = count};
    Result r = {0};
    if (count && summarize(&block, run.thumb, run.path, run.count, value, &r)) {
        char *hash = g_compute_checksum_for_data(G_CHECKSUM_SHA256, input, run.size);
        char *code_hash = g_compute_checksum_for_data(G_CHECKSUM_SHA256, code, run.code_size);
        fprintf(stderr, "[DTA-SCALAR] {\"rule\":\"%s\",\"pc\":%u,\"entry\":%u,\"value\":%u,"
                        "\"steps\":%u,\"input\":\"%s\",\"code\":\"%s\",\"data\":%" PRIu64
                        ",\"address\":%" PRIu64 ",\"control\":%" PRIu64 "}\n",
                r.rule, run.exit_pc, run.entry, value, run.count, hash, code_hash, r.data, r.address, r.control);
        g_free(hash);
        g_free(code_hash);
    }
    if (ops) cs_free(ops, count);
    cs_close(&decoder);
}

void tf_scalar_step(unsigned cpu, uint32_t pc) {
    if (cpu || run.finished) return;
    if (g_atomic_int_get(&run.other_cpu)) {
        capture_failure("multiple_cpus");
        return;
    }
    if (!run.entered) {
        if (pc != run.entry) return;
        GByteArray *tmp = g_byte_array_sized_new(LEAF_MAX_CODE);
        const char *reason = begin_call(tmp);
        g_byte_array_free(tmp, true);
        /* Only a successfully read, different return address may be
         * skipped. The first matching invocation must pass every check. */
        if (reason && run.match_caller && !strcmp(reason, "return_pc")) {
            if (run.skipped_callers == TF_FLOW_STEPS)
                capture_failure("caller_limit");
            else
                ++run.skipped_callers;
            return;
        }
        if (reason) { capture_failure(reason); return; }
        run.entered = true;
    }
    if (pc == run.exit_pc) {
        run.finished = true;
        GByteArray *tmp = g_byte_array_sized_new(LEAF_MAX_CODE);
        end_call(tmp);
        g_byte_array_free(tmp, true);
        return;
    }
    /* Observe syscall boundaries through the library wrapper without
     * replaying or claiming any labels for the wrapper's instructions. */
    if (run.stdout_write) {
        if (run.count == TF_FLOW_MEMORY_STEPS) return capture_failure("path_limit");
        if (pc == run.entry && run.count) return capture_failure("nested_entry");
        ++run.count;
        return;
    }
    if (pc - run.base >= run.code_size && pc - run.helper.base >= run.helper.length) {
        capture_failure("code_range");
        return;
    }
    if (run.count == (run.buffers ? TF_FLOW_MEMORY_STEPS :
                    run.extended ? TF_FLOW_WIDE_STEPS :
                    run.flow ? TF_FLOW_STEPS : LEAF_MAX_OPS)) {
        capture_failure("path_limit");
        return;
    }
    run.path[run.count++] = pc;
}

/* Standalone observation keeps guest stderr intact on both architectures. */
static void flow_cpu(qemu_plugin_id_t id, unsigned cpu) {
    (void)id;
    tf_scalar_vcpu(cpu);
}

static void flow_step(unsigned cpu, void *pc) {
    tf_scalar_step(cpu, GPOINTER_TO_UINT(pc));
}

static void flow_translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    (void)id;
    size_t count = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < count; ++i) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint32_t pc = qemu_plugin_insn_vaddr(insn);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, flow_step, QEMU_PLUGIN_CB_R_REGS, GUINT_TO_POINTER(pc));
        if (run.stdout_write)
            qemu_plugin_register_vcpu_mem_cb(insn, transfer_store, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_W, NULL);
    }
}

bool tf_flow_attach(qemu_plugin_id_t id, const char *descriptor) {
    unsigned fd;
    struct stat st;
    if (!tf_scalar_enabled || !run.flow || !decimal(&descriptor, &fd) || *descriptor ||
        fd < 3 || fd > 1023 || fstat(fd, &st) || !S_ISREG(st.st_mode)) return false;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) == O_RDONLY) return false;
    run.report = fdopen(fd, "w");
    if (!run.report || setvbuf(run.report, NULL, _IONBF, 0)) return false;
    TfQemuPluginCallbacks callbacks = {.vcpu_init = flow_cpu, .translate = flow_translate};
    if (run.stdout_write) {
        callbacks.syscall = transfer_syscall;
        callbacks.syscall_ret = transfer_result;
    }
    tf_qemu_register_callbacks(id, &callbacks);
    return true;
}
