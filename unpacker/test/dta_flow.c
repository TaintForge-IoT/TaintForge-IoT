#include "dta_flow.h"

#include <capstone/capstone.h>
#include <glib.h>
#include <stdio.h>
#include <string.h>

/* Each lane changes at most one byte. A column holds either a domain of
 * byte values or independent candidate substitutions at distinct offsets.
 * Conditional execution partitions the live indices. No guest execution is
 * requested here. Unmodelled paths discard the entire observation. */
enum {
    DOMAIN = 256,
    SNAPSHOTS = 32,
    COLUMNS = 1536,
    SPLITS = 24,
    WORK = 32768,
    WIDE_WORK = 8388608,
    MEMORY_WORK = 134217728,
    MEMORY_EDGES = 262144,
    MEMORY_COLUMNS = TF_FLOW_MEMORY_BYTES + 2 * COLUMNS,
    CONCRETE = -1,
    BATCH = -2,
    STACK_WORDS = TF_FLOW_STACK / 4
};

typedef struct {
    uint32_t bits, defined;
    uint32_t *col;
} Word;

typedef struct {
    uint64_t bits[4];
} Set;

/* Memory is allocated only for the explicit multi-buffer mode. Each
 * partition owns its byte descriptors and per-lane initialization bits.
 * Columns are immutable once published and can be shared across forks. */
typedef struct {
    Word *bytes;
    Set *initialized;
} Shadow;

typedef struct {
    uint16_t src, dst;
    uint8_t value;
} Edge;

/* Collect one row at a time. Never materialize the full input x output
 * matrix. An error in a later row still discards all previously seen edges. */
typedef struct {
    Shadow frames[SPLITS + 1];
    uint8_t owner[TF_FLOW_MEMORY_BYTES];
    uint16_t offset[TF_FLOW_MEMORY_BYTES];
    unsigned first[TF_FLOW_MEMORY_BYTES], last[TF_FLOW_MEMORY_BYTES];
    uint16_t *images;
    uint16_t witness[TF_FLOW_MEMORY_BYTES + 4];
    Edge *edges;
    unsigned count, capacity;
} Memory;

typedef struct {
    Shadow *mem;
    Word reg[16], stack[STACK_WORDS + 1 + TF_FLOW_BUFFERS], flags;
    uint32_t ret[TF_FLOW_DEPTH + 1], frame[TF_FLOW_DEPTH + 1], pc;
    unsigned depth, step, it;
    Set live, moved;
    bool alternate, returned;
    int direction; /* zero if unknown, +1 forward, -1 backward */
} State;

typedef struct {
    const TfFlowCall *call;
    const cs_insn *op[TF_FLOW_CODE];
    State state[SPLITS + 1];
    unsigned used, sp, work, depth, calls, split, repeated;
    unsigned columns, reserve, step_limit, work_limit;
    uint16_t reloc[MEMORY_COLUMNS];
    uint32_t *pool, at;
    Set read, data, address, control, witnessed, covered;
    uint8_t seen[TF_FLOW_CODE], witness[TF_FLOW_WIDE_BYTES];
    uint8_t position[DOMAIN], variant[DOMAIN], index[TF_FLOW_WIDE_BYTES];
    unsigned identity, assigned, peak, collections, batches, exhaustive;
    int source;
    unsigned finished, begin, end;
    unsigned first[TF_FLOW_WIDE_BYTES], stride;
    State *snapshots;
    Memory *memory;
    const char *reason;
} Engine;

_Static_assert((int)TF_FLOW_WIDE_BYTES == DOMAIN, "offset set capacity");

static bool reject(Engine *e, const char *msg) {
    if (!e->reason)
        e->reason = msg;
    return false;
}

static Word scalar(uint32_t x) {
    return (Word){x, UINT32_MAX, NULL};
}

static bool known(Word x) {
    return x.defined == UINT32_MAX;
}

static bool fixed(Word x) {
    return known(x) && !x.col;
}

/* Tag an equal-valued column without treating it as a fixed operand.
 * In particular it must not become eligible for stores to the stack. */
static uint32_t broadcast_tag;

static bool varying(Word x) {
    return x.col && x.col != &broadcast_tag;
}

static uint32_t lane(Word x, unsigned i) {
    return varying(x) ? x.col[i] : x.bits;
}

static void fold(Engine *e, Word *x) {
    if (!e->call->batch || !varying(*x))
        return;
    uint32_t *p = x->col + e->begin;
    unsigned n = e->end - e->begin;
    if (p[0] == p[n - 1] && (n == 1 || !memcmp(p, p + 1, (n - 1) * sizeof(*p)))) {
        x->bits = p[0];
        x->col = &broadcast_tag;
    }
}

static bool member(Set s, unsigned i) {
    return (s.bits[i / 64] >> (i % 64)) & 1;
}

static void include(Set *s, unsigned i) {
    s->bits[i / 64] |= UINT64_C(1) << (i % 64);
}

static bool any(Set s) {
    return (s.bits[0] | s.bits[1] | s.bits[2] | s.bits[3]) != 0;
}

/* The live set can only shrink below a split. Columns used by siblings
 * belong to their common parent. Only the interval covering this branch
 * must be populated, including any holes inside it. Keep the column tag
 * even with one live lane so fixed-address guards remain conservative. */
static void select_lanes(Engine *e, Set live) {
    if (!e->call->batch)
        return;
    unsigned lo = 0, hi = G_N_ELEMENTS(live.bits) - 1;
    while (lo < hi && !live.bits[lo])
        ++lo;
    while (hi > lo && !live.bits[hi])
        --hi;
    /* Called only on the two nonempty halves of a split. */
    e->begin = lo * 64 + __builtin_ctzll(live.bits[lo]);
    e->end = (hi + 1) * 64 - __builtin_clzll(live.bits[hi]);
}

static Word column(Engine *e) {
    if (e->used == e->columns) {
        reject(e, "column_budget");
        return (Word){0};
    }
    uint32_t *col = e->pool + DOMAIN * e->used++;
    if (e->used > e->peak)
        e->peak = e->used;
    return (Word){0, UINT32_MAX, col};
}

/* Only compact between instructions. Ancestor columns live below floor.
 * Copy in ascending order, preserving aliases between registers and spills.
 * No pointer to a temporary operand can survive an instruction boundary. */
static void compact_columns(Engine *e, State *s, unsigned floor) {
    Word *slots[] = {s->reg, s->stack, &s->flags, s->mem ? s->mem->bytes : NULL};
    const unsigned counts[] = {16, G_N_ELEMENTS(s->stack), 1, s->mem ? e->call->size : 0};
    uint16_t *reloc = e->reloc;
    memset(reloc, 0, e->used * sizeof(*reloc));
    for (unsigned j = 0; j < G_N_ELEMENTS(slots); ++j)
        for (unsigned k = 0; k < counts[j]; ++k) {
            const uint32_t *p = slots[j][k].col;
            if (varying(slots[j][k]) && p >= e->pool + floor * DOMAIN)
                reloc[(p - e->pool) / DOMAIN] = 1;
        }
    unsigned next = floor;
    for (unsigned i = floor; i < e->used; ++i) {
        if (!reloc[i])
            continue;
        reloc[i] = next;
        if (i != next)
            memcpy(e->pool + next * DOMAIN, e->pool + i * DOMAIN, DOMAIN * sizeof(uint32_t));
        next++;
    }
    for (unsigned j = 0; j < G_N_ELEMENTS(slots); ++j)
        for (unsigned k = 0; k < counts[j]; ++k) {
            Word *w = &slots[j][k];
            if (varying(*w) && w->col >= e->pool + floor * DOMAIN)
                w->col = e->pool + DOMAIN * reloc[(w->col - e->pool) / DOMAIN];
        }
    e->used = next;
    e->collections++;
}

typedef enum {
    ADD,
    SUB,
    AND,
    XOR,
    OR,
    SHL,
    SHR,
    ASR,
    ROR,
    CLZ,
    MUL
} Binary;

static inline uint32_t arithmetic(Binary op, uint32_t a, uint32_t b) {
    switch (op) {
    case ADD:
        return a + b;
    case SUB:
        return a - b;
    case AND:
        return a & b;
    case XOR:
        return a ^ b;
    case OR:
        return a | b;
    case SHL:
        return a << (b & 31);
    case SHR:
        return a >> (b & 31);
    case ASR:
        return (uint32_t)((int32_t)a >> (b & 31));
    case ROR:
        return (a >> (b & 31)) | (a << ((0u - b) & 31));
    case CLZ:
        return a ? (uint32_t)__builtin_clz(a) : 32;
    case MUL:
        return a * b;
    }
    return 0;
}

static Word binary(Engine *e, Binary op, Word a, Word b) {
    Word out = scalar(arithmetic(op, a.bits, b.bits));
    if (varying(a) || varying(b)) {
        out = column(e);
        if (!out.col)
            return out;
        if (op == XOR && varying(a) != varying(b)) {
            const uint32_t *p = varying(a) ? a.col : b.col;
            uint32_t mask = varying(a) ? b.bits : a.bits;
            for (unsigned i = e->begin; i < e->end; ++i)
                out.col[i] = p[i] ^ mask;
        } else {
            for (unsigned i = e->begin; i < e->end; ++i)
                out.col[i] = arithmetic(op, lane(a, i), lane(b, i));
        }
        fold(e, &out);
    } else if (a.col || b.col) {
        out.col = &broadcast_tag;
    }
    out.defined = a.defined & b.defined;
    if (op == AND) {
        if (fixed(b))
            out.defined |= ~b.bits;
        if (fixed(a))
            out.defined |= ~a.bits;
    } else if (op != XOR && op != OR && !known(out)) {
        out.defined = 0;
    }
    return out;
}

static Word offset(Engine *e, Word a, uint32_t n) {
    return n ? binary(e, ADD, a, scalar(n)) : a;
}

static Word low(Engine *e, Word v) {
    return binary(e, AND, v, scalar(255));
}

static Word extend(Engine *e, Word v) {
    return binary(e, ASR, binary(e, SHL, v, scalar(24)), scalar(24));
}

static Word replace_byte(Engine *e, Word orig, Word v, unsigned shift) {
    Word hi = binary(e, AND, orig, scalar(~(255u << shift)));
    Word lo = low(e, v);
    if (shift)
        lo = binary(e, SHL, lo, scalar(shift));
    Word out = binary(e, OR, hi, lo);
    out.defined = (orig.defined & ~(255u << shift)) | ((v.defined & 255) << shift);
    return out;
}

enum {
    Z = 1,
    N = 2,
    C = 4,
    V = 8
};

static uint32_t flags(Binary op, uint32_t a, uint32_t b, uint32_t v, uint32_t sign, bool arm) {
    uint32_t mask = sign | (sign - 1);
    a &= mask;
    b &= mask;
    v &= mask;
    uint32_t f = (!v ? Z : 0) | ((v & sign) ? N : 0);
    if (op == SUB) {
        if ((a < b) != arm)
            f |= C;
        if ((a ^ b) & (v ^ a) & sign)
            f |= V;
    } else if (op == ADD) {
        if (v < a)
            f |= C;
        if (~(a ^ b) & (v ^ a) & sign)
            f |= V;
    }
    return f;
}

static void set_flags(Engine *e, State *s, Binary op, Word a, Word b, Word v, unsigned width) {
    uint32_t sign = width == 1 ? 128 : UINT32_C(1) << 31;
    const bool arm = e->call->thumb;
    if (!known(v) || ((op == ADD || op == SUB) && (!known(a) || !known(b)))) {
        s->flags = (Word){0};
        return;
    }
    if (!varying(a) && !varying(b) && !varying(v)) {
        s->flags = scalar(flags(op, a.bits, b.bits, v.bits, sign, arm));
        if (a.col || b.col || v.col)
            s->flags.col = &broadcast_tag;
    } else {
        s->flags = column(e);
        if (!s->flags.col)
            return;
        if (op != ADD && op != SUB && varying(v)) {
            for (unsigned i = e->begin; i < e->end; ++i)
                s->flags.col[i] = flags(op, 0, 0, v.col[i], sign, arm);
        } else {
            for (unsigned i = e->begin; i < e->end; ++i)
                s->flags.col[i] = flags(op, lane(a, i), lane(b, i), lane(v, i), sign, arm);
        }
    }
    if (arm && op != ADD && op != SUB)
        s->flags.defined = Z | N;
}

static int xcond(unsigned id) {
    switch (id) {
    case X86_INS_JE:
    case X86_INS_SETE:
        return 0;
    case X86_INS_JNE:
    case X86_INS_SETNE:
        return 1;
    case X86_INS_JB:
    case X86_INS_SETB:
        return 2;
    case X86_INS_JAE:
    case X86_INS_SETAE:
        return 3;
    case X86_INS_JS:
        return 4;
    case X86_INS_JNS:
        return 5;
    case X86_INS_JA:
    case X86_INS_SETA:
        return 8;
    case X86_INS_JBE:
    case X86_INS_SETBE:
        return 9;
    case X86_INS_JGE:
        return 10;
    case X86_INS_JL:
        return 11;
    case X86_INS_JG:
    case X86_INS_SETG:
        return 12;
    case X86_INS_JLE:
        return 13;
    default:
        return -1;
    }
}

static bool holds(unsigned f, int cc, bool arm) {
    bool z = f & Z, n = f & N, c = f & C, v = f & V;
    bool yes;
    switch (cc >> 1) {
    case 0:
        yes = z;
        break;
    case 1:
        yes = c;
        break;
    case 2:
        yes = n;
        break;
    case 3:
        yes = v;
        break;
    case 4:
        yes = c == arm && !z;
        break;
    case 5:
        yes = n == v;
        break;
    default:
        yes = n == v && !z;
        break;
    }
    return yes != (cc & 1);
}

static Word condition(Engine *e, Word f, int cc) {
    static const unsigned need[] = {Z, C, N, V, C | Z, N | V, N | V | Z};
    if (cc < 0 || cc > 13 || (f.defined & need[cc / 2]) != need[cc / 2])
        return (Word){0};
    if (!varying(f)) {
        f.bits = holds(f.bits, cc, e->call->thumb);
        f.defined = UINT32_MAX;
        return f;
    }
    Word w = column(e);
    if (w.col)
        for (unsigned i = e->begin; i < e->end; ++i)
            w.col[i] = holds(f.col[i], cc, e->call->thumb);
    fold(e, &w);
    return w;
}

static unsigned i386_reg_args(const TfFlowCall *t) {
    return t->ecx_edx ? 2 : t->ecx ? 1 : 0;
}

/* Return PC followed by caller-cleaned stack arguments. */
static unsigned i386_frame(const TfFlowCall *t) {
    unsigned count = t->argc ? t->argc : t->buffers ? t->buffers : 1;
    return 4 * (1 + count - i386_reg_args(t));
}

/* Only the private stack frame is writable here. Declared memory buffers
 * are handled separately, and must be disjoint from the stack. */
static int slot(const Engine *e, const State *s, uint32_t addr, unsigned size, bool write) {
    const TfFlowCall *t = e->call;
    uint32_t lo = t->sp - TF_FLOW_STACK;
    Word top = s->reg[e->sp];
    uint32_t limit = t->sp + (write || t->thumb ? 0 : i386_frame(t));
    if (!fixed(top) || addr < top.bits || addr < lo || addr > limit - size ||
        (size != 1 && (size != 4 || (addr & 3))))
        return -1;
    return (int)((addr - lo) / 4);
}

/* Map a complete access to one descriptor. Even adjacent buffers remain
 * distinct. The concatenated offset is internal, never a guest address. */
static int locate(Engine *e, uint32_t addr, unsigned width, bool write) {
    const TfFlowCall *t = e->call;
    unsigned start = 0;
    for (unsigned j = 0; j < t->buffers; ++j) {
        const TfFlowBuffer *b = &t->buffer[j];
        if (b->role == 'b') {
            start += b->size;
            continue;
        }
        uint32_t off = addr - b->ptr;
        if (off < b->size && width <= b->size - off) {
            if (write && b->role == 'r') {
                reject(e, "readonly");
                return -1;
            }
            if (e->memory->images && e->source == CONCRETE) {
                unsigned step = e->state[0].step;
                for (unsigned k = start + off; k < start + off + width; ++k) {
                    if (!e->memory->first[k])
                        e->memory->first[k] = step;
                    e->memory->last[k] = step;
                }
            }
            return (int)(start + off);
        }
        start += b->size;
    }
    reject(e, "buffer_range");
    return -1;
}

static bool ready(const Shadow *m, unsigned k, Set live) {
    for (unsigned j = 0; j < G_N_ELEMENTS(live.bits); ++j)
        if (live.bits[j] & ~m->initialized[k].bits[j])
            return false;
    return true;
}

static Word read_buffer(Engine *e, State *s, Word p, unsigned width) {
    Shadow *m = s->mem;
    const TfFlowCall *t = e->call;
    const uint8_t *table = t->table.length ? t->code + t->code_size + t->helper.length : NULL;
    if (width != 1 && width != 2 && width != 4) {
        reject(e, "memory_width");
        return (Word){0};
    }
    if (fixed(p)) {
        if (width == 1 && p.bits - t->table.base < t->table.length)
            return scalar(table[p.bits - t->table.base]);
        /* An aligned load through the final NUL may use the saved end
         * of that word. Those bytes are never independent addresses. */
        unsigned logical = width;
        if (t->word_tail && width == 4 && !(p.bits & 3)) {
            uint32_t end = t->buffer[0].ptr + t->size;
            if (p.bits < end && end - p.bits < width)
                logical = end - p.bits;
        }
        int k = locate(e, p.bits, logical, false);
        if (k < 0)
            return (Word){0};
        Word v = scalar(0);
        for (unsigned j = 0; j < width; ++j) {
            if (j < logical && !ready(m, k + j, s->live)) {
                reject(e, "before_write");
                return (Word){0};
            }
            Word x = j < logical ? m->bytes[k + j] : scalar(t->tail[j - logical]);
            if (!j)
                v = x;
            else
                v = binary(e, OR, v, binary(e, SHL, x, scalar(8 * j)));
        }
        return v;
    }
    Word v = column(e);
    if (!v.col)
        return v;
    for (unsigned i = 0; i < DOMAIN; ++i) {
        v.col[i] = 0;
        if (!member(s->live, i))
            continue;
        uint32_t addr = lane(p, i);
        if (width == 1 && addr - t->table.base < t->table.length) {
            v.col[i] = table[addr - t->table.base];
            continue;
        }
        int k = locate(e, addr, width, false);
        if (k < 0)
            return (Word){0};
        for (unsigned j = 0; j < width; ++j) {
            if (!member(m->initialized[k + j], i)) {
                reject(e, "before_write");
                return (Word){0};
            }
            v.col[i] |= lane(m->bytes[k + j], i) << (8 * j);
        }
    }
    return v;
}

static bool write_buffer(Engine *e, State *s, Word p, unsigned width, Word v) {
    Shadow *m = s->mem;
    if (!known(p) || (width != 1 && width != 2 && width != 4))
        return reject(e, "memory_store");
    uint32_t mask = width == 1 ? 255 : width == 2 ? 65535 : UINT32_MAX;
    if ((v.defined & mask) != mask)
        return reject(e, "undefined_store");
    if (fixed(p)) {
        int k = locate(e, p.bits, width, true);
        if (k < 0)
            return false;
        for (unsigned j = 0; j < width; ++j) {
            Word byte = j ? binary(e, SHR, v, scalar(8 * j)) : v;
            m->bytes[k + j] = low(e, byte);
            m->initialized[k + j] = s->live;
        }
        return !e->reason;
    }

    /* Indexed writes may select different bytes in different lanes.
     * Copy each affected column once. The parent, registers and spills
     * may still reference its old contents. */
    uint8_t copied[TF_FLOW_MEMORY_BYTES];
    memset(copied, 0, e->call->size);
    for (unsigned i = 0; i < DOMAIN; ++i) {
        if (!member(s->live, i))
            continue;
        int k = locate(e, lane(p, i), width, true);
        if (k < 0)
            return false;
        for (unsigned j = 0; j < width; ++j) {
            unsigned off = k + j;
            if (!copied[off]) {
                Word old = m->bytes[off], next = column(e);
                if (!next.col)
                    return false;
                for (unsigned h = 0; h < DOMAIN; ++h)
                    next.col[h] = lane(old, h);
                m->bytes[off] = next;
                copied[off] = 1;
            }
            m->bytes[off].col[i] = (lane(v, i) >> (8 * j)) & 255;
            include(&m->initialized[off], i);
        }
    }
    return true;
}

static Word load(Engine *e, State *s, Word p, unsigned width) {
    const TfFlowCall *t = e->call;
    if (!known(p)) {
        reject(e, "undefined_address");
        return (Word){0};
    }
    if (!p.col) {
        int j = slot(e, s, p.bits, width, false);
        if (j >= 0) {
            Word w = s->stack[j];
            if (width == 4)
                return w;
            unsigned shift = 8 * (p.bits & 3);
            if (((w.defined >> shift) & 255) != 255)
                return (Word){0};
            Word v = w;
            v.defined = UINT32_MAX;
            return low(e, binary(e, SHR, v, scalar(shift)));
        }
        if (s->mem)
            return read_buffer(e, s, p, width);
        uint32_t off = p.bits - t->ptr;
        if (width != 1 || off >= t->size) {
            reject(e, "outside_input");
            return (Word){0};
        }
        if (e->source == CONCRETE && !member(e->read, off)) {
            e->first[off] = s->step;
            include(&e->read, off);
        }
        if (e->source == BATCH && e->index[off]) {
            unsigned index = e->index[off];
            if (!member(s->live, index))
                return (Word){t->input[off], UINT32_MAX, &broadcast_tag};
            Word v = column(e);
            if (v.col) {
                for (unsigned i = e->begin; i < e->end; ++i)
                    v.col[i] = t->input[off];
                v.col[index] = e->variant[index];
            }
            return v;
        }
        if (off != (unsigned)e->source)
            return scalar(t->input[off]);
        return (Word){0, UINT32_MAX, e->pool};
    }
    if (s->mem)
        return read_buffer(e, s, p, width);
    if (width != 1 || e->source == CONCRETE) {
        reject(e, "variable_frame");
        return (Word){0};
    }
    Word v = column(e);
    if (!v.col)
        return v;
    /* A path without the identity can only yield control witnesses.
     * Its address column need not contain the identity lane. */
    unsigned base = s->alternate ? 0 : lane(p, e->identity);
    for (unsigned i = e->begin; i < e->end; ++i) {
        unsigned off = lane(p, i) - t->ptr;
        if (off >= t->size && member(s->live, i)) {
            reject(e, "index_range");
            return (Word){0};
        }
        if (e->source == BATCH && i && i <= e->assigned && off == e->position[i])
            v.col[i] = e->variant[i];
        else
            v.col[i] = off == (unsigned)e->source ? i : off < t->size ? t->input[off] : 0;
        if (!s->alternate && base != lane(p, i))
            include(&s->moved, i);
    }
    return v;
}

static bool store(Engine *e, State *s, Word p, unsigned width, Word v) {
    int j = fixed(p) ? slot(e, s, p.bits, width, true) : -1;
    if (j < 0)
        return s->mem && write_buffer(e, s, p, width, v);
    s->stack[j] = width == 4 ? v : replace_byte(e, s->stack[j], v, 8 * (p.bits & 3));
    return true;
}

static bool push(Engine *e, State *s, Word v) {
    Word *sp = &s->reg[e->sp];
    *sp = offset(e, *sp, -4u);
    return store(e, s, *sp, 4, v);
}

static Word pop(Engine *e, State *s) {
    Word *sp = &s->reg[e->sp];
    Word v = load(e, s, *sp, 4);
    *sp = offset(e, *sp, 4);
    return v;
}

static bool enter(Engine *e, State *s, uint32_t dest) {
    if (s->depth == TF_FLOW_DEPTH)
        return reject(e, "call_depth");
    s->depth++;
    s->ret[s->depth] = s->pc;
    s->frame[s->depth] = s->reg[e->sp].bits;
    if (e->call->thumb)
        s->reg[14] = scalar(s->pc | 1);
    else if (!push(e, s, scalar(s->pc)))
        return false;
    if (e->source == CONCRETE) {
        e->calls++;
        if (s->depth > e->depth)
            e->depth = s->depth;
    }
    s->pc = dest;
    return true;
}

static bool leave(Engine *e, State *s, Word pc) {
    unsigned d = s->depth;
    if (!fixed(pc) || pc.bits != (s->ret[d] | (uint32_t)e->call->thumb) || !fixed(s->reg[e->sp]) ||
        s->reg[e->sp].bits != s->frame[d])
        return reject(e, "return");
    s->pc = s->ret[d];
    if (d)
        --s->depth;
    else
        s->returned = true;
    return true;
}

static int xr(unsigned r) {
    switch (r) {
    case X86_REG_EAX:
    case X86_REG_AL:
        return 0;
    case X86_REG_ECX:
    case X86_REG_CL:
        return 1;
    case X86_REG_EDX:
    case X86_REG_DL:
        return 2;
    case X86_REG_EBX:
    case X86_REG_BL:
        return 3;
    case X86_REG_ESP:
        return 4;
    case X86_REG_EBP:
        return 5;
    case X86_REG_ESI:
        return 6;
    case X86_REG_EDI:
        return 7;
    default:
        return -1;
    }
}

static Word xaddr(Engine *e, State *s, const cs_x86_op *op) {
    const x86_op_mem *m = &op->mem;
    int base = xr(m->base), idx = xr(m->index);
    if (op->type != X86_OP_MEM || base < 0 || m->segment != X86_REG_INVALID)
        return (Word){0};
    Word p = offset(e, s->reg[base], m->disp);
    if (m->index != X86_REG_INVALID) {
        if (idx < 0)
            return (Word){0};
        Word v = s->reg[idx];
        if (m->scale != 1)
            v = binary(e, MUL, v, scalar(m->scale));
        p = binary(e, ADD, p, v);
    }
    return p;
}

static Word xread(Engine *e, State *s, const cs_x86_op *o) {
    if (o->size != 1 && o->size != 4)
        return (Word){0};
    if (o->type == X86_OP_REG && o->size == 1) {
        int base = o->reg == X86_REG_AH ? 0 : o->reg == X86_REG_CH ? 1 :
                   o->reg == X86_REG_DH ? 2 : o->reg == X86_REG_BH ? 3 : -1;
        if (base >= 0)
            return low(e, binary(e, SHR, s->reg[base], scalar(8)));
    }
    if (o->type == X86_OP_IMM)
        return scalar(o->size == 1 ? o->imm & 255 : o->imm);
    if (o->type == X86_OP_MEM)
        return load(e, s, xaddr(e, s, o), o->size);
    int d = o->type == X86_OP_REG ? xr(o->reg) : -1;
    if (d < 0)
        return (Word){0};
    return o->size == 4 ? s->reg[d] : low(e, s->reg[d]);
}

static bool xwrite(Engine *e, State *s, const cs_x86_op *o, Word v) {
    if (o->type == X86_OP_MEM)
        return store(e, s, xaddr(e, s, o), o->size, v);
    if (o->type == X86_OP_REG && o->size == 1) {
        int base = o->reg == X86_REG_AH ? 0 : o->reg == X86_REG_CH ? 1 :
                   o->reg == X86_REG_DH ? 2 : o->reg == X86_REG_BH ? 3 : -1;
        if (base >= 0) {
            s->reg[base] = replace_byte(e, s->reg[base], v, 8);
            return true;
        }
    }
    int d = o->type == X86_OP_REG ? xr(o->reg) : -1;
    if (d < 0 || (o->size != 1 && o->size != 4))
        return false;
    s->reg[d] = o->size == 4 ? v : replace_byte(e, s->reg[d], v, 0);
    return true;
}

/* Linux i386 flat-address string instructions. A REP callback covers
 * the complete instruction. Execute in architectural order so that a
 * later iteration observes any aliases written by an earlier one. */
static bool xstring(Engine *e, State *s, uint8_t opcode, bool rep) {
    bool copy = opcode == 0xa4 || opcode == 0xa5;
    if ((!copy && opcode != 0xaa && opcode != 0xab) || (rep && !fixed(s->reg[1])))
        return false;
    unsigned width = (opcode & 1) ? 4 : 1;
    unsigned n = rep ? s->reg[1].bits : 1;
    if (!n)
        return true;
    if (!s->direction || !fixed(s->reg[7]) || (copy && !fixed(s->reg[6])))
        return false;
    if (n > e->call->size / width)
        return reject(e, "buffer_range");
    if (n > e->work_limit - e->work)
        return reject(e, "work_budget");
    e->work += n;
    uint32_t step = s->direction > 0 ? width : 0u - width;
    for (unsigned j = 0; j < n; ++j) {
        Word x = copy ? read_buffer(e, s, s->reg[6], width) : s->reg[0];
        if (e->reason || !write_buffer(e, s, s->reg[7], width, x))
            return false;
        if (copy)
            s->reg[6].bits += step;
        s->reg[7].bits += step;
    }
    if (rep)
        s->reg[1] = scalar(0);
    return true;
}

static bool xstep(Engine *e, State *s, const cs_insn *ins) {
    const cs_x86 *x = &ins->detail->x86;
    const cs_x86_op *o = x->operands;
    unsigned n = x->op_count, id = ins->id;
    if (id == X86_INS_NOP || (id == X86_INS_XCHG && n == 2 && o->type == X86_OP_REG &&
                              o[1].type == X86_OP_REG && o->reg == o[1].reg))
        return true;
    if (s->mem && ins->size == 1 && (id == X86_INS_CLD || id == X86_INS_STD)) {
        s->direction = id == X86_INS_CLD ? 1 : -1;
        return true;
    }
    if (s->mem && ins->size == 2 && ins->bytes[0] == 0xf3)
        return xstring(e, s, ins->bytes[1], true);
    if (s->mem && ins->size == 1 && ins->bytes[0] == 0xa4)
        return xstring(e, s, ins->bytes[0], false);
    if (s->mem && id == X86_INS_MOV && n == 2 && o[0].type == X86_OP_MEM &&
        o[0].size == 2 && o[1].type == X86_OP_REG && o[1].size == 2 &&
        x->addr_size == 4 && !x->prefix[0] && !x->prefix[1] && !x->prefix[3]) {
        int r = o[1].reg == X86_REG_AX ? 0 : o[1].reg == X86_REG_CX ? 1 :
                o[1].reg == X86_REG_DX ? 2 : o[1].reg == X86_REG_BX ? 3 :
                o[1].reg == X86_REG_SP ? 4 : o[1].reg == X86_REG_BP ? 5 :
                o[1].reg == X86_REG_SI ? 6 : o[1].reg == X86_REG_DI ? 7 : -1;
        return r >= 0 && xwrite(e, s, o, s->reg[r]);
    }
    if (x->addr_size != 4 || x->prefix[0] || x->prefix[2] || x->prefix[3])
        return false;
    /* A CS override on identity LEA padding does not access memory. */
    if (id == X86_INS_LEA && n == 2 && (!x->prefix[1] || x->prefix[1] == X86_PREFIX_CS) &&
        o->type == X86_OP_REG && o->size == 4 && o[1].type == X86_OP_MEM &&
        o[1].mem.base == o->reg && o[1].mem.index == X86_REG_INVALID && !o[1].mem.disp)
        return true;
    if (x->prefix[1])
        return false;
    if (id == X86_INS_RET && !n) {
        Word pc = pop(e, s);
        return leave(e, s, pc);
    }
    if (id == X86_INS_LEAVE && !n) {
        s->reg[4] = s->reg[5];
        s->reg[5] = pop(e, s);
        return true;
    }
    if (n == 1 && o->type == X86_OP_IMM && id == X86_INS_CALL)
        return enter(e, s, o->imm);
    if (n == 1 && o->type == X86_OP_IMM && (id == X86_INS_JMP || xcond(id) >= 0)) {
        s->pc = o->imm;
        return true;
    }
    if (id == X86_INS_PUSH && n == 1 && o->size == 4)
        return push(e, s, xread(e, s, o));
    if (id == X86_INS_POP && n == 1 && o->size == 4 && o->type == X86_OP_REG)
        return xwrite(e, s, o, pop(e, s));
    if (n == 1 && xcond(id) >= 0 && o->size == 1)
        return xwrite(e, s, o, condition(e, s->flags, xcond(id)));
    if (id == X86_INS_NEG && n == 1 && (o->size == 4 || o->size == 1)) {
        Word a = xread(e, s, o);
        Word v = binary(e, SUB, scalar(0), a);
        set_flags(e, s, SUB, scalar(0), a, v, o->size);
        return xwrite(e, s, o, v);
    }
    if (id == X86_INS_NOT && n == 1 && (o->size == 4 || o->size == 1)) {
        Word v = binary(e, XOR, xread(e, s, o), scalar(UINT32_MAX));
        return xwrite(e, s, o, v);
    }
    if (id == X86_INS_MOVZX && n == 2 && o->size == 4 &&
        o[1].type == X86_OP_REG && o[1].size == 2) {
        unsigned id16 = o[1].reg;
        int r = id16 == X86_REG_AX ? 0 : id16 == X86_REG_CX ? 1 : id16 == X86_REG_DX ? 2 :
                id16 == X86_REG_BX ? 3 : id16 == X86_REG_SP ? 4 : id16 == X86_REG_BP ? 5 :
                id16 == X86_REG_SI ? 6 : id16 == X86_REG_DI ? 7 : -1;
        return r >= 0 && xwrite(e, s, o, binary(e, AND, s->reg[r], scalar(65535)));
    }
    if (id == X86_INS_SHRD && n == 3 && o->type == X86_OP_REG && o->size == 4 &&
        o[1].type == X86_OP_REG && o[1].size == 4 && o[2].type == X86_OP_IMM) {
        unsigned count = (unsigned)o[2].imm & 31;
        if (!count)
            return true;
        Word lo = binary(e, SHR, xread(e, s, o), scalar(count));
        Word hi = binary(e, SHL, xread(e, s, o + 1), scalar(32 - count));
        Word v = binary(e, OR, lo, hi);
        set_flags(e, s, OR, lo, hi, v, 4);
        s->flags.defined &= Z | N;
        return xwrite(e, s, o, v);
    }
    if (id == X86_INS_IMUL && (n == 2 || n == 3) && o->type == X86_OP_REG &&
        o->size == 4 && o[1].size == 4 && (n == 2 || o[2].type == X86_OP_IMM)) {
        /* Signed and unsigned products agree modulo 2^32. No claim about
         * high halves or overflow flags. A consumer of those flags stops. */
        Word l = xread(e, s, o + n - 2);
        Word r = n == 3 ? scalar(o[2].imm) : xread(e, s, o + 1);
        s->flags = (Word){0};
        return xwrite(e, s, o, binary(e, MUL, l, r));
    }
    if (n == 2 && o[1].type == X86_OP_IMM &&
        (o->size == 4 || (o->size == 1 && (id == X86_INS_SHL || id == X86_INS_SHR))) &&
        (id == X86_INS_SHL || id == X86_INS_SHR || id == X86_INS_SAR ||
         id == X86_INS_ROL || id == X86_INS_ROR)) {
        unsigned count = (unsigned)o[1].imm & 31;
        if (!count)
            return true;
        bool rotate = id == X86_INS_ROL || id == X86_INS_ROR;
        Binary op = rotate ? ROR : id == X86_INS_SHL ? SHL : id == X86_INS_SHR ? SHR : ASR;
        Word a = xread(e, s, o);
        Word b = scalar(id == X86_INS_ROL ? 32 - count : count);
        Word v = binary(e, op, a, b);
        if (!rotate)
            set_flags(e, s, op, a, b, v, o->size);
        s->flags.defined &= Z | N;
        return xwrite(e, s, o, v);
    }
    bool inc = id == X86_INS_INC || id == X86_INS_DEC;
    if (n != (inc ? 1u : 2u) || (o->size != 1 && o->size != 4))
        return false;
    if (id == X86_INS_LEA)
        return xwrite(e, s, o, xaddr(e, s, o + 1));
    if (id == X86_INS_XOR && o->type == X86_OP_REG && o[1].type == X86_OP_REG &&
        o->reg == o[1].reg) {
        s->flags = scalar(Z);
        return xwrite(e, s, o, scalar(0));
    }
    Word b = inc ? scalar(1) : xread(e, s, o + 1);
    if (id == X86_INS_MOVSX && o->size == 4 && o[1].size == 1)
        return xwrite(e, s, o, extend(e, b));
    if (id == X86_INS_MOV || id == X86_INS_CMOVB || (id == X86_INS_MOVZX && o[1].size == 1))
        return xwrite(e, s, o, b);
    Word a = xread(e, s, o);
    Binary op;
    switch (id) {
    case X86_INS_INC:
    case X86_INS_ADD:
    case X86_INS_ADC:
        op = ADD;
        break;
    case X86_INS_CMP:
    case X86_INS_DEC:
    case X86_INS_SBB:
    case X86_INS_SUB:
        op = SUB;
        break;
    case X86_INS_AND:
    case X86_INS_TEST:
        op = AND;
        break;
    case X86_INS_XOR:
        op = XOR;
        break;
    case X86_INS_OR:
        op = OR;
        break;
    default:
        return false;
    }
    bool carry = id == X86_INS_ADC || id == X86_INS_SBB;
    if (carry)
        b = binary(e, ADD, b, condition(e, s->flags, 2));
    Word v = binary(e, op, a, b);
    if (carry)
        s->flags = (Word){0};
    else
        set_flags(e, s, op, a, b, v, o->size);
    if (inc)
        s->flags.defined &= ~C;
    return id == X86_INS_CMP || id == X86_INS_TEST || xwrite(e, s, o, v);
}

static int ar(unsigned r) {
    if (r == ARM_REG_SP)
        return 13;
    if (r == ARM_REG_LR)
        return 14;
    if (r == ARM_REG_PC)
        return 15;
    return r >= ARM_REG_R0 && r <= ARM_REG_R12 ? (int)(r - ARM_REG_R0) : -1;
}

static Word aread(Engine *e, State *s, const cs_arm_op *o) {
    if (o->type == ARM_OP_IMM)
        return scalar(o->imm);
    int d = o->type == ARM_OP_REG ? ar(o->reg) : -1;
    if (d < 0 || d == 15 || o->subtracted)
        return (Word){0};
    Word v = s->reg[d];
    if (o->shift.type == ARM_SFT_INVALID)
        return v;
    if (o->shift.value < 32) {
        Binary op;
        switch (o->shift.type) {
        case ARM_SFT_LSL: op = SHL; break;
        case ARM_SFT_LSR: op = SHR; break;
        case ARM_SFT_ASR: op = ASR; break;
        case ARM_SFT_ROR: op = ROR; break;
        default: return (Word){0};
        }
        return binary(e, op, v, scalar(o->shift.value));
    }
    return (Word){0};
}

/* ARM multiple and double-word transfers use the original base for
 * all addresses. Only fixed, aligned ranges in a single object qualify. */
static bool arm_transfer(Engine *e, State *s, const cs_arm *a, bool pair, bool write) {
    unsigned n = a->op_count;
    const cs_arm_op *o = a->operands;
    int base;
    uint32_t address, update;
    if (pair) {
        if ((n != 3 && n != 4) || o[2].type != ARM_OP_MEM ||
            o[2].mem.index != ARM_REG_INVALID || (n == 4 && (!a->writeback ||
            o[3].type != ARM_OP_IMM || o[2].mem.disp || o[3].subtracted)))
            return false;
        base = ar(o[2].mem.base);
        if (base < 0 || base == 13 || base == 15 || !fixed(s->reg[base]))
            return false;
        address = s->reg[base].bits + o[2].mem.disp;
        update = n == 4 ? address + o[3].imm : address;
        n = 2;
    } else {
        if (n < 2 || o[0].type != ARM_OP_REG)
            return false;
        base = ar(o[0].reg);
        if (base < 0 || base == 13 || base == 15 || !fixed(s->reg[base]))
            return false;
        ++o;
        --n;
        address = s->reg[base].bits;
        update = address + 4 * n;
    }
    if ((address & 3) || locate(e, address, 4 * n, write) < 0)
        return false;
    int prev = -1;
    for (unsigned j = 0; j < n; ++j) {
        int r = o[j].type == ARM_OP_REG ? ar(o[j].reg) : -1;
        if (r < 0 || r == 13 || r == 15 || (a->writeback && r == base) ||
            (!pair && r <= prev) || (pair && !write && r == prev))
            return false;
        prev = r;
        Word p = scalar(address + 4 * j);
        if (write) {
            if (!write_buffer(e, s, p, 4, s->reg[r]))
                return false;
        } else
            s->reg[r] = read_buffer(e, s, p, 4);
        if (e->reason)
            return false;
    }
    if (a->writeback)
        s->reg[base] = scalar(update);
    return true;
}

/* Return an offset in the concatenated snapshot, or the end sentinel.
 * A fetch must be entirely within one of the declared regions. */
static unsigned code_offset(const TfFlowCall *t, uint32_t pc, unsigned width) {
    uint32_t off = pc - t->base;
    if (off < t->code_size && width <= t->code_size - off)
        return off;
    off = pc - t->helper.base;
    if (off < t->helper.length && width <= t->helper.length - off)
        return t->code_size + off;
    return TF_FLOW_CODE;
}

static bool astep(Engine *e, State *s, const cs_insn *ins, bool predicated) {
    const cs_arm *a = &ins->detail->arm;
    const cs_arm_op *o = a->operands;
    unsigned n = a->op_count, id = ins->id;
    /* Some decoder versions expose the 16-bit NOP as HINT #0. */
    if (id == ARM_INS_NOP || (ins->size == 2 && ins->bytes[0] == 0 && ins->bytes[1] == 0xbf))
        return true;
    if (id == ARM_INS_IT && !predicated && ins->size == 2 && (ins->bytes[0] & 15)) {
        s->it = ins->bytes[0];
        return true;
    }
    if (n == 1 && id == ARM_INS_BL && o->type == ARM_OP_IMM)
        return enter(e, s, o->imm);
    if (n == 1 && id == ARM_INS_BX && o->type == ARM_OP_REG && o->reg == ARM_REG_LR)
        return leave(e, s, s->reg[14]);
    if ((id == ARM_INS_B && n == 1) || ((id == ARM_INS_CBZ || id == ARM_INS_CBNZ) && n == 2)) {
        if (o[n - 1].type != ARM_OP_IMM)
            return false;
        s->pc = o[n - 1].imm;
        return true;
    }
    if (s->mem && (id == ARM_INS_LDRD || id == ARM_INS_STRD))
        return arm_transfer(e, s, a, true, id == ARM_INS_STRD);
    if (s->mem && (id == ARM_INS_LDM || id == ARM_INS_STM))
        return arm_transfer(e, s, a, false, id == ARM_INS_STM);
    /* A single-register Thumb-2 POP can decode as LDR.W Rt,[sp],#4. */
    if (id == ARM_INS_LDR && n == 3 && a->writeback &&
        o[0].type == ARM_OP_REG &&
        o[1].type == ARM_OP_MEM && o[1].mem.base == ARM_REG_SP &&
        o[1].mem.index == ARM_REG_INVALID && !o[1].mem.disp &&
        o[2].type == ARM_OP_IMM && o[2].imm == 4 && !o[2].subtracted) {
        id = ARM_INS_POP;
        n = 1;
    }
    if (id == ARM_INS_PUSH || id == ARM_INS_POP) {
        for (unsigned j = 0; j < n; ++j) {
            unsigned k = id == ARM_INS_PUSH ? n - 1 - j : j;
            int r = o[k].type == ARM_OP_REG ? ar(o[k].reg) : -1;
            if (r < 0 || r == 13)
                return false;
            if (id == ARM_INS_PUSH) {
                if (r == 15 || !push(e, s, s->reg[r]))
                    return false;
            } else {
                Word w = pop(e, s);
                if (r == 15)
                    return j == n - 1 && leave(e, s, w);
                s->reg[r] = w;
            }
        }
        return true;
    }
    int d = n && o->type == ARM_OP_REG ? ar(o->reg) : -1;
    if ((id == ARM_INS_SMLABB || id == ARM_INS_SMULBB) && d >= 0 && d < 15 &&
        n == (id == ARM_INS_SMLABB ? 4u : 3u)) {
        /* Signed bottom halves, modulo 2^32. No instruction consuming
         * the sticky saturation bit is modelled. */
        Word x = aread(e, s, o + 1), y = aread(e, s, o + 2);
        Word a16 = binary(e, ASR, binary(e, SHL, x, scalar(16)), scalar(16));
        Word b16 = binary(e, ASR, binary(e, SHL, y, scalar(16)), scalar(16));
        Word v = binary(e, MUL, a16, b16);
        if (n == 4)
            v = binary(e, ADD, v, aread(e, s, o + 3));
        s->reg[d] = v;
        return true;
    }
    if (id == ARM_INS_MLA && d >= 0 && d < 15 && n == 4 && !a->update_flags) {
        Word product = binary(e, MUL, aread(e, s, o + 1), aread(e, s, o + 2));
        s->reg[d] = binary(e, ADD, product, aread(e, s, o + 3));
        return true;
    }
    if (id == ARM_INS_UBFX && d >= 0 && d < 15 && n == 4 &&
        o[2].type == ARM_OP_IMM && o[3].type == ARM_OP_IMM) {
        unsigned shift = o[2].imm, width = o[3].imm;
        if (!width || shift >= 32 || width > 32 - shift)
            return false;
        Word v = binary(e, SHR, aread(e, s, o + 1), scalar(shift));
        s->reg[d] = binary(e, AND, v, scalar(UINT32_MAX >> (32 - width)));
        return true;
    }
    if (d < 0 || d == 15 || (n != 2 && n != 3))
        return false;
    if (o[1].type == ARM_OP_MEM) {
        const cs_arm_op *m = o + 1;
        int base = ar(m->mem.base);
        if (base == 15 && id == ARM_INS_LDR && n == 2 && !a->writeback &&
            m->mem.index == ARM_REG_INVALID && m->shift.type == ARM_SFT_INVALID) {
            /* Literal pools belong to the immutable, hashed code snapshot. */
            const TfFlowCall *t = e->call;
            int64_t address = ((ins->address + 4) & ~INT64_C(3));
            address += m->mem.disp;
            if (address < 0 || address > UINT32_MAX || (address & 3))
                return reject(e, "literal_range");
            unsigned off = code_offset(t, address, 4);
            if (off == TF_FLOW_CODE)
                return reject(e, "literal_range");
            uint32_t literal;
            memcpy(&literal, t->code + off, sizeof(literal));
            s->reg[d] = scalar(GUINT32_FROM_LE(literal));
            return true;
        }
        bool scaled = m->shift.type == ARM_SFT_LSL && m->shift.value <= 3 &&
                      m->mem.index != ARM_REG_INVALID && !a->writeback;
        if (base < 0 || base == 15 || (m->shift.type != ARM_SFT_INVALID && !scaled) ||
            m->mem.lshift || m->mem.scale != 1 || (a->writeback && base == d))
            return false;
        Word p = offset(e, s->reg[base], m->mem.disp);
        if (m->mem.index != ARM_REG_INVALID) {
            int idx = ar(m->mem.index);
            if (idx < 0 || idx == 15 || m->subtracted)
                return false;
            Word index = s->reg[idx];
            if (scaled)
                index = binary(e, SHL, index, scalar(m->shift.value));
            p = binary(e, ADD, p, index);
        }
        if (n == 3 && (!a->writeback || o[2].type != ARM_OP_IMM))
            return false;
        if (a->writeback)
            s->reg[base] = n == 3 ? offset(e, p, o[2].imm) : p;
        if (id == ARM_INS_STR)
            return store(e, s, p, 4, s->reg[d]);
        if (id == ARM_INS_STRB)
            return store(e, s, p, 1, s->reg[d]);
        if (s->mem && id == ARM_INS_STRH)
            return store(e, s, p, 2, s->reg[d]);
        if (s->mem && id == ARM_INS_LDRH) {
            s->reg[d] = load(e, s, p, 2);
            return true;
        }
        if (id != ARM_INS_LDR && id != ARM_INS_LDRB && id != ARM_INS_LDRSB)
            return false;
        Word w = load(e, s, p, id == ARM_INS_LDR ? 4 : 1);
        s->reg[d] = id == ARM_INS_LDRSB ? extend(e, w) : w;
        return true;
    }
    if (a->writeback)
        return false;
    Word l = aread(e, s, o + n - 2), r = aread(e, s, o + n - 1);
    Binary op = AND;
    Word w;
    switch (id) {
    case ARM_INS_MOV:
#if CS_API_MAJOR >= 5
    case ARM_INS_MOVS:
#endif
    case ARM_INS_MOVW:
        w = r;
        break;
    case ARM_INS_MOVT:
        if (!fixed(r) || r.bits > 65535)
            return false;
        w = binary(e, OR, binary(e, AND, l, scalar(65535)), scalar(r.bits << 16));
        break;
    case ARM_INS_MUL:
        w = binary(e, MUL, l, r);
        break;
    case ARM_INS_CLZ:
        w = binary(e, CLZ, r, scalar(0));
        break;
    case ARM_INS_MVN:
        w = binary(e, XOR, r, scalar(UINT32_MAX));
        break;
    case ARM_INS_UXTH:
        w = binary(e, AND, r, scalar(65535));
        break;
    case ARM_INS_UXTB:
        w = low(e, r);
        break;
    case ARM_INS_SXTB:
        w = extend(e, r);
        break;
    case ARM_INS_ADD:
    case ARM_INS_ADDW:
        op = ADD;
        w = binary(e, op, l, r);
        break;
    case ARM_INS_RSB: {
        Word tmp = l;
        l = r;
        r = tmp;
        op = SUB;
        w = binary(e, op, l, r);
        break;
    }
    case ARM_INS_SUB:
    case ARM_INS_SUBW:
    case ARM_INS_CMP:
        op = SUB;
        w = binary(e, op, l, r);
        break;
    case ARM_INS_BIC:
        r = binary(e, XOR, r, scalar(UINT32_MAX));
        w = binary(e, AND, l, r);
        break;
    case ARM_INS_TST:
    case ARM_INS_AND:
        w = binary(e, op, l, r);
        break;
    case ARM_INS_EOR:
        op = XOR;
        w = binary(e, op, l, r);
        break;
    case ARM_INS_ORR:
        op = OR;
        w = binary(e, op, l, r);
        break;
    case ARM_INS_LSL:
    case ARM_INS_LSR:
    case ARM_INS_ASR:
    case ARM_INS_ROR:
        if (!fixed(r) || r.bits >= 32)
            return false;
        op = id == ARM_INS_LSL ? SHL : id == ARM_INS_LSR ? SHR : id == ARM_INS_ASR ? ASR : ROR;
        w = binary(e, op, l, r);
        break;
    default:
        return false;
    }
    bool compare = id == ARM_INS_CMP || id == ARM_INS_TST;
    if (compare || (a->update_flags && (!predicated || ins->size == 4)))
        set_flags(e, s, op, l, r, w, 4);
    if (!compare)
        s->reg[d] = w;
    return true;
}

/* Return a mask of the lanes executing this operation. For Thumb this
 * includes IT slots: the condition bits shift after every slot, even a
 * skipped one. Comparisons in one block may replace the flags. */
static Word enabled(Engine *e, State *s, const cs_insn *ins) {
    if (!e->call->thumb) {
        const cs_x86 *x = &ins->detail->x86;
        /* A memory-source CMOV also reads when the condition is false.
         * Only the register form can use the existing lane predicate. */
        if (ins->id == X86_INS_CMOVB) {
            const cs_x86_op *o = x->operands;
            if (x->op_count != 2 || o[0].type != X86_OP_REG || o[1].type != X86_OP_REG ||
                o[0].size != 4 || o[1].size != 4 || x->addr_size != 4 ||
                x->prefix[0] || x->prefix[1] || x->prefix[2] || x->prefix[3]) {
                reject(e, "unsupported_operation");
                return (Word){0};
            }
            return condition(e, s->flags, 2);
        }
        int cc = xcond(ins->id);
        if (cc >= 0 && x->op_count == 1 && x->operands->type == X86_OP_IMM)
            return condition(e, s->flags, cc);
        return scalar(1);
    }
    const cs_arm *a = &ins->detail->arm;
    if (s->it) {
        int cc = s->it >> 4;
        s->it = (s->it & 7) ? (s->it & 224) | ((s->it << 1) & 31) : 0;
        return condition(e, s->flags, cc);
    }
    if (ins->id == ARM_INS_CBZ || ins->id == ARM_INS_CBNZ) {
        Word v = aread(e, s, a->operands);
        if (!known(v))
            return (Word){0};
        Word z = scalar(!v.bits);
        if (varying(v)) {
            z = column(e);
            if (!z.col)
                return z;
            for (unsigned i = e->begin; i < e->end; ++i)
                z.col[i] = !v.col[i];
        } else if (v.col) {
            z.col = &broadcast_tag;
        }
        return ins->id == ARM_INS_CBZ ? z : binary(e, XOR, z, scalar(1));
    }
    if (ins->id == ARM_INS_B && a->cc != ARM_CC_AL)
        return condition(e, s->flags, (int)a->cc - 1);
    return scalar(1);
}

/* Each source byte gets its own exhaustive column. Test the final bytes
 * rather than unioning stores: a later overwrite can erase a dependence.
 * The identity lane has to match both real snapshots and the return. */
static bool finish_memory(Engine *e, const State *s) {
    const TfFlowCall *t = e->call;
    Memory *mem = e->memory;
    bool concrete = e->source == CONCRETE;
    if (concrete && (s->step != t->steps || !fixed(s->reg[0]) || s->reg[0].bits != t->value))
        return reject(e, "value_mismatch");
    for (unsigned k = 0; k < t->size; ++k) {
        if (!ready(s->mem, k, s->live))
            return reject(e, "partial_output");
        if (concrete && (!fixed(s->mem->bytes[k]) || s->mem->bytes[k].bits != t->output[k]))
            return reject(e, "snapshot_mismatch");
    }
    if (concrete)
        return true;
    for (unsigned i = 0; i < DOMAIN; ++i) {
        if (!member(s->live, i))
            continue;
        if (member(e->covered, i))
            return reject(e, "duplicate_lane");
        include(&e->covered, i);
        e->finished++;
    }

    /* Most output bytes are constants for this source. Only inspect the
     * lanes of a differing scalar or a column, and stop at one witness.
     * Always check the identity even if a sibling already found a witness. */
    bool identity = member(s->live, e->identity);
    for (unsigned k = 0; k < t->size + 4; ++k) {
        Word x;
        unsigned expected, shift = 0;
        if (k < t->size) {
            char role = t->buffer[mem->owner[k]].role;
            if (role == 'r' || role == 'b')
                continue;
            x = s->mem->bytes[k];
            expected = t->output[k];
        } else {
            x = s->reg[0];
            shift = 8 * (k - t->size);
            expected = (t->value >> shift) & 255;
        }
        if (!varying(x) && ((x.bits >> shift) & 255) == expected)
            continue;
        if (identity && ((lane(x, e->identity) >> shift) & 255) != expected)
            return reject(e, "identity_lane");
        if (mem->witness[k])
            continue;
        for (unsigned i = 0; i < DOMAIN; ++i)
            if (member(s->live, i) && ((lane(x, i) >> shift) & 255) != expected) {
                mem->witness[k] = i + 1;
                break;
            }
    }
    return true;
}

static bool save_row(Engine *e, unsigned source) {
    Memory *m = e->memory;
    for (unsigned k = 0; k < e->call->size + 4; ++k) {
        if (!m->witness[k])
            continue;
        if (m->count == m->capacity) {
            if (m->capacity == MEMORY_EDGES)
                return reject(e, "edge_budget");
            unsigned capacity = m->capacity ? m->capacity * 2 : 256;
            Edge *p = g_try_realloc(m->edges, capacity * sizeof(*p));
            if (!p)
                return reject(e, "allocation");
            m->edges = p;
            m->capacity = capacity;
        }
        m->edges[m->count++] = (Edge){source, k, m->witness[k] - 1};
        m->witness[k] = 0;
    }
    return true;
}

static bool memory_layout(const TfFlowCall *t) {
    if (!t->buffers || t->buffers > TF_FLOW_BUFFERS || !t->output || !t->extended || t->batch)
        return false;
    if (t->word_tail && (!t->argc || t->buffers != 1 || t->buffer[0].role != 'r' ||
                         t->buffer[0].frozen != 1 || !t->size || t->input[t->size - 1] ||
                         t->output[t->size - 1]))
        return false;
    if (t->argc > TF_FLOW_BUFFERS || (t->ecx_edx && t->ecx) ||
        (i386_reg_args(t) && (t->thumb || t->argc < i386_reg_args(t))))
        return false;
    unsigned args = t->thumb ? (t->argc ? 0 : 8) : i386_frame(t);
    if ((t->sp & 3) || t->sp > UINT32_MAX - args ||
        tf_flow_overlaps(t->helper, t->sp - TF_FLOW_STACK, t->sp + args) ||
        tf_flow_overlaps(t->table, t->sp - TF_FLOW_STACK, t->sp + args) ||
        (t->base < t->sp + args && t->base + t->code_size > t->sp - TF_FLOW_STACK))
        return false;
    unsigned n = 0;
    bool source = false, output = false;
    for (unsigned j = 0; j < t->buffers; ++j) {
        const TfFlowBuffer *b = &t->buffer[j];
        if (!b->size || b->size > t->size - n || b->frozen >= b->size ||
            (b->frozen && (b->role != 'r' || !t->argc)))
            return false;
        if (b->role == 'b') {
            if (!t->argc || b->size != 1 || b->ptr)
                return false;
            source = true;
            ++n;
            continue;
        }
        if (!b->ptr || b->ptr > UINT32_MAX - b->size ||
            (b->role != 'r' && b->role != 'm' && b->role != 'w'))
            return false;
        uint32_t end = b->ptr + b->size;
        if (t->word_tail) {
            if (end > UINT32_MAX - 3)
                return false;
            end = (end + 3u) & ~3u;
        }
        if ((b->ptr < t->sp + args && end > t->sp - TF_FLOW_STACK) ||
            tf_flow_overlaps(t->helper, b->ptr, end) ||
            tf_flow_overlaps(t->table, b->ptr, end) ||
            (b->ptr < t->base + t->code_size && end > t->base))
            return false;
        for (unsigned k = 0; k < j; ++k)
            if (b->ptr < t->buffer[k].ptr + t->buffer[k].size && end > t->buffer[k].ptr)
                return false;
        source |= b->role != 'w';
        output |= b->role != 'r';
        n += b->size;
    }
    unsigned declared = 0;
    for (unsigned j = 0; j < t->argc; ++j) {
        const TfFlowArgument *a = &t->argv[j];
        if (a->kind == 'i')
            continue;
        if (a->buffer >= t->buffers)
            return false;
        const TfFlowBuffer *b = &t->buffer[a->buffer];
        if (a->kind == 'p') {
            if (a->buffer >= declared || b->role == 'b')
                return false;
        } else if (a->kind != b->role || a->buffer != declared++)
            return false;
        if (a->kind != 'b' && (a->offset >= b->size || a->value != b->ptr + a->offset))
            return false;
    }
    return n == t->size && source && (t->argc ? declared == t->buffers : output);
}

/* Allocate only the depths actually reached and reuse them across rows. */
static bool memory_frame(Engine *e, State *s, unsigned depth) {
    Shadow *m = &e->memory->frames[depth];
    if (!m->bytes) {
        m->bytes = g_try_malloc_n(e->call->size, sizeof(Word));
        m->initialized = g_try_malloc_n(e->call->size, sizeof(Set));
        if (!m->bytes || !m->initialized)
            return reject(e, "allocation");
    }
    s->mem = m;
    return true;
}

static void memory_init(Engine *e, State *s) {
    const TfFlowCall *t = e->call;
    unsigned k = 0;
    for (unsigned j = 0; j < t->buffers; ++j) {
        const TfFlowBuffer *b = &t->buffer[j];
        if (!t->argc) {
            if (t->thumb)
                s->reg[j] = scalar(b->ptr);
            else
                s->stack[STACK_WORDS + 1 + j] = scalar(b->ptr);
        }
        for (unsigned off = 0; off < b->size; ++off, ++k) {
            bool output_only = b->role == 'w';
            s->mem->initialized[k] = output_only ? (Set){{0}} : s->live;
            s->mem->bytes[k] = scalar(output_only ? 0 : t->input[k]);
            if (e->source == (int)k)
                s->mem->bytes[k] = (Word){0, UINT32_MAX, e->pool};
        }
    }
    for (unsigned j = 0; j < t->argc; ++j) {
        const TfFlowArgument *a = &t->argv[j];
        Word v = scalar(a->value);
        if (a->kind == 'b' && e->source >= 0 && e->memory->owner[e->source] == a->buffer)
            v = replace_byte(e, v, s->mem->bytes[e->source], 0);
        if (t->thumb)
            s->reg[j] = v;
        else if (j < i386_reg_args(t))
            s->reg[1 + j] = v;
        else
            s->stack[STACK_WORDS + 1 + j - i386_reg_args(t)] = v;
    }
}

/* Buffer indices are zero-based. Destination -1 denotes a byte of the
 * little-endian return value. An error never publishes partial edges. */
static void report_memory(const Engine *e, bool ok, const char *input, const char *code) {
    const TfFlowCall *t = e->call;
    const Memory *m = e->memory;
    char *output = g_compute_checksum_for_data(G_CHECKSUM_SHA256, t->output, t->size);
    GString *line = g_string_sized_new(512);
    g_string_append_printf(line,
        "[DTA-MEM] {\"version\":%u,\"status\":\"%s\",\"entry\":%u,\"pc\":%u,"
        "\"value\":%u,\"steps\":%u,\"at\":%u,\"work\":%u,\"splits\":%u,"
        "\"exhaustive\":%u,\"peak_columns\":%u,\"collections\":%u,"
        "\"input\":\"%s\",\"output\":\"%s\",\"code\":\"%s\",\"buffers\":[",
        t->argc ? 2u : 1u, ok ? "verified" : e->reason ? e->reason : "unsupported",
        t->entry, t->exit_pc,
        t->value, t->steps, e->at, e->work, e->split, e->exhaustive, e->peak,
        e->collections, input, output, code);
    for (unsigned j = 0; j < t->buffers; ++j) {
        const TfFlowBuffer *b = &t->buffer[j];
        g_string_append_printf(line, "%s{\"role\":\"%c\",\"size\":%u,\"ptr\":%u}",
                               j ? "," : "", b->role, b->size, b->ptr);
    }
    if (t->argc) {
        g_string_append(line, "],\"arguments\":[");
        for (unsigned j = 0; j < t->argc; ++j) {
            const TfFlowArgument *a = &t->argv[j];
            g_string_append_printf(line, "%s[\"%c\",%u,%u,%u]", j ? "," : "",
                                   a->kind, a->value, a->buffer, a->offset);
        }
        g_string_append(line, "],\"frozen\":[");
        for (unsigned j = 0; j < t->buffers; ++j)
            g_string_append_printf(line, "%s%u", j ? "," : "", t->buffer[j].frozen);
    }
    g_string_append_c(line, ']');
    if (t->ecx_edx)
        g_string_append(line, ",\"ecx_edx\":true");
    if (t->ecx)
        g_string_append(line, ",\"ecx\":true");
    if (t->word_tail)
        g_string_append_printf(line, ",\"word_tail\":true,\"tail_size\":%u",
                               -(t->buffer[0].ptr + t->size) & 3u);
    if (t->match_caller)
        g_string_append_printf(line, ",\"match_caller\":true,\"skipped_callers\":%u",
                               t->skipped_callers);
    if (t->helper.length) {
        char *hash = g_compute_checksum_for_data(G_CHECKSUM_SHA256, t->code + t->code_size,
                                                  t->helper.length);
        g_string_append_printf(line, ",\"helper_base\":%u,\"helper_length\":%u,\"helper_code\":\"%s\"",
                               t->helper.base, t->helper.length, hash);
        g_free(hash);
    }
    if (t->table.length) {
        const uint8_t *table = t->code + t->code_size + t->helper.length;
        char *hash = g_compute_checksum_for_data(G_CHECKSUM_SHA256, table, t->table.length);
        g_string_append_printf(line, ",\"table_base\":%u,\"table_length\":%u,\"table_sha256\":\"%s\"",
                               t->table.base, t->table.length, hash);
        g_free(hash);
    }
    g_string_append(line, ",\"edges\":[");
    for (unsigned i = 0; ok && i < m->count; ++i) {
        const Edge *edge = &m->edges[i];
        unsigned a = edge->src, b = edge->dst;
        int dest = b < t->size ? m->owner[b] : -1;
        unsigned off = b < t->size ? m->offset[b] : b - t->size;
        g_string_append_printf(line, "%s[%u,%u,%d,%u,%u]", i ? "," : "",
                               (unsigned)m->owner[a], (unsigned)m->offset[a], dest, off,
                               (unsigned)edge->value);
    }
    g_string_append(line, "]}");
    fprintf(t->report, "%s\n", line->str);
    g_string_free(line, true);
    g_free(output);
}

static bool finish(Engine *e, const State *s) {
    const TfFlowCall *t = e->call;
    Word result = s->reg[0];
    if (s->it || s->depth || !known(result))
        return reject(e, "undefined_return");
    if (s->mem)
        return finish_memory(e, s);
    if (e->source == CONCRETE)
        return (s->step == t->steps && fixed(result) && result.bits == t->value) ||
               reject(e, "value_mismatch");

    /* Classify witnesses by path, then by address: a changed
     * decision, an address change on the same path, or a changed value
     * with identical decisions and addresses. A root may have several
     * witnesses. The measured result is their union. */
    for (unsigned i = e->begin; i < e->end; ++i) {
        if (!member(s->live, i))
            continue;
        if (member(e->covered, i))
            return reject(e, "duplicate_lane");
        include(&e->covered, i);
        e->finished++;
        if (lane(result, i) == t->value)
            continue;
        if (i == e->identity || (e->source == BATCH && i > e->assigned))
            return reject(e, "identity_lane");
        unsigned offset = e->source == BATCH ? e->position[i] : (unsigned)e->source;
        if (!member(e->witnessed, offset)) {
            e->witness[offset] = e->source == BATCH ? e->variant[i] : i;
            include(&e->witnessed, offset);
        }
        if (s->alternate)
            include(&e->control, offset);
        else if (member(s->moved, i))
            include(&e->address, offset);
        else
            include(&e->data, offset);
    }
    return true;
}

static bool execute_step(Engine *e, State *s, const cs_insn *ins, bool predicated) {
    const TfFlowCall *t = e->call;
    if (t->thumb ? !astep(e, s, ins, predicated) : !xstep(e, s, ins))
        return reject(e, "unsupported_operation");
    if (e->reason)
        return false;
    Word top = s->reg[e->sp];
    if (!fixed(top) || top.bits < t->sp - TF_FLOW_STACK || (top.bits & 3) ||
        top.bits > t->sp + (!t->thumb && s->returned ? 4 : 0))
        return reject(e, "stack");
    return true;
}

/* A concrete checkpoint has no symbolic operands. Store its byte image
 * packed, with 256 for an uninitialized output. A substitution cannot
 * change the prefix before the first access (including a blind write). */
static void checkpoint(Engine *e, const State *s) {
    unsigned index = s->step / e->stride;
    e->snapshots[index] = *s;
    if (!s->mem)
        return;
    uint16_t *image = e->memory->images + index * e->call->size;
    for (unsigned k = 0; k < e->call->size; ++k)
        image[k] = member(s->mem->initialized[k], 0) ? s->mem->bytes[k].bits : DOMAIN;
}

static void restore_memory(Engine *e, State *s, unsigned source) {
    Memory *m = e->memory;
    unsigned first = m->first[source];
    unsigned index = first ? (first - 1) / e->stride : 0;
    *s = e->snapshots[index];
    const uint16_t *image = m->images + index * e->call->size;
    for (unsigned k = 0; k < e->call->size; ++k) {
        s->mem->bytes[k] = scalar(image[k] & 255);
        s->mem->initialized[k] = image[k] == DOMAIN ? (Set){{0}} : s->live;
    }
    s->mem->bytes[source] = (Word){0, UINT32_MAX, e->pool};
}

/* The concrete suffix is reusable only when the complete processor
 * state matches and every byte it will touch is identical in all live
 * lanes. Inductively, all remaining accesses and branches then match.
 * Keep earlier changes to bytes outside the suffix, including mutations
 * never read by the guest. Diverging lanes otherwise keep executing. */
static bool reuse_suffix(const Engine *e, State *s) {
    const TfFlowCall *t = e->call;
    const Memory *m = e->memory;
    unsigned index = s->step / e->stride;
    const State *ref = &e->snapshots[index];
    if (s->pc != ref->pc || s->it != ref->it || s->depth != ref->depth ||
        s->direction != ref->direction ||
        memcmp(s->reg, ref->reg, sizeof(s->reg)) ||
        memcmp(&s->flags, &ref->flags, sizeof(s->flags)) ||
        memcmp(s->stack, ref->stack, sizeof(s->stack)) ||
        memcmp(s->ret, ref->ret, sizeof(s->ret)) ||
        memcmp(s->frame, ref->frame, sizeof(s->frame)))
        return false;
    const uint16_t *image = m->images + index * t->size;
    for (unsigned k = 0; k < t->size; ++k) {
        if (m->last[k] <= s->step)
            continue;
        Word w = s->mem->bytes[k];
        if (image[k] == DOMAIN) {
            if (any(s->mem->initialized[k]))
                return false;
        } else if (!fixed(w) || w.bits != image[k] || !ready(s->mem, k, s->live))
            return false;
    }
    for (unsigned k = 0; k < t->size; ++k) {
        if (m->last[k] > s->step) {
            s->mem->bytes[k] = scalar(t->output[k]);
            s->mem->initialized[k] = s->live;
        }
    }
    s->reg[0] = scalar(t->value);
    s->depth = s->it = 0;
    return true;
}

static bool walk(Engine *e, unsigned depth) {
    const TfFlowCall *t = e->call;
    State *s = &e->state[depth];
    unsigned floor = e->used;
    while (!s->returned) {
        e->at = s->pc;
        if (s->mem && e->snapshots && e->source >= 0 && s->step < t->steps &&
            s->step % e->stride == 0 && s->step >= e->memory->first[e->source] &&
            reuse_suffix(e, s))
            return finish(e, s);
        if (s->step >= e->step_limit || ++e->work > e->work_limit)
            return reject(e, "work_budget");
        if (t->extended && e->used >= e->columns - e->reserve)
            compact_columns(e, s, floor);
        unsigned ix = code_offset(t, s->pc, 1);
        if (ix == TF_FLOW_CODE || !e->op[ix])
            return reject(e, "code_range");
        const cs_insn *ins = e->op[ix];
        if (e->source == CONCRETE) {
            if (s->step >= t->steps || t->path[s->step] != s->pc)
                return reject(e, "path_mismatch");
            /* Snapshot before PC advance, writeback and Thumb IT changes.
             * Concrete state contains no pointers into the column pool. */
            if (e->snapshots && s->step % e->stride == 0)
                checkpoint(e, s);
            if (e->seen[ix])
                e->repeated++;
            e->seen[ix] = 1;
        }
        s->step++;
        s->pc += ins->size;
        bool predicated = s->it != 0;
        Word test = enabled(e, s, ins);
        if (!known(test) || e->reason)
            return reject(e, "flags");
        if (varying(test)) {
            if (e->source == CONCRETE)
                return reject(e, "unexpected_column");
            Set yes = {{0}}, no = {{0}};
            unsigned ny = 0, nn = 0;
            for (unsigned j = e->begin; j < e->end; ++j)
                if (member(s->live, j)) {
                    if (test.col[j]) {
                        include(&yes, j);
                        ny++;
                    } else {
                        include(&no, j);
                        nn++;
                    }
                }
            if (!any(yes))
                continue;
            if (any(no)) {
                if (depth == SPLITS)
                    return reject(e, "split_budget");
                e->split++;
                /* Recurse on the smaller partition in wide mode. A long
                 * chain of tests can then drop one lane per instruction
                 * without growing the host stack linearly. */
                bool take = t->extended && ny < nn;
                State *child = &e->state[depth + 1];
                /* Do not pin a nearly full arena for the whole child. The
                 * condition has been consumed and only State is live here. */
                if ((t->batch || s->mem) && e->used > e->columns / 2)
                    compact_columns(e, s, floor);
                *child = *s;
                if (s->mem) {
                    if (!memory_frame(e, child, depth + 1))
                        return false;
                    memcpy(child->mem->bytes, s->mem->bytes, t->size * sizeof(Word));
                    memcpy(child->mem->initialized, s->mem->initialized, t->size * sizeof(Set));
                }
                child->live = take ? yes : no;
                child->alternate = !member(child->live, e->identity);
                s->live = take ? no : yes;
                s->alternate = !member(s->live, e->identity);
                unsigned mark = e->used;
                select_lanes(e, child->live);
                if (take && !execute_step(e, child, ins, predicated))
                    return false;
                if (!walk(e, depth + 1))
                    return false;
                select_lanes(e, s->live);
                e->used = mark;
                e->at = ins->address;
                if (take)
                    continue;
            }
        } else if (!test.bits)
            continue;
        if (!execute_step(e, s, ins, predicated))
            return false;
    }
    return finish(e, s);
}

static bool run_column(Engine *e, int source) {
    const TfFlowCall *t = e->call;
    e->source = source;
    e->identity = source < 0 ? 0 : t->input[source];
    e->begin = 0;
    e->end = DOMAIN;
    e->finished = 0;
    e->covered = (Set){{0}};
    e->used = 1;
    State *s = &e->state[0];
    memset(s, 0, sizeof(*s));
    memset(&s->live, 255, sizeof(s->live));
    s->pc = t->entry;
    s->reg[e->sp] = scalar(t->sp);
    s->ret[0] = t->exit_pc;
    s->frame[0] = t->sp + (t->thumb ? 0 : 4);
    if (t->thumb) {
        s->reg[0] = scalar(t->ptr);
        s->reg[14] = scalar(t->exit_pc | 1);
    } else {
        /* SysV i386 requires DF clear on entry to an ABI call. Leave the
         * direction unknown for raw memory profiles until CLD or STD. */
        if (t->argc)
            s->direction = 1;
        s->stack[STACK_WORDS] = scalar(t->exit_pc);
        if (!e->memory)
            s->stack[STACK_WORDS + 1] = scalar(t->ptr);
    }
    if (e->memory) {
        if (!memory_frame(e, s, 0))
            return false;
        /* A scalar substitution starts in a register or argument slot,
         * so there is no memory-access prefix to skip. */
        if (source >= 0 && e->snapshots && t->buffer[e->memory->owner[source]].role != 'b')
            restore_memory(e, s, source);
        else
            memory_init(e, s);
    }
    /* Before a byte's first read, every substitution for it has the
     * concrete history. Keep absolute step counts for the path limit. */
    if (!e->memory && source >= 0 && e->snapshots && e->first[source])
        *s = e->snapshots[(e->first[source] - 1) / e->stride];
    if (!walk(e, 0))
        return false;
    return source == CONCRETE || e->finished == DOMAIN || reject(e, "incomplete_partition");
}

static bool analyze(Engine *e) {
    const TfFlowCall *t = e->call;
    e->sp = t->thumb ? 13 : 4;
    for (unsigned i = 0; i < DOMAIN; ++i)
        e->pool[i] = i;
    if (e->memory) {
        unsigned k = 0;
        for (unsigned j = 0; j < t->buffers; ++j)
            for (unsigned off = 0; off < t->buffer[j].size; ++off, ++k) {
                e->memory->owner[k] = j;
                e->memory->offset[k] = off;
            }
    }
    if (!run_column(e, CONCRETE))
        return false;
    if (e->memory) {
        /* A mutable byte left untouched still affects its final value.
         * Exhaust every source, even if the concrete path did not read it. */
        for (unsigned k = 0; k < t->size; ++k) {
            const TfFlowBuffer *b = &t->buffer[e->memory->owner[k]];
            if (b->role == 'w' || e->memory->offset[k] >= b->size - b->frozen)
                continue;
            e->exhaustive++;
            if (!run_column(e, k) || !save_row(e, k))
                return false;
        }
        return true;
    }

    /* Lane zero is the concrete input. Every other active lane changes
     * exactly one byte, consistently across repeated and indexed reads.
     * A differing return proves membership in the union, never absence. */
    if (t->batch) {
        /* Low and high bit flips isolate magnitude and sign/threshold
         * effects. Zero additionally exercises sentinel-based scans.
         * Never infer a negative from this candidate schedule. */
        for (unsigned pass = 0; pass < 3; ++pass) {
            unsigned off = 0;
            while (off < t->size) {
                unsigned n = 0;
                memset(e->index, 0, sizeof(e->index));
                for (; off < t->size && n < DOMAIN - 1; ++off) {
                    if (!member(e->read, off) || member(e->witnessed, off))
                        continue;
                    unsigned x = t->input[off];
                    unsigned candidate = pass == 0 ? x ^ 1 : pass == 1 ? x ^ 128 : 0;
                    if (pass == 2 && (!x || x == 1 || x == 128))
                        continue;
                    e->position[++n] = off;
                    e->index[off] = n;
                    e->variant[n] = candidate;
                }
                if (!n)
                    continue;
                e->assigned = n;
                e->batches++;
                if (!run_column(e, BATCH))
                    return false;
            }
        }
    }

    /* If no witness was found, cover all 256 values before reporting an
     * absent edge. Bytes never read cannot independently change the path. */
    for (unsigned i = 0; i < t->size; ++i) {
        if (!member(e->read, i) || member(e->witnessed, i))
            continue;
        e->exhaustive++;
        if (!run_column(e, i))
            return false;
    }
    return true;
}

/* The extended record exposes only the union, plus one positive witness
 * per offset. It cannot certify all possible dependency channels. */
static void report_wide(const Engine *e, bool ok, const char *input, const char *code) {
    const TfFlowCall *t = e->call;
    GString *line = g_string_sized_new(512);
    g_string_append_printf(line,
        "[DTA-FLOW] {\"entry\":%u,\"pc\":%u,\"steps\":%u,\"value\":%u,"
        "\"input\":\"%s\",\"code\":\"%s\",\"status\":\"%s\",\"at\":%u,"
        "\"mode\":\"%s\",\"work\":%u,\"splits\":%u,\"repeated\":%u,"
        "\"batches\":%u,\"exhaustive\":%u,\"peak_columns\":%u,\"collections\":%u,"
        "\"read\":[", t->entry, t->exit_pc, t->steps, t->value, input, code,
        ok ? "verified" : e->reason ? e->reason : "unsupported", e->at,
        t->batch ? "batch" : "full", e->work, e->split, e->repeated, e->batches,
        e->exhaustive, e->peak, e->collections);
    unsigned count = 0;
    for (unsigned i = 0; ok && i < t->size; ++i)
        if (member(e->read, i))
            g_string_append_printf(line, "%s%u", count++ ? "," : "", i);
    g_string_append(line, "],\"witnesses\":[");
    count = 0;
    for (unsigned i = 0; ok && i < t->size; ++i)
        if (member(e->witnessed, i))
            g_string_append_printf(line, "%s[%u,%u]", count++ ? "," : "", i, e->witness[i]);
    g_string_append(line, "]}");
    fprintf(t->report, "%s\n", line->str);
    g_string_free(line, true);
}

void tf_flow_report(const TfFlowCall *t) {
    if (!t || !t->input || !t->code || !t->path || !t->code_size || t->sp < TF_FLOW_STACK ||
        (!t->buffers && t->sp > UINT32_MAX - 8) || t->base > UINT32_MAX - t->code_size ||
        !t->steps || !t->size || (t->batch && !t->extended) || (t->word_tail && !t->buffers) ||
        t->size > (t->buffers ? TF_FLOW_MEMORY_BYTES : t->extended ? TF_FLOW_WIDE_BYTES : TF_FLOW_BYTES) ||
        t->code_size > TF_FLOW_CODE ||
        !tf_flow_valid_helper(t->helper, t->base, t->code_size, t->exit_pc, t->thumb, t->argc) ||
        !tf_flow_valid_table(t->table, t->helper, t->base, t->code_size, t->exit_pc, t->argc) ||
        ((t->helper.length || t->table.length) && !t->buffers) ||
        t->steps > (t->buffers ? TF_FLOW_MEMORY_STEPS : t->extended ? TF_FLOW_WIDE_STEPS : TF_FLOW_STEPS) ||
        (t->buffers ? !memory_layout(t) :
         (i386_reg_args(t) || t->ptr > UINT32_MAX - t->size ||
          (t->ptr < t->base + t->code_size && t->base < t->ptr + t->size))))
        return;
    csh decoder;
    if (cs_open(t->thumb ? CS_ARCH_ARM : CS_ARCH_X86, t->thumb ? CS_MODE_THUMB : CS_MODE_32,
                &decoder) != CS_ERR_OK)
        return;
    if (cs_option(decoder, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&decoder);
        return;
    }
    Engine *e = g_try_malloc0(sizeof(*e));
    if (!e) {
        cs_close(&decoder);
        return;
    }
    bool large = t->buffers && t->size > TF_FLOW_WIDE_BYTES;
    e->columns = large ? MEMORY_COLUMNS : COLUMNS;
    /* At most four distinct bytes per lane in one indexed store. */
    e->reserve = 48 + (t->buffers ? MIN(t->size, 4 * DOMAIN) : 0);
    e->step_limit = t->buffers ? TF_FLOW_MEMORY_STEPS :
                    t->extended ? TF_FLOW_WIDE_STEPS : TF_FLOW_STEPS;
    e->work_limit = large ? MEMORY_WORK : t->extended ? WIDE_WORK : WORK;
    e->pool = g_try_malloc_n(e->columns, DOMAIN * sizeof(uint32_t));
    if (!e->pool) {
        g_free(e);
        cs_close(&decoder);
        return;
    }
    e->call = t;
    /* A failed optional allocation falls back to replay from entry. */
    if ((t->batch || large) && t->steps >= TF_FLOW_STEPS) {
        e->stride = (t->steps + SNAPSHOTS - 1) / SNAPSHOTS;
        e->snapshots = g_try_malloc_n(SNAPSHOTS, sizeof(State));
    }
    cs_insn *ops = NULL;
    size_t n = cs_disasm(decoder, t->code, t->code_size, t->base, 0, &ops);
    for (size_t j = 0; j < n; ++j)
        e->op[ops[j].address - t->base] = ops + j;
    cs_insn *helper = NULL;
    size_t nh = 0;
    if (t->helper.length) {
        nh = cs_disasm(decoder, t->code + t->code_size, t->helper.length,
                       t->helper.base, 0, &helper);
        for (size_t j = 0; j < nh; ++j)
            e->op[t->code_size + (helper[j].address - t->helper.base)] = helper + j;
    }
    if (t->buffers)
        e->memory = g_try_malloc0(sizeof(*e->memory));
    if (e->memory && e->snapshots) {
        e->memory->images = g_try_malloc_n(SNAPSHOTS * t->size, sizeof(uint16_t));
        if (!e->memory->images) {
            g_free(e->snapshots);
            e->snapshots = NULL;
        }
    }
    bool ok = t->buffers && !e->memory ? reject(e, "allocation") : analyze(e);
    char *input = g_compute_checksum_for_data(G_CHECKSUM_SHA256, t->input, t->size);
    char *code = g_compute_checksum_for_data(G_CHECKSUM_SHA256, t->code, t->code_size);
    if (t->buffers)
        report_memory(e, ok, input, code);
    else if (t->extended)
        report_wide(e, ok, input, code);
    else
        fprintf(t->report,
            "[DTA-FLOW] {\"entry\":%u,\"pc\":%u,\"steps\":%u,\"value\":%u,"
            "\"input\":\"%s\",\"code\":\"%s\",\"status\":\"%s\",\"at\":%u,"
            "\"calls\":%u,\"depth\":%u,\"repeated\":%u,\"work\":%u,\"splits\":%u,"
            "\"read\":%u,\"data\":%u,\"address\":%u,\"control\":%u}\n",
            t->entry, t->exit_pc, t->steps, t->value, input, code,
            ok          ? "verified"
            : e->reason ? e->reason
                        : "unsupported",
            e->at, e->calls, e->depth, e->repeated, e->work, e->split, (unsigned)e->read.bits[0],
            ok ? (unsigned)e->data.bits[0] : 0, ok ? (unsigned)e->address.bits[0] : 0,
            ok ? (unsigned)e->control.bits[0] : 0);
    g_free(input);
    g_free(code);
    if (helper)
        cs_free(helper, nh);
    if (ops)
        cs_free(ops, n);
    if (e->memory) {
        for (unsigned j = 0; j <= SPLITS; ++j) {
            g_free(e->memory->frames[j].bytes);
            g_free(e->memory->frames[j].initialized);
        }
        g_free(e->memory->images);
        g_free(e->memory->edges);
    }
    g_free(e->memory);
    g_free(e->snapshots);
    g_free(e->pool);
    g_free(e);
    cs_close(&decoder);
}
