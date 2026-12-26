#ifndef TF_DTA_STREAM_INTERNAL_H
#define TF_DTA_STREAM_INTERNAL_H
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <capstone/capstone.h>

typedef unsigned __int128 Tag;
typedef struct { Tag lane[10]; unsigned width; } X87Value;
typedef struct { uint32_t addr; unsigned size; bool store; } Access;
typedef struct {
    Tag reg[20][4]; /* private ISA-specific slots, little endian */
    Tag flags;
    Tag fpscr_nzcv;
    bool shift_known;
    unsigned shift_count;
    union {
        Tag vector[32][8]; /* ARM D registers, also addressed as S lanes */
        Tag xmm[8][16];    /* i386 XMM registers */
    };
    X87Value x87[8];
    Tag x87_control[2], x87_status;
    unsigned x87_depth;
    Access mem[64];
    unsigned nmem;
    uint32_t concrete[16]; /* pre-instruction samples, valid only for bits in known */
    unsigned known;
    uint32_t zero_bits[8]; /* x86 GPR bits proved zero on the current path */
    bool select; /* bounded table lookup and matched-pointer return */
    bool address; /* also include address influence on loads when true */
} State;
bool tf_stream_sample(unsigned n);
bool tf_stream_uniform_sign(uint32_t base, unsigned count);
void tf_stream_arm_prepare(State *s, const cs_insn *ins, bool taken);
void tf_stream_x86_prepare(State *s, const cs_insn *ins);
Tag tf_stream_load(uint32_t addr);
void tf_stream_store(uint32_t addr, Tag value);
void tf_stream_x86_condition(const State *s, const cs_insn *ins, void (*emit)(bool, Tag));
bool tf_stream_x86(State *s, const cs_insn *ins);
unsigned tf_stream_count_register(const cs_insn *ins);
bool tf_stream_arm(State *s, const cs_insn *ins);
#endif
