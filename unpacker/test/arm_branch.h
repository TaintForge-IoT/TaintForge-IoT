#ifndef TF_ARM_BRANCH_H
#define TF_ARM_BRANCH_H

#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>

/* One completed read on stdin followed by a single-vCPU, single-ISA prefix. */
enum { ARM_BRANCH_BYTES = 64, ARM_BRANCH_STEPS = 256 };
typedef struct {
    uint32_t pc, insn, address, load_value;
    bool zero_flag;
    uint8_t load_size, size;
} ArmBranchStep;

typedef struct {
    uint32_t address, length, initial[15], final[15], count, successor;
    bool thumb;
    uint8_t bytes[ARM_BRANCH_BYTES];
    ArmBranchStep steps[ARM_BRANCH_STEPS];
} ArmBranchTrace;

typedef struct {
    const char *status, *reason;
    uint32_t pc, compare_pc, destination, fallthrough, prefix_branches;
    bool taken;
    uint64_t offsets, observed_offsets;
    uint32_t it_blocks, it_slots, it_executed;
    uint8_t candidate[ARM_BRANCH_BYTES];
} ArmBranchResult;

/* Byte offsets of explicit operands, IT predicates and effective addresses. */
typedef struct { uint64_t data, predicate, address; } ArmSources;
typedef struct {
    uint32_t pc, compare_pc;
    bool zero;
    ArmSources sources;
} ArmItPredicate;
typedef struct {
    ArmSources registers[15];
    ArmItPredicate predicates[ARM_BRANCH_STEPS];
    uint32_t count;
} ArmRegisterObservation;

/* An unsupported observation clears the result buffer. */
ArmBranchResult tf_arm_observe_registers(const ArmBranchTrace *trace, ArmRegisterObservation *out);
ArmBranchResult tf_arm_branch_solve(const ArmBranchTrace *trace);
int tf_arm_branch_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv);

#endif
