#ifndef TF_ARM_BRANCH_H
#define TF_ARM_BRANCH_H

#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>

/* One completed read on stdin followed by a single-vCPU, single-ISA prefix. */
enum { ARM_BRANCH_BYTES = 64, ARM_BRANCH_STEPS = 256 };
typedef struct {
    uint32_t pc, insn, address;
    bool byte_load;
    uint8_t byte, size;
} ArmBranchStep;

typedef struct {
    uint32_t address, length, initial[15], count, successor;
    bool thumb;
    uint8_t bytes[ARM_BRANCH_BYTES];
    ArmBranchStep steps[ARM_BRANCH_STEPS];
} ArmBranchTrace;

typedef struct {
    const char *status, *reason;
    uint32_t pc, compare_pc, destination, fallthrough, prefix_branches;
    bool taken;
    uint64_t offsets;
    uint8_t candidate[ARM_BRANCH_BYTES];
} ArmBranchResult;

ArmBranchResult tf_arm_branch_solve(const ArmBranchTrace *trace);
int tf_arm_branch_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv);

#endif
