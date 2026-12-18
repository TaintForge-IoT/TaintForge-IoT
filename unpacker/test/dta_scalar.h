#ifndef TF_DTA_SCALAR_H
#define TF_DTA_SCALAR_H

#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>

/* Optional observation of one pure 32-bit function over a read-only
 * byte span. The ordinary data/address/condition labels remain intact. */
extern bool tf_scalar_enabled;
bool tf_scalar_configure(const qemu_info_t *info, const char *spec, bool flow);
void tf_scalar_vcpu(unsigned cpu);
bool tf_flow_extended(void);
void tf_scalar_step(unsigned cpu, uint32_t pc);

#endif
