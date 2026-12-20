#ifndef TF_DTA_SCALAR_H
#define TF_DTA_SCALAR_H

#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>

/* Optional observation of one 32-bit call with explicit buffers.
 * The ordinary data/address/condition labels remain intact. */
extern bool tf_scalar_enabled;
bool tf_scalar_configure(const qemu_info_t *info, const char *spec, bool flow);
bool tf_flow_attach(qemu_plugin_id_t id, const char *descriptor);
void tf_scalar_vcpu(unsigned cpu);
bool tf_flow_extended(void);
void tf_scalar_step(unsigned cpu, uint32_t pc);

#endif
