#ifndef TF_DTA_STREAM_H
#define TF_DTA_STREAM_H
#include <qemu-plugin.h>
int tf_stream_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv);
#endif
