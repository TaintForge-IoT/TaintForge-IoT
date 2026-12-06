#!/bin/sh
set -eu
cd /opt/tf
export PYTHONPATH=/opt/tf PYTHONDONTWRITEBYTECODE=1
export TF_QEMU_INCLUDE=/opt/tf/experiments/execution_capsule_probe/vendor
# The Phase 1 build copies its SDK header into a random temporary directory.
# Omit debug info so this directory does not affect the plugin digest.
export TF_PLUGIN_LDFLAGS=-g0
mkdir /opt/tf-runtime
bash unpacker/test/build_group7_4c1_plugin.sh unpacker/test /opt/tf-runtime/libtaintforge_ir.so
python3 -B -m scripts.build_network_observer --qemu-include "$TF_QEMU_INCLUDE" --out /opt/tf-runtime/observer
