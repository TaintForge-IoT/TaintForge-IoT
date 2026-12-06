#!/bin/sh
set -eu
build=$(mktemp -d /var/tmp/tf-warm.XXXXXXXX)
trap 'rm -rf -- "$build"' EXIT
cd "$build"
tar --no-same-owner --exclude='qemu-11.0.1/roms/*' -xf /opt/outer-input/qemu-11.0.1.tar.xz
src=$build/qemu-11.0.1
python3 -B /opt/tf/experiments/afl_file/qemu/apply.py --qemu-source "$src"
mkdir obj
cd obj
"$src/configure" --target-list=i386-linux-user --enable-plugins --disable-system \
    --disable-docs --disable-werror --disable-debug-info --disable-download
ninja -j3 qemu-i386
for sym in configure arm abi2 abi3 set_input_gate; do
    nm -D --defined-only qemu-i386 | awk -v sym="qemu_plugin_tf_warm_$sym" \
        '$NF == sym { found = 1 } END { exit !found }'
done
install -Dm755 qemu-i386 /opt/tf-warm/qemu-i386
