#!/bin/sh
# Entered in private user, mount, PID and network namespaces on the build host.
set -eu
root=$1
mount -t proc proc "$root/proc"
mount -t tmpfs -o mode=0755 tmpfs "$root/dev"
for device in null zero urandom; do
    touch "$root/dev/$device"
    mount --bind "/dev/$device" "$root/dev/$device"
done
exec chroot "$root" /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C \
    /bin/sh "/opt/tf/experiments/outer_vm/linux/${2:-build_plugins.sh}"
