#!/bin/busybox sh
set -eu
bb=/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
while read -r driver; do
    $bb insmod "/drivers/$driver"
done < /modules
for i in $($bb seq 1 50); do
    [ ! -b /dev/vda ] || break
    $bb sleep 0.1
done
$bb mount -t ext4 -o rw /dev/vda /newroot
for fs in dev proc sys; do
    $bb mount --move "/$fs" "/newroot/$fs"
done
exec $bb switch_root /newroot /usr/lib/systemd/systemd
