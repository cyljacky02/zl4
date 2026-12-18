#!/bin/bash
# run-x86-guest.sh <label> <binary>... : boot an emulated x86_64 guest (QEMU TCG) on the
# Debian 13 amd64 cloud kernel and run each static test binary in it as uid 1000.
set -euo pipefail
label=$1; shift
cd ~/x86
[ -d k ] || { mkdir k; dpkg-deb -x linux-image-*cloud-amd64*.deb k; dpkg-deb -x busybox-static*amd64.deb k; }
rm -rf root-$label && mkdir -p root-$label/{bin,tmp,dev,proc,sys,etc,tests}
cp k/bin/busybox root-$label/bin/ 2>/dev/null || cp k/usr/bin/busybox root-$label/bin/
ln -fs busybox root-$label/bin/sh
cp guest-init root-$label/init && chmod +x root-$label/init
printf 'root:x:0:0::/:/bin/sh\nrunner:x:1000:1000::/tmp:/bin/sh\n' > root-$label/etc/passwd
printf 'root:x:0:\nrunner:x:1000:\n' > root-$label/etc/group
for b in "$@"; do cp "$b" root-$label/tests/; done
chmod 755 root-$label/tests/*
(cd root-$label && find . -print0 | cpio --null -o --format=newc --owner=0:0 2>/dev/null) > initrd-$label.cpio
timeout 3000 qemu-system-x86_64 -M q35 -cpu max -accel tcg,thread=multi -smp 2 -m 3072 -nographic -no-reboot -nic none -monitor none \
  -kernel k/boot/vmlinuz-* -initrd initrd-$label.cpio -append 'console=ttyS0 rdinit=/init printk.time=0 loglevel=3 panic=1' </dev/null
