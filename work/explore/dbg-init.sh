#!/bin/bash
# boot with GEOM_DEBUG so the probe reports child exit codes
set -e
ROOT=/home/fangqiyu/projects/mate20-root
TIMEOUT=${TIMEOUT:-120}
fakeroot -- bash $ROOT/scripts/mk-initramfs.sh $ROOT/exploit/build/geomtest >/dev/null
timeout $TIMEOUT env GEOM_DEBUG=1 ~/qemu-arm64/root/usr/bin/qemu-system-aarch64 -machine virt -cpu cortex-a76 -smp 8 -m 2048 \
  -kernel $ROOT/build/kout-arm64/arch/arm64/boot/Image -initrd $ROOT/build/initramfs.cpio.gz \
  -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false" -nographic -no-reboot
