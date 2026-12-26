#!/bin/bash
# boot with args:  work/qb.sh "0 240 8"
ROOT=/home/fangqiyu/projects/mate20-root
ARGS="${1:-}"
EXTRA=""
[ -n "$ARGS" ] && EXTRA=" glargs=$(echo $ARGS | tr ' ' ',') gldebug=1"
timeout "${TIMEOUT:-240}" ~/qemu-arm64/root/usr/bin/qemu-system-aarch64 -machine virt -cpu cortex-a76 -smp 8 -m 2048 \
  -kernel $ROOT/build/kout-arm64/arch/arm64/boot/Image -initrd $ROOT/build/initramfs.cpio.gz \
  -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false cma=0$EXTRA" -nographic -no-reboot
