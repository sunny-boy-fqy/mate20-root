#!/bin/bash
# Boot the HMA-AL00 vendor kernel under QEMU (aarch64 virt machine).
#
# There is no KVM for aarch64 on this x86_64 host, so this runs under TCG.
# Boot is slow (tens of seconds) but fully faithful for the kernel code paths
# the exploit exercises.
#
# Usage: scripts/run-qemu.sh [initramfs.cpio.gz] [-- <extra qemu args>]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
QEMU="$HOME/qemu-arm64/root/usr/bin/qemu-system-aarch64"
KERNEL="${KERNEL:-$ROOT/build/kout-arm64/arch/arm64/boot/Image}"
INITRD="${1:-$ROOT/build/initramfs.cpio.gz}"
TIMEOUT="${TIMEOUT:-180}"

[ -x "$QEMU" ]     || { echo "qemu not found: $QEMU"; exit 1; }
[ -f "$KERNEL" ]   || { echo "kernel not found: $KERNEL"; exit 1; }
[ -f "$INITRD" ]   || { echo "initramfs not found: $INITRD"; exit 1; }

echo "[*] kernel : $KERNEL"
echo "[*] initrd : $INITRD"
echo "[*] qemu   : $QEMU"
echo

# -cpu max gives a full ARMv8.2 + LSE implementation, which matches the
# Kirin 980's A76 closely enough for the futex/rtmutex paths.
# 8 cores mirrors nr_cpu_ids=8 on the device so CPU pinning code behaves the
# same way.  -machine virt provides the PL011 UART the kernel console is on.
timeout "$TIMEOUT" "$QEMU" \
    -machine virt \
    -cpu max \
    -smp 8 \
    -m 2048 \
    -kernel "$KERNEL" \
    -initrd "$INITRD" \
    -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false" \
    -nographic \
    -no-reboot \
    "${@:2}"
rc=$?
echo
echo "[*] qemu exited rc=$rc"
exit $rc