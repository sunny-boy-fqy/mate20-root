#!/bin/bash
# Boot the HMA-AL00 vendor kernel under QEMU (aarch64 virt, TCG) to a shell.
#
# This kernel is a phone kernel: most of it assumes Huawei hardware.  It has
# been minimally patched (see notes/PLAN-OFFLINE.md) so that it reaches user
# space on a generic machine.  The patches only replace device-specific
# assumptions with their "hardware absent" error paths; no layout, no exploit
# relevant code path, and no device configuration was changed.
#
# Usage: scripts/boot-offline.sh [exploit-binary] [-- extra qemu args]
#        TIMEOUT=600 scripts/boot-offline.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
QEMU="${QEMU:-$HOME/qemu-arm64/root/usr/bin/qemu-system-aarch64}"
KERNEL="${KERNEL:-$ROOT/build/kout-arm64/arch/arm64/boot/Image}"
TIMEOUT="${TIMEOUT:-180}"
EXPLOIT="${1:-}"

[ -x "$QEMU" ]  || { echo "qemu not found: $QEMU"   >&2; exit 1; }
[ -f "$KERNEL" ]|| { echo "kernel not found: $KERNEL" >&2; exit 1; }

# Rebuild the initramfs (always: it is 300K and must match the exploit binary)
echo "[*] building initramfs${EXPLOIT:+ with $EXPLOIT}"
fakeroot -- bash "$ROOT/scripts/mk-initramfs.sh" $EXPLOIT >/dev/null

echo "[*] kernel : $KERNEL"
echo "[*] initrd : $ROOT/build/initramfs.cpio.gz"
echo "[*] qemu   : $QEMU (cortex-a76 x8, TCG)"
echo

# hhee_enable=false makes HKIP fall back to its software bitmap instead of
# executing "hvc #0" into a non-existent EL2 monitor (notes/PLAN-OFFLINE.md B1).
# cortex-a76 matters: it is the only model here that advertises SSBS, which
# the vendor's has_ssbd_mitigation() unguarded "hvc" path depends on.
timeout "$TIMEOUT" "$QEMU" \
    -machine virt \
    -cpu cortex-a76 \
    -smp 8 \
    -m 2048 \
    -kernel "$KERNEL" \
    -initrd "$ROOT/build/initramfs.cpio.gz" \
    -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false cma=0" \
    -nographic \
    -no-reboot \
    "${@:2}"
