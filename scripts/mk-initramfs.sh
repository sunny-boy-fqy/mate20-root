#!/bin/bash
# Build a minimal initramfs for booting the HMA-AL00 vendor kernel under QEMU.
#
# The target kernel has NO CONFIG_DEVTMPFS and NO VIRTIO, so:
#   - /dev must be a static set of device nodes baked into the cpio
#   - the only usable console is the PL011 UART (ttyAMA0)
#   - there is no disk driver; everything runs from this initramfs
#   - there is no usable arm64 busybox available, so PID 1 is our own
#     statically linked C program (scripts/qemu-init.c)
#
# Usage: scripts/mk-initramfs.sh [path-to-exploit-binary]
# Output: build/initramfs.cpio.gz
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${INITRAMFS_DIR:-$ROOT/build/initramfs}"
CPIO="${INITRAMFS_CPIO:-$ROOT/build/initramfs.cpio.gz}"
CROSS="$ROOT/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc"
EXPLOIT="${1:-}"

# --- build PID 1 ----------------------------------------------------------
echo "[*] compiling qemu-init.c"
"$CROSS" -static -O2 -o "$ROOT/build/qemu-init" "$ROOT/scripts/qemu-init.c"

rm -rf "$OUT"
mkdir -p "$OUT"/{proc,sys,dev,tmp}

# A uid-2000 attacker needs somewhere it can drop a helper binary, exactly as
# it can use /data/local/tmp on the real device.  Without one, any escalation
# plan that ends in "the kernel execs a file we wrote" cannot be tested here at
# all: /exploit is root-owned, and / is not writable.  1777 mirrors the device's
# world-writable scratch dirs.
mkdir -p "$OUT/data/local/tmp"
chmod 1777 "$OUT/tmp" "$OUT/data/local/tmp"

cp "$ROOT/build/qemu-init" "$OUT/init"
chmod 755 "$OUT/init"

# --- optional exploit payload --------------------------------------------
if [ -n "$EXPLOIT" ]; then
    [ -f "$EXPLOIT" ] || { echo "exploit not found: $EXPLOIT"; exit 1; }
    cp "$EXPLOIT" "$OUT/exploit"
    chmod 755 "$OUT/exploit"
    echo "[*] embedded exploit: $EXPLOIT ($(stat -c%s "$EXPLOIT") bytes)"
fi

# --- static /dev (no devtmpfs in this kernel) -----------------------------
cd "$OUT/dev"
mknod -m 666 null    c 1 3
mknod -m 666 zero    c 1 5
mknod -m 666 full    c 1 7
mknod -m 666 random  c 1 8
mknod -m 666 urandom c 1 9
mknod -m 666 tty     c 5 0
mknod -m 666 console c 5 1
mknod -m 666 ptmx    c 5 2
mknod -m 666 ttyAMA0 c 204 64
# /dev/kmsg is what lets a root process read the boot log back out: the
# kernel prints the linear-map base there at startup, and that base moves on
# every boot, so it cannot be hard-coded.
mknod -m 666 kmsg    c 1 11
# The hwlog_exception misc device (minor 118) is the carrier for the 1288-byte
# stack write: ioctl(fd, 0xad01, buf) copies our buffer onto the caller's kernel
# stack at a known depth, which is what lets us rewrite the dangling
# rt_mutex_waiter.  Root node here so the exploit does not have to mknod it.
mknod -m 666 hwlog_exception c 10 118
cd "$OUT"

# --- pack -----------------------------------------------------------------
find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$CPIO"
echo "built $CPIO ($(du -h "$CPIO" | cut -f1))"
