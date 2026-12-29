#!/bin/bash
# Rebuild the Route A QEMU initramfs from scratch with real device nodes.
# (build/initramfs-v14-d200/ was extracted without mknod rights, so its dev/
# entries are regular files; packing from it silently loses the console node
# and qemu-init goes mute.  fakeroot lets us create the nodes as uid 1000.)
#
# Everything under build/ and initramfs/ is generated (gitignored).  This
# script rebuilds every input it needs from the tracked sources:
#   work/diag/shizuku/build/ghostlock-qemu-routeA-perm  (see rebuild-qemu-perm.sh)
#   work/diag/shizuku/build/dummy-starter          (dummy_starter.c)
#   work/diag/shizuku/build/dummy.apk              (tracked placeholder)
#   build/qemu-init                                (scripts/mk-initramfs.sh)
set -euo pipefail
DIAG="/home/fangqiyu/projects/mate20-root/work/diag/shizuku"
ROOT="/home/fangqiyu/projects/mate20-root"
DIR="$DIAG/initramfs"
CPIO="$DIAG/build/initramfs-routeA-perm.cpio.gz"
CC="$ROOT/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc"

mkdir -p "$DIAG/build" "$DIAG/logs"

# --- inputs ---------------------------------------------------------------
# The dummy starter mirrors the controller's uid/--apk checks; -O2 -static
# reproduces the recorded sha256 1c64292d… exactly (REPORT-ROUTE-A.md §7).
"$CC" -O2 -static "$DIAG/dummy_starter.c" -o "$DIAG/build/dummy-starter"
# exploit binary: rebuild with rebuild-qemu-perm.sh (needs the full flag list)
if [ ! -x "$DIAG/build/ghostlock-qemu-routeA-perm" ]; then
    bash "$DIAG/rebuild-qemu-perm.sh"
fi
# PID 1
"$CC" -static -O2 -o "$ROOT/build/qemu-init" "$ROOT/scripts/qemu-init.c"
[ -f "$DIAG/dummy.apk" ] || { echo "missing $DIAG/dummy.apk" >&2; exit 1; }

rm -rf "$DIR"
mkdir -p "$DIR"/{proc,sys,dev,tmp,data/local/tmp}

cp "$ROOT/build/qemu-init" "$DIR/init"
cp "$DIAG/build/ghostlock-qemu-routeA-perm" "$DIR/exploit"
cp "$DIAG/build/dummy-starter" "$DIR/starter"
cp "$DIAG/dummy.apk" "$DIR/dummy.apk"
chmod 755 "$DIR/init" "$DIR/exploit" "$DIR/starter"
chmod 644 "$DIR/dummy.apk"
chmod 1777 "$DIR/tmp" "$DIR/data/local/tmp"

fakeroot bash -c "
set -e
cd '$DIR'
mknod -m 666 dev/null    c 1 3
mknod -m 666 dev/zero    c 1 5
mknod -m 666 dev/full    c 1 7
mknod -m 666 dev/random  c 1 8
mknod -m 666 dev/urandom c 1 9
mknod -m 666 dev/tty     c 5 0
mknod -m 666 dev/console c 5 1
mknod -m 666 dev/ptmx    c 5 2
mknod -m 666 dev/ttyAMA0 c 204 64
mknod -m 666 dev/kmsg    c 1 11
mknod -m 666 dev/hwlog_exception c 10 118
chown -R 0:0 .
find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > '$CPIO'
"
echo "built $CPIO ($(du -h "$CPIO" | cut -f1))"
zcat "$CPIO" | cpio -itv 2>/dev/null | grep -E "init$|exploit$|starter$|ttyAMA0|console|dev/null"
