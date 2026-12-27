#!/bin/bash
# Rebuild the Route A QEMU rehearsal binary from the tracked sources.
# Same device-shape flags as `ghostlock-scap-null` (exploit/Makefile), plus
# Route A + starter hooks; no GL_R9_SUPERVISOR (QEMU writes its own proof).
#
# Output: work/diag/shizuku/build/ghostlock-qemu-routeA
# Recorded sha256 after the 2026-12-27 sink-lock fix:
#   da7332ea089774e5c4a4349c09c8906b0735ea5642913325f26577151fe70d8c
# (REPORT-ROUTE-A.md §3.4/§8.4).  A rebuild with a different toolchain may
# differ byte-for-byte; any build that passes check-routeA-log.py is valid.
set -euo pipefail
DIAG="/home/fangqiyu/projects/mate20-root/work/diag/shizuku"
ROOT="/home/fangqiyu/projects/mate20-root"
CC="$ROOT/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc"

mkdir -p "$DIAG/build"
cd "$DIAG"
$CC -O2 -g -Wall -Wextra -static -Iinclude -Wno-unused-parameter -Wno-sign-compare \
  -DGL_R7_TPL_CAPTURE=1 -DGL_R6_CAPTURE_PREP=1 -DKS_THREADS=1024 -DKS_SCAN=32768 \
  -DGL_NO_SHRINK=1 -DGL_MIN_SLOT=0 -DGL_CHAIN_CRED=1 -DGL_CHAIN_PROBE=1 -DGL_NO_KALLSYMS=1 \
  -DGL_FIXED_GEOM=1 -DGL_FIXED_OBJS=36 -DGL_FIXED_OBJ_SIZE=896 -DGL_FORCE_UNIX_SPRAY=1 \
  -DSPRAY_BYTES=32448 -DGL_SPRAY_ORDER3=1 -DGL_HDR=0 -DSPRAY_BURST_MAX=4096 -DSPRAY_SOCKS=512 \
  -DGL_CAPTURE_OWNER=1 -DGL_SCHED_CAPTURE=1 -DKS_PILE_MIN_X=8 -DKS_PILE_ATTEMPTS=10 \
  -DGL_HKIP_PID_ZERO_COLLAT=1 -DGL_TASK_HKIP_INDEX_OFF=0x6F0 -DGL_DEVICE_CLEANUP=1 \
  -DGL_CHAIN_ROUTE_A=1 -DGL_SHIZUKU_STARTER=1 \
  -DGL_SHIZUKU_DEFAULT_APK='"/dummy.apk"' -DGL_SHIZUKU_DEFAULT_BIN='"/starter"' \
  tools/ghostlock.c src/glstage.c -o build/ghostlock-qemu-routeA -pthread
sha256sum build/ghostlock-qemu-routeA
