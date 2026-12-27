#!/bin/bash
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
NAME="${1:-kmsg-r1}"
LOG="work/logs/$NAME.log"; OUT="work/diag/${NAME}.txt"
GDB="toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
pkill -x qemu-system-aarch64 2>/dev/null
for i in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':1247 ' || break; sleep 0.5; done
sleep 1; rm -f "$LOG" "$OUT"
EXTRA_CMDLINE=nokaslr QEMU_DEBUG=1 TIMEOUT=400 bash scripts/run-exploit.sh exploit/build/kmsg_probe "$NAME" 380 >"work/diag/${NAME}-qemu.out" 2>&1 &
QPID=$!
for i in $(seq 1 150); do grep -aq "\[km\] done" "$LOG" 2>/dev/null && break; sleep 2; done
{ grep -a "^\[km\]" "$LOG"; } > "$OUT"
timeout 180 "$GDB" -batch -x work/diag/kmsg.gdb >> "$OUT" 2>&1
cat "$OUT"
kill $QPID 2>/dev/null; sleep 1; pkill -x qemu-system-aarch64 2>/dev/null
