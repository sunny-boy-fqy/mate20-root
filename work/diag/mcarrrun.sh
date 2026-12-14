#!/bin/bash
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
NAME="${1:-mcarr-r1}"
LOG="work/logs/$NAME.log"; OUT="work/diag/${NAME}.txt"
GDB="toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
rm -f "$LOG" "$OUT"
EXTRA_CMDLINE=nokaslr QEMU_DEBUG=1 TIMEOUT=300 bash scripts/run-exploit.sh \
    exploit/build/mcarr_probe "$NAME" 300 >"work/diag/${NAME}-qemu.out" 2>&1 &
QPID=$!
for i in $(seq 1 90); do grep -aq "\[geo\] ready" "$LOG" 2>/dev/null && break; sleep 2; done
timeout 120 "$GDB" -batch -x work/diag/mcarr.gdb >"$OUT" 2>&1
echo "=== gdb ==="; cat "$OUT"
kill $QPID 2>/dev/null; sleep 1
echo "=== probe ==="; grep -a "\[geo\]" "$LOG" | head -6
