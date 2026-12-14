#!/bin/bash
# C5 check: run the QEMU bitmap-chain build (no S2 dependency), wait for the
# credential chain to run, then read init_cred from the host GDB.
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
NAME="${1:-c5-r1}"
LOG="work/logs/$NAME.log"; OUT="work/diag/${NAME}.txt"
GDB="toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
rm -f "$LOG" "$OUT"
EXTRA_CMDLINE=nokaslr QEMU_DEBUG=1 TIMEOUT=420 bash scripts/run-exploit.sh \
    exploit/build/ghostlock-scapq-nosym "$NAME" 420 >"work/diag/${NAME}-qemu.out" 2>&1 &
QPID=$!
for i in $(seq 1 150); do
  grep -aq "\[gl\] PROOF\|write2/3 rc=" "$LOG" 2>/dev/null && break
  sleep 2
done
timeout 60 "$GDB" -batch -x work/diag/c5-initcred.gdb >"$OUT" 2>&1
echo "=== gdb ==="; cat "$OUT"
kill $QPID 2>/dev/null; sleep 1
echo "=== chain ==="; grep -a "SLIDE-CHAIN\|write1\|write2/3\|PROOF\|RESULT\|escalate" "$LOG" | tail -8
