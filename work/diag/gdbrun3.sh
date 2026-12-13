#!/bin/bash
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
LOG=work/logs/r50-fds-r13.log; OUT=work/diag/gdbout6.txt
rm -f "$LOG" "$OUT"
TIMEOUT=800 GLARGS_OFFLINE=1 QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe r50-fds-r13 800 0xffffffc000000000,0xfffffffe00000000,> work/diag/r13.out 2>&1 &
QPID=$!
for i in $(seq 1 420); do grep -aq "HOLD after shrink" "$LOG" 2>/dev/null && break; sleep 2; done
MM=$(grep -a "^\[leak\] mm=" "$LOG" | tail -1 | sed -E 's/.*mm=(0x[0-9a-f]+).*/\1/')
echo "MM=$MM" >> "$OUT"
grep -a "DIAG\|order3 spray\|mm slabs" "$LOG" >> "$OUT" 2>/dev/null
if [ -n "$MM" ]; then
  U=$(python3 -c "print(hex($MM+0x48))"); C=$(python3 -c "print(hex($MM+0x4c))")
  timeout 180 toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -batch \
    -ex "set pagination off" -ex "set confirm off" -ex "target remote :1247" \
    -ex "x/1xw $U" -ex "x/1xw $C" -ex "detach" >> "$OUT" 2>&1
fi
kill $QPID 2>/dev/null; sleep 1; pkill -f "qemu-system-aarch64.*r50-fds-r13" 2>/dev/null
cat "$OUT"
