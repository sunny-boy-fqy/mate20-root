#!/bin/bash
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
LOG=work/logs/r50-gdb-r6.log
OUT=work/diag/gdbout.txt
rm -f "$LOG" "$OUT" work/diag/r6.out
QEMU_DEBUG=1 TIMEOUT=800 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe r50-gdb-r6 800 0xffffffc000000000,0xfffffffe00000000 >work/diag/r6.out 2>&1 &
QPID=$!
for i in $(seq 1 420); do
  grep -aq "HOLD at drain" "$LOG" 2>/dev/null && break
  sleep 2
done
MM=$(grep -a "^\[leak\] mm=" "$LOG" | tail -1 | sed -E 's/.*mm=(0x[0-9a-f]+).*/\1/')
{ echo "parsed MM=$MM"; } >> "$OUT"
if [ -n "$MM" ]; then
  U=$(python3 -c "print(hex($MM+0x48))")
  C=$(python3 -c "print(hex($MM+0x4c))")
  echo "mm_users@$U mm_count@$C" >> "$OUT"
  GDB=toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb
  timeout 180 $GDB -batch -ex "set pagination off" -ex "set confirm off" \
    -ex "target remote :1247" -ex "x/1xw $U" -ex "x/1xw $C" \
    -ex "x/6gx $MM" -ex "detach" >> "$OUT" 2>&1
else
  echo "no mm parsed" >> "$OUT"
fi
kill $QPID 2>/dev/null
sleep 1
pkill -f "qemu-system-aarch64.*r50-gdb-r6" 2>/dev/null
cat "$OUT"
