#!/bin/bash
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME=rawread
LOG=work/logs/$NAME.log
rm -f "$LOG"
QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 400 \
    0xffffffc000000000,0xffffffc080000000 >work/logs/$NAME.out 2>&1 &
QP=$!
for i in $(seq 1 120); do
    grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null && break
    kill -0 $QP 2>/dev/null || break
    sleep 3
done
grep -a "RECLAIM_HOLD" "$LOG"
TEXT=$(grep -a "\.text :" "$LOG" | sed -n 's/.*\.text : \(0x[0-9a-f]*\).*/\1/p')
LB=$(grep -a "memory  :" "$LOG" | sed -n 's/.*memory  : \(0x[0-9a-f]*\).*/\1/p')
LINE=$(grep -a "RECLAIM_HOLD" "$LOG" | tail -1)
PAGE=$(echo "$LINE" | sed -n 's/.*page=\(0x[0-9a-f]*\).*/\1/p')
SLIDE=$(python3 -c "print(hex(int('$TEXT',16)-0xffffff8008080000))")
VMB=$(python3 -c "print(hex(int('$LB',16)-0x100000000))")
PGB=$(python3 -c "print(hex(int('$LB',16)))")
PGS=$(python3 -c "
va=int('$PAGE',16); lb=int('$PGB',16)
print(hex(int('$VMB',16)+((va-lb)>>12)*64))")
IT=$(python3 -c "print(hex(0xffffff800a3f32c0+int('$SLIDE',16)))")
echo "[raw] text=$TEXT linear=$LB vmemmap=$VMB page=$PAGE page_struct=$PGS init_task=$IT"
timeout 180 ./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -q -batch \
    -ex "set \$page_va=$PAGE" -ex "set \$page_struct=$PGS" \
    -ex "set \$vmemmap_base=$VMB" -ex "set \$init_task_actual=$IT" \
    -x work/mm-reclaim/raw-read.gdb 2>&1 | tail -40
kill $QP 2>/dev/null
