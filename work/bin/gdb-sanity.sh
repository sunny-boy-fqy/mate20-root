#!/bin/bash
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME=gdbsanity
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
STATIC_TEXT=0xffffff8008080000
SLIDE=$(python3 -c "print(hex(int('$TEXT',16)-int('$STATIC_TEXT',16)))")
VMB=$(python3 -c "print(hex(int('$LB',16)-0x100000000))")
echo "[sanity] text=$TEXT linear=$LB slide=$SLIDE vmemmap=$VMB"
timeout 180 ./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -q -batch \
    -ex "set \$slide=$SLIDE" -ex "set \$text_base=$TEXT" -ex "set \$vmemmap_base=$VMB" \
    -x work/mm-reclaim/probe-gdb.gdb 2>&1 | tail -30
kill $QP 2>/dev/null
