#!/bin/bash
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME=memstart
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
TEXT=$(grep -a "\.text :" "$LOG" | sed -n 's/.*\.text : \(0x[0-9a-f]*\).*/\1/p')
LB=$(grep -a "memory  :" "$LOG" | sed -n 's/.*memory  : \(0x[0-9a-f]*\).*/\1/p')
SLIDE=$(python3 -c "print(hex(int('$TEXT',16)-0xffffff8008080000))")
MS=$(python3 -c "print(hex(0xffffff80095c00b0+int('$SLIDE',16)))")
PHYS=$(python3 -c "print(hex(0xffffff80095c00b8+int('$SLIDE',16)))")
echo "[ms] linear=$LB slide=$SLIDE memstart_addr@$MS phystart_addr@$PHYS"
cat > /tmp/ms.gdb <<GEOF
set pagination off
target remote :1247
printf "memstart_addr = "
x/1gx $MS
printf "phystart_addr = "
x/1gx $PHYS
detach
quit
GEOF
timeout 120 ./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -q -batch -x /tmp/ms.gdb 2>&1 | tail -12
kill $QP 2>/dev/null
