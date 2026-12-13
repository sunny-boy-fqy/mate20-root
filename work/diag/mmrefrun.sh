#!/bin/bash
# Pause after the blanket release and read what still pins the leaked mm_struct.
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
NAME="${1:-mmref-r1}"
LOG="work/logs/$NAME.log"; OUT="work/diag/${NAME}.txt"
GDB="toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
pkill -x qemu-system-aarch64 2>/dev/null
for i in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':1247 ' || break; sleep 0.5; done
sleep 1; rm -f "$LOG" "$OUT"
QEMU_DEBUG=1 TIMEOUT=1100 bash scripts/run-exploit.sh exploit/build/ghostlock-mmref "$NAME" 1050 \
    0xffffffc000000000,0xffffffc080000000 >"work/diag/${NAME}-qemu.out" 2>&1 &
QPID=$!
for i in $(seq 1 500); do grep -aq "HOLD after release" "$LOG" 2>/dev/null && break; sleep 2; done
MM=$(grep -a "HOLD after release" "$LOG" | tail -1 | sed -E 's/.*mm=(0x[0-9a-f]+).*/\1/')
PG=$(grep -a "HOLD after release" "$LOG" | tail -1 | sed -E 's/.*page=(0x[0-9a-f]+).*/\1/')
{
  echo "MM=$MM PAGE=$PG"
  grep -aE "^\[ks\] (best|MM_LEAKED)|^\[groom\] (boundary|seeds|target)|^\[reclaim\] DIAG" "$LOG" | tail -12
} > "$OUT"
if [ -n "$MM" ]; then
  timeout 180 "$GDB" -batch \
    -ex "set pagination off" -ex "set confirm off" \
    -ex "set \$mm = $MM" -ex "set \$page = $PG" \
    -x work/diag/mmref.gdb >> "$OUT" 2>&1
fi
cat "$OUT"
kill $QPID 2>/dev/null; sleep 1; pkill -x qemu-system-aarch64 2>/dev/null
