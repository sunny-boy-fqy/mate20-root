#!/bin/bash
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
LOG=work/logs/r50-take-r28.log; OUT=work/diag/gdbout21.txt
rm -f "$LOG" "$OUT"
QEMU_DEBUG=1 TIMEOUT=900 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe r50-take-r28 900 0xffffffc000000000,0xffffffc080000000 >work/diag/r14.out 2>&1 &
QPID=$!
for i in $(seq 1 460); do grep -aq "HOLD after spray" "$LOG" 2>/dev/null && break; sleep 2; done
T=$(grep -a "HOLD after spray" "$LOG" | tail -1 | sed -E 's/.*target=(0x[0-9a-f]+).*/\1/')
{ echo "TARGET=$T"; grep -a "DIAG\|mm slabs\|order3 spray" "$LOG"; } >> "$OUT"
if [ -n "$T" ]; then
  timeout 180 toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -batch \
    -ex "set pagination off" -ex "set confirm off" -ex "target remote :1247" \
    -ex "x/8gx $T" \
    -ex "set \$mm = $T + 0x0" \
    -ex "printf \"owner=%#lx\\n\", *(unsigned long long *)(\$mm + 0x318)" \
    -ex "set \$o = *(unsigned long long *)(\$mm + 0x318)" \
    -ex "x/1xw \$o + 0x6f0" \
    -ex "x/1xw \$o + 0x6f4" \
    -ex "x/s \$o + 0x8b0" \
    -ex "detach" >> "$OUT" 2>&1
fi
kill $QPID 2>/dev/null; sleep 1; pkill -f "qemu-system-aarch64.*r50-take-r28" 2>/dev/null
cat "$OUT"
