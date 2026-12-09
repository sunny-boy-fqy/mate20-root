#!/bin/bash
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME=tvm
LOG=work/logs/$NAME.log
rm -f "$LOG"
QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 900 \
    0xffffffc000000000,0xffffffc080000000 >work/logs/$NAME.out 2>&1 &
QP=$!
for i in $(seq 1 400); do
    grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null && break
    grep -aq "upper half of its 64K" "$LOG" 2>/dev/null && break
    kill -0 $QP 2>/dev/null || break
    sleep 2
done
LB=$(grep -a "memory  :" "$LOG" | sed -n 's/.*memory  : \(0x[0-9a-f]*\).*/\1/p')
echo "[tvm] linear_base=$LB"
./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -q -batch \
  -ex 'set pagination off' -ex 'set remotetimeout 60' \
  -ex 'target remote :1247' \
  -ex 'printf "\n-- linear map first page --\n"' \
  -ex "x/2gx $LB" \
  -ex 'printf "\n-- compile-time vmemmap --\n"' \
  -ex 'x/2gx 0xffffffbf00000000' \
  -ex 'printf "\n-- relocated vmemmap guess A (lb-4G) --\n"' \
  -ex "x/2gx $(( $LB - 0x100000000 ))" \
  -ex 'detach' -ex 'quit' 2>&1 | tail -18
kill $QP 2>/dev/null
