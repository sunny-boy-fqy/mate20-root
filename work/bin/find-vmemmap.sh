#!/bin/bash
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME=findvm
LOG=work/logs/$NAME.log
rm -f "$LOG"
QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 500 \
    0xffffffc000000000,0xffffffc080000000 >work/logs/$NAME.out 2>&1 &
QP=$!
for i in $(seq 1 150); do
    grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null && break
    kill -0 $QP 2>/dev/null || break
    sleep 3
done
LINE=$(grep -a "RECLAIM_HOLD" "$LOG" | tail -1)
PAGE=$(echo "$LINE" | sed -n 's/.*page=\(0x[0-9a-f]*\).*/\1/p')
LB=$(grep -a "memory  :" "$LOG" | sed -n 's/.*memory  : \(0x[0-9a-f]*\).*/\1/p')
echo "[find] page_va=$PAGE linear_base=$LB"
# Scan a range of candidate vmemmap bases: the struct page array for 2GiB of
# RAM is 32MiB, and VMEMMAP_START is PAGE_OFFSET minus some multiple of 4GiB.
cat > /tmp/findvm.gdb <<GEOF
set pagination off
set confirm off
target remote :1247
set \$scan_base = $LB - 0x100000000
printf "scanning from %#lx downward for a readable struct page\n", \$scan_base
set \$i = 0
while \$i < 32
  set \$probe = \$scan_base - \$i * 0x10000000
  printf "%#lx: ", \$probe
  x/1gx \$probe
  set \$i = \$i + 1
end
detach
quit
GEOF
timeout 200 ./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -q -batch -x /tmp/findvm.gdb 2>&1 | grep -aE "^0x|Cannot" | head -40
kill $QP 2>/dev/null
