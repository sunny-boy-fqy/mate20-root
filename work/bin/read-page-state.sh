#!/bin/bash
# Read the target page's struct page from outside the guest.
#
# This is the only reliable way to tell what owns the page: /proc/kpageflags has
# KPF_SLAB permanently zero on this kernel (a full 2 GiB PFN scan found none), so
# page->slab_cache is the direct evidence.
#
# Field offsets from DWARF (sizeof(struct page) = 0x40):
#   flags +0x00, freelist +0x10, _refcount +0x1c, slab_cache +0x30
set -u
cd "$(dirname "$0")/../.." || exit 1

NAME="${1:-pagestate}"
LOG="work/logs/$NAME.log"
GDBSCRIPT="work/mm-reclaim/page-state.gdb"
rm -f "$LOG"

QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 900 \
    0xffffffc000000000,0xffffffc080000000 >"work/logs/$NAME.out" 2>&1 &
QP=$!

for i in $(seq 1 400); do
    if grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null; then break; fi
    if grep -aq "upper half of its 64K" "$LOG" 2>/dev/null; then break; fi
    kill -0 $QP 2>/dev/null || break
    sleep 2
done

if grep -aq "upper half of its 64K" "$LOG" 2>/dev/null; then
    echo "[pg] upper-half boot; rerun needed"
    kill $QP 2>/dev/null
    exit 2
fi
if ! grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null; then
    echo "[pg] no hold reached; last markers:"
    grep -aE "^\[(probe|groom|leak|reclaim|ks)\]" "$LOG" | tail -8
    kill $QP 2>/dev/null
    exit 1
fi

LINE=$(grep -a "RECLAIM_HOLD" "$LOG" | tail -1)
PAGEVA=$(echo "$LINE" | sed -n 's/.*page=\(0x[0-9a-f]*\).*/\1/p')
MM=$(echo "$LINE" | sed -n 's/.*mm=\(0x[0-9a-f]*\).*/\1/p')
grep -a "mm slabs" "$LOG" | tail -1
echo "[pg] page=$PAGEVA mm=$MM"

CFG=$(python3 "$PWD/work/bin/page-struct-for.py" "$PAGEVA" "$LOG") || {
    echo "[pg] cannot derive struct page"; kill $QP 2>/dev/null; exit 1; }
PAGESTRUCT=$(echo "$CFG" | cut -d' ' -f1)
PFN=$(echo "$CFG" | cut -d' ' -f2)
echo "[pg] pfn=$PFN struct_page=$PAGESTRUCT"

GDB=./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb
timeout 200 "$GDB" -q -batch \
    -ex "set \$pg = $PAGESTRUCT" \
    -ex "set \$pageva = $PAGEVA" \
    -x "$GDBSCRIPT" 2>&1 | tail -20

kill $QP 2>/dev/null