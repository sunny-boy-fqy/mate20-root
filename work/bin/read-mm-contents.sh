#!/bin/bash
# Read the leaked mm_struct's contents from outside the guest.
#
# The probe cannot do this itself (kernel address -> SIGSEGV in user space), and
# kpageflags cannot either (PG_slab is unusable on this kernel: a full 2 GiB PFN
# scan found zero slab pages).  GDB over the gdbstub sees physical memory and is
# therefore the only way to tell a live mm_struct from a freed page.
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME=mmcontent
LOG=work/logs/$NAME.log
rm -f "$LOG"
QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 600 \
    0xffffffc000000000,0xffffffc080000000 >work/logs/$NAME.out 2>&1 &
QP=$!
for i in $(seq 1 160); do
    grep -aq "BASELINE" "$LOG" 2>/dev/null && break
    kill -0 $QP 2>/dev/null || break
    sleep 3
done
MM=$(grep -a "MM_LEAKED=" "$LOG" | tail -1 | sed -n 's/.*MM_LEAKED=\(0x[0-9a-f]*\).*/\1/p')
echo "[mmr] leaked mm = $MM"
grep -a "BASELINE" "$LOG"
if [ -z "$MM" ]; then echo "[mmr] no leak"; kill $QP 2>/dev/null; exit 1; fi
timeout 180 ./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb -q -batch \
    -ex "set \$mm=$MM" \
    -ex 'target remote :1247' \
    -ex 'printf "--- mm_struct at %#lx ---\n", $mm' \
    -ex 'x/16gx $mm' \
    -ex 'printf "\n--- mm->pgd and nearby ---\n"' \
    -ex 'detach' -ex 'quit' 2>&1 | tail -30
kill $QP 2>/dev/null
