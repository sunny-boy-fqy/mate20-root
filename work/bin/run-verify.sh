#!/bin/bash
# Boot the probe with a gdbstub, then attach and verify the reclaim while the
# probe sits in its post-reclaim hold window.
#
# Why one script: the hold window is the only moment the target page is
# guaranteed to be owned by the skb spray, so the boot and the attach have to be
# coordinated rather than run as two separate tool calls.
set -u
cd "$(dirname "$0")/../.." || exit 1

NAME="${1:-reclaim-verify}"
LOG="work/logs/$NAME.log"
rm -f "$LOG"

QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 900 \
    0xffffffc000000000,0xffffffc080000000 >work/logs/"$NAME".out 2>&1 &
QEMU_PID=$!

for i in $(seq 1 240); do
    if grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null; then
        echo "[verify] hold reached after ~$((i*3))s"
        break
    fi
    sleep 3
done

if ! grep -aq "RECLAIM_HOLD" "$LOG" 2>/dev/null; then
    echo "[verify] probe never reached the hold"
    tail -5 "$LOG"
    kill $QEMU_PID 2>/dev/null
    exit 1
fi

grep -a "RECLAIM_HOLD" "$LOG"
echo "[verify] attaching gdb"
timeout 240 gdb -q -batch -x work/mm-reclaim/verify-reclaim.gdb 2>&1 | tail -70

wait $QEMU_PID 2>/dev/null
echo "[verify] done"
