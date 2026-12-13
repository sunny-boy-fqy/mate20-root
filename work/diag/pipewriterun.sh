#!/bin/bash
# Validate the byte-granular kernel write (pipe_write merge branch).
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
NAME="${1:-diag-pipewrite}"
LOG="work/logs/$NAME.log"
OUT="work/diag/${NAME}.gdbout"
GDB="toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
OPS_LINK=0xffffff80095e6668     # anon_pipe_buf_ops, kout-arm64 System.map
PW_LINK=0xffffff800826fac0      # pipe_write
PAN_LINK=0xffffff800a3fb398     # panic_on_oops
TEXT_LINK=0xffffff8008080000    # _text

pkill -x qemu-system-aarch64 2>/dev/null
for i in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':1247 ' || break; sleep 0.5; done
sleep 1; rm -f "$LOG" "$OUT"

QEMU_DEBUG=1 bash scripts/run-exploit.sh work/diag/pipewrite_probe "$NAME" 300 \
    >"work/diag/${NAME}-qemu.out" 2>&1 &
QPID=$!

for i in $(seq 1 240); do
    grep -aq "gdb poke window" "$LOG" 2>/dev/null && break
    sleep 1
done

OPS=$(grep -a 'anon_pipe_buf_ops=' "$LOG" | tail -1 | sed -E 's/.*anon_pipe_buf_ops=(0x[0-9a-f]+).*/\1/')
if [ -z "$OPS" ]; then echo "no ops from guest"; kill $QPID; exit 1; fi
LIN=$(grep -a 'memory *: *0x' "$LOG" | tail -1 | sed -E 's/.*memory *: *(0x[0-9a-f]+).*/\1/')
if [ -z "$LIN" ]; then echo "no linear base from kmsg"; kill $QPID; exit 1; fi
SLIDE=$(python3 -c "print(hex($OPS - $OPS_LINK))")
# linear alias of the image symbol: DRAM is at 0x40000000, _text phys is 0x40080000
PAN=$(python3 -c "print(hex($LIN + 0x80000 + ($PAN_LINK - $TEXT_LINK)))")
echo "[run] ops=$OPS slide=$SLIDE lin=$LIN panic_on_oops_alias=$PAN"

"$GDB" -q -batch \
    -ex "set \$slide = $SLIDE" \
    -ex "set \$pipe_write_link = $PW_LINK" \
    -ex "set \$pan_alias = $PAN" \
    -x work/diag/pipewrite.gdb build/kout-arm64/vmlinux >"$OUT" 2>&1

wait $QPID
echo "--- gdb ---"; cat "$OUT"
echo "--- guest ---"; grep -aE '^\[pw\]' "$LOG"
echo "--- oops? ---"; grep -aE 'Unable to handle|Bad page state' "$LOG" | head -3
