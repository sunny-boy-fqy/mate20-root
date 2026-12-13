#!/bin/bash
# Boot QEMU once, then use the gdbstub as a stand-in for the rb_erase pointer
# write, to validate "corrupt pipe_buffer.{page,offset} -> read() returns the
# target kernel page".  The breakpoint address is link-time + KASLR slide,
# where slide is derived from the guest's own runtime anon_pipe_buf_ops.
set -uo pipefail
cd /home/fangqiyu/projects/mate20-root
NAME="${1:-diag-piperead}"
LOG="work/logs/$NAME.log"
OUT="work/diag/${NAME}.gdbout"
GDB="toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
OPS_LINK=0xffffff80095e6668
PR_LINK=0xffffff800826fee0

pkill -x qemu-system-aarch64 2>/dev/null
for i in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ':1247 ' || break; sleep 0.5; done
sleep 1; rm -f "$LOG" "$OUT"

QEMU_DEBUG=1 bash scripts/run-exploit.sh work/diag/piperead_probe "$NAME" 300 >"work/diag/${NAME}-qemu.out" 2>&1 &
QPID=$!

for i in $(seq 1 240); do
    grep -aq "gdb poke window" "$LOG" 2>/dev/null && break
    sleep 1
done

OPS=$(grep -a 'anon_pipe_buf_ops=' "$LOG" | tail -1 | sed -E 's/.*anon_pipe_buf_ops=(0x[0-9a-f]+).*/\1/')
if [ -z "$OPS" ]; then echo "no ops from guest"; kill $QPID; exit 1; fi
SLIDE=$(python3 -c "print(hex($OPS - $OPS_LINK))")
echo "[run] ops=$OPS slide=$SLIDE"

"$GDB" -q -batch -ex "set \$slide = $SLIDE" -ex "set \$pipe_read_link = $PR_LINK" \
    -x work/diag/piperead.gdb build/kout-arm64/vmlinux >"$OUT" 2>&1

wait $QPID
echo "--- gdb ---"; cat "$OUT"
echo "--- guest ---"; grep -aE '^\[pr\]' "$LOG"
