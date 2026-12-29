#!/bin/bash
# Route A QEMU runner: same v14 device-shape harness, but the early-stop marker
# is the dummy server's proof line (B_PROOF_MARKER alone is too early: the
# starter spawn happens after it).
# Usage: run-routeA-qemu.sh <log-name> [timeout-s] [mem-MB]
set -u
ROOT="/home/fangqiyu/projects/mate20-root"
DIAG="$ROOT/work/diag/shizuku"
NAME="${1:?log name}"
TIMEOUT="${2:-2400}"
MEM="${3:-1536}"
INITRD="$DIAG/build/initramfs-routeA-perm.cpio.gz"
KERNEL="$ROOT/build/kout-arm64/arch/arm64/boot/Image"
QEMU="${QEMU:-$HOME/qemu-arm64/root/usr/bin/qemu-system-aarch64}"
LOG="$DIAG/logs/$NAME.log"
mkdir -p "$DIAG/logs"
[ -f "$INITRD" ] || { echo "missing initramfs $INITRD" >&2; exit 1; }
[ -x "$QEMU" ] || { echo "missing qemu $QEMU" >&2; exit 1; }
: > "$LOG"
APPEND="console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false cma=0 glmatch=1 glshape=1 glargs=0xffffffc000000000,0xffffffc080000000 ${GL_EXTRA_CMDLINE:-}"
echo "[*] qemu-routeA $NAME mem=${MEM}MB timeout=${TIMEOUT}s initrd=$(basename "$INITRD")"
"$QEMU" -machine virt -cpu cortex-a76 -smp 8 -m "$MEM" \
  -kernel "$KERNEL" -initrd "$INITRD" -append "$APPEND" \
  -nographic -no-reboot >"$LOG" 2>&1 &
QPID=$!
START=$(date +%s)
STATUS="running"
while kill -0 "$QPID" 2>/dev/null; do
  if grep -aq "SERVER: alive after HKIP checks" "$LOG"; then
    STATUS="server-proof"
    sleep 3
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
    break
  fi
  if grep -aqE 'Kernel panic|Internal error|glmatch: ABORT|glshape: ABORT|ABORT-NO-DISCARD|ABORT-PAIR-REUSE|PAIR-REUSE' "$LOG"; then
    STATUS="early-stop"
    sleep 2
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
    break
  fi
  NOW=$(date +%s)
  if [ $((NOW - START)) -ge "$TIMEOUT" ]; then
    STATUS="timeout"
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
    break
  fi
  sleep 2
done
if kill -0 "$QPID" 2>/dev/null; then kill -9 "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null; fi
echo "[*] status=$STATUS elapsed=$(( $(date +%s) - START ))s log=$LOG ($(wc -l <"$LOG") lines)"
echo "--- key lines ---"
grep -aE "shizuku|route-a|HKIP-PID0|B_PROOF_MARKER|child status|proof|SERVER:|info: |Kernel panic|ABORT-|PAIR-REUSE|BUG:" "$LOG" | tail -120
