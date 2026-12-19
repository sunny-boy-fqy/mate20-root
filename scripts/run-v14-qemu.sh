#!/bin/bash
# QEMU v14 R6 regression runner: glmatch=1 + glshape=1, early-stop rules.
# Usage: run-v14-qemu.sh <log-name> [timeout-s] [mem-MB] [initramfs]
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="${1:?log name}"
TIMEOUT="${2:-2400}"
MEM="${3:-1536}"
INITRD="${4:-$ROOT/build/initramfs-v14-d200.cpio.gz}"
KERNEL="${KERNEL:-$ROOT/build/kout-arm64/arch/arm64/boot/Image}"
QEMU="${QEMU:-$HOME/qemu-arm64/root/usr/bin/qemu-system-aarch64}"
LOG="$ROOT/work/logs/$NAME.log"
mkdir -p "$ROOT/work/logs"
[ -f "$INITRD" ] || { echo "missing initramfs $INITRD" >&2; exit 1; }
[ -x "$QEMU" ] || { echo "missing qemu $QEMU" >&2; exit 1; }
: > "$LOG"
APPEND="console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false cma=0 glmatch=1 glshape=1 glargs=0xffffffc000000000,0xffffffc080000000 ${GL_EXTRA_CMDLINE:-}"
GDB_ARGS=()
[ -n "${QEMU_DEBUG:-}" ] && GDB_ARGS=(-gdb "tcp::1247")
SEED_ARGS=()
[ -n "${QEMU_SEED:-}" ] && SEED_ARGS=(-seed "$QEMU_SEED")
echo "[*] qemu-v14 $NAME mem=${MEM}MB timeout=${TIMEOUT}s seed=${QEMU_SEED:-random} initrd=$(basename "$INITRD") extra=${GL_EXTRA_CMDLINE:-}"
"$QEMU" -machine virt -cpu cortex-a76 -smp 8 -m "$MEM" "${GDB_ARGS[@]}" "${SEED_ARGS[@]}" \
  -kernel "$KERNEL" \
  -initrd "$INITRD" -append "$APPEND" \
  -nographic -no-reboot >"$LOG" 2>&1 &
QPID=$!
START=$(date +%s)
STATUS="running"
while kill -0 "$QPID" 2>/dev/null; do
  if grep -aqE 'ABORT-CAPTURE-PREP|ABORT-DRAIN|ABORT-CAPTURE-SEND|ABORT-CAPTURE-VERIFY|ABORT-NO-DISCARD|Kernel panic|BUG: |Internal error|glmatch: ABORT|glshape: ABORT|glstress: ABORT|glnoise: ABORT' "$LOG"; then
    STATUS="early-stop"
    sleep 2
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
    break
  fi
  if grep -aqE 'RT-PREEMPT TEST DONE|PRE-CARRIER-ABORT TEST DONE' "$LOG"; then
    STATUS="r8-test-done"
    sleep 2
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
    break
  fi
  if grep -aq 'B_PROOF_MARKER stage=1' "$LOG"; then
    STATUS="success-marker"
    sleep 3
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
echo "--- markers ---"
grep -aE "^\[(reclaim|gl|groom|capture|probe|r9)\]|qemu-init\] gl(match|shape)|HKIP-PID0-VERIFY|B_PROOF_MARKER|write2/3|Kernel panic|ABORT-|R9-TEST-|BUG:|Heap|success-marker" "$LOG" | tail -120
