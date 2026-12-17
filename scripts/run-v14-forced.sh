#!/bin/bash
# QEMU v14 R6 forced fail-closed runner (sequential; requires QEMU_DEBUG gdbstub).
# Usage: run-v14-forced.sh <log-name> <gltest-mode> [gdb-action] [timeout-s] [mem-MB]
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="${1:?log name}"
MODE="${2:?gltest mode}"
ACTION="${3:-}"
TIMEOUT="${4:-900}"
MEM="${5:-1536}"
INITRD="${INITRD:-$ROOT/build/initramfs-v14-d200.cpio.gz}"
QEMU="${QEMU:-$HOME/qemu-arm64/root/usr/bin/qemu-system-aarch64}"
LOG="$ROOT/work/logs/$NAME.log"
GDBOUT="$ROOT/work/logs/$NAME.gdb"
mkdir -p "$ROOT/work/logs"
: > "$LOG"
: > "$GDBOUT"
APPEND="console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false cma=0 glmatch=1 glshape=1 glargs=0xffffffc000000000,0xffffffc080000000 gltest=$MODE ${GL_EXTRA_CMDLINE:-}"
SEED_ARGS=()
[ -n "${QEMU_SEED:-}" ] && SEED_ARGS=(-seed "$QEMU_SEED")
echo "[*] qemu-v14 forced $NAME mode=$MODE action=${ACTION:-none} mem=${MEM}MB seed=${QEMU_SEED:-random}"
"$QEMU" -machine virt -cpu cortex-a76 -smp 8 -m "$MEM" -gdb tcp::1247 \
  -kernel "$ROOT/build/kout-arm64/arch/arm64/boot/Image" \
  -initrd "$INITRD" "${SEED_ARGS[@]}" -append "$APPEND" \
  -nographic -no-reboot >"$LOG" 2>&1 &
QPID=$!
GPID=""
if [ -n "$ACTION" ]; then
  python3 "$ROOT/scripts/r6-forced-gdb.py" "$LOG" "$ACTION" >"$GDBOUT" 2>&1 &
  GPID=$!
fi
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
if [ -n "$GPID" ]; then
  for i in $(seq 1 50); do kill -0 "$GPID" 2>/dev/null || break; sleep 0.2; done
  if kill -0 "$GPID" 2>/dev/null; then kill "$GPID" 2>/dev/null; fi
  wait "$GPID" 2>/dev/null
fi
if kill -0 "$QPID" 2>/dev/null; then kill -9 "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null; fi
echo "[*] status=$STATUS elapsed=$(( $(date +%s) - START ))s log=$LOG gdb=$GDBOUT"
echo "--- gdb ---"
cat "$GDBOUT"
echo "--- markers ---"
grep -aE "^\[(reclaim|gl|groom|capture|probe|r6-test)\]|qemu-init\] gl(match|shape|stress)|hkIP-PID0-VERIFY|HKIP-PID0-VERIFY|B_PROOF_MARKER|write2/3|Kernel panic|ABORT-|BUG:" "$LOG" | tail -60
