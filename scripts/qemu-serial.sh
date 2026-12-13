#!/bin/bash
# 串行执行一次 QEMU 运行：workspace 内的锁文件（跨调用有效），并做二次自保。
# 用法: scripts/qemu-serial.sh <超时秒> <二进制> <日志名> [range]
set -u
TIMEOUT_S="${1:?}"; BIN="${2:?}"; LOG="${3:?}"; RANGE="${4:-0xffffffc000000000,0xffffffc080000000}"
LOCK="$(cd "$(dirname "$0")/.." && pwd)/work/diag/qemu.lock"
exec 9>"$LOCK"
if ! flock -w 3600 9; then
    echo "[qemu-serial] lock timeout after 1h" >&2
    exit 9
fi
# 二次自保：锁到手后若仍有 QEMU 在跑，说明有调用没走本脚本
if pgrep -f "[q]emu-system" >/dev/null; then
    echo "[qemu-serial] another qemu is running, waiting..." >&2
    for _ in $(seq 1 240); do
        pgrep -f "[q]emu-system" >/dev/null || break
        sleep 5
    done
    if pgrep -f "[q]emu-system" >/dev/null; then
        echo "[qemu-serial] still running after 20min, refusing" >&2
        exit 8
    fi
fi
TIMEOUT="$TIMEOUT_S" bash "$(dirname "$0")/run-exploit.sh" "$BIN" "$LOG" "$TIMEOUT_S" "$RANGE"
rc=$?
flock -u 9
exit $rc
