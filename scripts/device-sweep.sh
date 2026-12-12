#!/bin/bash
# 真机只读扫描：在 uid 2000 可读的 /proc 与 /sys 文件里找"内核地址形态"的十六进制串。
#
#   bash scripts/device-sweep.sh
#
# 只做 open/read：不写任何文件、不改任何设置、不杀进程、不装载任何东西。
# 命中不等于可用——还要看该文件是否对 uid 2000 可读（这里已经筛过 readable）。
set -uo pipefail

command -v adb >/dev/null || { echo "adb not found" >&2; exit 1; }
[ -n "$(adb devices | sed -n 2p)" ] || { echo "no device" >&2; exit 1; }

adb shell '
set -u
scan() {
  f="$1"
  v=$(timeout 1 head -c 512 "$f" 2>/dev/null) || return 0
  case "$v" in
    *ffffff[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
      echo "HIT $f :: $(printf %s "$v" | head -c 160)" ;;
  esac
}
# 1. /sys/kernel 下的普通文件
for f in /sys/kernel/*; do [ -f "$f" ] && scan "$f"; done
# 2. /sys/module 的少量属性（sections 已确认被拒，只扫 uevent/refcnt 之类）
for f in /sys/module/*/uevent /sys/module/*/coresize /sys/module/*/initsize; do
  [ -f "$f" ] && scan "$f"
done
# 3. /proc 顶层 + /proc/sys 下两层
for f in /proc/*; do [ -f "$f" ] && scan "$f"; done
for f in /proc/sys/*/*; do [ -f "$f" ] && scan "$f"; done
# 4. device-tree（若可读）：chosen 与 memory 节点
for f in /proc/device-tree/chosen/bootargs /proc/device-tree/chosen/kaslr-seed \
         /proc/device-tree/memory*/reg; do
  [ -f "$f" ] && echo "DT $f :: $(timeout 1 head -c 200 "$f" 2>/dev/null | tr -d "\0")"
done
echo SWEEP-DONE
' 2>&1 | tail -40
