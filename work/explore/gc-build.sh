#!/bin/bash
# 判断内核重编是否结束
if pgrep -f "make O=/home/fangqiyu/projects/mate20-root/build/kout-arm64" >/dev/null; then
  echo "RUNNING"
else
  echo "DONE"
  tail -3 work/logs/rebuild-masblk-off.log
  grep -E "error:|Error [0-9]" work/logs/rebuild-masblk-off.log | head -5
fi
