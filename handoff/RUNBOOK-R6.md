# RUNBOOK：r6 真机执行（R6 rev5.4：stream capture + drain/confirm + fail-closed）

> 前置（未满足任一不得上真机）：
> 1. R6 方案 `work/diag/DEVICE-FIX-PLAN-R6.md` rev5.4（commit `280ddf6`）经两名独立
>    审查员 ACCEPT；实施二进制经 QEMU v14 r1+d200 基本回归 SUCCESS、5 次背景压力
>    run 0 panic、§9.3 强制 fail-closed 测试按预期 abort 且 0 panic（记录见
>    `notes/EVIDENCE.md` §12/§13）。
> 2. **项目残余风险决策门（必须显式签署，不得默认跳过）**：本地 QEMU 内核无
>    `CONFIG_HARMONY_PERFORMANCE_AQ`/proactive compaction，无法覆盖设备
>    proactive/HARMONY 路径；§11.1-11.3/11.8 的 background S-identity/alias/PCP-mask
>    残余可能导致 walk-on-stale panic。必须二选一并在交付记录中注明：
>    (a) 项目/用户明确接受该残余风险后进行一次性真机 r6 run；或
>    (b) 先重建 `BUILD_WITH_AQ=true` QEMU 内核并重做全部 QEMU 偏移/回归后再跑。
> 3. 设备 USB adb 在线（serial `HJS5T18A24021273`，不用无线 ADB）；同一时间只跑
>    一个 QEMU / 一个真机 run。
> 任何一步与这里不同（设备不在线、有残留 gl/标记、sha 不符、boot_id 非 fresh）→
> 停下记录，不硬跑。

设备二进制（R6 设备目标，待最终构建后填写）：
- `exploit/build/ghostlock-dev-unix-null` = `<sha256>`
- 设备当前 `/data/local/tmp/gl` 旧 sha 记录：`<old sha>`（push 前记录）
- boot_id 预期 `<fresh boot_id>`（若变记录）

## 0. 预检（启动前，全部只读；先确保 fresh-boot/空闲）

```bash
cd /home/fangqiyu/projects/mate20-root
adb devices -l
python3 scripts/r6-device-precheck.py
# 另需逐项记录并确认 PASS（脚本会打印）：
# - boot_id/uptime/date/uname/pid_max/MemFree/MemAvailable/boot reason history
# - 无 /.gl-boot-once、/tmp/proof-uid0.txt、/proof-uid0.txt、无 gl/order3_probe 进程
# - /proc/slabinfo：dma-kmalloc-4k F4k=(8*num_slabs-num_objs)/7==0；
#   skbuff_head_cache/dma-kmalloc-4k/mm_struct 行存在（objsize/pages 记录）
# - /proc/zoneinfo：唯一 populated zone DMA；CPU2 pagesets batch>8、count/high 有值；
#   cma_p<=8192；计算 hh0/A/A_FLOOR/C_des/A0_req，要求 A >= A0_req 且 A>=A_FLOOR
#   （不满足则等空闲/重启后再跑，不启动 gl）
# - /proc/self/cgroup root memcg（有 memory:/ 或 QEMU 无 memory 行）；
#   /proc/sys/net/core/wmem_max/rmem_max 可读；
# - /proc/self/limits：Max open files>=4096（设备实测32768）、
#   Max locked memory>=64KiB（设备实测64MB）；
# - RLIMIT_MEMLOCK 预检+mlock VmLck 期望：exploit 内 mlock cap 36544B+drain 3776B；
#   /proc/self/status VmLck 至少 36 kB（10 pages=40960B）
```

### 0.1 O_PATH 非 self 硬门（真机小测试，写 /data/local/tmp 临时文件，测试后删除）

```bash
adb -s HJS5T18A24021273 push work/tmp/opathtest /data/local/tmp/opathtest
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/opathtest; /data/local/tmp/opathtest; rm -f /data/local/tmp/opathtest'
# 期望输出 same=1（mem_fd 与 O_PATH fstat st_dev/st_ino 一致），uid=2000
```

### 0.2 SO_SNDBUF / AF_UNIX stream 能力预检

```bash
adb -s HJS5T18A24021273 push work/tmp/streamtest /data/local/tmp/streamtest
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/streamtest; /data/local/tmp/streamtest; rm -f /data/local/tmp/streamtest'
# 期望 sndbuf>=16777216，send=36544 errno=0，peek=36544 match=1，opath mem fd>=0
```

## 1. push 新二进制与准备日志

```bash
adb -s HJS5T18A24021273 push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/gl; sha256sum /data/local/tmp/gl'
# 期望 = <sha256>
timeout 8 adb -s HJS5T18A24021273 shell 'rm -f /data/local/tmp/gl-full-r6.log; : > /data/local/tmp/gl-full-r6.log; ls -l /data/local/tmp/gl-full-r6.log 2>&1'
# 期望 -rw-rw-rw- ... 0 ... /data/local/tmp/gl-full-r6.log
```

## 2. 启动 host 实时捕获与 READY 握手（同 R5）

```bash
python3 scripts/device-capture.py HJS5T18A24021273 \
  /data/local/tmp/gl-full-r6.log \
  work/logs/dev-v8-full-r6.raw \
  work/logs/dev-v8-full-r6.log \
  --timeout 14400 \
  > work/logs/dev-v8-full-r6.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
sleep 1
head -3 work/logs/dev-v8-full-r6.log
timeout 8 adb -s HJS5T18A24021273 shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r6.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v8-full-r6.raw && break; sleep 0.1; done
head -1 work/logs/dev-v8-full-r6.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

`READY_MISSING` ⇒ 不启动 gl；停 capture，排查后重来。

## 3. 启动 gl（运行期最后一条设备命令）

```bash
date -Is
timeout 8 adb -s HJS5T18A24021273 shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r6.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
sleep 3; tail -20 work/logs/dev-v8-full-r6.log
```

- 之后到结束前**不发任何 adb shell/ps/cat/stat**；只看 host 日志。
- 新流程日志顺序（R6）：
  `[reclaim] r6-early: hh0=... floor=... batch=... high=...` → `[groom] burn` →
  `[groom] align...` → `[gl] live child: start...` → `[groom] burst ... OK` →
  `[leak] ...` → `r6 compact page S=...` → `r6-guards: A memfd=... refs=70 ballast=16`
  → (K2/reset/seed/prewarm/drain/confirm 静默) → 成功/失败终态时打印
  `[reclaim] r6-prep/r6-prewarm/r6-drain/r6-params/r6-post` →
  `[probe] write rc=...` → `[capture] r6 stream: ...` → `HKIP-PID0-VERIFY` →
  `write2/3` → `B_PROOF_MARKER`。
- 期间任何 `ABORT-CAPTURE-PREP`/`ABORT-DRAIN`/`ABORT-DRAIN-AMBIG`/`ABORT-CAPTURE-SEND`/
  `ABORT-CAPTURE-VERIFY`/`ABORT-NO-DISCARD`/panic 行出现即终止判定并停 capture。

## 4. 运行期间监控（只看主机）

```bash
grep -aE "r6-early|r6-guards|r6-prep|r6-prewarm|r6-drain|r6-params|r6-post|r6 stream|ABORT-|Kernel panic|BUG:|\[probe\]|HKIP-PID0|B_PROOF_MARKER|write2/3|SLIDE-CHAIN" work/logs/dev-v8-full-r6.log | tail -60
```

- 任一终态后立即停 host capture；不轮询设备 `/proc`、不新开 adb shell。

## 5. 结束判定与收尾

### 成功
host 日志同时出现：
- `HKIP-PID0-VERIFY ... PASS`
- `write2/3 rc=0/0`
- `B_PROOF_MARKER stage=1 uid=0 euid=0`
- `r6-post: ... skbuff_delta=(0,0) dma4k_delta=(0,0) pcp0=X->pcp1=X+1 (want +1)
  ... guard=ok`
- `[capture] r6 stream: len=36544 peek=36544 valid=1 slide=... 2MB_aligned=1`
- 以及 `r6-drain: confirmed_empty=1`（Phase 2a 与 final 两行）与 `seeded=8`
- 无 panic/重启/ADB 断连
⇒ **立即停止**：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；只停 host
capture；记录证据、更新 EVIDENCE/CURRENT-STATE/handoff；每节点先 commit 后继续。

缺失 marker 但前两项存在只记“gate 未验证”，不判成功。

### Clean failure / ABORT
- 记录日志最后阶段与 `ABORT-*` 原因；停止，不自动重试；不进入 walk 的失败安全。
- 拉起设备日志并比对 raw（同 R5），保留 r2-r5 日志；不要清 boot-once/proof。
- 若失败后设备正常且未进入成功链，可清理残留 gl 进程（`ps`/`kill -9`），不改系统。

### Panic / 设备重启（疑似）
- 立即停止；记录 boot_id/uptime/boot reason/resettype/proof/marker/gl/sha；等 USB
  重新枚举；pull 设备日志（可能全零）；**不自动重试**，先分析（记录主机日志最后行、
  r6-post/confirm 行、是否已进入 walk）。

## 6. 约束

- 不 remount、不 root、不刷机、不改系统分区；设备写仅限 `/data/local/tmp` 与既定
  临时标记清理。
- 保留旧 `/data/local/tmp/gl-full-r{2,3,4,5}.log` 及主机日志。
- 任何新方案/修复必须先经独立审查（两名审查员 ACCEPT）才能实施/上真机。
- 重建：`make -C exploit build/ghostlock-dev-unix-null`；QEMU 用
  `scripts/run-v14-qemu.sh`（顺序，勿并发）。更新 sha 后先审查再上真机。
