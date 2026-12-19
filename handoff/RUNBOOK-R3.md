# RUNBOOK：r3 真机执行（Fix A/B/C/D 后，新设备二进制）

> **状态（2026-12-19 标注）**：历史手册，已执行：r3 clean failure（KernelSnitch 失败）→ r4 clean failure（guard ok=0）；后续见 R4/R5..R8。当前手册为 `RUNBOOK-R8.md`。

> 前置：QEMU v11 回归 `scap-null-v11-r1` 与 `scap-null-v11-d200` 均 SUCCESS（见
> `work/logs/v11-qemu-stats.txt` 与 `work/logs/scap-null-v11-*.log`）；R3 方案
> `work/diag/DEVICE-FIX-PLAN-R3.md` rev3 经两名审查员 ACCEPT；设备 USB adb 在线。
> 任何一步与这里不同（设备不在线、有残留 gl/标记、sha 不符、boot_id 变）→ 停下来记录，不要硬跑。
> 设备：serial `HJS5T18A24021273`（USB）；不要用无线 ADB；不要一次跑多个 QEMU。

设备二进制（R3）：
- 主机 `exploit/build/ghostlock-dev-unix-null` =
  `998226ff7fb09ad9d6d2486619814a77f115164c8d04b86226486d6046f3e5b5`
- 设备当前旧的 `/data/local/tmp/gl` 应为 r2 的
  `a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850`（push 前记录）。

## 0. 预检（启动前，全部只读）

```bash
cd /home/fangqiyu/projects/mate20-root
adb devices -l
adb -s HJS5T18A24021273 shell 'id; cat /proc/uptime; cat /proc/sys/kernel/random/boot_id; date;
  uname -a; sha256sum /data/local/tmp/gl 2>&1; ls -l /data/local/tmp/gl 2>&1;
  ls -l /data/local/tmp/.gl-boot-once /tmp/.gl-boot-once /tmp/proof-uid0.txt /proof-uid0.txt 2>&1;
  ps -A | grep -E " gl$| gl " | grep -v grep | head -5;
  command -v setsid; command -v tail;
  grep -E "MemFree|MemAvailable" /proc/meminfo; grep "^mm_struct " /proc/slabinfo;
  ls -l /data/local/tmp/gl-full-r2.log;
  getprop persist.sys.boot.reason.history'
```

- 期望：device 在线；boot_id 仍 `d7a9ef4d-786d-48da-809a-8da1e8a2613a`（若变则先记录/分析，
  不直接跑）；无 marker/proof；无 gl 进程；`/proc/slabinfo` 可读；`setsid`=`/system/bin/setsid`；
  `/data/local/tmp/gl` = `a8c7e28e…`；r2 日志 `gl-full-r2.log`（7516B）保留。
- 如存在 `.gl-boot-once`：不要擅自清理；先确认来源与本次是否获批。

## 1. push 新二进制与准备日志

```bash
adb -s HJS5T18A24021273 push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/gl; sha256sum /data/local/tmp/gl'
# 期望: 998226ff7fb09ad9d6d2486619814a77f115164c8d04b86226486d6046f3e5b5

# 新建 0 字节 r3 日志（保留 r2 日志与旧文件名）
timeout 8 adb -s HJS5T18A24021273 shell 'rm -f /data/local/tmp/gl-full-r3.log; : > /data/local/tmp/gl-full-r3.log; ls -l /data/local/tmp/gl-full-r3.log 2>&1'
# 期望 -rw-rw-rw- ... 0 ... /data/local/tmp/gl-full-r3.log
```

## 2. 启动 host 实时捕获与 READY 握手

```bash
# 后台任务（不设短超时；脚本自身 14400s 上限）
python3 scripts/device-capture.py HJS5T18A24021273 \
  /data/local/tmp/gl-full-r3.log \
  work/logs/dev-v8-full-r3.raw \
  work/logs/dev-v8-full-r3.log \
  --timeout 14400 \
  > work/logs/dev-v8-full-r3.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
sleep 1
head -3 work/logs/dev-v8-full-r3.log
# 期望首行 `# capture start ...`；raw 此时应为空

# READY 握手
timeout 8 adb -s HJS5T18A24021273 shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r3.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v8-full-r3.raw && break; sleep 0.1; done
head -1 work/logs/dev-v8-full-r3.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

- `READY_MISSING`（或 raw 第 1 行不是 READY）⇒ 不启动 gl；停掉 capture，排查后重来。

## 3. 启动 gl（运行期最后一条设备命令）

```bash
date -Is
timeout 8 adb -s HJS5T18A24021273 shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r3.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
sleep 3; tail -20 work/logs/dev-v8-full-r3.log
```

- 之后到结束前**不发任何 adb shell/ps/cat/stat**；只看 host 日志。
- 约数秒内应出现 `[gl] syms: disabled` 与 `[reclaim] spray armed=1`；kgnitch/groom 真机约
  1-2 分钟（r2 全流程 ~65s 到 guard）。

## 4. 运行期间监控（只看主机）

```bash
grep -aE "\[gl\] syms|spray armed|tight spray|fixed window|discard guard|ABORT-NO-DISCARD|REFUSE|carrier landed|sched_setattr|\[probe\]|HKIP-PID0|B_PROOF_MARKER|HKIP-PID0-VERIFY|clean failure|leak" work/logs/dev-v8-full-r3.log | tail -30
tail -5 work/logs/dev-v8-full-r3.log
```

- 出现终态（ABORT / REFUSE / 成功链 / capture EOF）后立即停掉 host capture
  （`tail -f` 不会自己 EOF；kill 该 host capture 进程；不要对设备发 kill/命令）。
- 运行期间不得轮询设备 `/proc`、不得新开 adb shell。

## 5. 结束判定与收尾

### 成功
host 日志同时出现：
- `HKIP-PID0-VERIFY ... PASS`
- `write2/3 rc=0/0`
- `B_PROOF_MARKER stage=1 uid=0 euid=0`

且无 panic/重启/断连，并已看到 `tight spray: af_unix=N`（记录 N；N=0/很小 ⇒ 归属未证实）、
`fixed window: released=70 ... drain pushes=16`、`discard guard ... ok=1` 且 `total_objects`
降幅 ≥36：
- **立即停止**：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；只停 host capture。
- 记录证据、更新文档/时间线，存档 raw/log/boot 状态。

### Clean failure（设备在线）
- 记录最后阶段/原因；停止，不自动重试。
- 若 `ABORT-NO-DISCARD`（guard=0）：先看新打印的 `discard guard: mm slabs A -> B ok=?` 与
  `total_objects A -> B`（pre 是 close 前新采样）：`B==A` → 目标 slab 未丢弃；`B==A-1` 但
  total 降幅 <36 → 可能是 order-0 回退目标；`UNAVAILABLE` → 计数读失败。同时看 `tight spray:
  af_unix=N` 与 `fixed window: released=...`；**不改几何、不改 `GL_WAITER_OFF`**。
- 可清理残留 gl 进程（`ps -A | grep ' gl'`，`kill -9`）；不要清 boot-once marker；不要清
  `/data/local/tmp/gl-full-r3.log`。
- 拉设备日志并比对 host raw：
  `adb -s HJS5T18A24021273 pull /data/local/tmp/gl-full-r3.log work/tmp/devpull/full-v8-r3.devicefile`
  `cmp work/tmp/devpull/full-v8-r3.devicefile work/logs/dev-v8-full-r3.raw && echo RAW_IDENTICAL`

### Panic / 设备重启（疑似）
- host 捕获 EOF；`adb devices` 检查；每 5s 等 USB 重新枚举，记录消失/恢复时间。
- 设备回来（新 boot_id）后记录 boot_id/uptime/boot reason/resettype/marker/proof/gl 进程/
  sha；pull 设备日志（很可能全零）；记录捕获结束时间与 raw 最后一行；**停止，不自动重试**，
  先分析。

### 超时
- `--timeout 14400`（4h）到点终止；记录最后行/设备状态，停止并分析；不自动重跑。

## 6. r3 后第一步分析清单

1. `head -3 work/logs/dev-v8-full-r3.raw`：第 1 行应为 `[host] CAPTURE-READY ...`，随后
   `[gl] syms: disabled...`；记录断连时间、最后一行是否完整。
2. `spray armed=1`、`tight spray: af_unix=N`（记录 N；QEMU 是 4096，设备历史是 512）、
   `fixed window: released=70 (...); drain pushes=16` 是否出现。
3. `discard guard: mm slabs A -> B ok=?`（真实数值）与 `total_objects A -> B objects C -> D`：
   - 必须 `ok=1` 且 `B < A`、`A_total - B_total >= 36`，才继续看 walk；
   - `ok=0` → 应看到 `ABORT-NO-DISCARD`，没有 `carrier landed`/walk；按设备状态与上面数值分析。
4. `[gl] W LOCK_PI`、`O LOCK_PI`、`CMP_REQUEUE_PI=-1 errno=35`、`W WAIT_REQUEUE_PI=-1 e=110`、
   `carrier landed on tid N; triggering walk`、`sched_setattr(...)=0`（pre-walk 有 200ms 延迟）。
5. `sched_setattr` 非 0 = `write FAILED`（非 panic）；无 `sched_setattr` = 疑似 walk 内 panic
   （结合 host 时间戳与 200ms 延迟）；有 CMP/WAIT 无 `carrier landed` = 不能直接判几何
   （核对捕获延迟，复测用直连/更长延迟，不改 `GL_WAITER_OFF`）。
6. 完整成功链：`[probe] write rc=0` → `DRAIN-CAPTURE-OK`/`WRITE-LANDED` → `SLIDE-CHAIN` →
   `write1` → `HKIP-PID0-VERIFY ... PASS` → `write2/3 rc=0/0` →
   `B_PROOF_MARKER stage=1 uid=0 euid=0`。
7. 记录 boot_id/uptime/boot reason/主机 raw；更新 `notes/EVIDENCE.md`、
   `notes/CURRENT-STATE.md`、`work/diag/DEVICE-RUN-PLAN-A.md`。成功即停止一切设备操作。

## 7. 备注与约束

- 不 remount、不 root、不刷机、不改系统分区；设备写仅限 `/data/local/tmp`。
- 旧文件保留：`/data/local/tmp/gl-full-r2.log`（7516B）、`work/logs/dev-v8-full-r2.*`。
- 若需重建：`make -C exploit build/ghostlock-dev-unix-null`（Makefile 已含
  `-DGL_PREWALK_DELAY_MS=200`）；QEMU 用 `work/tmp/run-v11-qemu.sh`（顺序，勿并发）。
- 重建后必须更新 sha 并按规矩先审查再上真机。
