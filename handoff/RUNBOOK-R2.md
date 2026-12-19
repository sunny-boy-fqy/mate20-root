# RUNBOOK：r2 真机执行（修复后第一次带捕获+guard 的 full）

> **状态（2026-12-19 标注）**：历史手册，已执行：r2 clean failure（`ABORT-NO-DISCARD`）；后续见 R3..R8。当前手册为 `RUNBOOK-R8.md`。

> 前置：d200 QEMU 回归 **SUCCESS**（已过：349s，guard 72→71 ok=1，marker stage=1）；
> 已实施 diff 得到独立审查（reviewer-kernel ACCEPT；reviewer-capture 待返回）；设备 USB adb 在线。
> 任何一步与这里不同（例如设备不在线、有残留 gl 进程/标记、sha 不符）→ 停下来记录，不要硬跑。
> 设备：serial `HJS5T18A24021273`（USB）；不要用无线 ADB。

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
  getprop persist.sys.boot.reason.history'
```

- 期望：device 在线；无 marker/proof；无 gl 进程；`/proc/slabinfo` 可读；
  `/sys/kernel/slab/mm_struct/*` 不可读（EACCES）；`command -v setsid` 返回 `/system/bin/setsid`
  （已实测存在；若缺失用修正后的 nohup 形态并重跑自检）。
- 如果存在 `.gl-boot-once`：不要擅自清理；先确认是不是上一次 panic/成功留下的、以及本次运行
  是否已获批准（用户规矩：失败后先分析，再决定）。
- 设备 `/data/local/tmp/gl` 目前是旧 `e30ab…`，必须 push 新二进制：

```bash
adb -s HJS5T18A24021273 push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/gl; sha256sum /data/local/tmp/gl'
# 期望: a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850
# （18:32 构建 516d8f… 与它 .text/.rodata 相同，仅注释/DWARF 行号差异）
```

## 1. 准备工作日志与捕获（严格按顺序）

```bash
# 1) 删除旧日志并新建 0 字节文件（tail -f 必须能打开已存在文件；READY 必须成为第 1 行）
timeout 8 adb -s HJS5T18A24021273 shell 'rm -f /data/local/tmp/gl-full-r2.log; : > /data/local/tmp/gl-full-r2.log; ls -l /data/local/tmp/gl-full-r2.log 2>&1'
# 期望看到 -rw-rw-rw- ... 0 ... /data/local/tmp/gl-full-r2.log（不要跳过 : > / touch）

# 2) 启动 host 实时捕获（管理型后台任务，不设短超时；脚本自身 4h 上限）
#    （在 Claude Code 里用后台 shell 运行；不要让它受 90s 命令超时影响）
python3 scripts/device-capture.py HJS5T18A24021273 \
  /data/local/tmp/gl-full-r2.log \
  work/logs/dev-v8-full-r2.raw \
  work/logs/dev-v8-full-r2.log \
  --timeout 14400 \
  > work/logs/dev-v8-full-r2.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
```

- 脚本行为：`adb -s SERIAL exec-out "tail -n +1 -f <remote>"`；raw 与带时间戳日志逐行写；
  select 的 idle 超时不会结束；只有 adb EOF 或总超时才结束；每 chunk flush，结束时 fsync。
- 说明脚本已启动：`work/logs/dev-v8-full-r2.log`（时间戳副本）开头出现 `# capture start ...`；
  `work/logs/dev-v8-full-r2.raw` 的**第一行应为 `[host] CAPTURE-READY ...`**（不是 `# capture start`）。
  等 1 秒。

```bash
# 3) READY 握手：写一行到设备日志；host 必须在几秒内看到（且必须是 raw 的第 1 行）
timeout 8 adb -s HJS5T18A24021273 shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r2.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v8-full-r2.raw && break; sleep 0.1; done
head -1 work/logs/dev-v8-full-r2.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

- 若 `READY_MISSING`：不要启动 gl；停掉捕获、检查原因（脚本/文件/tail），重来。

## 2. 启动 gl（host 后台，setsid 分离）

```bash
# 记录启动时间（此刻是最后一次允许的设备命令；之后直到结束不再发设备命令）
date -Is
timeout 8 adb -s HJS5T18A24021273 shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r2.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
```

- 注意：`&` 只作用于 `setsid ./gl`；不要用 `cd ... && rm ... && nohup ... &` 那种整串后台形态。
- 启动后**不要**再发 adb shell（包括 ps/cat/stat/读取进程状态），只读 host 的
  `work/logs/dev-v8-full-r2.raw` / `.log`（例如 `tail -f` 或定期 `grep`）。
- 检查 host raw 是否出现 `[gl] syms: disabled`（应很快出现）；若 30s 内没有，再考虑是否启动失败
  （仍尽量用 host 日志判断，必要时才查设备）。

## 3. 运行期间监控（只看主机）

在 host 上查：

```bash
grep -aE "\[gl\] syms|discard guard|tight spray|spray done|W LOCK_PI|O LOCK_PI|CMP_REQUEUE_PI|W WAIT_REQUEUE_PI|carrier landed|sched_setattr|\[probe\]|DRAIN-CAPTURE|WRITE-LANDED|SLIDE-CHAIN|write1|write2/3|HKIP-PID0|B_PROOF_MARKER|HKIP-PID0-VERIFY|ABORT-NO-DISCARD|REFUSE|clean failure|leak" \
  work/logs/dev-v8-full-r2.log | tail -20
```

- 不要发设备命令；不要 `adb shell cat`；不要读 B 的 `/proc`。
- 正常 QEMU 参考：ksnitch/groom 可能较慢（QEMU 约 2-10 分钟；真机未知，但 r1 约 94s 到 panic）。
- 结束时主机捕获会打印 summary 或结束（EOF）。

## 4. 结束条件与收尾

### 成功
若 host raw 出现全部：
- `HKIP-PID0-VERIFY ... PASS`
- `write2/3 rc=0/0`
- `B_PROOF_MARKER stage=1 uid=0 euid=0`
并且没有 panic/重启/断连：
- **停止**：不要 kill B/父、不要 reboot、不要清 boot-once、不要重跑同 boot。
- 可停掉 host 捕获（只停 host adb tail，不影响设备上的 gl；设备侧 tail 可留可清，别碰 gl）。
- 记录证据、更新文档/时间线；把主机 raw/log 与 boot 状态存档。

### Clean failure（设备仍在线）
例如：`ABORT-NO-DISCARD`、`REFUSE`（boot-once）、`carrier FAILED`、leak abort、gl 退出/停车、
`write FAILED`（sched_setattr 非 0）：
- 记录日志最后阶段与原因；停止，不自动重试。
- 若是 `ABORT-NO-DISCARD`（guard=0）：先查 guard 数值/af_unix/后台噪声，再修 reclaim；**不要改几何**。
- 失败后（且未进入成功链/没有 HKIP/cred 写入）可以清理残留 gl 进程（`ps -A | grep ' gl'`；
  `kill -9` 这些 gl PID），但**不要清 boot-once marker**（除非确认新 boot + 已获批准的下一次运行）。
- 不要清 `/data/local/tmp/gl-full-r2.log`（保留证据）。

### Panic / 设备重启（疑似）
- host 捕获会 EOF；检查 `adb devices`。
- 等 USB 重新枚举（每 5s 查 `adb devices`，最多几分钟；记录消失/恢复时间）。
- 设备回来（新 boot_id）后记录：
  ```bash
  date -Is
  adb -s HJS5T18A24021273 shell 'cat /proc/sys/kernel/random/boot_id; cat /proc/uptime;
    getprop persist.sys.boot.reason.history; getprop sys.boot.reason; getprop sys.resettype;
    getprop ro.boot.bootreason; ls -l /data/local/tmp/gl-full-r2.log; sha256sum /data/local/tmp/gl;
    ls -l /data/local/tmp/.gl-boot-once /tmp/.gl-boot-once /tmp/proof-uid0.txt /proof-uid0.txt 2>&1;
    ps -A | grep -E " gl$| gl " | grep -v grep | head -3'
  ```
- 拉取设备日志（很可能全零；仅作证据）：`adb -s ... pull /data/local/tmp/gl-full-r2.log work/tmp/devpull/full-v8-r2.devicefile`
- 记录 host 捕获结束时间、`work/logs/dev-v8-full-r2.raw` 最后一行；**停止，不自动重试**；先分析。
- capture 流单独死亡但设备在线：不是 panic。gl 仍在写设备文件；可用**新的输出文件名**再启动一次
  `scripts/device-capture.py`（它从设备文件 +1 重读并覆盖自己的 raw/ts），再按设备文件字节偏移合并/去重；
  不要在旧输出文件名上直接重启（会被覆盖）。待设备在线后确认 gl 进程是否还在；不要直接判 panic。

### 超时
- 脚本 `--timeout 14400`（4h）到点会终止；正常 ksnitch 子进程等待上限 1h/子进程。
  若到点仍未结束：记录当前最后行/设备状态，停止并分析（不要自动重跑）。

## 5. r2 后第一步分析清单（按顺序）

1. `head -3 work/logs/dev-v8-full-r2.raw`：第 1 行应为 `[host] CAPTURE-READY ...`，
   随后 `[gl] syms: disabled...`；记录 host 断连时间、最后一行是否完整。
2. 最后一条 `[ks]/[reclaim]/[groom]/[gl]/[probe]` 行；是否过了
   `[gl] spray done, entering GhostLock stage`。
3. `[groom] discard guard: mm slabs A -> B ok=?`：
   - 必须出现真实数值（非 -1、非 `UNAVAILABLE`）；若仍 UNAVAILABLE → B 未生效的 build 故障，
     停止分析，不用该 run 判几何。
   - `ok=0` → 应见 `[groom] ABORT-NO-DISCARD` 且没有 `[gl] carrier landed`/walk；语义 = 本次采样
     未观察到 slab 下降（可能未丢弃，也可能后台分配假失败）；先修 reclaim，不改几何。
   - `ok=1` → 只表示有 slab 被丢弃，**不证明目标页属于我们**；继续看 total_objects 是否降 ≥36、
     以及 `tight spray: af_unix=N`（N=0/很小 ⇒ 归属未证实）。
4. `[gl] W LOCK_PI`、`O LOCK_PI`、`CMP_REQUEUE_PI=-1 errno=35`、`W WAIT_REQUEUE_PI=-1 e=110`。
5. `[gl] carrier landed on tid N; triggering walk` 之后：
   - 有 `sched_setattr(...)=0` ⇒ walk 返回；继续看 `[probe] write rc=0`、`DRAIN-CAPTURE-OK`/
     `WRITE-LANDED`、`SLIDE-CHAIN`、`write1`、`HKIP-PID0-VERIFY`、`write2/3`、`B_PROOF_MARKER`。
   - 没有 `sched_setattr` ⇒ 优先怀疑 walk 内 panic（但最后一行也可能被捕获丢失；结合 host 时间戳
     与延迟）。若 guard=1：几何/页被抢均可能（先核对 af_unix/ total）；若 guard=0：先修 reclaim。
   - 有 `CMP/WAIT` 但**没有** `carrier landed` ⇒ 不能直接判几何；先核对 host 时间戳/捕获延迟，
     可用更长 pre-walk 延迟或直连 exec-out 复测；**不要改 `GL_WAITER_OFF`**。
6. 若 `sched_setattr` 非 0：是 `write FAILED`（不是 panic）。
7. `ABORT-NO-DISCARD`/`REFUSE`/leak abort 是 clean failure；capture 单独断开不等于 panic。
8. 与 QEMU `work/logs/scap-null-v10-r1.log`（或 `scap-null-v9-r1.log`）对照时，按用户输出行序，
   不要把 f2fs size/mtime 当作 panic 点。
9. 记录 boot_id/uptime/boot reason/主机 raw；更新 `notes/EVIDENCE.md`、`notes/CURRENT-STATE.md`、
   `work/diag/DEVICE-RUN-PLAN-A.md`、timeline（如果有）。成功时立即停止一切设备操作。

## 6. 备注

- `work/logs/dev-v8-full-r1.log` 是 r1 的（有误）host header；r1 真实结果见 EVIDENCE §九·三十三。
- 不要在运行期发 `sync`/轮询 `/proc`/开新 adb shell；额外 mm_struct 分配会干扰 fixed-geometry。
- 若需要重建二进制：`make -C exploit build/ghostlock-dev-unix-null`（Makefile 中设备目标已带
  `-DGL_PREWALK_DELAY_MS=200`）；QEMU：`build/ghostlock-scap-null`、`-d200`。
  重建后必须更新 sha 并（按用户规矩）先审查再上真机。
- QEMU 回归不要并发：一次只跑一个（2GB RAM，TCG）；用 `work/tmp/run-v10-d200.sh` 或
  `work/tmp/run-v10-qemu.sh`。
