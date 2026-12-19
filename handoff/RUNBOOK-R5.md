# RUNBOOK：r5 真机执行（R4：order-3 align/burst + Fix A-D）

> **状态（2026-12-19 标注）**：历史手册，已执行：r5 首次 PI walk kernel panic；后续见 R6..R8。当前手册为 `RUNBOOK-R8.md`。

> 前置：QEMU v12 回归 `scap-null-v12-r1` 与 `scap-null-v12-d200` 均 SUCCESS
> （`work/logs/v12-qemu-stats.txt`、`work/logs/scap-null-v12-*.log`）；R4 方案 rev3/rev4 与
> 最终 diff 经两名审查员 ACCEPT（`work/diag/DEVICE-FIX-PLAN-R4.md`、
> `work/diag/R4-DIFF-SUMMARY.md`）；设备 USB adb 在线。
> 任何一步与这里不同（设备不在线、有残留 gl/标记、sha 不符、boot_id 变）→ 停下记录，不硬跑。
> 设备 serial `HJS5T18A24021273`（USB）；不要用无线 ADB；不要一次跑多个 QEMU。

设备二进制（R4 Stage-2）：
- `exploit/build/ghostlock-dev-unix-null` =
  `0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`
- 设备当前旧的 `/data/local/tmp/gl` 应为 r3/r4 的
  `998226ff7fb09ad9d6d2486619814a77f115164c8d04b86226486d6046f3e5b5`（push 前记录）。
- 当前设备 boot_id 预期仍 `e00cbb0a-6f23-4a80-828c-8a2fe4404cc7`（r4 后未再重启；若变则记录）。

## 0. 预检（启动前，全部只读）

```bash
cd /home/fangqiyu/projects/mate20-root
adb devices -l
adb -s HJS5T18A24021273 shell 'id; cat /proc/uptime; cat /proc/sys/kernel/random/boot_id; date;
  cat /proc/sys/kernel/pid_max; uname -a;
  sha256sum /data/local/tmp/gl 2>&1; ls -l /data/local/tmp/gl 2>&1;
  ls -l /data/local/tmp/.gl-boot-once /tmp/.gl-boot-once /tmp/proof-uid0.txt /proof-uid0.txt 2>&1;
  ps -A | grep -E " gl$| order3_probe" | grep -v grep | head -5;
  command -v setsid; command -v tail;
  grep -E "MemFree|MemAvailable" /proc/meminfo; grep "^mm_struct " /proc/slabinfo;
  ls -l /data/local/tmp/gl-full-r2.log /data/local/tmp/gl-full-r3.log /data/local/tmp/gl-full-r4.log;
  getprop persist.sys.boot.reason.history'
```

- 期望：device 在线；无 marker/proof；无 gl/探针残留；`/proc/slabinfo` 可读；setsid/tail 存在；
  `/data/local/tmp/gl` = `998226ff…`；r2/r3/r4 日志保留。
- `MemFree` 若很低（< 300MB）Stage-2 的 align 可能 fail-closed（`ABORT-NO-ORDER3`）;
  这属于安全失败，按 §5 记录后分析（不要盲目重试）。

## 1. push 新二进制与准备日志

```bash
adb -s HJS5T18A24021273 push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/gl; sha256sum /data/local/tmp/gl'
# 期望: 0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743

timeout 8 adb -s HJS5T18A24021273 shell 'rm -f /data/local/tmp/gl-full-r5.log; : > /data/local/tmp/gl-full-r5.log; ls -l /data/local/tmp/gl-full-r5.log 2>&1'
# 期望 -rw-rw-rw- ... 0 ... /data/local/tmp/gl-full-r5.log
```

## 2. 启动 host 实时捕获与 READY 握手

```bash
python3 scripts/device-capture.py HJS5T18A24021273 \
  /data/local/tmp/gl-full-r5.log \
  work/logs/dev-v8-full-r5.raw \
  work/logs/dev-v8-full-r5.log \
  --timeout 14400 \
  > work/logs/dev-v8-full-r5.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
sleep 1
head -3 work/logs/dev-v8-full-r5.log
# 期望首行 `# capture start ...`

timeout 8 adb -s HJS5T18A24021273 shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r5.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v8-full-r5.raw && break; sleep 0.1; done
head -1 work/logs/dev-v8-full-r5.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

- `READY_MISSING` ⇒ 不启动 gl；停 capture，排查后重来。

## 3. 启动 gl（运行期最后一条设备命令）

```bash
date -Is
timeout 8 adb -s HJS5T18A24021273 shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r5.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
sleep 3; tail -20 work/logs/dev-v8-full-r5.log
```

- 之后到结束前**不发任何 adb shell/ps/cat/stat**；只看 host 日志。
- 新流程日志顺序（r5）：`[groom] burn` → `[groom] align: ...`（可能多批）→
  `[groom] align: OK ...` → `[ks] ...`（A ksnitch）→ `[groom] burst: ... OK` →
  `[gl] live child: start ... (burst, gated)` → `[groom] target child ...` →
  `[leak] holding 20s` → `leaker early pin` → `[gl] live child mm=...`（B ksnitch 后）→
  `[groom] post=...` → ballast → seeds → release → guard → tight spray → walk。
  （A ksnitch 与 B start 的实际行序以代码为准：B start 在 burst 结束前打印，A ksnitch 输出
  在 A gate 释放后出现。）

## 4. 运行期间监控（只看主机）

```bash
grep -aE "\[groom\] align|\[groom\] burst|ABORT-NO-ORDER3|\[gl\] syms|spray armed|tight spray|fixed window|discard guard|ABORT-NO-DISCARD|REFUSE|\[gl\] live child|target child|carrier landed|sched_setattr|\[probe\]|HKIP-PID0|B_PROOF_MARKER|write2/3|KernelSnitch A failed|live child B leak failed" work/logs/dev-v8-full-r5.log | tail -40
```

- 任一终态（ABORT-NO-ORDER3 / ABORT-NO-DISCARD / 成功链 / capture EOF）后立即停掉 host capture。
- 运行期间不得轮询设备 `/proc`、不得新开 adb shell。

## 5. 结束判定与收尾

### 成功
host 日志同时出现 `HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
`B_PROOF_MARKER stage=1 uid=0 euid=0`，且无 panic/重启/断连；并已看到
- `[groom] align: OK ...`、`[groom] burst: ... OK`；
- `spray armed=1`、`tight spray: af_unix=N`（记录 N；N=0/很小 ⇒ 归属未证实）；
- `fixed window: released=70 ... drain pushes=16`；
- `discard guard: mm slabs A -> B ok=1` 且 `total_objects` 降幅 ≥36。
- **立即停止**：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；只停 host capture；
  记录证据、更新文档。

### Clean failure
- 记录日志最后阶段与原因；停止，不自动重试。
- `ABORT-NO-ORDER3`（`align`/`burst`/A或B非网格/内存预算/读失败/order-0 回退）：
  提前 fail-closed，未进 release/walk；看具体打印（`align:` 批次、`burst:` delta、
  内存、A/B mm 地址），**不改几何/`GL_WAITER_OFF`**。
- `ABORT-NO-DISCARD`（Fix C guard）：看 close 前新采样的 `mm slabs A -> B` 与
  `total_objects A -> B`：`B==A` 未丢弃？`B==A-1` 但 total 降 <36（可能 32KB 对齐 order-0
  目标）。同时看 `tight spray: af_unix=N`、`fixed window`。
- `KernelSnitch A failed` / `live child B leak failed`：看 `[ks]` 输出（网格/约束/扫描）；
  失败清理路径退出。
- 失败后（未进入成功链）可清理残留 gl 进程（`ps -A | grep ' gl'`；`kill -9`）；
  不要清 boot-once marker；不要清 `/data/local/tmp/gl-full-r5.log`；保留 r2-r4 日志。
- 拉设备日志并比对：
  `adb -s ... pull /data/local/tmp/gl-full-r5.log work/tmp/devpull/full-v8-r5.devicefile`
  `cmp work/tmp/devpull/full-v8-r5.devicefile work/logs/dev-v8-full-r5.raw && echo RAW_IDENTICAL`

### Panic / 设备重启（疑似）
- host 捕获 EOF；`adb devices` 检查；等 USB 重新枚举（记录消失/恢复时间）。
- 记录 boot_id/uptime/boot reason/resettype/marker/proof/gl/sha；pull 日志（可能全零）；
  **停止，不自动重试**，先分析。

### 超时
- `--timeout 14400` 到点终止；记录最后行/设备状态；停止并分析，不自动重跑。

## 6. 备注与约束

- 不 remount、不 root、不刷机、不改系统分区；设备写仅限 `/data/local/tmp`。
- 保留 `gl-full-r2.log`(7516B)/`gl-full-r3.log`(8349B)/`gl-full-r4.log`(7358B) 及对应
  `work/logs/dev-v8-full-r{2,3,4}.*`；探针日志 `work/logs/order3-probe-*.log` 保留。
- 若需重建：`make -C exploit build/ghostlock-dev-unix-null`；QEMU 用
  `work/tmp/run-v12-qemu.sh`（顺序，勿并发）。重建后更新 sha 并按规矩先审查再上真机。
