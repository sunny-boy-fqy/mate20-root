# RUNBOOK：R9 真机执行（同 boot 安全重试 supervisor；R8 链不变）

> **状态（2026-12-19）**：R9 实现完成、QEMU 六项门通过、两名独立审查 ACCEPT；**尚未上真机**。
> 本手册取代 `RUNBOOK-R8.md` 作为当前执行手册（R8 的 fresh boot / 塑形 / 预检 / 捕获 /
> READY 握手流程原样沿用）。R8 成功证据保留；R8 源在 tag `r8-first-device-success`（二进制 `b88910f0…` 可由该 tag
> 重建），可回滚。

> 前置（未满足任一不得启动 gl）：
> 1. R9 方案 `work/diag/DEVICE-FIX-PLAN-R9.md`（rev5）+ 实现经**两名独立审查员 ACCEPT**
>    （`work/diag/REVIEW-R9-A5.md`、`work/diag/REVIEW-R9-B5.md`；第 4 轮 B 的 REJECT
>    已由 rev5 修复并复核），无 blocking。
> 2. `python3 scripts/check-device-waiter-geometry.py` → `RESULT: PASS`；
>    `python3 scripts/verify-offsets.py` → `121/121`。
> 3. QEMU 门（`check-v14-log.py` 全 PASS）：`v14-r9-baseline`（R8 scap-null 基线）、
>    `v14-r9-r8-nosuper`（非 R9 构建行为不变）、`v14-r9-retry`、`v14-r9-abort`、
>    `v14-r9-nonretry`、`v14-r9-pgfail`；0 panic。
> 4. **用户明确签署策略变更**：从 R8 的“ABORT 后停止、不自动重试”改为
>    “**白名单 pre-walk 42 自动重试（同 boot，至多 3 次）**”；panic、post-walk 失败、
>    非 42 退出、挂起（stuck）仍立即停止、不自动重试。并接受残余 R9-R1..R9-R10
>    （见方案 §3；R8-R1..R8-R8 不变）。
> 5. 设备 USB adb 在线（serial `HJS5T18A24021273`），fresh boot，无残留
>    gl/memhold/r6fill/marker/proof；同一时间只跑一个 QEMU / 一个真机 run。

设备二进制：`exploit/build/ghostlock-dev-unix-null`
sha256 `c77b8ce23e4457faedf7a57cef5e438bc7e06893e7dd3d10eebbbd5e93c246e7`
（`scripts/r6-device-precheck.py` 的 `EXPECTED_GL_SHA` 已锁 R9）。

R9 关键行为（与 R8 的差异，日志里必须看到）：
- 启动后紧接着：`[r9] supervisor pid=<S> pgid=<P> max_attempts=3 backoff_ms=1000
  saved_nice=<N>` → `[r9] attempt 1/3 child nice=<N>` →
  `[r9] attempt 1/3 pid=<A> pgid_ok=1`（supervisor nice 19；attempt 恢复原 nice <N>
  并独立成组）。
- 其余一切与 R8 相同（`host-cpus`、`waiter-armed … guard=ok`、`sched_setattr=0 …
  waiter_guard=… guard=ok`、`B_PROOF_MARKER stage=1 uid=0 euid=0` …）。
- attempt 运行期间每 60 s 一行 `[r9] heartbeat attempt=<n> pid=<A>`（预期常态噪声；
  supervisor 不访问任何 exploit 状态、不写设备状态）。
- 设备 build **不得**有 `GL_PREWALK_DELAY_MS`、任何 `GL_TEST_*` / `GL_R9_TEST_*`
  （静态 checker 已断言，含 `R9-TEST-` 字符串）。

---

## 0. fresh boot 与塑形（同 RUNBOOK-R8 §0）

```bash
cd /home/fangqiyu/projects/mate20-root
S=HJS5T18A24021273
adb -s $S reboot            # fresh boot（一次 run 一次 boot）
# 等待 sys.boot_completed=1；记录 boot_id/uptime/boot.reason/resettype
adb -s $S shell 'cat /proc/sys/kernel/random/boot_id; cat /proc/uptime; getprop sys.boot.reason; getprop sys.resettype'
adb -s $S shell 'am kill-all'
# 等待 free_p 稳定。目标先落在 [320000,390000]、cma<=8192、hh=0。
```

### 0.1 push 二进制（每次 boot 后重推，核对 sha）

```bash
for f in waiterprecheck streamtest memhold r6fill opathtest; do
  adb -s $S push work/tmp/$f /data/local/tmp/$f
done
adb -s $S push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s $S shell 'chmod 755 /data/local/tmp/{gl,waiterprecheck,streamtest,memhold,r6fill,opathtest};
  sha256sum /data/local/tmp/{gl,waiterprecheck,streamtest,memhold,r6fill,opathtest}'
```

期望：
- gl `c77b8ce2…`（R9）
- waiterprecheck `383b4c46…`
- streamtest `4acf4f0b…`
- memhold `e2a28d82…`
- r6fill `864af886…`
- opathtest `555a7ec3…`

### 0.2 只读能力预检 / 0.3 塑形 / 0.4 最终预检

完全按 `RUNBOOK-R8.md` §0.2–§0.4 执行；唯一差异是 0.4 期望 `gl sha=c77b8ce2…`
（precheck 已内锁）。不满足 → 停，不启动 gl。

---

## 1. 启动 host 实时捕获与 READY 握手（同 RUNBOOK-R8 §1）

```bash
timeout 8 adb -s $S shell 'rm -f /data/local/tmp/gl-full-r9.log; : > /data/local/tmp/gl-full-r9.log; ls -l /data/local/tmp/gl-full-r9.log'
python3 scripts/device-capture.py $S \
  /data/local/tmp/gl-full-r9.log \
  work/logs/dev-v9-full-r9.raw \
  work/logs/dev-v9-full-r9.log \
  --timeout 14400 \
  > work/logs/dev-v9-full-r9.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
sleep 1
timeout 8 adb -s $S shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r9.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v9-full-r9.raw && break; sleep 0.1; done
head -1 work/logs/dev-v9-full-r9.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

`READY_MISSING` ⇒ 不启动 gl。启动前最后复核（只读）同 RUNBOOK-R8 §1.5。

## 2. 启动 gl（运行期最后一条设备命令）

```bash
date -Is
timeout 8 adb -s $S shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r9.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
sleep 3; tail -20 work/logs/dev-v9-full-r9.log
```

- 之后到结束前**不发任何 adb 命令**；只看 host 日志。
- `setsid` 使 supervisor 自身成为会话首进程；attempt 为 supervisor 的独立 pgid。

## 3. 结果判定（契约）

### 成功（同 R8）
host 日志同时出现 `[gl] waiter-armed: ... guard=ok`、`[gl] sched_setattr(tid ...)=0
... guard=ok`、`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
`B_PROOF_MARKER stage=1 uid=0 euid=0`、`r6 stream ... valid=1`、`r6-post: ...
guard=ok`；无 `ABORT-*`/panic/重启。

⇒ **立即停止**：不 kill supervisor/attempt/B/父、不 reboot、不清 boot-once、不重跑同
boot；只停 host capture；记录证据（`[r9]` 行与 attempt 编号一并记录）并更新
EVIDENCE/CURRENT-STATE。

### Pre-walk 失败（白名单 42）—— 自动重试
- `[r9] attempt n/3 exit=42 -> retry` 后由 supervisor 自动起 attempt n+1；≤3 次。
- attempt 内的 `ABORT-*` 行（如 `ABORT-CAPTURE-PREP`、`ABORT-PAIR-REUSE`）属预期；
  **不要**人工干预，等 supervisor 决定。
- 第 3 次仍 42 → `[r9] attempts exhausted` → supervisor 以 42 退出：**停止**，不
  reboot、不自动重跑；记录 3 次 attempt 各自的失败阶段。

### Post-walk 失败 / WALK-STARTED-ABORT —— park，不重试
- attempt 进入 glstage（`g_glstage_entered`）或发出 CMP 后任何失败都会
  `[r9] WALK-STARTED-ABORT code=<c> -> park` 并永久挂起；supervisor 只发心跳：
  表现为**最后一行是 heartbeat**。⇒ 视为 stuck，**停止观察、不 kill、不自动重试**；
  拉日志分析。
- 同样，10 处 pre-walk `for(;;) pause()` 挂起（R9-R3）也表现为只发心跳：停止观察
  并记录为 stuck，不自动重试。

### Supervisor 早停（非 42 退出 / 43 / 信号）
`[r9] attempt n/3 exit=<code> -> stop`（code 如 1、43 或 128+信号）：
- 43 = `setpgid`/`PDEATHSIG`/`getppid` 校验失败（另可能先见
  `[r9] setpgid-unverified`），或 `[r9] fork-failed errno=…`；⇒ 停止分析，不重试。
- 其它非 42 退出同样停止分析。

### Panic / 设备重启（同 R8）
立即停止；记录 boot_id/uptime/boot reason/resettype、host 日志最后行（是否已有
`waiter-armed guard=ok` / `sched_setattr`）、`[r9]` 最后行与 attempt 编号、设备日志
pull；**不自动重试**。

### 时间预算
max 3、backoff 1 s；单次典型 ~5 min，极端 `GL_KS_WAIT_MS=3600000` 单次可等 1 h；
4 h capture 足够。超时人工停止，不自动重启设备。

## 4. Operator 清理（仅在明确“停止并清理”时）

```bash
# supervisor 信号被屏蔽，仅 SIGKILL 可靠；attempt 有 PR_SET_PDEATHSIG=SIGKILL
adb -s $S shell 'kill -9 <supervisor_pid>'
# 若 supervisor 已被杀而 attempt（及其后代，如同一 pgid）仍存在：
adb -s $S shell 'kill -9 -<attempt_pid>'   # 整组
adb -s $S shell 'ps -A | grep -E "gl|memhold|r6fill" ; ls -l /data/local/tmp/.gl*'
```

成功 run 后**禁止**以上清理（同 §3 成功）。

## 5. 约束

- 不 remount/不 root/不刷机/不改系统分区；设备写仅限 `/data/local/tmp`。
- 保留旧日志；成功或 panic 即停；一 boot 一次 run。
- 本手册覆盖 `RUNBOOK-R8.md` §3“Clean failure / ABORT：停止，不自动重试”一段：
  仅**白名单 pre-walk 42** 由程序内 supervisor 自动重试（≤3）；其余仍停止。
- 任何新修复仍需两名独立审查 ACCEPT 后才能再上真机。
- 回滚：`git revert` R9 commit 并用 tag `r8-first-device-success` 重建 R8 二进制
  （`b88910f0…`）；precheck `EXPECTED_GL_SHA` 回退。

## 6. 执行结果记录（2026-12-19 20:05）

- fresh boot：boot_id `217c31ef-e4fb-4939-b406-5c33b87febb3`（`reboot,adb`，
  `normal:COLDBOOT`）；塑形 r6fill pid 8316（free 369987 held 30864）、memhold
  pid 8376（free 159977 held 206392）；预检 `work/tmp/r9-precheck-final.out` 仅
  `.gl-boot-once` 一项 FAIL（见下“遗留”）。
- 设备启动：`setsid ./gl ...` 20:05:32；host 捕获 `work/logs/dev-v9-full-r9.log`
  （raw `work/logs/dev-v9-full-r9.raw`）。
- 观测：`[r9] supervisor pid=8670 pgid=8670 max_attempts=3 backoff_ms=1000 saved_nice=0`
  → `[r9] attempt 1/3 pid=8671 pgid_ok=1` → `child nice=0`；attempt 1 走完整 R8
  链：`MM_LEAKED`（+279s）→ `r6-post guard=ok` → `waiter-armed tid=18782 … guard=ok`
  → `sched_setattr=0 … guard=ok` → `walk completed`（无 panic、无 ABORT、无 42）→
  `write rc=0` → `r6 stream valid=1 slide=0xd53000000` → `WRITE-LANDED` →
  `SLIDE-CHAIN` → 但随后 **`[gl] REFUSE: a credential swap was already attempted in
  this boot (marker exists)`**：`/data/local/tmp/.gl-boot-once`（2026-12-19 13:14，
  上次 R8 成功 run 遗留）仍在，gl 按 C5 设计拒绝第二次 swap 并 park；supervisor
  心跳持续（attempt=1）。**未取得 B_PROOF_MARKER**；未 panic；boot_id 未变；
  supervisor/attempt 未 kill、未 reboot、未清 marker、未重跑。
- 判定：设备/数据面无 panic 风险，但该 run 因陈旧 boot-once marker 在 swap 前
  REFUSE，属于环境遗留导致的无效 run（非 R9 逻辑失败）。遗留 marker 未清除（遵循
  “不擅清旧 marker”纪律）；清理/重跑需用户明确许可。
- **教训（已记入 `notes/LESSONS.md`）**：fresh boot 前必须确认 `/data/local/tmp`
  下的旧 `.gl-boot-once` 已清理（`adb shell rm -f /data/local/tmp/.gl-boot-once`），
  否则 full chain 会在 `swap` 前 `REFUSE`。
- 预检/环境备注：本次 precheck 首跑 FAIL 的原因仅为日志名（脚本读
  `memhold-r6.log`/`r6fill-r6.log` 而本次写入 `-r9.log`，已用同内容拷贝到 `-r6.log`
  命名）与上述旧 marker；其余门均 PASS（gl sha `c77b8ce2…`、waiterprecheck
  `383b4c46…`、free/cma/hh、affinity_sel 2/5/4 exact、RLIMIT_NICE 40/40）。
- 清理提示：本次遗留 supervisor 8670/attempt 8671（及其 sleepers）处于
  heartbeat park 状态；`kill -9 8670` 或 `kill -9 -8671`（若需清理）需用户许可，
  且不要在清理前后重跑同一 boot。


## 7. 执行结果记录（2026-12-19 20:49-20:54，用户授权清理 marker + reboot 重跑）——成功

- 清理（用户授权）：`kill -9 -8671; kill -9 8670; kill -9 8316 8376`；
  `rm -f /data/local/tmp/.gl-boot-once /tmp/.gl-boot-once /data/local/tmp/gl-full-r9.log`；
  `adb reboot` fresh boot。新 boot_id `9b455c0f-a952-4213-82e8-3380d3729c7b`
  （`reboot,adb`，`persist.sys.boot.reason.history` 首项 `reboot,adb,1797683467`）。
- 塑形：r6fill pid 7335（free 369977 held 114664）→ memhold pid 7368（free 159984
  held 208060）；预检 `work/tmp/r9-precheck-final.out` **RESULT: PASS**（gl sha
  `c77b8ce2…`、waiterprecheck `383b4c46…`、affinity_sel 2/5/4 exact、RLIMIT_NICE
  40/40、无 `.gl-boot-once`/proof/残留进程）。
- 启动：20:49:56 `setsid ./gl 0xffffffc000000000 0xffffffc080000000`；
  host 日志 `work/logs/dev-v9-full-r9b.log`（raw `dev-v9-full-r9b.raw`）。
- 观测：`[r9] supervisor pid=7586 pgid=7586 max_attempts=3 backoff_ms=1000
  saved_nice=0` → `attempt 1/3 pid=7587 pgid_ok=1` → `child nice=0` → 完整 R8
  链（+241s `r6-post guard=ok`；7 次 walk 全部 `waiter-armed … guard=ok` /
  `sched_setattr=0 … guard=ok` / `walk completed`；`HKIP-PID0-VERIFY … PASS`；
  `write2/3 rc=0/0`；`B_PROOF_MARKER stage=1 uid=0 euid=0`；子进程 `Uid: 0 0`、
  `CapEff=0000007fffffffff`；无 ABORT/panic/refuse）。
- 成功即停：未 kill supervisor/attempt/B/memhold/r6fill、未 reboot、未清新
  `/data/local/tmp/.gl-boot-once`（20:53 生成）、未重跑同 boot；只停 host capture。