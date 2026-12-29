# R9 门禁与实现汇总（2026-12-19）

## 1. 结果（已实现 + 两轮独立审查 ACCEPT + QEMU 六门 PASS；**2026-12-19 已真机成功**，见 `notes/EVIDENCE.md` §九·三十六）

R9 = 同 boot 安全重试（`supervisor + attempt`）：只有 pre-walk 失败以 42 退出并由
supervisor 自动重启（≤3 次）；进入 glstage/CMP 之后任何失败 fail-closed park、
不重试；panic/非 42/post-walk 失败仍立即停止。方案见
`work/diag/DEVICE-FIX-PLAN-R9.md`（rev5），执行手册 `handoff/RUNBOOK-R9.md`。

## 2. 代码/静态门

| 项 | 结果 | 证据 |
|---|---|---|
| 方案/实现审查（Reviewer A 第 4 轮） | ACCEPT（无 blocker；非阻塞项已在 rev5 处理） | `work/diag/REVIEW-R9-A4.md` |
| 方案/实现审查（Reviewer B 第 4 轮） | REJECT（B1 nice 继承；B2 QEMU 未测 live-child killpg / setpgid 父分支）→ rev5 修复 | `work/diag/REVIEW-R9-B4.md` |
| 方案/实现审查（Reviewer A 第 5 轮，rev5 实现） | **ACCEPT**，无 blocker | `work/diag/REVIEW-R9-A5.md` |
| 方案/实现审查（Reviewer B 第 5 轮，rev5 实现） | **ACCEPT**，无 blocker | `work/diag/REVIEW-R9-B5.md` |
| `scripts/verify-offsets.py` | 121/121 PASS | `work/logs/r9-verify-offsets.out` |
| `scripts/check-device-waiter-geometry.py` | **RESULT: PASS**（含 R9 断言：双标志 store 行号 < 首 `pthread_create(&` / < CMP 调用；33 goto fail_ < probe；`pause();`==25；nice 恢复/subreaper/PDEATHSIG re-arm；device 无 `R9-TEST-*`/`GL_R9_TEST_*`） | `work/logs/r9-static-checker.out` |
| 非 R9 构建等价 | `ghostlock-scap-null` .text sha256 与 R8 tag 重建逐字节一致（objdump -d 文本 sha256 `6f3319e8…`） | 见 reviewer 复核 |
| device binary | `exploit/build/ghostlock-dev-unix-null` sha256 `c77b8ce23e4457faedf7a57cef5e438bc7e06893e7dd3d10eebbbd5e93c246e7`；`scripts/r6-device-precheck.py` `EXPECTED_GL_SHA` 已锁该值 | — |

## 3. QEMU 回归（rev5 源码/最终二进制；`check-v14-log.py` 全 PASS）

| 门 | 结果 | 关键证据 | 日志 |
|---|---|---|---|
| R9 retry（合成 42） | **SUCCESS / PASS** | attempt 1 `R9-TEST-RETRY` → `exit=42 -> retry`；attempt 2 完整成功（`B_PROOF_MARKER stage=1`、r6 guard=ok、valid=1）；两次 `child nice=0` | `work/logs/v14-r9-retry.log` |
| R9 abort（真实 `r6_abortf` + 720 live burn children） | **SUCCESS / PASS** | attempt 1 在 burn 之后 `[reclaim] R9-TEST-ABORT` → 42；`[r9] killpg-clean pid=209 reaped=720 gone=1`；无 `killpg-timeout`；attempt 2 完整成功 | `work/logs/v14-r9-abort.log` |
| R9 nonretry（exit=1） | PASS（负向） | `attempt 1/3 exit=1 -> stop`，无 attempt 2 | `work/logs/v14-r9-nonretry.log` |
| R9 setpgid 注入（父端 `getpgid-unverified`） | PASS（负向） | `setpgid-unverified` → 仅直接 `kill(pid)` → `attempt 1/3 exit=43 -> stop`，无 attempt 2 | `work/logs/v14-r9-pgfail.log` |
| 非 R9 构建行为（scap-null 无 supervisor） | **SUCCESS / PASS** | 0 条 `[r9]`；完整 R8 成功链 | `work/logs/v14-r9-r8-nosuper.log` |
| R8 基线（scap-null） | **SUCCESS / PASS** | 0 条 `[r9]`；完整 R8 成功链 | `work/logs/v14-r9-baseline.log` |

QEMU 中 supervisor `pgid=0` 是因 QEMU init 未 `setsid`（真机 `setsid ./gl` 下
`pgid=supervisor pid`）。

## 4. rev5 相对 rev4 的修复（对应 Reviewer B 第 4 轮）

- **B1**：supervisor 在 raise nice 前保存 `saved_nice`；attempt 子进程恢复该 nice
  （日志 `[r9] supervisor ... saved_nice=0`、`[r9] attempt n/m child nice=0`），
  保证 R8 验证的调度优先级不变。
- **B2**：`GL_R9_TEST_ABORT` 移到 burn groom（720 子进程）之后走真实 `r6_abortf`；
  `GL_R9_TEST_SETPGIDFAIL` 改为真实跳过 setpgid 触发父端 `setpgid-unverified`
  分支；supervisor 设 `PR_SET_CHILD_SUBREAPER` 并在 ESRCH 轮询中 `waitpid(-1)` 回收
  孤儿；QEMU 断言 `reaped>=1`、`gone=1`、无 `killpg-timeout`。
- 非阻塞：42 路径“无任何线程”措辞更正为“无 glstage/CMP”；uid 下降后重装
  PDEATHSIG；非 42 stop 注释更正；`GL_R9_BOARD_GATE=1` 精确匹配；编译守卫移出
  嵌套；static checker 加强；`_d.bin` 无关改动已还原。

## 5. 真机 run（2026-12-19 20:05，用户授权“搞定就自己 reboot 上真机”）

- 结果：**未取得 B_PROOF_MARKER；无 panic；boot_id `217c31ef…` 未变**。
- 经过：fresh boot 后 precheck 其余门 PASS（gl `c77b8ce2…`），launch →
  `[r9] supervisor pid=8670 … saved_nice=0` → `attempt 1/3 pid=8671 pgid_ok=1`
  `child nice=0` → 完整 R8 链到 `r6-post guard=ok`、`waiter-armed guard=ok`、
  `sched_setattr=0 … guard=ok`、`walk completed`、`WRITE-LANDED`、`SLIDE-CHAIN` →
  **`[gl] REFUSE: a credential swap was already attempted in this boot (marker
  exists)`**（陈旧 `/data/local/tmp/.gl-boot-once`，2026-12-19 13:14 R8 成功遗留）→
  attempt park，supervisor 心跳持续。
- 结论：R9 supervisor/attempt 路径与 R8 链在真机均正常（无 panic、无 42 重试
  需求、nice=0、pgid 独立）；run 无效因旧 marker 未清，**未**清 marker、未重跑、
  未 kill 残留（待用户指示清理旧 marker 后 fresh boot 再来一次）。
- 证据：`work/logs/dev-v9-full-r9.{log,raw}`、`work/tmp/r9-precheck-final.out`、
  记录于 `handoff/RUNBOOK-R9.md` §6。

## 6. 第二次真机 run（2026-12-19 20:49，清理 marker + reboot 后）——成功

- 用户授权清理 `/data/local/tmp/.gl-boot-once` 并 reboot 重跑：fresh boot
  `9b455c0f…`；预检 `work/tmp/r9-precheck-final.out` **PASS**；launch 20:49:56
  `[r9] supervisor pid=7586 pgid=7586 max_attempts=3 backoff_ms=1000 saved_nice=0`
  → `attempt 1/3 pid=7587 pgid_ok=1` → `child nice=0` → 完整 R8 链 →
  **`B_PROOF_MARKER stage=1 uid=0 euid=0`**（+243s）、子进程 `Uid: 0 0`、
  `CapEff=0000007fffffffff`；`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、七次
  walk 全 `guard=ok`；无 ABORT/panic。
- 成功即停：未 kill、未 reboot、未清新 boot-once、未重跑。日志
  `work/logs/dev-v9-full-r9b.{log,raw}`。
- 教训：第一次 run 因陈旧 `.gl-boot-once` 在 swap 前 REFUSE（见 §5）；已在
  `notes/LESSONS.md` 记录：fresh boot 前先清旧 marker。
