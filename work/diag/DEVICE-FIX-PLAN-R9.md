# 真机改进方案 R9（rev2）：同 boot 安全重试（safe relaunch）以提升成功率

日期：2026-12-19（rev2：按两名独立审查员 A/B 首轮 REJECT 的 blocking 项修订）
状态：**rev2；未修改 exploit 代码、未上真机、未 push。** 需两名审查员复核 ACCEPT 后才可实施。
前置：R8（commit `0349977`/`b676770`/`3424438`/`c7517f3`，tag `r8-first-device-success`）
于 2026-12-19 在 HMA-AL00 真机全链成功（一次，7 次 walk 均 `guard=ok`）。

## 0. rev2 变更（逐条回应首轮 REJECT）

| # | 审查意见 | rev2 处理 |
|---|---|---|
| A-B1/B-1 | §2.1 漏掉 `goto fail_*`（`fail_after_burst`/`fail_with_leak`/`fail_before_leak`/`fail_after_leak`）返回 1，且误称其为“旧 QEMU 路径”；device target 同时定义 `GL_FIXED_GEOM` 与 `GL_R6_CAPTURE_PREP` | §2.1 逐处枚举全部 33 个 `goto fail_*` + `r6_abortf` + `exit(3/5)` + 早退 `return 1` + `for(;;) pause()`；`fail_*` 全部是 pre-probe（<8540）路径，转换为 42；pause 逐条判定 |
| A-B2/B-2 | §1.2 与 §2.4 写了两个互相矛盾的进程组设计，其中 `kill(-supervisor_pgid)` 可误杀外部 adb/shell | 删除 supervisor 自身 pgid 的任何 kill；唯一设计：attempt 子进程 `setpgid(0,0)`，supervisor 同时父端 `setpgid(pid,pid)` 并**校验** `getpgid(pid)==pid`，验证失败不 killpg、以不可重试码退出；stop 后轮询 `kill(-pid,0)` 至 ESRCH + settle |
| A-B3/B-3 | supervisor 插入点“setvbuf 后、信号屏蔽前、glargs 后”自相矛盾；会包住 `argv[1]=="h"` 的 root helper | 插入点**严格在 line 4403 之后**（helper h / `--s2` / `--carrier-only` / gdb / offline 分派全部之后）；排除模式逐项列出；sigprocmask 已在 4383 执行，supervisor 继承屏蔽 |
| A-B4/B-4 | 失败检测契约错误：post-walk 失败 park 不退出，supervisor 永远 waitpid 阻塞；RUNBOOK 以退出码/ABORT 行判定失效 | §2.7：成功 park 是期望（不 kill）；post-walk 失败 park 亦是“不可重试、保持运行”，由 host 日志最后阶段 + 超时判定；supervisor 周期心跳 `[r9] heartbeat attempt=N t=...`；明确禁止 operator SIGKILL parked attempt |
| A-B5 | `r6_abortf` 5/6→42 无条件改会让 `--no-supervisor` QEMU 路径不再逐字节一致 | 42 重映射仅在 supervisor 启用时生效（`g_r9_active`/`GL_R9_SUPERVISOR`）；supervisor 关闭时 exit code 保持 R8 原值 |
| A/B 非阻塞 | 缺少运行时 walk 不变量 | `gl_write_started()`：`gl_write_common` 在 `syscall(SYS_sched_setattr, wtid, &seta, 0)`（glstage.c:1113）前立即 `__atomic_store_n(&g_walk_started,1)`；`r9_retry_exit()` 先断言 `!g_walk_started`，已置位则改为不可重试 `park()` 并告警 |
| B-4 | QEMU 强制重试用例无法运行：run-v14-qemu.sh 在 ABORT-* 上 early-stop；check-v14-log.py 把 ABORT 视为失败 | §2.8：QEMU-only 测试用**独立标记** `R9-TEST-RETRY`（不匹配 ABORT 正则），再跑真正 R6 流程成功；run-v14-qemu.sh 不 early-stop 该标记；check-v14-log.py 增加 `--expect-r9-retry` 模式（允许恰好一次 R9-TEST-RETRY 后接完整成功门）；并保留/新增**不定义 `GL_R9_SUPERVISOR`** 的 QEMU target 证明 R8 路径源码级不变 |
| B 其他 | 缺 `GL_R9_TEST_RETRY` 编译期互斥、env 数值夹紧、checker 断言、行号 | §2.8 加 `#if defined(GL_DEVICE_BUILD) && defined(GL_R9_TEST_RETRY) #error`；`GL_R9_MAX_ATTEMPTS` 夹 1..10、非法值回默认；`check-device-waiter-geometry.py` 增加 R9 断言（device 规则定义 `GL_R9_SUPERVISOR`+`GL_DEVICE_CLEANUP`、不含 `GL_R9_TEST_RETRY`、QEMU 规则不定义 `GL_R9_SUPERVISOR`）；行号按代码实际 |
| A-B1 附 | 同一 boot 内重新 groom 会扰动固定 slab 布局（代码 5111-5174 注释） | §1.3 明确承认：R9 依赖 r6 guard/verify 使扰动 fail-closed（42 或放弃），不声称同 boot 状态与首 boot 等效 |
| A 建议 | `GL_KS_ATTEMPTS` 3→5 | 不纳入 R9 默认；作为独立小改动（可选 env），因会拉长 monitor 窗口（见 §1.5） |
| A-B3 附 | 时间预算：`GL_KS_WAIT_MS=3600000` 可能使单次 attempt ~1h | §2.6 写明；RUNBOOK 4h 超时覆盖 3 次 ~5min 典型或 1 次长等待；超限即停 |
| A 建议 | 第 n>1 次前板级状态 gate | §1.5 选项：仅诊断/或 fail-closed（若 free<floor 则 42 → 放弃），默认只打印不改变 |
| A/B | `exit(3)` 8485 在 device build 基本是死代码（verify 通过即 `g_reclaim_ok=1`） | §2.1 标注 dead；仍转换以防万一 |

## 1. 背景与目标

R8 成功日志（`work/logs/dev-v8-full-r8.log`）：7 次 walk 全部 `waiter-armed ...
guard=ok` / `sched_setattr=0 ... waiter_guard=nv=1->1 vol=1->1 guard=ok`，说明
成功 run 内部确定；R8 是一次成功不是统计。R7 及之前的真机失败集中在：
(a) GhostLock 首轮 walk panic（R8 修 waiter 覆盖；R8-R7 捕获物理归属仍残余）；
(b) **pre-walk 阶段 ABORT**（`r6-early`/`r6-prep`/`r6-drain`/`r6-post`、Ksnitch
失败/`NO-ORDER3`、guard=0、monitor 失败、open_mem 失败），全部发生在任何
kernel walk 之前。真机上一旦 pre-walk 失败，当前只能人工重启或手动重来。

R9 的目标：**在同一个 boot 内，对 pre-walk 安全失败自动重试（至多 3 次）**，
不改变 R8 已成功的 walk 几何与成功判定。post-walk 失败仍 fail-closed park，
不重试。

### 1.1 关键事实：失败 run 杀不掉自己

进入 GhostLock stage 后 W/O 线程在栈上有 stale waiter / PI futex，`exit_group`
的 `futex_exit_release` 可能死锁（旧注释）；所以失败进程不能靠 exit 重试。
R9 用 supervisor 进程在外部 `SIGKILL` 整个 attempt 进程组（杀死 W/O 线程和全部
子进程），而 attempt 自己从不 exit_group（42 只是 exit 自身父线程前由 supervisor
清理）。**42 路径没有任何 glstage W/O 线程**（首次 `gl_write` 是 8540 的 probe walk；
所有 42 出口都在 8540 之前，见 §2.1）。

### 1.2 R9 设计：supervisor + attempt 子进程

- supervisor 位于 `main()` **line 4403 之后**（在信号屏蔽 `sigprocmask` 4383、
  glargs 解析、`h` helper 分派 4400、`--s2` 4389、`--carrier-only` 4395、gdb/offline
  判定之后）。排除条件（任何一条成立都不进 supervisor，走 R8 原路径）：
  - `argv[1] == "h"`（core_pattern helper，4040 前已经 return）
  - `GL_S2_MODE` / `--s2`
  - `GL_CARRIER_ONLY` / `--carrier-only`
  - `gdb` / `offline`
  - `--no-supervisor`（argv 第 4 个参数）或环境 `GL_SUP=0`
  - 未定义 `GL_R9_SUPERVISOR`（QEMU 默认 target）
- supervisor 流程（只做 fork/waitpid/kill/poll/printf，自己不 groom/socket/线程）：
  1. 记 `getpid()`、读 `GL_R9_MAX_ATTEMPTS`（默认 3，夹 1..10，非法值回默认）、
     `GL_R9_BACKOFF_MS`（默认 1000，夹 0..60000）。
  2. 循环 `n=1..max`：`fork()` attempt；子进程立即 `setpgid(0,0)`，失败以 **43**
     （不可重试）退出；设置环境变量 `GL_R9_ATTEMPT=n`，然后**返回正常 main 主体**
     （R8 路径；其开头已有 sigprocmask，子进程继承 supervisor 已屏蔽的
     SIGHUP/SIGINT/SIGTERM/SIGPIPE 并再次 sigprocmask 无害）。
  3. 父进程立即 `setpgid(pid, pid)`（与子进程 race-free），并 `getpgid(pid)`
     校验 `== pid`；校验失败则**不调用 killpg**，设置 `unverified=1`，以不可重试
     码 43 结束 supervisor（打印 `[r9] setpgid-unverified`）。
  4. 父进程 `waitpid(pid, &st, WNOHANG)` 轮询（同时每 30 s 打印心跳
     `[r9] heartbeat attempt=%d pid=%d alive=%d`）。成功/不可重试的 attempt 若
     park 则永不退出——supervisor 心跳持续，直到 host 侧结束采集。
  5. 退出码解析：`WIFEXITED && status==42` → **安全重试**；其他（含 0/1/3/5/6/43/
     signal）→ 不可重试，打印 `[r9] attempt %d/%d exit=%d -> stop` 后
     `return status`。
  6. 对 42：`kill(-pid, SIGKILL)`；轮询 `kill(-pid, 0)` 直到 `errno==ESRCH`
     （上限 10 s；超时则打印并放弃）；`waitpid(pid,...)` 回收；`usleep(backoff)`
     后进入下一 attempt。全部 42 用尽：`[r9] attempts exhausted`，退出 42。
- `printf` 均为无缓冲（`setvbuf(stdout,NULL,_IONBF,0)` 在 4370，attempt 继承）。
- **重试是否改变 R8 路径**：attempt=n=1 且无任何 42 时，attempt 走与 R8 完全相同的
  代码路径与输出（仅多一行 `[r9] supervisor ...` / `[r9] attempt 1/3 pid=...`
  到 stdout）。成功条件不变。

### 1.3 为什么 pre-walk 失败可安全重试（必须论证的边界）

对每个返回 42 的路径，进程组全部死亡后内核无悬空引用：

1. **r6_abortf(code 5/6)**：全部位于 R6 捕获准备（`g_reclaim_ok=0` 起）至
   `r6-post` 校验之间（行 1698..7621）。未调用任何 `gl_write`；无 glstage W/O
   线程；leaker/held/pre/post 的 mm 引用随进程组死亡归零，SLUB/skbuff 正常回收。
2. **`main` 的 `goto fail_*`**（33 处，行 4773..5560，全部 < 8540）：Ksnitch 失败、
   `ABORT-NO-ORDER3`、A/B leak 状态、fork 失败、groom 几何不变量失败、open_mem
   失败等；同样是纯进程/内存操作，未 walk。转换为 42（exit 1 → 42）。
3. **`exit(5)`**（r6_monitor_check 5071/5285/6568/6608）：R6 准备阶段，无 walk →
   42。
4. **`exit(3)`（8485 `ABORT-NO-DISCARD`）**：device build 基本 dead（`g_reclaim_ok`
   在 7630 校验通过后置 1；校验失败先 code-6 abort），但为保险仍转 42。
5. **早退 `return 1`**：4533（RLIMIT_NOFILE）、4597/4607/4639（cache_info/slab
   几何/calloc）均在 main 早期、任何 fork/walk 之前 → 42。（4607 的 slab 几何不符
   属于内核常量，重试无意义但无害；可保留 1 作为不可重试——rev2 选择 42，因其
   仍在任何内核改动之前。）
6. **`for(;;) pause()` fail-closed**（1886/1896/6058/6497/6554/7708/7719/7784）：
   全部在 pre-walk；当前会永久挂起（supervisor 永远等）。rev2 **不改它们的行为**
   （保持 fail-closed 挂起，便于人工诊断；R9-R3 记录为“不自愈”），除非审查要求
   改为 42。
7. **同 boot 重新 groom 的扰动**：代码 5111-5174 注释明确“同 boot 再 groom 会
   扰动固定 slab 布局”。R9 **不声称**同 boot 重试与 fresh boot 等效：失败的 attempt
   已释放所有对象，第二次 attempt 重新计算 free/slab 状态；若布局受扰动，
   `r6-post verify` / `guard` 会 fail-closed（42 再重试或最终放弃）。这是可接受的
   安全失败模式，不是危险失败。
8. **harden/setsid/boot-once 时序**：三者都在 probe（8540）之后：boot-once 8768、
   harden_req 8826、write1 8849。42 出口全部 < 8540，因此 42 时不存在已 harden
   的 B、没有 boot-once 文件、没有 walk 过的页。
9. **B 的 PDEATHSIG**：B 在 ksnitch 子进程内 `PDEATHSIG=SIGKILL`（3688）并在
   setuid 后重新武装（ksnitch.c:470-476）；睡眠子进程 2768 同样；42 时它们都会
   随父进程/进程组死亡。B 的 `setsid` 只发生在 harden（3788，>8826），42 时不会
   发生，所以 `kill(-attempt_pid)` 能覆盖全部后代。

### 1.4 不可重试路径

- 任何 `gl_write`/`gl_write_zero8` 调用之后（probe 8540 起）：错误路径是
  `gl_park_safe`/`pause()`，不返回 42。supervisor 对非 42 一律停止（不 killpg）；
  attempt 若 park 则 supervisor 心跳持续（§2.7）。
- `--carrier-only`、`--s2`、helper `h`、QEMU、未定义 `GL_R9_SUPERVISOR`。
- `GL_R9_TEST_RETRY` 仅 QEMU-only 测试 target（device 编译期 #error）。

### 1.5 可选的成功率改进（不纳入 R9 默认）

- `GL_KS_ATTEMPTS` 3→5：安全（在子进程内重试，不重新 fork leaker，几何不变量
  不动），但收益边际（0.96→0.996）且延长 monitor 窗口（5062/5276 每 50 ms 检查
  free/hh，更可能 42）；**单独提交为参数改动**，可用环境变量 opt-in，不改 device
  默认。
- 第 n>1 次 attempt 前读 `/proc/zoneinfo` free/cma/hh 打印 `[r9] pre-attempt ...
  state=...`；仅在 free < floor 时打印 WARN，不改变行为（默认）；是否 fail-closed
  留待审查。

## 2. R9 实施细节（供审查与实施）

### 2.1 退出码分类（完整枚举）

`r6_abortf` 的调用全部为 code 5 或 6（已 grep 确认无其他 code）：
| 位置 | 现状 | R9（supervisor 启用时） | 依据 |
|---|---|---|---|
| `r6_abortf(code,tag,...)`（1385-1397） | `exit(code)` | `r9_retry_exit(code)`：若 `g_walk_started` 未置位且 code∈{5,6} → exit 42；否则 park（打印 `[r9] WALK-STARTED-ABORT ...`） | 全部调用 <8540 |
| `main !g_reclaim_ok`（8485） | `exit(3)` | `r9_retry_exit(3)` → 42（若 !walk_started） | dead 但保险 |
| `r6_monitor_check` 失败（5071/5285/6568/6608） | `exit(5)` | `r9_retry_exit(5)` → 42 | pre-walk |
| `goto fail_*` 终点（9471/9510/9524 的三处 `return 1`） | `return 1` | `return r9_retry_code(1)`：supervisor 启用且 !walk_started → 42；否则 1 | 全部 goto <8540；见下表 |
| 早退 `return 1` 4533/4597/4607/4639 | `return 1` | `return r9_retry_code(1)` → 42 | main 早期，未 fork |
| `for(;;) pause()` 1886/1896/6058/6497/6554/7708/7719/7784 | pause | **不变**（fail-closed 挂起；见 §1.3.6） | pre-walk；不自愈 |
| `gl_park_safe`/`for(;;) pause()`（4341, 9269, 9306, 9314, 9322 等） | 不返回 | 不变（不可重试） | post-probe/walk |

`goto fail_*` 站点（设备 target 同时定义 `GL_R6_CAPTURE_PREP` 与 `GL_FIXED_GEOM`，
全部编译进 device binary；`grep -n "goto fail_"` 共 34 处，精确行号）：
`4773 4804 4812 4842 4923 4955 4961 4964 4993 5004 5015 5022 5036 5045 5083 5094
5105 5138 5143 5157 5174 5188 5211 5259 5300 5313 5340 5374 5449 5490 5560 5720
5742`（以及 label 内引用的其他行）；全部 `< 8540`（首次 device `gl_write` 探针在
8540；4565 的 gl_write 是 carrier-only 分支且已在 4580 park）。实施时加脚本断言
`max(goto fail_ line) < 8540`。

### 2.2 运行时不变量（防未来代码移动）

- `glstage.c` 新增 `static volatile int g_walk_started;` 与
  `int gl_walk_started(void)`；在 `gl_write_common` 紧邻
  `syscall(SYS_sched_setattr, wtid, &seta, 0)`（glstage.c:1113）处
  `__atomic_store_n(&g_walk_started, 1, __ATOMIC_RELEASE);`（在 TEST_RT_PREEMPT
  测试路径之后、真实调用之前）。
- `r9_retry_code(int r8code)`（ghostlock.c）：
  - 若 `!g_r9_enabled`（supervisor 未启用/QEMU 非 R9）→ 返回 `r8code`（R8 原值，
    保证 QEMU `--no-supervisor` 逐字节一致）。
  - 若 `gl_walk_started()` → 打印 `[r9] FATAL: exit-code %d attempted after walk
    started -> park (no retry)`，`for(;;) pause()`（不可重试）。
  - 否则 → 返回 42。
- `r9_retry_exit(int r8code)` = `exit(r9_retry_code(r8code))`。
- 42 只在 `g_r9_enabled` 且 `!gl_walk_started()` 时产生；supervisor 对 42 做重试。

### 2.3 supervisor 位置与状态

- `main()` 在 4387-4402 完成 glargs/s2/carrier-only/gdb/offline 分派后，在 4403
  处插入：
  ```c
  #ifdef GL_R9_SUPERVISOR
    if (!g_r9_no_supervisor && !g_s2_mode && !g_carrier_only_mode &&
        !gdb_mode && !g_offline_diag)
        return r9_supervisor_main(argc, argv);
  #endif
  ```
  （`g_r9_no_supervisor` 由 `--no-supervisor` 或 `GL_SUP=0` 设置；`argv[1]=="h"`
  已在 4400 return，不会到达此处。）
- `r9_supervisor_main()` 在 `fork()` 出来的 attempt 子进程里设置 `g_r9_enabled=1`
  后**返回 0 回到 main 主体**（不是 exec）；子进程继续执行 4403 之后的 R8 路径。
  supervisor 本体在 4403 后完全独立，不运行任何 exploit 全局状态。
- attempt 子进程：`setpgid(0,0)` 失败 → `_exit(43)`；`setenv("GL_R9_ATTEMPT",..,
  1)` 仅用于日志；之后 main 开头的 sigprocmask 再次执行（幂等）。
- 父进程：`setpgid(pid,pid)` + `getpgid(pid)==pid` 校验；失败则 close/不 killpg，
  `_exit(43)`。

### 2.4 进程组与清理（唯一设计）

- 尝试组的 pgid = attempt 子进程 pid。supervisor 父端校验后才 `kill(-attempt_pid,
  SIGKILL)`。**绝不** kill supervisor 自己的 pgid。外部 `setsid ./gl ...` 创建的
  supervisor 会话不受影响；attempt 组独立于 supervisor 组，因此 operator 若需
  清理某 attempt 也只会杀 attempt 组。
- `kill(-attempt_pid,0)` 轮询至 `ESRCH`（上限 10 s）；超时打印
  `[r9] killpg-timeout pid=...` 后进入下一 attempt 或放弃（超时说明有子进程拒绝
  死亡/仍在 D 状态——打印诊断，不 kill 外部）。
- `sleep(1)` backoff 后重试；期间 attempt 的所有线程/子进程已死，内核异步回收
  socket/skbuff/mm 可能未完成——由下一 attempt 的 r6 monitor/guard 兜底
  （fail-closed）。

### 2.5 状态重置

attempt 通过 fork 从 supervisor 的干净 `main` 初始态出发（supervisor 未跑过
groom/socket/线程，全局变量均为 main 开始值；supervisor 只在栈上使用局部变量）。
因此每次 attempt 等价于“新进程第一次运行”。

### 2.6 次数/时间预算

- `GL_R9_MAX_ATTEMPTS` 默认 3（1..10），`GL_R9_BACKOFF_MS` 默认 1000（0..60000）。
- 单次 attempt 典型 ~5 min（R8 真机 +298.7 s）；极端情况下 Ksnitch child 的
  `GL_KS_WAIT_MS=3600000`（Makefile）可能让一次 attempt 等待至 1 h。RUNBOOK 的
  capture 超时 4 h 可容纳 3 次典型或 1 次长等待；超时即人工停止，不自动重启 boot。
- 所有 42 用尽：supervisor `return 42`。

### 2.7 成功/失败判定契约（RUNBOOK-R9 用）

- **成功**：stdout 出现 `B_PROOF_MARKER stage=1 uid=0 euid=0` 等 R8 成功门；此后
  attempt 因 `gl_park_safe("bootid-restore")` 永久 park，supervisor 心跳继续；
  host 检测到成功后**立即停止**、不 kill attempt/父/B/memhold/r6fill、不 reboot、
  不清 boot-once、不重跑同 boot（同 R8）。
- **pre-walk 失败自动重试**：日志出现 `[r9] attempt n/3 exit=42 -> retry`；最多
  3 次。若全部 42：`[r9] attempts exhausted`，supervisor 退出 42（根因在 host
  日志的 ABORT 行）。
- **post-walk 失败（不可重试）**：attempt 进入 `gl_park_safe`/pause，supervisor
  仍在 waitpid；日志最后为 `CLEANUP(...)`/`ABORT-...`/`waiter-guard FAIL` 等，
  心跳持续。host 判定：看到 post-walk 终端行或握手失败 → 停止，由用户决定（不
  自动重启）。
- **supervisor 早停**：若 attempt 以非 42 码退出（43/signal/1），supervisor 打印
  `[r9] non-retryable exit` 并返回该码。
- **心跳**：每 30 s `[r9] heartbeat attempt=%d pid=%d` 到 stdout；host 可在长
  等待时确认 supervisor 存活。

### 2.8 编译与验证门

- **Makefile**：device target `ghostlock-dev-unix-null` 增加 `-DGL_R9_SUPERVISOR`；
  QEMU 回归 target `ghostlock-scap-null` **不定义** `GL_R9_SUPERVISOR`（证明 R8
  路径源码级不变）；新增 QEMU-only target `ghostlock-scap-null-r9`
  （`ghostlock-scap-null` 的全部宏 + `-DGL_R9_SUPERVISOR -DGL_R9_TEST_RETRY`），
  `#if defined(GL_DEVICE_BUILD) && defined(GL_R9_TEST_RETRY) #error` 防止上 device。
- **QEMU 强制重试测试**：`GL_R9_TEST_RETRY` 在 attempt #1（`GL_R9_ATTEMPT=1`）的
  main 主体最早期（R6 之前，且 `!gl_walk_started`）打印**独立标记**
  `[r9] R9-TEST-RETRY attempt=1` 并 `exit(42)`；attempt #2 正常运行完整 R6→chain→
  B_PROOF_MARKER。`run-v14-qemu.sh` 的 early-stop 正则不含 `R9-TEST-RETRY`
  （仅匹配 ABORT-/panic 等）；`check-v14-log.py` 新增 `--expect-r9-retry`：要求
  恰好一次 `R9-TEST-RETRY`，随后所有成功门（HKIP/write2/3/B_PROOF/r6-post/
  r6 stream/waiter guard）齐全，且允许 R9-TEST-RETRY 前无 ABORT。`--no-supervisor`
  下 `GL_R9_TEST_RETRY` 不存在（非 QEMU R9 target）。
- **静态 checker**（`scripts/check-device-waiter-geometry.py`）新增断言：
  - device 规则含 `GL_R9_SUPERVISOR` 与 `GL_DEVICE_CLEANUP`；
  - device 规则不含 `GL_R9_TEST_RETRY`；`ghostlock-scap-null` 规则不含
    `GL_R9_SUPERVISOR`；
  - device 二进制含 `[r9] supervisor`/`[r9] attempt`/`[r9] heartbeat` 字符串，
    不含 `R9-TEST-RETRY`/`GL_R9_TEST_RETRY`；
  - ghostlock.c 中 `max(line of "goto fail_") < line of first device gl_write
    probe`（或动态断言 `gl_walk_started` 逻辑存在）；`r9_retry_exit` 仅出现在
    pre-probe 的调用点（源码 grep + 行号断言）。
- **offsets**：`verify-offsets.py` 仍 121/121（R9 不改偏移）。
- **QEMU 回归矩阵**：`v14-r9-r8-nosupervisor-basic`（用未定义宏的 scap-null，
  check-v14 PASS，证明 R8 路径不变）；`v14-r9-retry-basic`（r9 强制重试 target，
  `--expect-r9-retry` PASS）；可选 `-hm4` 版；0 panic。
- **precheck**：R9 后更新 `scripts/r6-device-precheck.py` 的 `EXPECTED_GL_SHA`
  为新 device binary sha（实施后计算）；预检其余门不变。
- **RUNBOOK-R9**（实施后写）：明确“自动重试仅限 pre-walk 42、最多 3 次、log 标记
  `[r9]`”；成功/panic/停止纪律同 R8；post-walk 失败不自动重试；fresh boot 与
  memhold/r6fill 塑形仍一次 boot 一次操作；与 R8 的“ABORT 后停止、不自动重试”
  关系：**R9 仅对白名单 pre-walk 42 自动重试**，其他 ABORT/panic 仍停止。

### 2.9 回滚

- R8 源与 binary `b88910f0…` 保留；R9 在独立 commit（标题 `R9:`）。
  `git revert` 即回 R8。precheck `EXPECTED_GL_SHA` 回退到 R8 sha 即可。

## 3. 残余/风险（供复核）

- **R9-R1**：同 boot 二次 groom 的 SLUB 布局扰动用 r6 guard/verify fail-closed
  兜底（可能连续 42 → 放弃）；不声称同 boot 与 fresh boot 等效。
- **R9-R2**：`setpgid` 失败/校验失败 → 不可重试 43，绝不 killpg。
- **R9-R3**：pre-walk 的 `for(;;) pause()` fail-closed 站点不适配 42（保持挂起），
  不自愈；如要自愈需单独审查。
- **R9-R4**：post-walk 失败 park 时 supervisor 心跳持续；RUNBOOK-R9 须规定
  “post-walk 不自动重试、不 kill attempt”。
- **R9-R5**：42 出口集合由 `g_walk_started` 运行时断言保护；任何未来新增/移动
  到 walk 之后的 42 调用会 park 而非重试。
- **R9-R6**：QEMU 强制重试测试只验证 supervisor 逻辑，不验证真机板级状态恢复；
  真机验证需用户明确许可、fresh boot、RUNBOOK-R9。
- **R9-R7**：R8-R1..R8-R8 残余不变。`GL_KS_ATTEMPTS` 不在 R9 默认。
- **R9-R8**：时间预算：`GL_KS_WAIT_MS` 长等待可能占满 4 h 超时；host 超时即停。

## 4. 送审问题（rev2）

1. §1.3 论证（含 `fail_*` 33 处、pause 站点、同 boot 扰动）是否成立。
2. §2.1/§2.2 的 42 集合 + `g_walk_started` 运行时断言是否闭合 A-B1/B5。
3. §2.3/§2.4 进程组设计（父端校验 + 仅 kill(-attempt_pid) + 失败 43）是否闭合 A-B2/B2 与 B3。
4. §2.7 成功/失败/心跳契约是否闭合 A-B4。
5. §2.8 QEMU 测试（独立标记 + `--expect-r9-retry` + 未定义宏 target）是否闭合 B4/B5。
6. `for(;;) pause()` 站点保持挂起（R9-R3）是否可接受，还是应改为 42？
7. `GL_KS_ATTEMPTS` 是否保持为独立改动/opt-in。
