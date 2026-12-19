# 真机改进方案 R9：同 boot 安全重试（safe relaunch）以提升成功率

日期：2026-12-19
状态：rev1 草案。**未修改 exploit 代码、未上真机、未 push。**
前置：R8（commit `0349977`/`b676770`/`3424438`/`c7517f3`，tag `r8-first-device-success`）
于 2026-12-19 在 HMA-AL00 真机首次全链成功（一次）。R9 不改 R8 的已验证路径。

## 1. 背景与目标

R8 真机成功日志（`work/logs/dev-v8-full-r8.log`）中，7 次 walk 的 guard 全部为
`waiter-armed ... guard=ok` / `sched_setattr=0 ... waiter_guard=nv=1->1 vol=1->1 guard=ok`
（7 walk 均为确定性非抢占），说明**成功 run 内部是稳定的**。但 R8 是“一次成功”，
不是统计；在真机成功之前，R5/R6/R7 曾因两个独立原因失败：

| 代 | 失败阶段 | 性质 | R8 后是否仍可能 |
|---|---|---|---|
| R5/R6/R7 | GhostLock stage：首轮 gl_write panic | waiter 栈覆盖（R8 已修）+ 捕获物理归属残余 R8-R7 | 是（R8-R1/R8-R7） |
| R6/R7 | pre-walk：r6-early/r6-prep/r6-drain/r6-post ABORT（`exit(5)`/`exit(6)`） | 板级状态（free 不足、slabinfo 不可读、skbuff 变化、dma4k delta 不符等） | 是（背景进程/zram/噪声漂移） |
| 通用 | 预检失败（free/cma/hh/slabinfo） | 板级状态 | 是 |

“提升成功率”的主要杠杆不是改已经成功的 walk 机制，而是**避免一次 run 失败就
必须重启（或至少手动重来）**：ABORT 发生在任何 kernel write 之前时，进程退出后
内核状态是否“干净”（无残留线程/无 parked waiter/无半释放的 mm_struct 页/无
dangling 指针）需要逐条论证。R9 的答案是：**不判“是否干净”，而是改变
失败 run 的退出方式，使同 boot 重试成为结构性安全**。

### 1.1 关键洞察：一个失败 run 杀不掉自己

当前 exploit 中一旦进入 GhostLock stage，waiters/O 线程/FUTEX_LOCK_PI 等都
不可回收：W 在 `gl_write_common` 失败后会 `gl_park_waiter` 自旋（`yield` 死循环）
或 `pause()`，O 阻塞在 `FUTEX_LOCK_PI(inner)`，gl_park_safe 整进程 `pause()`。
若进程 `exit()`，`exit_group` 会对持有/等待 PI futex 的线程做 futex 清理，旧注释
已明确“`exit_group` 的 `futex_exit_release` 可能死锁”。所以**不能靠失败进程自己
exit 来重试**。

### 1.2 R9 设计：supervisor + attempt 子进程

- `main()` 最早期（`setvbuf` 之后、任何信号屏蔽/线程/fork 之前、`glargs` 解析后）
  若检测到没有 `GL_ATTEMPT_CHILD` 环境且未禁用重试，进入 supervisor：
  - supervisor 创建 attempt 子进程（`fork()`），**子进程继承的进程组 = supervisor
    自己的进程组**（supervisor 不动 `setpgid`，由外部 `setsid ./gl ...` 已拥有
    独立会话/进程组）。attempt 内任何 fork 出的子进程均在同一进程组（除非子进程
    自己 `setsid`——live-child B 在 harden 时 setsid，harden 只发生在 write1 前）。
  - 每个 attempt 用环境变量 `GL_ATTEMPT_CHILD=1` + `GL_ATTEMPT_N=<n>` 标定；
    attempt 正常路径完全走 R8 已成功逻辑（若未修改 walk 代码，行为逐字节一致）。
  - attempt 退出码约定（`<sys/wait.h>` 之外的显式约定）：
    - `0`：成功路径或测试分支（不应出现于 device 链成功——成功会 park）
    - `GL_RETRY_EXIT = 42`：**pre-walk 安全失败**（尚未进行任何 kernel write）
    - 其他（1/3/5/6/信号）：不可重试，supervisor 退出。
  - supervisor 收到 `42` 后：`kill(-supervisor_pgid, SIGKILL)` 清理该 attempt 组内
    所有残留进程（W/O 自旋线程属于 attempt 线程组，随主线程死亡；fork 的子进程
    同组被杀），`waitpid` 回收唯一子进程；等待短暂 settle（可配置，默认 0）；
    清空本 attempt 的全局状态（见 §4），再 `fork()` 新 attempt。
  - supervisor 被 `SIGKILL` 时，attempt 不会自动死（不同会话组）；但外部通常是
    `setsid ./gl ...` 启动整个 supervisor，一次 run 的 `/data/local/tmp/gl-full-*.log`
    是 supervisor 的 stdout；attempt 的 stdout 是同一 fd（继承），因此日志连续。
  - 最大尝试次数：`GL_R9_MAX_ATTEMPTS`（默认 3，可环境变量覆盖）；超限 supervisor
    以最后一次的退出码退出。
  - `--no-supervisor`（或环境 `GL_SUP=0`）跳过 supervisor，走 R8 原路径（便于
    QEMU 回归逐字节对比和回滚）。

### 1.3 为什么 pre-walk 失败可安全重试（必须论证的边界）

对每一个返回 42 的路径，论证“进程组全部死亡后，内核里没有残留引用”：

1. **r6_abortf(code 5/6)（`ABORT-CAPTURE-PREP` / `ABORT-DRAIN` /
   `ABORT-CAPTURE-SEND` / `ABORT-CAPTURE-VERIFY`）**：发生在 R6 捕获准备
   （`g_reclaim_ok = 0`）到 `r6-post` 校验之间。此时：
   - 没有调用过任何 `gl_write`（唯一在 r6 段之前的是 `gl_write(0,0,0,0,...)` 只
     在 carrier-only 模式，见 §1.4）；
   - 没有伪造 waiter/fake lock 被内核引用；W/O 线程尚未创建（glstage 只在
     GhostLock stage 调用）；
   - 泄漏的 mm_struct A（`leak` 与 `held`/`pre`/`post`）是普通进程的 mm，进程组
     被 SIGKILL 后引用计数归零，Slab 正常回收；R6 已释放的 socket/skbuff/页均为
     正常内核对象，没有悬空指针；
   - 目标 slab（S）在此阶段只被正常引用（leaker 子进程的 mm 或后来释放的）。
2. **`ABORT-NO-DISCARD`（guard=0，`exit(3)`）**：发生在 GhostLock stage 入口，
   任何 `gl_write` 之前。R6 已把 S 页做成“dma-kmalloc-4k 模板页”，但 S 页已经是
   合法的 skb 数据页/模板对象，没有内核指针指向假锁；没有 walk 过。安全。
3. **`r6_abortf` 在 `gl_park_safe` 之前**：park 系列（`hkip-*`、`pair-reuse`、
   `chain-fail`、`bootid-restore`、`owner-unreadable`）发生在至少一次 `gl_write`
   成功（或尝试）之后，**不返回 42，不可重试**。supervisor 对非 42 一律退出。
4. **`exit(5)`**（`r6_monitor_check` 失败，`ghostlock.c` 5071/5285/6568/6608）：
   同样发生在 R6 准备阶段、无 walk。改为 42 后可重试。
5. **`return 1` 的早退**（`main` 4533/4597/4607/4639 等）：check 具体位置，若在
   R6/walk 之前可归为 42；若在泄漏/groom 之后但未 walk，同样可重试（进程组死亡
   后所有 mm/skbuff 正常回收）。**逐处列在 §2.1 表**。
6. **`exit(5)` 在 `r6_abortf` 内部**：`r6_abortf` 的 `code` 参数被直接 `exit(code)`。
   R9 把 r6_abortf 的退出码改成 `GL_RETRY_EXIT`（42），但保留打印的 tag；只有
   `code==5/6` 的调用点（全部在 pre-walk）才允许；若未来有 code 别的调用点，
   必须显式标“不可重试”。

### 1.4 不可重试的路径（必须不返回 42）

- 任何 `gl_write`/`gl_write_zero8` 成功返回或在内核 walk 中（`write1`、`oracle`、
  `zero8`、`write2/3`、`probe`、`cleanup`）之后的错误：进程已把 W/O 线程和 stale
  waiter 留在内核线程栈/`pi_blocked_on` 链上；杀进程组会触发 futex cleanup 风险，
  不重试。这些路径已是 `gl_park_safe` / `pause()`。
- carrier-only 分支（`GL_CARRIER_ONLY`）不进 supervisor（零写、测试模式）。
- `--s2`/`GL_S2_MODE` 子进程模式不进 supervisor。
- QEMU 测试宏（`GL_TEST_*`）构建不进 supervisor（编译期互斥断言）。

### 1.5 其他成功率的非重试改进（R9 可选项，按审查选择是否纳入）

1. **`GL_KS_ATTEMPTS`**：已有（kill 分支 3 次重试）。R8 成功日志显示 ksnitch 首次
   扫描 186/252 成功；若某次扫描失败，3 次重试从 ~0.67 提到 ~0.96。可把默认在
   device build 提为 5 次（代价：每次失败扫描 ~10 s，QEMU 2-3 分钟）。**低风险、
   纯参数**。
2. **重试后残留条件检查**：supervisor 在第 n>1 次 attempt 前读取 `/proc/zoneinfo`
   的 free/cma/hh 与第一次 attempt 前的快照比较；若更差（free < 阈值或 cma 过多），
   supervisor 仍重试但打印 `[r9] WARN ...`（不改变行为）。仅诊断。
3. **不采纳**：修改 R8 walk 几何（guard/CPU 选择/carrier）、重试失败后的 capture、
   在同 boot 内重跑“已 walk 失败”的 run——均属高风险，需要独立的 R10 方案与审查。

## 2. R9 实施细节（供审查与实施）

### 2.1 退出码分类（逐处）

| 位置 | 现状 | R9 |
|---|---|---|
| `r6_abortf(code,tag,...)`（1385-1397） | `exit(code)` | `exit(code == 5 \|\| code == 6 ? GL_RETRY_EXIT : code)`（保留 tag 打印） |
| `main` `!g_reclaim_ok`（8480） | `exit(3)` | `exit(GL_RETRY_EXIT)`（tag `ABORT-NO-DISCARD` 已打印） |
| `main` `r6_monitor_check` 失败（5071/5285/6568/6608） | `exit(5)` | `exit(GL_RETRY_EXIT)` |
| `main` `cache_info` 失败（4597） | `return 1` | 改为 `exit(GL_RETRY_EXIT)`（在 early_init 之后、任何 fork 之前） |
| `main` `RLIMIT_NOFILE<4096`（4533） | `return 1` | 同上 |
| `main` `sched_setaffinity` CPU2 失败等（r6 段前的早退） | `return 1` / `r6_abortf` | 表后统一：R6 段开始前的 `return 1` → 42；其余保持 |
| `main` 所有 `gl_park_safe` / 无返回 `pause()` | 不返回 | 不返回 42（不可重试） |
| `gl_write` 失败后 `return -1`（进程仍继续到下一个调用） | 继续 | 不改变；后续 `wok != 0` 进入 `gl_park_safe`（不可重试） |

注：`main` 中 `fail_after_burst:-` 等 goto 标签属于旧 QEMU 路径（`!GL_R6_CAPTURE_PREP`）。
device build 只走 `GL_R6_CAPTURE_PREP` 分支；这些标签在 device build 中是否可达需
编译检查（`-Wunused-label` 不会报；可在 R9 实施时用 `#ifdef` 确认）。

### 2.2 supervisor 的状态重置

attempt 用 `fork()` 创建（不是 `exec`，避免重新加载二进制和重算 X/库状态；R8
已成功路径的全局初始化都在 `main` 内）。fork 时 attempt 继承 supervisor 的
“干净”地址空间；supervisor 自身只做：
- `setvbuf(stdout, NULL, _IONBF, 0)`
- 读环境 `GL_ATTEMPT_CHILD`/`GL_ATTEMPT_N`/`GL_R9_MAX_ATTEMPTS`
- `fork()`/`waitpid()`/`kill(-pgid, SIGKILL)`
- `printf("[r9] attempt %d/%d pid=%d ...\n")`
- 不在 supervisor 里做任何 groom/socket/线程操作；也不修改全局变量（除 supervisor
  局部状态）。

**注意**：`main()` 的很多全局状态（`g_gl_page`、`g_cap_slide`、`g_pair_used`、
`socket` 静态数组、`r6_*` 缓存）在 fork 时都是 `main` 开始时的初始值（supervisor
未运行过这些路径），所以 attempt 拿到的是**全新初始状态**，等价于第一次运行。
唯一的“继承”是 supervisor 的 fd 表（stdin/out/err + 可能 open 的 `/proc` fd）——
supervisor 只做 `printf`/`fork`，不制造 fd。

### 2.3 `fork()` 前需要保留的信号状态

`attempt` 应该与 R8 一样在 `main` 开头 `sigprocmask(SIG_BLOCK, {SIGHUP,SIGINT,
SIGTERM,SIGPIPE})`。supervisor 在 fork 前不需要屏蔽（子进程自行屏蔽）。但外部
`timeout 8 adb ... setsid ./gl` 的 `timeout` 可能给 supervisor 发 SIGTERM 当
其退出时？RUNBOOK 用 `setsid` 使 gl 脱离，但真机实测 RUNBOOK §2 是 `timeout 8 adb
... setsid ./gl ... &`，退出后 gl 继续。R9 不改 RUNBOOK 结构。

### 2.4 进程组与清理

- supervisor 记 `pid_t self_pgid = getpgrp()`。attempt 的 fork 子进程（含 W/O 线程
  的线程组、held/pre/post/leak/ksnitch 的 fork 子进程）默认属于同一进程组；
  只有 live child B hardening 时 `setsid()`（但 harden 发生在 write1 前，而 write1
  之后所有失败不可重试）。因此**42 退出路径上不存在已 `setsid()` 的子进程**——除
  非某次 attempt 已经 harden 后又因某个 r6_abortf 失败（不可能：r6_abortf 都在
  capture 阶段，harden 在 chain 阶段），需要审查确认无调用顺序交叉。
- supervisor 收到 42：`kill(-self_pgid, SIGKILL)`。**风险**：若 supervisor 自己
  的进程组里还有外部进程（如 `setsid` 没生效导致 gl 与 adb shell 同组），会误杀。
  RUNBOOK 用 `setsid ./gl` 创建新会话，组内只有 gl 家族；请审查确认 `setsid`
  是否总在新会话（`setsid` 若调用进程已是进程组 leader 会失败——`setsid ./gl`
  从 shell 启动 `setsid` 子进程通常不是 leader）。**缓解**：supervisor 在 fork
  attempt 前 `setpgid(0, 0)` 尝试把自己变成新组 leader；若已经是 leader 或失败，
  用 `getpgrp()` 打印并继续——**不要在不是新建组时 kill(-pgid)**，改为
  `GL_R9_NO_KILLPG` fallback：仅 `kill(attempt_pid, SIGKILL)` 并枚举
  `/proc/<attempt_pid>/task`?（线程随主线程退出）但 fork 的子进程不会死。
  **更稳妥**：supervisor 创建 attempt 前，attempt `setpgid(0, 0)`（在子进程里）
  自己成为新组 leader（`attempt_pid == pgid`）；这样 attempt 的所有 fork 子进程
  都在 attempt 的组里，`kill(-attempt_pid, SIGKILL)` 只杀本 attempt。若
  `setpgid` 失败（极少），attempt 以不可重试码退出。这样 supervisor 不碰外部组。
- **live-child B 的 setsid**：harden 之后失败不重试，所以不影响。

### 2.5 boot-once 与重试

`/data/local/tmp/.gl-boot-once`、`/tmp/.gl-boot-once` 在 chain 阶段（write1 之前）
由 attempt 创建。R9 的 pre-walk 失败发生在 chain 之前，不创建 boot-once；重试时
仍不存在。但如果某 attempt 在 chain 阶段失败后（不可重试）supervisor 退出，不
会再尝试。**需要审查确认**：boot-once 创建点（8810 附近）在 `g_gl_random_table`
非零之后；r6_abortf 都在更早，所以 pre-walk 重试不会与 boot-once 冲突。

### 2.6 重试次数与退避

- `GL_R9_MAX_ATTEMPTS` 默认 3（可通过环境变量 `GL_R9_MAX_ATTEMPTS` 调，最大 10）。
- 每次 42 重试前 `sleep(1)`（可选；若审查认为会让板级状态继续漂移或让 free_p
  跌破预检下限则改为 0；默认 1 s，可通过环境变量 `GL_R9_BACKOFF_MS` 调）。
- supervisor 日志格式：`[r9] supervisor pid=%d pgid=%d max_attempts=%d`；
  `[r9] attempt %d/%d pid=%d exit=%d%s`（`retry` / `give-up`）；
  `[r9] all attempts exhausted` 或 `[r9] non-retryable exit=%d -> stop`。

### 2.7 与现有 RUNBOOK 成功/失败判定

- 成功判定不变（`B_PROOF_MARKER stage=1` 等）。attempt 成功时会 park（不退出），
  supervisor 因此 `waitpid` 挂起——这正是期望（同 R8：成功即停，不 kill 父/子）。
- 失败判定：所有 attempt 42 后 supervisor 退出；不可重试错误 supervisor 退出并
  打印最后退出码。RUNBOOK 仍需在失败后人工确认（不自动重启 boot）。
- host capture 不会因重试关闭（同一日志文件持续追加）。

### 2.8 编译/静态门

- `GL_R9_SUPERVISOR` 宏默认在 device make 规则中定义（QEMU target 默认不定义，
  或定义但由 `--no-supervisor` 关闭）。**R9 只启用 device 目标**；QEMU 回归用
  `--no-supervisor` 验证 R8 路径不变，并新增一个 QEMU 目标带 `GL_R9_TEST_RETRY`
  强制第一次 attempt 以 42 退出，验证 supervisor 重试后第二次成功（`check-v14-log`
  需允许一次 42 重试日志）。
- `scripts/check-device-waiter-geometry.py` 增加断言：device Makefile 定义
  `GL_R9_SUPERVISOR`、device 二进制含/不含相应字符串、无 `GL_TEST_*`。
- `scripts/verify-offsets.py` 不受影响（121/121）。

### 2.9 回滚

- 保留 R8 binary sha `b88910f0…`（precheck `EXPECTED_GL_SHA` 改到 R9 新 sha）。
- R9 commit 标题注明 `R9:`；`git revert` 即回到 R8 源。

## 3. 残余/风险（供审查）

- **R9-R1**：pre-walk 重试假定进程组 SIGKILL 后内核状态无悬空引用；已按
  §1.3 逐类论证，但若 R6/ksnitch 内有隐藏的跨进程共享状态（例如泄漏子进程的
  `mm` 被另一活进程引用），SIGKILL 后 mm 不会立即释放，仅是“内存未回收”，不会
  悬空；下轮 groom 的 free_mm 统计可能因残留 mm 而偏差——由 r6 monitor/guard
  兜底（fail-closed 42 → 再试或放弃）。
- **R9-R2**：supervisor 的 `kill(-attempt_pgid, SIGKILL)` 依赖 attempt 自己 `setpgid`
  成功；失败则 attempt 以不可重试退出（不误杀）。需在 QEMU 验证 `setpgid` 路径。
- **R9-R3**：重试次数 3 可能不够覆盖连续噪声；可调但每次失败耗 ~4 分钟（真机
  实测 ~5 分钟/次）。默认 3 是“3 次 × ~5 min ≈ 15 min”，与 R8 RUNBOOK 超时 4 h
  不冲突。
- **R9-R4**：supervisor 日志与 attempt 日志混在同一 stdout；需保证 attempt 的
  stdout 是继承的同一 fd，不缓冲（`setvbuf` 在 supervisor 开头设置，fork 后保留）。
- **R9-R5**：任何 42 路径的误判（把已 walk 的路径归为 42）会造成二次 walk 风险；
  实施时用 `#ifdef`/静态检查把“42 出口集合”与“walk 调用点”做隔离审查。
- **R9-R6**：QEMU 强制重试测试只能验证 supervisor 逻辑，不验证真机板级状态恢复；
  真机验证需用户明确许可，fresh boot，RUNBOOK-R9。
- **R9-R7**：R8-R1..R8-R8 残余不变。

## 4. 送审清单（两名独立审查员 ACCEPT 后才可实施/上真机）

1. §1.3 的“pre-walk 失败可安全重试”论证是否成立（逐条呼应代码路径）。
2. §2.1 退出码分类是否完整、有无把 post-walk 路径错误归为 42。
3. §2.4 进程组清理（attempt 自 setpgid、kill(-pgid)）是否安全。
4. §2.5 boot-once 时序是否正确。
5. §2.8 静态门与 QEMU 回归方案是否足够。
6. `GL_KS_ATTEMPTS` 等可选改进是否纳入。
