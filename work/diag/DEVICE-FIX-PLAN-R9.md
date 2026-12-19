# 真机改进方案 R9（rev5）：同 boot 安全重试（safe relaunch）以提升成功率

日期：2026-12-19（rev5：按审查 B 第四轮 B1/B2 + 非阻塞项修订）
状态：**rev5；实现已按 rev5 修订，QEMU 门待重跑，未上真机、未 push。** 需两名审查员复核 ACCEPT。
前置：R8（commit `0349977`/`b676770`/`3424438`/`c7517f3`，tag `r8-first-device-success`）
于 2026-12-19 在 HMA-AL00 真机全链成功（一次，7 次 walk 均 `guard=ok`）。R9 不改 R8 的
已验证路径（成功 run 行为不变；非 R9 构建编译输出不变）。

## 0. rev5 变更（逐条；在 rev4 基础上）

| 来源 | 意见 | rev5 处理 |
|---|---|---|
| B4-B1 | supervisor `setpriority(+19)` 在 fork 前，attempt 继承 nice 19，改变 R8 已验证的调度优先级（groom/Ksnitch/1024 pile 线程全部 nice 19） | supervisor 在 raise 前 `getpriority` 保存 `saved_nice`（clamp -20..19）；attempt 子进程在 `getppid()` 校验后 `setpriority(PRIO_PROCESS, 0, saved_nice)` 恢复并打印 `[r9] attempt %d/%d child nice=%d`；`[r9] supervisor ... saved_nice=%d` 记录原值。设备 `RLIMIT_NICE=40` 允许恢复 |
| B4-B2a | `GL_R9_TEST_ABORT` 在 dispatch 处触发，attempt 1 无任何子进程，killpg/ESRCH 清理未被真实检验 | abort hook 移到 burn groom 之后（`GL_R9_FIXED_GEOM` 的 burn 循环之后、`r6_early_init` 已执行、约 720 个 `fork_sleeper` 子进程已存在）：attempt 1 调用真实 `r6_abortf(5,"R9-TEST-ABORT",...)` → 42；QEMU checker 断言 `[r9] killpg-clean pid=... reaped>=1 gone=1`、无 `killpg-timeout`、attempt 2 成功 |
| B4-B2b | `GL_R9_TEST_SETPGIDFAIL` 仅 `exit(43)`，未检验父端 `getpgid(pid)!=pid`/`setpgid-unverified` 分支与“绝不对未验证 pgid killpg” | 改为真实注入：`-r9pgfail` 构建下 attempt 1 子端跳过 `setpgid(0,0)`、父端跳过 `setpgid(pid,pid)` → `getpgid(pid)!=pid` → `setpgid-unverified` → 仅 `kill(pid,SIGKILL)`+`waitpid` → return 43；checker 断言 `setpgid-unverified` 一次、`exit=43 -> stop`、无 attempt 2 |
| B4-B3 | 非 42 stop 路径注释与代码不符（group kill 说成 direct-pid） | 注释更正：pgid 已 `getpgid(pid)==pid` 验证，`-pid` 是 attempt 自己的组；supervisor 随即退出不轮询 |
| B4-B4 | ESRCH 轮询依赖 init 回收孤儿 zombie | supervisor `prctl(PR_SET_CHILD_SUBREAPER,1)`（best effort，失败打 WARN）；attempt 42 退出并 reap 后，其后代被 reparent 到 supervisor；ESRCH 轮询每 50 ms 先 `waitpid(-1,NULL,WNOHANG)` 回收再 `kill(-pid,0)`；循环后再补一次 reap，避免 supervisor 的 zombie 残留。QEMU 下 PID 1 qemu-init 不 reap 未知孤儿，故 subreaper 同时使 QEMU 测试可证实清理完成 |
| B4-非阻塞 1 | 42 路径可能有普通 pthread（occ_start，无 PI futex），“单线程”表述不准确 | §1.1/§2.1 措辞更正：正确不变量是“无 glstage W/O 线程、无 `FUTEX_CMP_REQUEUE_PI`、无 walk”，不是“无任何线程”；occ `cpu_occupier` 线程普通 `sched_yield/usleep`，exit_group 安全 |
| B4-非阻塞 2 | 设备 uid 下降（若 creds 真变化）会清 `pdeath_signal` | uid 下降后（仍在 probe 前）重装 `PR_SET_PDEATHSIG=SIGKILL` 并复查 `getppid()==g_r9_sup_pid`；若 supervisor 已死则 `_exit(43)`（pre-walk 安全）。设备以 uid 2000 启动时 creds 不变，原本即保留 |
| B4-非阻塞 5 | static checker 断言弱、pause 无分类断言 | checker 断言：`g_glstage_entered` store 行号 < 首个 `pthread_create(&`；`g_cmp_started` store 行号 < `fx(&g_park[slot], FUTEX_CMP_REQUEUE_PI`；`ghostlock.c` `pause();` 计数 == 25（R8 24 + R9 park）；nice 恢复/subreaper/PDEATHSIG re-arm 源码存在；device binary 禁串增加 `GL_R9_TEST_NONRETRY`/`GL_R9_TEST_SETPGIDFAIL` |
| B4-非阻塞 6 | 编译守卫嵌套在 `#ifdef GL_R9_SUPERVISOR` 内 | `#if defined(GL_DEVICE_BUILD) && (GL_R9_TEST_*)` `#error` 移到顶层（不再嵌套） |
| B4-非阻塞 7 | `GL_R9_BOARD_GATE=0` 也启用 | 改为 `strcmp(bg,"1")==0` 才启用 |
| B4-非阻塞 8 | 基线日志早于最终源码 | 最终源码/二进制确定后重跑 `v14-r9-baseline`（R8 scap-null）与 `v14-r9-r8-nosuper` |
| B4-非阻塞 9 | `_d.bin` 无关改动 | 已 `git checkout --` 还原，不纳入 R9 commit |
| B4 非阻塞 3/4/10 | 注释/残余 | 注释已在 B3 修正；subreaper+reap 已在 B4 处理；`killpg-timeout` 仍为 diagnostic-only 残余（见 §3） |

## 0.1 rev4 变更（历史，逐条）

| 来源 | 意见 | rev4 处理 |
|---|---|---|
| A2-B1 / B2-B1 | dispatch 用 `return r9_supervisor_main()` 与“子进程继续 main 主体”互斥 | 哨兵：`int rc = r9_supervisor_main(...); if (rc != R9_ATTEMPT_CONTINUE) return rc;`；attempt 子进程返回 `R9_ATTEMPT_CONTINUE`（不可能是退出码，-12345）后**落入**主体；父端永不返回该值。§2.3 给出完整伪码 |
| A2-B2 / B2-B2 | `g_walk_started` 设在 `sched_setattr` 前太晚；CMP（942）之后 waiter 已可能入树，且 W/O 线程在 CMP 前已创建 | **两段式**：(a) `g_glstage_entered` 在 `gl_write_common` 入口（pair-reuse guard 之后、任何 `pthread_create` 之前）置位；(b) `g_cmp_started` 在 `FUTEX_CMP_REQUEUE_PI` 调用前（pre-CMP abort 检查之后）置位。`r9_retry_code` 断言两者均未置位，否则 park；`gl_write` 的任何失败 `return -1` 不影响 R8。这样“42 ⇔ 无 glstage 线程、无 CMP/waiter”成为运行时事实 |
| A2-B3 / B2-B3 | 清理序列矛盾；未 reap 的 zombie 使 `kill(-pgid,0)` 返回 0 而非 ESRCH | 唯一序列：`waitpid(pid,&st,WNOHANG)` 检测到退出（reap leader）→ 若 42：`kill(-pid,SIGKILL)`，轮询 `kill(-pid,0)`→ESRCH（上限 10 s，超时仅打印诊断**仍继续下一 attempt**），若用 `PR_SET_CHILD_SUBREAPER` 则顺便 `waitpid(-1,&,WNOHANG)` 回收孤儿；**不再**发第二次阻塞 waitpid（若发仅容忍 ECHILD）；不设 subreaper 也允许（孙进程被 init 回收） |
| A2-B4 / B2-B3 | 快速退出 attempt 的父端 `setpgid` ESRCH 误判 | 以 `getpgid(pid)==pid` 为最终权威；仅 getpgid 失败才 43；失败时 `kill(pid, SIGKILL)`（仅直接 pid，绝不 killpg）+ `waitpid(pid)` 后 `return 43` |
| A2-B5 / B2 | supervisor 被 SIGKILL 后 attempt 孤儿；缺 PDEATHSIG | attempt 子进程在 `setpgid(0,0)` 之后 `prctl(PR_SET_PDEATHSIG, SIGKILL)`，然后查 `getppid()!=supervisor_pid → _exit(43)`；RUNBOOK-R9 给出 `kill -9 -<attempt_pid>` 人工清理 |
| B2-B4 | “QEMU 逐字节一致/源码级不变”不成立（改 glstage.c 与共享调用点） | **所有 R9 源码改动 `#ifdef GL_R9_SUPERVISOR` 包裹**（`r9_retry_code/exit` 在未定义时宏展开为原值：`#define r9_retry_code(x) (x)`、`#define r9_retry_exit(x) exit(x)`）；`glstage.c` 新增两标志与 accessor 也在 `#ifdef GL_R9_SUPERVISOR` 内;非 R9 构建（scap-null）的 .text 应与 R8 commit 构建相同（构建后比较 sha，作为验证门）。若实现中发现无法完全同 .text，则改称“行为/退出码一致”并记录差异 |
| A2-B6 | `pause()` 枚举不完整 | §2.1 列全 24 处并分类；10 处 pre-walk 主线程挂起（1886/1896/5243/5546/6058/6497/6554/7709/7720/7785）**维持挂起**（R9-R3）；并删去“open_mem 失败目标”的表述（§1 改为“可重试集合明确不含这些挂起站点”） |
| A2-B7 | `goto fail_` 33 而非 34；编译条件；9403 未分类 | §2.1 修正为 33 处、标注编译条件；9403 `return burst_sends == SPRAY_SOCKS ? 0 : 1;` 明确**不转换** |
| B2-B5 | QEMU 只测合成 42；缺真实 r6_abortf、非 42 退出、setpgid 失败、g_walk_started 守卫 | §2.8 增加 QEMU-only 测试：`GL_R9_TEST_ABORT`（attempt1 在 r6 早期调用之一强制 `r6_abortf(5,...)` → 走真实转换→42→重试→attempt2 成功）、`GL_R9_TEST_NONRETRY`（attempt1 以 1 退出→supervisor 不重试→`[r9] attempt 1/3 exit=1 -> stop`）、`GL_R9_TEST_SETPGIDFAIL`（子进程 `setpgid` 失败→43→supervisor 退出 43，不 killpg）——三者均为 QEMU-only target + checker 断言 device binary 不含其字符串 |
| B2-B6 | supervisor 增加 CFS 任务扰动 R8 关键调度 | supervisor：`setpriority(PRIO_PROCESS,0,19)`（nice +19；uid2000 可)；轮询间隔 **1 s**（`usleep(1000000)`，非 100 ms）；心跳 60 s 一次（`[r9] heartbeat attempt=%d pid=%d`）；这些写在 idle 间隔里，不会在 walk 窗口活跃（attempt1 的 fork 在 walk 前，之后 supervisor 只睡；nice+19 不可能抢占 nice-20 的 W）。列为新残余 R9-R9：supervisor 唤醒（心跳/1s 轮询）落在 waiter_cpu 的理论可能；缓解=1 s 间隔 + nice19 + 心跳 60 s；QEMU/真机日志检查 supervisor 无异常。也可选“有心跳但只在 attempt 退出后”，rev4 默认保留低频轮询（需要 waitpid WNOHANG 才能感知退出；若改阻塞 waitpid 则无心跳，二选一——采用**轮询 1 s + 心跳 60 s**，因为无心跳时 post-walk park 与挂死不可分辨） |
| B2-非阻塞 1 | 行号/计数 | 修正：goto fail_ 33；最后 goto 5742；三处 label 返回 9471/9510/9524（goto 源均 <8540，label 在末尾） |
| B2-非阻塞 2 | 门控名混乱 | 统一：`g_r9_enabled`（attempt 子进程内设为 1；父端/`--no-supervisor`/未定义宏恒 0）；`g_r9_no_supervisor` 仅 argv/env 开关。删除 `g_r9_active` 提法 |
| B2-非阻塞 3 | 子进程不重跑 sigprocmask | 更正：fork 在 4383 之后，子进程继承已屏蔽信号；不重复 sigprocmask |
| B2-非阻塞 4 | getpgid 失败应杀 direct pid | 已并入 B4 处理 |
| B2-非阻塞 5 | argc<3 检查在 dispatch 后 | dispatch 放在 `argc<3` 检查之后（rev4 代码实施时行号为 4607 之后；实施后见 ghostlock.c 的 `GL_R9_SUPERVISOR` dispatch 块） |
| B2-非阻塞 6 | 信号死亡返回原始 wait status | 用 `128+sig`（WIFSIGNALED） |
| B2-非阻塞 7 | exit(3) 路径前有 mknod /dev/ashmem、/tmp/h 等副作用 | §1.3 注明：幂等、`/tmp` 文件（QEMU）或 `/dev/ashmem`（已有）无害；不改变安全结论 |
| B2-非阻塞 9 | open_mem 挂起与目标矛盾 | §1 目标改为：可重试集合=所有返回 42 的路径（不含 10 处 pause 挂起）；R9-R3 明确 |
| B2-非阻塞 10/11 | RUNBOOK/marker 统一 | §2.7 统一 marker：`[r9] supervisor ...`、`[r9] attempt %d/%d pid=%d pgid_ok=1`、`[r9] heartbeat attempt=%d pid=%d`、`[r9] attempt %d/%d exit=%d -> stop`、`[r9] attempt %d/%d exit=42 -> retry`、`[r9] attempts exhausted`、`[r9] killpg-timeout pid=%d`、`[r9] WALK-STARTED-ABORT ...`；RUNBOOK-R9 重申 R8 约束（不 remount/root/刷机；设备写仅 `/data/local/tmp`；一 boot 一次操作；实现需两审查 ACCEPT；用户签署从“ABORT 后停止不自动重试”改为“白名单 pre-walk 42 自动重试”） |
| B2-非阻塞 12 | run-v14-qemu.sh 汇总缺 `[r9]` | 汇总 grep 加 `^\[r9\]` |
| A2-N1 | n>1 板级 gate | 默认仅打印；`GL_R9_BOARD_GATE=1` 时 free<floor→放弃（42） |
| A2-N2/N5 | 措辞/其他 code | 更正；`r9_retry_code` 仅 1/3/5/6→42（且 supervisor 启用、两标志未置位），其他码保持原值 |
| A 第二轮 B6 | 5243/5546 | 维持挂起（R9-R3） |

## 1. 背景与目标

R8 成功日志（`work/logs/dev-v8-full-r8.log`）：7 次 walk 全部 `waiter-armed ...
guard=ok` / `sched_setattr=0 ... waiter_guard=nv=1->1 vol=1->1 guard=ok`；R8 是一次
成功不是统计。真机失败集中在 (a) GhostLock 首轮 walk panic（R8 修 waiter 覆盖；
R8-R7 捕获物理归属仍残余）；(b) **pre-walk 阶段 ABORT/失败**（`r6-early`/`r6-prep`/
`r6-drain`/`r6-post`、Ksnitch 失败/`NO-ORDER3`、guard=0、monitor 失败、`goto fail_*`），
全部发生在任何 kernel walk 之前。

R9 目标：**同 boot 内对 pre-walk 安全失败自动重试（至多 3 次）**，不改变 R8 已成功
的 walk 几何与成功判定。post-walk 失败仍 fail-closed park，不重试。可重试集合=所有
返回 42 的路径；10 处 `for(;;) pause()` pre-walk 挂起**不在**重试集合（R9-R3），
目标不声称覆盖它们。

### 1.1 关键事实

- 进入 GhostLock stage 后 W/O 线程在栈上有 stale waiter / PI futex，`exit_group`
  可能死锁；失败进程不能靠 exit 重试。
- 42 路径没有任何 glstage 线程、没有 `FUTEX_CMP_REQUEUE_PI`、没有 walk：所有 42
  出口的 goto 源/直接调用都在首次 device `gl_write`（8540 probe）之前；并且
  `g_glstage_entered`（gl_write_common 入口）与 `g_cmp_started`（CMP 前）在运行时
  双重断言，任何进入 glstage 的路径都不会返回 42。42 时 attempt 没有 glstage W/O
  线程、没有 CMP/PI futex；部分 pre-walk 42 路径在 `occ_start`（6201 附近）之后可能
  仍有普通 `cpu_occupier` pthread（仅 sched_yield/usleep，无 PI 状态，随后 join），
  `exit_group` 安全（R8 同一个 `exit(5)` 亦然）。正确不变量是“无 glstage 线程 +
  无 CMP + 无 walk”，不是“无任何线程”。
- CMP 是第一个可能被内核对 PI 树引用的点（glstage.c:942）。

### 1.2 R9 设计：supervisor + attempt 子进程

- supervisor 位于 `main()` **`argc<3` 检查之后**（R8 树行号为 4419；rev4 实施后树中
  该块在 4607–4610 之后），在 `sigprocmask`（R8 树 4383；实施后 4586）、glargs 解析、
  `h` helper 分派（R8 树 4400；实施后 4603）、`--s2`（4389；4593）、`--carrier-only`
  （4395；4599）、gdb/offline（4402–4403；4605–4606）判定之后。排除条件（任一成立不进 supervisor，走 R8 原路径）：`argv[1]=="h"`
  （已 return）、`GL_S2_MODE`/`--s2`、`GL_CARRIER_ONLY`/`--carrier-only`、gdb、
  offline、`--no-supervisor` 或 `GL_SUP=0`、未定义 `GL_R9_SUPERVISOR`。
- supervisor 只做 fork/waitpid/kill/poll/printf；`setpriority(PRIO_PROCESS,0,19)`；
  轮询 1 s；心跳 60 s。env：`GL_R9_MAX_ATTEMPTS` 默认 3（1..10）、
  `GL_R9_BACKOFF_MS` 默认 1000（0..60000）。
- 完整伪码见 §2.3/§2.4。

### 1.3 为什么 pre-walk 失败可安全重试（论证边界）

1. **r6_abortf(code 5/6)**：全部位于 R6 捕获准备（`g_reclaim_ok=0`）至 `r6-post`
   校验之间（1698..7621）。无 glstage 线程、无 gl_write；leaker/held/pre/post 的
   mm 引用随进程组死亡归零，SLUB/skbuff 正常回收。
2. **`goto fail_*`**（33 处，4773..5742，全部 <8540）：Ksnitch 失败、
   `ABORT-NO-ORDER3`、A/B leak 状态、fork 失败、groom 几何不变量、open_mem 失败等；
   纯进程/内存操作。终点 `return 1` 转 `r9_retry_code(1)` → 42。
3. **`exit(5)`**（monitor 5071/5285/6568/6608）→ 42。
4. **`exit(3)`（8485 `ABORT-NO-DISCARD`）**：dead 但保险 → 42。其前有 mknod
   `/dev/ashmem`（已存在时失败被忽略）与 staging `/tmp/h`（幂等、不改系统分区）
   的副作用；不改变安全结论。
5. **早退 `return 1`** 4533/4597/4607/4639 → 42。
6. **`for(;;) pause()` 24 处**：§2.1 全表；10 处 pre-walk 主线程挂起维持挂起
   （R9-R3），其余 child/s2/carrier-only/post-walk。
7. **同 boot 重新 groom 的扰动**（5111-5174 注释）：不声称同 boot 与 fresh boot
   等效；失败 attempt 释放对象后下一 attempt 重新计算 free/slab；布局扰动由
   `r6-post verify`/`guard` fail-closed（42 再试或放弃）。可选 `GL_R9_BOARD_GATE=1`。
8. **时序**：boot-once 8768、harden_req 8826、write1 8849 均在 probe（8540）之后；
   42 时无 hardened B、无 boot-once、无 walk 过的页。B 的 `setsid` 只在 harden
   （3788，>8826）发生，pre-walk 42 时不会逃出 attempt 组。
9. **PDEATHSIG**：B（3688，ksnitch.c:470-476 重新武装）、睡眠子进程（2768）、
   attempt 自己（§2.4）均为 SIGKILL。

### 1.4 不可重试路径

任何进入 `gl_write`/`gl_write_zero8`（8540 起；`g_glstage_entered` 已在入口置位）
之后；`--carrier-only`、`--s2`、helper `h`、QEMU、未定义 `GL_R9_SUPERVISOR`；
`GL_R9_TEST_*` 仅 QEMU-only。

### 1.5 可选改进（不纳入 R9 默认）

- `GL_KS_ATTEMPTS` 3→5：安全但边际（0.96→0.996），延长 monitor 窗口；单独提交/
  opt-in，不改 device 默认。
- n>1 板级 gate：`GL_R9_BOARD_GATE=1` 时 free<floor → 放弃（42）；默认只打印。

## 2. R9 实施细节

### 2.1 退出码分类（完整枚举）

`r6_abortf` 调用全部 code 5 或 6（5×168、6×10，无其他）。

| 位置 | 现状 | R9（`GL_R9_SUPERVISOR` 且 `g_r9_enabled`） |
|---|---|---|
| `r6_abortf(code,tag,...)`（1385-1397） | `exit(code)` | `r9_retry_exit(code)`（仅 code∈{5,6} 可 42） |
| `main !g_reclaim_ok`（8485） | `exit(3)` | `r9_retry_exit(3)` |
| `r6_monitor_check` 失败（5071/5285/6568/6608） | `exit(5)` | `r9_retry_exit(5)` |
| `goto fail_*` 终点（9471/9510/9524 `return 1`） | `return 1` | `return r9_retry_code(1)` |
| 早退 `return 1` 4533/4597/4607/4639 | `return 1` | `return r9_retry_code(1)` |
| `return burst_sends == SPRAY_SOCKS ? 0 : 1;`（9403，post-walk 正常结尾） | return | **不转换（明确列入不得改）** |
| `for(;;) pause()` 24 处 | pause | 见下表 |

`goto fail_*`：**33** 处：`4773 4804 4812 4842 4923 4955 4961 4964 4993 5004 5015
5022 5036 5045 5083 5094 5105 5138 5143 5157 5174 5188 5211 5259 5300 5313 5340 5374
5449 5490 5560 5720 5742`（全部 <8540）。编译条件：4804/4812/4842 在 `#ifndef
GL_FIXED_GEOM`（4796–4871）不编译进 device；5742 在 `#ifdef GL_R6_CAPTURE_PREP` 的
`#else`（5728–5744）不编译进 device；其余 device 生效且 <8540。三处 label 返回
（9471/9510/9524）经这些 pre-8540 goto 可达。实施脚本断言：device 生效 goto 最大
行号 < 8540。

`pause()` 24 处（R8 树；R9 新增 1 处 `r9_retry_code` 的 WALK-STARTED-ABORT park，共 25 处）：
| 行 | 性质 | R9 |
|---|---|---|
| 819 | s2 child | 不变（s2 排除） |
| 1886,1896 | r6_open_guards open_mem/open(O_PATH) 失败 | pre-walk 主线程，维持挂起（R9-R3） |
| 2772,3657 | ksnitch/子进程 park | 子进程，不变 |
| 4365 | gl_park_safe | post-walk，不变 |
| 4581 | carrier-only | 排除，不变 |
| 5243 | leaker early pin 失败 | pre-walk 主线程，维持挂起 |
| 5546 | ballast fork 计数不符（GL_FIXED_GEOM） | pre-walk 主线程，维持挂起 |
| 6058 | fixed-geom prefill pushes 不符 | pre-walk 主线程，维持挂起 |
| 6497,6554 | open(O_PATH)/open_mem leak A 失败 | pre-walk 主线程，维持挂起 |
| 7709,7720,7785 | fixed-geom 不变量/open_mem/drain pushes 失败 | pre-walk 主线程，维持挂起 |
| 8555 | TEST_RT_PREEMPT（QEMU-only） | 不变 |
| 8666,8681 | slide 无效/无符号 | post-probe，不变 |
| 8744 | S2_VERIFY_ONLY / 无 S2 | post-probe，不变 |
| 8787 | boot-once REFUSE | post-probe，不变 |
| 8811,8824,8842,9323 | write1 前紧急拒绝/slot 等 | post-probe，不变 |
| (R9 新增) `r9_retry_code` WALK-STARTED-ABORT park | 写后 park | R9 新增；fail-closed，不重试；checker 断言 pause 总数 == 25 |

（行号以当前树为准；checker 断言 pause 总数 25 处（R8 24 + R9 park 1）。）

### 2.2 运行时双标志（CMP 边界 + glstage 入口）

`glstage.c`（均 `#ifdef GL_R9_SUPERVISOR` 内，另提供 `glstage.h` 声明）：
```c
static volatile int g_glstage_entered, g_cmp_started;
int gl_glstage_entered(void) { return __atomic_load_n(&g_glstage_entered, __ATOMIC_ACQUIRE); }
int gl_cmp_started(void)      { return __atomic_load_n(&g_cmp_started, __ATOMIC_ACQUIRE); }
```
- `gl_write_common` 入口、pair-reuse guard 之后（`glstage.c:642/656` 处）：
  `__atomic_store_n(&g_glstage_entered, 1, __ATOMIC_RELEASE);`
- `gl_write_common` 的 `FUTEX_CMP_REQUEUE_PI`（`glstage.c:942`）调用前、pre-CMP
  abort 检查之后：`__atomic_store_n(&g_cmp_started, 1, __ATOMIC_RELEASE);`
- `r9_retry_code(int r8code)`（ghostlock.c；未定义 `GL_R9_SUPERVISOR` 时宏为
  `#define r9_retry_code(x) (x)`）：`!g_r9_enabled` → `r8code`；`gl_glstage_entered()
  || gl_cmp_started()` → 打印 `[r9] WALK-STARTED-ABORT code=%d -> park`，pause；
  code∈{1,3,5,6} → 42；否则 `r8code`。
- `r9_retry_exit(x)` 同理由 `exit(r9_retry_code(x))` 宏/函数实现。

### 2.3 supervisor 位置、dispatch 与伪码

`main()` 在 `argc<3` 检查之后（R8 树 4419；rev4 树 4610 之后）：
```c
#ifdef GL_R9_SUPERVISOR
    if (!g_r9_no_supervisor && !g_s2_mode && !g_carrier_only_mode &&
        !gdb_mode && !g_offline_diag) {
        int rc = r9_supervisor_main(argc, argv);
        if (rc != R9_ATTEMPT_CONTINUE)
            return rc;             /* supervisor final code */
        /* attempt child: g_r9_enabled=1; fall through into R8 body below */
    }
#endif
```
`#define R9_ATTEMPT_CONTINUE (-12345)`。父端永不返回该值。

父端 `r9_supervisor_main` 伪码（rev5）：
```c
int sup = getpid();
errno = 0;
int saved_nice = getpriority(PRIO_PROCESS, 0);   /* restore in attempt */
if (saved_nice == -1 && errno) saved_nice = 0;
saved_nice = clamp(saved_nice, -20, 19);
prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);       /* best effort */
setpriority(PRIO_PROCESS, 0, 19);
int max = r9_env_clamp("GL_R9_MAX_ATTEMPTS", 3, 1, 10);
long backoff = r9_env_clamp("GL_R9_BACKOFF_MS", 1000, 0, 60000);
printf("[r9] supervisor pid=%d pgid=%d max_attempts=%d backoff_ms=%ld saved_nice=%d\n",
       sup, getpgrp(), max, backoff, saved_nice);
for (int n = 1; n <= max; n++) {
    pid_t pid = fork();
    if (pid == 0) {
        int skip_setpgid = 0;
        /* GL_R9_TEST_SETPGIDFAIL (QEMU-only): if (n == 1) skip_setpgid = 1; */
        if (!skip_setpgid && setpgid(0, 0) != 0) _exit(43);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) _exit(43);
        if (getppid() != sup) _exit(43);
        g_r9_sup_pid = sup;
        if (setpriority(PRIO_PROCESS, 0, saved_nice) != 0)
            printf("[r9] WARN: restore nice=%d failed errno=%d\n", saved_nice, errno);
        printf("[r9] attempt %d/%d child nice=%d\n", n, saved_nice);
        char ab[16]; snprintf(ab, sizeof ab, "%d", n);
        setenv("GL_R9_ATTEMPT", ab, 1);
        g_r9_enabled = 1;
        return R9_ATTEMPT_CONTINUE;
    }
    if (pid < 0) { printf("[r9] fork-failed errno=%d\n", errno); return 1; }
    /* GL_R9_TEST_SETPGIDFAIL (QEMU-only): skip parent setpgid when n == 1. */
    (void)setpgid(pid, pid);
    if (getpgid(pid) != pid) {
        printf("[r9] setpgid-unverified pid=%d errno=%d\n", pid, errno);
        kill(pid, SIGKILL); waitpid(pid, NULL, 0);
        return 43;                      /* never killpg */
    }
    printf("[r9] attempt %d/%d pid=%d pgid_ok=1\n", n, max, pid);
    int st = 0; uint64_t last_hb = r9_mono_ms();
    for (;;) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) break;
        if (r < 0 && errno != EINTR) { printf("[r9] waitpid-failed errno=%d\n", errno); return 1; }
        uint64_t now = r9_mono_ms();
        if (now - last_hb >= 60000) { printf("[r9] heartbeat attempt=%d pid=%d\n", n, pid); last_hb = now; }
        usleep(1000000);                /* 1 s poll; supervisor is nice 19 */
    }
    int code = WIFEXITED(st) ? WEXITSTATUS(st)
             : WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 1;
    if (code != 42) {
        printf("[r9] attempt %d/%d exit=%d -> stop\n", n, max, code);
        kill(-pid, SIGKILL);            /* pgid verified above; never supervisor's */
        return code;
    }
    printf("[r9] attempt %d/%d exit=42 -> retry\n", n, max);
    kill(-pid, SIGKILL);
    uint64_t t0 = r9_mono_ms(); int gone = 0, reaped = 0;
    while (r9_mono_ms() - t0 < 10000) {
        for (;;) { pid_t w = waitpid(-1, NULL, WNOHANG); if (w <= 0) break; reaped++; }
        if (kill(-pid, 0) != 0 && errno == ESRCH) { gone = 1; break; }
        usleep(50000);
    }
    for (;;) { pid_t w = waitpid(-1, NULL, WNOHANG); if (w <= 0) break; reaped++; }
#if defined(GL_R9_TEST_ABORT)
    printf("[r9] killpg-clean pid=%d reaped=%d gone=%d\n", pid, reaped, gone);
#endif
    if (!gone) printf("[r9] killpg-timeout pid=%d\n", pid);   /* diagnostic only; continue */
    if (backoff) usleep((useconds_t)backoff * 1000u);
    const char *bg = getenv("GL_R9_BOARD_GATE");
    if (n < max && bg && strcmp(bg, "1") == 0 && r9_board_gate_would_give_up())
        return 42;
}
printf("[r9] attempts exhausted\n");
return 42;
```
subreaper 使 attempt 死亡的孤儿后代（sleepers/ksnitch 等）被 reparent 到 supervisor
并可在 ESRCH 轮询中被 `waitpid(-1, WNOHANG)` 回收；否则 zombie 仍属 pgid，会使
`kill(-pgid,0)` 迟迟不返回 ESRCH。QEMU PID 1 不回收未知孤儿，故该机制也可在 QEMU
日志中被验证（`reaped>0`、无 `killpg-timeout`）。

### 2.4 进程组与清理（唯一序列）

- 尝试组 pgid = attempt 子进程 pid；父端 `setpgid(pid,pid)` 后以 `getpgid(pid)==pid`
  为权威；失败 → `kill(pid,SIGKILL)`+`waitpid` 后 return 43，绝不 killpg。
- 清理（leader 已被 `waitpid(WNOHANG)` reap）：`kill(-pid,SIGKILL)` → 轮询
  `kill(-pid,0)` 至 ESRCH（每次先 `waitpid(-1,WNOHANG)` 回收 reparent 到
  supervisor 的孤儿；10 s 上限；超时仅诊断并继续）→ 不再阻塞 waitpid；backoff 后
  下一 attempt。supervisor 设 `PR_SET_CHILD_SUBREAPER`（best effort）。
- 绝不 kill supervisor 自己的 pgid；外部 `setsid ./gl ...` 会话不受影响。
- attempt 组内所有后代（held/pre/post/seed/ksnitch，均无 setpgid/setsid pre-walk）
  被 killpg 覆盖。

### 2.5 状态重置

attempt 从 supervisor 的干净 `main` 初始态 fork（supervisor 未跑 groom/socket/
线程；仅 `g_argv*`、模式标志已设）；全局为静态初值，等价于新进程第一次运行。

### 2.6 次数/时间预算

- 默认 max 3、backoff 1 s；单次典型 ~5 min；极端 `GL_KS_WAIT_MS=3600000` 单次可
  等 1 h；4 h capture 可容纳 3 典型或 1 长等待；超时人工停止，不自动重启 boot。
- 全部 42：return 42。

### 2.7 成功/失败判定契约（RUNBOOK-R9）

- **成功**：stdout 出现 `B_PROOF_MARKER stage=1 uid=0 euid=0` 等 R8 成功门；attempt
  因 `gl_park_safe("bootid-restore")` 永久 park，supervisor 心跳继续；host 检测到
  成功后**立即停止**，不 kill attempt/supervisor/B/memhold/r6fill、不 reboot、不清
  boot-once、不重跑同 boot（同 R8）。
- **pre-walk 失败自动重试**：`[r9] attempt n/3 exit=42 -> retry`；≤3 次。
- **post-walk 失败**：attempt 进 `gl_park_safe`/pause；supervisor waitpid 循环 +
  心跳；host 见 post-walk 终端行或握手失败 → 停止，用户决定（不自动重启/不 kill）。
- **supervisor 早停**：`[r9] attempt n/m exit=K -> stop`。
- **operator 停止**：SIGKILL supervisor → PDAETHSIG 杀 attempt；人工清理
  `kill -9 -<attempt_pid>`（RUNBOOK-R9 写明）。
- **marker 统一列表**（host/check-v14 断言用）：`[r9] supervisor pid=... pgid=...
  max_attempts=... backoff_ms=... saved_nice=...`、`[r9] attempt %d/%d pid=%d
  pgid_ok=1`、`[r9] attempt %d/%d child nice=%d`、`[r9] heartbeat attempt=%d pid=%d`、
  `[r9] attempt %d/%d exit=%d -> stop`、`[r9] attempt %d/%d exit=42 -> retry`、
  `[r9] attempts exhausted`、`[r9] killpg-timeout pid=%d`、`[r9] setpgid-unverified
  pid=%d errno=%d`、`[r9] WALK-STARTED-ABORT code=%d -> park`、QEMU-only
  `[r9] killpg-clean pid=%d reaped=%d gone=%d`。
- **与 R8 RUNBOOK 的关系**：RUNBOOK-R9 明确覆盖 RUNBOOK-R8:161-162 的“ABORT 后
  停止、不自动重试”——仅白名单 pre-walk 42 自动重试；panic、post-walk、不可重试码
  仍停止；并重申 R8 约束（不 remount/root/刷机；设备写仅 `/data/local/tmp`；一
  boot 一次操作；实现需两审查 ACCEPT；用户签署该策略变更）。

### 2.8 编译与验证门

- **Makefile**：device `ghostlock-dev-unix-null` 增 `-DGL_R9_SUPERVISOR`；QEMU
  `ghostlock-scap-null` 不定义（非 R9 构建：所有 R9 改动 `#ifdef` 编译掉，
  `r9_retry_code/exit` 宏为原值）；新增 QEMU-only targets：
  `ghostlock-scap-null-r9`（`-DGL_R9_SUPERVISOR -DGL_R9_TEST_RETRY`）、
  `-r9abort`（`-DGL_R9_SUPERVISOR -DGL_R9_TEST_ABORT`）、`-r9nonretry`
  （`-DGL_R9_SUPERVISOR -DGL_R9_TEST_NONRETRY`）、`-r9pgfail`（`-DGL_R9_SUPERVISOR
  -DGL_R9_TEST_SETPGIDFAIL`）；`#if defined(GL_DEVICE_BUILD) && (defined(GL_R9_TEST_RETRY)
  || defined(GL_R9_TEST_ABORT) || defined(GL_R9_TEST_NONRETRY) || defined(GL_R9_TEST_SETPGIDFAIL))
  #error`。
- **QEMU 测试语义**：
  - `GL_R9_TEST_RETRY`：attempt 子进程在 `g_r9_enabled=1` 后、R6 之前，若
    `GL_R9_ATTEMPT==1` 打印 `[r9] R9-TEST-RETRY attempt=1` 并 `exit(42)`；attempt2
    完整成功。`run-v14-qemu.sh` early-stop 正则不含 `R9-TEST-RETRY`；`check-v14-log.py
    --expect-r9-retry` 要求 0 ABORT、恰好 1 `R9-TEST-RETRY`、全部成功门。
  - `GL_R9_TEST_ABORT`：attempt1 在 burn groom 之后（`r6_early_init` 已执行、720 个
    `fork_sleeper` 子进程存活）调用 `r6_abortf(5, "R9-TEST-ABORT", ...)`（真实转换
    路径）→ 42 → supervisor killpg+ESRCH/reap（断言 `[r9] killpg-clean pid=...
    reaped>=1 gone=1`、无 `killpg-timeout`）→ attempt2 成功。check-v14-log
    `--expect-r9-abort` 接受恰好一次 `[reclaim] R9-TEST-ABORT: ...` 与一次
    `[r9] R9-TEST-ABORT attempt=1 (burn children live)` 后再成功；`run-v14-qemu.sh`
    early-stop 正则不含 R9-TEST-ABORT。
  - `GL_R9_TEST_NONRETRY`：attempt1 在 dispatch 处打印 `[r9] R9-TEST-NONRETRY` 并
    `exit(1)`；supervisor 打 `[r9] attempt 1/3 exit=1 -> stop` 并退出 1（不重试；
    check 断言仅 1 个 attempt 行、child nice=0、无 attempt 2）。
  - `GL_R9_TEST_SETPGIDFAIL`：真实注入——attempt 1 子端跳过 `setpgid(0,0)`、父端
    跳过 `setpgid(pid,pid)` → `getpgid(pid)!=pid` → `setpgid-unverified` → 仅
    `kill(pid,SIGKILL)`+`waitpid` → return 43；check 断言 `setpgid-unverified` 一次、
    `[r9] attempt 1/3 exit=43 -> stop`、无 attempt 2、无 `killpg-timeout`。
  - **R8 不变**：`v14-r9-r8-nosupervisor-basic`（scap-null 未定义宏）check-v14
    PASS；并比较 scap-null .text 与 R8 commit 构建 sha（若各异则记录差异并改称
    “行为一致”）。
- **静态 checker** 新增：device 规则含 `GL_R9_SUPERVISOR`+`GL_DEVICE_CLEANUP`，不含
  `GL_R9_TEST_*`；scap-null 规则不含 `GL_R9_SUPERVISOR`；device binary 含
  `[r9] supervisor`/`[r9] attempt`/`[r9] heartbeat`，不含 `R9-TEST-` 字符串；源码
  断言：device 生效 goto fail_ 最大行号 < 8540；`glstage.c` 的
  `g_glstage_entered` store 行号 < 首个 `pthread_create(&`，`g_cmp_started` store
  行号 < `fx(&g_park[slot], FUTEX_CMP_REQUEUE_PI`；`pause();` 总数 == 25；
  nice 恢复/subreaper/PDEATHSIG re-arm 源码存在；device binary 禁串含
  `GL_R9_TEST_*` 四个宏名；`r9_retry_code/exit` 调用点全部在 pre-probe；
  `return burst_sends == SPRAY_SOCKS ? 0 : 1;` 未被改动。
- **offsets**：121/121。
- **precheck**：R9 后 `EXPECTED_GL_SHA` 更新为新 device binary sha。
- **RUNBOOK-R9**：§2.7 契约 + R8 约束重申 + operator 清理命令。
- **run-v14-qemu.sh** 汇总 grep 加 `^\[r9\]`。

### 2.9 回滚

R8 源保留于 tag `r8-first-device-success`（binary `b88910f0…` 可由 tag 重建）；R9 独立
commit（`R9:`）；`git revert` 回 R8，precheck `EXPECTED_GL_SHA` 回退。

## 3. 残余/风险

- **R9-R1**：同 boot 二次 groom 的 SLUB 布局扰动由 r6 guard/verify fail-closed（可能
  连续 42 → 放弃）；不声称同 boot 与 fresh boot 等效。
- **R9-R2**：`getpgid`/`setpgid` 校验失败 → 43，绝不 killpg。
- **R9-R3**：10 处 pre-walk `for(;;) pause()`（1886/1896/5243/5546/6058/6497/6554/
  7709/7720/7785）维持挂起，不自愈；host 视为“stuck, no-retry”。
- **R9-R4**：post-walk 失败 park 时 supervisor 心跳持续；RUNBOOK-R9 规定不自动
  重试、不 kill attempt。
- **R9-R5**：42 出口由 `g_glstage_entered`+`g_cmp_started` 运行时断言保护；进入
  glstage 或 CMP 后任何 42 出口会 park。
- **R9-R6**：QEMU 测试只验证 supervisor 逻辑，不验证真机板级恢复；真机需用户明确
  许可、fresh boot、RUNBOOK-R9。
- **R9-R7**：R8-R1..R8-R8 残余不变。
- **R9-R8**：时间预算（`GL_KS_WAIT_MS` 长等待 vs 4 h 超时）。
- **R9-R9**：supervisor 是新增 CFS 任务（nice 19、1 s 轮询、60 s 心跳），理论上
  可能在 waiter_cpu 唤醒造成扰动；缓解=低频+低优先级；R8 的 W 为 nice -20 on
  exact-singleton CPU，supervisor 无法抢占它；记录为残余，QEMU/真机日志检查
  supervisor 行为异常。
- **R9-R10**：supervisor 信号被屏蔽，仅 SIGKILL 可靠终止；attempt 有 PDEATHSIG 随
  父死；RUNBOOK-R9 给出清理命令。

## 4. 送审问题（rev4）

1. §2.2 双标志（入口 + CMP 前）与 `r9_retry_code` 是否闭合 A2-B2/B2-B2；§0 rev5
   的 nice 恢复、subreaper+reap、abort hook 位置、setpgid 真实注入是否闭合 B4-B1/B2。
2. §2.3/§2.4 伪码（哨兵、父端 getpgid 权威、清理序列、PDEATHSIG、nice19/1s/60s、
   subreaper 可选）是否闭合 A2-B1/B3/B4/B5、B2-B1/B3/B6。
3. §0/§2.8 的 `#ifdef` 编译-out 策略是否闭合 B2-B4；.text 比较门是否可行。
4. §2.8 四种 QEMU 测试（retry/abort/nonretry/setpgidfail）是否闭合 B2-B5。
5. §2.1 表（33 goto、24 pause、9403 不转换）是否完整；R9-R3 挂起是否可接受。
6. §2.7 marker 列表与 RUNBOOK-R9 契约是否闭合 A2-B4/B2 非阻塞项。
