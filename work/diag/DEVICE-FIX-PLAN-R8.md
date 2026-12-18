# 真机修复方案 R8：消除 carrier→walk 窗口中被调度覆盖 stale waiter 的根因

日期：2026-12-18
状态：待两名独立审查员审查（ACCEPT 前不得修改 exploit 代码/上真机）

## 1. 根因（已定位，直接解释 R5/R6/R7 首轮 walk panic）

### 1.1 现象回顾
- 真机 R5/R6/R7 均在进入 GhostLock stage 后第一轮 `gl_write`：
  `carrier landed ... triggering walk` 后无 `sched_setattr` 返回，host capture EOF，
  设备 `kernel_panic,fatal_exception`/`AP_S_PANIC`。
- R7 的确定性捕获门全部通过（`r6-post ... tpl_groups=1 tpl_msgs=9 ... guard=ok`），
  且 `close(A)`/loop 的 slab/free/PCP 收支自洽（下文 §1.3），说明 **S 页已被模板捕获**；
  panic 不是旧的 capture miss。
- QEMU 回归（`v14-r7-final-d200.log`、`aq-r7-basic.log`、TPL_MULTI 等）全部成功，
  包括带 200ms pre-walk delay 的 d200；因此 QEMU 没有暴露该问题。

### 1.2 设备 Image-hma 的栈几何（直接反汇编，`work/diag/stackcalc/devdis.py`）
设 `P` 为异常入口 `kernel_ventry` 执行 `sub sp,sp,#S_FRAME_SIZE` 后的 sp（syscall
与 IRQ 两条路径相同）。

- syscall 路径：`el0_svc_naked` 在 `sp=P` 处直接 `blr x16` 进入 `SyS_futex`
  （`entry.S:1120-1146`）。`SyS_futex.cfi` @`0xffffff80082b1320` 帧 `0xa0`；
  `do_futex.cfi` @`0xffffff80082aaf7c` 帧 `0x60+0x1c0=0x220`；waiter 在其帧内
  `sp+0xd0`（`add x2,sp,#0xd0; bl rt_mutex_wait_proxy_lock` @`0x82ac204`，且同一
  地址传给 `rt_mutex_cleanup_proxy_lock`）。
  ⇒ stale `rt_mutex_waiter` 位于 **`P - (0xa0+0x220-0xd0) = P-0x1f0`**，
  覆盖 `[P-0x1f0, P-0x191]`。
- 设备 reschedule 路径（EL0 IRQ/timer 返回用户前 `TIF_NEED_RESCHED`）：
  `ret_to_user` → `work_pending: mov x0,sp; bl do_notify_resume`（sp=P）；
  `do_notify_resume.cfi` @`0xffffff800815b87c` 帧 **`0x160`**，在
  `0x815baa4` 直接 `bl __schedule`；`__schedule` @`0xffffff800a32d170` 帧 **`0xd0`**。
  ⇒ 栈帧覆盖 **`[P-0x230, P-0x160]`**，与 waiter `[P-0x1f0, P-0x191]` 重叠。
  `__schedule` prologue 的 store：
  - `[sp,#112]`/`#120` → P-0x1c0/P-0x1b8 = `waiter->task`/+0x30、`waiter->lock`/+0x38
  - `[sp,#128..#144]` → +0x40..+0x58（qos/vip/prio/deadline）
  - stack canary `[x29,#-88]` → P-0x1c8 = waiter+0x28（pi_tree_entry 后半）
  即 waiter 的 task/lock/prio/deadline 等关键字段全部被 `__schedule` 的寄存器保存覆盖。
- 关键是 `ret_to_user` 调用 `do_notify_resume` 是从 **P** 开始（没有 el0_svc 的 C 包装帧），
  所以该覆盖与 futex waiter 深度直接可比。

### 1.3 为什么 QEMU 回归没有发现
- gcc 编译的 QEMU 内核帧显著更小（`build/kout-arm64-aq/vmlinux` objdump 实测）：
  `do_notify_resume` `0x40`、`schedule` `0x20`、`__schedule` `0x80`；
  最深只到 `P-0xe0`，远高于 waiter `P-0x1f0`，所以即使 W 被抢占也不覆盖 waiter。
- 设备 clang/LTO + Huawei 配置下 `do_notify_resume=0x160`、`__schedule=0xd0`，总深度
  `0x230 > 0x1f0`，任何一次 W 的 userland 抢占/重调度都会破坏 waiter。

### 1.4 为什么 R5/R6/R7 真机必然触发
- 当前 `gl_write_common`（`exploit/src/glstage.c:444`）：
  - main 与 waiter 线程 W 都被 pin 在同一个 CPU2（`sched_setaffinity(0, CPU2)`；
    pthread 继承 CPU2）。
  - W 在 carrier 后 `for(;;) yield` 自旋；main 在等待 carrier 时循环
    `usleep(1000)`（`:505-509`），并在 carrier 后 sleep `GL_PREWALK_DELAY_MS=200`
    （`:553-563`；R5/R6/R7 device 目标 Makefile 都带 `-DGL_PREWALK_DELAY_MS=200`）。
  - 主线程/任何其他任务要在 CPU2 上运行，必须通过 timer IRQ 抢占正在用户态自旋的 W；
    `ret_to_user` 见 `TIF_NEED_RESCHED` → `do_notify_resume` → `__schedule` 在 W 的
    内核栈上写 `[P-0x230,P-0x160]`，**覆盖 forged waiter**。
  - 之后 main 调 `sched_setattr`/`rt_mutex_adjust_pi` 走 stale waiter，其中
    `waiter->lock`/`waiter->task` 已是 `__schedule` 保存的寄存器垃圾 → 首轮 walk 内
    panic，且发生在 `sched_setattr` 返回前，与三次真机日志完全一致。
  - 200ms delay 只是把“必然发生抢占”放大到必然；即使去掉 delay，只要 main/W 同 CPU2
    且 main 用 `usleep(1000)` 等 W，main 被调度运行就必然抢占 W，同样覆盖 waiter。
- R7 捕获正确性旁证：`close(A)` 释放 S(order3,+8 pages)+pgd(order0→PCP)，loop 分配
  一个新 dma4k order3 slab(-8)+CaseB order0(-1 PCP)，登记到 `free_p`/`pcp` 的净变化为
  0/0；设备与 QEMU 都精确为 `free=23450->23450`、`pcp=336->336`，且 `tpl_groups=1`
  意味着 close 后唯一 stealable order3 块就是 S，故 S 必已被模板填充。R5 的旧捕获可能
  另有 miss，但 R7 的 panic 原因是本节的 waiter 覆盖。

### 1.5 R8 修复必须同时满足的约束
1. 从 carrier 返回到 walk 完成前，**W 不能被调度出去**（包括不能与 main 同 CPU 互相抢占）。
2. 不能靠“先 nice -20 再观察”解决：`set_user_nice()`（`kernel/sched/core.c:4875-4884`）
   在 `delta < 0`（提高优先级）时会对 running 的 W 调 `resched_curr(rq)`，同样触发
   `do_notify_resume`/`__schedule` 覆盖 waiter。因此 **nice -20 必须在 W 已阻塞在
   futex wait 时设置**（此时 queued=0/running=0，不触发 resched）。
3. 触发 walk 的 `sched_setattr` 不得改变 W 的 prio/class：若用原 nice19/SCHED_BATCH，
   `__sched_setscheduler` 中 `prio_changed_fair`（running 且 prio 变大）会
   `resched_curr(rq)`，对 W 发 IPI，可能在 walk 进行中或之前覆盖 waiter。
   **必须只用 fair 策略切换（SCHED_OTHER↔SCHED_BATCH）、保持 nice 不变**：
   `oldprio == p->prio`，`check_class_changed` 不进 `prio_changed`，但
   `policy != p->policy` 仍走 `change:` 并在末尾 `if (pi) rt_mutex_adjust_pi(p)`。

## 2. R8 设计（全部在 `exploit/src/glstage.c`、Makefile、precheck 文档）

### 2.1 gl_write_common 线程/CPU/优先级编排
新增静态常量与 helper：
- `GL_WAITER_CPU`：动态选择；要求 `sysconf(_SC_NPROCESSORS_ONLN) >= 4`。
  取 `main_cpu = sched_getcpu()`，`waiter_cpu = (main_cpu == 7 ? 6 : 7)`；
  `park_cpu = (main_cpu == 0 ? 1 : 0)`，并确保三者互异（冲突时顺序选其它在线 CPU）。
  设备/QEMU 均 8 CPU；失败则 gl_write 返回错误（fail-closed，不 walk）。
- `GL_WAITER_NICE = -20`（设备 `RLIMIT_NICE=40` 实测允许 `nice -n -20 true`；
  QEMU init gl 先在 root 阶段把 RLIMIT_NICE 置 40）。

`gl_write_common` 新流程（保持 `gl_waiter`/`gl_owner` 主体不变，W 仍必须最后只做
carrier 后用户态自旋）：
1. 创建 W 前/后：维护/清理上一个 W。**每次 gl_write 结束（成功或失败）都调用
   `park_waiter(g_w_tid)`**：`setpriority(PRIO_PROCESS, tid, 0)` 恢复 nice0，
   `sched_setaffinity(tid, park_cpu)` 迁到 parking CPU。这样后续调用不会累积在
   waiter CPU 上竞争。（当前一次 gl_write 只有一个 active W；owner O 阻塞不占 CPU。）
2. 创建 W（`pthread_create gl_waiter`），等 `g_w_ready` 后：
   - `sched_setaffinity(g_w_tid, {waiter_cpu})`；
   - `sched_getaffinity(g_w_tid, &mask)` 校验掩码仅含 waiter_cpu；
   - 若失败 → 记日志、park/返回 -1（尚未进入 carrier/walk，安全）。
3. 创建 owner O，等 `g_o_started`，然后 `usleep(60000)`（沿用原逻辑，确保 W 进入
   `FUTEX_WAIT_REQUEUE_PI`）。读取 `/proc/self/task/<tid>/status`：
   - 要求 State 为 `S`（或 `D`）；轮询至多 200ms；若期间 `g_carrier_done!=0` 或超时，
     立即 fail-closed 返回 -1（不触发 walk）。
   - 同时确认 W 仍 sleeping、未提前跑 carrier。
4. 读取 W 当前调度策略 `sched_getscheduler(g_w_tid)`：
   - 若为 `SCHED_OTHER(0)` → 目标 `SCHED_BATCH(3)`；
   - 若为 `SCHED_BATCH(3)` → 目标 `SCHED_OTHER(0)`；
   - 其它策略 → fail-closed。
5. 在 W 仍 sleeping 时执行 `setpriority(PRIO_PROCESS, g_w_tid, -20)`：
   - 失败 → fail-closed 返回 -1（不 CMP/walk）；
   - 此时 W queued=0/running=0，`set_user_nice` 不会 `resched_curr`；nice=-20 让 W
     在被 hrtimer 唤醒后对普通 CFS 背景任务有最大抗抢占性。
6. 读取 baseline：`g_carrier_done==0` 断言；从
   `/proc/self/task/<tid>/status` 解析 `voluntary_ctxt_switches` /
   `nonvoluntary_ctxt_switches`，记录 `nv_before`（必须在 setpriority 之后、CMP 之前）。
7. 执行 `FUTEX_CMP_REQUEUE_PI`（原逻辑、原 errno 检查）。此时 W 仍 sleeping。
8. **busy-wait** `g_carrier_done`（`__atomic_load_n(...,__ATOMIC_ACQUIRE)`）：
   - 不再 `usleep(1000)`；纯用户态忙等（每 4096 次迭代用 `clock_gettime(CLOCK_MONOTONIC)`
     检查 3s 超时；W timeout 400ms，正常 ~340ms 内完成）。
   - main 在 CPU2，W 在 waiter_cpu；main 不再需要抢占 W 才能运行。
9. carrier 完成后、调用 walk 前：
   - 读取 `/proc/self/task/<tid>/status` 的 `nonvoluntary_ctxt_switches` 为 `nv_after`；
   - **硬门：`nv_after == nv_before` 且 State 为 `R`**；若不等（W 在
     baseline→carrier 之间被抢占过，可能已覆盖 waiter）→ fail-closed 返回 -1，
     **不调用 sched_setattr**。
   - 保留原有 carrier_ok 检查（mcast `rc==-1 && errno==EADDRNOTAVAIL`；
     erec `rc==0`）；`g_carrier_only` 分支在检查后返回1（跳过调用 walk，但同样 park W）。
10. 调用 walk（替换原 `sched_nice(g_w_tid,19)`）：
    - 构造 `struct sched_attr`：`size`=48，`sched_policy` = 上一步读取对应的
      OTHER/BATCH 切换目标，`sched_nice` = 当前 W nice（-20，与 setpriority 一致），
      其它字段0；直接 `syscall(SYS_sched_setattr, g_w_tid, &attr, 0)`；
    - 该调用 `policy != p->policy`、prio 不变 → `rt_mutex_adjust_pi(p)` 执行 walk，
      且 `check_class_changed` 不调用 `prio_changed_fair`，不 `resched_curr`。
    - 记录返回值/errno；日志改为
      `[gl] sched_setattr(tid %d, policy %d->%d nice %d)=%ld errno=%d ...`。
11. 去掉 `#ifdef GL_PREWALK_DELAY_MS` 的 device 使用：**从 Makefile
    `ghostlock-dev-unix-null` 目标删除 `-DGL_PREWALK_DELAY_MS=200`**；保留宏代码但
    QEMU d200 目标注释标明“历史诊断；gcc 栈帧过浅不能代表设备，不作安全门”。
12. 所有返回路径（含 carrier FAILED/超时/nv 不匹配/park）都经过 cleanup 调
    `park_waiter(g_w_tid)`（nice0 + park CPU），之后才返回。

### 2.2 RLIMIT_NICE 初始化
- 在 `main` 开头（QEMU 此时 euid=0；设备 euid=2000 已有 40）：
  `getrlimit(RLIMIT_NICE)`；若 `rlim_cur < 40`，尝试 `setrlimit` 设为40（QEMU root
  成功；device already40）。
- gl_write 中 setpriority -20 失败即 fail-closed；预检脚本增加检查
  `nice -n -20 true` rc=0 / RLIMIT_NICE≥40，避免到真机才发现。
- 注意 QEMU 的 `qemu-init` PID1 默认 RLIMIT_NICE=0；gl 在 setresuid(2000) 前是 root，
  因此在 root 阶段设置可让 drop uid 后 QEMU 也走通 nice -20；否则 QEMU 回归会
  在 setpriority 处 fail-closed。

### 2.3 日志/判定关键字
- 新增（保留原有 `carrier landed`/`sched_setattr` 风格，供 host capture/正则使用）：
  - 每个 gl_write：
    `[gl] waiter: tid=%d main_cpu=%d waiter_cpu=%d park_cpu=%d state=%c policy=%d->%d nice=%d nv=%ld->%ld guard=%s`
    （`guard=ok` 仅当 affinity/nice/state/nv 全部通过；否则 `guard=fail reason=...`）；
  - carry 失败/超时沿用 `carrier FAILED` / `carrier never ran`，不进入 walk；
  - 成功 walk 后仍输出现有 `[probe] write rc=...`、`HKIP-PID0-VERIFY`、`write2/3`、
    `B_PROOF_MARKER`。
- `scripts/check-v14-log.py` 新增（R8 模式检测含 `waiter:` 行或 mode dgram_tpl）：
  要求至少出现 `waiter: ... guard=ok`，且不得出现 `guard=fail`；不破坏旧 R7 日志。

## 3. 为什么这样能阻断覆盖面
- W 独占 waiter_cpu（前一个 W 已 park 到 park_cpu；main 在 main_cpu），不存在 main
  为运行而抢占 W 的需求。
- W 在 futex wait 中已被设 nice=-20，超时唤醒后 CFS 权重 88761 vs nice0=1024，
  对设备上的普通 CFS 背景进程具备极强抗抢占性；main 在另一 CPU 忙等，carrier 后
  检测到 done 的延迟为微秒级。
- main 的 `sched_setattr` 只切换 fair 子策略、nice 不变，不触发 `prio_changed_fair`
  /`resched_curr`，不会向 W 的 CPU 发 resched IPI。
- `nonvoluntary_ctxt_switches` 硬门在调用 walk 前再次检测：若 baseline→carrier 期间
  W 被任何任务抢占过（包括 RT/IPI/迁移等导致的 involuntary switch），直接 fail-closed
  （不 walk、不 panic）；这是对 residual race 的安全门，而非证明。
- 取消 200ms prewalk delay，窗口由“200ms + 1ms 轮询”缩短到“W timeout 后 carrier→
  微秒级检测+walk”。

## 4. 残余风险（必须在 RUNBOOK/证据中记录；不要求新的用户签署，用户已明确
   “只要真机还连接着，你直接跑就是了”，但仍须如实记录）
- **R8-R1**：W nice=-20/独立 CPU 仍可能被更高优先级 RT/内核线程或 IPI 在
  `nv_after` 检查之后、walk 进行期间抢占；此时可能 panic。无法从用户态消除；
  `nv` 门只保护检查之前。选择设备较空闲的 CPU7、nice=-20、main 忙等把概率降到最低。
- **R8-R2**：`/proc/self/task/<tid>/status`、`sched_getaffinity`、`setpriority(-20)`、
  `sched_setscheduler/getscheduler` 可能在设备 SELinux/权限下失败；所有失败均
  fail-closed（不 walk），设备保持可用但本次运行失败，需要看日志重估。预检加
  `nice -n -20 true` 与 status 读取检查。
- **R8-R3**：若设备内核的 `__sched_setscheduler` 对 fair policy 切换实现有额外
  resched/IPI（源码/HM4 构建未预期），仍可能触发抢占。QEMU 验证策略切换路径 +
  Image-hma 静态源码核对；不能证明 runtime 0 IPI。
- **R8-R4**：park 的旧 W 线程（最多 ~6-7 个）在 park CPU0 自旋 nice0，会挤占该 CPU
  的普通任务；不影响 exploit 但可能影响设备后台响应；成功即停不清理（按规矩）。
- **R8-R5**：`nonvoluntary_ctxt_switches` 可能因内核统计/迁移产生假阳性，导致
  fail-closed abort（安全，不 panic）；需要按失败日志分析，不自动重试。
- **R8-R6**：移除 prewalk delay 后，若真机真的再次 panic，host 可能看不到最后一行
  `carrier landed`；日志保留 `waiter:` 行在休眠前/前序阶段，仍可用 capture 记录。
- R7-R1..R6 capture 残余保持不变（R7 已签署）；R8 不改 capture 逻辑。

## 5. QEMU/静态验证矩阵
1. 先构建 QEMU（不依赖 HM4 也可以；若 HM4 内核可构建，优先用 HM4 内核验证
   task_struct 布局与设备一致；该构建非 R8 必需，失败不阻塞）。
2. 新 QEMU 目标（`ghostlock-scap-null-d200` 或新增 `r8` 目标，设备/QEMU 同源码）：
   - **必须**在 QEMU 上跑完整 R7 chain（默认 d200 场景不需 delay；build without
     delay 或 keep? 新 R8 目标应无 GL_PREWALK_DELAY_MS）：
     `r6-post guard=ok`、`r6 stream mode=dgram_tpl valid=1`、`HKIP-PID0-VERIFY PASS`、
     `write2/3 rc=0/0`、`B_PROOF_MARKER stage=1 uid=0 euid=0`、0 panic；
   - 验证日志出现 `waiter: ... state=S ... policy=0->3 ... nv=X->X guard=ok`；
   - QEMU `glstress=1`（延迟以避开 Ksnitch 计时）一次/多次背景压力回归，0 panic、
     SUCCESS 或可解释 fail-closed abort；
   - 可选 QEMU-only forced-negative：在 setup 后故意用高优先级/另一个任务让 W 被抢占，
     验证 `nv` 门打印 `carrier FAILED`/`guard=fail` 并在 walk 前返回（0 panic）。
3. 静态/脚本验证：
   - `scripts/verify-offsets.py` 仍需全过（本次不改 task/mm 字段，仅 schedule/setattr 流程；
     若加静态检查可选）；
   - 记录 Image-hma 栈帧反汇编到 EVIDENCE（地址/帧大小/重叠区间）；
   - Makefile 设备目标 hash 记录、precheck 期望 sha 更新、RUNBOOK-R8 创建；
   - 在设备上一次运行：precheck PASS（含 RLIMIT_NICE>=40 / nice -20 / status 读取 /
     新 gl sha / dgram streamtest），按 RUNBOOK-R8 启动；不自动重试。

## 6. 送审问题（请两名独立只读审查员逐项判断 ACCEPT/REJECT）
1. 根因链（§1）是否成立？是否还有别的设备机制会覆盖 stale waiter（比如 IRQ/FIQ/
   scheduler tick 的别的入栈路径、fp等）？
2. 新线程/调度流程（§2.1）是否存在漏洞：
   - `setpriority(-20)` 在 W sleeping 时是否绝对不会 `resched_curr`？`sched_setscheduler`
     的 OTHER↔BATCH（nice 不变）是否绝对不会 `resched_curr`/`prio_changed`？
   - `sched_setattr` 的 `policy != p->policy` 分支是否确实会调用 `rt_mutex_adjust_pi(p)`
     且 `oldprio==p->prio`？`__setscheduler`/`enqueue_task_fair`/`put_prev_task_fair`
     是否可能间接 resched W？
   - W 的 `nonvoluntary_ctxt_switches` 比较（sleeping baseline→carrier done）是否能
     正确检测 CFS/RT 抢占？是否会把正常唤醒/迁移误判（导致安全 abort）或漏判
     （prev==next 的 resched）？
   - 旧 W park 到 CPU0/nice0 是否安全（walk 已完成后移动其内核栈是否会影响后续
     fake page/RT mutex 状态）？
3. 取消 `GL_PREWALK_DELAY_MS` 设备宏是否必要且充分与 §2 配合；QEMU d200 目标应保留/
   如何标注避免以后再次被当安全门？
4. RLIMIT_NICE 处理（QEMU root 阶段设置40；设备 uid2000 已有40）与访问 `/proc/self/task` 的
   失败路径是否 fail-closed？
5. 残余风险 R8-R1..R6 是否说明充分，是否需要在真机前再次征求用户签署（用户已说
   只要真机连接就直接跑；本次不改 capture/不引入新权限，但 R8-R1 的 walk 中抢占风险
   是新增残余）？
6. QEMU/静态验证矩阵是否足够（尤其因为 gcc 栈浅无法复现设备 clobber，是否需要额外
   负向测试/静态脚本断言）？
