# 真机修复方案 R8（rev2）：消除 carrier→walk 窗口中被调度/异常覆盖 stale waiter 的根因

日期：2026-12-18
状态：rev2（已按两名独立审查员首轮 REJECT 的全部 blocking 项修订）；待复核 ACCEPT 前不得修改 exploit 代码/上真机

## 1. 根因（已定位；对 R7 为首要解释，capture 残余仍需保留）

### 1.1 现象回顾
- 真机 R5/R6/R7 均在进入 GhostLock stage 后第一轮 `gl_write`：
  `carrier landed ... triggering walk` 后无 `sched_setattr` 返回，host capture EOF，
  设备 `kernel_panic,fatal_exception`/`AP_S_PANIC`。
- R7 确定性捕获门通过（`r6-post ... tpl_groups=1 tpl_msgs=9 ... guard=ok`），且
  close/loop 的 slab/free/PCP 收支自洽（§1.4），与“S 页已被模板捕获后在 walk 中
  因 waiter 被破坏而 panic”一致。
- **保留的替代解释**：R7-R1..R6 的捕获物理归属残余（S 被后台偷走/拆散等）仍可能
  单独造成首轮 walk panic；R8 不改捕获，因此不声称已排除该可能，只消除已确证的
  waiter 栈覆盖路径。
- QEMU 回归（`v14-r7-final-d200.log`、`aq-r7-basic.log`、TPL_MULTI）全部成功，
  包括 200ms delay 的 d200；因为 QEMU gcc 栈帧远小于设备 clang（§1.3），没有暴露
  该问题的安全门作用。

### 1.2 设备 Image-hma 的栈几何（独立反汇编复核）
`P` = `kernel_ventry` 执行 `sub sp,sp,#S_FRAME_SIZE`（`S_FRAME_SIZE=0x140`，
`build/kout-arm64-aq/include/generated/asm-offsets.h`）后的 sp；syscall/IRQ/return
路径基准相同。

- syscall：`el0_svc_naked` @`0xffffff8008084b8c` 在 `sp=P` 直接 `blr x16` 进入
  `SyS_futex`。`SyS_futex.cfi` @`0xffffff80082b1320` 帧 `0xa0`；
  `do_futex.cfi` @`0xffffff80082aaf7c` 帧 `0x60+0x1c0=0x220`；waiter 在其帧
  `sp+0xd0`（`add x27,sp,#0xd0` @`0x82aafa8`；`add x2,sp,#0xd0;
  bl rt_mutex_wait_proxy_lock` @`0x82ac204`，同址传给 `rt_mutex_cleanup_proxy_lock`）。
  ⇒ stale waiter 位于 **`P-0x1f0`**，长度 `0x60`，范围 `[P-0x1f0, P-0x191]`。
- reschedule 路径：EL0 IRQ return `ret_to_user` → `work_pending` @`0x8084ab0`
  （`mov x0,sp; bl do_notify_resume`，sp=P）。
  `do_notify_resume.cfi` @`0xffffff800815b87c` 帧 `0x160`；线程 flag 含
  `TIF_NEED_RESCHED` 时在 `0x815baa4` 直接 `bl __schedule`。
  `__schedule` @`0xffffff800a32d170` 帧 `0xd0`。
  ⇒ `__schedule` 栈范围 `[P-0x230, P-0x160]`；其 prologue/locals 覆盖：
  - `str x24,[sp,#64]` @`0xa32d2f0` → `P-0x1f0` = waiter+0x0（tree_entry）
  - `str w0,[sp,#76]` → `P-0x1ec` = waiter+0x4
  - `str w8,[sp,#80]` → `P-0x1e0` = waiter+0x10（tree_entry.rb_left）
  - canary `[x29,#-88]` @`0xa32d1a0` → `P-0x1c8` = waiter+0x28
  - `stp x28,x27,[sp,#112]` → `P-0x1c0/P-0x1b8` = waiter+0x30/0x38
  - `stp x26,x25/x24,x23` → `+0x40..+0x58`（qos/vip/prio/deadline）
  即 waiter 的 rb 树指针、task、lock、prio、deadline 等全被覆盖。
- **其它设备可达覆盖路径（首轮审查补充；R8 必须显式处理/记录）**：
  - **信号 pending**：`do_notify_resume` 在 `_TIF_SIGPENDING` 分支调用
    `get_signal.cfi` @`0xffffff800819c46c`（帧 `0x150`，从 sp=P-0x160 进入，栈延到
    P-0x2b0），覆盖 waiter，且不产生 context switch（`nivcsw` 不变）。
    → W 必须阻塞全部信号，并检查 `SigPnd/ShdPnd==0`。
  - **FIQ**（`CONFIG_HISI_FIQ=y`）：`el0_fiq`→`fiq_dump` 在 task stack 上执行
    （`fiq_dump.cfi` @`0x93c5d70` 帧 `0x80`），可覆盖 waiter，无计数；正常由看门狗
    FIQ 触发，列为残余。
  - **carrier syscall epilogue 内的正常 EL1 IRQ**：EL1 IRQ 的 `kernel_entry 1`
    在当前 kernel sp 保存 `pt_regs`（约 0x140B）。carrier 在 `do_ip_setsockopt`
    内 sp=P-0x280（IRQ 帧在其下方，不覆盖 waiter），但 copy 完成返回路径经过
    `udp_setsockopt`（sp=P-0xd0，保存范围 `[P-0x210,P-0xd0]` 覆盖整个 waiter）、
    `sock_common_setsockopt`（sp=P-0xa0，覆盖 +0x10..+0x5f）、
    `SyS_setsockopt`（sp=P-0x60，覆盖 +0x50..+0x5f）时，IRQ 可覆盖已 forge 的 waiter；
    无 schedule/无计数，无法从用户态消除，列入残余 R8-R1（窗口为几帧 epilogue，~亚微秒）。
  - **FIQ/EL1 IRQ 事件频率**远低于 CFS 抢占，但 R8 不声称概率为 0。
- **QEMU 对比（为何旧 gate 未发现）**：gcc 编译 QEMU 内核
  `do_notify_resume=0x40`、`schedule=0x20`、`__schedule=0x80`，最深 `P-0xe0`，
  不触及 waiter `P-0x1f0`；设备 `0x160+0xd0=0x230 > 0x1f0`。已用 objdump 实测
  `build/kout-arm64-aq/vmlinux` 与 `build/kout-arm64-aqhm4/vmlinux` 均如此。

### 1.3 为什么 R5/R6/R7 真机必然触发
- main 被 `ghostlock.c:6286-6298` pin 到 CPU2（不是 glstage.c）；pthread W 继承 CPU2。
  当前 `gl_write_common`（`exploit/src/glstage.c:444`）：
  - main 用 `usleep(1000)` 轮询 carrier done（`:505-509`）；
  - carrier 后又有 `GL_PREWALK_DELAY_MS=200` 的 `usleep`（`:553-563`；R5/R6/R7
    device Makefile 都带该宏）；
  - W 在 carrier 后用户态自旋；main 要在同一 CPU2 运行→timer IRQ 抢占 W→
    `ret_to_user`→`do_notify_resume`→`__schedule` 在 W 的 task stack 写 waiter 区。
  - 即使删掉 200ms delay，修为 main 在不同 CPU 之前，main 与 W 同 CPU2 时 main
    醒来本身就要抢占 W，同样覆盖 waiter；必须在 carrier→walk 期间完全不让 W 被调度。
- 旧 `sched_nice(tid,19)`（`glstage.c:314,571`）还有第二处：`__sched_setscheduler`
  把 SCHED_OTHER→SCHED_BATCH 且 nice0→19；当 W 在另一 CPU running 时，
  `prio_changed_fair` 会 `resched_curr(rq)`，在 walk 之前/期间对 W 的 CPU 发 IPI，
  同样触发 context switch 覆盖 waiter。R8 必须改用**不改 prio 的 fair 子策略切换**。

### 1.4 R7 捕获旁证与保留的捕获残余
- close(A) 释放 S order3(+8 pages)+pgd(order0→PCP)；loop 分配新 dma4k order3 slab(-8)
  + CaseB order0(-1 PCP)；`free_p/pcp` 净变化应为 0/0。设备与 QEMU 均
  `free=23450->23450`、`pcp=336->336`；`tpl_groups=1` 表示 close 后唯一 stealable
  order3 块即 S（在无后台等量替换的前提下）。这支持 S 被模板填充，但**不能排除
  R7-R1..R6 的物理归属残余**；R8 仅修复 waiter 覆盖。

## 2. R8 设计（rev2）

代码集中在 `exploit/src/glstage.c`（+ `ghostlock.c` 仅 main 早段 RLIMIT 初始化/调用方
兼容），不改 R7 capture 逻辑；新增静态检查脚本与 precheck helper；Makefile 去 device
delay 并加编译期互斥断言。

### 2.1 每-slot 状态（消除旧线程跨调用污染）
把当前全局 `g_w_tid/g_w_ready/g_o_started/g_carrier_done/g_carrier_rc/
g_carrier_errno/g_carrier[]` 改为 per-slot：
```c
struct gl_wait_slot {
  volatile int ready, o_started, carrier_done, abort, setup_err;
  volatile int w_tid, carrier_rc, carrier_errno;
  uint8_t carrier[GL_CARRIER_LEN];
};
static struct gl_wait_slot g_wslot[GL_SLOTS]; // GL_SLOTS=16
```
- `g_slot_next` **不再取模复用**：`if (g_slot_next >= GL_SLOTS) return -1;`
  （设备成功链共 7 次 `gl_write`：probe/write1/oracle/zero8/write2/write3/cleanup；
  16 足够；>16 fail-closed）。
- `gl_waiter(arg=slot)`：开头 `pthread_sigmask(SIG_BLOCK, fullset, NULL)`（失败写
  `slot->setup_err` 并 ready）；设 `slot->w_tid`/ready；等 `o_started || abort`；
  若 abort 直接用户态自旋（绝不 carrier）；`FUTEX_WAIT_REQUEUE_PI` 返回后再次检查
  `slot->abort`（若置位则设 rc=-2/errno=ECANCELED/done=1 并自旋，绝不 carrier）；
  否则用 `slot->carrier` 调 `gl_carrier_send`，写 `slot->carrier_rc/errno`，release
  store `slot->carrier_done=1`，之后自旋。
- `gl_owner(arg=slot)`：用 slot，设置 `slot->o_started`；其余逻辑保留（LOCK_PI target
  → o_started → usleep30ms → LOCK_PI inner 阻塞）；若 `slot->abort` 可在 LOCK_PI target
  后跳过后续 syscall 自旋（避免旧 owner 干扰新调用).
- 主线程所有等待均检查本 slot 的 ready/o_started/carrier_done/abort，带超时；任何
  失败路径置 `slot->abort=1` 并做 cleanup/park 后返回 -1。
- `gl_last_carrier_rc/errno()` 改由 main 从 `slot` 填全局 last 值（接口兼容）。

### 2.2 线程 CPU/主线程 pin/CPU 选择（按 cpuset 校验）
- `gl_write_common` 开头：
  - `sched_getaffinity(0, &main_allowed)`；`main_cpu = sched_getcpu()`；验证 bit 在
    allowed；
  - `sched_setaffinity(0, {main_cpu})` 显式 pin 当前 main，读回校验只有该位
    （这样 owner O 继承 main_cpu）。
  - 从 `main_allowed` 选 **waiter_cpu** 与 **park_cpu**：均不同于 main_cpu 且互异；
    优先高编号（先试 bit7..bit0）；要求至少 3 个 allowed CPU（main+waiter+park），
    否则 fail-closed 返回 -1 不建线程。
- 创建 W（`gl_waiter`，继承 main_cpu）→等 ready（含 setup_err 检查）→
  `sched_setaffinity(W, {waiter_cpu})` → `sched_getaffinity(W)` 必须恰为 waiter_cpu；
  失败置 abort/cleanup 返回 -1。
- O 创建于 main pinned 之后，继承 main_cpu 单核（阻塞 futex 不占 CPU 竞争）。

### 2.3 carrier→walk 的固定流程（无同 CPU 抢占；信号阻塞；最少 post-carrier 工作）
1. 准备好 per-slot carrier payload（含 forged waiter）后创建 W，等 ready；验证
   affinity；创建 owner O；等 o_started（带超时，并检查 abort/early carrier）。
2. `usleep(60000)` 让 W 进入 `FUTEX_WAIT_REQUEUE_PI`（沿用原等待 owner 逻辑）。
3. 打开 `/proc/self/task/<w_tid>/status` fd（O_RDONLY|O_CLOEXEC），反复 pread 直到
   State 为 `S`（最多 200ms；期间若 carrier_done 提前置位则 abort）。
4. 在 W 仍 sleeping 时 `setpriority(PRIO_PROCESS, w_tid, -20)`；失败 abort。
   - sleeping W: queued=0/running=0，`set_user_nice` 不调用 `resched_curr`。
5. `sched_getattr(w_tid,&attr,sizeof,0)` 校验：
   - `attr.sched_nice == -20`；
   - `attr.sched_policy ∈ {SCHED_OTHER(0), SCHED_BATCH(3)}`；
   - `attr.sched_flags` 不含意外标志（允许0/ RESET_ON_FORK? W 应为0；若非0，用
     同一值随 setattr 保留，策略仍切换；若策略非法 abort）。
   - target_policy = (policy==0)?3:0；断言 target != policy。
6. `pread(status_fd)`（lseek0+read，或 pread）记录 baseline：
   `State==S`、`SigPnd==0`、`ShdPnd==0`、`voluntary_ctxt_switches=vol0`、
   `nonvoluntary_ctxt_switches=nv0`；验 `slot->carrier_done==0`。
7. **在 CMP 前**打印并 flush arm 行（此时 W sleeping，无覆盖风险；此后至 walk 完成
   不再 printf/fflush）：
   `[gl] waiter-armed: tid=%d main_cpu=%d waiter_cpu=%d park_cpu=%d state=S policy=%d->%d nice=%d nv=%lu vol=%lu guard=ok`
8. 立刻再检查 `carrier_done==0`，执行 `FUTEX_CMP_REQUEUE_PI`（原逻辑，期望
   -1/EDEADLK；否则 abort）。
9. **纯用户态 busy-wait** `slot->carrier_done`（atomic acquire；不再 usleep）：
   每 65536 次迭代用 `clock_gettime(CLOCK_MONOTONIC)` 检查 3s 超时。期间不打印。
10. carrier done 后：
   - 预开 status fd 上 `pread` 一次，解析 `State`、`vol1`、`nv1`；
     **best-effort 门**：要求 `State==R && nv1==nv0 && vol1==vol0`；不满足 → 打印
     `[gl] waiter-guard FAIL reason=nv/vol/state ... guard=fail` 并 abort（不 walk）。
     注意：此门不能证明未被覆盖（见残余），仅用于 fail-closed 早期拒绝。
   - 立刻 `sched_getattr(w_tid, &attr2, sizeof,0)` 读取**当前实际** policy/nice；
     再次校验 nice==-20、policy∈{0,3}、target_policy 由 attr2 计算且 !=attr2.policy；
     若失败 abort（不 walk）。构建 setattr：`size=sizeof(attr)`, `sched_policy=
     target_policy`, `sched_nice=attr2.sched_nice(-20)`, `sched_priority=0`,
     `sched_flags=attr2.sched_flags`（若含 RESET_ON_FORK 保持；通常0），
     runtime/deadline/period=0。
   - carrier_ok 检查（mcast `rc==-1 && errno==EADDRNOTAVAIL`；erec `rc==0`）；失败
     abort（不 walk）。
   - 调 `syscall(SYS_sched_setattr, w_tid, &attr, 0)`；**此调用期间/之前无其它
     syscall/log**（除已固定的 pread+getattr）。
   - `g_carrier_only`：在 guard 通过后、setattr 前打印 carrier-only 结果并返回1
     （不 walk）；如果 guard 失败仍 fail-closed 返回 -1（设备预检 helper 已先验证
     同一组权限，因此正常会通过）。
11. sched_setattr 返回后打印：
    `[gl] sched_setattr(tid %d, policy %d->%d nice %d)=%ld errno=%d carrier_rc=%d
    carrier_errno=%d waiter_guard=nv=%lu->%lu vol=%lu->%lu guard=ok|fail`
    （保留 `sched_setattr` 字样；原 `carrier landed` 行改为在返回后打印
    `[gl] carrier landed on tid %d; walk completed`；不再在 carrier 后/ walk 前打印）。
12. 所有返回路径（成功/失败/超时）cleanup：若 W 已创建，`park_waiter`:
    - 若 W 尚 sleeping 或未开始，设置 slot abort，`setpriority(PRIO_PROCESS,w_tid,0)`、
      `sched_setaffinity(w_tid,{park_cpu})`；
    - 若 walk 已返回/失败后 W 在运行，先 `setpriority(0)`（会 `resched_curr`，但仅
      发生在 walk 结束或已确定不 walk 后），再改 affinity 到 park_cpu；
    - 记录/说明：park 引起 old W 栈被覆盖是允许的，因为该 slot 的 pair lock 永不
      复用、旧 W 永不再被 sched_setattr/rt_mutex_adjust_pi 目标；`S->pi_waiters`
      在下一次 walk 的 `rt_mutex_dequeue_pi`/`enqueue_pi` 中以新节点重建（详见
      §2.5 invariant）。
    - owner O 不 kill；若已创建会自行阻塞；失败时 abort 标志阻止其后续动作/其无
      waiter 栈风险。

### 2.4 RLIMIT_NICE / 权限
- `main` 开头（QEMU euid=0；device uid2000 已40）：
  `getrlimit(RLIMIT_NICE,&rl)`；`rl.rlim_cur` 若 <40，尝试把 max 至少40、cur=40
  后 `setrlimit`（root QEMU 可；device 已40则跳过/或同值成功）；打印
  `[gl] RLIMIT_NICE cur/max`。gl_write 的 `setpriority(-20)` 失败即 fail-closed。
- gl 在 QEMU 的 setresuid(2000) 前是 root；此初始化必须在 drop 前运行。若 QEMU
  仍失败，则 QEMU 回归会 fail-closed，需排查。
- 预检新增 sibling-thread helper（§4.2）验证设备 SELinux/权限实际允许
  `setpriority(target_tid,-20)`、`sched_getattr`、`sched_setscheduler/setattr`
  fair 切换、affinity 与 `/proc/self/task/<tid>/status`。

### 2.5 旧 waiter/park invariant（明确并要求维持）
- 设备成功链 7 次 gl_write 使用的 pair 由静态/日志审计：
  probe=10, write1=0, oracle=6, zero8=1, write2=3, write3=4, cleanup=9（7 个互异；
  `s1_pair` 若复用会打印 PAIR-REUSE；QEMU 日志无此线）。
- 每个 pair 的 lock/waiter 位于同一 S payload；一旦一次 walk 结束，旧 W 的 stack
  waiter 只被：
  1. 该 pair 的 `lock->waiters` 树（不再使用，因为 pair 不复用）；
  2. `S->pi_waiters` 的旧节点指针（下一次 walk 的 `rt_mutex_dequeue_pi(S,
     prerequeue_top_waiter=新W0)` 中 `rb_erase_cached` 对新 W0 执行
     `__rb_change_child` 将 root.rb_node 置 NULL，不 deref root 旧节点；随后
     `rt_mutex_enqueue_pi` 用新 waiter 覆盖 root/leftmost）。
- 因此 park 导致的 old waiter 内存覆盖不影响下一次 walk；R8 须在日志/代码中维持
  该 invariant（slot 不复用 + pair 不复用）；若 `s_pair` 出现 PAIR-REUSE 应立即
  fail-closed（可在 ghostlock 调用前把 s1_pair 复用时 `gl_park_safe`，不改正常路径）。

### 2.6 Makefile/日志/文档
- `ghostlock-dev-unix-null` 目标删除 `-DGL_PREWALK_DELAY_MS=200`；
  `glstage.c` 加：
  ```c
  #if defined(GL_DEVICE_BUILD) && defined(GL_PREWALK_DELAY_MS)
  #error "GL_PREWALK_DELAY_MS is unsafe on device: clang schedule frame overwrites futex waiter"
  #endif
  ```
- QEMU `ghostlock-scap-null-d200` 保留但注释明确“历史诊断，仅验证 delay 代码路径；
  gcc 栈帧过浅，不能作为设备 waiter 安全 gate”；R8 QEMU 使用无 delay 的
  `ghostlock-scap-null`/HM4 目标。
- `scripts/check-v14-log.py`：for new `waiter-armed:` logs require:
  - `[gl] waiter-armed: .*guard=ok` before `triggering walk`/sched_setattr；
  - no `guard=fail` in success logs；
  - post `sched_setattr` line includes `waiter_guard=...guard=ok`; old R7 logs still pass.
- `scripts/r6-device-precheck.py`：新增 EXPECTED_GL_SHA（新 device build），解析
  `waiterprecheck` 输出/RLIMIT_NICE/status/亲和力；保留原 R7 preflight。
- 新增 `handoff/RUNBOOK-R8.md`（从 R7 复制更新：新 sha、预检步骤含 push/run
  waiterprecheck、无 delay、失败/panic 停止规则、成功判据、rollback 旧 sha）。
- `notes/EVIDENCE.md`/`CURRENT-STATE.md` 记录反汇编地址/帧大小/重叠证据、QEMU /
  静态检查结果、真机执行与结果；计划/审查 commit。

## 3. 残余风险（必须记录；R8 新增）
- **R8-R1（waiter 覆盖不可完全消除；nv 门非证明）**：
  - `nonvoluntary_ctxt_switches` 仅在 `prev != next` 且 state RUNNING 时递增
    (`core.c:4328-4417`)；`prev==next` 的 `__schedule`（如无其他可运行任务时的
    resched IPI）仍写 `__schedule` 帧覆盖 waiter 但计数不变；`voluntary` 也只在
    实际 switch 时增加。
  - 信号 `get_signal`（R8 通过 W 阻塞全部信号 + 检查 SigPnd/ShdPnd=0 缓解）、
    FIQ（`CONFIG_HISI_FIQ=y`，看门狗 FIQ 直接在 task stack 跑 `fiq_dump`）、
    carrier epilogue 内正常 EL1 IRQ（`udp_setsockopt`/`sock_common_setsockopt`/
    `SyS_setsockopt` 帧上保存 pt_regs 可覆盖 waiter）均无计数，属不可消除残余；
  - `nv` 检查之后到 `sched_setattr` 返回前，W 仍可能被 RT/内核线程抢占（R8 用
    独立 CPU + nice -20 + main busy 降低概率）；
  - State `R` 不代表 on-CPU；guard 只用于 fail-closed 预检查，不是物理证明。
- **R8-R2**：`/proc/self/task/<tid>/status`/`sched_getaffinity`/`sched_getattr`/
  `setpriority(-20)`/`sched_setscheduler` 在设备可能因 SELinux/permission 失败；
  所有失败在 walk 前 fail-closed（安全但本次运行失败）。需预检 sibling helper
  验证。
- **R8-R3**：fair 策略切换（OTHER↔BATCH，nice 保持）在源码上不调用
  `prio_changed_fair`（`oldprio==p->prio`），但仍运行
  `dequeue_task_fair`/`put_prev_task_fair`/`enqueue_task_fair`/`set_curr_task_fair`；
  若 `sched_feat(HRTICK)` 被设备运行期打开且 waiter_cpu 有其它可运行 CFS 任务，
  `enqueue_task_fair` 的 `hrtick_update→hrtick_start_fair` 可能 `resched_curr`
  (`fair.c:5540-5542`)；默认 HRTICK=false，列为残余；另需 static 检查
  Image-hma 的 `__sched_setscheduler` 分支与源码一致。
- **R8-R4**：park 旧 W 的 `set_user_nice(-20→0)`/迁移会触发 resched/stop_one_cpu，
  覆盖旧 waiter；依赖 §2.5 invariant（slot/pair 不复用、旧节点不被 deref）；
  parked W 线程留在 park CPU nice0 自旋（最多 ~7 个），挤占 CPU0 CFS，success
  即停不清理；g_slot_next 不复用，超过16次 gl_write fail-closed。
- **R8-R5**：`nv`/`vol` 门可能因迁移/stopper/正常唤醒统计出现假阳性 → 安全
  fail-closed abort；不会误判成功。
- **R8-R6**：去掉 carrier 后/ walk 前的日志与 delay 后，若真机再次 panic，host
  最后完整行是 `waiter-armed:`/`W WAIT...`，没有 `carrier landed`/`sched_setattr`
  行；分析时按最后 armed 行+重启判断。
- **R8-R7**：R7-R1..R6 捕获残余不变；若 R8 真机仍首轮 panic，需先判断是否
  waiter 残余（FIQ/IRQ/prev==next/RT）或捕获 miss，按 panic 纪律停止分析，不自动重试。
- 用户已明确“只要真机还连接着，你直接跑就是了”；R8 不新增权限/系统写，也不改变
  成功判据和 panic 停止纪律，但任何新修复按既定规则仍需两名独立审查 ACCEPT。

## 4. 验证矩阵（rev2）
### 4.1 静态/自动检查（必须先做）
1. `scripts/check-device-waiter-geometry.py`（或迁入 verify-offsets）自动从
   `work/ota/Image-hma` 反汇编断言：
   - SyS_futex prologue `sub sp,#0xa0`，do_futex `sub sp,#0x1c0` + `stp x28,x27,
     [sp,#-96]!`，copy/waiter at `sp+0xd0`，称 P-0x1f0；
   - do_notify_resume `sub sp,#0x160`，0x815baa4 `bl __schedule`；
   - __schedule `sub sp,#0xd0` 及 `[sp,#64]/?` store 覆盖 waiter task/lock/rb/canary；
   - QEMU gcc vmlinux 的 do_notify/schedule/__schedule 帧总和 <0x1f0；
   - carrier mcast 链 frames 0x60/0x40/0x30/0x1b0 与 copy sp+0x38 → P-0x248
     +0x58=waiter；`GL_WAITER_OFF=0x58`。
   输出 PASS 并入 EVIDENCE/QEMU gate summary。
2. `scripts/verify-offsets.py` 全过（本次不改 task/mm offsets；如需可加静态检查
   `GL_DEVICE_BUILD && GL_PREWALK_DELAY_MS` 编译失败测试）。

### 4.2 设备只读/权限预检（真机前，不 walk）
- 新增 `work/tmp/waiterprecheck.c`（静态 aarch64；不改设备系统；执行于
  `/data/local/tmp`，记录 sha）：
  - 读 `RLIMIT_NICE`（cur/max）并验证 cur>=40；
  - 创建 sibling 线程：阻塞全部信号、`usleep(2s)` 进入睡眠；main 读
    `/proc/self/task/<tid>/status` 验证 `State:S`、ctxt 计数器、`SigPnd/ShdPnd=0`；
  - 读 `sched_getaffinity(0)`/`sched_getcpu`，尝试把 sibling pin 到另一个 allowed
    CPU 并读回；
  - `setpriority(PRIO_PROCESS,tid,-20)==0`，`sched_getattr` 验证 nice=-20/policy
    OTHER；`sched_setattr` 切换 OTHER↔BATCH 且 nice=-20 保持，验证返回0、policy
    变更、nice 不变；再切回；
  - `sched_setaffinity` 恢复/`setpriority0`；join；
  - 输出一行 `WAITERPRECHECK ok=1 rlimit_nice=40 main_cpu=.. waiter_cpu=.. ...`
    及失败原因。
- RUNBOOK-R8 步骤：push `waiterprecheck` → 运行写
  `/data/local/tmp/waiterprecheck-r8.log` → `r6-device-precheck.py` 新增解析+sha
  硬门（并解析 `Cpus_allowed_list` 至少>=3 CPUs）。
- `scripts/r6-device-precheck.py` 更新 EXPECTED_GL_SHA 为新 device build sha，
  并保留 r6fill/streamtest/RLIMIT 等门。

### 4.3 QEMU 回归
- 构建新 `ghostlock-scap-null`（R8 源码、无 prewalk delay）及 QEMU initrd
  （`build/initramfs-v14-d200.cpio.gz` 替换 exploit 或新建）：
  1. 现有非-AQ/HM4 QEMU 内核默认场景：检查全部现有 R7 success 标记
     (`r6-post guard=ok`, `r6 stream mode=dgram_tpl valid=1`, `HKIP-PID0-VERIFY PASS`,
     `write2/3 rc=0/0`, `B_PROOF_MARKER ...`, 0 panic) + 新 `waiter-armed ... guard=ok`/
     `waiter_guard=...guard=ok`；
  2. **HM4 QEMU 内核**（已构建 `build/kout-arm64-aqhm4`，pahole 验证 task offsets
     与 Image-hma 完全一致：usage0x28,vip0x6c,cpu0x11c,on_rq0x13c,prio0x140,
     normal_prio0x148,sched_class0x150,dl0x478,pid0x5f8,real_cred0x7a8,pi_lock0x87c,
     pi_waiters0x888,pi_top_task0x898,pi_blocked_on0x8a0; mm total_vm0xC8,owner0x328）
     跑同一 R8 源码（按 HM4 System.map 链接常量）至少 basic SUCCESS + 0 panic；
  3. `glstress=1`（延迟避开 Ksnitch 计时）/`glnoise=1` 背景压力至少一次成功/0 panic；
  4. **QEMU-only forced-negative (`GL_TEST_PREEMPT_WAITER`)**：在 baseline 后
     waiter_cpu 上创建一个 nice -20 自旋竞争线程，迫使 W 在 carrier 后被切换；
     预期 `waiter-guard FAIL ... guard=fail`、无 `sched_setattr`/无 walk、0 panic；
     验证 guard 检测路径与 abort 清理；
  5. **QEMU-only policy 3→0 分支**：waiterprecheck/专用 QEMU target 验证
     SCHED_BATCH→SCHED_OTHER 且 nice 保持的 setattr 返回0、不触发 walk/不改变 prio。
- 说明：QEMU gcc 帧浅，无法复现设备 clobber；用于验证流程、权限、guard/abort、
  policy 切换、日志/initrd，不替代 §4.1 静态几何。

### 4.4 真机执行与收尾
- RUNBOOK-R8：预检 PASS（含新 gl sha/waiterprecheck/streamtest/memhold/r6fill）
  → 真机单次启动；运行期间不轮询设备；host capture 读日志。
- 成功判据沿用 R7 并加 `waiter-armed ... guard=ok` / `waiter_guard=...guard=ok`
  且无 `guard=fail`；成功即停不 kill B/父/不 reboot/不清 boot-once/不重跑同 boot。
- 任何 panic/重启立即停止，记录 boot_id/uptime/boot reason/resettype/主机日志哈希/
  设备日志 pull/残留；不自动重试。ABORT/fail-closed 也记录原因再分析。
- 记录新 device/QEMU binary/initrd sha、rollback 到旧 R7 sha（`488646c9…`）、
  commit checkpoint、EVIDENCE/CURRENT-STATE/QEMU gate summary 更新。

## 5. 送审重点（rev2 闭合首轮 A/B REJECT）
- 首轮 A/B blockers 对照：
  1. 根因表述非排他/捕获残余保留 → §1.1/§1.4。
  2. 精确帧重叠（含 rb/canary/locals 及信号/FIQ/EL1 IRQ 路径）→ §1.2。
  3. nv 门非证明、prev==next/无计数路径/后检查窗口 → §3 R8-R1。
  4. 信号阻塞+检查 pending → §2.3/§2.2。
  5. nice/policy readback：sched_getattr 在 setattr 前校验 nice=-20/policy合法/
     target!=old；处理 RESET_ON_FORK → §2.3 step10。
  6. 每-slot 状态/abort/无共享 cross-call race/slot 不复用 → §2.1。
  7. cpuset 校验/显式 pin main/O/3-CPU 下限/dynamic CPU 选择 → §2.2。
  8. park old W 的 resched 解释 + §2.5 invariant + pair 审计 + slot 上限。
  9. carrier-only 行为、post-carrier 无 printf、预开 status fd → §2.3/§2.6。
  10. 静态 Image-hma 自动检查、sibling-thread precheck、QEMU forced-negative/3→0、
      compile error guard、RUNBOOK/hash/rollback/panic 纪律 → §4。
  11. 新残余 R8-R1..R7 → §3。
