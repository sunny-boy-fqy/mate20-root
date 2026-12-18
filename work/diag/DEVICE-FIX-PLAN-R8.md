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
  volatile int ready, o_started, carrier_done, abort, setup_err, cmp_done;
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

---

## 6. rev3 修订（闭合 C/D 两名复核审查员 REJECT；本节优先于上文）

### 6.1 阻塞项 1：cpuset 允许 mask 缓存（C/D P0）
- 问题：`ghostlock.c:6286-6298`（以及早前 free-phase）在 GhostLock stage 前把 main
  pin 到 CPU2，之后 gl_write_common 内 `sched_getaffinity(0)` 只看到 `{2}`；按 §2.2
  要求 >=3 CPU 会每次 fail-closed。并且首次 gl_write 自身把 main pin 单核后，第二次
  调用也无法从当前 mask 选 CPU。
- 修订：
  - 在 `exploit/src/glstage.c/.h` 新增：
    `void gl_set_host_cpus(const cpu_set_t *mask);`（内部保存 `static cpu_set_t
    g_host_cpus; static int g_host_cpus_ok;`）。
  - 在 `ghostlock.c main()` **最开头**（解析参数后、任何 `sched_setaffinity`/fork/
    carrier-only 之前）调用：
    `cpu_set_t orig; sched_getaffinity(0,&orig); gl_set_host_cpus(&orig);`
    （失败则打印并保持 invalid，后续 gl_write fail-closed）。
  - `gl_write_common` 每次使用缓存的 `g_host_cpus` 选择 waiter_cpu/park_cpu，并校验
    `CPU_ISSET(main_cpu,&g_host_cpus)`；**不再**用 `sched_getaffinity(0)` 作为选择
    依据。main 运行期 pin 到 `{main_cpu}`（读回校验）与选择 mask 分离。
  - W 出生在 main_cpu；`sched_setaffinity(W,{waiter_cpu})` 由内核按 cgroup cpuset
    校验（`sched_setaffinity` core.c:5714-5820 `cpuset_cpus_allowed(p)`，不要求
    subset of W 旧 mask），随后 `sched_getaffinity(W)` 必须恰为该 CPU；失败
    fail-closed。precheck helper 必须在实际设备调用路径（main pin CPU2 后）验证
    `sched_setaffinity` 能把 sibling 移到 waiter_cpu（若 cpuset 不允许则 R8 不能跑）。
  - 预检解析 `/proc/self/status Cpus_allowed_list` 至少 3 个 CPU，并在 R8 RUNBOOK
    中记录原始 mask；并保留 R6 capture/free CPU2 locality（main runtime 仍 pin CPU2）。

### 6.2 阻塞项 2：gl_waiter 必须保留初始 `FUTEX_LOCK_PI(inner)`（C P0）
- §2.1 的 gl_waiter 顺序补全（在现有 `gl_waiter` 基础上只做 slot/abort/信号改动）：
  1. `k=slot; prctl name; slot->w_tid=tid;`
  2. `sigfillset(&all); if (pthread_sigmask(SIG_BLOCK,&all,NULL)!=0) { slot->setup_err=...; slot->ready=1; spin; }`
  3. `g_inner[k]=0; long r=fx(&g_inner[k],FUTEX_LOCK_PI,0,NULL,NULL,0);`（必须保留，
     令 W 先持有 inner，形成 W→target→O→inner→W 死锁环；失败写 setup_err）
  4. （可选保留 `W LOCK_PI(inner)` 早期日志——发生在 ready/等待之前，安全）
  5. release `slot->ready=1`; 等 `while(!slot->o_started && !slot->abort)`；abort→自旋
     不 carrier；
  6. `fx(&g_park[k],FUTEX_WAIT_REQUEUE_PI,...)`；**不要**在返回后打印
     `W WAIT_REQUEUE_PI`（移除/移到 abort 后的 fail 路径）；立即检查 `slot->abort`，
     若置位设 `carrier_rc=-2/carrier_errno=ECANCELED/carrier_done=1` 自旋；否则
     `gl_carrier_send(slot->carrier, GL_CARRIER_LEN)`，写 rc/err，release done，
     自旋。
- owner gl_owner 保留 `LOCK_PI(target)`→`slot->o_started=1`→usleep30ms→
  `LOCK_PI(inner)` 阻塞；在 target lock 后若 `slot->abort` 可跳过后续 syscall 自旋。

### 6.3 阻塞项 3：§2.5 invariant 更正 + PAIR-REUSE 真正 fail-closed（C/D P0）
- 事实更正：compact template 只有 `i==GL_CAPTURE_PAIR(10)` 的 lock owner=S
  （`glstage.c:882-889`）；pair 0/6/1/3/4/9 owner=0。
  - probe(pair10, owner=S)：走 chain[10]/[11]→`rt_mutex_dequeue_pi(S,W0_10)`/
    `rt_mutex_enqueue_pi(S,stack_waiter)`/`rt_mutex_adjust_prio(S)`；S->pi_waiters 与
    L10->waiters 会留下指向 probe W stack 的旧 waiter 指针；之后 pair10 永不再用。
  - 其余 pair (owner=0)：chain 在 [9] `if (!rt_mutex_owner(lock))` 处结束；由于
    `prerequeue_top_waiter(W0) != rt_mutex_top_waiter(lock)(stack waiter)`，会调用
    `wake_up_process(top_waiter->task=S)`；S->state=0（TASK_RUNNING）不是
    TASK_NORMAL 状态，`try_to_wake_up` 在 `if (!(p->state & state)) return 0;`
    提前返回，不进入调度/不读取 S 其它调度字段。随后 return0；这些 walk 不触碰
    S->pi_waiters，也不在 S/其它 pair 中留下新指针（只在各自 pair lock tree 留旧
    stack waiter，pair 不复用故不再被访问）。
  - 因此 §2.5 的旧 waiter 安全论证应改为“旧 waiter 指针永不再被 dereference”，
    不是“next walk 会重建 pi_waiters”；补充源码引用与 QEMU 7-walk 日志验证。
- PAIR-REUSE fail-closed 实现：
  - `s1_pair(idx)`：若 idx 越界或 `g_pair_used[idx]` 已置：打印
    `PAIR-REUSE ...`，置 `g_pair_reuse=1`，返回0（不修改 pair）。
  - `gl_write_common` **在任何 slot/线程/carrier/触发之前**：
    ```c
    if (!g_carrier_only && (fake_lock == 0 || fake_task == 0)) {
      printf("[gl] ABORT-PAIR-REUSE: refusing gl_write (fake_lock=%#llx fake_task=%#llx)\n",...);
      fflush(stdout); return -1;
    }
    ```
    （carrier-only 传0/0仍允许，因它在 g_carrier_only 分支返回1，不 sched_setattr）。
  - `gl_park_safe`：若 `g_pair_reuse` 或拿不到 cleanup pair（返回0）则跳过清理
    gl_write，直接打印 CLEANUP rc=-1 并 park；不得把 fake_lock=0 传入 walk。
  - 静态/编译断言：`_Static_assert(GL_CAPTURE_PAIR == 10, ...)`，并在
    `r6_compact_tpl_init`/`gl_build_obj_template` 中保持仅 i==GL_CAPTURE_PAIR 时
    owner=S；EVIDENCE 记录静态/日志 pair 审计（probe10, write1 0, oracle6, zero8 1,
    write2 3, write34, cleanup9），任何 PAIR-REUSE 立即 abort 不 walk。

### 6.4 post-carrier 顺序、W 日志、cleanup tid0（D/C 必改）
- §2.3 step10 重排为（carrier done 后、无任何 printf）：
  1. `sched_getattr(w_tid,&attr2,sizeof,0)` 校验 nice=-20、policy∈{0,3}、flags允许
     RESET_ON_FORK；算 target_policy (0↔3) 并断言 target!=old；构造 attr；
  2. carrier_ok 纯内存检查（mcast -1/EADDRNOTAVAIL；erec 0）；失败→fail-closed；
  3. **最后一次** syscall：在预开 status fd 上 lseek0+read（或 pread，先由 precheck
     验证支持）解析 State/vol1/nv1；与 baseline 比较 `State==R && vol1==vol0 &&
     nv1==nv0`；通过后**立即**执行 `syscall(SYS_sched_setattr,w_tid,&attr,0)`；
     不满足→打印 guard=fail 并 abort（不 walk）。
  - 明确残余窗口仅剩 `pread(status)→sched_setattr` 的 µs 级间隔（R8-R1）。
  - `gl_waiter` 的 `printf("W WAIT_REQUEUE_PI...")` **移除**（不只在 fail path；正常
    路径不得在 futex 返回后、carrier 前打印/做额外 syscall）；`W LOCK_PI(inner)` 在
    ready 前可保留。
- `park_waiter` tid0 防护：slot 记录 `created` 与 `w_tid_valid`（W 在 ready 前写
  w_tid，但 main 必须校验 `slot->w_tid>0 && slot->created`）；任何 cleanup 中若
  `!created || w_tid<=0` 直接跳过 `setpriority/sched_setaffinity`，**绝不使用 tid 0**
  （tid0 指向 main 自己，会把 main 挪到 park_cpu）。若线程已 pthread_create 但未发布
  tid，只置 slot->abort=1，不调用以0为 pid 的 syscall。
- `pthread_sigmask()` 返回错误号不是 errno：写 `slot->setup_err = rc`（失败时不设
  ready? 需设 ready=1 且 setup_err!=0 让 main 立即 abort；线程自旋）。
- SigPnd/ShdPnd 检查：进程定向信号（如其他子进程 SIGCHLD）可能使 ShdPnd 非0，
  R8 以 fail-closed abort 处理（不 panic）；真正保证是 W 自己 `pthread_sigmask`
  阻塞全部可阻塞信号；R8-R1 注明 SIGKILL/SIGSTOP 不可阻塞。

### 6.5 证据/文字修正（C/D 必改）
- §1.2 精确偏移修正：
  - `__schedule` sp=P-0x230：
    - `str x24,[sp,#64]` @`0xa32d2f0` → P-0x1f0 = waiter+0x0
    - `str w0,[sp,#76]` @`0xa32d1e0` → P-0x1ec? 注：76=0x4c，P-0x230+0x4c=P-0x1e4 =
      waiter+**0xc**（不是 +0x4；原计划算术错误，tool 检查必须按此）
    - `str w8,[sp,#80]` @`0xa32d2d0`（已由 Image-hma 反汇编确认）→ P-0x1e0 = waiter+0x10
    - `stp x28,x27,[sp,#112]` → P-0x1c0/+0x1b8 = waiter+0x30/+0x38
    - canary `[x29,#-88]` → P-0x1c8 = waiter+0x28
    - 其余 `[sp,#128..160]` 覆盖 +0x40..+0x58
  - waiter copy call：`add x2,sp,#0xd0` @`0x82ac204`，`bl rt_mutex_wait_proxy_lock`
    @`0x82ac210`（原计划写在同一地址需更正）。
  - `fiq_dump.cfi` 自身 0x80 帧从 entry 不到 P-0x1f0；其覆盖 waiter 是经由
    callees（show_regs/printk/dump_stack/rdr 等）在 task stack 上继续下探，故只可
    作为残余说明，不写成 0x80 直接命中。
  - 明确 EL0 IRQ 正常 handler 经 `irq_stack_entry`（entry.S:448-514；Image
    `irq_stack_entry` 地址）切换到 per-CPU IRQ stack，不写 task stack；只有
    `ret_to_user`/`work_pending`→`do_notify_resume`（schedule/get_signal）以及 EL1
    IRQ 在 carrier 内核帧中的 pt_regs 保存会写 task stack 下方。
- §2.4 RLIMIT_NICE：记录 `work/tmp/r7-precheck-final.out` 已测
  `Max nice priority 40 40`；设备 uid2000 不能提高 limit，因此预检 helper 必须
  在设备报告 cur>=40 且能对 sibling `setpriority(-20)==0`；不满足则 R8 不得运行
  （无低于 -20 的 fallback；安全 fail-closed）。
- R8-R1 增加：不可阻塞的 SIGKILL/SIGSTOP；baseline State:S 与 nvcsw 统计的竞态
  （可能 false-positive fail-closed）；并明确 R8-R1 是新增 device-panic 类残余，
  按用户 2026-12-18 指示“不要再因为这种问题询问我了。只要真机还连接着，你直接跑就是了”
  在 RUNBOOK-R8/EVIDENCE 记录为已接受，不再单独 AskUserQuestion。

### 6.6 验证矩阵补充（C/D 必改）
- 静态 checker 增加：
  - `do_notify_resume` `get_signal.cfi` call（`bl` @`0x815bad0`，0x815bacc 是其前
    `add x0,sp,#0x40`）与 get_signal 帧
    `0x150`、起始 sp=P-0x160 → 覆盖 waiter；`fiq_dump` 路径说明；
  - carrier frames/offsets（含 `bl` 地址修正）；
  - Image-hma `__sched_setscheduler` / `check_class_changed` / `rt_mutex_adjust_pi`
    分支静态核对：确认 OTHER↔BATCH same nice 走 `change:`/`pi` 调用，不走
    `prio_changed_fair`；并断言 `scripts` 记录 `SCHED_FEAT(HRTICK,false)` 默认
    （features.h:40）与 `hrtick_enabled` 要求 `sched_feat(HRTICK)`（sched.h:2005-2011）；
  - template owner 审计：仅 pair10 owner=S；pair list 7 unique。
- `waiterprecheck` 增加：
  - 仍在 main 先 pin CPU2 的实际路径下，用缓存 mask 验证 sibling 可 setaffinity
    waiter_cpu 并读回；
  - 增加 **running spinner sibling**（另一个 allowed CPU 上自旋）由 parent 调
    `sched_getattr/sched_setattr` 做 OTHER↔BATCH（same nice0）远程切换验证返回0、
    policy 变更、不 panic（不触发 walk；sibling pi_blocked_on=NULL），验证运行路径
    rq/remote 行为；连接/终止；
  - sleeping sibling 仍验证 nice -20 / 0↔3 / 3→0 与 status/信号/ctxt；
  - 先验证 status fd 的 lseek+read/pread 支持。
- QEMU forced-negative 改为**确定性 RT 抢占**或明确允许 timeout path：
  - 推荐：QEMU-only `GL_TEST_RT_PREEMPT`（qemu-init 运行 gl 时 root 阶段可把
    RLIMIT_RTPRIO 设1；仅 `#ifndef GL_DEVICE_BUILD`；gl 启动早期 root 设
    RLIMIT_RTPRIO=1 并保留到 uid2000，或 test helper 线程在 setuid 前创建保留
    CAP_SYS_NICE）。preemptor 线程平时阻塞在用户 futex；main 在 carrier done 后
    立即 `sched_setscheduler(preemptor,SCHED_FIFO,1)` 并 futex wake；preemptor 在
    waiter_cpu RT 运行抢占 W→CS 写 __schedule 帧（QEMU gcc 帧浅不真覆盖，但真实
    发生 context switch，nivcsw/nvcsw 变化）；preemptor 置 user flag 后挂起/退出；
    main 读 status 见 nv/vol 变化→打印 `waiter-guard FAIL`、不调用 sched_setattr、
    0 panic；再 abort/park/停止 preemptor。验证 guard 检测/abort/清理。
  - 若 RT 权限在 QEMU 不可用则记录并允许 timeout fail-closed 路径作为次选，不得
    把“两个 nice-20 CFS spinner”当确定性门。
  - 增加 **pre-carrier abort test**（QEMU-only hook：在 W 已 sleeping / baseline 前
    置 slot->abort=1，验证 W futex timeout 后不执行 carrier、无 walk、cleanup 正确、
    0 panic）。
- 真机前 `r6-device-precheck.py` 解析 waiterprecheck 新字段并硬门；RUNBOOK-R8
  明确所有新残余/停止规则/rollback sha。

---

## 7. rev4 修订（闭合 rev3 审查 E 的 2 个 REJECT 阻塞项 + F 非阻塞修正；本节优先于 §6）

### 7.1 阻塞项 E1：PAIR-REUSE 全局真正 fail-closed（§6.3 修订）
- 问题：rev3 的 `gl_write_common` 早退只检查 `fake_lock==0 || fake_task==0`，
  未检查 `g_pair_reuse`。若一次 `s1_pair()` 复用（置标志、返回0）后，同一链中
  后续使用**新** pair 的 `gl_write`（例如 `ghostlock.c:9055-9057` 的 write2 失败后
  write3）仍会 walk，违背“任何 PAIR-REUSE 立即 abort 不 walk”。
- 修订（跨模块全局 fail-closed 标志）：
  - `exploit/src/glstage.c` 新增全局标志与接口（并在 `include/glstage.h` 声明）：
    ```c
    static int g_pair_reuse_flag;
    void gl_note_pair_reuse(void) { g_pair_reuse_flag = 1; }
    int  gl_pair_reused(void)     { return g_pair_reuse_flag; }
    ```
  - `ghostlock.c::s1_pair(idx)`：`idx` 越界或 `g_pair_used[idx]` 已置时，置
    `g_pair_reuse = 1; gl_note_pair_reuse();`，打印
    `[gl] PAIR-REUSE: ... (FAIL-CLOSED: no further walk)`，`fflush(stdout)`，返回0；
    不再修改 pair。
  - `gl_write_common` **最开头**（在 `gl_carrier_prepare()`/slot 分配/任何线程或
    carrier/触发之前）：
    ```c
    if (!g_carrier_only &&
        (gl_pair_reused() || fake_lock == 0 || fake_task == 0)) {
        printf("[gl] ABORT-PAIR-REUSE: refusing gl_write "
               "(pair_reused=%d fake_lock=%#llx fake_task=%#llx)\n",
               gl_pair_reused(), ...);
        fflush(stdout);
        return -1;
    }
    ```
    `gl_write_zero8` 经 `gl_write_common` 同样被拦；`g_carrier_only` 传 0/0 仍允许
    且不 walk（`gl_carrier_only` 分支在 sched_setattr 前返回1）。
  - `gl_park_safe`：
    ```c
    uint64_t cl = (!gl_pair_reused() && !g_pair_reuse)
                    ? s1_pair(GL_PAIR_CLEANUP) : 0;
    if (cl)
        rb = gl_write(cl, g_gl_page.task, g_gl_random_table + GL_BOOTID_SLOT,
                      scrub, hwfd, 1);
    ```
    若 `gl_pair_reused()` 或拿不到 cleanup pair（返回0，包括本次 `s1_pair` 检测
    到复用）则跳过清理 gl_write，直接打印 `CLEANUP rc=-1` 并 park；绝不把
    fake_lock=0 或复用标志传入 walk。
  - 所有直接 `s1_pair()` 调用点（含 `s2_verify_and_arm` 的 `PAIR_BYTEZERO`、
    `GL_PAIR_ORACLE`/`GL_PAIR_HKIP_UID` 成对分配）在拿到0时立即打印并
    `gl_park_safe`/返回失败，不继续后续 gl_write；即便某处漏检，`gl_write_common`
    的全局 `gl_pair_reused()` 检查也保证该次及之后所有非 carrier-only walk 全部
    拒绝。正常成功链 7 对互异，不受影响。

### 7.2 阻塞项 E2：pre-CMP abort 显式检查 + 真正 futex timeout 测试 + 测试钩子隔离
- 问题：rev3 §6.6 的 pre-carrier abort hook 在 W sleeping/baseline 后置
  `slot->abort=1`，但 §2.3 step8 只检查 `carrier_done==0` 就仍执行
  `FUTEX_CMP_REQUEUE_PI`；W 被 requeue 唤醒后看 abort，并未走到 futex timeout，
  且 main 对已 abort 的 slot 仍做了一次 PI requeue。
- 修订（正常流程 + 测试流程统一）：
  - 在 `gl_write_common` 中，baseline 校验（State:S、SigPnd/ShdPnd=0、nv/vol 基线、
    nice=-20/getattr 合法）之后、打印 `waiter-armed` 与执行
    `FUTEX_CMP_REQUEUE_PI` 之前，**显式检查**：
    ```c
    if (__atomic_load_n(&slot->abort, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&slot->carrier_done, __ATOMIC_ACQUIRE)) {
        /* pre-CMP abort：绝不执行 CMP_REQUEUE_PI，也绝不进 walk */
        rc = gl_pre_cmp_abort(slot, ...);
        goto fail_cleanup;
    }
    ```
    `gl_pre_cmp_abort()` 行为：
    1. 打印 `[gl] PRE-CARRIER-ABORT: skipping CMP_REQUEUE_PI (abort=%d
       carrier_done=%d)` 并 flush（此时无 CMP、无 walk、W 栈安全；正常路径不打印）。
    2. 若 W 已进入 futex（baseline State:S 后置位 abort 的场景），等待 W 从
       `FUTEX_WAIT_REQUEUE_PI` 超时返回（`GL_FUTEX_TIMEOUT_MS=400`）：在 main 上
       轮询 `slot->carrier_done`（最多 1s，`usleep(1000)`/`clock_gettime`；main 在
       CPU2、W 在 waiter_cpu，互不抢占），要求 W 返回后看到 abort，设置
       `slot->carrier_rc=-2; slot->carrier_errno=ECANCELED;
       slot->carrier_done=1;` 并自旋，**不调用 gl_carrier_send()**。
       验证 `carrier_done==1 && carrier_rc==-2 && carrier_errno==ECANCELED`，打印
       `[gl] PRE-CARRIER-ABORT timeout-ok carrier_rc=-2 errno=ECANCELED`；若
       `carrier_done==1 && carrier_rc==-3`（提前 timeout）打印
       `[gl] PRE-CARRIER-ABORT early-timeout rc=-3`；若超时/不匹配打印 FAIL（仍绝
       不 walk）。
    3. cleanup：`park_waiter`（若 `created && w_tid>0`：仅当 aborted 时
       `setpriority(w_tid,0)`（若已设-20）、`sched_setaffinity(w_tid,{park_cpu})`；
       W 已自旋/正在超时返回均在 future 前无 walk），打印
       `[gl] PRE-CARRIER-ABORT cleanup=ok`；返回 -1 给调用者，**不调用**
       `sched_setattr`，不执行 CMP。
    - 若 `slot->abort` 是在 W 尚未进入 futex 前（ready 等待期）置位的，W 按 §6.2
      自旋不调用 futex；`gl_pre_cmp_abort` 的等待上限 1s 后打印
      `timeout-skip`/FAIL 日志并 cleanup（不会 walk）。
  - W 的返回语义（重要，按既有日志修正 + E 复核要求加入 CMP 握手）：本 exploit
    的正常成功路径正是 CMP_REQUEUE_PI 返回 `-1/EDEADLK` 后 W 在 400ms timeout
    醒来、`FUTEX_WAIT_REQUEUE_PI` syscall 返回 `-1/ETIMEDOUT`（历史日志均为
    `W WAIT_REQUEUE_PI=-1 e=110`，356/356；无一条为0），此时 W 持有 stale waiter，
    carrier 是必需的。因此在 per-slot struct 增加 `volatile int cmp_done;`：
    - main 的 `FUTEX_CMP_REQUEUE_PI` 返回并确认 `r==-1 && errno==EDEADLK` 后，
      **立即** release store `slot->cmp_done=1`，然后再进入 carrier busy-wait；
      若 CMP 返回非预期结果，main 立即置 `slot->abort=1` 并走 fail-closed cleanup
      （绝不 `sched_setattr`）。
    - W 在 `FUTEX_WAIT_REQUEUE_PI` 返回后**立即**检查（不打印、不额外 syscall）：
      1. `slot->abort` 置位 → 写 `carrier_rc=-2; carrier_errno=ECANCELED;
         carrier_done=1` 后自旋，绝不 carrier（pre-CMP abort/失败用）。
      2. 否则若 `slot->cmp_done==0`（W 在 main 完成 CMP 握手前就已超时，说明
         requeue 未发生、无 stale waiter）→ 写 `carrier_rc=-3;
         carrier_errno=ETIMEDOUT`（或保存的 errno）、`carrier_done=1` 后自旋，
         绝不 carrier（fail-closed；main 的 carrier_ok 会拒绝）。
      3. 否则（`cmp_done==1` 且 `abort==0`）→ **无论 futex 返回 -1/ETIMEDOUT
         还是 0，都立即 `gl_carrier_send(slot->carrier, GL_CARRIER_LEN)`**，写
         rc/errno，release `carrier_done=1` 后自旋。不得因返回非0跳过 carrier。
    - 因此 main 尚未 CMP 时 W 不可能 carrier；提前 timeout 也只会产生
      `carrier_rc=-3`，main 的 pre-CMP 检查看到 `carrier_done!=0` 就不执行 CMP、
      按 `carrier-already-done rc=-3` 分支 cleanup（无 stale waiter，walk 不发生）。
    - 极小竞态：main 的 CMP syscall 已返回 EDEADLK 但在 store `cmp_done=1` 前被
      抢占 >400ms，W timeout 会走 rc=-3 → main carrier_ok 失败 fail-closed，
      不 walk（记入 R8-R5）。
  - 测试钩子（全部 QEMU-only，编译期硬隔离）：
    - 所有 `GL_TEST_*` 代码块必须包在
      `#if defined(GL_TEST_X) && !defined(GL_DEVICE_BUILD)` ... `#endif`，并在
      `glstage.c`/`ghostlock.c` 顶部加：
      ```c
      #if defined(GL_DEVICE_BUILD) && \
          (defined(GL_TEST_PRE_CARRIER_ABORT) || defined(GL_TEST_RT_PREEMPT))
      #error "GL_TEST_* hooks are forbidden in device builds"
      #endif
      ```
    - QEMU 专用目标 `ghostlock-scap-null-abort`（定义
      `-DGL_TEST_PRE_CARRIER_ABORT=1`，绝不用于 device）：在 baseline State:S 校验
      通过后、`slot->abort` 检查之前，测试钩子置 `slot->abort=1` 并打印
      `[gl] TEST_PRE_CARRIER_ABORT: abort set while W sleeping (before CMP)`；
      随后走 `gl_pre_cmp_abort` 的**真实 futex 400ms timeout 路径**（不执行 CMP），
      验证 `timeout-ok`、`cleanup=ok`、无 carrier 调用行、无 `sched_setattr` 行、
      无 walk/panic。ghostlock.c 在该宏下于首次 probe `wok!=0` 后打印
      `[gl] PRE-CARRIER-ABORT TEST DONE` 并 `_exit(0)`（测试专用，跳过
      gl_park_safe 的 cleanup walk；qemu-init 见 exit 0 后 poweroff）。
    - 静态检查：设备构建完成后检查 `ghostlock-dev-unix-null` 的字符串/符号无
      `GL_TEST_`、`TEST_PRE_CARRIER_ABORT`、`TEST_RT_PREEMPT`、`PRE-CARRIER-ABORT
      TEST`、`RT-PREEMPT` 任一标记；源码中 `GL_TEST_` 定义处与上述 `#error` 由
      checker 断言。任何 `GL_TEST_*` 不得被 device Makefile 目标定义。

### 7.3 RT 抢占测试与额外硬化（F 修正 + E2 相关）
- `GL_TEST_RT_PREEMPT`（QEMU-only，同样受 §7.2 编译隔离与静态检查约束）：
  - ghostlock `main` 在 `setresuid(2000)` **之前**的 root 段设
    `RLIMIT_RTPRIO={1,1}` 并打印 `[gl] RTPRIO cur=1 max=1`（QEMU 用）。
  - gl_write_common 在 W 已 pin 到 waiter_cpu、进入 futex 前创建 preemptor 线程：
    先 `sched_setaffinity(preemptor, {waiter_cpu})` 读回校验（**必须显式 pin 到
    waiter_cpu**），线程阻塞在用户态 futex 上；main 完成 baseline/carrier 流程。
  - carrier_done 后、任何 guard 检查/`sched_getattr` 前：main 对 preemptor
    `sched_setscheduler(tid,SCHED_FIFO,{prio=1})`（若返回 EPERM/EINVAL，
    打印 `[gl] RT-PREEMPT unavailable errno=... (fallback fail-closed timeout
    path)` 并直接 abort 不 walk；不得把两个 CFS spinner 当确定性门），随后
    `futex_wake(&preempt_futex,1)`。preemptor 在 waiter_cpu 以 FIFO1 抢占 W，
    真实发生 prev=W→next=preemptor 的 __schedule（W 的 `nivcsw`/nonvoluntary
    增加，E 指出不是 `nvcsw`），置
    `preempt_ran=1` 后退出/阻塞。
  - main 等待 `preempt_ran==1` 后做 status pread：预期
    `nv1 != nv0`（或 vol 变化）→ 打印
    `[gl] waiter-guard FAIL reason=nv ... guard=fail`，不调用 `sched_setattr`，
    cleanup/park，0 panic。ghostlock test 宏在首次 probe `wok!=0` 后打印
    `[gl] RT-PREEMPT TEST DONE` 并 `_exit(0)`（同上，无 cleanup walk）。
  - QEMU 专用目标 `ghostlock-scap-null-rtpreempt`（`-DGL_TEST_RT_PREEMPT=1`），
    日志断言：`RTPRIO cur=1 max=1`、`waiter-armed ... guard=ok`、
    `waiter-guard FAIL ... guard=fail`、`RT-PREEMPT TEST DONE`、无
    `sched_setattr(` 行、无 `[gl] carrier landed ... walk completed`、无
    `Kernel panic`/`BUG:`，且未出现 HKIP/MARK/write2。
- 额外硬化（F 非阻塞建议，纳入实现）：carrier 后 status pread 的 guard 同时要求
  `State==R && SigPnd==0 && ShdPnd==0 && nv1==nv0 && vol1==vol0`；任何不满足
  打印 `guard=fail` 并 fail-closed abort（不 walk）。R8-R1/R8-R5 仍声明
  SIGKILL/SIGSTOP 不可阻塞与进程定向信号/统计竞态可能造成 false-positive abort。
- 证据文字补注：owner=0 walk 的 `wake_up_process(S)` 会锁/解锁 `S->pi_lock`
  (S+0x87c，模板中为0)，随后在 `state==0` 早退，不读写其它调度字段；写回/释放
  pi_lock 是唯一触碰，且 S 是页内假 task，不会 deref 旧 waiter。
- 修正 §6.5/§6.6 地址（已在正文更新）：`str w8,[sp,#80]` 实际
  `@0xa32d2d0`；`do_notify_resume` 的 `bl get_signal.cfi` 实际 `@0x815bad0`
  （0x815bacc 为其前 `add x0,sp,#0x40`）。静态 checker 与 EVIDENCE 必须按实际
  地址断言。

### 7.4 验证矩阵增补（rev4）
- `scripts/check-device-waiter-geometry.py` 增加：
  - Image-hma `__schedule` 实际 store 地址 `0xa32d2d0` 断言；
  - `do_notify_resume` `bl get_signal.cfi @0x815bad0` + `get_signal` frame 0x150；
  - `GL_TEST_*` 编译隔离源码断言 + device 二进制无 test-hook 字符串断言；
  - pair owner 审计与 7 对唯一性（已有）。
- `scripts/r6-device-precheck.py` 保留并新增：
  - `waiterprecheck` 输出解析：`WAITERPRECHECK ok=1`、RLIMIT_NICE cur/max>=40、
    `Cpus_allowed_list` 至少3个在线 CPU、sleeping sibling State:S/SigPnd=0/
    ShdPnd=0/vol/nv、pin waiter_cpu 读回、setpriority -20、getattr OTHER→BATCH→
    OTHER nice保持、running spinner sibling 远程 OTHER↔BATCH 返回0/policy改变/
    不 panic、恢复/join 结果；任一失败硬门拒绝真机 R8。
- QEMU 回归（§4.3 增补）：
  1. 默认 `ghostlock-scap-null`（无 delay）非-AQ 与 HM4 内核、glstress/glnoise；
  2. `ghostlock-scap-null-abort`：`PRE-CARRIER-ABORT timeout-ok ...`、
     `cleanup=ok`、`PRE-CARRIER-ABORT TEST DONE`、无 `sched_setattr`/carrier/
     `Kernel panic`；
  3. `ghostlock-scap-null-rtpreempt`：`waiter-guard FAIL ... guard=fail`、
     `RT-PREEMPT TEST DONE`、无 `sched_setattr`/walk/panic（若 QEMU 权限不可用，
     日志必须明确 `RT-PREEMPT unavailable` 且走 fail-closed abort 无 walk，并在
     EVIDENCE 记录次选）；
  4. 专用 policy 3→0 检查（waiterprecheck/QEMU）通过。
- 真机纪律、成功判据、rollback 旧 sha `488646c9…` 不变；R8 device 二进制须先
  完成静态 checker + verify-offsets + QEMU 全矩阵并通过，再按 RUNBOOK-R8 单次运行。

---

## 8. rev5 增补（设备只读预检发现 CONFIG_CORE_CTRL affinity 扩张；影响 §2.2/§6.1 CPU 选择）

### 8.1 发现（真机预检实测；未运行 gl/walk）
- 设备 kernel 配置 `work/dev/device-info/config.txt`：
  `CONFIG_CPU_ISOLATION_OPT=y`、`CONFIG_CORE_CTRL=y`。
- `kernel/sched/core.c:5793-5820`：`sched_setaffinity()` 在 `CONFIG_CORE_CTRL`
  下对 `set_mask` 调用 `core_ctl_spread_affinity(&set_mask)`。
- `kernel/sched/core_ctl.c:1001-1024`：若 `allowed_mask` 是 cluster_list 首 cluster
  的 `cpu_mask` 子集、首 cluster `enable && spread_affinity`、存在下一 cluster 且
  调用者无 `CAP_SYS_ADMIN`（uid2000 无），则
  `cpumask_or(allowed_mask, allowed_mask, &next_cluster->cpu_mask)`。
- Image-hma 静态证据（已加入 checker）：`sched_setaffinity.cfi` @`0x81e3188`
  在 `0x81e3600`、`0x81e3640` 两次 `bl core_ctl_spread_affinity.cfi`
  (`0x822ec08`)；`core_ctl_spread_affinity` 符号存在；checker 同时断言 config
  与 core_ctl.c 逻辑。
- 真机只读 affinity 探针（`work/tmp/affprobe`，仅对自有线程 setaffinity）：
  - 请求 `{0}..{5}` → 读回各自 exact singleton `{0}..{5}`；
  - 请求 `{6}` → 读回 `{4,5,6}`；
  - 请求 `{7}` → 读回 `{4,5,7}`。
  即首 cluster 为 `{6,7}`、下一 cluster 为 `{4,5}`；CPU 6/7 被 core_ctl 扩张。
- 因此 rev3/§6.1 原计划“按高编号顺序选 waiter=7, park=6 并读回要求 exact
  singleton”在真机会**必 fail-closed**（读回 count=3），或若忽略 readback 就会让
  W/park 实际允许 3 CPU，破坏 main/waiter/park 互斥。此前审查 E 关于 core_ctl
  不生效的判断被实测推翻；R8 必须先修正 CPU 选择再上真机。

### 8.2 修订：按实际 readback 选择 exact-singleton CPU（fail-closed + 可运行）
- `gl_select_main_cpu()`：仍校验缓存 `g_host_cpus` 至少3 CPU、`main_cpu=sched_getcpu()`
  在缓存 mask 内；main 先 pin `{main_cpu}` 并读回 exact singleton（CPU2 实测 exact；
  若失败仍 fail-closed abort）。
- 新增 `gl_affinity_exact_singleton(tid,cpu)`：对 `tid` 调
  `sched_setaffinity(tid,{cpu})` 后 `sched_getaffinity` 读回（先 `CPU_ZERO` 清空
  用户缓冲区，避免内核只复制 cpumask_size=8 字节留下尾垃圾——实测修复了
  uninitialized cpu_set_t 导致 CPU_COUNT 误判的问题），要求 `CPU_COUNT==1 &&
  CPU_ISSET(cpu)`；否则视为该 CPU 会被 core_ctl 扩张并跳过。
- 新增 `gl_pick_exact_cpus(wtid, main_cpu, &waiter_cpu, &park_cpu)`：从缓存
  `g_host_cpus`（高编号向低编号，跳过 `main_cpu`）依次在 W 上测试
  exact singleton；取前两个可 exact 的不同 CPU，再把 W 最终 pin 到
  `waiter_cpu` 并再次校验 exact；找不到两个则 fail-closed abort（不建 O、不 walk）。
  - 真机实测选择：`main_cpu=2`、`waiter_cpu=5`、`park_cpu=4`（三者实际允许 mask
    `{2}`/`{5}`/`{4}` 两两互斥）；QEMU 无 core_ctl 扩张时仍选 `7`/`6`，行为不变。
  - 所有 CPU 选择仍在任何 carrier/线程/walk 前完成；失败日志
    `ABORT-WAITER-AFFINITY` 并 park/return -1。
  - `gl_host_cpus` 的 `CPU_ZERO` 清零修复同样应用于 `ghostlock.c::main` 缓存的
    `cpu_set_t orig` 与 `glstage.c` 两次 main/W 读回缓冲。
- `park_cpu` 在 W 创建早期不可用（-1）时 `gl_park_waiter` 跳过 affinity；一旦
  `gl_pick_exact_cpus` 成功则使用选中的 exact `park_cpu`（4）。旧 W 永远 park 在
  `park_cpu=4`，新 W 在 `waiter_cpu=5`，main/O 在 `2`，互不共享 CPU；残余 R8-R4
  相应更新为“park CPU=4 自旋 nice0；与 waiter_cpu=5/main_cpu=2 实际 mask 互斥”。

### 8.3 预检 helper 更新（设备硬门）
- `work/tmp/waiterprecheck.c`：
  - main pin `{main_cpu}` 后用 raw `SYS_sched_getaffinity` 校验 exact singleton；
  - sleeping sibling 依次测试各 CPU 的 `sched_setaffinity`+raw readback，跳过
    core_ctl 扩张 CPU，选出首个 exact 作 waiter、次个 exact 作 park，再最终 pin
    waiter 并校验；输出
    `WAITERPRECHECK affinity_sel: main_cpu=2 main_mask=exact waiter_cpu=5
    park_cpu=4 waiter_mask=exact park_mask=exact`；
  - running spinner sibling 在 park_cpu 自旋，parent 验证其 raw mask 为 exact
    singleton 后才做远程 OTHER↔BATCH 切换；
  - 汇总行增加 `masks=main:exact,waiter:exact,park:exact`。
- 最新真机只读 helper 实测（2026-12-18，uid2000，未 walk）：
  `WAITERPRECHECK ok=1 rlimit_nice=40/40 cpus=8 main_cpu=2 waiter_cpu=5
  park_cpu=4 sleep_policy=0->3->0 sleep_nice=-20 running_policy=0->3->0
  status=stateS,sig0,pending0,pread,seek affinity=ok
  masks=main:exact,waiter:exact,park:exact`（sha 见 RUNBOOK/precheck）。
- `scripts/r6-device-precheck.py` 更新：硬门解析 `affinity_sel` 三项 exact、
  汇总 `masks=...exact`、summary CPUs 必须与 `affinity_sel` 一致；保留 sleep/running/
  sha/RLIMIT_NICE/Cpus_allowed_list(>=3) 等全部门。
- `scripts/check-device-waiter-geometry.py` 增加 §8.1 的 Image-hma
  `sched_setaffinity.cfi→core_ctl_spread_affinity.cfi` 调用、符号、config、
  core_ctl.c 逻辑与 glstage exact-singleton 选择源码检查。

### 8.4 验证与残余更新
- QEMU 重新构建/回归非-AQ basic、HM4、stress/noise、abort、rtpreempt（无 core_ctl
  扩张时 CPU 选择仍 7/6，日志应与 rev4b 一致）；静态 checker、verify-offsets 全过。
- 设备按 RUNBOOK-R8 重跑只读预检（含新 waiterprecheck sha、gl sha、streamtest、
  memhold shape、Cpus_allowed_list/RLIMIT_NICE/zone/slab）后才允许一次真机运行。
- 残余表更新：R8-R1..R7 其余不变；R8-R3 中 HRTICK 仍默认关；R8-R4 更新为
  `park_cpu=4` 自旋且与 `waiter_cpu=5`/`main_cpu=2` 实际 mask 互斥；新增 R8-R8
  记录 core_ctl 扩张实测与选择逻辑依赖 readback（若设备策略/cgroup 变化使 exact
  singleton 不可得，R8 fail-closed 不 walk）；device 预检的 `affinity_sel` 硬门确保
  真机路径实际 exact。全部 `GL_TEST_*` 仍仅 QEMU，设备二进制静态检查无 test-hook
  标记。
