# 真机 v8 R6 方案：r5 PI walk panic 根因分析与 capture 确定性修复（待独立审查）

日期：2026-12-17
前置：r5 真机（`ghostlock-dev-unix-null` sha
`0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`）：
对齐/突发/guard 全部生效（`align OK`、`burst +2 order-3`、`guard mm slabs 266 -> 265 ok=1`、
`total_objects 3144 -> 3108`），`tight spray af_unix=4096` 后，在首次 `sched_setattr`
触发的 PI walk 处 kernel panic（证据：`notes/EVIDENCE.md` §九·三十四 §11、
`work/logs/dev-v8-full-r5.log`/`.raw`）。按纪律已停止，未重试。

> 本文只提方案与改动范围，不含未审查的代码改动；经两名独立审查员 ACCEPT 后再实施并做
> QEMU 回归，再按新 runbook 上真机。

## 0. 结论摘要（给审查员的 30 秒版）

1. **walk 本身在设备上的几何/结构与 QEMU 一致，已用 `work/ota/Image-hma` 逐指令复核**（见 §1）。
   r5 的 panic 与 QEMU 历史同类事故（`scap-null-r2`/`neg-r2`：guard ok=1 但 tight
   spray 未命中目标页 → walk 在空/脏 fake lock 上 panic）同型：**目标页 S 在 walk 前
   没有真正被我们的 payload 覆盖**。
2. **为什么 QEMU 总命中、设备却可能 miss**：QEMU 近期 11 次成功运行的
   `[capture] unix scan: peeks=...` 全部落在 **392..1298**（hit socket 27..92），
   说明 tight spray 要发出数百到约 1300 个 datagram（消耗 800~2600 个 order-2 块）
   才真正拿到刚 discard 的 order-3 块 S。原因是 close 前 kill A 时释放的
   **A 的 1024 个 ksnitch pile waiter 线程的 16 KiB 内核栈**（`!CONFIG_VMAP_STACK`，
   `THREAD_SIZE_ORDER=2`，每个栈是一块 order-2，一次释放 ~1025 块 = ~16 MiB），加上
   pre/post 70 个、ballast 16 个等；buddy 分配器优先消耗这些 order-2 空块，延迟
   拆分 order-3 的 S。QEMU 空闲，窗口内没人抢 S；真机是活跃 Android：
   - 自身：`skbuff_head_cache` 每个 slab 25 对象/2 页（order-1），4096 个报文需新分配
     ~164 个 order-1 slab，且 close 后**第一个**页分配就可能是一个 order-1 请求；若此刻
     free_area[2] 已空，它会直接把 S 拆成 8 KiB 片段（S+0..0x1fff 变成 sk_buff slab），
     破坏 fake lock/FT；
   - 后台：任何 order-3 分配（`mm_struct`/`task_struct`/`kmalloc-8k` 等 slab 新页）直接
     从 `free_area[3]` 头拿走刚 discard 的 S；Windows 达数百 ms。
   - guard 只证明“mm_struct cache 少了 36 个对象的 1 个 slab”，**不证明 spray 拿到 S**。
3. **修复（R6）**（详见 §3）：
   - **K1**：ksnitch 成功路径在发布 `state=1` 之前 `drop_pile()`，提前释放 1024 个 waiter
     线程（leader 线程仍 park 持 mm）。这样 kill A 时不再瞬间释放 1025 个 order-2 栈。
   - **K2（deferred mm-free）**：fixed release window 中，对 70 个窗口 pre/post 孩子和
     16 个 drain ballast 孩子**先 `open_mem()` 拿 fd 再 kill+waitpid**（`proc_mem_open`
     只 mmgrab，mm_struct 对象被 fd 钉住，目标 slab 保持 FULL inuse=36、不在任何 partial
     链上）；之后才做 capture-prep；capture-prep 完成后按原顺序 `close()` 这些 fd，产生与
     r4/r5 完全相同的 mm_struct free 序列（70 window frees → 16 drain pushes）。
   - **K3（capture-prep，目标 slab 满/不可见时做）**：
     a. `order3_shape_mem(128MB)`（仅设备 build 生效）先提高 MemFree 余量；
     b. `spray_sockets[0]` 上预暖 `skbuff_head_cache`：每 socket 顺序发 16 个 64B 小报文
        （共 8192），每 socket recv 14 留 2（保留对象的全局间隔 ≤15 < 25，所有 skbuff
        slab 保持 partial；约 **7168 个空闲 sk_buff 对象**）；
     c. 自适应 N（`N=(MemFree−64MB)/36KB`，clamp [512,3072]，≤6 个大报文/socket），向
        `spray_sockets[0]` 发 N 个 32448B 报文并保持排队：把低阶空块（尤其 free_area[2]）
        排空，只剩每阶至多 1 块；失败/预算不足 fail-closed 干净退出（新退出码，**不进
        close/walk**）。
   - 预期：close(A memfd) 释放 S 后，紧邻的下一个 `sendmmsg` 第 1 个报文（sk_buff 来自
     预暖池，无 order-1 页分配；free_area[2] 空）就以 order-2 拆 S（head 或 frag），
     walk 用的 fake 结构 100% 落在 S 上；后台偷页窗口从 ~100–500 ms 缩到 ~µs–ms。
4. **可证伪性**：QEMU 回归日志中 `capture_unix_drain` 的 `peeks`/`hit socket` 应从
   392..1298 / 27..92 降到很小（预期 hit socket 0.. 少数几个、peeks 数十以内）；
   `leaker early pin` 变成 `1 of 1`；guard 仍 `-1 slab / -36 objects`；全链 SUCCESS。
   若 peeks 不降，说明方案未命中根因，停止并重析，不上真机。

---

## 1. 排除 walk 几何/结构差异（基于 `work/ota/Image-hma` 反汇编）

> kallsyms 里很多符号是 CFI 跳板（`b real`），以下均为跟随 `b` 后的真实函数体。

### 1.1 载体/waiter 栈几何（M1）

- `SyS_setsockopt` 真体 `0xffffff8009f58a54`：`stp x28,x27,[sp,#-96]!`（帧 0x60），
  `level=IPPROTO_IP(0)` 走 `x24 = sock->ops->setsockopt` (`blr`) →
  `sock_common_setsockopt` 真体 `0xffffff8009f5e86c`（`sub sp,#0x40`，帧 0x40）→
  `sk_prot->setsockopt` (`blr`) → `udp_setsockopt` 真体 `0xffffff800a0acc68`
  （`stp x22,x21,[sp,#-48]!`，帧 0x30）→ `bl do_ip_setsockopt` 真体
  `0xffffff800a06cd44`（`sub sp,#0x1b0`，帧 0x1b0）。
  MCAST_JOIN_SOURCE_GROUP(0x2e) 分支在 `0xa06cfac` 检查 `optlen==0x108`，`0xa06cfe8`
  `add x0,sp,#0x38; mov w2,#0x108; bl copy_from_user` ⇒
  copy 目标 = E − (0x60+0x40+0x30+0x1b0) + 0x38 = **E−0x248**。
- `SyS_futex` 真体 `0xffffff80082b1320`（`sub sp,#0xa0`，帧 0xa0）→ `bl do_futex`
  真体 `0xffffff80082aaf7c`（`stp x28,x27,[sp,#-96]!` + `sub sp,#0x1c0`，帧 0x220）；
  `futex_wait_requeue_pi` 已被 LTO 内联进 do_futex（do_futex 真体范围
  `0x82aaf7c..0x82b12a4` 无独立符号）；cmd=WAIT_REQUEUE_PI(11) 路径在
  `0x82ac204` `add x2,sp,#0xd0` 传 waiter → `bl rt_mutex_wait_proxy_lock`
  `0xffffff80082450c4`（实参 x0=lock,x1=to,x2=waiter）⇒ **waiter = E−
  (0xa0+0x220)+0xd0 = E−0x1f0**。
- 两者入口深度相同（同一 syscall 入口/公共路径抵消）⇒ payload 偏移
  **0x248−0x1f0 = 0x58** = `GL_WAITER_OFF`，`GL_CARRIER_LEN=0x108` 覆盖 waiter 末尾
  `0x58+0x60=0xb8 ≤ 0x108`。与 `glstage.c` 的静态断言一致；`--carrier-only` 在设备 r1
  已通过（copy 后 `-EADDRNOTAVAIL`）。

### 1.2 首次 PI walk 在设备上的实际路径/偏移（与 payload 对齐）

- `rt_mutex_adjust_pi` 真体 `0xffffff8008244b38`：
  - `pi_lock = task+0x87c`（`add x22,x0,#0x87c`）；
  - `waiter = task->pi_blocked_on = [task+0x8a0]`（`ldr x23,[x0,#2208]`），NULL 直接返回；
  - `rt_mutex_waiter_equal(waiter, task_to_waiter(task))`：比较 waiter->prio
    `[waiter+0x50]`（`ldr w9,[x23,#80]`）与 W->prio `[W+0x140]`；
    我方 waiter->prio=0、W->prio≈120（≥100），不相等 → 继续；
  - `next_lock = waiter->lock = [waiter+0x38]`；调
    `rt_mutex_adjust_prio_chain(W, chwalk=0, orig_lock=NULL, next_lock, NULL, W)`
    （`0x8244cf0..0x8244d04`：x0=W,w1=0,x2=0,x3=[waiter+0x38],x4=0,x5=W）✓。
- `rt_mutex_adjust_prio_chain` 真体 `0xffffff8008243e68`：
  - `raw_spin_trylock(&lock->wait_lock)` 用 `[lock+0]`，`lock=waiter->lock=S+0xE00`；
    `gl_build_page` 写 wait_lock=0 ✓；
  - `rt_mutex_owner(lock)=[lock+0x18]&~1 = S+0x1400(FT)`（capture pair owner）；
    与 top_task W 不等 → 非 deadlock；
  - `prerequeue_top_waiter=rt_mutex_top_waiter(lock)` 取 `lock->waiters.rb_leftmost`
    `[lock+0x10]=S+0xE80`，并检查 `w->lock=[w+0x38]==lock`（`0x82441ac`）：
    pair10 的 waiter 在 `+0x38` 写了 lock 本身 ✓；
  - `rt_mutex_dequeue(lock, waiter)`：`rb_erase_cached(waiter->tree_entry, &lock->waiters)`
    —— 写原语本体（`*(waiter->rb_left)=waiter->__rb_parent_color` 加
    `__rb_change_child` 附带写，见 §1.3）；随后 `RB_CLEAR_NODE`；
  - `waiter->prio = [W+0x140]`（存 +0x50）、`waiter->deadline=[W+0x478]`（+0x58）、
    `waiter->qos = preempt_qos(W)`（+0x48）、`waiter->vip_prio`（+0x4c）；
  - `rt_mutex_enqueue(lock, waiter)`（`0x82449e4`）；`put_task_struct(W)` 用 `W+0x28`；
  - owner=FT：`get_task_struct(FT)` 用 **FT+0x28（usage）**；`raw_spin_lock(FT+0x87c)`；
  - `if (waiter==top_waiter)`：`rt_mutex_dequeue_pi(FT, prerequeue_top_waiter)` →
    `rb_erase_cached(&pair_waiter->pi_tree_entry, FT+0x888)`；`RB_CLEAR_NODE`；
  - `rt_mutex_enqueue_pi(FT, waiter)`（`0x82434c8`）：
    `root = FT+0x888`（`pi_waiters.rb_root.rb_node`，`ldr x14,[x0,#2184]`），
    插入 `waiter+0x18`（pi_tree_entry），并写 `FT+0x890`（rb_leftmost）——设备
    `pi_waiters` 位于 **0x888**，`pi_top_task=0x898`、`pi_blocked_on=0x8a0`；
  - `rt_mutex_adjust_prio(FT)`：`task_top_pi_waiter(FT)=[FT+0x890]-0x18` →
    `->task=[waiter+0x30]=donor(S+0x1000)`，调
    `rt_mutex_setprio(FT, donor)`（`0x82444c8` 调 `0x81e12e0`）。
- `rt_mutex_setprio` 真体 `0xffffff80081e12e0`：
  - `rt_mutex_calculate_vip_prio`（`0x839027c`）→ `vip_prio`；
  - `prio = min(FT->normal_prio [FT+0x148], donor->prio [donor+0x140])`；
    `pi_top_task=[FT+0x898]`；不相等→继续；
  - `__task_rq_lock(FT)`：`task_cpu(FT)=[FT+0x11c]`、`on_rq=[FT+0x13c]`；
  - `oldprio=[FT+0x140]`，`prev_class=[FT+0x150]`（=PRV=S+0x1800）；
  - 写 `p->sched_class=&rt_sched_class` 到 **FT+0x150**（`0x81e17fc`），
    `p->prio=30` 到 FT+0x140；`queued=(on_rq==1)`、`running=(rq->curr==FT)` 均为假
    （payload 清零）；
  - `check_class_changed(rq, FT, prev_class=PRV, oldprio=0)` 内联在 `0x81e1af4..0x81e1b9c`：
    - `prev_class != &rt_sched_class`；
    - `prev_class->switched_from = [PRV+0x90]`（`ldr x21,[x9,#144]`）：PRV=S+0x1800，
      S+0x1890 在我们 payload 的清零区（`0x1890 < 0x3EC0`；frag 副本同样在
      `memset(p+16064,0,16384)` 范围内）→ 为 0，跳过（**不触发 CFI**）；
    - `p->sched_class->switched_to = [rt_sched_class+0x98]`，按正常 CFI 跳表检查后调用
      `switched_to_rt`；其 `task_on_rq_queued(FT)` 用 FT+0x13c=0 直接返回；
  - 返回后 `rt_mutex_adjust_prio_chain` 读 `FT->pi_blocked_on=[FT+0x8a0]=0` → 链结束，
    `put_task_struct(FT)`（usage 0x100→0x101→0x100，不触发 __put_task_struct）。
- `check_class_changed` 的 CFI：`prev_class->switched_from` 为 NULL 不调用；
  `rt_sched_class->switched_to` 是内核自己的合法指针，与普通 `sched_setscheduler`
  换类同一调用点，CFI 必过。
- `rt_mutex_adjust_and_return_qos`/`vip` 路径：`g_hw_futex_pi_enabled` 若为
  0x1（只有 SUPPORT 位，`is_hw_futex_pi_enabled` 看 `(g&3)==3`），
  `rt_mutex_calculate_vip_prio` 走 `p->vip_prio`（FT+0x6c=0）；若 Android 写了 0x3，
  `qos` 从 FT/donor 的 0 字段计算仍为 0，不调用 `dynamic_qos_enqueue`；prio 比较路径
  对 prio=30/Wprio≥100 结果一致。两条分支都走到同一 walk 结果。
- 结论：**只要 S 上是我们的 payload，首次 probe walk 在设备上应完成 rb_erase 写原语 +
  &rt_sched_class 写入 FT+0x150，不会因结构/偏移/CFI 崩溃**。r5 的 panic 最可能是 S 的
  内容不是我们的 payload（fake lock 区为 0/垃圾：QEMU 同类 miss 的现场是
  `NULL pointer dereference at 0x38`，即 `rt_mutex_top_waiter` 读到
  `lock->waiters.rb_leftmost=0` 后 `w->lock` 解引用 `0+0x38`）。

### 1.3 设备 payload 布局核对（GL_HDR=0，双副本）

- head 区：payload[0..16063] 落在 S..S+0x3EBF；frag 区：payload[16064..32447] 落在
  S..S+0x3FFF（当 frag 作为 order-2 块拿到 S 时）。
- 关键字段都在 S+0x0000..S+0x1890 内，均 < 0x3EC0，且 head/frag 两次
  `gl_build_page` 都把需要的位置建成相同内容（`GL_SPRAY_HAS_FRAG_COPY`）：
  marker@0、pair10 lock@0xE00/owner@0xE18、pair waiter@0xE80/lock+0x38@0xEB8/
  prio+0x50@0xED0、donor@0x1000（usage+0x28/prio+0x140/normal_prio+0x148）、
  FT@0x1400（usage+0x28/on_cpu+0x118/cpu+0x11c/on_rq+0x13c/prio+0x140/
  normal_prio+0x148/sched_class+0x150=PRV=S+0x1800）、PRV 区（0x1800 起全 0）。
- `rb_erase_cached` case（左孩子=target、右孩子=0、pc=S）：
  `*(target)=S`；`parent=__rb_parent(S)=S`；读 `parent->rb_left(S+0x10)=0` 不等于旧
  node 地址 → 写 `parent->rb_right(S+0x8)=target`。S+0x8/S+0x10 都是 payload 清零区，
  不破坏任何结构。

---

## 2. 根因：capture 窗口过长 + 自身/后台分配抢走 S（详细证据）

### 2.1 QEMU 的 capture 延迟不是“立刻命中”

近期 QEMU（v9..v12，全部带 guard 且成功）的 capture 扫描统计：

| 日志 | peeks | hit socket |
|---|---|---|
| scap-null-v9-neg | 392 | 27 |
| scap-null-v9-r2 | 416 | 29 |
| scap-null-v9-r3 | 405 | 28 |
| scap-null-v9-r1 | 761 | 54 |
| scap-null-v9-hkipneg | 716 | 51 |
| scap-null-v10-r1 | 1220 | 87 |
| scap-null-v10-d200 | 1047 | 74 |
| scap-null-v11-r1 | 984 | 70 |
| scap-null-v11-d200 | 1012 | 72 |
| scap-null-v12-r1 | 800 | 57 |
| scap-null-v12-d200 | 754 | 53 |
| scap-null-v8-r1..r10 | 388..1298 | 27..92 |

- 每个 socket 约 13–14 个 32448B 报文（QEMU `wmem_max=212992`，`sk_sndbuf=2×=425984`，
  每报文 truesize ≈ 33024B；1 个 sendmmsg 最多装 ~13 个）；tight spray 按 socket
  顺序填充，capture 按 socket 顺序 peek/consume，所以 hit socket 基本等于发送次序。
- 即：**即使 QEMU，S 也要等 350–1200+ 个报文（消耗 700–2400+ 个 order-2 块）才被
  split/命中**。这解释为：close 前 kill A 时一次性释放的 order-2 内核栈等低阶空块
  排在 `free_area[2]`，buddy 对 order-2 请求总是先用低阶空块，直到 `free_area[2]` 空才
  拆分 `free_area[3]` 头部的 S。
- 数量级吻合：A 有 1024 个 pile waiter 线程 + leader = 1025 个 16 KiB 栈
  （`THREAD_SIZE=1<<14`, `THREAD_SIZE_ORDER=2`，`!VMAP_STACK` → `alloc_pages_node(...,
  THREAD_SIZE_ORDER)`，`free_thread_stack` → `__free_pages(page,2)`）≈ 1025 个
  order-2 块（未合并时）+ pre/post 70 + ballast 16 + 其它碎片。

### 2.2 为什么 QEMU 稳定成功而真机 r5 panic

- QEMU 是空闲的，窗口内没有其它 CPU/进程抢 `free_area[3]` 头的 S，也没有
  skbuff slab 扩展的干扰（QEMU 也分配 order-1 slab，但概率低且无后台竞争者）。
- 真机在数百 ms 窗口内：
  1. **自身 order-1 slab 竞争**：`skbuff_head_cache` 设备上 25 对象/2 页（order-1）；
     tight spray 的 4096 个报文需要 4096 个 sk_buff，若开始时 cache 无空闲对象，每个
     新 slab（25 个）要一次 order-1 分配；close 后**第一个** unix_dgram_sendmsg 的
     `__alloc_skb` 先 `kmem_cache_alloc_node(skbuff_head_cache)` 再 `kmalloc_reserve`
     data——当 free_area[1]、free_area[2] 都空时，这个 order-1 请求会直接拆 S，把
     S+0..S+0x1FFF 变成 sk_buff slab（fake lock/pair/donor/FT 全毁）。在 backlog 消耗
     殆尽、第一次遇到空 free_area[2] 的瞬间，按请求比例估算就有 ~1/51 概率被 order-1
     slab 抢到；而每个 datagram 的两个 order-2 请求所在都会碰到这个边界。
  2. **后台 order-3 分配**：S discard 后挂在 `free_area[3]` 头（若未与 buddy 合并）。
     order-3 请求不看 free_area[2]，直接取 `free_area[3]` 头 = S。真机后台持续做
     fork/clone（mm_struct/task_struct 的新 slab 都是 order-3：task_struct 8 对象/8 页；
     mm_struct 36 对象/8 页）、kmalloc-8k（4 对象/8 页）等，窗口数百 ms 内偷走 S 的
     概率不可忽略；QEMU 空载所以 11/11 成功。
  3. 另有后台 order-0/1 分配在低阶 list 空时从 `free_area[3]` 拆 S 的可能。
- 设备上 `/proc/buddyinfo`、`/proc/pagetypeinfo` 被 SELinux 拒读（`ls` 都 EACCES）；
  `/proc/zoneinfo` 可读，仅能看 `pages free` 和 watermark（当前 low ≈ 10668 pages ≈
  42 MiB），无法直接量 order-2 队列长度。
- `guard ok=1` 只确认“mm_struct cache 少了 1 个 36-object slab”（r5：266→265、
  3144→3108=-36、active 2925→2924=-1，正好是 close(A memfd) 触发目标 slab discard
  的签名）；它无法确认 S 随后被 tight spray 的 payload 覆盖。

### 2.3 现有 R4 释放顺序的关键事实（供 K2 设计依据）

- 目标 slab（SL1，含 A 与 pre/post 成员）在 burst 结束后是 **full**（36 对象均分配）；
  A 的 mm 对象在 kill A 后由 `leak_mem_fd`（`proc_mem_open` mmgrab）保持分配。
- prefill 13 个 ballast push 在 open A memfd 之前完成：每 kill 一个 ballast 孩子，其
  full slab 首个对象释放 → `put_cpu_partial(s, slab, 1)`，初始 `pobjects` 累加 13
  （每块 1 个 free object；设备 mm_struct `s->size=896 < 1024 → s->cpu_partial=13`）。
- 释放窗口的 70 个 pre/post 对象里，目标 slab 和 SV（含 32 个 align validation 孩子）
  是 full，首个 free 会 freeze 到 CPU2 链；当链 `pobjects > 13` 时（严格大于，
  `slub.c:2478`），`put_cpu_partial` 触发 `unfreeze_partials`，把链上所有冻结 slab
  （含可能已部分释放的目标 slab）搬到 node partial list。随后 16 个 ballast push
  提供足够余量保证目标在 inuse=1 时已被 thaw 到 node partial（r5 guard 已证）。
- **重要推论**：一旦 70 个 pre/post 的 mm_struct 对象开始释放，目标 slab 可能在
  几十次 free 之内就 thaw 到 node partial（inuse 仍 >0），此时它对**所有 CPU** 可见；
  在它 inuse 降到 1 之前，任何 mm_struct 分配都可以从它的空闲槽拿对象 → 污染 → close
  时无法 discard。因此在“目标已开始释放”之后再做 priming 不安全；priming 必须在
  **所有 70+16 个 mm_struct 对象都还活着（目标 slab full）** 时做。

---

## 3. R6 修复方案（分项，明确顺序/不变量/失败路径）

改动文件：`exploit/tools/ksnitch.c`（K1，可分离）、`exploit/tools/ghostlock.c`
（K2/K3 与 release window 重排）、`exploit/Makefile`（仅当需要新宏/目标名）。

### K1（推荐，可分离）：ksnitch 成功时先 `drop_pile()` 再发布 state=1

位置：`exploit/tools/ksnitch.c` `model_ok` 分支（当前 success 路径保留 pile threads，
失败路径已经 `drop_pile()`）。

```c
if (model_ok) {
    free(slow); free(cand); free(cons);
    munmap(arena, arena_len);
    /* R6: 提前 join 1024 个 waiter 线程，释放其内核栈（order-2）和用户栈；
     * leader 线程继续在 start_ksnitch_child 的 park 循环中持有 mm。 */
    drop_pile();
    if (g_shared_mm_result && g_shared_mm_state) {
        *g_shared_mm_result = best;
        __atomic_store_n(g_shared_mm_state, 1, __ATOMIC_RELEASE);
    }
    printf("[ks] MM_LEAKED=%#llx\n", (unsigned long long)best);
}
```

- 正确性：mm 生命周期由 leader 线程的 `mm_users=1` + 后续 open 的 `leak_mem_fd`
  （mm_count）保证；`drop_pile()` 只让 1024 个 waiter 线程退出（mm_users 1025→1），
  leader 立即进入 `start_ksnitch_child` 的 `for(;;)` park 循环（已有代码），不会释放
  mm，也不会改变 mm_struct 地址/所在 slab。失败路径早已调用 `drop_pile()`，说明
  wake+join 语义在本内核已验证。
- 影响：A/B 的 `pin_threads` 日志变为 `1 of 1`（现有判定 `nthr>0 && npin==nthr` 仍通过）；
  A 泄漏后 1024 个 32KiB 用户栈/内核栈在 B ksnitch 之前释放，可被 B 的 pile、ballast、
  seeds 复用，不在 release 时集中爆发。B 的 leader 仍是后续 HKIP/cred 链的
  `mm->owner`/目标 task（mm_users=1 时唯一）。
- 该改动可分离：若审查员认为不应动 ksnitch，K2+K3 仍能覆盖 1025 个 order-2 块
  （priming 预算 3072 报文 = 6144 个 order-2 等效分配 > 1025+系统）；但 K1 能省掉
  ~16 MiB 的 order-2 预算并降低释放窗口的调度噪声，推荐保留。

### K2：70 个窗口孩子 + 16 个 drain ballast 的 deferred mm-free（fd pin → kill → 之后 close）

位置：`ghostlock.c` fixed release window 内，`drop_active_mm()`×2 之后、原
“kill pre/post + 16 pushes”之前/之后重排为：

```
[现有] open leak_mem_fd(A)
[现有] kill A + waitpid + usleep(50ms) + drop_active_mm() + usleep(100ms) + drop_active_mm()
[NEW K2-a] 选出 win_first..win_last（跳过 a_pos=A）里的 70 个 pre/post 孩子，
           对每个 open_mem(pid)；若任何 open 失败 -> 关闭已开 fd，ABORT-CAPTURE-PREP(exit 5)
[NEW K2-b] 选出 16 个 drain ballast 孩子（idx=1+(GL_FIXED_PREFILL+k)*objects_per_slab,
           k=0..15），对每个 open_mem(pid)；失败同上
[NEW K2-c] kill+waitpid 上述 70+16 个孩子（此刻它们的 mm_struct 对象被 fd mmgrab 钉住，
           目标 slab 保持 FULL inuse=36；它们的用户页表/页/内核栈/任务结构在此时释放）
[NEW K3]   目标 slab 仍 FULL、不可被任何分配看见时做 capture-prep（见 K3）
[NEW K2-d] 按原窗口顺序 for k=win_first..win_last（跳过 a_pos）：close(r->mem_fd)，
           r->mem_fd=-1，hit++；要求 hit==70（与现有 fixed_hit 一致）
[NEW K2-e] 按原 drain 顺序 k=0..15：close(drain_fds[k])，drain_pushes++；要求 ==16
[现有] Fix C pre-sample（mm_slabinfo_read，仅 GL_DEVICE_BUILD；在 close A 前）
[现有] close(leak_mem_fd)  // 最后一次 mmdrop -> free_mm -> discard 目标 slab
[现有] tight spray / guard / ...
```

- 不变量：
  - K2-c 之后到 K2-d 之前，70+16 个孩子的 mm_struct 对象仍在 slab 中（inuse 计数不变），
    目标 slab 仍 full；`mm_users=0`、`mm_count=1(fd)`；
  - K2-d 的 70 次 `close → mem_release → mmdrop(1→0) → __mmdrop → free_mm →
    kmem_cache_free(mm_cachep)` 在 **CPU2 父进程上下文**执行，顺序、数量与 r5 的 70 次
    child-exit free 完全一致（fd 方式正是 A memfd 已验证的机制：r5 里 A 就是
    open memfd→kill→...→close 触发 free/discard）；
  - K2-e 的 16 次 close 产生与原 16 个 kill push 相同的 16 次 full→partial freeze
    （`put_cpu_partial`），把链上冻结点（含目标）thaw 到 node partial；
  - 原 13 个 prefill push 不动（仍在 open A memfd 之前，kill ballast 直接 free mm 对象）。
- 为什么不直接把 priming 放在 70 个 free 之后：§2.3——nfree 开始后目标可能很快被
  thaw 到 node partial，对所有 CPU 可见，priming 期间的后台 mm_struct 分配可能污染
  目标 slab 的空槽，导致 close 时 inuse>0、guard ok=0（至少是该轮失败）。
- 失败路径：
  - K2-a/K2-b open 失败：所有孩子仍活着（或部分已开 fd），exit(5)；PDEATHSIG 让所有
    fork_sleeper/ksnitch 孩子随父退出；未进入 close A/walk；设备 boot_id 不变；无 panic。
  - K2-d/K2-e close 计数不符：同上 exit(5)（实际 close 几乎不会失败，但保留 fail-closed）。
- 其它副作用：每个 `open_mem` 分配 1 个 `struct file`（filp cache，25 对象/2 页 order-1）
  和可能的 proc inode/dentry；这些在 K3 priming 之前分配。K2-d/K2-e 的 close 会释放
  86 个 filp 对象，可能让少数 filp slab 变空返回 order-1/order-2 页；数量受这 86 个
  对象自身占用的 slab 页限制（≤4 个 order-1 块，合并成 order-2 至多几个），即使落到
  free_area[2] 也只会让 S 晚 1–2 个报文被 split，可接受（不是 43 个报文级别）。
  每个孩子的 pgd 页在 `__mmdrop`（close）时释放：86 个孤立 order-0 页，同样量级极小。

### K3：capture-prep（在 K2-c 之后、K2-d 之前；目标 slab FULL）

仅对 `GL_FIXED_GEOM && GL_FORCE_UNIX_SPRAY && GL_SPRAY_ORDER3` 构建启用（设备
`ghostlock-dev-unix-null` 与 QEMU `ghostlock-scap-null`/`-d200` 都满足；其他目标保持
编译通过、走原逻辑）。

#### K3-1：shape 128MB 提升 MemFree 余量

```c
if (order3_shape_mem(GL_SHAPE_MB) != 0)
    printf("[reclaim] capture-prep: shape %dMB skipped/refused (MemFree=%ld kB)\n", ...);
```
- 设备 build 才真实 mmap/touch/munmap 128MB（`GL_SHAPE_MB=128`，已在 align/probe
  验证：r5 把 MemFree 41620→163108 kB）；不改 mm_struct cache、不分配 mm_struct；
  目标 slab 此时 full（inuse=36），分配可见性为 0，安全。
- QEMU build 该函数是 no-op（`#ifndef GL_DEVICE_BUILD` return 0）。

#### K3-2：skbuff_head_cache 预暖（`spray_sockets[0]`，QEMU/设备通用）

- 选 `spray_sockets[0]`（现有 `setup_sockets()` 建了 `[0]`/`[1]` 两套各 512 对；`[1]` 专供
  tight spray/capture；GL_SPRAY_ORDER3 下 `prefill_dma_cache()` 提前 return 0，
  `send_prefill()` 从不被调用，`[0]` 当前完全空闲）。
- 算法：
  1. 按 socket 顺序（i=0..511），每个 socket 连发 **16** 个 64B 小报文
     （`send(pair[0], tiny, 64, MSG_DONTWAIT)`），共 8192 个；每次失败即 fail-closed。
  2. 按 socket 顺序，每个 socket `recv(pair[1], buf, 128, MSG_DONTWAIT)` **14** 次
     （FIFO 吃掉前 14 个，留下第 15、16 个），共 7168 次；短读/失败即 fail-closed。
- 保证：
  - 全局分配序列中保留对象下标为 `16i+14, 16i+15`，最大间隔 15 < 25（skbuff slab
    25 对象/2 页 order-1）⇒ **每一个 skbuff slab 至少有 1 个存活对象，全部保持 partial**；
    空闲 sk_buff 对象 ≈ 8192−1024 = **7168**。
  - 64B 报文的 skb data 大小 = `SKB_DATA_ALIGN(64)+320 = 384` → kmalloc-512（8 对象/页，
    order-0）；至少大部分 data slab 也保持 partial（不是关键路径）。
  - 预暖在 K3-1 之后、priming 之前做，其分配（~328 个 order-1 slab 页 + ~1024 个
    order-0 data 页）造成的低阶 buddy 碎片会被随后的 priming 一并排空。
  - `spray_sockets[0]` 每 socket 最终排有 2 个小报文（truesize ~0.8 KB×2）；后续 priming
    至多再加 6 个大报文（6×33024≈198 KB），合计 ~200 KB < QEMU `sk_sndbuf=425984` 和
    设备 `sk_sndbuf=16 MB`，不会 EAGAIN。
- 注：预暖/priming 都通过 `send/recv` 在同一进程主线程（仍 pin CPU2）执行，分配的
  sk_buff 对象在 CPU2 的 cache/partial 上，与 tight spray 同一 CPU。

#### K3-3：自适应 priming burst（排空 free_area[2] 及低阶）

- 读 `MemFree`/`MemAvailable`（`proc_mem_kb`，在目标 full 阶段，开 `/proc/meminfo`
  无风险）；预算：
  - 预留 `reserve = 64 MiB`（依据：设备 `/proc/zoneinfo` 当前 `low=10668 pages≈42 MiB`；
    需保证 close 后第一个 order-2 分配走 fast path 不进入 direct reclaim，并覆盖后台
    波动/首几个报文；64 MiB ≈ low + 21 MiB 余量）；
  - 每个大报文内存开销按 36 KiB 保守估算（32448B payload = 2×order-2 = 32 KiB +
    sk_buff/slab 开销/对齐）；
  - `N = (MemFree_kB − 64*1024) / 36`，clamp 到 `[GL_PRIME_MIN=512, GL_PRIME_MAX=3072]`；
    若 `N < 512` → 打印 MemFree/MemAvailable 并 `ABORT-CAPTURE-PREP` exit(5)（干净失败，
    不进 close/walk）。
  - 上限 3072 = 512 socket × 6 个大报文/socket（socket 容量核算见 K3-2）。
- 发送：向 `spray_sockets[0]` 逐 socket 用 `sendmmsg` 发送 `k_i ∈ {5,6}` 个
  `g_xattr_payload`（SPRAY_BYTES=32448）报文（`gcd` 分配，总和恰为 N）；要求
  `sendmmsg` 返回与 `k_i` 完全一致（部分成功即 fail-closed，打印已发数）。报文保持
  排队（不 recv），内存占用即预算。
- 作用原理：
  - 每个大报文恰好做 2 次 order-2 分配（`__alloc_skb` 的 head：size
    `16064+320=16384 → order-2`；frag：`npages=4 → order-2`），且都是
    `MIGRATE_UNMOVABLE`，与 mm_struct slab 页同一 migratetype；
  - buddy `__rmqueue_smallest` 对 order-2 请求优先取 `free_area[2]`，空了才拆
    `free_area[3]`/更高阶；连续 N 个报文的 2N 次分配会把 close 前已存在的 order-2
    空块（以及更高阶被拆出的低阶残留）排空。一个完整报文（2 次请求）结束后，
    `free_area[2]` 至多剩 0 或 1 块（parity 保持），free_area[3] 及以上每个阶至多
    1 块（未考虑外部碎片；但 N=最多 3072 覆盖 6144 次分配 = 96 MiB order-2 等效）。
  - 之后 close(A) 把 S（32KiB order-3，若与 buddy 合并则进更高阶头）放进 buddy
    头部；随后 tight spray 的第 1 个（或合并场景下第 2–几个/最坏 128 个）order-2 请求
    就会拆到 S。
- 记录：`[reclaim] capture-prep: prewarm ok (%u small sent, %u drained, ~%u free skbs)`、
  `[reclaim] capture-prep: shape MemFree=<a> -> <b> kB`、
  `[reclaim] capture-prep: prime N=%ld datagrams (MemFree before=%ld kB after=%ld kB)`。
  全部在 K2-d 之前打印/fflush（目标 full，安全）；K2-d..close(A)..tight spray 之间
  不新增任何 printf/syscall（保持现有临界窗口要求）。
- 预算消费后 MemFree 预期仍 ≥64 MiB；priming 消耗 ≤108 MiB；prewarm 消耗 ~7 MiB。
  `spray_sockets[0]` 每 socket 最多 6 大 + 2 小，QEMU 也安全。

#### 临界窗口（close A → 首次 sendmmsg）

- 保持现有约束：K2-d/K2-e 与 Fix C 预采样后，`close(leak_mem_fd)` 返回即进入 tight
  spray；期间无 open/printf/malloc/sysfs/buddyinfo。`g_xattr_armed=1`、
  `tls calls<=0` 走 AF_UNIX sendmmsg（`xattr_spray` 在 `GL_FORCE_UNIX_SPRAY` 下不调用
  任何 syscall）。
- 可选微优化（K4，不改语义）：把 tight spray 的 `struct mmsghdr mmsg[16]` /
  `struct iovec iov[16]` 在 close 前预构建好（`g_xattr_payload` 已就绪），close 后第一条
  语句直接 `sendmmsg`；当前 close 后的 16 次 memset 是纯用户态（~百 ns），非必需，
  但改动小。可由审查员决定是否纳入。
- tight spray 的 4096 个报文仍按原逻辑发在 `spray_sockets[1]`；capture 仍只扫 `[1]`。

### 3.4 失败路径与设备安全

- 新失败均为 **exit(5) + `[groom] ABORT-CAPTURE-PREP: ...`**，发生在：
  open_mem 失败（K2-a/b）、窗口/ballast 计数不变量失败、prewarm/prime 发送/接收计数
  不符、N<512。
- 此时目标 slab 仍 full，A 的 mm 由 leak_mem_fd 持有（若已 open），未 close A、
  未触发 walk；父进程退出后 PDEATHSIG 杀掉所有子进程/ksnitch 子进程（B 此时尚未
  `harden_req`，PDEATHSIG 仍是 SIGKILL）。无 panic、无重启、boot_id 不变、无 marker/proof。
- 现有 `ABORT-NO-DISCARD`(exit 3)、`ABORT-NO-ORDER3` 路径不变；`guard` 判据不变。
- 不在本轮改动的量：`GL_WAITER_OFF=0x58`、`GL_CARRIER_LEN=0x108`、mcast carrier、
  `GL_FIXED_*` 几何与 align/burst 判据、`GL_OFF_*`/`GL_TASK_HKIP_INDEX_OFF`、
  `gl_build_page` 载荷布局、HKIP/credential 链与判据、`GL_PREWALK_DELAY_MS`。

---

## 4. QEMU 回归计划（实施后、上真机前）

1. 构建（Makefile 现有目标，记录新 sha256）：
   - `ghostlock-dev-unix-null`（设备）
   - `ghostlock-scap-null`、`ghostlock-scap-null-d200`（QEMU；与设备同一代码路径，
     K3 在两边都启用；QEMU 也验证 K2 的 open/kill/close 重排）
   - `scripts/verify-offsets.py` 110/110
2. 新 initramfs（`build/initramfs-v13.cpio.gz` / `-d200.cpio.gz`，保留 v12 不覆盖；
   内嵌二进制 sha 核对 MATCH）。
3. 跑 `work/tmp/run-v13-qemu.sh`（顺序 r1 + d200，不并发），判定：
   - 日志出现 `[ks] MM_LEAKED` ×2（A、B），`[reclaim] leaker early pin: 1 of 1 thread(s)`；
   - 出现 `[reclaim] capture-prep: prewarm ok ...`、`prime N=...`（记录 N、MemFree）；
   - `fixed window: released=70 ... drain pushes=16`、`discard guard: mm slabs A -> A-1
     ok=1` 且 `total_objects` 降 36（**验证 K2 deferred-free 产生与 r5 完全相同的
     discard 结果**）；
   - `tight spray: af_unix=4096`；
   - **capture 延迟指标**：`[capture] unix scan: peeks=... hit socket=...` 应显著下降
     （预期 hit socket 0..若干、peeks 数十以内；与 v9–v12 的 392..1298 对比）；
     `DRAIN-CAPTURE-OK ... 2MB_aligned=1`；
   - 全链成功：`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
     `B_PROOF_MARKER stage=1 uid=0 euid=0`；无 panic/`BUG:`/`Unable to handle`；
   - 特别确认：K2 的 70+16 个 pinned children 在 close fd 后目标 slab 确实被 discard
     （guard 数字与 r5 一致：slabs −1、total_objects −36、active −1）；若无 discard，
     说明 fd 语义或顺序有问题，停止分析（不能上真机）。
4. 若 peeks 未明显下降或出现回归 → 停止，更新分析/方案再审查。

## 5. 真机 r6 计划（QEMU ACCEPT 后）

- 新 runbook `handoff/RUNBOOK-R6.md`；新二进制 sha 记录；新日志名
  `/data/local/tmp/gl-full-r6.log`、`work/logs/dev-v8-full-r6.{raw,log,capture.out}`；
  不覆盖 r2..r5 日志。
- 预检/READY 握手/运行期只看主机日志/成功判据/panic 后停止等纪律与 RUNBOOK-R5 相同。
- 成功判据（同 r5 runbook + 本次新增）：
  - `HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
    `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/ADB 断连；
  - `leaker early pin: 1 of 1`；`capture-prep` prewarm/prime 行存在且 prime N≥512；
  - `fixed window released=70 drain pushes=16`；guard `ok=1` 且 `total_objects` 降 ≥36；
  - `spray armed=1`；`tight spray af_unix=4096`。
- 任何终态/异常立即停 capture，记录证据并更新 `notes/EVIDENCE.md`/`CURRENT-STATE.md`；
  若仍 panic：按纪律停止、记录 boot_id/boot reason/主机日志，不重试，重新分析。

## 6. 请审查员重点检查的问题

1. **根因推断**：是否同意 r5 panic = S 未被 payload 覆盖（而非 walk 结构/CFI/设备偏移
   问题）？§1 的设备反汇编核对是否有遗漏（特别是 `rt_mutex_setprio`/`check_class_changed`
   间接调用路径、`is_hw_futex_pi_enabled` 两种取值、`prev_class->switched_from` 偏移
   0x90 与 PRV 区清零范围）。
2. **K1**：ksnitch success `drop_pile()` 是否安全？leader 线程 park 是否足以保持
   mm_struct 生命周期/地址/slab 归属？对 B 的后续 HKIP/cred 链是否有影响？若审查员
   反对 K1，K2+K3 能否独立成立？
3. **K2**：open_mem→kill+waitpid→close 的 deferred mm-free 是否在所有细节上与 r5 的
   kill 路径等价（mm_count/mmgrab、__mmput 时机、CPU2、SLUB freeze/drain 事件顺序与
   计数、guard pre-sample 时目标 inuse=1）？`open_mem` 对 86 个孩子的权限/失败语义？
   fd 继承/RLIMIT（当前约 2630 个已用，limit 32768）？K2-d/e close 引发的 filp/pgd
   等附带释放是否可能落入 `free_area[2]` 并显著延迟 S？失败时 exit(5)+PDEATHSIG 是否
   足够干净？
4. **K3**：预暖数量/分布是否确实让 skbuff slab 全部 partial 且约 7168 个空闲对象？
   64B 报文路径是否真的是 skbuff_head_cache + kmalloc-512？`spray_sockets[0]` 的可用性
   与队列容量（2 小 + ≤6 大 vs QEMU 425984B / 设备 16MB）？priming N 公式、reserve
   64MiB、每报文 36KiB、上限 3072 是否合理？发送/接收失败与 N<512 的 fail-closed 是否
   充分？priming 排空 free_area[2] 的 buddy 语义是否如描述（每个大报文=2 次 order-2，
   完成后 free_area[2] ≤1）？在目标 slab full 时做 shape/prewarm/prime 是否真的对目标
   零风险？shape 128MB 在释放窗口内调用是否安全（MemAvailable 条件、时长）？
5. **QEMU 验证与判据**：`peeks` 下降是否足以作为“机制生效”的证据？还要不要加
   QEMU-only 的 `/proc/buddyinfo` order2/3 诊断（在目标 full 阶段读取）来进一步确认？
   若加，放在何时最不扰动？
6. **文档/runbook/证据**：新退出码与日志行、runbook 成功判据是否完整；是否需要在
   `notes/EVIDENCE.md` 记录本次分析结论与方案。
