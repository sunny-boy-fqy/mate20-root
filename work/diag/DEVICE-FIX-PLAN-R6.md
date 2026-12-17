# 真机 v8 R6 方案：r5 PI walk panic 根因分析与 capture 确定性修复（rev2，按 reviewer-execution REJECT 修订；待复核）

日期：2026-12-17
前置：r5 真机（`ghostlock-dev-unix-null` sha
`0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`）：
对齐/突发/guard 全部生效（`align OK`、`burst +2 order-3`、`guard mm slabs 266 -> 265 ok=1`、
`total_objects 3144 -> 3108`），`tight spray af_unix=4096` 后，在首次 `sched_setattr`
触发的 PI walk 处 kernel panic（证据：`notes/EVIDENCE.md` §九·三十四 §11、
`work/logs/dev-v8-full-r5.log`/`.raw`）。按纪律已停止，未重试。

> rev2 变更（对应 reviewer-execution 的 RC-1..RC-6）：
> 1) 用设备 `/proc/zoneinfo` 实测澄清 zone 布局（本机只有 **DMA 单 populated zone**；
>    见 §2.4），修正 zone/__GFP_DMA 论证；K3 在 capture-prep 读 zoneinfo、按 populated
>    zone 的 free/low 预算，zone 数 != 1 一律 fail-closed；
> 2) 预暖改为每 socket 24 小报文留 2（12288 alloc/1024 live/**11264 free**，最大相邻
>    live 间隔 23 < 25 且 < 32），并校验 priming 后余量 ≥ 4096+2048；修正 kmalloc-512
>    为 order-2/32 objects/slab；修正默认 `wmem_max`/truesize/socket 容量算术；
> 3) N 公式去掉自相矛盾（rawN<512 → 干净 abort，不再 clamp 下界）；写出每 socket 全
>    区间分配公式与 sendmmsg 严格计数；shape 拒绝直接 fail-closed；
> 4) K2 显式 70/16 映射与 alive 检查、按 fd 索引 close、close 返回值计数；加入 RCU
>    settle（`release_task` → `call_rcu(delayed_put_task_struct)`，task_struct order-3
>    异步释放）；量化 post-priming 的 86 个 pgd 页/ filp 释放；occ 线程在 K2-c 后
>    提前 stop/join（消除 CPU2 抢占且其栈在 priming 前释放）；
> 5) K1 改为 R6 **必需项**；更新 ksnitch 注释/日志预期；
> 6) QEMU 门限定量化（peeks ≤64 且 hit socket ≤4；基线 392..1298/27..92）、run-v13
>    增加 ABORT-CAPTURE-PREP 早停与统计解析、QEMU-only priming 前 buddyinfo 诊断、
>    RUNBOOK-R6/文档/构建矩阵补全。

## 0. 结论摘要

1. **walk 本身在设备上的几何/结构与 QEMU 一致**（§1，用 `work/ota/Image-hma` 逐指令复核）。
   r5 的 panic 与 QEMU 历史同类事故（`scap-null-r2`/`neg-r2`：guard ok=1 但 tight
   spray 未命中目标页 → walk 在空/脏 fake lock 上 panic）同型：**walk 前 S 没有真正被
   payload 覆盖**。
2. **QEMU 的 capture 延迟证据**：近期 11 次带 guard 成功的 QEMU 运行
   `[capture] unix scan: peeks=` 全部落在 **392..1298**（hit socket 27..92；QEMU 每
   socket 可排 ~14 个 32448B 报文），即 S 要等数百到 ~1300 个报文才被 split/命中。
   主因是 close 前 kill A 等动作一次性把大量 **order-2 空块**塞进 `free_area[2]`
   （A 的 1024 个 waiter 线程 16 KiB 内核栈 + pre/post 70 + ballast 16 等）；buddy 对
   order-2 请求低阶优先，直到 `free_area[2]` 空才拆 order-3 的 S。
3. **设备额外风险**（QEMU 空载而真机是活跃 Android）：
   - 自身：tight spray 需 4096 个 `struct sk_buff`，`skbuff_head_cache` 25 对象/2 页
     （order-1）；若启动时无空闲对象，close 后第一个页分配就可能是 order-1 请求，直接
     拆 S 成 8 KiB 片段；之后每 ~25 个报文一次 order-1 竞争。
   - 后台：order-3 请求不看 free_area[2]，直接取 `free_area[3]` 头的 S；真机后台
     fork/clone（`task_struct` 8 对象/8 页、`mm_struct` 36 对象/8 页、`kmalloc-8k`
     4 对象/8 页均为 order-3）与各类分配在窗口数百 ms 内偷走 S 的概率高；QEMU 空载
     因此 11/11 成功。
   - guard 只证明 mm_struct cache 少了 1 个 36-object slab，**不证明 spray 覆盖了 S**。
4. **修复（R6，全部为必需项）**：
   - **K1**：ksnitch 成功路径在发布 `state=1` 前 `drop_pile()`，提前 join 1024 个 waiter
     线程（leader 仍 park 持 mm），kill A 时不再集中释放 1025 个 order-2 内核栈。
   - **K2**：fixed release window 中，对 70 个窗口 pre/post 孩子和 16 个 drain ballast
     孩子**先 `open_mem()` mmgrab 钉住 mm_struct → kill+waitpid（其内核栈/页表/任务
     结构提前释放）**；随后 RCU settle（500 ms）+ occ 线程 stop/join；再做 K3；最后按原
     顺序 close 这些 fd 产生与 r5 等价的 70 次窗口 free + 16 次 push（目标 slab 在 K3
     全程保持 FULL inuse=36、不可见）。
   - **K3（capture-prep，目标 slab FULL）**：
     a. `order3_shape_mem(128MB)`（仅设备 build 生效；拒绝即 fail-closed）提升 MemFree；
     b. 读 `/proc/zoneinfo`：要求只有 **1 个 populated zone**（见 §2.4），用该 zone 的
        `pages free` 与 `low` 计算余量；读 `/proc/sys/net/core/wmem_max` 校验每 socket
        容量；
     c. `spray_sockets[0]` 上预暖 `skbuff_head_cache`：每 socket 用 sendmmsg 发 24 个
        64B 小报文（共 12288），再用 recvmmsg 收 22 留 2（共 1024 live，**11264 free
        sk_buff**）；
     d. 自适应 priming：`rawN=(zone_free_kB − reserve_kB)/36`，`reserve_kB =
        max(64MB, low_kB+20MB)`；rawN<512 则干净 `ABORT-CAPTURE-PREP`；否则
        `N=min(rawN,3072)`；按 `q=N/512, r=N%512` 每 socket 发 q+(i<r) 个 32448B 报文
        （≤6/socket，sendmmsg 严格计数），保持排队以排空 free_area[2] 低阶块；
     e. 之后按序 close 70 + 16 memfd、Fix C pre-sample、close A memfd 触发 discard、
        tight spray。
   - 预期：close(A) 释放 S 后，tight spray 第 1 个报文（sk_buff 来自预暖池，无 order-1
     页分配；free_area[2] 空或至多 1 块）即以 order-2 拆 S；即使计入 K2-d/e 附带的
     pgd/filp 少量释放与 RCU 残余，命中延迟也应从 400..1300 个报文降到 ≤ 数十个报文
     （QEMU 硬门：peeks ≤64、hit socket ≤4）。
5. **可证伪性**：QEMU v13 r1+d200 两次均 SUCCESS 且 `peeks ≤64 && hit socket ≤4`、
   `leaker early pin: 1 of 1`、guard `-1 slab / -36 objects`、全链成功；若未达阈值则
   停止重析，不上真机。

---

## 1. 排除 walk 几何/结构差异（基于 `work/ota/Image-hma` 反汇编）

> kallsyms 里很多符号是 CFI 跳板（`b real`），以下均为跟随 `b` 后的真实函数体。

### 1.1 载体/waiter 栈几何（M1）

- `SyS_setsockopt` 真体 `0xffffff8009f58a54`：`stp x28,x27,[sp,#-96]!`（帧 0x60），
  `level=IPPROTO_IP(0)` → `x24 = sock->ops->setsockopt` (`blr`) →
  `sock_common_setsockopt` 真体 `0xffffff8009f5e86c`（`sub sp,#0x40`，帧 0x40）→
  `sk_prot->setsockopt` (`blr`) → `udp_setsockopt` 真体 `0xffffff800a0acc68`
  （`stp x22,x21,[sp,#-48]!`，帧 0x30）→ `bl do_ip_setsockopt` 真体
  `0xffffff800a06cd44`（`sub sp,#0x1b0`，帧 0x1b0）。
  MCAST_JOIN_SOURCE_GROUP(0x2e) 分支在 `0xa06cfac` 检查 `optlen==0x108`，`0xa06cfe8`
  `add x0,sp,#0x38; mov w2,#0x108; bl copy_from_user` ⇒
  copy 目标 = E − (0x60+0x40+0x30+0x1b0) + 0x38 = **E−0x248**。
- `SyS_futex` 真体 `0xffffff80082b1320`（`sub sp,#0xa0`，帧 0xa0）→ `bl do_futex`
  真体 `0xffffff80082aaf7c`（`stp x28,x27,[sp,#-96]!` + `sub sp,#0x1c0`，帧 0x220）；
  `futex_wait_requeue_pi` 被 LTO 内联进 do_futex（真体范围 `0x82aaf7c..0x82b12a4`）；
  cmd=WAIT_REQUEUE_PI(11) 路径在 `0x82ac204` `add x2,sp,#0xd0` 传 waiter →
  `bl rt_mutex_wait_proxy_lock`（`0xffffff80082450c4`，实参 x0=lock,x1=to,x2=waiter）
  ⇒ **waiter = E − (0xa0+0x220) + 0xd0 = E−0x1f0**。
- 两者入口公共深度相同（抵消）⇒ payload 偏移 **0x248−0x1f0 = 0x58** =
  `GL_WAITER_OFF`，`GL_CARRIER_LEN=0x108` 覆盖 waiter 末尾 `0x58+0x60=0xb8`；
  与 `glstage.c` 静态断言一致；`--carrier-only` 已在设备 r1 验证 copy 后
  `-EADDRNOTAVAIL`。

### 1.2 首次 PI walk 在设备上的实际路径/偏移（与 payload 对齐）

- `rt_mutex_adjust_pi` 真体 `0xffffff8008244b38`：
  - `pi_lock = task+0x87c`（`add x22,x0,#0x87c`）；
  - `waiter = task->pi_blocked_on = [task+0x8a0]`（`ldr x23,[x0,#2208]`）；
  - `rt_mutex_waiter_equal(waiter, task_to_waiter(task))`：比较 `waiter->prio
    [waiter+0x50]` 与 `W->prio [W+0x140]`；我方 waiter->prio=0、W->prio≈120，
    不相等 → 继续（`is_hw_futex_pi_enabled` 两种取值下路径一致）；
  - `next_lock = waiter->lock = [waiter+0x38]`；调
    `rt_mutex_adjust_prio_chain(W, chwalk=0, orig_lock=NULL, next_lock, NULL, W)`
    （`0x8244cf0..0x8244d04`：x0=W,w1=0,x2=0,x3=[waiter+0x38],x4=0,x5=W）✓。
- `rt_mutex_adjust_prio_chain` 真体 `0xffffff8008243e68`：
  - `raw_spin_trylock(&lock->wait_lock)` 用 `[lock+0]`，`lock=waiter->lock=S+0xE00`；
    payload 写 wait_lock=0 ✓；
  - `rt_mutex_owner(lock)=[lock+0x18]&~1 = S+0x1400(FT)`（capture pair owner）；
  - `prerequeue_top_waiter=rt_mutex_top_waiter(lock)` 取 `[lock+0x10]=S+0xE80`，检查
    `w->lock=[w+0x38]==lock`（`0x82441ac`）：pair10 waiter 的 +0x38 写了 lock 本身 ✓；
  - `rt_mutex_dequeue` → `rb_erase_cached(waiter->tree_entry, &lock->waiters)` 写原语；
  - `waiter->prio=[W+0x140]`（+0x50）、`deadline=[W+0x478]`（+0x58）、
    `qos`（+0x48）、`vip_prio`（+0x4c）；
  - `rt_mutex_enqueue(lock, waiter)`（`0x82449e4`）；`put_task_struct(W)` 用 `W+0x28`；
  - owner=FT：`get_task_struct(FT)` 用 **FT+0x28（usage）**；`raw_spin_lock(FT+0x87c)`；
  - `waiter==top_waiter` → `rt_mutex_dequeue_pi(FT, prerequeue_top_waiter)` →
    `rb_erase_cached(&pair_waiter->pi_tree_entry, FT+0x888)`；
  - `rt_mutex_enqueue_pi(FT, waiter)`（`0x82434c8`）：`root=FT+0x888`，插入
    `waiter+0x18`，写 `FT+0x890`；设备 `pi_waiters=0x888`、`pi_top_task=0x898`、
    `pi_blocked_on=0x8a0`；
  - `rt_mutex_adjust_prio(FT)`：`task_top_pi_waiter(FT)=[FT+0x890]-0x18` →
    `->task=[waiter+0x30]=donor(S+0x1000)` → `rt_mutex_setprio(FT, donor)`。
- `rt_mutex_setprio` 真体 `0xffffff80081e12e0`：
  - `vip_prio=rt_mutex_calculate_vip_prio(FT,donor)`；
  - `prio=min(FT->normal_prio [FT+0x148], donor->prio [donor+0x140])`；
  - `__task_rq_lock(FT)`：`task_cpu(FT)=[FT+0x11c]`、`on_rq=[FT+0x13c]`；
  - `oldprio=[FT+0x140]`，`prev_class=[FT+0x150]`（=PRV=S+0x1800）；
  - 写 `p->sched_class=&rt_sched_class` 到 **FT+0x150**，`p->prio=30` 到 FT+0x140；
    `queued/running` 均假（payload 清零）；
  - `check_class_changed` 内联在 `0x81e1af4..0x81e1b9c`：`prev_class->switched_from =
    [PRV+0x90]`（S+0x1890 在 payload 清零区，`0x1890<0x3EC0`；frag 副本亦在
    `memset(p+16064,0,16384)` 内）→ 0，跳过（不触发 CFI）；随后
    `p->sched_class->switched_to` 走正常 CFI 跳表调 `switched_to_rt`，其
    `task_on_rq_queued(FT)` 读 FT+0x13c=0 返回；
  - 返回后 `FT->pi_blocked_on=[FT+0x8a0]=0` 链结束；`put_task_struct(FT)` usage
    0x100→0x101→0x100，不触发 `__put_task_struct`。
- HW futex PI/QOS：`rt_mutex_adjust_and_return_qos` 从 FT/donor 的零字段算出 qos=0，
  不调用 `dynamic_qos_enqueue`；`prio=30` 与 W->prio≥100 使 mix/equal 比较结果一致。
- 结论：**只要 S 上是我们的 payload，设备 walk 应完成 rb_erase 写原语 + 写
  FT+0x150，不会因结构/偏移/CFI 崩溃**。r5 panic 最可能是 S 内容不是 payload
  （QEMU 历史同类 miss 现场：`NULL pointer dereference at 0x38`，即
  `lock->waiters.rb_leftmost=0` 后 `rt_mutex_top_waiter` 读 `w->lock` 解引用 0+0x38）。

### 1.3 设备 payload 布局核对（GL_HDR=0，双副本）

- head 区 payload[0..16063]→S..S+0x3EBF；frag 区 payload[16064..32447]→S..S+0x3FFF
  （当 frag 作为 order-2 块拿到 S）。关键字段均在 S+0x0000..S+0x1890 内（<0x3EC0），
  且两次 `gl_build_page` 都建相同内容：marker@0、pair10 lock@0xE00/owner@0xE18、
  pair waiter@0xE80/lock+0x38@0xEB8/prio+0x50@0xED0、donor@0x1000（+0x28/+0x140/
  +0x148）、FT@0x1400（+0x28/+0x118/+0x11c/+0x13c/+0x140/+0x148/+0x150=PRV=S+0x1800）、
  PRV 区（0x1800 起全 0）。
- `rb_erase_cached` case（左孩子=target、右孩子=0、pc=S）：`*(target)=S`；
  `parent=S`；读 `S+0x10=0` ≠ 旧 node → 写 `S+0x8=target`；S+0x8/0x10 均在清零区。

---

## 2. 根因证据与 zone/slab 事实

### 2.1 QEMU capture 延迟（v8..v12 同一代码路径）

| 日志 | peeks | hit socket |
|---|---|---|
| v9-neg / v9-r2 / v9-r3 | 392 / 416 / 405 | 27 / 29 / 28 |
| v9-r1 / v9-hkipneg | 761 / 716 | 54 / 51 |
| v10-r1 / v10-d200 | 1220 / 1047 | 87 / 74 |
| v11-r1 / v11-d200 | 984 / 1012 | 70 / 72 |
| v12-r1 / v12-d200 | 800 / 754 | 57 / 53 |
| v8-r1..r10 | 388..1298 | 27..92 |

- QEMU 默认 `sysctl_wmem_max = SK_WMEM_MAX = SKB_TRUESIZE(256)*256 = 229376`
  （`net/core/sock.c:328`、`include/net/sock.h:2501-2505`），`SO_SNDBUF` 设 8MB 被截到
  229376，`sk_sndbuf=2×=458752`；一个大报文 truesize =
  `SKB_TRUESIZE(16064)+16384 = (16064+320+320)+16384 = 33088`
  （`sizeof(struct sk_buff)` 对齐 320，`skb_shared_info` 320）；第 14 条前
  `13×33088=430144 < 458752` 允许，第 15 条前 `14×33088=463232 ≥ 458752` 拒绝 ⇒
  **14 条/socket**，与日志 `peeks=800, hit socket=57`（57×14=798）吻合。
- 设备 `wmem_max=8388608`，`sk_sndbuf=16MB`；每 socket 2 小 + ≤6 大远低于限制。
- 即：即使 QEMU，S 也要等 350–1200+ 个报文（700–2400+ 个 order-2 块）才被 split。
  数量级与 A 的 1025 个 waiter 线程栈（16 KiB, order-2）+ pre/post 70 + ballast 16
  等低阶空块一致。

### 2.2 为什么 QEMU 稳过而 r5 panic

- 自身 order-1 竞争：tight spray 4096 个报文需 4096 个 sk_buff；`skbuff_head_cache`
  设备 slabinfo：320B、25 对象/2 页（order-1）。若启动无空闲对象，`unix_dgram_sendmsg`
  → `alloc_skb_with_frags` → `alloc_skb` 先 `kmem_cache_alloc_node(skbuff_head_cache,
  ...|__GFP_DMA)` 再 `kmalloc_reserve` data；close 后第一个页分配可能是 order-1 请求，
  当 free_area[1]/[2] 空时直接拆 S，把 S 低 8 KiB 变成 sk_buff slab；
- 后台 order-3 分配直接取 `free_area[3]` 头的 S（不看 free_area[2]）；真机后台
  fork/clone 与内核分配持续，窗口数百 ms 概率高；QEMU 空载。
- 设备 `/proc/buddyinfo`、`/proc/pagetypeinfo` 均 SELinux 拒绝（`ls` 也 EACCES）。

### 2.3 现有 R4 释放顺序关键事实

- 目标 slab（SL1，含 A 与 pre/post 成员）burst 后 FULL（36 对象）；kill A 后 A 的
  mm 对象由 `leak_mem_fd`（proc_mem_open mmgrab）保持分配。
- prefill 13 个 ballast push 在 open A memfd 之前完成：各 full slab 首个 free →
  `put_cpu_partial(s, slab, 1)`；mm_struct `s->size=896<1024` ⇒ `s->cpu_partial=13`
  （`mm/slub.c:3771-3802`），旧 `pobjects > 13`（严格大于，`slub.c:2478`）时
  `unfreeze_partials` 把链上冻结 slab（含可能已部分释放的目标）移到 node partial。
  之后 16 个 drain push 保证目标在 inuse=1 时已被 thaw 到 node partial（r5 guard 已证）。
- **推论**：70 个 pre/post 的 mm_struct 对象一旦开始 free，目标 slab 可能在几十次
  free 内 thaw 到 node partial（inuse>0），对所有 CPU 可见；在此之前若做 priming，
  后台 mm_struct 分配可污染其空槽导致 close 时 inuse>0。因此 priming 必须在
  **70+16 对象都还活着（目标 slab FULL）** 时做 ⇒ 需要 K2 的 fd pin deferred-free。

### 2.4 设备 zone 布局（rev2 修正；实测证据）

- 设备实测 `/proc/zoneinfo`（2026-12-17 多次）：
  - `Node 0, zone DMA`: `present 1488368`, `managed 1436852`（≈5.49 GiB）,
    `pages free ~30k`（空闲时约 119 MiB）, `min 2269 / low 10668 / high 12104` pages
    （low ≈ 42.7 MiB）；
  - `Node 0, zone Normal`: `present 0, managed 0`；`zone Movable`: `0`。
  ⇒ 本机 **只有 ZONE_DMA 一个 populated zone**（`arch/arm64/mm/init.c`
  `max_zone_dma_phys()`/`zone_size_config()` 的 `dma_zone_only` 语义决定；
  无论原因，zoneinfo 是运行时实测）。
- 源码事实：`__kmalloc_reserve()` 无条件 `flags |= __GFP_DMA`（`net/core/skbuff.c:141`）；
  `__alloc_skb` 的 sk_buff 元数据分配 `gfp_mask | __GFP_DMA` 且 `skbuff_head_cache`
  为 `SLAB_CACHE_DMA`；大报文 head data（16384B → kmalloc_large order-2）在 DMA zone；
  frag（`alloc_skb_with_frags` 用 `sk->sk_allocation=GFP_KERNEL_ACCOUNT`，无
  `__GFP_DMA`）走 `gfp_zone(GFP_KERNEL)`；由于 Normal managed=0，二者都落到 **同一个
  DMA zone**，且均为 `MIGRATE_UNMOVABLE`（GFP flags 无 `__GFP_MOVABLE`），落在与
  mm_struct slab 相同的 free lists。
- 因此“每个大报文 = 同一 zone 的 2 次 order-2 请求”在设备与 QEMU(-m 2048，内存全部
  <4 GiB→ZONE_DMA，Normal managed=0) 都成立；但 K3 仍显式读取 zoneinfo 并按
  populated zone 记账：**若 populated zone 数 != 1 则 fail-closed**
  （避免未来/换机出现 DMA/Normal 分裂时用错预算与 parity 假设；同时日志留证）。
- slab 几何实测（设备 `/proc/slabinfo`）：
  - `skbuff_head_cache`: 320B, 25 对象, 2 页/slab（order-1）；
  - `kmalloc-512`: 512B, 32 对象, 4 页/slab（**order-2**，不是 8 对象/页）；
  - `task_struct`: 3776B, 8 对象, 8 页/slab（order-3）；
  - `mm_struct`: 896B, 36 对象, 8 页/slab（order-3）；
  - `kmalloc-8k`: 8192B, 4 对象, 8 页/slab（order-3）；`kmalloc-1k`: 32 对象/8 页。

### 2.5 释放时序事实（rev2 补充）

- 内核栈：`CONFIG_THREAD_INFO_IN_TASK=y`、`!CONFIG_VMAP_STACK`、`THREAD_SIZE_ORDER=2`
  → `alloc_pages_node(order=2)`；`stack_refcount=1`，任务以 `TASK_DEAD` 被调度走时
  `finish_task_switch` 调 `put_task_stack(prev)` → refcount 0 → `release_task_stack` →
  `free_thread_stack` → `__free_pages(page,2)`（`kernel/sched/core.c:3540`、
  `kernel/fork.c:370-388`）。子进程都 pin 在 CPU2，父进程在其后运行 ⇒ waitpid 返回前
  栈已释放（发生在 K2-c 阶段，早于 priming）。
- task_struct：`release_task()` 在 waitpid/reap 时 `call_rcu(&p->rcu,
  delayed_put_task_struct)`（`kernel/exit.c:175-225`），RCU 回调里才
  `__put_task_struct` → `free_task` → `free_task_struct`；空出的 task_struct slab
  （order-3）异步归还 buddy。K2-c 后必须留 RCU settle 时间（见 K2-f）。
- `struct file`/pgd：K2-d/e 的 `close(fd)` 在 `mem_release`(mmdrop→__mmdrop→
  `mm_free_pgd`→`free_mm`) 之外还释放 86 个 `struct file`（filp 320B/25 对象/2 页，
  order-1）；86 个 pgd 页（order-0）在 `__mmdrop` 释放。最坏情况 86 个 order-0 若
  大量合并可成 ~21 个 order-2 块（加上 filp slab 释放），会使 S 在 priming 后晚
  ~10–20 个报文被 split；已计入期望/阈值（见 §4），不再是“1–2 个报文”。

---

## 3. R6 修复方案

改动文件：`exploit/tools/ksnitch.c`（K1）、`exploit/tools/ghostlock.c`（K2/K3 与
release window 重排）、`exploit/Makefile`（一般不需要改；仅若新增编译宏/目标）。
**K2/K3 启用条件**：`GL_FIXED_GEOM && GL_FORCE_UNIX_SPRAY && GL_SPRAY_ORDER3 &&
!GL_S2_INTEGRATION`（设备 dev-unix-null、QEMU scap-null/-d200/-neg/-hkipneg 都满足；
`ghostlock-dev-unix-nosym` 含 GL_S2_INTEGRATION，保持原逻辑编译通过；其它目标不影响）。

### K1（必需）：ksnitch 成功时先 `drop_pile()` 再发布 state=1

`exploit/tools/ksnitch.c` `model_ok` 分支（当前 success 路径保留 1024 waiter 线程）：

```c
if (model_ok) {
    free(slow); free(cand); free(cons);
    munmap(arena, arena_len);
    /* R6: join 1024 waiter 线程，释放其内核栈（order-2）与用户栈；
     * leader 线程继续在 start_ksnitch_child 的 park 循环中持有 mm。 */
    drop_pile();
    if (g_shared_mm_result && g_shared_mm_state) {
        *g_shared_mm_result = best;
        __atomic_store_n(g_shared_mm_state, 1, __ATOMIC_RELEASE);
    }
    printf("[ks] MM_LEAKED=%#llx\n", (unsigned long long)best);
}
```

- 生命周期：leader 线程在 `start_ksnitch_child()` 中 `state==1` 后进入
  `for(;;) usleep(2000)` park（`ghostlock.c:2630-2658`），保持 `mm_users=1`；waiter
  线程退出只把 mm_users 1025→1，不改 mm 地址/slab，`mm->owner`（leader）不变；
  `get_task_mm`/`proc_mem_open` 为 mmget+mmgrab+mmput，mm 生命周期仍由 leader +
  release 时 open 的 `leak_mem_fd` 保证；release 仍 `open memfd → kill A →
  2×drop_active_mm → close`。
- 失败路径早已 `drop_pile()`，wake+join 语义在本内核已验证；对 B 同样生效（B leader
  仍 park，后由 `state==2` 触发 proof；`mm->owner` 唯一）。
- 更新 `ksnitch.c:975-995` 过时注释；日志变 `leaker early pin: 1 of 1 thread(s)`
  （`nthr>0 && npin==nthr` 仍通过）。K1 为必需：否则 kill A 时集中释放 1025 个 order-2
  栈，最小 priming 预算（N=512→1024 个 order-2）覆盖不了。

### K2：deferred mm-free + 显式计数 + RCU settle + occ stop/join

位置：`ghostlock.c` fixed release window（现约 5044-5180 行）。

#### K2-a/b：打开 fd（先检查全部 alive，不静默 skip）

- 70 个窗口对象：按现有 `win_first=0..win_last=70`（`a_pos_fixed=pre_count=35`），
  跳过 `a_pos`，应恰好 70 个：`pre[0..34]` 与 `post[0..34]`。先遍历收集/校验：
  - 每个 ref 存在、`pid > 0`、`mem_fd == -1`（GL_NO_SHRINK 下初值 -1）；数量必须 ==70
    且索引映射与现有公式一致；缺一/重复/已有 fd → 打印明细并 `ABORT-CAPTURE-PREP`。
  - 对每个 `r`：`r->mem_fd = open_mem(r->pid)`；若 <0：打印 pid/errno 并 fail-closed。
- 16 个 drain ballast：`idx(k)=1+(GL_FIXED_PREFILL+k)*objects_per_slab, k=0..15`
  （max `1+28*36=1009<1152`）；先校验 `g_ballast && idx<g_ballast_n &&
  pid>0 && mem_fd==-1`，数量必须 ==16；逐个 `drain_fds[k]=open_mem(pid)`；失败
  fail-closed。

#### K2-c：kill+waitpid 这些 70+16 个孩子（mm 对象由 fd 钉住）

- 对 70 个窗口 ref 与 16 个 ballast：`kill(pid, SIGKILL); waitpid(pid,NULL,0);`
  （kill/waitpid 失败/非正常退出可打印但不致命；对象仍在 fd 上），然后把 `pid=-1`
  （仅用于 dead 标记；后续关闭按 ref 数组/`drain_fds` 索引，不再看 pid）。
- 此时：
  - 70+16 孩子的内核栈已在其 TASK_DEAD 切换时释放；用户 VMA/页表在 `__mmput` 释放；
  - 其 mm_struct 对象仍 allocated（`mm_count=1` 仅 fd；`mm_users=0`），目标 slab
    保持 **FULL inuse=36**，不在任何 partial 链上；
  - A 的 mm 对象由 `leak_mem_fd` 钉住。

#### K2-d（新增）：occ 线程 stop/join（消除 CPU2 抢占、栈在 priming 前释放）

- 现有 `occ_start` 于 release 前启动 8 个 `cpu_occupier`（每 CPU 一个，CPU2 一个），
  循环 `sched_yield(); usleep(500)`，现于 5486 行才停。其设计用途是覆盖 leaker 退出
  窗口、让各 CPU 切到我们的 mm 以清 active_mm borrow；此处 2×`drop_active_mm` 已
  完成、A 已死，目的已达到。
- 在 K2-c 之后、K2-e 之前：`__atomic_store_n(&g_occ_stop,1); for(i<occ_made)
  pthread_join(occ_tids[i],NULL); occ_made=0;`（仅新 macro 门控的 fixed 路径）。
  之后原 5486 的 stop/join 因 `occ_made==0` 变 no-op（只保留 g_occ_stop=1 写）。
- 效果：去除 CPU2 上与我们竞争的同一进程线程；8 个 occ 线程的 order-2 内核栈在
  priming 前释放、被 priming 排空；其 `pthread_join` 不发生 mm_struct 调用。

#### K2-e：RCU settle（500 ms）

- `usleep(500000);` 并 `fflush`；位于 K2-c 之后、K3 之前（目标仍 FULL、fds 仍持）。
- 目的：让 K2-c 中 waitpid/reap 的 86 个孩子经 `call_rcu(delayed_put_task_struct)`
  异步释放的 task_struct（order-3 slab 可能整 slab 归还 buddy）在 priming 前完成；
  shape/prewarm/priming 本身还会再提供数百 ms。残余在 close(A) 之后发生的 RCU 释放
  只会在 S 前面插入 order-3 decoy，每个 decoy 约让命中晚 1 个报文。
- 日志：`[reclaim] capture-prep: rcu-settle 500ms`。

#### K3：capture-prep（在 K2-c/occ-stop/RCU-settle 之后，K2-close 之前；目标 slab FULL）

##### K3-0：shape（设备 build 真实执行；QEMU no-op）

```c
if (order3_shape_mem(GL_SHAPE_MB) != 0) {
    printf("[groom] ABORT-CAPTURE-PREP: shape %dMB refused ...\n", ...);
    fflush(stdout);
    exit(5);
}
```
- 设备 `GL_SHAPE_MB=128`：mmap/touch/munmap 128 MiB anon（已在 r5 把 MemFree
  41620→163108 kB）；拒绝条件 MemFree<16MB 或 MemAvailable<256MB（`ghostlock.c:
  1714-1758`）→ 现在直接 fail-closed（不再静默继续）；目标 slab FULL，无 mm_struct/
  order-3 分配，安全。
- QEMU build `order3_shape_mem` 为 no-op（`#ifndef GL_DEVICE_BUILD` return 0）。

##### K3-1：读取 zoneinfo/wmem_max 并校验（目标 FULL 阶段）

- 新 helper（设备与 QEMU 通用）解析 `/proc/zoneinfo`，统计 `managed>0` 的 zone 数、
  每个 zone 的 name/`pages free`/`low`（p5-9 行，单位 pages×4 KiB）。
  - 要求 populated zone 数 **== 1**；否则打印各 zone 信息并 fail-closed exit(5)。
    （当前设备/QEMU 均单 DMA zone，见 §2.4。）
  - 记录 `zone_free_kB = pages_free*4`、`zone_low_kB = low*4`；
    `reserve_kB = max(64*1024, zone_low_kB + 20*1024)`。
- 读 `/proc/sys/net/core/wmem_max`（失败则 fail-closed）：`wmem_max`（设备 8 MiB，
  QEMU 默认 229376）；`sk_sndbuf_est = 2*wmem_max`（our setsockopt min(val,wmem_max)*2）。
  校验 `2*832 + 6*33088 = 200192 < sk_sndbuf_est`，否则 fail-closed。
- 以上读文件都在 priming 之前（目标 FULL），其 seq_file/struct file 分配不构成风险
  （随后 priming 会排空低阶块）。

##### K3-2：skbuff_head_cache 预暖（`spray_sockets[0]`）

- `spray_sockets[0]` 在 `GL_SPRAY_ORDER3` 下确实空闲：`prefill_dma_cache()` 在
  `ghostlock.c:2292-2300` 提前返回 0，`send_prefill()` 不被调用；tight spray/capture
  只用 `spray_sockets[1]`。
- 算法（每 socket 批量，减少 syscall 次数）：
  1. 512 个 socket 顺序，每个用 `sendmmsg(pair[0], mmsg[24], 24, MSG_DONTWAIT)`
     发 24 个 64B 小报文（iov 均指 64B 静态 buffer）；要求返回 24；共 **12288** 次
     `__alloc_skb`。失败/短发即 fail-closed。
  2. 每个 socket 用 `recvmmsg(pair[1], mmsg[22], 22, MSG_DONTWAIT, NULL)` 收 22 个
     （每 iov 128B）；要求返回 22；共 **11264** 次释放；FIFO 留下第 23、24 个
     （每 socket 2 live）。
- 保留对象全局分配下标为 `24i+22, 24i+23`，相邻活对象最大间隔 23：
  - `skbuff_head_cache` 25 对象/slab（order-1）：23<25 ⇒ 每 slab ≥1 live，全部
    partial；空闲 sk_buff = 12288−1024 = **11264**。
  - 64B 报文 data 大小 `SKB_DATA_ALIGN(64)+320=384` → `kmalloc-512`（**order-2**,
    32 对象/slab）：23<32 ⇒ 每 slab ≥1 live，也不归还页；全部 partial。
  - 预暖内存：skbuff slabs ≈492×8KB≈3.9MB；kmalloc-512 slabs ≈384×16KB≈6MB；
    live 小报文 data ≈0.85MB；合计 ~11MB。预暖的 skbuff/data slab 分配只消耗 buddy
    页，不释放页；随后 priming 排空低阶残留。
  - 每 socket 最终排队 2 小（~2×832B）+ priming ≤6 大（≤6×33088B）= ≤200192B <
    458752（QEMU）/16MB（设备），不 EAGAIN。
  - 预暖在 shape 后、priming 前；分配与 recv 都在 CPU2 主线程，与 tight spray 同 CPU。

##### K3-3：自适应 priming

- 在 shape + prewarm 之后、priming 之前读 zoneinfo 的当前 `pages free`：
  `rawN = (zone_free_kB - reserve_kB) / 36`（每大报文保守 36 KiB：32768B data +
  sk_buff/slab/对齐余量）。
  - 若 `rawN < 512`：打印 zone free/low/reserve/rawN，`ABORT-CAPTURE-PREP` exit(5)；
  - `N = min(rawN, 3072)`（3072 = 512 sockets × 6 大报文/socket）；
  - `free_pool_after_est = 11264 - N`；要求 ≥ `4096 + 2048 = 6144`（否则 fail-closed；
    对 N≤3072 恒为 ≥8192）。
- 分配：`q=N/512; r=N%512;` socket i 发 `k_i = q + (i<r)` 个 32448B 报文（q≤6；
  N=3072 时 k_i=6；N=512 时 k_i=1；断言 `0≤k_i≤6` 且 sum=N）。每个 socket 用
  `sendmmsg(pair[0], mmsg[k_i], k_i, MSG_DONTWAIT)`（每 iov 指向 `g_xattr_payload`，
  len=SPRAY_BYTES=32448），要求返回值严格 == k_i；否则打印已发数并 fail-closed。
  报文全部保持排队。
- 作用：每个大报文在同一 DMA/unmovable free list 做 2 次 order-2 分配（head/frag），
  连续 N 报文 2N 次分配先排空 `free_area[2]`；完整报文（2 请求）结束后 free_area[2]
  至多剩 0/1 块，orders 3+ 各阶至多 1 块（合并态下），N≤3072 覆盖最多 6144 次
  order-2 等效分配（96 MiB）。
- 日志（全部在 K2-close 之前完成/fflush）：
  - `[reclaim] capture-prep: zone=<name> free=<kB> low=<kB> reserve=<kB>`
  - `[reclaim] capture-prep: shape MemFree=<a> -> <b> kB`
  - `[reclaim] capture-prep: prewarm ok (12288 sent, 11264 drained, free_pool=11264)`
  - `[reclaim] capture-prep: prime N=<n> datagrams (per-socket q=<q> r=<r>, zone free before=<kB>)`
  - `[reclaim] capture-prep: free_pool_after_est=<v>`
- **priming 之后到 K2-close / close(A) / tight spray 之间不再读取 /proc（不读 meminfo/
  zoneinfo/buddyinfo）、不 printf/fflush、不 malloc**（G3 原则）。

##### K3-4：QEMU-only 诊断（可选，仅 `#ifndef GL_DEVICE_BUILD`）

- 在 priming **之前**（目标 FULL）打印 `buddy_free_order(2)`/`buddy_free_order(3)`
  （QEMU 可用 /proc/buddyinfo；设备不调用）。放在 shape/prewarm 之后、priming 之前；
  其 open/seq 分配由随后的 priming 覆盖。仅辅助确认机制，不作为验收硬条件。

#### K2-f：按序 close 70+16 fds（产生等价的 70 次窗口 free + 16 次 push）

- 遍历窗口 70 个 ref 数组（原 `win_first..win_last` 顺序，跳过 A）：`r->mem_fd`
  非负则 `close(fd)`，检查返回值（0 才计数），`r->mem_fd=-1`，`hit++`；要求
  `hit==70`，否则打印并 fail-closed？注意：此时 fds 已部分 close，目标 slab 状态
  已变；按 fail-closed 原则打印 `ABORT-CAPTURE-PREP` 并 exit(5)（不 close A、不 walk；
  退出时 PDEATHSIG 收孩子；残余 fd 由退出关闭，不触发 walk）。close 返回 0 在 Linux
  几乎必然（错误 fd 才会失败）。
- 再按 k=0..15 close `drain_fds[k]`，要求 16 次成功（`drain_pushes==16`）。
- 语义：`close → mem_release → mmdrop(1→0) → __mmdrop → mm_free_pgd → free_mm →
  kmem_cache_free(mm_cachep)` 在 CPU2 父进程上下文执行；70 次 free 的顺序/对象集合与
  r5 的 child-exit free 完全一致（A memfd 已是验证过的机制）；16 次 close 等价于原
  16 个 ballast push 的 `put_cpu_partial`。之后 `fixed_hit/fixed_drain_pushes` 打印
  保持 `released=70 ... drain pushes=16` 兼容现有验收。
- 之后：现有 Fix C pre-sample（`mm_slabinfo_read`，仅 GL_DEVICE_BUILD，紧邻 close A
  之前）→ `close(leak_mem_fd)` 最后 mmdrop → 目标 slab inuse 0 & node partial →
  discard_slab → 返回后直接 tight spray（无 printf/alloc）。K2 附带的 86 pgd 页/
  filp 释放发生在 close A 之前（§2.5），可能让 S 晚 ~10–20 个报文，已在阈值内。

### 临界窗口与可选 K4

- close(A) 后代码路径保持：`g_mm_*` 赋值、`if(g_s2_mode)`、`if(g_xattr_armed)` →
  `calls=0`（`GL_FORCE_UNIX_SPRAY` 不调 xattr syscall）→ 构建 16 个 mmsghdr/iov（纯
  用户态）→ `sendmmsg` 循环。无 syscall/printf/malloc。
- K4（可选）：在 close 前预构建 tight-spray 的 `mmsghdr/iov`，close 后直接
  sendmmsg；可由审查员决定是否纳入（非必需，收益为去掉数十 ns 用户态 memset）。
- tight spray 仍 `spray_sockets[1]`，capture 仍只扫 `[1]`；`spray_sockets[0]` 的
  预暖/priming 报文不参与扫描。

### 失败路径与设备安全

- 新增失败均为 `fflush` + `[groom] ABORT-CAPTURE-PREP: ...` + `exit(5)`：
  zone 数 !=1、zoneinfo/wmem_max 读失败、shape 拒绝、K2-a/b alive/open 失败、
  prewarm/prime 计数不符、rawN<512、free_pool 不足、close 计数不符。
- 发生时：70/16 孩子的 mm 对象至少部分仍被 fd 钉住（目标 slab 不可能被清空）；未
  close A memfd（若已开），未触发 walk；父进程退出后所有孩子（fork_sleeper、
  ksnitch A/B；B 尚未 harden、PDEATHSIG 有效）被 SIGKILL 清理；无 panic/重启/boot_id
  不变/marker 不创建。
- 现有窗口内既有 `for(;;) pause()`（open A memfd 失败、pre_count invariant、原
  drain_pushes 校验等）保持不变；RUNBOOK-R6 分别定义：exit(5)→capture EOF；
  pause→需人工停止 capture 并记录（本轮新失败不新增 pause）。
- `ABORT-NO-DISCARD`(exit 3)、`ABORT-NO-ORDER3`、guard 判据、成功判据不变。
- 不改动：`GL_WAITER_OFF=0x58`、`GL_CARRIER_LEN=0x108`、mcast carrier、
  `GL_FIXED_*` 几何/align/burst 判据、`GL_OFF_*`/`GL_TASK_HKIP_INDEX_OFF`、
  `gl_build_page` 载荷布局、HKIP/credential 链、`GL_PREWALK_DELAY_MS`。

---

## 4. QEMU 回归计划（实施后、上真机前）

1. 构建并记录 sha256（Makefile 目标）：
   - 设备：`ghostlock-dev-unix-null`
   - QEMU：`ghostlock-scap-null`、`ghostlock-scap-null-d200`
   - 编译矩阵回归（确认 K1/K2/K3 #ifdef 不破其它目标）：`ghostlock`、`ghostlock-memfd`、
     `ghostlock-dev-unix-nosym`（GL_S2_INTEGRATION，K2/K3 应被排除、保持原逻辑）、
     `ghostlock-scap-null-hkipneg`、`ghostlock-scap-null-neg`、`ksnitch`、
     `mm_reclaim_probe`、`order3_probe`（如涉及 ksnitch include）。
   - `scripts/verify-offsets.py` 110/110。
2. 新 initramfs：`build/initramfs-v13.cpio.gz` / `build/initramfs-v13-d200.cpio.gz`
   （`scripts/mk-initramfs.sh` + `work/tmp/replace-cpio.py`；保留 v12 不覆盖；核对内嵌
   exploit sha256 与构建产物 MATCH）。
3. `work/tmp/run-v13-qemu.sh`（顺序 r1 + d200，不并发）：
   - 早停 pattern 增加 `ABORT-CAPTURE-PREP`、`ABORT-NO-DISCARD` 及新增 abort 行；
   - 统计解析：`leaker early pin: ...`、`capture-prep: prewarm ok`、
     `capture-prep: prime N=...`、`capture] unix scan: peeks=... hit socket=...`、
     `hit_copy=`、`discard guard`、`fixed window`、`spray armed`、`tight spray`；
   - 超时预算覆盖 24k 小报文 sendmmsg/recvmmsg + priming（TCG 预计数秒~数十秒）；记录
     elapsed，防止把 hang 当 timeout。
4. 通过条件（两次 r1/d200 均须满足）：
   - outcome=SUCCESS；`B_PROOF_MARKER stage=1 uid=0 euid=0`；`HKIP-PID0-VERIFY ... PASS`；
     `write2/3 rc=0/0`；无 `Kernel panic`/`BUG:`/`Unable to handle`；
   - `leaker early pin: 1 of 1 thread(s)`；A/B 均 `[ks] MM_LEAKED`；
   - `capture-prep: prewarm ok`（free_pool=11264）、`prime N=...`（512≤N≤3072）；
   - `fixed window: released=70 ... drain pushes=16`；
   - `discard guard: mm slabs A -> A-1 ok=1` 且 `total_objects` 降 36（验证 K2
     deferred-free 与 r5 discard 等价）；
   - `spray armed=1`；`tight spray: af_unix=4096`；
   - **capture 延迟硬门**：`peeks <= 64` 且 `hit socket <= 4`（基线 v9–v12：
     peeks 392..1298 / hit socket 27..92）；记录 `hit_copy`。若命中虽成功但 peeks>
     64 → 停止分析（不放松门限直接上真机）。
   - 若 K2 导致 guard 失败、或 peeks 不降、或任何 panic → 停止，更新分析/方案再审查。

## 5. 真机 r6 计划（QEMU ACCEPT 后）

- 新 runbook `handoff/RUNBOOK-R6.md`（不覆盖 RUNBOOK-R5/r2-r5 日志）：
  - 二进制 sha（新 `ghostlock-dev-unix-null`）、日志名
    `/data/local/tmp/gl-full-r6.log`、`work/logs/dev-v8-full-r6.{raw,log,capture.out}`；
  - 预检增加：`/proc/sys/net/core/wmem_max`、`ulimit -n`、`/proc/zoneinfo`
    （记录 DMA/Normal/Movable 的 managed/free/low）、无残留 marker/proof/gl 进程；
  - READY 握手、运行期只看主机日志、不轮询设备、仅 USB serial、panic 即停等纪律与 R5
    相同；
  - 成功判据：`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
    `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/ADB 断连；且出现
    `leaker early pin: 1 of 1`、`capture-prep`（zone/prewarm/prime N≥512）、
    `fixed window released=70 ... drain pushes=16`、guard `ok=1` 且 total_objects 降
    ≥36、`spray armed=1`、`tight spray: af_unix=4096`，并记录
    `[capture] unix scan: peeks=... hit socket=...` 与 QEMU 对比；
  - 失败判读：`ABORT-CAPTURE-PREP`（exit 5，capture EOF）→ 记录具体行并停止分析；
    pause 型 fail-closed → 人工停 capture 并记录；`ABORT-NO-DISCARD`/`ABORT-NO-ORDER3`
    /panic 同 R5 纪律；成功即停（不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot）。
- 证据/文档同步：`notes/EVIDENCE.md`（记录本次分析/方案审查与 R6 结果）、
  `notes/CURRENT-STATE.md`、`handoff/`（FILES-AND-REVIEW/PROGRESS/RUNBOOK-R6）。

## 6. 请审查员重点检查的问题

1. **zone/head/frag**：§2.4 用设备 `/proc/zoneinfo` 证明本机仅 DMA 单 populated zone
   （Normal/Movable managed=0），因此 head(`__GFP_DMA`) 与 frag(GFP_KERNEL_ACCOUNT) 在同一
   zone/unmovable；K3 仍要求 zone 数==1 否则 fail-closed。这个结论与 `__kmalloc_reserve`
   / `alloc_skb_with_frags`/`gfp_zone` 源码是否一致？QEMU `-m 2048` 是否也单 zone？
2. **K1 必需项**：ksnitch success drop_pile 的生命周期/owner/日志影响；对
   `mm_reclaim_probe`/standalone ksnitch/其它 targets 的影响。
3. **K2**：70/16 映射与计数检查、open_mem→kill→close 语义与 r5 等价性、目标 slab 在
   K3 期间保持 FULL 的证明、K2-d occ stop/join 提前是否影响 active_mm borrow 清理
   （2×drop_active_mm 已完成；孩子全部 pin CPU2）、K2-e RCU 500ms 是否足够/是否需要
   更长、post-priming pgd/filp 释放的量化、exit(5) 与既有 pause 的混合处理。
4. **K3**：zoneinfo/wmem_max 解析与单 zone fail-closed；shape 拒绝 fail-closed；预暖
   24/keep2 的 12288/1024/11264 与最大间隔 23 论证；kmalloc-512 order-2 32/slab 说明；
   N 公式/上下限/sendmmsg 严格计数/每 socket 容量（2 小 + ≤6 大 = 200192B < 458752B）；
   priming 后 free_area[2] 状态与“free_pool 余量 ≥6144”检查；priming 后到 close(A)
   不得 /proc/printf 的约束；QEMU-only buddyinfo 诊断位置。
5. **QEMU 门限**：peeks ≤64 && hit socket ≤4 是否合理（计入 K2-d/e 的 pgd/filp 释放与
   RCU 残余）；run-v13 早停/统计/超时；是否还需要 -m 更大内存的 QEMU 运行（本机单 zone
   下 -m 6144 是否可行/必要？）。
6. **文档/runbook/构建矩阵/commit 纪律**：是否完整；有无遗漏的安全边界或回滚风险。
