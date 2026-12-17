# 真机 v8 R6 方案：r5 PI walk panic 的确定性 capture 修复（rev4，紧凑 4KB 模板 + 全池消耗 + 垫片证明 + prefetch 预暖；待复核）

日期：2026-12-18
前置：r5 真机（`ghostlock-dev-unix-null` sha
`0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`）在首次 PI walk 处
kernel panic（`notes/EVIDENCE.md` §九·三十四 §11、`work/logs/dev-v8-full-r5.log`）。
已停止，未重试；R5 基线快照已提交（git `5b5dc6`）。当前 HEAD `b41ad81` 为被拒的 rev3；
本 rev4 **尚未实施任何源码改动**（按约定，先两名独立审查 ACCEPT 后再改代码）。

> rev4 相对 rev3 的**根本改动**（针对 rev3 两名审查员的 P0 全量重做）：
>
> 1. **紧凑 4KB fake page 模板**：所有 walk 访问的字段（fake task T、11 对 lock/waiter、
>    哨兵 PRV、readback 字段）压进单页 0..0x9FF；48832B 报文在每个 4KB 边界各复制一份
>    （head 区 4 个 + frag 区 8 个）。任意 order（order-0/1/2/3）与任意 head/frag/fallback
>    4KB 页落在 S 都是合法页。**彻底消除 rev3 P0-1「order-3 frag 静默退化 order-0 后
>    payload 不完整」**。
> 2. **不再声称 S 在链表头/短阶梯**：证明改为「**消耗整个可分配真实池 F_a**」。priming
>    把可分配池（`A = free - CmaFree - nr_highatomic`）压到受控值；close(A) 前用交替
>    madvise 造出一批 **order≤2 的 MOVABLE 空闲垫片 C**（实测 8192 页 → 8016 页 order-0）。
>    tight 48832 报文（head order-2 + frag order-3，每报文固定消耗 12 页真实池）会把
>    U/M/R 三类、order3..10、已合并/未合并/head-insert/tail-insert 的**全部真实池**
>    （含 S）消费掉；垫片 order≤2 在 fallback 里优先级低于任何 order≥3 块（S 恒为
>    order≥3），故 S 被取走前垫片**一页都不会被消耗**，水位始终满足 fastpath LOW。
>    要消耗的报文数上界 = `ceil(F_a/12)+1`，由运行时实测推导 M（约 device 1.2k、
>    QEMU ~0.5k），而不是拍脑袋 2048。**关掉 rev3 的 tail 插入/合并/fallback pageblock/
>    水位 min 保留全部 P0**。
> 3. **skbuff_head_cache 预暖**：tight 每报文先分配 1 个 `sk_buff`（order-1 slab），若预暖
>    不足，新的 slab 页分配可能先把 S 拆成 order-1 块（非 payload）→ panic。新增两阶段
>    小报文预暖（512 对 socket × 16 发 / 14 收，留 1024 live，slabinfo 实测 free≈7168），
>    并用规划到的 M 校验 `num_objs-active_objs >= M+1024`。QEMU 实测发 600 条 48832B
>    后 skbuff slab 数不增（335→335）。**解决 rev3 未覆盖的 order-1 slab 抢 S 漏洞。**
> 4. 其余 P0/P1：显式 memcg（根 cgroup/未挂载校验）、watermark 公式逐项对齐
>    （cma/highatomic/reserve/vmstat threshold/PCP）、`__GFP_NORETRY` 早退、K2 memfd
>    deferred-free 顺序、occ/RCU、QEMU harness 对齐设备 sysctl、abort/exit 安全。
>
> 注意：rev4 **不需要** rev3 的 256MiB shape、两阶段 skbuff 大报文 priming/tight 变化、
> ashmem/pipe 载体、order-3 prewarm 池 N 公式。rev4 的 tight 仍是 48832B AF_UNIX
> datagram，但数量 M **运行时计算**（不是固定 2048），并且**不存在第二 burst**。

---

## 0. 本次新增的实测/实验证据（均为只读或 QEMU；未动源码）

### 0.1 设备侧（只读查询，2026-12-18，未运行 exploit）

- `/proc/zoneinfo`（唯一 populated zone：DMA；Normal/Movable managed=0）：
  * `pages free` 在 71.5k..110.9k 页之间波动（286..444MB）；`managed 1436852`；
    `min 2269` `low 10668` `high 12104` `protection: (0,0,0)`；
  * **`nr_highatomic 11264`**（=11 个 pageblock，44MB；watermark 对普通分配会扣除它，
    rev3 预算未计入——这是 r5 期间 free 看似够但 fastpath 可能已失效/走 slowpath 或
    order-3 NORETRY 失败退化 order-0 的重要来源）；
  * pagesets：每 CPU `high: 378 batch: 63`；`vm stats threshold: 56`。
  * 反推设备 watermark sysctl（scale_factor 默认 10）：
    `delta = high-low = 1436 = managed*10/10000`；
    `extra_free_kbytes ≈ (low-min-delta)*4 = 6963*4 = 27852 kB`（近似值：extra 项按
    `zone_managed/vm_total_pages` 缩放，实际取整略小）；`min_free_kbytes ∈ [9076,9079]`
    （取 9078）。用于 QEMU harness 对齐，QEMU 上再用 scale_factor 校准到设备 low（§4.5）。
- `/proc/meminfo`：`MemFree 406556 kB`、`MemAvailable 2411212 kB`、
  `CmaTotal 1024000 kB`、`CmaFree 196..5824 kB`（=49..1456 页；运行时会变，必须实时读）。
- `/proc/sys/net/core/{wmem_max,rmem_max}` 均可读，值 **8388608**。
- `ulimit -n` = `ulimit -Hn` = **32768**。
- `/proc/self/cgroup` 含 `5:memory:/`（根 memory cgroup）；
  `/dev/memcg/memory.limit_in_bytes` 与 `memory.kmem.limit_in_bytes` 均为
  `9223372036854771712`，`memory.kmem.usage_in_bytes=0`。内核
  `memcg_kmem_charge()` 对 root memcg 直接 return 0（`mm/memcontrol.c:2485`），
  故本进程 `__GFP_ACCOUNT` 分配不会因 memcg 失败。
- `/dev/ashmem` crw-rw-rw- `ashmem_device`，uid 2000 **可 open**（但 rev4 不使用 ashmem）。
  `/dev/ion` 为 system:system 664，shell 无写权限且 SELinux 会拦（不依赖）。
- `/proc/slabinfo`：
  * `skbuff_head_cache 320B 25 obj/slab 2 pages/slab`（order-1）；
  * `mm_struct 896B 36 obj/slab 8 pages/slab`（order-3）；
  * `dma-kmalloc-512 512B 32 obj/slab 4 pages/slab`（order-2）；
  * `dma-kmalloc-4k 4096B 8 obj/slab 8 pages/slab`（order-3）。
  * 实例：`skbuff_head_cache 3815/3975`（free=160）→ 必须预暖。
- `stat` 读 `/proc/self/status` 的 CapEff=0；`/proc/buddyinfo`、`/proc/pagetypeinfo`、
  `/proc/vmstat`、`/proc/kpageflags` 仍被 SELinux 拒读；`/proc/zoneinfo`、`/proc/meminfo`、
  `/proc/slabinfo`、`/proc/sys/net/core/{w,r}mem_max` 可读。

### 0.2 QEMU 诊断（本次运行，未改源码）

1. **S 的 pageblock 类型 / zone 状态**（基于现有 v12 流程 + `GL_HOLD_AFTER_SPRAY=240`
   的临时构建 `work/tmp/gl-diag`，QEMU gdb 在 HOLD 点读 struct page/pageblock/usemap）：
   - target S=0xffffffd5f3db8000；`struct page` flags=0x40020000、ref=1、mapping=0、
     PG_head（说明被我们某条 skb 的 compound 页拿到；页面首字=marker）。
   - pfn=0xb3d58，section=2，`get_pfnblock_migratetype` 位图实测 **mt=0 (UNMOVABLE)**。
   - zone（DMA）当时 watermark: min=1393, low=1878, high=2363, highatomic=0；
     各 order `free_area[o].nr_free`（全 migratetype 合计）：
     o0=542, o1=352, o2=270, o3=94, o4=25, o5=14, o6=10, o7=7, o8=7, o9=3, o10=377。
     fa[3][U/M/R] 首节点均为 `private(order)=3`、ref=0、正常挂在链表。
     结论：QEMU 里 r5 失败不在 S 的类型；r5 真机失败最可能的两个原因
     （a）设备 highatomic=11264 下 order-3 NORETRY 走慢路径/退化 order-0，而 32448B
     payload 的 fake page 跨两个 4KB 页，order-0 页只覆盖一部分 → walk 踩空；
     （b）S 的 pageblock 为 MOVABLE/RECLAIMABLE 或位于长链表尾，4096 条 order-2 报文
     在 8192 次 order-2 请求内吃不完 500MB 的 M/R 真实池。rev4 对两者都给出闭式。
2. **垫片可行性（QEMU root 读 /proc/pagetypeinfo，commands 见 `work/tmp/pt_test.c`）**：
   - anon 64MB（16384 页）顺序 touch（单线程）后 `madvise(MADV_DONTNEED)` 奇数页
     （8192 页）：pagetypeinfo 显示 `DMA, type Movable` 的 order0 从 0→**8016**，
     order1 仅 1，order2+ 无新增；pageblock 类型计数不变（U 6/M 504/R 2）。
     => 交替 madvise 产生 order0/1 MOVABLE 垫片（PCP 约 176 页不计入）。
   - 16064B AF_UNIX 报文（每报文 head data 16KB=order-2；512 对 socket 每对 4 条，
     共 2048 条）发送后：U pageblock 数 6→24（+18，fallback 偷 order-10 Movable 后
     `change_pageblock_range` 转 UNMOVABLE）；释放一半 socket（2048 个 order-2 块=8192
     页）后：U order2 从 1→**2049**，order3+ 无新增。=> 报文/页块按 socket 交替释放能
     得到干净 order-2 的 U 空闲块；同时验证被 fallback 偷的 M order-10 块确实被转 U。
3. **skbuff_head_cache 预暖**（`work/tmp/prewarm_test.c`，QEMU）：
   - 512 对 socket × 16 条 128B 小报文（共 8192）→ 每对 recv 14（留 2 live=1024）：
     `skbuff_head_cache active=1331 num=8375`（free=7044，slab=335）；
     `dma-kmalloc-512 active=1360 num=8416`（slab=263）。
   - 随后用 128 对新 socket 发 600 条 48832B：`skbuff_head_cache` num/slab 数
     **仍为 8375/335（无新 slab 页分配）**，active 1331→1815。
   - QEMU `/proc/self/cgroup` 无 memory 行；`CmaTotal/CmaFree` 均打印 0 kB。

---

## 1. rev3 审查 P0 在 rev4 中的闭合方式（逐条）

| rev3 缺陷 | rev4 处理 |
|---|---|
| `__free_one_page` tail 插入/高阶合并导致 S 不在链表头，tight 2048 吃完 | 不依赖链表位置。证明改为：可分配真实池所有块（U/M/R、任意 order≥3、任意合并形态）在 `F_a` 页以内；每报文在 S 被取走前**必然**从真实池分配 `4+8=12` 页（head order-2 + frag order-3）；`M > F_a/12` 报文内必取到 S。tail/合并只会改变同一池内顺序，不影响总页数上界。 |
| order-3 frag `__GFP_NORETRY` 失败后 `alloc_skb_with_frags` 静默退化 8×order-0，rev3 payload 跨页失效 | 紧凑模板**每个 4KB 边界一份完整 fake page**；order-0 页落在 S 页也完全有效。且证明在 S 被取走前 frag order-3 **不会失败**（watermark fastpath 通过 + `__zone_watermark_ok` 循环必然看到 order≥3 的 S 块）；order-0 退化只可能发生在 S 已被取走之后，无害。 |
| `__GFP_ACCOUNT` memcg 可能使分配失败并释放页 | 运行时校验：`/proc/self/cgroup` 无 memory 行，或 memory 行路径为 `/`（root memcg，`memcg_kmem_charge` 直接返回 0）；否则 ABORT exit(5)。设备实测 root；QEMU 未挂 memory。 |
| 水位：CMA/highatomic/lowmem_reserve/PCP 未算；`__zone_watermark_ok` order>0 还需 order≥3 适合块 | 显式定义 `A = pages_free - CmaFree_pages - nr_highatomic`（与内核 fastpath 扣除项逐项一致，lowmem_reserve=protection[0]=0 计入）；垫片 C 保证 S 取走前 `A >= C > low + reserve + 6151`，且 S 本身即为 U/M/R 链表中 order≥3 块，second condition 恒真 → 每个报文 head/frag 均走 fastpath LOW 成功，不触发 slowpath/kswapd/direct reclaim/compaction。 |
| migratetype 为 MOVABLE/RECLAIMABLE 时 fallback 按最高阶扫描，S 被高阶块压后 | 我们的 tight 就消耗所有真实池：U 直接扫描/head order-2 直接扫描 + 两类 fallback 都只会取出真实池的页（≤F_a）；垫片 order≤2 在 fallback 中排在任何 order≥3 块之后，S（order≥3）取走前垫片不被消耗。U/M/R 三型均被覆盖（QEMU 将用 GDB 强制改 S pageblock 类型验证）。 |
| 设备不可读 buddyinfo，tight 用 zoneinfo/meminfo 读不到当前池 | 不需要读 buddy 结构；只用可读的 zoneinfo（free/low/min/highatomic/protection/pageset high/batch/threshold）+ meminfo（CmaFree）+ slabinfo（skbuff free/mm guard）。 |
| guard 假阳性、active_objs、prefetch 池语义 | guard 保持 slabs 降≥1 且 total_objects 降≥36，新增 active_objs 降≥1；prewarm 只为 sk_buff 对象，直接用 slabinfo `num_objs-active_objs >= M+1024`（node partial free 的下界语义见 mm/slub.c get_slabinfo）。 |
| 70 refs/occ/RCU/K2 顺序、RLIMIT、日志位置、第二 burst、ABORT EOF | 见 §4/§5/§6；M 计算完成后 close(A)→sendmmsg 之间无任何 syscall/printf/malloc；ABORT exit(5/6) 在 RUNBOOK 定义人工停 capture。 |

---

## 2. 紧凑 4KB fake page 模板（仅 `GL_R6_CAPTURE_PREP` 构建）

### 2.1 单 fake task T 同时充当 owner 与被 boost 的 pi_task（简化 donor/pair 布局）

设备默认 `g_hw_futex_pi_enabled=1` 仅有 SUPPORT 位，`is_hw_futex_pi_enabled()==false`；
QEMU 同（既有 capture 一直工作）。此时：
- `rt_mutex_setprio(p, pi_task)` 的 `prio = min(p->normal_prio, pi_task->prio)`；
  `rt_mutex_mix_prio_equal` 只比较 `prio == p->prio && !dl_prio(prio)`。
- 若让 `pi_task == p == T`（T 同时是 lock->owner，且 forged waiter 的 `task` 字段
  也是 T），取 `T->prio=140`，`T->normal_prio=90`：
  `prio=min(90,140)=90`（RT），旧 `oldprio=140` → `prio != oldprio`，
  走 `rt_prio(prio)` 分支写 `T->sched_class = &rt_sched_class`（capture 值），
  `T->prio=90`；`check_class_changed(rq,T,PRV,140)` 读 `*(PRV+0x90)==0`（skip
  switched_from），调用 `p->sched_class->switched_to` = `rt_sched_class->switched_to`
  = `switched_to_rt`，其 `task_on_rq_queued(p)` 读 `T->on_rq=0` 即返回。
- 对 owner=0 的写 pair（0/6/1/3/4/9）：`[9]` 调
  `wake_up_process(rt_mutex_top_waiter(lock)->task)`，此时 top waiter 为 forged waiter，
  `task=T`；`try_to_wake_up(T)` 先 `raw_spin_lock_irqsave(&T->pi_lock)`，再读
  `T->state`（0）→ 立即 `goto out` 解锁返回。因此 T 的 `pi_lock`（设备 0x87c /
  QEMU 0x974）、`state`（0x18）位于模板内且为 0 即可。
- `rt_mutex_adjust_prio(FT)` 需要 `task_has_pi_waiters(T)` 为真才能进入 owner 分支：
  `[11] rt_mutex_dequeue_pi(T, prerequeue_top_waiter=W0)`（T->pi_waiters 初始空，
  W0->pi_tree_entry 为 0，rb_erase 将其清成空树并执行 `RB_CLEAR_NODE(W0+0x18)`；
  既有 QEMU v12 diff 显示 `0xE98` 变成指向自身即此步）+ `rt_mutex_enqueue_pi(T, forged)`
  （树根 0 → rb_link 设 `T+pi_waiters.rb_node=&forged.pi_tree_entry`，leftmost 同），
  于是 `task_top_pi_waiter(T)->task` = forged waiter 的 `task` 字段 = T（自指）。
  `rt_mutex_adjust_prio_chain` 走完 `rt_mutex_setprio` 后 `task_blocked_on_lock(T)` 读
  `T->pi_blocked_on`（0）→ NULL → `out_put_task` → `put_task_struct(T)`（usage 0x100→0xFF? 
  之前 get_task_struct 0x101→0x100）安全。
- 结论：不再需要 0x1000 donor + 0x1400 FT 两套结构；所有 walk 访问字段压进 1 页。

### 2.2 模板布局（页内偏移，device/QEMU 共用；字段偏移见 §2.3）

- `0x000..0x0FF`：T 前部：`0x18 state=0`、`0x28 usage=0x100`、`0x6c vip_prio=0`；
  其余 0。**注意不写旧 `0x4d4d...` marker 到 offset 0**（避免污染
  thread_info；marker 改放 0x700）。
- `0x11c cpu=0`、`0x13c on_rq=0`、`0x140 prio=140`、`0x148 normal_prio=90`、
  `0x150 sched_class=PRV`（8B）。
- `0x160..0x6DF`：11 个 pair，stride 0x80：
  * lock = base + 0x160 + idx*0x80：`+0x00 wait_lock=0(4B)`、`+0x08 rb_root.rb_node=0`、
    `+0x10 rb_leftmost=W0`、`+0x18 owner = (idx==10 ? S : 0)`（pair 10 是 capture
    probe；其他 owner=0）。
  * W0 = lock + 0x20（0x60 字节）：全 0，`+0x38 lock ptr = lock`，`+0x50 prio=0`
    （enqueue 时 rb_root.rb_node=0，不比较 W0->prio；置 0 即可）。
  * 复刻既有 11 pair 语义；设备只用 0/1/3/4/6/9/10 号 pair，保留 11 个以兼容编号。
- `0x700..0x797`：PRV 目标区（全 0；marker 8B 可放 0x700，PRV+0x90=0x790 必须为 0）。
  `PRV = S + 0x700`；`T+0x150 = PRV`；`check_class_changed` 只读 `PRV+0x90`。
- `0x798..0x9FF`：全 0。覆盖设备 T 的 pi 区（`pi_lock 0x87c`、`pi_waiters 0x888/0x890`、
  `pi_top_task 0x898`、`pi_blocked_on 0x8a0`）和 QEMU 离线布局（`0x974/0x980/0x988/0x990/0x998`）。
- 模板总有效长度 `GL_R6_TPL_LEN = 0xA00`（2560B）。

### 2.3 已核对/待核对字段表

- 设备（`work/ota/Image-hma` 反汇编 §1.2 of rev3 + `notes/EVIDENCE.md`）：
  `state` 未在 §1.2 单列，但同源离线布局 `0x18`，且 0x00..0x27 全 0；
  `usage 0x28`、`vip_prio 0x6c`、`cpu 0x11c`、`on_rq 0x13c`、`prio 0x140`、
  `normal_prio 0x148`、`sched_class 0x150`、`pi_lock 0x87c`、`pi_waiters 0x888`、
  `leftmost 0x890`、`pi_top_task 0x898`、`pi_blocked_on 0x8a0`。
  实施前用 `objdump/REA` 对 `Image-hma` 的 `try_to_wake_up`/`rt_mutex_setprio`/
  `rt_mutex_adjust_prio_chain`/`check_class_changed` 做一次只读复核并写入日志
  （尤其 state 偏移与 `rt_mutex_calculate_vip_prio` 在 hw=false 时只读 vip_prio）。
- QEMU（`build/kout-arm64/vmlinux` debug info，已查）：
  `state 0x18 usage 0x28 vip 0x6c cpu 0x11c on_rq 0x13c prio 0x140 normal 0x148 class 0x150
  pi_lock 0x974 pi_waiters 0x980 leftmost 0x988 pi_top_task 0x990 pi_blocked_on 0x998`。
  模板对两者通用（所有 pi 区均 0）。
- `struct sched_class.switched_from` 偏移：device / QEMU 均 **0x90**（QEMU gdb 查；
  device §1.2 `[PRV+0x90]`）。

### 2.4 4KB 复刻与 readback

- `gl_build_page_compact(p, len, S, out)`：先建 4KB 模板 `tpl[0xA00]`（含 S 依赖字段
  PRV=S+0x700、pair10 owner=S、locks/waiter 地址），然后 memset 整个 payload 0，再对下列
  起点复制 `GL_R6_TPL_LEN` 字节（要求不越界）：
  * 48832B 报文 user payload 的 head 区 `[0,16064)`：offset `0, 4096, 8192, 12288`
    （最后一份 12288+2560=14848 <16064）；
  * frag 区 `[16064,48832)`：offset `16064 + i*4096`，i=0..7
    （最后一份 44736+2560=47296 <48832）。
  * 断言：`SPRAY_BYTES==48832`、`SPRAY_FRAG_OFF==16064`、`SPRAY_FRAG_LEN==32768`、
    `XATTR_PAYLOAD>=48832`、`GL_R6_TPL_LEN<=4096`、模板不跨任何 4KB 边界。
- 覆盖性：任意 tight 报文产生的、地址为 S（S 32KB 对齐）的页：
  * head order-2 块基址=S：head payload offset0 在 S → 模板 chunk0；
  * frag order-3 块基址=S：frag payload offset16064 在 S → chunk0；
  * frag 退化 order-0 的第 i 页落到 S：该页内容 = frag chunk i → 模板 chunk i；
  * 从高阶块切出的任何 order-0/2/3 页：S 只要被分配，必为某个 4KB 模板 chunk 的页首
    （S 与 order3/order2 对齐一致；order0 页首=S）。
- `capture_unix_drain`（R6 专用改动）：只扫描 tight 组 T sockets（不扫 prime/P sockets）；
  `len=SPRAY_BYTES`；候选 sched_class 偏移 9 个（或 12 个，含 head 4+frag 8）：
  `cand = base + 0x150`，`base ∈ {0,4096,8192,12288} ∪ {16064+i*4096, i=0..7}`；
  对每个候选读 v/期望 sent 值（均为 PRV=S+0x700），合法条件：
  `v >= 0xffff000000000000 && v != sent && ((v - GL_LINK_RT_SCHED_CLASS) & 0x1fffff)==0`；
  要求 **valid==1**，否则 fail-closed（不进入链）；命中后扫描停在被写报文（保持
  queue 不 recv），后续 pair 写继续用该页。
- 差异打印：对 changed word 计算其所在 chunk：chunk base = 所在区间（head 或 frag）向下
  4KB 对齐；打印 kernel offset = `(k - chunk_base) + 0`（模板内页内偏移）。
- `gl_park_safe` 的 scrub 值：R6 下由 `base+0x2000` 改为 `base+0x700`（PRV 区，页内；
  `rb_change_child` 读 `scrub+0x10`、写 `scrub+0x18`→ 落在 S+0x718，安全；boot_id
  读 S+0x700 的零区，无害）。非 R6 不变。

### 2.5 编译门控

`exploit/Makefile` 仅给 `ghostlock-dev-unix-null`、`ghostlock-scap-null`、
`ghostlock-scap-null-d200` 增加：
`-DGL_R6_CAPTURE_PREP=1 -DSPRAY_BYTES=48832 -DSPRAY_BURST_MAX=2048`（`SPRAY_BURST_MAX`
仅作 M 硬上限 `GL_R6_M_CAP`；其他历史目标 flags 不变）。`ghostlock.c` 顶部
`#ifdef GL_R6_CAPTURE_PREP`：
```
#if !defined(GL_FIXED_GEOM) || !defined(GL_FIXED_OBJS) || GL_FIXED_OBJS != 36 || \
    !defined(GL_FIXED_OBJ_SIZE) || GL_FIXED_OBJ_SIZE != 896 || \
    !defined(GL_FORCE_UNIX_SPRAY) || !defined(GL_SPRAY_ORDER3) || \
    !defined(GL_NO_SHRINK) || GL_HDR != 0 || !defined(GL_CHAIN_PROBE) || \
    !defined(GL_CHAIN_CRED) || !defined(GL_CAPTURE_OWNER) || \
    !defined(GL_SCHED_CAPTURE) || !defined(GL_NO_KALLSYMS) || \
    !defined(GL_HKIP_PID_ZERO_COLLAT)
#error "R6_CAPTURE_PREP requires the device-shape fixed-geometry feature set"
#endif
```
`XATTR_PAYLOAD` 默认在 R6 下 49152；`GL_R6_TPL_LEN 0xA00`；旧 32448 断言保留在非 R6 分支；
R6 下不再调用两次 `gl_build_page`，改为调用一次 `gl_build_page_compact`（函数声明加
`#ifdef`）。

---

## 3. 内存预算与捕获证明（rev4 核心）

记（全部页，PAGE=4096，sysconf 校验 4096，否则 abort）：
- 单单 populated zone（要求 name==DMA；否则 abort）解析：
  `free_p = pages free`、`low_p = low`、`min_p = min`、`high_p = high`、
  `hh_p = nr_highatomic`、`reserve_p = max(protection 元组)`（设备 (0,0,0)）、
  `pcp_high_max = max(各 cpu high)`、`vmthr_max = max(各 cpu vm stats threshold)`；
  `pcp_count_sum = Σ 各 cpu count`（仅报告，不入 A）。
- meminfo：`CmaFree_kB`（必须存在；否则 abort）；`cma_p = CmaFree_kB / 4`。
- 定义 **可分配空闲** `A = free_p - cma_p - hh_p`（与 `__zone_watermark_ok` 对
  !ALLOC_CMA/!ALLOC_HARDER 分配的扣除项一致）。

常数（页）：
```
max_hh     = managed/100 + 1024      // reserve_highatomic_pageblock 的理论上限
                                      //   ((managed/100)+pageblock_nr_pages)
GAP        = max(6144, max(0, max_hh - hh_p) + 2048)
             // 覆盖 tight 期间 nr_highatomic 增长到 max_hh 的 worst case +
             //   vmstat threshold/drift + post-spray 少量分配
RCU_EXTRA  = 2048   // A_pre 之后可能新增的真实空闲页（K2-f 的 PGD/filp 释放、
                    //   close(A)、后台在 tight 期间释放的上界）
SAFETY     = 1024   // 取整与批处理余量
F_MARGIN   = 3072   // priming 结束时的可分配池目标 = low+reserve+3072
PAD        = pcp_high_max + vmthr_max + 512 + (cma_p+1)/2 + 256 // 垫片经 PCP/CMA 损失
NEED_C     = low_p + reserve_p + GAP + RCU_EXTRA + SAFETY
C_des      = NEED_C + PAD                 // 计划释放的垫片页数（= scratch 页数的一半）
F_a_target = low_p + reserve_p + F_MARGIN
A0_req     = 2*C_des + F_a_target + 256
```
（设备示例：managed=1436852 → max_hh=15392；hh_p=11264 → GAP=max(6144,6176)=6176；
NEED_C=19916，PAD≈1550，C_des=21466，F_a_target=13740，A0_req=56928。）
初始化前置检查（任意失败打印 `ABORT-CAPTURE-PREP`+flush+exit(5)，绝不 walk）：
1. 唯一 populated zone 为 DMA；`managed*4` 与 `MemTotal` 误差 ≤4096 kB；
   字段齐全；`sysconf(_SC_PAGESIZE)==4096`。
2. `A0 = free_p - cma_p - hh_p`（在当前阶段测量）`>= A0_req`。
   设备示例：当前 free=110887, cma≈696, hh=11264 → A0≈98927 ≫ A0_req≈56928；
   历史上最低观测 free=71554,cma≈49,hh=11264 → A0≈60241 ≥56928（余 3313 页）。
3. memcg：`/proc/self/cgroup` 无 `memory` 行，或 memory 行路径为 `/`；否则 abort。
4. `/proc/sys/net/core/wmem_max` 可读；`sk_sndbuf_est = 2*min(8<<20, wmem_max)`；
   `per_sock_cap = sk_sndbuf_est / 49472`（保守向下取整；`49472 = 16064+320+320+32768`
   为 48832B 报文 truesize）；要求 R/T socket 容量足够（§4.4）。
5. `skbuff_head_cache` 在 `/proc/slabinfo` 中 objsize≈320、objperslab>=24；存在
   `mm_struct` 行（objperslab=36, objsize=896）。

### 3.1 垫片（cushion）为什么不会被提前消耗（proof sketch）

- 垫片由 anon mmap `2*C_des` 页（顺序 touch，CPU2 单线程）后对**奇数虚页**执行
  `madvise(MADV_DONTNEED, 4096)` 得到。保留的偶数页始终 allocated，保证同一 PCP
  refill run 内相邻物理页交替（QEMU 实测 64MB：释放 8192 页 → 8016 页 order-0、1 页
  order-1、无 order≥2 新增）。memcg/CMA/PCP 造成的可用垫片损失已由 `PAD` 覆盖并在
  `C_actual` 实测校验。
- 设 tight 只发 head(order-2, gfp GFP_KERNEL_ACCOUNT|RETRY_MAYFAIL|DMA|NOMEMALLOC|
  NOWARN) 与 frag(order-3, gfp (GFP_KERNEL_ACCOUNT&~DIRECT_RECLAIM)|COMP|NOWARN|NORETRY)，
  两者 migratetype 均为 UNMOVABLE。
- 任何 order≤2 的 MOVABLE 垫片块：
  * 对 frag(order-3)：`__rmqueue_smallest(U,3)` 只扫 order≥3；`__rmqueue_fallback(U)`
    的 `for (current_order=MAX_ORDER-1; current_order>=3; --current_order)` 也只看
    order≥3 —— 垫片永不被 frag 选中；
  * 对 head(order-2)：直接扫 U[2..]；仅当 U 无 order≥2 时才 `__rmqueue_fallback(U)`
    扫 order≥2（最低到 2）；只要 S（order≥3 且在 U/M/R 之一）还未被取走，
    `__rmqueue_smallest(U,order)` 或 fallback 的降序扫描在到达 order2 之前就会先选中
    order≥3 的真实块（含 S 及其合并块/被拆分残余块），所以垫片在 S 之前不被消耗。
- 因此，在 S 被取走之前的每条 tight 报文：
  * head 分配 4 页真实池（若 U[2] 空则拆真实 order≥3 块；若拆到 S 则 4KB 模板已命中），
  * frag 分配 8 页真实池（`__zone_watermark_ok` 的 order>0 第二条件由 S 自身保证；
    `rmqueue` 找到 order≥3 真实块或拆之；若把 S 块拆下，chunk 模板命中）。
  * 每报文**净减少真实池 12 页**（12 页均为真实池块；引用的页数计入 F_a）。
- 定义 `F_real` = close(A) 时真实池页数（= A_close - C_actual，其中 A_close 为 close
  前的 A）。由 `A_pre` 实测 + RCU_EXTRA 上界：`F_real <= A_pre + RCU_EXTRA`。
  若 `M >= ceil((A_pre+RCU_EXTRA)/12)`，则至多 M 条报文必然把 S 取走（取走发生在真实池
  被耗尽之前；S 属于真实池且 size 8 页，被计入上界）。
- 对每条报文（包括 S 被取之后），只要 `12*M <= A_post - (low_p+reserve_p+GAP+7+8)`，
  分配前 `A >= A_post - 12*(M-1) - 12 > low_p+reserve_p+GAP+7`：
  * head order-2 fastpath 条件：`A - 3 > low_p+reserve_p` 成立（GAP≥6144）；
  * frag order-3 fastpath 条件：`A - 7 > low_p+reserve_p` 成立；
  * 如果 S 已被取走且真实池已没有 order≥3 块，frag fastpath 的第二条件失败 →
    slowpath MIN 同样无 order≥3 块 → `goto nopage` → `alloc_page(gfp)` order-0：
    fastpath order-0 条件 `A > low_p+reserve_p` 成立，`rmqueue(U,0)` 可直接从
    垫片 order0/1（U 空时 fallback 扫到 order0/1 的 M 块）拿到 8 页，**不会失败**；
  * 若真实池无 order≥2 块，head order-2 失败（`-ENOMEM`）→ 由下一条规则处理。
- **ENOMEM 等价于 S 已被取走**：若 S 还在 U/M/R 链表 order≥3，则 head 的 fastpath
  watermark 通过且 `__zone_watermark_ok` 循环看到 S 块 → rmqueue 必成功（拆 S 即命中），
  所以 head 分配不可能失败。frag/order0 fallback 失败只可能同样在无任何可用块/垫片耗尽时
  发生，而 `A > low+GAP` 保证垫片可用。因此任何 `-ENOMEM` 都意味着 S 已不在空闲链表
  （被前面的报文取走），可安全进入 walk；其他 errno（如 EAGAIN）则 fail-closed exit(6)。
- **S 已取走后、M 条报文末尾若真实池 order≥2 块耗尽**：head 进入 slowpath 也不会 OOM：
  head gfp 含 `__GFP_DMA`（`gfp_zone=ZONE_DMA`，`ac->high_zoneidx=0 < ZONE_NORMAL`，
  `__alloc_pages_may_oom` 因 lowmem 直接跳过 OOM killer）且含 `__GFP_RETRY_MAYFAIL`
  （`mm/page_alloc.c:3589` 再次跳过 OOM）；frag gfp 无 `__GFP_DIRECT_RECLAIM`，slowpath
  `if (!can_direct_reclaim) goto nopage` 直接失败并走 order-0 垫片 fallback。此时 S 已被
  前面的报文（skb）持有，慢路径的直接 reclaim/kswapd 只会增加/改变空闲页，不会释放或改写
  S；公式取 `M <= M_need+256` 把 post-S 多余报文压到 ≤256 条以降低该残余开销。
- 残留风险（文档化）：close(A) 到首条 sendmmsg 的微秒级窗口内，其他 CPU 上的后台
  order≥3/order-1 分配可能先取走 S；rev4 无法消除，按原纪律通过“computed M 足够贴紧 +
  无 syscall 间隔 + 预暖”将窗口最小化，并在 QEMU 用后台压力测试评估。若后台 wins，可能
  walk 踩非 payload（残余风险，与 R5 同级，非 rev4 证明变量）。
- pageblock 动态类型残余风险：上述证明假设 S 被释放时其 pageblock migratetype ∈
  {UNMOVABLE, MOVABLE, RECLAIMABLE}（QEMU v12 GDB 实测 S pageblock=UNMOVABLE）。
  理论上的例外：(a) 在 A 的 mm slab 存活的长窗口（ksnitch 泄漏 ~数分钟）内，
  `reserve_highatomic_pageblock()` 因某次 order>0 + ALLOC_HARDER 原子分配恰好从 S
  所在 pageblock 取页而把整块转成 HIGHATOMIC（要求该 pageblock 当时有 order≥1 空闲块
  且 nr_highatomic<managed/100+1024；设备当前 hh=11264/上限15392）；(b) 主动/直接
  compaction 把该 pageblock 置为 ISOLATE（CONFIG_COMPACTION_PROACTIVE=y）。两者都会让
  S 释放后进入 HIGHATOMIC/ISOLATE 链表而不被我们的 normal 分配取走。rev4 无法在设备
  侧读 pagetypeinfo 预检或 fail-closed，只能靠 QEMU D1 在 burst/discard 两点用 GDB
  实测 pageblock 类型并记录该残余概率；审查时请明确是否要求额外缓解（例如 QEMU
  强制 HIGHATOMIC/ISOLATE 注入测试以量化，或换更短窗口的方案）。

### 3.2 精确 M 计算（close 前完成，纯算术）

在 priming/预暖/垫片释放之后、K2-f 之前：
```
A_pre  = zoneinfo_free - cma - highatomic   (reading 1)
madvise odd scratch pages (逐页 4096; 任一失败 abort)
A_post = zoneinfo_free - cma - highatomic   (reading 2, 用同一 cached zoneinfo fd)
C_actual = A_post - A_pre
```
要求：
```
A_pre  >= low_p + reserve_p + 256
C_actual >= NEED_C
M_need   = ceil((A_pre + RCU_EXTRA)/12) + 1
M_budget = floor((A_post - (low_p + reserve_p + GAP + 7 + 8))/12)
T_cap    = T_pairs * per_sock_cap
M        = min(M_budget, M_need + 256, GL_R6_M_CAP(2048), T_cap)
require M >= M_need  且 M >= 1
```
若 `M_budget < M_need`（等价于垫片不足/水位被后台吃）或 `T_cap < M_need` → ABORT exit(5)。
`M` 通过后不再做任何分配性 syscall，只做 §4 的 K2-f / preclose slabinfo 读 / close(A) /
tight sendmmsg。

（数值预估：device 当前 free=110887, cma≈696, hh=11264 → A0≈98927；
GAP=6176，C_des=19916+1550=21466，scratch=42932 页≈168MB，F_a_target=13740，
A0_req=56928；priming 需消耗 A0-2C_des-F_a≈42319 页 ≈3.5k 条 48832B 报文（skb slab
开销由循环实测吸收）；预暖约 -1680 页 → A_pre≈12060；C_actual≈C_des-PCP/CMA 损失
(≤726)≈20740；A_post≈32800；M_budget=floor((32800-10668-6176-15)/12)≈1328；
M_need=ceil((12060+2048)/12)+1≈1177 → M≈1328（T_cap=128×339 足够）。
若设备 free 降到历史低点 71554（cma≈49）→ A0≈60241 ≥56928 仍过（余~3.3k），
priming 仅少量报文，A_pre/M 不变。
QEMU glmatch（low≈10668，hh=0，cma=0，managed 较小 → max_hh≈6k，GAP≈8k）→
C_des≈21-24k，A0 很大（~400k 页）→ priming 约 28-30k 报文（R=256 对 × per_sock 339
=86k 容量足够），预暖后 A_pre≈12060，A_post≈32-35k，M_budget≈1320-1600，
M_need≈1177 → M≈1300-1600。若 QEMU 未设 glmatch/wmem，R 容量/水位路径将按 §3
前置检查 fail-closed abort（不会误跑）。）

---

## 4. 实施顺序与 K1/K2/K3 细节

### 4.1 K1（ksnitch，必需，同 rev3）

`exploit/tools/ksnitch.c` `model_ok` 分支在发布 `state=1` 前调用 `drop_pile()`（join 1024
waiter 线程；leader 仍 park 持 mm；`pin_threads` `nthr=1` 通过）；更新注释。避免 A 被杀时
集中释放 1024 个 order-2 栈（虽已被后续测量吸收，但让 kill 时内存抖动最小、K2 可预测）。

### 4.2 固定释放窗口流水线（替换现有 5044..5180 顺序；全在 `GL_R6_CAPTURE_PREP`）

前置：`setup_sockets` 改为 R6 创建三组 socketpair（§4.4）：P(512) prewarm、R(256) prime、
T(128) tight；均设 SO_SNDBUF=8MiB；全部在第一次 `A0` 测量前创建。payload 在更早的
`g_xattr_payload` 构建阶段用 `gl_build_page_compact` 建好（此时 target_page 已知）。

0. `report_mm_cache("DIAG before fixed release window")`；`buddy_order3` 等诊断调用在
   device build 下全部去掉（禁止 /proc/buddyinfo；QEMU 也放在 close 前且仅诊断）。
1. **A memfd**：`open_mem(leak.pid)`（失败 fail-closed pause 保留）；kill A + waitpid
   （EINTR 重试），`usleep 50ms`，`drop_active_mm()`，`usleep 100ms`，`drop_active_mm()`
   （81 线程 churn；目标 slab 仍 FULL：A 对象被 memfd 钉住，35 邻对象仍 alive）。
2. **K2-a/b（open 全量先验）**：
   - 断言 `objects_per_slab==36 && pre_count==35 && g_pad_n==0`（否则 exit 5）。
   - 70 refs：k=win_first(0)..win_last(70) 跳 `a_pos=35` → pre[0..34] 与 post[0..34]；
     逐个 `open_mem(r->pid)` 存 `r->mem_fd`；不符（pid<=0 或已 close）exit 5。
   - 16 drain ballast：`idx=1+(GL_FIXED_PREFILL+k)*36`, k=0..15（max 1009<1152）；校验
     `g_ballast && idx<n && pid>0`；`drain_fds[k]=open_mem(pid)`；失败 exit 5。
3. **K2-c（kill+waitpid，fail-closed）**：70 refs + 16 ballast children 逐个
   `kill(SIGKILL)`（允许 ESRCH）→ `waitpid` 重试 EINTR → 要求 `WIFSIGNALED &&
   WTERMSIG==SIGKILL`，否则 exit 5；`r->pid=-1`。此时 86 孩子栈/页表/任务结构已释放；
   其 mm 对象由 86 个 memfd 钉住 → **目标 slab FULL（inuse=36）**，不在任何 partial 链。
   （番外：这 86 个 memfd 的 PGD 页在 K2-f 才随 __mmdrop 释放，符合现有 R4 证据。）
4. **K2-d（occ stop/join）**：`__atomic_store(&g_occ_stop,1); join 全部 occ_tids;
   occ_made=0;`（A 已在 step1 死亡且 borrows 已清；occ 全程保护了 A 的退出窗口；
   之后到 tight/close 之间不再有 occ stop 类 syscall）。
5. **K2-e（RCU settle）**：`r6_sleep_ms(1000)`（usleep 循环 EINTR 安全），让
   `delayed_put_task_struct`/signal_struct 等异步释放落到 A0/prime 之前。
6. **K3（内存准备，全在 target slab FULL 下进行，见 §3/§4.3）**：
   a. 读 zoneinfo/meminfo/slabinfo/wmem 做 §3 前置检查；算 `C_des/F_a_target`；要求
      `A0 >= A0_req`。
   b. `mmap(2*C_des*PAGE, MAP_PRIVATE|MAP_ANONYMOUS)`（失败 exit5）；CPU2 单线程顺序写
      每页首字节 touch 全部；`munmap` 之前保持映射。
   c. **priming**：用 R sockets 轮询发送 48832B 报文（iov 指向 compact payload），
      sendmmsg 批量 16；每 64 条读一次缓存的 `/proc/zoneinfo` fd 算 A；当 `A <= F_a_target`
      停止；要求最终 `A >= low_p + reserve_p + 512` 且 `A <= F_a_target + 64`
      （若一次 batch 过冲超过 64 页则记录并仅要求不低于 low+512；batch 上限 192 页）。
      R socket 配额（`ceil(sent/R_pairs) <= per_sock_cap`）预先校验；send 失败 exit5。
      任何过程中 zoneinfo/slabinfo fd 均已提前 open 并做过一次完整 read（seq buffer
      已在 prime 前分配好；后续 lseek+read 复用）。
   d. **prewarm skbuff_head_cache**：P=512 对 socket 各发 16 条 128B 小报文（共 8192；
      超过 per_sock cap 则 abort），再对每对 recv 14 条（留 2 live=1024）。发送/接收使用
      静态 128B/256B buffer；无 malloc。
   e. 读缓存 zoneinfo：`A_pre`；要求 `A_pre >= low_p + reserve_p + 256`。
   f. 对 scratch 奇数虚页逐页 `madvise(MADV_DONTNEED)`（EINTR 重试）；任一次失败 exit5。
   g. 读缓存 zoneinfo：`A_post`；按 §3.2 计算 `C_actual/M`；失败 exit5。
7. **K2-f（deferred mm-free，CPU2，严格顺序）**：
   - 先按窗口 ref 数组顺序 close 70 个 `r->mem_fd`（`cr=close; r->mem_fd=-1;
     if(cr==0) hit++`；不得 printf/malloc）；次按 k=0..15 close `drain_fds[k]`；
     要求 `hit==70 && drains==16`（否则 exit5；该路径在 close A 前，安全）。
     预期效果：目标 slab 35 邻对象释放→首次空出冻结到 CPU2 cpu_partial；16 个 ballast
     释放（各自 full slab 第 1 个对象释放提供 push）使 `pobjects > cpu_partial` 触发
     `unfreeze_partials`，目标 slab 变为 node partial inuse=1（A 对象仍被 A memfd 钉住）。
   - 这里 K2-f 的 PGD/filp 释放对 A 的增量很小（≤几十页，napkin 上界 RCU_EXTRA=2048
     覆盖；K2-f 不分配页）。
8. **Fix C preclose 采样（缓存 slabinfo fd，单次 read）**：解析 `mm_struct` 的
   `num_slabs/num_objs/active_objs` 存为 `pre_mi`；同时解析 `skbuff_head_cache` 的
   `free_objs = num_objs - active_objs`；要求 `pre_mi` 有效且
   `skbuff free_objs >= M + 1024`，否则 `ABORT-CAPTURE-PREP` exit(5)（A memfd 仍开，
   walk 未发生；进程退出会清理）。任何失败不得 close A 后继续。
9. **close(A memfd)**：`close(leak_mem_fd)`；从此刻到首条 sendmmsg **禁止任何 syscall /
   printf / malloc / open / lseek**（preclose slabinfo 读已拿到全部所需值，M/mmsg 数组已就绪）。
10. **tight sendmmsg**：M 条 48832B 报文发在 T sockets（quota 分配见 §4.4）；若
    sendmmsg 返回 `-ENOMEM`（或部分成功后下一次 `-ENOMEM`）置 `tight_alloc_fail=1` 并停止
    （按 §3.1 证明 S 已被取走）；若返回 `EAGAIN`/其他错误 → 退出码 6
    `ABORT-TIGHT-SPRAY`（不 walk）；若成功发满 M 条 → `tight_sent=M`。
11. **post-tight guard（缓存 slabinfo，安全：S 已被 skb 持有）**：比较 `pre_mi` 与
    post `mm_slabinfo_read`：要求 `post.num_slabs <= pre.num_slabs - 1` 且
    `pre.num_objs - post.num_objs >= 36` 且 `pre.active_objs - post.active_objs >= 1`；
    否则 `g_reclaim_ok=0` → 后续 `ABORT-NO-DISCARD` exit(3)（现逻辑保留）。打印 guard 行。
12. **禁用第二 burst**：R6 下把后续 `for(; burst_sends<...; ) send_burst(...)` 跳过，
    `burst_sends=0`，打印 `[reclaim] second burst: skipped (R6_CAPTURE_PREP)`；现有
    `GL_CHAIN_PROBE` 前的 `g_reclaim_ok` 检查、probe walk、capture_unix_drain（§2.4）、
    `SLIDE-CHAIN`、写链全部保持不变（pair 地址来自 compact out）；更新 `gl_park_safe`
    scrub 偏移（§2.4）。

### 4.3 priming/垫片操作的并发与顺序注意

- 所有触摸/madvise/发送在 CPU2（已有 `sched_setaffinity(CPU2)`；加 `sched_getcpu` 校验）。
- scratch 的 `mmap` 本身在没有 prefault 前不分配页；顺序写每页 1 字节触发 fault，分配
  MIGRATE_MOVABLE/CMA 页（设备 CmaFree 小，取 MOVABLE；fault 用 CPU2 PCP）。不可用
  `MAP_POPULATE`（无法控制分配线程/PCP 顺序且之后还要写）。
- 垫片释放用**逐页 4096 madvise** 而非整段（整段会物理合并成高阶块，被 fallback 优先取走，
  破坏证明）。
- madvise 前不 `munmap` scratch；保留 mapping 防止页被复用到任何分配（kept half 一直 allocated）。
- K2-f 之后的 preclose slabinfo read 只要用已完整预读过的缓存 fd（lseek+read，seq buffer
  复用）即可；即使 seq_read 内部有 4KB 分配，此时目标 slab 仍 allocated（inuse=1），
  不可能是 S；但该读发生在 close(A) 前，安全。

### 4.4 socket 组与 fd/容量预算

- 新数组（R6）：`r6_p_socks[512][2]`、`r6_r_socks[256][2]`、`r6_t_socks[128][2]`
  （均为 AF_UNIX SOCK_DGRAM socketpair，SO_SNDBUF=8MiB；setsockopt 失败可忽略因为
  per_sock_cap 用 wmem_max 保守公式；但记录）。
- 总 fds：socket 对 (512+256+128)=896 对=1792 fds；seed memfds 576；K2 memfds 86；
  A memfd 1；probe/stat 等 <100；合计 <2600 < QEMU 默认 hard 4096（实测 v12 已能开
  1024 对=2048 fds + seeds）。运行时从 `getrlimit(RLIMIT_NOFILE)` 重新读取（setrlimit
  之后）并要求 `rlim_cur >= 4096` 或 ≥ `2*(P+R+T)+SEED_SLABS*objects_per_slab+256`
  （=~2650），否则 fatal return 1（不 fork）。
- per_sock_cap 见 §3；priming R 容量校验 `ceil(PRIME_sent/R_pairs) <= per_sock_cap`
  在循环中动态检查（设计上 device 512→3223 / QEMU glmatch 与 device 同 wmem）；
  tight T 容量校验 `ceil(M/T_pairs) <= per_sock_cap`（device M~1328/128=11 ≤339；
  QEMU glmatch（wmem=8MB）per_sock 339 → M≤2048 时 2048/128=16 ≤339 ✓）。
  若 QEMU 未设 glmatch：per_sock=9，R 的 priming 容量先不足（28k/256=110 >9）→
  按 §3 前置检查 fail-closed abort；不会误跑。
- per-sock quota 发送算法：q=M/T_pairs, rem=M%T_pairs；socket i quota=q+(i<rem)；
  for each socket send sendmmsg chunks of ≤16 with exact iovec指向 g_xattr_payload；
  quota 校验防 EAGAIN；遇到 ENOMEM 按 §4.2 step10 处理。
  **短包 errno 处理**：sendmmsg 返回 `0<got<want` 时 errno 不可靠（syscall 返回正数），
  对剩余 quota 改为逐条 `send(pair[0], payload, SPRAY_BYTES, MSG_DONTWAIT)`：返回
  `<0 && errno==ENOMEM/ENOBUFS` → `tight_alloc_fail=1` 停止（S 已取走）；`errno==
  EAGAIN/EWOULDBLOCK` 或其他 → `ABORT-TIGHT-SPRAY` exit(6)；单条成功则 sent++ 继续。
  `got<=0` 直接看 errno 做同样分流。整个 tight 期间不做任何 printf/malloc/文件操作。
- P/R/T 都使用独立 socket，capture_unix_drain 只扫 T；P/R 永不 recv/close 直到进程结束
  （P 只 recv 14 做预暖，留 2 live；R 满载至 walk 之后，不进 readback 扫描）。
- 实现期需显式处理的所有旧 socket 触点（R6 下 `#ifdef GL_R6_CAPTURE_PREP` 分支，避免
  旧数组 -1/未初始化或误用）：`setup_sockets()`（改为建立 P/R/T 三组并把三组初始化 -1）、
  `close_all_sockets()`（关闭 P/R/T）、main 开头 `spray_sockets[kind][i]=-1` 初始化循环
  （同时初始化 r6 数组）、`send_prefill/send_burst/spray_index/burst_index`（R6 不调用；
  refresh/send 路径用新数组或 #error 排除）、`capture_diff()`（旧 0x1550 偏移，仅非 R6
  编译/调用；R6 只用 `capture_unix_drain` 的 compact 分支）、以及 `capture_unix_drain`
  内 `spray_sockets[1]` 全部替换为 T 组；任何 R6 下仍被引用旧 `spray_sockets` 的路径
  由编译/代码审查逐一清零。

### 4.5 QEMU harness 改动（`scripts/qemu-init.c`，仅 R6 QEMU 脚本启用）

新增 cmdline flag `glmatch=1`；qemu-init（root，mount 完 proc/sys 后、exec `/exploit` 前）：
- 写 `/proc/sys/net/core/wmem_max` 与 `rmem_max` = `8388608`（设备实测值）；
- 写 `/proc/sys/vm/min_free_kbytes` = `9078`、`extra_free_kbytes` = `27852`
  （由设备 zoneinfo min=2269/low=10668/high=12104 反推：scale_factor 默认 10，
  `delta=high-low=1436=managed*10/10000`；`extra` 项在 `__setup_per_zone_wmarks`
  按 `extra_free_kbytes>>2 * zone_managed / vm_total_pages` 缩放，设备上
  vm_total_pages 略大于 managed，故 27852 kB 为近似值，QEMU 上以实测校准为准）。
- 随后读 `/proc/zoneinfo` 解析 QEMU 当前 managed/min/low；写
  `/proc/sys/vm/watermark_scale_factor` 并读回 low，迭代（≤6 次，clamp 1..1000）
  使 `|low - 10668| <= 128`（实测 QEMU -m2048 managed=486550、min=2269、extra=27852
  时：scale=28→low=10195，scale=100→low=13698，故 scale≈37/38 可达 10668±128；
  迭代按 managed/10000 步进）。每次写后读 `/proc/zoneinfo`；最终打印
  `[qemu-init] glmatch: wmem=<n> rmem=<n> min_free_kbytes=<n> extra_free_kbytes=<n>
  watermark_scale_factor=<n> zone=DMA min=<n> low=<n> high=<n> managed=<n>`；
  脚本要求 `|low-10668| <= 128`，否则记录 harness 偏差（不启动该 run）。
- 注意：QEMU 的 `nr_highatomic` 是动态值（通常 0，设备为 11264），无法用 sysctl
  伪造；exploit 运行时读取并按 §3 公式扣除，所以设备与 QEMU 的水位约束都按实际值计算。
- 打印一行 `[qemu-init] glmatch: wmem=... rmem=... min_free_kbytes=... extra=...`
  供日志审计。其它 QEMU 测试不加 `glmatch`，行为不变。
- 不改 RLIMIT_NOFILE（<2600 fds 已在 4096 内）；不改 uid（root 对 SO_SNDBUF 的 cap
  与设备相同，因为 `SO_SNDBUF` 对 root 也按 `sysctl_wmem_max` 截断，见
  `net/core/sock.c:779`）。

---

## 5. 失败路径 / 日志 / 退出码

- 所有新增检查失败统一打印 `[reclaim] ABORT-CAPTURE-PREP: <reason>` + `fflush` +
  `exit(5)`；tight 发送异常打印 `[reclaim] ABORT-TIGHT-SPRAY: ...` + exit(6)。
- exit(5) 安全：发生在 close(A) 前（步骤0..8）时目标 slab 仍 FULL（A memfd+86 memfds
  钉住）；进程退出关 fd 会把 S 释放回 buddy，但不触发 walk，无 panic。发生在 step9 后
  的检查已不存在（只有 exit6/guard exit3，均不 walk）。
- FAIL-CLOSED 与既有 pause 路径：`g_reclaim_ok=0` 仍 `ABORT-NO-DISCARD` exit(3)；
  open A memfd 失败/geometry invariant 失败保留 `for(;;) pause()`（RUNBOOK 需人工停
  capture）。exit(5/6/3)：设备侧 `adb shell ... tail -f` 在 gl 退出后不会 EOF（旧 log
  末尾会留 `tail -f` 阻塞），RUNBOOK-R6 规定 host watcher 见到 `ABORT-*` 行后 1s 手动
  stop capture（`scripts/device-capture.py` 的 stop 流程），并记录最后一行。
- 新增日志行（全部在 close(A) 前输出，tight 后只输出既有固定/walk 行）：
  * `[reclaim] capture-prep: zone=DMA free=<p> min=<p> low=<p> high=<p> hh=<p> cma=<p> reserve=<p> pcp_high=<p> vmthr=<p> A0=<p> C_des=<p> F_a_target=<p> A0_req=<p>`
  * `[reclaim] capture-prep: prewarm ok sent=8192 drained=7168 skbuff_free=<n>`
  * `[reclaim] capture-prep: scratch pages=<2C> madvised=<C> A_pre=<p> A_post=<p> C_actual=<p> NEED_C=<p>`
  * `[reclaim] capture-prep: wmem_max=<n> sk_sndbuf_est=<n> per_sock_cap=<n> T_cap=<n> M_need=<n> M_budget=<n> M=<n>`
  * `[reclaim] capture-prep: preclose skbuff_free=<n> need=<n> mm_pre slabs=<n> objs=<n> active=<n>`
  * tight 后：`[reclaim] tight spray: af_unix=<sent> want=<M> alloc_fail=<0/1> (R6 48832B compact template)`
    （**不再调用 buddy_order3()**）
  * `[groom] discard guard: ...`（含 active_objs）；`[reclaim] second burst: skipped (R6_CAPTURE_PREP)`
- `main` 末尾返回值/`burst_sends`：R6 下 `burst_sends=0`；审查并修正 6722 行
  `return burst_sends == SPRAY_SOCKS ? 0 : 1` 语义（R6 下成功链会 park/不返回；失败
  路径统一由隧道退出/exit，确保不会因 `burst_sends==0` 误报 1——按实际到达路径处理）。

---

## 6. QEMU v14 回归与验证计划（实施后、上真机前）

1. 构建/记录 sha256：R6 三目标 `dev-unix-null / scap-null / scap-null-d200`（含新 flags）；
   编译矩阵非 R6 目标（ghostlock/memfd/dev-unix-nosym/scap-null-neg/hkipneg/unixprobeq/
   captureq/unixcapture/scap/ksnitch/mm_reclaim_probe/order3_probe 等）；`scripts/verify-offsets.py`
   110/110；记录 `gcc` 命令与 flags diff。
2. 新版本 **v14**：`build/initramfs-v14.cpio.gz` / `-d200.cpio.gz`（保留 v12 与外部 v13
   原型不动）；核对内嵌 exploit sha MATCH；新 `work/tmp/run-v14-qemu.sh`（不复用 v12/v13
   脚本/日志）。
3. `run-v14-qemu.sh`：
   - 使用 `glmatch=1` 使 QEMU zoneinfo/wmem/rmem 对齐设备 profile；脚本解析并记录
     `capture-prep` 行与 `zoneinfo` low/high。
   - 顺序运行 r1 + d200；每次独立 timeout ≥1800s；早停：`Kernel panic|BUG: |Unable to handle|
     MARK_UID0 uid=0|B_PROOF_MARKER stage=0|hkip-before-fail|DRAIN-CAPTURE-FAIL|
     ABORT-NO-DISCARD|ABORT-NO-ORDER3|ABORT-CAPTURE-PREP|ABORT-TIGHT-SPRAY|FATAL: `。
   - 统计：outcome/elapsed/marker/hit_copy/align/burst/leaker early pin/capture-prep 全字段/
     preclose skbuff/mm/guard slabs+total+active/tight spray sent&M/alloc_fail/second burst/
     peeks/hit socket/second burst skipped/burst_sends=0/panic。
   - 至少一次 `hit_copy=head` 或 `frag`（v12 出现过两种）；若两次都未覆盖某情形可按需补跑。
4. **通过门限**（所有已跑 run）：
   - outcome=SUCCESS；`B_PROOF_MARKER stage=1 uid=0 euid=0`；`HKIP-PID0-VERIFY ... PASS`；
     `write2/3 rc=0/0`；无 panic/BUG/Unable；
   - A、B `MM_LEAKED`；align OK；burst OK；leaker early pin 1 of 1；
   - capture-prep 行齐全且数值满足 §3 不等式；M 由运行时算出（记录 M_need/M_budget/M）；
   - preclose slabinfo：`skbuff_free >= M+1024`；post-tight `skbuff_free` 减少约 sent
     且 `skbuff_head_cache slabdata num_slabs` **不变**（tight 未新建 skbuff slab，证明
     预暖有效；如有新 slab 需分析/修）。
   - guard `mm slabs A -> A-1 (<=)` 且 total_objects 降 ≥36 且 active 降 ≥1；
   - `tight spray: af_unix=<M> alloc_fail=0`（或 alloc_fail=1 时 sent≥1 且其后 ENOMEM）；
   - `second burst: skipped`；
   - capture：`valid=1`、`DRAIN-CAPTURE-OK slide=... 2MB_aligned=1`；
   - **诊断期望（非安全证明）**：`peeks <= 64` 且 `hit socket <= 4`（记录但不作为 aborted
     条件？rev3 审查要求写明；R6 的 M ~0.5-1.3k，若 S 位于链表头常见 1-2 socket；若
     诊断期望不满足但完整链 SUCCESS，仍允许，但需记录并在真机前复核）。
5. **QEMU 诊断/压力/强制场景（GDB/pagetypeinfo）**，作为 rev4 证明的实证：
   - D1：诊断构建（`GL_R6_DIAG_HOLD`，仅 QEMU，不用于 device）在 close(A) 后 tight 前
     hold；GDB/pagetypeinfo 检查：S 的 pageblock 类型、S 落在哪个 free_area 链/order、
     madvise 后 M 垫片 order 分布（0/1 占比，新增 order≥3 计数须为 0）、A_pre/A_post
     与 M 计算值、close 前 free_area order0/1 总页数（验证真实池中 order≥2 页数足以让
     head 在 M 条报文内保持 fastpath；若 order0/1 偏大则记录并评估 RCU_EXTRA/慢路径）。
   - D2：**强制 migratetype**：在 preclose 用 GDB 改写 S 页 pageblock bitmap 为
     MIGRATE_MOVABLE、MIGRATE_RECLAIMABLE（两次 run），继续 close/tight/walk，验证仍
     SUCCESS 且 hit_copy/peeks 在 M 内。
   - D3：**强制合并/尾插**：GDB 在 close 前确保 S 的 order-3/4 buddy 空闲（或直接置
     S 所在页 block 的合并形态），验证合并后仍被在 M 内取走（模板 chunk 命中）。
   - D4：**后台压力**：QEMU 同时运行 N 个 fork/exit + anon churn 进程（另一组 init 子进程
     或 exploit 内额外线程 he 不可—用 qemu-init 起 helper 进程）重复 r1 3 次，验证
     capture/guard/完整链通过且垫片 order≥3 新增=0（或量化）。
   - D5：**低内存**：`-m 1024`（或 glmatch 下减小 F_a_target）跑至少一次，验证预算
     检查、M 计算和完整链。
   - 任一 D 场景失败 → 停止修改分析，不进入真机。

---

## 7. 真机 r6 计划（QEMU ACCEPT 后）

- 新 `handoff/RUNBOOK-R6.md`（不覆盖 RUNBOOK-R5/r2-r5 日志）；二进制新 sha；日志
  `/data/local/tmp/gl-full-r6.log`、`work/logs/dev-v8-full-r6.*`。
- 预检（不符则不启动 gl；只读命令）：
  * USB serial `HJS5T18A24021273` 在线；记录 boot_id、无旧 marker/proof/gl 残留；
    r2..r5 日志保留；`/data/local/tmp/gl` 旧 sha 记录。
  * `ulimit -n` soft/hard ≥4096（实测 32768）。
  * `cat /proc/sys/net/core/wmem_max /proc/sys/net/core/rmem_max` 可读且 ≥ 所需的
    `per_sock_cap` 值（实测 8388608；记录）。
  * `/proc/zoneinfo`：唯一 populated zone DMA；解析 `pages free/low/min/high/
    nr_highatomic/protection`、各 CPU high/batch/vm stats threshold；计算
    `A0 = free - CmaFree/4 - highatomic`；要求 `A0 >= A0_req`（用设备当前 low 计算，
    约 56928 页≈222MB 可分配空闲；若低于则停，等设备空闲/冷却后再试，不启动 gl）。
  * `/proc/meminfo`：记录 MemFree/MemAvailable/CmaTotal/CmaFree；要求 MemAvailable ≥
    1024MiB。
  * `/proc/slabinfo` 含 `skbuff_head_cache`（320/25/2 或 objperslab≥24）、`mm_struct`
    （896/36/8）；记录原始行。
  * `/proc/self/cgroup` 含 `5:memory:/`（root memcg）；`/dev/memcg/memory.kmem.limit_in_bytes`
    等记录（可读）。
  * `setsid`/`tail` 存在；`/data/local/tmp` 可写；设备空闲（loadavg 记录）。
- 启动/捕获/READY 握手/仅 USB/运行期间只看主机日志不轮询设备/panic 即停 同 R5。
- 成功判据：`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
  `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/ADB 断连；并记录：
  * align OK、burst OK、A/B MM_LEAKED、early pin 1 of 1；
  * capture-prep 行（A0/C_des/F_a_target/prewarm/scratch/A_pre/A_post/C_actual/M 等）；
  * preclose skbuff_free/mm；guard slabs/total/active；tight sent==M；
    second burst skipped；
  * `[capture] unix scan: peeks=... hit socket=...`、`hit_copy`、`DRAIN-CAPTURE-OK`。
- 失败判读：
  * `ABORT-CAPTURE-PREP` (exit5)：读具体 reason 行；目标未 walk；记录 boot_id 未变；
    host 手动停 capture；按 reason 修正（可能重跑，不盲目）。
  * `ABORT-TIGHT-SPRAY` (exit6)：未 walk；检查 errno（仅 EAGAIN 等非 ENOMEM 才
    会到 exit6）与 socket quota/wmem。
  * `ABORT-NO-DISCARD` (exit3)/`ABORT-NO-ORDER3`/`DRAIN-CAPTURE-FAIL`/panic：同 R5
    纪律，立即停、记录、分析。
- 成功即停：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；停 host capture；
  更新 `notes/EVIDENCE.md`/`notes/CURRENT-STATE.md`/`handoff/`；每节点 git commit。

---

## 8. 待审查员重点检查

1. **紧凑布局正确性**：单 T 自指是否在所有 pair（owner=0 与 owner=T）路径上满足
   `rt_mutex_adjust_prio_chain`/`rt_mutex_setprio`/`check_class_changed`/`try_to_wake_up`
   的每一步访问；模板 0x9FF 是否覆盖设备/QEMU 全部被读字段（state/usage/vip/cpu/on_rq/
   prio/normal/class/pi_lock/pi_waiters/pi_top_task/pi_blocked_on/PRV+0x90，以及
   `is_hw_futex_pi_enabled()` 两个分支/`switched_to_rt`/tracepoint off）；pair/lock/waiter
   stride 0x80 与 `rb_erase_cached` 写原语兼容性；PAIR 编号与 `s1_pair` 映射；
   capture candidates 数量/判定/sentinel PRV 是否可能误判；gl_park_safe scrub 0x700 安全性。
2. **证明闭合性**：`A = free-cma-highatomic` 与 `__zone_watermark_ok` 逐项（ALLOC_WMARK_LOW、
   ALLOC_CMA 未置、ALLOC_HARDER 未置、reserve、order 差、第二条件 U/M/R order≥3）；
   “每报文消耗 12 页真实池”在 head/frag 被拆分/合并/尾插/fallback pageblock 下是否恒成立；
   垫片 order≤2 不被提前消耗的论证及“交替 madvise 不产生 order≥3”假设（设备不可读
   pagetypeinfo 的残余风险与 D1/D4 验证）；`F_real <= A_pre+RCU_EXTRA` 的上界（K2-f、
   close A、PGD/filp、后台）；`ENOMEM => S 已取走` 的例外（memcg charge 失败、frag 失败
   后 kfree_skb 释放 S 的路径、head 成功后 frag 失败、GFP_DMA/zone、cpuset、hwpi 分支）；
   M 公式取整/边界；PCP/vmstat threshold/highatomic 漂移 margin。
3. **顺序/并发**：K2-a..f、occ、RCU、prime、prewarm、A_pre/madvise/A_post、preclose
   slabinfo 读、close A、tight 之间是否存在任何可能分配或破坏垫片/目标的 syscall；
   target slab 在 long priming 阶段保持 FULL 的 memfd 逻辑（86 fds）与现有 R4 证据的
   兼容性；K2-f 关闭顺序与预暖后 tight 的 skbuff free 校验；R/T/P socket 隔离与
   quota/errno 处理；QEMU glmatch 改动是否可接受。
4. **QEMU/真机验证充分性**：D1-D5 覆盖、日志门限、RUNBOOK 预检阈值（A0_req 推导、
   设备 low/hh/cma 波动、ABORT 后 capture EOF 处理）、v14 命名/v13 隔离、非 R6 目标
   编译回归、commit 纪律。
