# 真机 R6 方案 rev5：先排空 UMR order≥3、再以单条 AF_UNIX stream（head 3776B + frag 32768B order-3）捕获 S（确定性失败路径 fail-closed；background S-identity 残余见 §11）

日期：2026-12-18
前置：r5 真机 panic（sha `0b8cd289...`，boot_id `16e7715d...`，`notes/EVIDENCE.md` §九·三十四 §11）。
r5 已停止未重试。rev4 被两名独立审查员 REJECT（P0 列表见 §12 对照表）。
本 rev5 **尚未实施任何源码改动**；按约定须先获得两名独立只读审查 ACCEPT。

> rev5 相对 rev4 的**根本改动**（逐条闭合 rev4 P0）：
>
> 1. **不再依赖“垫片永不合并/order≤2”**：rev5 在 close(A) 之前，用
>    `dma-kmalloc-4k`（3776B AF_UNIX dgram 的 head data）的 order-3 slab 分配把
>    **U/M/R 三类、order≥3 的空闲块全部排空**（`free_area[3..10]` U/M/R 全空）。
>    该 cache 的 min-order 回退是 **order-0 / 1 object**，其分配走 order-0 水位快速
>    捷径+PCP，绝不触发 direct compaction（这是选 4k 而非 8k 的关键原因）。
>    垫片只需在排空过程中维持水位；若垫片合并成高阶被排空吃掉，只表现为 A 降低，运行时用
>    `/proc/zoneinfo` 实测并在 `A<A_FLOOR` 时 **fail-closed abort**（不 walk）。
>    fail-closed 检查依据**排空后的可观测状态**（`free_area[3..10]` 空 + `A≥A_FLOOR`），
>    不再依赖垫片初值/合并公式；background S-identity 残余见 §11。
> 2. **不再需要 `A=free-cma-hh` 作为真实池上界，也不怕隐藏 D/F_iso**：排空用“slabinfo
>    Δ 观测 + 单条确认”作为 order≥3 为空的 fail-closed 证据（无并发 alias 时）；`A` 只作为水位/防 H 预留的运行时门槛，
>    `D≤hh_p` 且运行时强制 `hh_p==hh0`，hh0 仅用于确定垫片尺寸的保守下界，任何不足都触发运行时 abort。
> 3. **捕获不再是“故障⇒已取走”**：任何 send/分配错误一律 abort，绝不 walk；
>    “S 已进入载荷”由 **close 后单条 stream 发送的精确路径** + 发送后的
>    **fail-closed 取证检查**（精确 mm_struct discard guard、两个 slab 缓存 Δ=0、
>    CPU2 PCP count Δ=+1）作为确定性失败路径的门禁；检查不过 abort，不执行任何 PI
>    walk；background 新造/合并 order≥3 块顶替 S 的残余见 §11。
> 4. **H/ISOLATE 有 fail-closed 机制**：若 S 被释放到 HIGHATOMIC/ISOLATE（或未被丢弃），
>    frag order-3 分配不会拿到 S，`alloc_skb_with_frags` 会落入 8×order-0 回退；
>    该路径会改变 CPU2 PCP count（mod B>8 与正常+1不同）并使后续检查失败 →
>    abort（无 §11.1 竞争块时）。另有 `A≥A_FLOOR` 防 H 预留 + `nr_highatomic` 运行时不变检查。
> 5. **错误语义全部改正**：tight/drain 均单条 `send(2)`（不用 sendmmsg 部分成功路径），
>    精确区分 `ENOBUFS`（任何阶段出现都 abort，不再当作“已空/已捕获”证据）、
>    `EAGAIN`（配额异常，abort）、`EMSGSIZE`、`EPIPE`；排空完成只认 slabinfo 的
>    `(1,1)` 回退 slab 证据（§3.2）。
> 6. **rev4 执行审查 P1/P2 全部纳入**（QEMU 也用 /proc/slabinfo 解析、宏/断言分叉、
>    旧固定窗口/第二 burst/旧扫描路径全部关闭、SO_SNDBUF setsockopt+getsockopt 校验、
>    scrub 偏移、候选映射、64KiB 缓冲实测、fd 预算、RUNBOOK/动态阈值等）。

---

## 0. 本次新增的实测与源码确认（2026-12-18，均为只读或 /data/local/tmp 小测试）

### 0.1 设备（boot_id `16e7715d-089e-4423-9667-8ef41a2264fc`，未运行 exploit）

- `/proc/slabinfo`（稳定 5s 采样）：
  * `skbuff_head_cache 3953 4050 320 25 2`（slabdata 162/162）；
  * `dma-kmalloc-8k 32 32 8192 4 8`（slabdata 8/8 → `4*ns-num_objs=0`，
    **无任何 min-order 回退 slab**，`objs_per_slab=4`=order-3，`s->min`=order-1=1 obj）；
  * `dma-kmalloc-4k 88 112 4096 8 8`（slabdata 14/14）；
  * `dma-kmalloc-512 938 1184 512 32 4`。
- `/proc/zoneinfo`（唯一 populated zone DMA；Normal/Movable managed=0）：
  `pages free 117512..119700`，`min 2269 low 10668 high 12104 managed 1436852`，
  `protection (0,0,0)`，`nr_highatomic 11264`，`nr_free_cma 526`，
  pagesets：CPU2 `count 288..295 high 378 batch 63`，`vm stats threshold 56`。
- `/proc/slabinfo` 文件大小 **13967 字节**（64KiB 缓冲足够）；`/proc/zoneinfo` 3066 字节。
- `/proc/sys/net/core/tstamp_allow_data=1`（本方案不使用时间戳）。
- 本日小测试（`/data/local/tmp` 临时二进制，测试后删除）：
  * **AF_UNIX SOCK_STREAM `send(36544)` 成功**（SO_SNDBUF=8MiB，getsockopt=16777216），
    `recv(MSG_PEEK)` 返回 36544 且内容一致 → stream 捕获载体在设备可用；
  * `open("/proc/self/mem", O_PATH)` 成功（用于 dentry/inode 引用保护，§5.4）；
  * `socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK)` 返回 `-1/EACCES`（SELinux 拒绝），
    NETLINK_ROUTE/SELINUX 可建但无 NONROOT_SEND → **放弃 netlink 方案**（rev5 改用
    AF_UNIX stream，不受此限制）。

### 0.2 源码关键事实（`build/Code_Opensource/kernel`，4.14.116）

- `net/unix/af_unix.c:1877` `UNIX_SKB_FRAGS_SZ = PAGE_SIZE<<get_order(32768)=32768`；
  `:1879-1935 unix_stream_sendmsg`：`size=min(len-sent, (sk_sndbuf>>1)-64,
  SKB_MAX_HEAD(0)+UNIX_SKB_FRAGS_SZ)`，`SKB_MAX_HEAD(0)=3776`；
  `data_len=min(size,PAGE_ALIGN(max(0,size-3776)))`，`header_len=size-data_len`，
  `max_page_order=get_order(32768)=3`。
  **发送 36544 字节时**：`size=36544, data_len=32768, header_len=3776`；
  head 线性数据 `kmalloc_reserve(3776+320=4096)` 走 `dma-kmalloc-4k` slab
  （`__alloc_skb` 的 `kmalloc_reserve` 加 `__GFP_DMA`）；
  frag 循环 `npages=8`，`alloc_pages((sk_allocation & ~__GFP_DIRECT_RECLAIM)|
  __GFP_COMP|__GFP_NOWARN|__GFP_NORETRY, order=3)`（无 DIRECT_RECLAIM，无 fallback 到低阶，
  失败唯一后续是每页 `alloc_page(GFP_KERNEL_ACCOUNT)` 的 8×order-0 回退）。
  用户载荷先拷 3776B 到 head，再拷 32768B 到 frag 页（页偏移 0 起）→
  **frag 页基址 = 用户 payload 偏移 3776**。
- `net/core/skbuff.c:5466-5558 alloc_skb_with_frags`；
  `:182-261 __alloc_skb`（sk_buff head 先分配：`skbuff_head_cache`，`gfp|__GFP_DMA`）；
  `net/core/sock.c:2165-2206 sock_alloc_send_pskb`（`sk_wmem_alloc_get < sk_sndbuf`
  即允许发送；成功返回 len，分配失败 `errcode=-ENOBUFS`；wmem 满 `-EAGAIN`）。
- `net/core/sock.c:773-785` SO_SNDBUF 对 root/非 root 都 `min(val,wmem_max)`，
  `sk_sndbuf=val*2`；`:1178-1180` getsockopt 直接返回 `sk_sndbuf`（实测8MiB→16MiB）。
- `mm/slub.c:1788-1860 allocate_slab`：`alloc_gfp=(flags|NOWARN|NORETRY)&~NOFAIL`；
  若 `(alloc_gfp & DIRECT_RECLAIM) && oo_order(s->oo)>oo_order(s->min)` →
  `alloc_gfp=(alloc_gfp|NOMEMALLOC)&~(__GFP_RECLAIM|NOFAIL)`；order-3 分配失败后
  `oo=s->min; alloc_gfp=flags`（原 flags，DMA kmalloc 带 DIRECT_RECLAIM）。
  `mm/slub.c:6330-6350 get_slabinfo`：`num_slabs=Σnr_slabs`，
  `num_objs=Σtotal_objects`（按每次 `page->objects` 累加）；order-3 slab `objects=4`（8k）
  或 8（4k），min-order slab `objects=1`（8k order1 / 4k order0）。
- `mm/page_alloc.c:919-1030 __free_one_page`：order<9 且 next-order buddy 空闲才 tail 插入；
  `max_order=min(MAX_ORDER,pageblock_order+1)=11`；`page_is_buddy` 只查 PageBuddy+order+zone；
  order-3 空闲块只有在同 order-3 buddy 不空闲时保持 order-3 并在 head 插入。
- `mm/page_alloc.c:3189-3270 __zone_watermark_ok`：
  `free_pages = NR_FREE_PAGES - ((1<<order)-1)`；非 ALLOC_HIGH/HARDER 时
  `free_pages -= nr_reserved_highatomic`；非 ALLOC_CMA 时 `free_pages -= NR_FREE_CMA_PAGES`；
  比较 `> mark + lowmem_reserve[classzone_idx]`；order>0 还需 `free_area[o≥order]`
  U/M/R 链表（ALLOC_HARDER 时额外 H 链表）非空。
  `:3283-3305 zone_watermark_fast`：order0 且 `(free - cma) > mark+reserve` 直接返回 true
  （**order0 快速捷径不扣 highatomic**）。
  `:3964-4000 gfp_to_alloc_flags`：slowpath 起手 `MIN|CPUSET`；`__GFP_ATOMIC`（无 NOMEMALLOC）
  或 `rt_task(current)` 加 `ALLOC_HARDER`；CMA 加 ALLOC_CMA。
  `:4186-4440 __alloc_pages_slowpath`：先 `wake_all_kswapds`（若 KSWAPD_RECLAIM），再
  `get_page_from_freelist(alloc_flags)`；`!can_direct_reclaim` 直接 `goto nopage`。
- `mm/page_alloc.c:2248-2276 reserve_highatomic_pageblock`：
  仅由 `get_page_from_freelist` 在 `order && (alloc_flags & ALLOC_HARDER)` 成功路径调用；
  `max_managed=(managed/100)+pageblock_nr_pages`；`hh>=max_managed` 直接返回。
  仅当返回页的 pageblock 非 H/ISO/CMA 时转换整 pageblock 并 `hh+=1024`。
  `:2290-2350 unreserve_highatomic_pageblock` 只在 direct-reclaim 失败路径调用。
- `mm/page_alloc.c:8087-8163 has_unmovable_pages`：`mt==MOVABLE||CMA` 提前 return false；
  其余扫描 pageblock，`!PageLRU && !__PageMovable` 且 ref!=0 计数，`found>count` 返回 true
  → U/R 类型且含 S slab 页的 pageblock 无法被 `set_migratetype_isolate` 隔离。
- `mm/compaction.c:1473-1500`：compaction 只允许迁移 `MIGRATE_MOVABLE`/CMA 的 pageblock；
  `:2760-3026 compact_zone`/migrate_pages/undo 见 §5.6。
- `fs/file_table.c:217-259 __fput`：顺序为
  `f_op->release`（`mem_release→mmdrop`：先 `mm_free_pgd` 再 `free_mm`）→
  `security_file_free` → `file_free`（`call_rcu` 延迟）→ `dput(dentry)`→`mntput`。
  `arch/arm64/mm/pgd.c:39-46 pgd_free`：`PGD_SIZE==PAGE_SIZE` 时 `free_page(pgd)`（order-0，
  进当前 CPU PCP）。`kernel/fork.c:1015-1028 __mmdrop`：`mm_free_pgd` 在 `free_mm` 之前。
- `/proc/slabinfo` 实测可读；`/proc/zoneinfo` 实测可读且打印
  `nr_free_cma`、`nr_highatomic`、每 CPU `count/high/batch`、`vm stats threshold`。
- **设备/QEMU 配置差异（必须记录）**：设备 `merge_kirin980_defconfig` 有
  `CONFIG_COMPACTION_PROACTIVE=y`、`CONFIG_HW_PROACTIVE_COMPACT=y`，且设备
  `pageset.batch=63/high=378` 证明构建带 `BUILD_WITH_AQ=true`（
  `CONFIG_HARMONY_PERFORMANCE_AQ`，`Makefile:780-781`）。本地 QEMU kernel
  (`build/kout-arm64`) 没有 `-DCONFIG_HARMONY_PERFORMANCE_AQ`，`mm/compaction.c:54-57`
  反向 `#undef CONFIG_COMPACTION_PROACTIVE/CONFIG_HW_PROACTIVE_COMPACT` →
  **QEMU 不能编译/复现设备上的 proactive compaction、HARMONY free 路径
  compaction_capture 与 batch=63**（QEMU batch≤31，故 rev5.1 的 mod-B 证明改为
  `B>8` 动态校验）。设备 `/proc/sys/vm/*` 全部 SELinux EACCES（已只读验证），
  无法读取 `compaction_proactiveness`(源码默认15)/`compact_loop_allowed`(BSS默认0，
  vendor init 可能改写)；`should_wakeup_proactive_kcompactd` 在
  `total_free > 2*high_wmark` 且 fragmentation score 超阈值时由 order>0 分配失败
  触发 `wakeup_kcompactd`，是设备侧额外的 background order≥3 生成源。QEMU 只能
  验证通用 background/PCP/alias 噪声，不能验证 proactive/HARMONY 路径；§11.1/11.2
  的残余 panic 概率是设备固有、无法在 QEMU 完整量化的风险（上真机前由项目明确
  接受该残余）。

---

## 1. 符号、状态不变量与 A_FLOOR

全为单 zone（DMA；要求唯一 populated zone 为 DMA，否则 abort），页单位=PAGE_SIZE=4096：

```
free_p   = zoneinfo 的 pages free (= NR_FREE_PAGES, 不含 PCP 页)
cma_p    = zoneinfo 的 nr_free_cma
hh_p     = zoneinfo 的 nr_highatomic
reserve  = max(protection 元组)                 (设备 0)
managed  = zoneinfo 的 managed
pageblock_nr_pages = 1024 (pageblock_order=10, 4MiB)
max_managed = managed/100 + 1024                (reserve 的检查阈值；不是 hh 硬上限)
max_hh_eff  = round_up(max_managed, 1024)       (因 reserve 在 hh<max_managed 时再加1024，
                                                 hh 实际可达的最大值；设备最大16384)
hh0         = 监控起点（ksnitch fork 前）实测的 nr_highatomic，且全程要求 hh_p==hh0

A        = free_p - cma_p - hh_p
```

令 `U/M/R_free` 为三个普通迁移类型链表上的空闲页总数，`H_free` 为 H 链表空闲页，
则 `free_p = U/M/R_free + H_free + cma_p`（isolate 页不计入 NR_FREE_PAGES），
故 `U/M/R_free = A + (hh_p - H_free) = A + D`，`0 ≤ D ≤ hh_p`。
因为运行时强制 `hh_p == hh0`（任何变化即 abort，不 walk），实际 `D ≤ hh0`；
rev5 不使用 A 作为池上界；D 只用于垫片尺寸的保守余量（用实测 hh0，而非全局
`max_hh_eff`；若 hh 变化则监控已先 abort）。

水位门槛（运行时所有阈值取实际 zoneinfo 值，不硬编码设备数字）：

```
A_FLOOR = max(low + reserve + 1024, high + reserve + 8) + 2048
```

- 任意 order≤10 的 fastpath LOW 水位：需要 `A - ((1<<order)-1) > low+reserve`；
  order10 最坏 `A > low+reserve+1023`，`A_FLOOR` 余 ≥2048。
- kswapd 平衡检查 `pgdat_balanced(order=3)` 用 `zone_watermark_ok_safe(high)`：
  需要 `A - 7 > high+reserve`（含 snapshot/percpu 漂移余量 2048）。
- 因此 `A≥A_FLOOR` 时：
  1. 任何正常/原子 order≤10 分配的 fastpath LOW **水位**都通过；
  2. `wake_all_kswapds` 不会唤醒 kswapd（满足 high）；
  3. `reserve_highatomic_pageblock` 不会因水位慢路径被触发（详见 §5.6 H 分析）。

运行时要求并记录：从目标 mm_struct slab 分配（ksnitch 子进程创建 leaker A）之前开始，
到 close(A) 之前，`A` 始终 `≥A_FLOOR`（父进程监控 + 关键阶段每批读取；不足即
`ABORT-CAPTURE-PREP` exit(5)，不 walk）。设备当前 A≈117512-526-11264≈105722 ≫ A_FLOOR≈14160。

---

## 2. 捕获机制（rev5 核心）

### 2.1 目标状态 G（close(A) 之前必须达到并取证）

G 包含：
- **(G1)** `free_area[o].free_list[U/M/R]` 对全部 `o∈[3,10]` 为空（即 U/M/R 的
  order≥3 空闲块全空）；
- **(G2)** `A ≥ A_FLOOR`（close 前最后一次运行时实测/推算）；
- **(G3)** `skbuff_head_cache` 有足够 node-partial 空闲对象（一次性预暖，覆盖最大排空
  消息数+裕量）；`dma-kmalloc-4k` 不单独预暖：排空消息本身把它填满/持有，最终
  confirmation 后通过**释放专门预分配的8组 seed 消息（R=8，8个非空 order-3 slab）**
  得到 ≥2 个空闲对象（§5.4 step11），供 capture 的 head data/sk_buff 使用；
- **(G4)** `nr_highatomic == hh0`（自监控开始未变化；检测到变化即 abort）；
- **(G5)** 目标 slab 具备既有 discard 条件（K2-f1 释放35邻对象使 target slab
  inuse=1/frozen，K2-f2 将其 unfreeze 到 node partial inuse=1，A 的 memfd 为最后引用；
  mm_struct guard 在 close 后复核）。

### 2.2 close(A) 之后的一次 stream 发送如何捕获 S

close(A) 时（在 O_PATH dentry/inode 保护下，§5.4）：
1. `__mmdrop` 先 `mm_free_pgd`：arm64 PGD 1 页 order-0 `free_page` → 进 **CPU2 当前 PCP**
   （若 CPU2 PCP `count < high`，不触发 `free_pcppages_bulk`；preclose 检查保证）；
2. 然后 `free_mm` → `kmem_cache_free(mm_cachep, A_mm)`：K2-f2 后 target slab 在 node partial
   inuse=1，最后一次 object free 触发 `discard_slab` → `__free_pages(S, order=3)`：
   - 因 (G1) 且 S 的 pageblock 非 H/ISO/CMA（§5.6），S 的 order-3 buddy 不可能是空闲
     order-3 block（同一 pageblock），故 S 不合并、保持 order-3，插入其迁移类型链表头。
3. `__fput` 其余部分：`file_free` 走 RCU（不立即释放）；`dput/mntput` 因 O_PATH 持有的
   dentry/inode 引用不归零；无其它 buddy 页释放（§5.4）。

随后主进程立刻执行 **唯一一次** `send(r6_cap_sock[0], r6_cap_payload, 36544, MSG_DONTWAIT)`：

- 取 `unix_stream_sendmsg` 单 skb 路径（`sk_sndbuf` 校验 >2*(36544+64)）；
- `alloc_skb(3776, gfp_head)`：
  * sk_buff head：`skbuff_head_cache`，由 (G3) 命中 node-partial 空闲对象（不分配新 slab）；
  * head data：`kmalloc(4096, gfp|__GFP_DMA)` 命中 `dma-kmalloc-4k` 空闲对象（不分配新 slab）；
- frag `alloc_pages(order=3, (GFP_KERNEL_ACCOUNT&~__GFP_DIRECT_RECLAIM)|COMP|NOWARN|NORETRY)`：
  * gfp 无 DIRECT_RECLAIM；fastpath LOW 水位由 (G2) 通过；
  * 第二条件（order≥3 U/M/R 链表）此时**只有 S**（刚刚 freed）→ rmqueue 取到 S
    （若 S 在 U 直接取；若在 M/R，fallback 按 order 降序扫描到 order3 取到并移到 U 后重试，
    仍返回 S 块基址）；
  * `skb_fill_page_desc(skb, 0, S, 0, 32768)`，用户 payload[3776..36543] 拷入
    S..S+32768 → **S 页偏移 0..3775 为 compact fake page 模板**；
- 若 frag order3 因任何原因失败（如 S 在 H/ISOLATE、未丢弃、或出现竞争块导致取了别处）：
  `alloc_skb_with_frags` 不会失败而是回退为 8 次 `alloc_page(GFP_KERNEL_ACCOUNT)`；
  这会产生可检测的 PCP 计数变化（§2.3）。
- 队列到 `cap_sock[1]` 的接收队列；此后 **不 close、不实际 recv** 该 socket；只允许
  `recv(MSG_PEEK)` 读取（stream `unix_stream_read_generic` 支持 MSG_PEEK，不消耗 skb）。

### 2.3 发送后的 fail-closed 取证（在 walk 之前！）

close(A) 与 send 之间**不插入任何 syscall**。send 返回后（S 若正常已被 skb frag 持住，
此时读 /proc 不会抢走 S），用 `O(1)` 个缓存 fd 读取 `/proc/slabinfo` + `/proc/zoneinfo`，
要求以下**全部成立**，否则 `ABORT-CAPTURE-VERIFY` exit(6)（不 walk；安全退出）：

1. **mm_struct discard guard（精确值）**：baseline 在 K2-f2 完成（target 已在 node
   partial inuse=1）及 final confirmation 之后读取。要求：
   `post.num_slabs == pre.num_slabs - 1` 且 `post.num_objs == pre.num_objs - 36`
   （**精确等于**，不是 <=/>=：若 K2-f2 后/窗口内另有 mm_struct slab 被丢弃，会导致
   -2/-72 或非36的对象差，立即 abort，防 K2-f2 unfreeze 丢弃空 frozen slab 释放
   order-3 块后 guard 被不等式掩盖）；并 `post.active_objs < pre.active_objs`。
2. **head 两个 cache 不新建 slab**：
   `skbuff_head_cache` 与 `dma-kmalloc-4k` 的 `(num_slabs,num_objs)` 与 baseline 完全相同。
   - 若任一 cache 在 close→send 之间分配了新 slab（free 对象耗尽），它可能抢走 S
     （order1 slab 拆分 S 或 order3 slab 整块拿 S）→ abort。
   - 该检查也排除 background 在窗口内对这两个 cache 新建 slab 的干扰（false abort 安全）。
3. **CPU2 PCP count 精确 Δ=+1**：
   baseline `pcp0` 是 final confirmation/seed 之后、close 前的最后一次 zoneinfo
   CPU2 `pagesets.count`（此时 K2-f2 的 16 个 PGD free 已包含在基线内）；之后到发送
   完成只有 close(A)（A 的 PGD order-0 free_page 使当前 CPU2 PCP count +1）与 capture
   send。要求 sender 后 `pcp1 == pcp0 + 1`，并且 **preclose 要求 `pcp0 ≤ high-2`**
   （此处 high 是 zoneinfo 每 CPU `pagesets.high`（设备378），不是 zone 水位 high）。
   - **正常路径**：PGD +1；capture head sk_buff/dma4k 来自播种空闲对象（不动 PCP）；
     frag order-3 成功（order>0 不动 PCP）。故 +1。
   - **H / ISOLATE / S 未释放 / frag order-3 未拿到 S**：frag 回退 8×order-0，每次
     `alloc_page` 从 CPU2 PCP 的 U 链表取页（-1）或 `rmqueue_bulk` 加入
     `B = pageset.batch` 页；运行前置要求 `B > 8`（因此 `B` 不整除 8，QEMU 非 AQ
     kernel 的 B≤31 也满足；设备 B=63）且 A≥A_FLOOR（UMR 有足够页保证 refill 满 B）；
     PCP 变化 `= 1 - 8 + B*k = -7 + B*k`。若等于正常值 +1 则需 `B*k=8`，与 B>8 矛盾，
     故**不可能等于 +1**（k=0 为 -7）。若回退分配失败 send 返回 ENOBUFS（§2.4）。
   - **PCP 批量 drain**：`pcp0 ≤ high-2` 保证 close 的 +1 不触发 `free_pcppages_bulk`；
     若 background 在 final confirmation→send 窗口改变 CPU2 PCP 或 B≤8，检查/
     前置条件失败 → abort（安全）。
4. **`nr_highatomic` 不变**：`post.hh_p == pre.hh_p == hh0`（H 预留 fail-closed）。
5. **dma-kmalloc-4k 确认证据仍在**：final confirmation 观测到的 fallback（order-0）slab
   数 `F4k=(8*num_slabs-num_objs)/7 > 0` 仍成立；且 seed 释放的专门 seed 消息对象
   （§5.4 step11；来自预分配的非空 order-3 slab）使 `dma-kmalloc-4k` 至少1个空闲对象
   （slab 计数不变；可见 free 可能因 cpu_partial=2 为0/1，捕获后 Δns/nobj 验证实际可用）。

**结论（严格限定）**：以上检查全部通过时，在所有确定性失败路径（H/ISOLATE、S 未
discard、dma4k/skbuff 抢 S、frag 回退）上都会在 walk 前 abort；通过意味着：target
slab 精确 discard；final confirmation 时 U/M/R order≥3 空；capture send 没有走回退/
没有新建 slab。**但若 background 在 final confirmation 之后、frag order-3 分配之前
释放/合并出新的 order≥3 块（或通过 direct compaction 造块，或 PCP 变化恰好 mask
mod B），frag 仍可能取到该新块而不是 S，且上述观测无法区分（见 §11.1/§11.2）**。
这是 buddy allocator 无 pfn/内容读回接口下不可消除的残余竞争；rev5 不声称绝对
“证明 S 在 frag 中”，只将其列为需由 QEMU 后台压力与最小窗口测试量化的残余风险。
通过检查且无此残余竞争时，S 已被本 skb 的 frag 持住且内容为模板（页面偏移 0 起）。
之后才执行 `GL_CHAIN_PROBE` 的 `gl_write` 触发 PI walk，并用 `recv(cap_sock[1],
buf, 36544, MSG_PEEK)` 扫描 `buf+3776+0x150` 的 `sched_class` 捕获值（§4.4）。

### 2.4 错误/失败路径（全部在 walk 前 abort）

- `send(36544)` 返回 `<0`：
  * `ENOBUFS`：head/frag 分配失败（正常 G 下不应发生）→ `ABORT-CAPTURE-SEND` exit(6)；
  * `EAGAIN`：socket wmem 满（配额 bug）→ exit(6)；
  * `EMSGSIZE/EPIPE/其他`：exit(6)。
  返回 `0<n<36544` 或 `>36544`（单向 stream 不应部分返回？`unix_stream_sendmsg` 对
  36544≤size cap 单次循环返回36544；若短返回也 abort）。
- 任何 post-send 检查失败 → `ABORT-CAPTURE-VERIFY` exit(6)，**不**执行 gl_write/walk。
- 已放弃 rev4 的“send 错误 ⇒ S 已取走”等价式；错误一律不 walk。

---

## 3. 排空（drain）算法与证据（rev5 的 G1 证明）

### 3.1 排空载体：AF_UNIX SOCK_DGRAM 3776B → dma-kmalloc-4k order-3 slab

`unix_dgram_sendmsg(len=3776)`：`len≤SKB_MAX_ALLOC(16064)` → `data_len=0`、
`header_len=3776`；`__alloc_skb` 的 `kmalloc_reserve(3776+320=4096)` 走
`dma-kmalloc-4k`（`size=4096`，slabinfo `objsize=4096,objperslab=8,pagesperslab=8`），
slab `s->oo=order3(8 objs)`、`s->min=order0(1 obj)`；
失败返回 `-ENOBUFS`（`errcode=-ENOBUFS`）；wmem 满 `-EAGAIN`。

**为何必须用 4k 而不是 8k**：8k cache 的 `s->min=order1`，order3 失败后回退 order-1 slab
用原 flags（含 DIRECT_RECLAIM），当 UMR 无 order≥1 块（垫片多 order0）时会进入
slowpath direct compaction，可能改动页面并制造新 order3 块；4k cache 的 `s->min=order0`，
回退 order-0 slab 走 `rmqueue_pcplist`/order-0 快速水位捷径（A≥A_FLOOR ⇒
`free-cma > low` 必过；不需要任何 order≥1 块），**绝不触发 slowpath/compaction/reclaim**，
且若 UMR 有 cushion order0 页就必定成功。

每次 4k slab 分配判断（在 `A≥A_FLOOR` 下）：
- `allocate_slab` 先以 `alloc_gfp`（已剥 DIRECT/KSWAPD、加 NOMEMALLOC）尝试 order3：
  * fastpath LOW：水位由 A_FLOOR 通过；second condition 只要 U/M/R 存在 order≥3 块就为真
    → `__rmqueue` 必成功；
  * 若 fastpath 因 second condition 失败：slowpath `alloc_flags=MIN`（无 KSWAPD/DIRECT），
    再试一次；若有 U/M/R order≥3 块必成功；否则 `!can_direct_reclaim → nopage`
    （不唤醒 kswapd、不 direct reclaim、不 compaction）；
  * 因此 **order3 分配失败当且仅当无 U/M/R order≥3 空闲块**。
- order3 失败后 `allocate_slab` 回退 `oo=s->min=order0`，用原 `flags`
  （GFP_KERNEL_ACCOUNT|RETRY_MAYFAIL|DMA|NOMEMALLOC|NOWARN）：
  * order-0 分配 `__alloc_pages_nodemask` fastpath：`zone_watermark_fast` 的 order-0
    捷径 `(NR_FREE_PAGES - cma) > low+reserve` ⇔ `A + hh > low+reserve`，由 A≥A_FLOOR
    必过（A_FLOOR>low）；`rmqueue_pcplist` 从 CPU2 PCP 的 U 链表取页，或 `rmqueue_bulk`
    经 `__rmqueue(U,0)` 从 U/M/R 低阶块（含 cushion）取；成功 → 创建 **order-0 slab
    （1 object，1 page）**，`num_slabs+1,num_objs+1`；**不进入 slowpath/compaction**。
  * 若 UMR 连 order0 页也没有（A 检查会先失败）则回退失败 → `alloc_skb` NULL → `-ENOBUFS`。

### 3.2 可观测证据（静态公式 + 单条确认）

记 `dma-kmalloc-4k` slabinfo `(ns,nobj)`，定义
`F4k = (8*ns - nobj)/7`（要求 `8*ns-nobj >=0` 且整除7，否则 abort）。
设备初态 `8*14-112=0`（prewarm/排空前必须为0，否则 abort）。
任何新建 slab 只能是 8-obj(order3) 或 1-obj(order0)；background create/discard 只会使
`(ns,nobj)` 变化 `(+1,+8)/(-1,-8)`（order3）或 `(+1,+1)/(-1,-1)`（order0）。
因此 `F4k` 严格等于缓存中 `page->objects==1` 的 order-0 slab 数（减已丢弃者）。
我们发出的 drain 消息都留在 socket 队列中（不 recv/close），其对象被持有，对应 slab 不会
被丢弃（Final confirmation 后的 dma4k seed 释放另见 §5.4 step11，只释放 8 条预分配 seed 消息的对象）。

**Phase 1 批量排空**：在 CPU2 上单条 `send(pair[0], 3776, MSG_DONTWAIT)` 轮转 D 个 drain
socket（每 socket 发送计数 ≤ `per_sock_cap`，保证不 EAGAIN；**返回必须恰为 3776**）；每批 `B=32` 条后读一次缓存
`/proc/slabinfo`（同时读 `/proc/zoneinfo`）：
- 任一 send 返回 `!=3776`（`ENOBUFS/EAGAIN/EMSGSIZE/EPIPE/0/短写...`）→ `ABORT-DRAIN` exit(5)
  （在 A≥A_FLOOR 下 ENOBUFS 只可能来自 skbuff head 对象/order≥1 资源异常；不把它当证据）；
- 若 `F4k>0` → 进入 Phase 2；
- 若 `A < A_FLOOR + 512` → abort exit(5)；
- 若 skbuff `free_objs = num_objs-active_objs` < 512 → abort exit(5)；
- 若累计消息数 > `M_bound = max(0, F0 - 2*C_des) + 4096`（F0=排空前 zoneinfo free_p；
  每条消息平均消耗 ≤1 页 buddy：order3 slab 8 页/8 obj=1，order0 slab 1 页/1 obj=1；
  初始空闲对象/背景只使所需消息更少）→ abort exit(5)。

**Phase 2 单条确认（fail-closed 校验；见 §2.3 对 background 残余的限定）**：循环
（最多 4096 轮；调用参数必须已校验 CPU2 `pagesets.batch > 8`）：
1. 读 slabinfo baseline `(ns4,nobj4, skbuff_ns,skbuff_nobj)`；
   读 zoneinfo 记 **实时** `A_cur/free0/hh_p/pcp`；要求 `A_cur ≥ A_FLOOR + 256` 且
   `hh_p==hh0`，否则 abort（防止 background 压到水位以下导致 order-3 在仍有块时
   因水位失败而假 (1,1)）。
2. 单条发送 3776B（同一 drain 配额）。返回必须恰为 3776；任何 `<0`/短写 →
   `ABORT-DRAIN` exit(5)。
3. 读 slabinfo 取 `(ns4',nobj4', skbuff_ns',skbuff_nobj')`：
   - 计算 `ds=ns4'-ns4, dn=nobj4'-nobj4`；
   - 要求 skbuff 的 `(ns,nobj)` 不变；若变了 → abort（skbuff 新 slab 可能拆分 order3 块）；
   - `(ds,dn)==(0,0)`：本条消耗了已有空闲对象，继续循环；
   - `(ds,dn)==(1,8)`：本条数据分配了 order-3 slab（吃了一块 order≥3 空闲块）；
     `conf_pages += 8`（8 页 buddy）；检查 A；继续循环；
   - `(ds,dn)==(1,1)`：**本条新建的是 order-0(单对象 1 页) slab** → 本次分配时
     U/M/R 无 order≥3 空闲块（且无 compaction 旁路）→
     `confirmed_empty=1; conf_pages += 1; break;`
   - 其他组合（背景并发 create/discard 混合）→ `ABORT-DRAIN-AMBIG` exit(5)（不 walk）。
4. A 记账：读实时 `A_cur` 且要求 `A_cur ≥ A_FLOOR + 256`（每轮），同时维护
   `A_conf0 - conf_pages - 256 ≥ A_FLOOR + 256`（`conf_pages` 每轮按 Δnobj 计：
   order3 slab +8、order0 fallback +1；256 覆盖 order-0 slab 分配可能触发的 PCP refill
   63 页从 NR_FREE 移到 PCP 的记账差）；不足 abort。普通成功路径 conf_pages∈{1}
   （若期间出现 order3 slab 则每次+8，均记账）。

**结论（fail-closed 检查，非绝对证明）**：Phase 2 以 `(1,1)`（skbuff Δ=(0,0)、
实时 A≥floor、B>8）结束时，在“两次 slabinfo 读取之间没有 background 并发事件
改变同一 cache 的计数并恰好 alias 成 (1,1)”的前提下，存在一个该消息分配 slab 的时刻
U/M/R 无 order≥3 空闲块（G1 成立）。background 并发 alias 该 Δ 的可能性无法从全局
计数中完全排除，列为 §11.3 残余风险；所有**未 alias** 的 H/ISO/回退/水位异常都会
被 aborts 拦下。Phase 2 之后立即执行最终确认后的 seeding/baseline/close→send
（§5.4 顺序），尽量减少 G1→close 的窗口，窗口内不做打印/分配型 syscall。

### 3.3 为什么不需要垫片“不合并”证明

- 垫片（anon 2C 页 madvise 奇数页释放）若在排空期间合并成 order≥3 块，它们会被 Phase 1/2
  当作真实 order≥3 块正常消耗，只是使 A 比预期下降更多；
- A 由 `/proc/zoneinfo` 实测；若下降过多使 `A < A_FLOOR+512`（Phase1）或
  `A_conf0-conf_pages-256 < A_FLOOR+256`（Phase2）或 `A_conf0<...`（precheck）→ **abort，不 walk**；
- 成功路径的 fail-closed 检查只用到 Phase 2 末的 (G1)+(G2) 状态；不假设任何垫片 order
  （background alias 残余见 §11）。
- 垫片尺寸用 **实测 hh0** 作为 D 上界（运行时强制 hh_p==hh0；若 hh 增大则监控先 abort）：
  ```
  C_des = A_FLOOR + hh0 + cma_p + 4096   (页)
  scratch_pages = 2*C_des
  A0_req = 2*C_des + A_FLOOR + 8192
  ```
  4096 为合并/边界/PCP 损失余量（QEMU alt-free 8192 页仅约180页合并成高阶）；若损失
  更大导致运行时 A 检查失败，则安全 abort（记录后重试/分析）。设备当前 hh0=11264：
  A_FLOOR≈14160, cma≈526 → C_des≈30046，scratch≈60092 页≈235MiB，A0_req≈82444 页
  （预暖前 A0≈105722；§5.2 预暖占用 ~12–15k 页后仍 >A0_req，接收时按预暖后实测 A0
  复核）。

---

## 4. 紧凑 fake page 模板与 stream 载荷布局

### 4.1 模板（沿用 rev4 已复核通过的 compact 4KB 设计）

- 单 fake task T 位于 S+0（S 页偏移 0）：
  `0x18 state=0`、`0x28 usage=0x100`、`0x6c vip_prio=0`、`0x11c cpu=0`、
  `0x13c on_rq=0`、`0x140 prio=140`、`0x148 normal_prio=90`、
  `0x150 sched_class = PRV = S+0x700`（初始哨兵；walk 后被改为 `&rt_sched_class`）。
- 11 对 lock/waiter：`pair_i` 在 S+0x160+i*0x80：
  lock +0x00 wait_lock=0、+0x08 rb_root=0、+0x10 rb_leftmost=W0、+0x18 owner=(i==10?S:0)；
  W0 = lock+0x20（0x60B）：+0x38 lock=lock，其余0；pair10 为 capture probe（owner=S）。
- `0x700..0x9FF` 全 0（PRV 目标区；PRV+0x90=S+0x790=0；覆盖设备 pi 区
  pi_lock 0x87c/pi_waiters 0x888/0x890/pi_top_task 0x898/pi_blocked_on 0x8a0
  与 QEMU 0x974/0x980/0x988/0x990/0x998）。
- 模板长度 `GL_R6_TPL_LEN=0xA00`。
- `gl_build_page_compact(uint8_t *payload, size_t payload_len, uint64_t S,
  struct gl_page *out)`：
  * 构造 4KB `tpl[0xA00]`（所有绝对地址用 S）；
  * 清空 payload，在 **`3776 + i*4096`（i=0..7）** 各复制 `0xA00` 字节
    （最后一块 3776+7*4096+0xA00=35008 ≤ 36544）；
  * 另在 offset 0 复制一份（可选，head 线性区；正常捕获不使用）；
  * out->base=S, out->task=S, out->locks[i]=S+0x160+i*0x80,
    out->waiters[i]=S+0x160+i*0x80+0x20, out->lock/waiter/fops 取 compact-safe 值
    （R6 链只用 pair 数组与 task；任何旧代码引用 `g_gl_page.lock/fops` 的路径必须
    `#ifndef GL_R6_CAPTURE_PREP` 排除或改用 pair）。
- 设备/QEMU 字段偏移（rev4 已两面复核，实施前仍按 §10 再做一次只读反汇编复核）：
  设备 state0x18/usage0x28/vip0x6c/cpu0x11c/on_rq0x13c/prio0x140/normal0x148/
  sched_class0x150/pi_lock0x87c/pi_waiters0x888/leftmost0x890/pi_top_task0x898/
  pi_blocked_on0x8a0；QEMU pi_lock0x974/0x980/0x988/0x990/0x998；switched_from0x90。

### 4.2 gl_park_safe scrub 偏移

R6 下 `g_gl_page.base=S`（GL_HDR 在 R6 目标已为0）；`gl_park_safe` 的 scrub 由
`base+0x2000` 改为 `base+0x700`（PRV 区；`gl_write` 的 rb_change_child 读 scrub+0x10、
写 scrub+0x18=S+0x718；boot_id 读 S+0x700 的零区，安全）。非 R6 保持原偏移。

### 4.3 捕获 readback（替换 capture_unix_drain 的 R6 分支）

`capture_r6_stream_peek(int cap_fd, const uint8_t *sent, uint8_t *peek_buf, size_t len)`：
- `recv(cap_fd, peek_buf, 36544, MSG_PEEK|MSG_DONTWAIT)`；要求返回36544（短/错 → valid=0）。
  `peek_buf` 必须是**独立于 sent 的缓冲**（不能用 `r6_cap_payload` 自身作读出缓冲，
  否则比较 `buf[off]` vs `sent[off]` 恒等 → valid=0）。
- 候选仅一个：`off = 3776 + 0x150`（S 页的 sched_class）。
  读 `v=peek_buf[off]`, `s=sent[off]`；合法条件：`v>=0xffff000000000000 && v!=s &&
  ((v - GL_LINK_RT_SCHED_CLASS) & 0x1fffff)==0`；
  要求 valid==1 才设置 `g_cap_slide = v - GL_LINK_RT_SCHED_CLASS`；否则
  `g_cap_slide=0`（现有 SLIDE-CHAIN fail-closed 逻辑会 park，不再写）。
- 差异打印：对 changed 8B word（比较 peek_buf vs sent）计算 `koff = k>=3776 ? k-3776 : k`（frag 页内偏移）。
- **不 recv 实际数据、不 close cap socket**；S 页由该 skb frag 持有，后续写链复用。
- stream 的 MSG_PEEK 会推进 `sk_peek_off`（`af_unix.c:2477`）：R6 只允许一次
  `recv(MSG_PEEK)`；实施时在调用前用 `setsockopt(SO_PEEK_OFF,0)` 复位（setsockopt
  不分配页），若首次 peek 短/失败直接 fail-closed，不做第二次 peek 重试。
- 现有 `capture_diff`/`capture_unix_drain` 在 R6 下不编译/不调用（`#ifndef
  GL_R6_CAPTURE_PREP` 保留给旧目标）。

---

## 5. 固定窗口实施顺序（R6 专用，`#ifdef GL_R6_CAPTURE_PREP`）

### 5.1 编译门控与常量

- Makefile 给 `ghostlock-dev-unix-null`、`ghostlock-scap-null`、`ghostlock-scap-null-d200`
  加 `-DGL_R6_CAPTURE_PREP=1`（其余 flags 保留以复用设备偏移宏，但 R6 分支不依赖
  SPRAY_BYTES/SPRAY_FRAG_OFF/旧断言）。
- R6 新常量：`GL_R6_CAP_LEN 36544`、`GL_R6_CAP_FRAG_OFF 3776`、`GL_R6_DRAIN_LEN 3776`、
  `GL_R6_TPL_LEN 0xA00`、`GL_R6_CAP_PAYLOAD_MAX 36544`、`GL_R6_WARM_PAIRS 8`、
  `GL_R6_DRAIN_PAIRS_MAX 128`。
- `ghostlock.c` 顶部 `#ifdef GL_R6_CAPTURE_PREP` 检查必要宏
  （GL_FIXED_GEOM/GL_FIXED_OBJS=36/GL_FIXED_OBJ_SIZE=896/GL_HDR==0/
  GL_FORCE_UNIX_SPRAY/GL_CHAIN_CRED/GL_CHAIN_PROBE/GL_CAPTURE_OWNER/
  GL_SCHED_CAPTURE/GL_NO_KALLSYMS/GL_HKIP_PID_ZERO_COLLAT 等，缺一 `#error`）。
- 旧 48832/32448 相关 `_Static_assert`（如 `SPRAY_BYTES+SKB_SHARED_BYTES==32768`）
  与 `SPRAY_FRAG_OFF` 计算放进 `#ifndef GL_R6_CAPTURE_PREP`；否则用 R6 新断言。
- `GL_R6_USE_PROC_SLABINFO`：R6 下 **device 与 QEMU 一律使用 /proc/slabinfo 解析**；
  `mm_slabinfo_read()` 的编译门从 `#ifdef GL_DEVICE_BUILD` 改为
  `#if defined(GL_DEVICE_BUILD) || defined(GL_R6_CAPTURE_PREP)`，并扩展解析
  `skbuff_head_cache`/`dma-kmalloc-4k`/`dma-kmalloc-8k`/`mm_struct`；64KiB 静态缓冲
  实测足够（13967B）；cached fd 在首次需要前打开并完整预读一次，后续 lseek+read 复用；
  保留 sysfs 路径仅给非 R6 旧目标。
- `/proc/zoneinfo` 同样用 R6 专用 cached fd + 静态64KiB缓冲：首次完整读取到 EOF（让
  seq_file 的 `m->buf` 分配/扩容完成），之后只 `lseek(0)+read` 复用，不在 close 前
  关键阶段 open/分配；解析 `pages free/min/low/high/managed/nr_highatomic/nr_free_cma/
  protection` 与每个 CPU 的 `pagesets count/high/batch`、`vm stats threshold`。

### 5.2 填空 socket/缓存与软件状态（socket 创建可在早期；预暖在 fixed window 内）

> 预暖本身在 fixed window 的 K3（K2-e 之后、K2-f1 之前）执行，此时 target slab
> 仍 FULL、A/邻对象均被 memfd 钉住（§5.4 step4a），避免在 ksnitch 泄漏长窗口前
> 预暖的 skbuff 空闲对象被系统网络活动消耗掉。

- 新的 R6 全局数组（R6 下不分配旧 `spray_sockets[2][512]`，避免 fd 爆炸）：
  * `r6_warm[8][2]`（AF_UNIX SOCK_DGRAM，SO_SNDBUF=8MiB）：pair0 为 keep，pair1..7 为
    discard；
  * `r6_seed[2]`, `r6_seeddummy[2]`（AF_UNIX SOCK_DGRAM，**同样 setsockopt
    SO_SNDBUF=8MiB 并 getsockopt 验证发送端返回 sk_sndbuf≥16MiB**）——dma4k seed 对象；
  * `r6_drain[D][2]`（AF_UNIX SOCK_DGRAM，SO_SNDBUF=8MiB，D 动态≤128）；
  * `r6_cap[2]`（AF_UNIX SOCK_STREAM，SO_SNDBUF/SO_RCVBUF=8MiB）。
  每对 setsockopt 后 getsockopt 验证返回 ≥阈值（SNDBUF 回报 sk_sndbuf），失败 abort。
- **skbuff 预暖（一次大批量 send→recv 构造，修正 rev5 早期“多轮 send16/recv14”
  不可累积 free 的错误）**：
  * 预暖必须让空闲对象净累积：先一次性发送 N≈62k 条 128B dgram（全部保持 live），
    再只接收/释放其中 7/8，保留 1/8 live 作为各 slab 的防丢弃钉子。
  * 路由：全局发送序号 i（每个 `send` 恰好分配1个 sk_buff +1个 dma512 data）：
    `i%8==0` 发往 keep(pair0)；`i%7+1` 发往 discard(pair≤7)。任意连续8条中恰1条
    keep → 任意25-obj skbuff slab（slab 对齐可能偏移+1顺序填充）至少含3条 keep；任意
    32-obj dma512 slab 至少4条 keep，释放 discard 时不会产生空 slab discard。keep/
    discard 各 socket 队列量按保守 truesize≤1024B（128B dgram 实测估约832B）检查
    ≤ sk_sndbuf-余量（N≈69k 时 keep≈8.6k、每 discard≈8.6k，8.6k*1024≈8.8MiB <16MiB）。
  * 目标公式（计入预暖自身占用约0.205页/条≈0.234页/free object，及可见 free 的
    CPU-partial/current-slab 隐藏余量：skbuff `cpu_partial=13` 按 insertion pobjects
    计（≈1/frozen slab），最多14个 frozen slabs，每 slab 可藏~22 free objects，加
    current slab ~22，hidden ≤~330 objects；+4096条消息裕量≈3584 discard frees
    覆盖该隐藏量与 background。运行时按 slabinfo 的 objperslab 记录/校验）：
    ```
    target_skb = ceil(max(0, F_init - 2*C_est + 16384) / 1.30)
    N          = ceil(target_skb * 8 / 7) + 4096       (exact integer)
    keep_count = floor((N - 1) / 8) + 1               (i%8==0)
    discard_count = N - keep_count
    ```
    （F_init=预暖前 zoneinfo free_p；C_est 用该次读数的 A_FLOOR/hh0/cma 计算；
    `freed_count == discard_count` 用整数精确校验）。
  * 发送全部 N 条（返回必须恰为128；任何错误 abort）；用 `recv(...,MSG_DONTWAIT)`
    逐条清空 pair1..7 的接收队列直到 EAGAIN，校验 `freed_count == discard_count`；
    pair0 (keep) 永不 recv。**recv 必须带 MSG_DONTWAIT（或 O_NONBLOCK）**，否则最后一次
    recv 会永久阻塞。
  * 读 slabinfo 校验 `skbuff free = num_objs-active_objs ≥ target_skb`；若不足 →
    abort exit(5)（不进入 scratch）。（可见 free 不含 CPU-partial/current slab 隐藏对象；
    上述 +4096 消息裕量≈3584 discard frees 覆盖 hidden ≤~330 与 background。）
  * 预暖后重新读 zoneinfo 得 `F_after/A0/cma/hh/managed`，重算 `A_FLOOR/C_des/A0_req`；
    要求 `A0 ≥ A0_req` 且 `skbuff free ≥ max(0, F_after - 2*C_des + 2048) + 8192`
    （F_after 已扣预暖内存；若不满足 abort）。注意每次 pool/mem 计算使用同一时刻读数。
- **dma4k seed 对象（保证 capture head 的4k空闲对象来自非空 slab）**：
  * **在 prewarm 之前**（此时 UMR order≥3 来自 boot/scratch 前最充足；prewarm 的
    13–15k 页 order1/2 slab 可能消耗大量 order3 块，不能放在 seed 之后）：
    1) **前导 pad**：读 slabinfo 得 `initial_dma4k_num_objs`，计算
       `pad = round_up(max(256, initial_dma4k_num_objs + 64), 8)`，向
       `r6_seeddummy[0]` 连发 `pad` 条 3776B dummy（全部永久 live；耗尽/填满设备
       初态 partial/free dma4k slab，确保之后 seed 落在 fresh order-3 slab；容量
       `(pad+120)*4608B < sk_sndbuf` 校验；发送数记日志）。
    2) 再分配 8 组 3776B dgram，每组 **先向 `r6_seeddummy[0]` 连发8条 dummy，
       再向 `r6_seed[0]` 发1条 seed，再向 dummy 连发7条**（每组16条，seed 位于组内
       第9条）；全部保持 live。
    因为一个 dma4k slab 共8个对象，seed 前最多7个槽，前8条 dummy 保证同 slab 的前置
    槽都是我们的 live dummy；后7条 dummy 填满其后槽；因此每个 seed 所在 slab 的另
    7个对象必为永久 live 的 dummy（除非 background 在 CPU2 同一 cache 插入分配；
    以 F4k/slab 校验和 QEMU 测试验证）。8 组连续16条分配使 8 个 seed 的分配序位相差
    16（=2 个 slab），分属 8 个不同 slab；前导 pad 保证这些 slab 来自 fresh order-3
    slab（不依赖 preexisting partial 的 foreign 对象）；所有 pad/dummy 全程 live 直到
    进程结束；
    step11 释放 8 条 seed 时每个 slab 仍留7个永久 live 的 dummy（若 background 在
    CPU2 同 cache 插入分配导致不成立，step11 slab Δ 检查与 post-send Δ 检查 abort）。
  * 每发完/全部发完后校验 `dma-kmalloc-4k F4k=(8*ns-nobj)/7 == 0`（仍无 fallback slab）。
  * 校验 `dma-kmalloc-4k` 初始/预暖后 `F4k = (8*ns-nobj)/7 == 0`（seed/dummy 使用
    order3 slab，不产生 fallback slab）；R6 排空只使用 dma-kmalloc-4k。
- 注意：预暖发生在 **target slab 仍 FULL（A 还活着）之前/期间**，即使预暖发生 slab
  分配也只消耗普通内存，不会碰 S；预暖后检查 `A0 ≥ A0_req`。

### 5.3 父进程监控（H/A 不变量）

从 fork ksnitch 子进程之前开始，父进程在等待/各阶段读取缓存 `/proc/zoneinfo`
（50ms 间隔的等待循环或各阶段前后），校验 `A ≥ A_FLOOR` 且 `hh_p == hh0`
（hh0 为 ksnitch fork 前首次实测）；若违反 → 不进入/继续关键阶段，
`ABORT-CAPTURE-PREP` exit(5)（或若 ksnitch 子进程在跑，先 kill 干净，不 walk）。
在 K2/fixed window 内各批 drain/preclose 读取同样校验。

### 5.4 fixed release window（替换旧 5019–5486 顺序，全部 R6 分支）

0. `report_mm_cache` 用 /proc/slabinfo（日志在 close 前安全；close 后不再调用直到
   post-send 检查完）。固定窗口开始时显式 `sched_setaffinity(0)` 绑定
   `GL_GROOM_CPU`(CPU2) 并 `sched_getcpu()` 复核（后续所有 close/madvise/send/
   PCP 读数必须在其上；失败 abort exit(5)）。
   - **缓冲预触/锁页**：`r6_cap_payload` 在泄漏得到 S 后即由 `gl_build_page_compact`
     写入模板（此后 step0 **不再 memset**，避免擦除模板）；模板写入使其 resident；
     step0 对其调用 `mlock(r6_cap_payload,36544)` 并检查返回0（mlock 仅置 VM_LOCKED，
     不修改内容；模板写入在前保证 resident）。`r6_drain_payload`(3776) 预填后也
     `mlock`（长 scratch/drain 阶段可能 swap，Phase1/2 copy_from_user 缺页会扰动
     PCP/A）。**另外保留独立的 `r6_peek_buf[36544]`**（与 `r6_cap_payload` 不 alias；
     在 fixed window 前写入/预触页面但**不 mlock**；probe 后 S 已被 skb frag 持有，
     peek 的 copy_to_user 缺页即使分配 order0 也抢不走 S，且后续无 PCP baseline 检查）。
     `r6_cap_payload`/`r6_drain_payload` 用 `__attribute__((aligned(4096)))`；precheck
     读取/上调 RLIMIT_MEMLOCK，要求 `cur/hard ≥ 64KiB`；两数组 mlocked 页数上限
     10页(40960B)（若链接布局使 cap 跨10页+drain1页=45056B，仍<65536）；检查两个
     mlock 返回0，并要求 post `VmLck ≥ 36864`（保守下界），QEMU/设备记录实际值。
   - **warm r6_cap**：在 seed/prewarm 基线之前用 `r6_cap` 做一次 **≤1KiB** 小 stream
     send+recv 并清空队列（避免 alloc 4k/seed slab），预热 SELinux
     `security_socket_sendmsg` AVC 缓存/文件/socket 路径；本进程不发送
     SCM_RIGHTS（但 `unix_tot_inflight` 是系统全局计数，其他进程可能有 inflight fds；
     `wait_for_unix_gc()` 仍可能触发同步 unix_gc，在我们的 CPU2 上下文释放 garbage
     UNIX skbs，可能回吐 slab/PCP 页并生成 order≥3 块/改变 PCP；列为 §11.8 residual，
     实施期在 precheck 记录/日志）。
   - 校验 CPU2 `pagesets.batch > 8`（§2.3；设备63，QEMU≤31）、`pagesets.high` 已解析；若否 abort。
1. **O_PATH guards（A 与 K2 所有 memfd 的 dentry/inode + filp slab 保护）**：
   - kill A 之前对 `/proc/<A>/mem` 做 `open(O_PATH|O_CLOEXEC)` 得 `g_r6_a_path_fd`；
   - 对 K2 的 70 refs +16 ballast，在 **每个** `open_mem(pid)` 之后立刻对同一路径
     `open(O_PATH|O_CLOEXEC)`（存 `path_fd`，与 mem_fd 交替分配，令每个 25-obj filp
     slab 中约一半对象是长命 O_PATH file；K2 结束时这些 O_PATH fd 全部保留）。
     每次 open 后用 `fstat(mem_fd)`/`fstat(path_fd)` 比较 `st_dev/st_ino` 必须相等，
     确认 O_PATH 钉住同一 inode（不严格证明同一 dentry 实例，但 proc mem 的 inode
     唯一对应 pid/inode；不等则 abort exit(5)）。
   - 目的：close 70/16/A memfd 时 `dput/iput` 不归零（保留 dentry/inode）；且后续
     `file_free_rcu` 把 memfd 的 struct file 还回 filp slab 时 slab 内仍有 O_PATH
     对象存活，不产生 filp slab discard/order0-1 页回吐。O_PATH 不调用 `mem_open`，
     不增加 mm_count（fs/open.c:726-729）。
2. **A memfd + kill A**：`open_mem(A.pid)` 保存 `leak_mem_fd`；kill A + waitpid；
   `usleep 50ms`；`drop_active_mm()`；`usleep 100ms`；`drop_active_mm()`。
   此时 target slab 仍 FULL（A 与 35 邻对象均被各自 memfd 钉住）。
3. **K2-a/b/c/d/e**（同 rev4 几何）：断言 objects_per_slab==36/pre_count==35/g_pad_n==0；
   70 refs +16 drain ballast 逐个 `open_mem(pid)` + 紧邻 `open(O_PATH)`（step1）；
   kill+waitpid 86 子进程；occ stop/join；`usleep≈1000ms`（让 A/子进程的 task/stack/
   signal 等异步释放完成；此时 **target slab 仍是 FULL**，所有 70+16 memfd 仍 open）。
   其中 K2-a 打开的 16 个 drain-ballast memfd 严格对应 ballast 槽位
   `s=13..28`（idx=1+s*36），与 step3b 使用的 s=0..12,29..31 不相交。
   **3b. CPU2 mm_struct cpu_partial 链清场（R6 取代旧的 GL_FIXED_PREFILL=13 盲推）**：
   旧代码在 4666-4717 盲杀 13 个 ballast child 会把 CPU2 partial chain 的 pobjects
   推高到 ~13，使 K2-f1 第一次 push 就把 target 提前 unfreeze 到 node partial。
   R6 关闭旧预填逻辑，改为在 target slab 仍 FULL 时，逐个 kill/wait 专用未占用
   ballast child（s=0..12 与 s=29..31，共16个，与 K2-f2 使用的 s=13..28 和 K2-f1 的
   70 refs 不重叠），每杀一个读一次 cached slabinfo 的 mm_struct `active_objs`：
   当观察到 active_objs 下降 ≥8（unfreeze_partials 把 frozen partials 移到 node
   partial 的迹象；单次 push 只会隐藏1个 free object，不会使 active 下降≥8），且
   reset 前后 mm_struct 的 `(num_slabs,num_objs)` 不变，即停止；此时本次 push 的 slab
   成为 CPU2 partial chain 上的新头，`pobjects = page->objects-page->inuse = 1`
   （full slab 释放1对象；同步性由 kill+waitpid 后 mm 引用全无保证；若某 child 的
   mm 因 active_mm borrow/额外引用未同步释放，则 active 不降，重试后续 child，最多
   16 个）。要求 ≤16 次内检测到该下降，否则 abort exit(5)；此后到 K2-f1 之间不再有
   mm_struct 释放/分配。若 16 次均无下降，或 reset 中 mm slab 计数异常，abort（不
   walk）。这些 child 的 PGD/order0 页释放发生在 Phase1 之前（可能 order3 块由
   Phase1 排空），记录 `mm_reset_kill_idx`/drop 供日志。
4. **内存准备（K3，target slab FULL 期间做全部慢操作）**：
   a. 读 zoneinfo/meminfo/slabinfo（cached），验证唯一 populated zone DMA（QEMU 同）、
      `sysconf(PAGE_SIZE)==4096`、memcg root（`/proc/self/cgroup` 有 `memory:/` 或
      QEMU无 memory 行；否则 abort）、`wmem_max` 可读、
      `skbuff_head_cache/dma-kmalloc-4k/mm_struct` 行存在、
      `dma-kmalloc-4k` 初态 `F4k=(8*ns-nobj)/7 == 0`（无 fallback slab，否则 abort）、
      `hh_p == hh0`、CPU2 `pagesets.batch>8`（§2.3 mod-B 证明前提；否则 abort）、
      每个 `pagesets.high` 已知（解析具体 CPU2 的 high，不是 zone watermark high）。
   b. 按 §5.2 **先做 dma4k 前导 pad（`pad=round_up(max(256, initial_dma4k_num_objs
      +64),8)` 条永久 live dummy）**，再做 8 组（8 dummy + seed + 7 dummy）发送
      （校验 F4k==0/无 fallback；记录 pad/seed 数、slabinfo 与 wmem 占用），
      再做 skbuff 一次性大批量预暖（send N → MSG_DONTWAIT recv discard；keep 不 recv）；
      记录 target/N/keep/discard/freed 与内存占用。
      完成后再读 zoneinfo/slabinfo：得精确 `F_after/A0/cma/hh/managed`，按实测 hh0
      重算 `A_FLOOR/C_des/A0_req`；要求 `hh==hh0`、`A0≥A0_req`；
      `skbuff free ≥ max(0, F_after-2*C_des+2048)+8192`；`dma4k F4k==0`。任一不满足
      → abort exit(5)（在 scratch 之前，安全）。
   c. `scratch_len=2*C_des*4096`；`mmap(MAP_PRIVATE|MAP_ANONYMOUS)`，CPU2 单线程顺序
      写每页首字节（fault 全部 2C 页；不 MAP_POPULATE）；失败 abort。
   d. 逐页 `madvise(addr+i*4096,4096,MADV_DONTNEED)` 对所有奇数 i（0-based：free
      第1,3,5...页，保留偶数页 allocated；EINTR 重试）；失败 abort。
   e. 读 zoneinfo 记 `A_post/free_p/pcp`；校验 `A_post ≥ A_FLOOR+512`、`hh==hh0`
      （否则 abort）。
5. **分配 D 个 drain socket pairs**：`maxmsgs = max(0, F0 - 2*C_des + 4096)`
   （F0=预暖后、scratch 前 zoneinfo free_p，与 §3.2 M_bound 同一公式；每条消息 ≤1 页
   buddy，含 skbuff/碎片/PCP 余量4096）；`per_sock_cap = floor((getsockopt(SO_SNDBUF)-1)
   /GL_R6_DRAIN_TRUESIZE)-8`，`GL_R6_DRAIN_TRUESIZE=5120`；
   `D=clamp(ceil((maxmsgs+4096)/per_sock_cap), 16, 128)`；若 `ceil((maxmsgs+4096)
   /per_sock_cap) > 128` → abort（QEMU 需 glshape）；并校验
   `D*per_sock_cap ≥ maxmsgs + 4096`（覆盖 Phase2/final confirmation 的消息配额
   裕量）；创建后逐个校验 SO_SNDBUF/getsockopt，失败 abort。
   drain 发送严格按 **socket 0,1,...,D-1 循环、每轮每 socket 1 条**（返回必须恰3776）。
6. **Phase 1 drain**（§3.2，target slab 仍 FULL）：发送/监控/abort 规则；每批读
   slabinfo/zoneinfo；累计 `drain_sent`。中途如 `A < A_FLOOR+512`、`hh_p != hh0`
   或 skbuff free<512 → abort。当 `F4k>0` 时停止 Phase 1（此时 UMR order≥3 已空；
   target slab 仍 FULL）。
7. **K2-f1（只 close 70 ref memfds，暂不 close 16 ballast）**：
   - 逐个 close 70 个 ref mem_fd（`cr=close`；不得 printf/malloc）；要求 70 个都成功
     （否则 exit5）。这释放 target slab 的 35 个邻对象（+相邻 slab 的35个）以及
     70 个 PGD order-0 页：
     * 35 个邻对象释放：target slab 第一次从 full→partial 时被 freeze 到 **CPU2 的
       per-cpu partial 链**（inuse→1，A 对象仍被 A memfd 钉住）；CPU2 以外的 CPU
       无法从中分配 mm_struct，short 窗口内 background CPU2 mm 分配风险远低于 node
       partial 暴露；
     * 70 个 PGD 页进入 CPU2 PCP；若起始 count 高，可能触发 0、1 或 2 次
       `free_pcppages_bulk(batch=63)` 把 order0/1/2 页倒入 buddy（可能与 cushion/PGD
       合并出 order3 块）——由下一步 Phase 2a 排空吸收；
     * 因 step1 的 O_PATH guards，dentry/inode 与 filp slab 不产生 buddy 页释放。
   - close 后读 zoneinfo 得 `A_conf0` 与当前 pcp 计数（作为 Phase2a A 记账基准）。
8. **Phase 2a 确认（K2-f1 之后、K2-f2 之前；target slab frozen）**：
   按 §3.2 单条确认循环，得到 `confirmed_empty=1`、`conf_pages`，吸收 K2-f1 的
   70 PGD/page 释放（含可能的多达 2 次 `free_pcppages_bulk` 倾倒）可能产生的
   order≥3 块。校验：实时 A≥A_FLOOR+256；`A_conf0-conf_pages-256 ≥ A_FLOOR+256`；
   skbuff free≥128；`F4k>0`；`hh==hh0`；CPU2 `pagesets.batch>8`。
9. **K2-f2（close 16 ballast memfds → unfreeze target slab；在 final confirmation 之前）**：
   逐个 close 16 个 `drain_fds[k]`；要求 16 个都成功。它们各释放一个 ballast mm_struct
   对象（同 slab 仍35个 live 对象）和16个 PGD order-0 页进 CPU2 PCP。
   - 与 rev5 早期版本不同：**不假设 K2-f2 不产生 order≥3 页**——16 个 PCP 页若触发
     `free_pcppages_bulk`、或 `unfreeze_partials()` 丢弃 CPU partial 链上的空 mm_struct
     slab（`slub.c:2430-2447`），都可能把 order≥3 页释放到 buddy；因此后续必须再做
     final confirmation。
   - K2-f2 把 target slab（若此前 frozen）移到 node partial inuse=1（close A discard
     前提）；从此刻到 close 之间 target slab 在 node partial 上暴露，窗口由紧接的
     final confirmation + seed + baseline 组成（通常 1 条确认消息 + 数十次 recv/读，
     ~ms 内）；若 background mm_struct 分配抢走 target slab 对象，最终 mm guard 精确
     差检查失败 → abort，不 walk。
10. **Final confirmation（K2-f2 之后，紧邻 baseline/close 的最后一次空 order≥3 证据）**：
    再次按 §3.2 单条确认循环（dma-kmalloc-4k），直到最后一条消息出现
    `(ds,dn)==(1,1)`、skbuff Δ=(0,0)、实时 A≥A_FLOOR+256、hh==hh0；期间任何 `(1,8)`
    表示 K2-f2/background 造出的 order3 块，继续循环排空并记 `conf_pages2`。
    循环上限 4096；若出现非预期 Δ/错误 abort exit(5)。完成后 `cache free0`（fallback
    slab 的唯一对象被该消息持有）。
11. **dma4k seed 释放（给 capture 的 head 提供非空 slab 的空闲对象）**：
   从 `r6_seed[1]` 接收端 `recv` R=8 条消息（返回必须恰3776；对应 8 组 seed 的
    对象，位于 8 个不同 order-3 slab，每个 slab 的 7 个 dummy 兄弟对象仍 live）。
   该 recv 只把 sk_buff 与 dma4k 对象还回非空 slab，不触碰 buddy/PCP。
    读 slabinfo：要求 `skbuff_head_cache`/`dma-kmalloc-4k` 的
    `(num_slabs,num_objs)` **与 seed 前（final confirmation 结束时）完全相同**（若
    seed 使某 slab 变空丢弃 → abort，防其页回吐 buddy）；并要求
    `skbuff free≥64`、`dma-kmalloc-4k free = num_objs-active_objs ≥ 2`
    （cpu_partial=2 时 R=8 个不同 slab 第一次 free 会通过 unfreeze 显露 ≥6 个
    node-partial 空闲对象；≥2 保守）且 `F4k>0`。
12. **最终 baseline（close 前最后一次读）**：读 slabinfo 与 zoneinfo，固化：
    `mm_pre`（num_slabs/num_objs/active_objs）、`skbuff baseline`、`dma4k baseline`、
    `hh_baseline`、`pcp0`（CPU2 pagesets.count）、`free_baseline`、`A_final`。
    要求：
    - `pcp0 ≤ pageset_high - 2`（**pageset high**，设备378；保证 close A 的 PGD +1
      不触发 `free_pcppages_bulk`；否则 abort exit(5)，不尝试震荡式调整）；
    - `hh==hh0`、`A_final ≥ A_FLOOR+256`、`F4k>0`、`skbuff free≥64`、`dma4k free≥2`。
    **之后不再任何打印、读文件、recv、open 或 malloc；只允许 close(A) 与 send。**
13. **close(A memfd)**：`close(leak_mem_fd)`（若 leak_mem_fd<0 abort 更早）。
14. **capture send**：`send(r6_cap[0], r6_cap_payload, 36544, MSG_DONTWAIT)`；
    返回码检查（§2.4）。
15. **post-send verify**（§2.3）：读 slabinfo + zoneinfo，要求 `pcp1 == pcp0 + 1`
    及 (a)mm 精确 guard (`num_slabs==pre-1,num_objs==pre-36,active降`)、
    (b)skbuff/dma4k Δns=Δnobj=0、(c)hh 不变、(d)F4k>0 全部通过才继续；否则
    `ABORT-CAPTURE-VERIFY` exit(6)（不 walk）。
16. **probe walk**：`gl_write(s1_pair(GL_PAIR_PROBE), g_gl_page.task,
    g_gl_mm_b + GL_OFF_MM_TOTAL_VM, target_page, hwfd, 1)`；成功后
    `capture_r6_stream_peek(r6_cap[1], r6_cap_payload, r6_peek_buf, 36544)` 取 slide；
    valid!=1 走现有 SLIDE-CHAIN pause fail-closed。
17. **禁用/替换所有旧代码触点（R6 编译门控逐一列出）**：
   - `setup_sockets()` 的旧 `spray_sockets[2][512]` 2048-fd 分配在 R6 不编译，改为
     新建 `r6_warm/r6_seed/r6_seeddummy/r6_drain/r6_cap`；
   - 旧 `gl_build_page()` 两次调用（~4487/4496）、`GL_SPRAY_HAS_FRAG_COPY` 第二
     模板拷贝、`g_xattr_payload=malloc(XATTR_PAYLOAD=32700)` 均不用于 R6：R6 使用
     静态 `r6_cap_payload[36544]`/`r6_drain_payload[3776]`（§4.1，避免 32700 越界）；
   - 旧 fixed prefill13/ballast blind kill（~4666-4717）由 step3b reset 取代；
   - 旧 5019-5486 固定释放窗口、旧 seed/blanket release（~5494-5680）、旧 tight/
     xattr spray（~5311-5367、5703-5716）、旧第二 burst `for(;burst_sends...)` 全部
     不编译/不执行；`burst_sends=0`，最终返回路径修正（成功链不返回；失败 exit/pause）；
   - 旧 `capture_unix_drain`/`capture_diff`/`SPRAY_FRAG_OFF`/`SPRAY_BYTES` 断言/
     `buddy_order3()` 调用/`report_mm_cache` 旧路径在 R6 不编译或改 R6 专用；
     `gl_park_safe` scrub 用 base+0x700（§4.2）；probe 后调用
     `capture_r6_stream_peek`（§4.3）而非旧扫描；
   - R6 主流程从本 fixed 步骤 step1..18 直接进入 `GL_CHAIN_PROBE` walk，中间不经过
     任何旧 release/spray/diagnostic 代码块（实现时用 `#ifdef GL_R6_CAPTURE_PREP`
     包裹整个 replaced region，并编译后 `nm/grep` 审计旧符号不出现）。
18. 后续 `SLIDE-CHAIN`/write1/cred/HKIP 链逻辑不变（使用 compact pairs）。

### 5.5 fd/容量预算

- R6 新 fd：`r6_warm` 8 对=16；`r6_seed`/`r6_seeddummy` 4；`r6_drain`≤128 对=256；
  `r6_cap` 2；O_PATH guards 87（A 1 + 70 refs +16 ballast）。
- 旧 `spray_sockets` 在 R6 不分配（`setup_sockets` 编译分支）；其余固定 fd（K2 memfds
  87+A 1+既有探测 <~700）。总计 <1400；要求 `rlimit(RLIMIT_NOFILE) ≥ 4096`
  （设备实测32768，QEMU setrlimit 后足够），否则 fatal return 1（不 fork）。
- socket wmem：每条 3776B dgram 的 truesize 计算约 4096(data 对象)+skb 开销；
  quota 采用保守上界 `GL_R6_DRAIN_TRUESIZE=5120`，`per_sock_cap =
  floor((sk_sndbuf-1)/5120)-8`；每条 send 前按 socket 配额检查；EAGAIN 即 abort。
- capture stream：`sk_sndbuf=16MiB`，要求 `(sk_sndbuf>>1)-64 ≥ 36544`（16MiB 满足）。

### 5.6 H / ISOLATE / compaction 的正式分析与 fail-closed

- 目标 mm_struct slab 分配（gfp GFP_KERNEL，migratetype U）通过 `__rmqueue(U,3)`
  扫描 U→R→M（fallback 表不含 H/CMA/ISO），H pageblock 的空闲页只在 H 链表/（或
  PCP 临时项，但 order>0 不用 PCP），故 **分配时刻 S 的 pageblock ∈{U,M,R}**，非 H/CMA/ISO。
- 新 H 预留（`reserve_highatomic_pageblock`）只在 `get_page_from_freelist` 的
  `order>0 && (alloc_flags&ALLOC_HARDER)` 成功时发生。`A≥A_FLOOR` 时：
  * fastpath LOW 的水位对 order≤10 必过；
  * slowpath 只能因 fastpath second condition（U/M/R 无 order≥req 块）失败而进入；
    HARDER 版本若从 H 链表成功，返回页 pageblock 本就是 H → reserve 检查 `is_migrate_highatomic`
    直接返回（hh 不增、不转换）；
  * 若 H 链表也无合适块，normal rmqueue 对同一 order 也无 U/M/R 块，只能靠
    direct compaction/reclaim 新造块（armed only if gfp DIRECT_RECLAIM；`__GFP_ATOMIC`
    无 DIRECT_RECLAIM 直接 nopage）。这是唯一残余路径：若它造出的块恰在 S 的 pageblock
    且随后被 HARDER 成功分配，hh 会 +1024。监控层对 `hh_p` 做运行时不变检查，任何变化
    即 abort（fail-closed）；QEMU 测试将用 GDB 强制 H/ISO 验证 post-send 检查也能在不 walk
    的情况下 abort。
  * S 的 pageblock 若是 M，compaction 理论上可在其内迁移出空块；若让其成为 H，S 在 close
    时进入 H 链表 → frag order-3 拿不到 S → 按 §2.3 PCP Δ 检查在 walk 前 abort。
- ISOLATE：U/R pageblock 含已分配 S slab 页，`has_unmovable_pages` 返回 true，
  `set_migratetype_isolate` 失败；M/CMA pageblock 可被隔离但迁移时 S 页不可动，
  `test_pages_isolated` 失败并 undo；若 close 恰落在隔离窗口，S 进入 ISOLATE 链表 →
  frag order-3 拿不到 S → 回退8×order0 → PCP Δ 检查失败 → abort（不 walk）。
- 结论（限定于无 §11.1 竞争块生成）：H/ISOLATE 两条路径在 post-send 检查处被
  **fail-closed** 捕获（frag 回退导致 PCP Δ mod B 非1/dma4k Δ非0），且 §5.3/§5.4
  的 A/hh 监控尽量使其不发生。**若同时发生 §11.1 的 background 新建/合并 order≥3
  块（含设备 proactive compaction）并顶替 S 被 frag 取走，则仍可能走回退/或取错页；
  该残余不由本 H/ISO 论证消除（见 §11.1）。**

---

## 6. 日志、退出码与 ABORT 处理

- 所有新检查在 close 前失败：打印 `[reclaim] ABORT-CAPTURE-PREP: <reason>`（或
  `ABORT-DRAIN`/`ABORT-DRAIN-AMBIG`）→ fflush → exit(5)。此时 S 仍被 A memfd 钉在
  target slab（或至少未 walk），安全。
- capture send 失败：`ABORT-CAPTURE-SEND` exit(6)。
- post-send 检查失败：`ABORT-CAPTURE-VERIFY: <which>` exit(6)，不 walk。
- mm slab guard 不足：`ABORT-NO-DISCARD` exit(3)（不 walk）。
- 既有 pause 路径：open_mem/O_PATH/geometry 失败保持原 fail-closed pause（RUNBOOK 人工
  停 capture）。
- 临时确认/排空统计：预暖/准备阶段可打印；**Phase 1 期间每批最多打印统计（此时 S 仍
  allocated，安全但会改变时序，建议仅存内存、post-send 后统一打印）**；最终 confirmation
  循环内及 close 前不打印，结果在 post-send verify 通过后/失败 abort 时打印。
- 日志行（多数在 post-send verify 通过后/失败 abort 时统一输出；数值存内存）：
  * `[reclaim] r6-prep: free=<p> cma=<p> hh=<p> A=<p> min=<p> low=<p> high=<p>
    managed=<p> hh0=<p> max_hh_eff=<p> A_FLOOR=<p> C_des=<p> scratch=<p> A0=<p> A0_req=<p>`
  * `[reclaim] r6-prewarm: target=<n> N=<n> keep=<n> freed=<n> skbuff_free=<n>`
  * `[reclaim] r6-drain: sent=<n> A=<p> F4k=<n> skbuff_free=<n> phase=1`
  * `[reclaim] r6-drain: confirmed_empty=<0/1> fallback_slabs=<n> conf_pages=<n>
    A_conf0=<p> A_final_min=<p> seeded=8`
  * post-send（verify 通过后或 abort 时）打印：
    `r6-post: mm=<slabs/objs/active pre->post> skbuff_delta=(ds,dn) dma4k_delta=(ds,dn)
    pcp0=<pre>->pcp1=<post> (want +1) hh=<pre>-><post> free=<pre>-><post> guard=<ok/fail>`
  * 成功 capture 后：`[capture] r6 stream: len=36544 peek=... valid=<0/1> slide=...
    2MB_aligned=...`（沿用现有 capture 输出习惯）。
- 退出码汇总：3=NO-DISCARD；5=DRAIN/PREP；6=SEND/VERIFY；既有链失败 pause/exit 不变。
- RUNBOOK 规定 host capture 见到 `ABORT-` 行后手动停止（tail -f 不 EOF）。

---

## 7. 数值示例（设备当前，动态值以运行时为准）

```
A0(预暖前) ≈117512-526-11264 = 105722
A_FLOOR = max(10668+1024, 12104+8)+2048 = 14160
hh0 = 11264 (运行时强制不变)
max_hh_eff = round_up(14368+1024,1024) = 16384（仅文档；D 用 hh0）
C_des = 14160 + 11264 + 526 + 4096 = 30046 页
scratch = 2*C_des = 60092 页 (≈235 MiB)
A0_req = 2*C_des + A_FLOOR + 8192 = 82444 页
F_init = 117512
target_skb = ceil((F_init - 2*C_des + 16384)/1.30) = ceil(56772.31) = 56773
N_prewarm = ceil(target_skb*8/7)+4096 = 64884+4096 = 68980
keep_count = floor((68979)/8)+1 = 8623; discard_count = 60357
prewarm 页占用 P≈0.205*N≈14141 页；预暖后 F_after≈103371, A0_after≈91581 ≥ A0_req
scratch 后剩余 free 上界 ≈ F_after - 2*C_des ≈ 43279 页
M_bound = max(0,F_after-2*C_des)+4096 = 47375 条 drain 消息
prewarm 校验门槛 = max(0,F_after-2*C_des+2048)+8192 = 53519 ≤ target_skb (margin3254)
per_sock_cap = floor((16777216-1)/5120)-8 = 3268
D = clamp(ceil((47375+4096)/3268)=ceil(51471/3268)=ceil15.75=16, 16, 128) = 16
D*per_sock_cap = 52288 ≥ 51471
```
（`F_init` 指预暖前 zoneinfo free_p；预暖后按实测 F_after/A0 重新校验上述不等式，
不满足则 abort，不再尝试“多轮补预暖”。）
QEMU（glmatch + `glshape=1` 内存塑形，把 free_p 控制在设备量级 ~117k 页，避免 QEMU
2GB 空闲导致排空/prewarm 规模过大；`glshape` helper 必须设 oom_score_adj=-1000 或
等价保护，防止被 OOM kill 后 free_p 骤变）；所有阈值按运行时
`managed/min/low/high/A0/hh0/pageset.high/pageset.batch` 动态计算，不硬编码设备值。
若 QEMU A0 不满足 A0_req，在启动阶段 fail-closed 并在日志说明。

---

## 8. 构建与静态验证

- 三目标：`ghostlock-dev-unix-null`、`ghostlock-scap-null`、`ghostlock-scap-null-d200`
  加 `-DGL_R6_CAPTURE_PREP=1`；其余历史目标保持原 flags 编译通过（旧分支不破坏）。
- 记录 build sha256、gcc 命令与 flags；`scripts/verify-offsets.py` 110/110。
- 实施前只读复核设备 `Image-hma` 偏移（state/usage/prio/normal/sched_class/pi_lock/
  pi_waiters/pi_top_task/pi_blocked_on/switched_from/GL_PAIR 语义），结果写入 EVIDENCE。
- 静态检查清单：R6 编译下无对旧 `spray_sockets`、旧 `capture_diff`、旧
  `SPRAY_FRAG_OFF`/`SPRAY_BYTES` 断言的未 gated 引用；所有 `send` 调用为单条且检查
  完整返回/errno；close→send 间无 syscall/printf；post-send 检查后才调用 gl_write；
  `nm/grep` 审计 R6 二进制不含旧 `gl_build_page`/`capture_unix_drain`/`buddy_order3`
  调用路径（或仅保留被 R6 不执行的死代码并验证）。
- `scripts/verify-offsets.py` **必须**增补/核对 compact 模板依赖字段（state/usage/
  vip_prio/cpu/on_rq/prio/normal_prio/sched_class/pi_lock/pi_waiters/leftmost/
  pi_top_task/pi_blocked_on/switched_from 及 rt_mutex_waiter 各字段），并与 device
  Image-hma 只读 objdump/REA 复核结果一并写入 EVIDENCE（缺一不实施/不上真机）；同时把设备本轮只读查询和 `/data/local/tmp`
  临时 netlink/stream/O_PATH 测试（已删除）记入 EVIDENCE。

---

## 9. QEMU v14 回归与强制诊断（实施后、上真机前）

1. v14 initramfs（`build/initramfs-v14.cpio.gz`/`-d200`），内嵌 sha 校验；新
   `run-v14-qemu.sh`；QEMU `glmatch=1`，`scripts/qemu-init.c` 在挂载 proc/sys 后、
   exec `/exploit` 前执行（root）：
   * `setrlimit(RLIMIT_NOFILE,8192)`、`setrlimit(RLIMIT_MEMLOCK,1MiB)`（或硬上限）；
   * 写 `/proc/sys/net/core/wmem_max`/`rmem_max`=8388608；
   * 写 `/proc/sys/vm/min_free_kbytes`=9078、`extra_free_kbytes`=27852；若这些
     sysctl 文件（含 `extra_free_kbytes`）不存在/写失败则 abort 该 run（不静默继续）。随后读 /proc/zoneinfo
     得 managed/min/low，按 low 与目标10668 的差动态计算并写
     `watermark_scale_factor`（允许范围1..1000，迭代直到 |low-10668|≤128；按
     managed*scale/10000 步进，记录每次值；QEMU managed 与设备不同，只要求
     low/profile 近似，hh0=0、max_hh 取实际 managed 计算；不伪造 highatomic）；
   * 打印 `[qemu-init] glmatch: wmem=... rmem=... min_free=... extra=...
     scale=... low=... high=... managed=... `；
   * 如 `glshape=1`：fork helper 子进程，写 `/proc/self/oom_score_adj=-1000`，
     mmap/touch 匿名页并按 zoneinfo 读到 free_p≈设备量级 ~117k 页后 pause，经 pipe
     通知 parent ready；parent exec `/exploit`；打印 `[qemu-init] glshape: free=<p>
     managed=<p>`。记录实际 QEMU `-m`（建议1536/2048，以 guest free 扣除 helper 与
     exploit scratch/drain/prewarm 后仍有 ≥100MiB headroom 为准）与 host 可用内存；
     helper 不得被 OOM kill（若被 kill 则 abort run）；oom_score_adj 只保护 helper，
     exploit 内存预算仍需按 §7 公式满足。
   * QEMU config divergence（§0.2）：local QEMU kernel 无 HARMONY/AQ、无
     COMPACTION_PROACTIVE/HW_PROACTIVE_COMPACT，batch≤31；计划与代码必须支持动态
     B>8，并在 §9.5/§11 明确 QEMU 不验证 proactive/HARMONY free-capture 路径。
   * helper 同时充当背景内存压力/持有者；避免 TCG 下百 MB 级 prewarm/数十万条
     排空消息；脚本记录最终 F_init/A0/C_des/D 日志。
2. 基本 run（r1+d200）：
   - 顺序 timeout ≥2400s；早停关键字含 `ABORT-CAPTURE-PREP|ABORT-DRAIN|
     ABORT-CAPTURE-SEND|ABORT-CAPTURE-VERIFY|ABORT-NO-DISCARD|Kernel panic|BUG: |...`。
   - 门限：prep/预暖/drain/confirmation 日志数值一致；预暖后 `skbuff free≥target_skb`
     且 `A0≥A0_req`；`confirmed_empty=1`（Phase2a 与 final confirmation 两处）；
     seed 后 `dma4k free≥2` 且 slab 计数不变；`pcp0≤pageset.high-2`；post-send
     `mm guard exact (slabs-1,objs-36)`、`skbuff_delta=(0,0)`、`dma4k_delta=(0,0)`、
     `pcp1==pcp0+1`、`hh` 不变；capture `valid=1`/2MB aligned；`B_PROOF_MARKER
     stage=1 uid=0 euid=0`；`HKIP-PID0-VERIFY PASS`；write2/3 rc=0；无 panic；second
     burst skipped；`/proc/self/status VmLck` 覆盖 payload。
   - 至少记录一次 normal capture 的 `hit`/peek 行为（stream 单 skb 直接 peek）。
   - 记录 QEMU 的 `pcp0`/`pageset.high`；若 basic run 因 `pcp0>high-2` 安全 abort，
     记录原因与次数（允许在分析后重跑，最多3次；持续失败则需方案调整）。
3. **强制 fail-closed 测试**（GDB 或诊断 hooks，仅 QEMU）：
   - **H 强制**：在最终 baseline 后、close 前 GDB 将 S 的 pageblock bitmap 改为
     HIGHATOMIC（不改 hh；验证靠 PCP Δ + slabinfo）→ 预期 close 后 S 进 H 链表、
     frag order3 失败走 order-0 回退（4k/order0 slab 可从 cushion 分配成功）→
     `ABORT-CAPTURE-VERIFY`（pcp Δ≠+1 或 dma4k Δ 非0），**绝不 walk/panic**。
   - **PCP high 门限**：GDB/harness 把 CPU2 pageset.count 推到 ≥pageset.high-1（或
     near high）；预期最终 baseline 检查 abort exit(5)，不 close/send。
   - **prewarm/seed 构造**：记录并断言 one-shot 预暖达到 target（节点 partial free），
     prewarm 前 pad 数 ≥max(256,initial_dma4k_num_objs+64) 且 F4k==0，seed R=8 后
     visible free≥2 且 slabs 不变；若某 slab 被 discard 必须 abort。
   - **step3b reset 强制测试**：GDB/harness 让一个 reset child 持有 lingering
     active_mm borrow/额外 mm_count（使其 kill 不触发 mm slab push），验证 step3b
     不误停（重试后续 child 至检测 drop≥8）或在 ≤16 pushes 内无法检测时 abort exit(5)；
     另测正常串行 kill 的 drop 日志与 reset 后 mm (ns,nobj) 不变。
   - **Phase2 background alias 注入**：QEMU 在 final confirmation 窗口并发做
     dma-kmalloc-4k 的 order-0 分配/释放，记录是否出现 Δ 歧义 abort 或 alias；
     量化 §11.3 风险。
   - **ISO 强制**：同上把 S pageblock 改 ISOLATE → 预期 fail-closed abort。
   - **dma4k/skbuff 抢 S**：在 capture 前清空 dma-kmalloc-4k 空闲对象/强制其新 slab，或
     清空 skbuff 空闲（使 capture head 分配新 slab）；预期 slabinfo Δ 检查失败 →
     abort 不 walk。
   - **frag fallback 强制**：GDB 在 `alloc_skb_with_frags` 跳过 order3 分配（令其返回
     NULL）模拟回退 → 预期 `ABORT-CAPTURE-VERIFY`（pcp Δ≠+1），不 walk。
   - **drain 确认**：GDB/pagetypeinfo 检查 `free_area[3..10]` U/M/R 为空；故意让 order3
     块存在时检查 `(1,8)` 被正确识别并继续排空；人为制造 Δ 歧义（背景并发）验证 abort；
     `send` 返回短写/0 被拒绝。
   - **PCP 退出**：确认 close 时 PCP count 未触发 bulk drain。
4. **背景压力/低内存与 QEMU→device gate 阈值**：
   - QEMU 后台 fork/exit + anon churn + 另起 helper 制造 order>0 分配/direct compaction
     噪声；重复基本 run **5 次**；
   - **gate**：5 次中 **0 次 panic/walk-on-stale**（允许出现 ABORT-CAPTURE-VERIFY/
     ABORT-DRAIN 的 false abort，但每一次必须能由日志中的 pcp/slabinfo/mm 检查解释）；
     基本 r1+d200 必须 SUCCESS；所有 §9.3 强制 fail-closed 测试必须按预期 abort 且
     **0 panic**；低内存 run 必须 A0/A 检查 fail-closed。
   - 记录 5 次背景 run 的 `pcp0/pcp1/slab deltas/abort reason`；
   - **显式残余**：设备 proactive compaction/HARMONY free 路径无法在本地 QEMU
     复现（§0.2）；§11.1-11.3 的 S-identity/alias 残余 panic 概率不能由 QEMU 证明为
     0，上真机前需项目明确接受该残余（否则需重建带 BUILD_WITH_AQ=true 的 QEMU
     kernel 并重做全部 QEMU 偏移/回归，其 task_struct.capture_control 会改变布局）。
5. **O_PATH 非 self 测试**：在 QEMU/device 先做一个只读小测试（或 QEMU 启动日志）：
   对同 uid 子进程 `/proc/<pid>/mem` 做 `open(O_PATH)` + `fstat`/`fstat(mem_fd)` 同
   st_dev/st_ino，验证 SELinux/权限；失败则调整实现前不进入真机。
6. **设备前最终只读核对**：偏移复核、设备 slabinfo 初态 `8*ns-nobj==0`（dma4k）、
   A0/hh0/Glib 门槛；`/data/local/tmp` 临时只读测试记录入 EVIDENCE。

---

## 10. 真机 r6 计划（QEMU ACCEPT 后）

- 新 `handoff/RUNBOOK-R6.md`、日志 `/data/local/tmp/gl-full-r6.log`、
  `work/logs/dev-v8-full-r6.*`；旧日志保留。
- **上真机前强制项目决策门（未完成不得执行 device run）**：QEMU 不能编译/复现设备
  proactive compaction / HARMONY `compaction_capture` 路径（§0.2）；§11.1-11.3/11.8
  的 background S-identity/alias 残余可能造成 walk-on-stale panic，且无 pfn/内容
  读回接口可做 pre-walk S-identity 证明。必须在 RUNBOOK/交付记录中取得项目/用户
  对该残余风险的明确签署（或先重建 `BUILD_WITH_AQ=true` 的 QEMU kernel、重验全部
  QEMU 偏移/目标/回归后，改由 QEMU 覆盖；两种路径二选一，不得默认跳过）。
- 只读预检（同 R5 + 新增；要求 **fresh-boot/空闲**：A0_req=device 当前约 8.2万页≈330MB
  可分配空闲；若历史高占用导致 A0<A0_req，不启动 exploitable，等空闲/重启后再跑）：
  * boot_id/uptime/boot reason/无残留 marker/proof；USB serial `HJS5T18A24021273`；
  * `/proc/slabinfo`：dma-kmalloc-4k 初态 `8*num_slabs==num_objs`（无 order-0 回退 slab；
    即 `F4k==0`）、skbuff/dma4k/mm_struct 行及 objsize/pages；
  * `/proc/zoneinfo`：唯一 populated zone DMA；解析 free/low/min/high/hh0/managed/cma/
    protection/CPU2 pcp count/high/batch；要求 CPU2 `batch>8`、`cma_p ≤ 8192`（设备观测
    ≤1456；防 CMA 垫片过大导致 U fallback 无 M/R 页）；按 hh0 计算
    A_FLOOR/C_des/A0_req；要求 `A0≥A0_req` 且 `A0` 扣除预暖估算后仍满足
    `skbuff 目标/scratch` 门槛；否则等待设备空闲后再跑，不启动。
  * `/proc/self/cgroup` root memcg；wmem_max/rmem_max 可读、`SO_SNDBUF` 能力；
  * `tstamp_allow_data` 不需要；AF_UNIX stream可用（无需 netlink）；
  * RLIMIT_NOFILE ≥4096（实测32768）；RLIMIT_MEMLOCK ≥64KiB（/proc/self/limits
    可读；若低于则尝试 setrlimit 到 hard，仍低则不启动）；记录 VmLck 预期。
  * **O_PATH 非 self 硬门**：在真机上用一个同 uid 子进程（`/bin/true` 不够，需存活
    的 sleep 子进程）做 `open(/proc/<child>/mem,O_PATH)` 与 `fstat` 比对 memfd/
    O_PATH 的 st_dev/st_ino 一致；失败则不启动 gl。
  * **SO_SNDBUF 能力**：在设备上创建 AF_UNIX socket，setsockopt(SO_SNDBUF,8MiB)
    后 getsockopt 必须回报 **≥16MiB**（getsockopt 返回 sk_sndbuf，要求
    sk_sndbuf≥2*(36544+64)）；stream pair 上试发36544字节
    再 recv 校验（或用现有 streamtest 等价物）成功。
  * `/data/local/tmp` 可写；loadavg 记录；fresh-boot/空闲门槛见上。
- 启动/READY/capture 纪律同 R5：仅 USB；运行期间不轮询设备 /proc、不额外 adb shell，
  只看 host capture（`scripts/device-capture.py` 流式）；每次 panic 立即停、记录、
  分析，不盲目重试。
- 成功判据不变：`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
  `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/ADB 断连；额外记录
  `r6-post` 行（pcp Δ=+1/slab Δ=0/guard ok）、confirmation/排空/捕获行、second burst
  skipped；失败或 ABORT 规则同 §6。成功即停：不 kill B/父、不 reboot、不清 boot-once、
  不重跑同 boot；更新 EVIDENCE/CURRENT-STATE/handoff；每节点 commit（先 commit 后继续）。

---

## 11. 残余风险（明确、可观测、fail-closed 优先）

1. **S identity 的 background 残余竞争（不可由 slabinfo/PCP 观测消除）**：final
   confirmation 之后到 capture frag 分配之间，background 可能通过 (a) 其他任务
   `order>0` GFP_KERNEL 分配的 direct compaction/reclaim、(b) `__free_one_page` 合并、
   (c) order-3 slab discard 等产生/合并出新的 order≥3 块；或通过 direct compaction
   造出位于 S 所在 pageblock 的块；frag 可能取到该块而非 S。PCP/Δ/slabinfo 只能证明
   “order-3 成功且未新建 slab/未回退”，**不能证明取到的物理页就是 S**。这是无 pfn/
   内容读回接口下的固有竞争，rev5 撤回绝对证明声明，仅通过尽量缩小窗口（final
   confirmation 放在 K2-f2 之后，其后仅 seed recv + 两次缓存读 + close + send）、
   A_FLOOR 保持 fastpath/kswapd 静止、QEMU 后台压力测试量化其概率；若发生则 walk
   可能 panic（与 r5 同级残余，但确定性失败路径已全部 fail-closed）。
2. **PCP Δ mod-B 的 background mask**：窗口内 CPU2 PCP 变化会 false abort（安全）；
   若 background 恰好改变 `≡+8 (mod B)` 页，可把回退的 `-7+B*k` 伪装成正常 `+1`，
   同时 refill alloced<B（check_new_page skip）会破坏模运算。缓解：要求 B>8、
   A≥floor 保证 UMR 有满批页（正常无坏页时 alloced==B）、窗口极短；QEMU 量化。
3. **final confirmation Δ(1,1) 的 background alias**：单条确认用前后 slabinfo Δ
   判定本次新建 order0 slab；background 并发可能 (ours +1/+8) + bg order0 create/
   order3 discard 等组合 alias 成 (1,1)，从而在仍有 order≥3 块时误确认。我们通过
   skbuff Δ=(0,0)、精确检查与最小窗口降低概率；无法从全局计数器彻底排除，QEMU
   后台压力测试量化。
4. **K2-f2 后 target slab 的 node-partial 暴露窗口**：K2-f2 把 target slab（inuse=1）
   unfreeze 到 node partial 后，紧接 final confirmation + seed + baseline + close 之间
   任何 CPU 上的 background mm_struct 分配可能拿走 target slab 的对象，导致 close 后
   slab 未被 discard；最终精确 mm guard 与 PCP 检查会 abort（不 walk），属于安全失败。
   同时 K2-f2 的 unfreeze 可能丢弃 CPU partial 链上背景留下的空 mm_struct slab，
   释放 order≥3 页——这些发生在 final confirmation **之前**，被 final confirmation
   排空；final baseline 在 K2-f2 后读取，因此任何残余额外 discard 会使 final guard
   精确差失败。
5. **cushion 合并损失超过 4096 页**：运行时 A 检查最终 fail-closed abort（不 walk）；
   可增大 C_des 重试。
6. **close(A) 的非 PGD 副作用**：`security_file_free`（selinux fsec）、RCU filp 回收、
   其他背景 slab discard 若在 final baseline→post-send 窗口产生 +1 PCP 或新 order≥3，
   会触发 PCP/slab/mm 检查失败而 abort（安全 false abort）；O_PATH 与每个 memfd 交替
   `fstat` 验证已覆盖我们的 filp/dentry/inode/fsec slab，但不能覆盖无关背景对象。
7. **设备权限**：AF_UNIX stream 与 `/proc/self/mem` O_PATH 已测；针对 **非 self** 子
   `/proc/<pid>/mem` 的 O_PATH 打开需 uid/模式（与现有 open_mem 同 uid；实施时在
   QEMU/device 预检验证；失败则 abort）。O_PATH `fstat` 只验证同一 inode（非同一
   dentry 实例），proc pid mem inode 唯一对应 pid，实际足够但记录该限制。
8. **系统全局 unix_gc**：`unix_tot_inflight` 是全局计数；若其他进程 inflight fds
   >16000，capture `send()` 内 `wait_for_unix_gc()` 可能在本任务 CPU2 上下文运行
   `unix_gc()`，释放 garbage UNIX skbs，可能回吐 slab/PCP 页、生成 order≥3 块或改变
   PCP。无法从本进程读取/控制全局计数；precheck/日志记录该可能性；列为残余。
9. **`pcp0 > pageset.high - 2` 安全 false abort**：final confirmation 的 fallback
   order-0 slab 分配可能 refill 抬升 pcp count，K2-f2 16 PGD frees 也可能留下
   high-1；此时 exit(5) 安全但不成功。QEMU/设备记录其出现率；基本 run 若因此 abort
   允许在同一 boot? 不，boot-once 尚未创建；安全 abort 后可按 RUNBOOK 记录并在
   设备/host 稳定后**有限次重试**（每次独立 boot_id/日志），若持续发生则重新分析
   并在计划中引入专门的非分配 PCP drain 方案。
10. **精确 mm guard 与 background**：baseline 后任何 background mm_struct slab
   alloc/discard 会使精确差失败（安全 abort）；不会误放行 walk。
## 12. rev4 审查意见逐条闭合对照

| 审查意见（rev4） | rev5 处理 |
|---|---|
| Kernel P0-1：垫片实测有 order2/3/5 合并；假设施片永不被先耗/每报文12页不成立 | 不再使用“垫片不合并”证明；Phase 1/2 排空所有 UMR order≥3 块，垫片合并块被正常排空，运行时 A 实测且不足则 abort（§3.3）；捕获证明只依赖确认后 (G1)+(G2) |
| Kernel P0-2：`A=free-cma-hh` 非 UMR 上界、隐藏 D 可达 hh_p；H/ISOLATE S 无 fail-closed | 排空不再以 A 为池上界；A 仅作运行时水位/防预留门槛，D≤hh0 仅用于垫片尺寸；H/ISO/未释放路径经 frag 回退导致 CPU2 PCP Δ≠+1（mod B>8）+slabinfo/mm guard 在 walk 前 abort（§2.3/§5.6） |
| Kernel P0-3：实际 errno ENOBUFS；失败≠已捕获；frag 失败 kfree_skb 释放 S；skbuff metadata 失败 | 所有错误一律 abort 不 walk；取消 ENOMEM/ENOMEM=已取走；单条 send；Phase2 用 slabinfo/skbuff Δ 及 pcp Δ 取证；head/frag 分配路径逐 item 对齐 |
| Exec P0-1：ENOBUFS/EMSGSIZE/partial sendmmsg | 单条 send + 精确 errno 分流（§2.4/§3.2/§6）；无 sendmmsg partial |
| Exec P0-2：H 正式 case、D2 仅 M/R、proof 撤回“S 恒 U/M/R”、加 D2-H | §5.6 正式 case（目标 slab 非 H 证明、A_FLOOR 防预留、唯一 compaction 残余 + hh 监控、post-send fail-closed）；QEMU 增 H/ISO 强制测试（§9.3） |
| Exec P1：QEMU 无 mm_slabinfo_read/缓存 slabinfo、SPRAY_FRAG_OFF/assert、frag order0 gfp、旧路径仍在、buddy_order3、SO_SNDBUF 未检、PCP/RCU 上界、scrub 偏移、candidate map、QEMU early-stop/timeout | R6 QEMU 也编译 /proc/slabinfo 解析（§5.1）；旧断言/offset 放非 R6 分支（§5.1）；frag order0 gfp 明确进入 PCPΔ fail-closed（§2.3）；旧 tight/second burst/scan 在 R6 关闭（§5.4 step17）；SO_SNDBUF getsockopt 校验（§5.2/5.5）；PCP 用 CPU2 Δ 实测替代上界（§2.3）；scrub base+0x700（§4.2）；writeback probe 后读 MSG_PEEK 映射 3776+0x150（§4.3）；RUNBOOK 早停/超时更新（§9/§10） |
| Exec P2：数值/缓冲/标签/offset/rlimit | 动态公式与实测数值（§7）；64KiB slabinfo 实测13967B（§0.1）；stream valid/candidate 标注（§4.3）；设备偏移实施前复核（§8）；fd 预算重新计（§5.5） |
| 两份审查均确认 compact 模板/walk 术语与偏移正确 | 保留 compact 设计（§4.1），仅调整 payload 偏移到 frag `3776` |

---

## 12b. rev5 首轮审查（两名独立审查员 REJECT）意见闭合

| 审查意见 | 处理 |
|---|---|
| Exec/Kernel P0：prewarm send16/recv14 多轮不能累积 free；且 2 live/pair 上限 ~6.1k | §5.2 改为一次性大批量 send N（keep/discard 路由 1:7）→ recv discard，保留每8条1条 keep（每 slab ≥3 live），目标公式计入预暖占用，预暖后实测校验；QEMU/设备记录 target/N/free |
| K P0/Exec P0：seed R=4 可见 free 只有3（cpu_partial=2），且 Phase1 若一开始 order3 空则 fallback order0 slab 1对象，recv seed 会 discard | §5.2 预分配 8 组 dma4k seed+dummy（每次 seed 后紧跟7 dummy；8 个 seed 位于8个不同 order3 slab，各带7个 live dummy）；§5.4 step11 释放8条 seed（R=8）并只要求 visible free≥2、slab 计数不变 |
| Kernel P0-3：background order3/合并/PCP mask/alias 使 “证明 S 在 frag” 为假 | §2.3/§3.2 撤回绝对证明声明，明确列为 §11.1-11.3 残余；保留全部确定性 fail-closed 检查；final confirmation 移到 K2f2 后并最小化窗口；QEMU 后台压力/alias 量化 |
| Kernel P0-4：K2f2 unfreeze 可能丢弃空 frozen mm slab 产生 order3，guard 不等式放过 | K2f2 放到 final confirmation/baseline 之前，其产生的 order3 由 final confirmation 吸收；mm guard 改**精确** `post.num_slabs==pre-1 && post.num_objs==pre-36`（+active 降），任何额外 discard abort；删除“K2f2不产生order3”错误断言 |
| Kernel P0-5/Exec P1：PCP 余量 pipe 调整震荡且可能 ≥high；zone/pageset high 混淆 | 删除 keep pipe/PCP 调整与 +17 预测；K2f2 前移后最终 baseline pcp0 直接实测；要求 `pcp0 ≤ pageset.high-2`（明确 pageset high 并解析）否则 abort；post-send 恢复 `pcp1==pcp0+1` |
| Kernel P1-2：Phase2 只用 stale A_conf0 | 每轮读取实时 zoneinfo `A_cur≥A_FLOOR+256` 且 hh==hh0；B>8 前置校验；A_conf 记账保留 |
| Kernel P1-3：close→send 隐式分配（SELinux AVC/unix_gc/缺页） | step0 预触+mlock 静态 payload/缓冲；r6_cap 先做小 stream send+recv warm 清队列；全程不发 SCM_RIGHTS（避免 unix_gc）；QEMU/设备核验 |
| Kernel P1-4/5/6：batch/重试、K2f1 0..2次 bulk、“max_hh”非硬上限 | B>8 动态校验并记入 setup；K2f1 文案改 0..2 次；定义 max_hh_eff=round_up(max_managed,1024)，垫片用实测 hh0 且全程强制 hh==hh0 |
| Kernel P2/Exec P1/P2：stale +1/§14/A0/缓冲/duplicate step13/O_PATH fd/fstat/单次 PEEK | 全部同步（+1、章节引用、§7 数值、step 编号、fd预算含87 O_PATH、fstat st_dev/st_ino 校验、single MSG_PEEK 不重试/重置 SO_PEEK_OFF、64KiB 实测、qemu-init glmatch/glshape 说明） |
| Exec P1-3：旧代码触点/越界 payload/g_xattr_payload=32700；旧 spray/seed/occ/capture/gl_park; QEMU slabinfo 不编译 | §5.1/§5.5 与 §4.1 明确：R6 专用 `r6_cap_payload[36544]` 静态缓冲（不用 32700 的 g_xattr_payload）；旧 gl_build_page/GL_SPRAY_HAS_FRAG_COPY/旧 tight/旧第二 burst/旧 seed/occ/旧 capture/gl_park 0x2000/buddy_order3/旧 setup_sockets 分配在 R6 分支全部不编译或改为 R6 逻辑；QEMU/device 均编译 /proc/slabinfo parser 并解析 skbuff/dma4k/mm；新增 compact 偏移 verify-offsets 检查（若可行） |
| Exec P1-4：payload/堆页可能 swap/缺页 | step0 mlock/预触静态 payload、drain payload、模板；不用 malloc 页；VmLck 校验；close→send 无 copy_from_user 缺页 |
| Exec P1-5：D/队列/seed 假设脆弱 | one-shot prewarm sockets 8对（keep+7 discard），N≈62k；drain D 按 maxmsgs/3268 计算并校验16..128；seed 专用 socket 不依赖 drain 队列；maxmsgs 公式统一 `F_after-2*C_des+4096` |
| Exec P1-6：QEMU glshape/oom/配置缺失 | §9.1 明确 qemu-init 实现 glmatch/glshape（helper oom_score_adj=-1000、pipe ready、parent exec exploit）、sysctl/wmem/rlimit；QEMU 分辨率/内存规模与设备同量级说明 |
| Exec P1-7：Phase2 Δ alias | 已在 §11.3 明确列为概率残余并加 QEMU 注入测试；§3.2 结论改为 fail-closed 检查+条件证明 |

---

## 12c. rev5.1 两名审查员 REJECT 意见闭合

| 审查意见 | 处理 |
|---|---|
| Kernel P0-1：`batch==63` 门在 QEMU（AQ off，batch≤31）必 abort | 改为动态要求 CPU2 `pagesets.batch > 8`（⇒ B∤8，回退 Δ=-8+B*k 不可能等于 +1）；设备63、QEMU≤31 均通过；§2.3/§3.2/§5.4/§9/§10 同步 |
| Kernel P0-2：QEMU config 无 HARMONY/COMPACTION_PROACTIVE，不能验证设备 proactive 背景源 | §0.2 记录设备/QEMU config 差异（设备 defconfig AQ/proactive/HW_PROACTIVE on，设备 batch63；QEMU off）；设备 /proc/sys/vm 全 EACCES 无法读 compact_loop_allowed/proactiveness（源码默认15/0），列出 `should_wakeup_proactive_kcompactd` 触发条件与设备窗口可能 free>2*high；§9.4 明确 QEMU 只能验证通用背景噪声，§11 显式列为设备固有残余，上真机前项目明确接受，或重建 AQ QEMU 并重验全部布局 |
| Kernel P0-3：S-identity/PCP mask/Δ alias 可 walk stale S panic | 继续撤回绝对证明；§11.1-11.3 明确 panic 残余，QEMU→device gate 加具体阈值（5次背景 run 0 panic；每次 abort 需可解释；强制测试0 panic；基本 run SUCCESS）；残余需项目接受（或 AQ QEMU 重建） |
| Kernel P1-1：prewarm 依赖无 foreign CPU2 分配且可见 free 裕量小 | N slack 从 +512 改为 +4096（keep_count/discard_count 精确整数），明确 CPU-partial hidden~38 计算与 background；说明 foreign 分配可能造成 false abort/丢 free，后续 free 校验 fail-closed；recv 必须 MSG_DONTWAIT |
| Kernel P1-2/3：seed dummy 断言不严；seed/dummy 在 prewarm 后可能缺 order3 | seed 组改为 8 dummy+seed+7 dummy，并加前导 pad `max(256, dma4k_num_objs+64)` 消耗 preexisting partial/free slab，使 seed 全落在我们 live dummy 组成的新 slab；SO_SNDBUF=8MiB+getsockopt≥16MiB on seed/dummy；顺序 **先 seed/dummy（F4k==0 校验）→ 再 prewarm** |
| Kernel P1-4：D clamp 与数值矛盾 | `D=clamp(ceil((maxmsgs+4096)/per_sock_cap),16,128)` + `D*cap≥maxmsgs+4096` + `ceil((maxmsgs+4096)/cap)≤128`；§7 算 D=16（51471/3268=15.75 ceil16） |
| Exec rev5.2 P0/P1：D 容量公式自相矛盾；seed sender buffer 未设；drain payload 未锁；pcp0 high；QEMU/proactive/预检细节 | 已修：D 公式；seed/dummy SO_SNDBUF 验证；mlock cap+drain payload（~40KiB<64KiB）；保留独立 r6_peek_buf（prefault不mlock，避免 alias 自比较）；pcp0 high 安全 abort 记录/有限重试 policy；unix_gc 全局列为 §11.8；O_PATH inode 限制 §11.7；warm cap ≤1KiB；glmatch scale 动态迭代/缺 sysctl abort；-m headroom 记录；设备 SO_SNDBUF 校验≥16MiB；step3b QEMU 强制测试 |
| Kernel P1-5：mlock 预算/未 precheck；模板被 memset 擦除 | step0 改为只 `mlock(r6_cap_payload)` 不 memset（模板在 leak 后已建）；其他缓冲仅 prefault；precheck RLIMIT_MEMLOCK≥64KiB、记录 VmLck；设备硬门加入 |
| Kernel P1-6：proactive sysctl 未 precheck | /proc/sys/vm 全 EACCES（本次 adb 只读验证），无法读取；在 §0.2/§11 记录源码默认值/触发条件与不可验证性，并列为上真机残余接受项 |
| Kernel/Exec P1：step3b reset 假死/靠运气；未说明 disjoint | 明确 K2-a memfd 为 s=13..28，step3b 用 s=0..12,29..31 不重叠；要求 active drop≥8 且 mm `(ns,nobj)` 不变才停，≤16 次未检测即 abort；说明同步/额外引用情形 fail-closed |
| Exec P0-1：D 计算 abort | clamp 修复如上，数值例更新 |
| Exec P1-4：QEMU harness 无实现细节/gate 阈值 | §9.1 写全 qemu-init glmatch/glshape 命令、sysctl/wmem/rlimit、-m1536/oom_adj、打印/记录；§9.4 给出 5-run/0-panic/abort 可解释/强制测试门限 |
| Exec P1-5：设备 precheck 缺项 | §10 增加 RLIMIT_MEMLOCK/VmLck、batch>8、pageset high、O_PATH 非 self 子进程 fstat 硬门、SO_SNDBUF getsockopt/stream 试发、fresh-boot/A0；/proc/sys/vm EACCES 记录 |
| Kernel P2/Exec P2：stale 常量/文字/log/truesize/`若可行`/glshape | WARM_PAIRS=8；§7 精确 ceil/keep/discard/target56773/N68980/keep8623/discard60357、truesize≤1024；log `seeded=8`、prewarm 字段；top summary/§5.6 加残余限定；verify-offsets 增补改为必须；glshape/oom/内存文档；O_PATH inode 非dentry说明；unix_tot_inflight 全局残余；pcp0 high false abort 概率记录 |

---

## 13. 送审重点问题

1. 动态 `pagesets.batch > 8` 的 mod-B 回退检测是否足以同时覆盖设备(B=63)与 QEMU(B≤31)？
   设备/QEMU config 差异与 proactive compaction 残余是否已按“不可量化、需项目接受/
   或重建 AQ QEMU”如实界定？是否接受在此前提下进入实施与 QEMU gate？
2. §5.2 one-shot 预暖（N公式/slack+4096/keep路由/隐藏对象/MSG_DONTWAIT）与
   seed 8-dummy-before +7-after、先 seed 后 prewarm 是否可实施且证明/校验严格？
3. §2.3/§3.2/§5.4 final confirmation（K2f2 后）、K2f1/f2/reset(p1)、exact mm guard、
   PCP Δ+1/B>8、pcp0≤pageset.high-2、seed R=8、seed/dma4k slab-delta、旧触点 gating
   是否闭环？哪些残余必须显式接受？
4. §1 hh0/垫片公式、§0.2 QEMU config 差异、§8 verify-offsets 强制、§9.1/9.4
   glmatch/glshape/gate 阈值、§10 设备预检硬门是否完整可行？
5. 如仍要求 QEMU 完整复现设备 proactive/HARMONY 路径，是否值得重建 AQ QEMU kernel
   并重验全部 QEMU 偏移/回归，还是在计划中显式记录设备残余并由项目确认接受？
