# 真机 R6 方案 rev5：先排空 UMR order≥3、再以单条 AF_UNIX stream（head 3776B + frag 32768B order-3）确定性捕获 S

日期：2026-12-18
前置：r5 真机 panic（sha `0b8cd289...`，boot_id `16e7715d...`，`notes/EVIDENCE.md` §九·三十四 §11）。
r5 已停止未重试。rev4 被两名独立审查员 REJECT（P0 列表见 §14 对照表）。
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
>    捕获证明只依赖**排空后的可观测状态**（`free_area[3..10]` 空 + `A≥A_FLOOR`），
>    不再依赖垫片初值/合并公式。
> 2. **不再需要 `A=free-cma-hh` 作为真实池上界，也不怕隐藏 D/F_iso**：排空用“slabinfo
>    Δ 观测 + 单条确认”直接证明 order≥3 已空；`A` 只作为水位/防 H 预留的运行时门槛，
>    `D≤hh_p≤max_hh` 仅用于确定垫片尺寸的保守下界，任何不足都触发运行时 abort。
> 3. **捕获不再是“故障⇒已取走”**：任何 send/分配错误一律 abort，绝不 walk；
>    “S 已进入载荷”由 **close 后单条 stream 发送的精确路径** + 发送后的
>    **fail-closed 取证检查**（mm_struct discard guard、两个 slab 缓存 Δ=0、
>    CPU2 PCP count Δ=+1）确认，检查不过 abort，不执行任何 PI walk。
> 4. **H/ISOLATE 有 fail-closed 机制**：若 S 被释放到 HIGHATOMIC/ISOLATE（或未被丢弃），
>    frag order-3 分配不会拿到 S，`alloc_skb_with_frags` 会落入 8×order-0 回退；
>    该路径会必然改变 CPU2 PCP count（mod 63 与正常路径不同）并使后续检查失败 →
>    abort，绝不 walk。另有 `A≥A_FLOOR` 防 H 预留 + `nr_highatomic` 运行时不变检查。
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
max_hh   = managed/100 + 1024                   (内核 reserve 的硬上限)

A        = free_p - cma_p - hh_p
```

令 `U/M/R_free` 为三个普通迁移类型链表上的空闲页总数，`H_free` 为 H 链表空闲页，
则 `free_p = U/M/R_free + H_free + cma_p`（isolate 页不计入 NR_FREE_PAGES），
故 `U/M/R_free = A + (hh_p - H_free) = A + D`，`0 ≤ D ≤ hh_p ≤ max_hh`。
**rev5 不把 A 当池上界**；D 只用于垫片尺寸的保守余量。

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
- **(G3)** `skbuff_head_cache` 有足够 node-partial 空闲对象（预暖，覆盖最大排空消息数+裕量）；
  `dma-kmalloc-4k` 不单独预暖：排空消息本身把它填满/持有，确认后通过**释放若干早期 drain
  消息**得到 ≥4 个空闲对象（§3.2/§5.4 step9b），供 capture 的 head data/sk_buff 使用；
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

1. **mm_struct discard guard**：与 preclose baseline 比，
   `post.num_slabs <= pre.num_slabs-1` 且 `pre.num_objs - post.num_objs >= 36` 且
   `pre.active_objs - post.active_objs >= 1`（防目标 slab 未丢弃/旧页失效）。
2. **head 两个 cache 不新建 slab**：
   `skbuff_head_cache` 的 (num_slabs,num_objs) 与 baseline 完全相同；
   `dma-kmalloc-4k` 的 (num_slabs,num_objs) 与 baseline 完全相同。
   - 若任一 cache 在 close→send 之间分配了新 slab（例如 free 对象耗尽），则它可能抢走 S
     （order1 slab 拆分 S 或 order3 slab 整块拿 S）→ 直接 abort。
   - 该检查也排除了 background 在此时刻对该两 cache 新建 slab 的干扰（False abort 安全）。
3. **CPU2 PCP count 精确 Δ=+17**：
   baseline `pcp0` 是在 K2-f2 之前、最后一次 zoneinfo 读取时固化的 CPU2
   `pagesets.count`；之后到发送完成只有 K2-f2（16 次 ballast memfd close，释放 16 个
   PGD order-0 页进 CPU2 PCP，+16）、close(A)（释放 A 的 PGD order-0 页，+1）、
   以及 capture send。要求 sender 后 CPU2 `pcp1 == pcp0 + 17`。
   - **正常路径**：16+1 个 order-0 PGD 页各使 PCP count +1；K2-f2 的球对象释放不产生
     PCP/buddy 页；capture 的 head sk_buff/dma4k 来自播种空闲对象（不动 PCP），frag
     order-3 成功（order>0 不动 PCP）。故正常 = +17。
   - **H / ISOLATE / S 未释放 / 竞争块导致 frag order-3 未拿到 S**：frag 回退 8×order-0，
     每次 `alloc_page` 从 CPU2 PCP 的 U 链表取页（-1）或 refill 一次 `batch=63`；
     PCP 总变化 `= 17 - 8 + 63k = 9 + 63k`（k≥0），mod 63 为 9，**绝不可能等于 17**。
     若回退分配失败，send 直接返回 ENOBUFS（§2.4）。
   - **dma-kmalloc-4k/skbuff 新 slab 抢 S**：由检查 2 捕获；即使漏过也通常落入回退改变 PCP。
   - **PCP 批量 drain**：K2-f2 前 PCP adjustment 保证 `pcp0 ≤ high - 20`，故 +16 不触发
     `free_pcppages_bulk`；close A 的 +1 亦不会（+17 ≤ high-3）。若 background 在
     K2-f2→send 窗口改变了 CPU2 PCP（分配/释放/bulk drain），`pcp1 != pcp0+17` →
     abort（安全）。
4. **`nr_highatomic` 不变**：`post.hh_p == pre.hh_p`（自开始监控值；防止窗口内 H 预留）。
5. **dma-kmalloc-4k 确认证据仍在**：最终确认时观测到的 fallback（min-order）slab 数
   `F4k=(8*num_slabs-num_objs)/7 > 0` 仍成立（确认 slab 的对象被 drain 消息持有不会消失）；
   且确认后释放的早期 drain 消息使 `dma-kmalloc-4k` 至少 4 个空闲对象（slab 计数不变）。

以上检查全部通过，才证明：
- target slab 已 discard；(G1) 下 S 是唯一 U/M/R order-3 块；send 未因缺空闲对象新建 slab；
  没有落进 8×order-0 回退；因此 **S 已被本 skb 的 frag 持住且内容为我们模板**（页面偏移 0 起）。
- 之后才执行 `GL_CHAIN_PROBE` 的 `gl_write` 触发 PI walk，并用 `recv(cap_sock[1],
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
被丢弃（Phase 2 结束后的“播种释放”另见 §5.4 step9b，只释放 4 个分层 slab 的对象）。

**Phase 1 批量排空**：在 CPU2 上单条 `send(pair[0], 3776, MSG_DONTWAIT)` 轮转 D 个 drain
socket（每 socket 发送计数 ≤ `per_sock_cap`，保证不 EAGAIN）；每批 `B=32` 条后读一次缓存
`/proc/slabinfo`（同时读 `/proc/zoneinfo`）：
- 任一 send 返回 `<0`（`ENOBUFS/EAGAIN/EMSGSIZE/EPIPE/...`）→ `ABORT-DRAIN` exit(5)
  （在 A≥A_FLOOR 下 ENOBUFS 只可能来自 skbuff head 对象/order≥1 资源异常；不把它当证据）；
- 若 `F4k>0` → 进入 Phase 2；
- 若 `A < A_FLOOR + 512` → abort exit(5)；
- 若 skbuff `free_objs = num_objs-active_objs` < 512 → abort exit(5)；
- 若累计消息数 > `M_bound = max(0, F0 - 2*C_des) + 4096`（F0=排空前 zoneinfo free_p；
  每条消息平均消耗 ≤1 页 buddy：order3 slab 8 页/8 obj=1，order0 slab 1 页/1 obj=1；
  初始空闲对象/背景只使所需消息更少）→ abort exit(5)。

**Phase 2 单条确认（关键 fail-closed 证据）**：循环（最多 4096 轮）：
1. 读 slabinfo baseline `(ns4,nobj4, skbuff_ns,skbuff_nobj)`；
   读 zoneinfo 记 `pcp0/free0/hh_p`（A 检查用）。
2. 单条发送 3776B（同一 drain 配额）。任何 `<0` 返回 → `ABORT-DRAIN` exit(5)。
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
4. A 记账：进入 Phase 2 前读 `A_conf0`，满足
   `A_conf0 - conf_pages - 256 ≥ A_FLOOR + 256`（多出的 256 覆盖最后一次 order-0 slab
   分配可能触发的 PCP refill 63 页从 NR_FREE_PAGES 移到 PCP 的记账差；每轮检查）；
   不足 abort。普通成功路径 conf_pages∈{1}（若期间出现 order3 slab 则每次+8，均记账）。

**结论**：Phase 2 以 `(1,1)`（skbuff Δ=(0,0)）结束时，存在一个紧邻 close 之前的时刻，
`free_area[3..10]` 的 U/M/R 链表为空（G1 成立）；A 的下界由
`A_conf0 - conf_pages - 256` 与 `A_FLOOR` 余量保证。之后立即执行 step9b 播种释放、
preclose baseline 固化，然后 close→send；确认与 close 之间只保留必要的
`recv`（释放早期 drain 消息）/slabinfo/zoneinfo 缓存读取，无打印/分配型 syscall。

### 3.3 为什么不需要垫片“不合并”证明

- 垫片（anon 2C 页 madvise 奇数页释放）若在排空期间合并成 order≥3 块，它们会被 Phase 1/2
  当作真实 order≥3 块正常消耗，只是使 A 比预期下降更多；
- A 由 `/proc/zoneinfo` 实测；若下降过多使 `A < A_FLOOR+512`（Phase1）或
  `A_conf0-conf_pages-256 < A_FLOOR+256`（Phase2）或 `A_conf0<...`（precheck）→ **abort，不 walk**；
- 成功路径的捕获证明只用到 Phase 2 末的 (G1)+(G2) 状态；不假设任何垫片 order。
- 垫片尺寸仍按最坏 hidden D 设计以保证成功概率：
  ```
  C_des = A_FLOOR + max_hh + cma_p + 4096   (页)
  scratch_pages = 2*C_des
  A0_req = 2*C_des + A_FLOOR + 8192
  ```
  其中 4096 为合并/边界/PCP 损失余量（QEMU 实测 alt-free 8192 页仅约 180 页变成
  order≥3）；若实际损失更大导致运行时 A 检查失败，则安全 abort（记录后重试/分析）。
  设备当前：A_FLOOR≈14160，max_hh=15392，cma≈526 → C_des≈34174，scratch≈68348 页≈267MiB；
  A0≈105722 ≥ A0_req≈90336（通过）。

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

`capture_r6_stream_peek(int cap_fd, const uint8_t *sent, size_t len)`：
- `recv(cap_fd, buf, 36544, MSG_PEEK|MSG_DONTWAIT)`；要求返回36544（短/错 → valid=0）。
- 候选仅一个：`off = 3776 + 0x150`（S 页的 sched_class）。
  读 `v=buf[off]`, `s=sent[off]`；合法条件：`v>=0xffff000000000000 && v!=s &&
  ((v - GL_LINK_RT_SCHED_CLASS) & 0x1fffff)==0`；
  要求 valid==1 才设置 `g_cap_slide = v - GL_LINK_RT_SCHED_CLASS`；否则
  `g_cap_slide=0`（现有 SLIDE-CHAIN fail-closed 逻辑会 park，不再写）。
- 差异打印：对 changed 8B word 计算 `koff = k>=3776 ? k-3776 : k`（frag 页内偏移）。
- **不 recv 实际数据、不 close cap socket**；S 页由该 skb frag 持有，后续写链复用。
- 现有 `capture_diff`/`capture_unix_drain` 在 R6 下不编译/不调用（`#ifndef
  GL_R6_CAPTURE_PREP` 保留给旧目标）。

---

## 5. 固定窗口实施顺序（R6 专用，`#ifdef GL_R6_CAPTURE_PREP`）

### 5.1 编译门控与常量

- Makefile 给 `ghostlock-dev-unix-null`、`ghostlock-scap-null`、`ghostlock-scap-null-d200`
  加 `-DGL_R6_CAPTURE_PREP=1`（其余 flags 保留以复用设备偏移宏，但 R6 分支不依赖
  SPRAY_BYTES/SPRAY_FRAG_OFF/旧断言）。
- R6 新常量：`GL_R6_CAP_LEN 36544`、`GL_R6_CAP_FRAG_OFF 3776`、`GL_R6_DRAIN_LEN 3776`、
  `GL_R6_TPL_LEN 0xA00`、`GL_R6_CAP_PAYLOAD_MAX 36544`、`GL_R6_WARM_PAIRS 128`、
  `GL_R6_DRAIN_PAIRS_MAX 128`。
- `ghostlock.c` 顶部 `#ifdef GL_R6_CAPTURE_PREP` 检查必要宏
  （GL_FIXED_GEOM/GL_FIXED_OBJS=36/GL_FIXED_OBJ_SIZE=896/GL_FORCE_UNIX_SPRAY/
  GL_CHAIN_PROBE/GL_CAPTURE_OWNER/GL_SCHED_CAPTURE/GL_NO_KALLSYMS/
  GL_HKIP_PID_ZERO_COLLAT 等，缺一 `#error`）。
- 旧 48832/32448 相关 `_Static_assert`（如 `SPRAY_BYTES+SKB_SHARED_BYTES==32768`）
  与 `SPRAY_FRAG_OFF` 计算放进 `#ifndef GL_R6_CAPTURE_PREP`；否则用 R6 新断言。
- `GL_R6_USE_PROC_SLABINFO`：R6 下 **device 与 QEMU 一律使用 /proc/slabinfo 解析**
  （64KiB 静态缓冲实测足够；cached fd 在首次需要前打开并预读一次，后续 lseek+read 复用）；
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
  * `r6_warm[128][2]`（AF_UNIX SOCK_DGRAM，SO_SNDBUF=8MiB）——skbuff/4k 预暖；
  * `r6_drain[D][2]`（AF_UNIX SOCK_DGRAM，SO_SNDBUF=8MiB，D 动态≤128）；
  * `r6_cap[2]`（AF_UNIX SOCK_STREAM，SO_SNDBUF/SO_RCVBUF=8MiB）。
  每对 setsockopt 后 getsockopt 验证返回 ≥阈值（SNDBUF 回报 sk_sndbuf），失败 abort。
- 预暖（只需要 skbuff_head_cache；`dma-kmalloc-4k` 由排空消息自然填满/持有，不预暖）：
  * 先读一次 zoneinfo 得 F_init/low/high/managed/cma，按 §3.3 公式算 `C_est`；
    `target_skb = max(0, F_init - 2*C_est) + 8192`（排空每条消息平均消耗 ≤1 页
    buddy，且排空阶段开始时 free_p 的 order≥3 页数 ≤ 分配 scratch 后剩余 free_p
    ≤ F_init - 2*C_des + 约1k PCP 误差，8192 覆盖误差/确认/裕量）。
  * 用 `r6_warm[128]` 对发送 128B dgram，多轮 send16/recv14（每对每轮留 2 live
    防 slab 丢弃）；每轮后读 slabinfo `skbuff free=num_objs-active_objs`；
    直到 `free ≥ target_skb`；每对队列 live 数受 wmem 限制检查；若 256 轮仍不足
    → abort exit(5)。
  * 预暖后重新读 zoneinfo 得 `A0/free_p/cma_p/hh_p/managed` 作为精确基准，重算
    `A_FLOOR/C_des/A0_req`；若新 `C_des > C_est`，按新值上调 target 再补预暖
    （最多 2 轮），并再次确认 skbuff free≥target。
  * 校验 `dma-kmalloc-4k`（及 `dma-kmalloc-8k` 可作参考）初始 `F4k==0`；
    R6 排空**只使用 dma-kmalloc-4k**；`dma-kmalloc-8k` 不在 R6 触碰。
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
1. **O_PATH guards（A 与 K2 所有 memfd 的 dentry/inode + filp slab 保护）**：
   - kill A 之前对 `/proc/<A>/mem` 做 `open(O_PATH|O_CLOEXEC)` 得 `g_r6_a_path_fd`；
   - 对 K2 的 70 refs +16 ballast，在 **每个** `open_mem(pid)` 之后立刻对同一路径
     `open(O_PATH|O_CLOEXEC)`（存 `path_fd`，与 mem_fd 交替分配，令每个 25-obj filp
     slab 中约一半对象是长命 O_PATH file；K2 结束时这些 O_PATH fd 全部保留）。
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
4. **内存准备（K3，target slab FULL 期间做全部慢操作）**：
   a. 读 zoneinfo/meminfo/slabinfo（cached），验证唯一 populated zone DMA、
      `sysconf(PAGE_SIZE)==4096`、`A0≥A0_req`、memcg root（`/proc/self/cgroup` 有
      `memory:/` 或 QEMU无 memory 行；否则 abort）、`wmem_max` 可读、
      `skbuff_head_cache/dma-kmalloc-4k/mm_struct` 行存在、
      `dma-kmalloc-4k` 初态 `F4k=(8*ns-nobj)/7 == 0`（无 fallback slab，否则 abort）、
      `hh_p == hh0`。按 §5.2 在这里完成 skbuff 预暖（读 F_init 表达预暖；预暖后再读
      精确 A0/C_des/A0_req 并复核）。
   b. `scratch_len=2*C_des*4096`；`mmap(MAP_PRIVATE|MAP_ANONYMOUS)`，CPU2 单线程顺序
      写每页首字节（fault 全部 2C 页；不 MAP_POPULATE）；失败 abort。
   c. 逐页 `madvise(addr+i*4096,4096,MADV_DONTNEED)` 对所有奇数 i（0-based：free
      第1,3,5...页，保留偶数页 allocated；EINTR 重试）；失败 abort。
   d. 读 zoneinfo 记 `A_post/free_p/pcp`；校验 `A_post ≥ A_FLOOR+512`（否则 abort）。
5. **分配 D 个 drain socket pairs**：`maxmsgs = max(0, F0 - 2*C_des + 2048)`
   （F0=预暖后、scratch 前 zoneinfo free_p；每条消息 ≤1 页 buddy）；`per_sock_cap =
   floor((getsockopt(SO_SNDBUF)-1)/GL_R6_DRAIN_TRUESIZE)-8`，
   `GL_R6_DRAIN_TRUESIZE=5120`；`D=clamp(ceil(maxmsgs/per_sock_cap),16,128)`；
   创建后逐个 setsockopt+getsockopt 校验，失败 abort。
   同时创建 **2 个 keep 管道** `pipe2(O_CLOEXEC)` 并 `fcntl(F_SETPIPE_SZ, 1MiB)`
   （若 F_SETPIPE_SZ 返回更小容量记录实际 buffers；确保总容量 ≥ `pcp_high_max+64`
   页），其 `pipe->bufs` 数组与文件对象在排空前分配完毕；供 step8 的 PCP 调整使用。
6. **Phase 1 drain**（§3.2，target slab 仍 FULL）：发送/监控/abort 规则；每批读
   slabinfo/zoneinfo；累计 `drain_sent`。中途如 `A < A_FLOOR+512` 或 skbuff free<512
   → abort。当 `F4k>0` 时停止 Phase 1（此时 UMR order≥3 已空；target slab 仍 FULL）。
7. **K2-f1（只 close 70 ref memfds，暂不 close 16 ballast）**：
   - 逐个 close 70 个 ref mem_fd（`cr=close`；不得 printf/malloc）；要求 70 个都成功
     （否则 exit5）。这释放 target slab 的 35 个邻对象（+相邻 slab 的35个）以及
     70 个 PGD order-0 页：
     * 35 个邻对象释放：target slab 第一次从 full→partial 时被 freeze 到 **CPU2 的
       per-cpu partial 链**（inuse→1，A 对象仍被 A memfd 钉住）；CPU2 以外的 CPU
       无法从中分配 mm_struct，short 窗口内 background CPU2 mm 分配风险远低于 node
       partial 暴露；
     * 70 个 PGD 页进入 CPU2 PCP，可能触发一次 `free_pcppages_bulk(batch=63)` 把
       order0/1/2 页倒入 buddy（可能与 cushion/PGD 合并出 order3 块）——由下一步
       Phase 2 排空吸收；
     * 因 step1 的 O_PATH guards，dentry/inode 与 filp slab 不产生 buddy 页释放。
   - close 后读 zoneinfo 得 `A_conf0` 与当前 pcp2（作为 Phase2 A 记账基准）。
8. **Phase 2 确认**（§3.2）：单条确认循环，最终得到 `confirmed_empty=1`、
   `conf_pages`，最后一次 `(1,1)` 已在单条 slabinfo read 中得到（它会吸收 K2-f1 可能
   产生的 order3 块）。校验：
   - `A_conf0 - conf_pages - 256 ≥ A_FLOOR + 256`；
   - skbuff free_objs ≥ 128；
   - dma-kmalloc-4k `F4k > 0`；
   - `hh_p == hh0`。
   - **PCP 余量调整（为 K2-f2 的 16 个 PGD 页做准备）**：读 zoneinfo CPU2 count；
     若 `pcp2 > high - 20`，向 **预先创建好** 的管道（在 Phase 1 之前用
     `pipe2` + `fcntl(F_SETPIPE_SZ,1MiB)` 准备好的若干管道，缓冲数组已分配，每管
     256 页容量）逐页 `write(4096)`，每次 `alloc_page(GFP_HIGHUSER|ACCOUNT)` order0
     fastpath，边写边重读直到 `pcp2 ≤ high - 20`；因此时 U/M/R order≥3 已空，
     order-0 请求只会从 PCP/低阶块（≤order2）取页，**不可能分配/创建 order≥3 块**；
     若分配失败、A 跌破 `A_FLOOR+256` 或管道容量不足则 abort。调整后重读 zoneinfo
     复核 pcp2 与 A，并重读 slabinfo 确认 `F4k>0`、dma4k/skbuff 无新 slab（keep 页
     不动这两个 cache）。
9. **播种释放 + 最终 baseline（仍在 K2-f2 之前、target slab 处于 frozen 状态）**：
   从 **一个** drain socket 的接收端连续 `recv` `R=4` 条早期消息（选该 socket 已排队
   消息数 ≥8；其队列首4条的全局发送序号间隔 D≥16，分属 4 个不同 order-3 slab，每个
   slab 仍至少7个对象被其它队列持有不会丢弃；若队列数不足则 abort）。每次 recv 校验
   返回 3776；该 recv 只把 sk_buff 对象与 dma-kmalloc-4k 对象还回各自 slab（正常情况
   不改变 slab 计数、不触碰 buddy/PCP），为 capture 的 sk_buff head + 4k head data 提供
   ≥4 个空闲对象。
   随后**最后一次**读取缓存 `/proc/slabinfo` 与 `/proc/zoneinfo`，固化（K2-f2 之前的
   最终 baseline）：
   `mm_pre`（num_slabs/num_objs/active_objs）、`skbuff baseline`、`dma4k baseline`、
   `hh_baseline`、**`pcp0`**（K2-f2 前 CPU2 PCP count）、`free_baseline`、`A_final`；
   并复核：
   - 与 Phase 2 结束时的 slabinfo 相比，seeding 前后 `skbuff_head_cache` 与
     `dma-kmalloc-4k` 的 `(num_slabs,num_objs)` **均未变化**（若 seeding 反而使某 slab
     变空被丢弃 → abort，防其 order0/1 页回吐 buddy 制造竞争块）；
   - `skbuff free≥64`、`dma4k free≥4`、**`pcp0 ≤ high - 20`**、`hh==hh0`、
     `A_final ≥ A_FLOOR + 256`。
   **之后不再任何打印、读文件、recv、open 或 malloc；只允许以下 K2-f2/close/send
   syscall。**
10. **K2-f2（close 16 ballast memfds → unfreeze target slab；紧接 close A）**：
   逐个 close 16 个 `drain_fds[k]`；要求 16 个都成功。它们各释放一个 ballast mm_struct
   对象（同 slab 仍35个 live 对象）和16个 PGD order-0 页进 CPU2 PCP；因为
   `pcp0 ≤ high-20`，16 页加入不触发 bulk drain、不触碰 buddy；object push 数超过
   `cpu_partial` 触发 `unfreeze_partials`，把 target slab（inuse=1）与部分 slab 移到
   **node partial**（这是 close A 可直接 discard 的前提）。该过程不创建 order≥3 块，
   也不改变 skbuff/dma4k/mm_struct 的 num_slabs/num_objs。
11. **close(A memfd)**：`close(leak_mem_fd)`（若 leak_mem_fd<0 abort 更早）。
12. **capture send**：`send(r6_cap[0], r6_cap_payload, 36544, MSG_DONTWAIT)`；
    返回码检查（§2.4）。
13. **post-send verify**（§2.3）：读 slabinfo + zoneinfo，要求
    `pcp1 == pcp0 + 17`（K2-f2 +16 + close A +1）及其余全部检查通过才继续；否则
    `ABORT-CAPTURE-VERIFY` exit(6)（不 walk）。
13. **probe walk**：`gl_write(s1_pair(GL_PAIR_PROBE), g_gl_page.task,
    g_gl_mm_b + GL_OFF_MM_TOTAL_VM, target_page, hwfd, 1)`；成功后
    `capture_r6_stream_peek(r6_cap[1], r6_cap_payload, 36544)` 取 slide；
    valid!=1 走现有 SLIDE-CHAIN pause fail-closed。
14. **禁用第二 burst / 旧 tight**：R6 下跳过 `for burst_sends`（打印
    `[reclaim] second burst: skipped (R6_CAPTURE_PREP)` 可在 post-send walk 前后？放在
    capture 成功后打印; 关键窗口前不打印）。`burst_sends=0`，末尾返回值逻辑按实际
    到达路径修正（成功链不返回；失败路径都 exit(5/6/3) 或 pause）。
15. 后续 `SLIDE-CHAIN`/write1/cred/HKIP 链逻辑不变（使用 compact pairs）。

### 5.5 fd/容量预算

- R6 新 fd：`r6_warm` 128 对=256；`r6_drain`≤128 对=256；`r6_cap` 2；O_PATH 1。
- 旧 `spray_sockets` 在 R6 不分配（`setup_sockets` 编译分支）；其余固定 fd（K2 memfds
  86+A 1+seed/既有探测 <~700）。总计 <1500；要求 `rlimit(RLIMIT_NOFILE) ≥ 4096`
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
- 结论：H/ISOLATE 两条路径都被 §2.3 的 post-send 检查 **fail-closed** 覆盖，且 §5.3/§5.4
  的 A/hh 监控尽量使其不发生；不存在“H S 仍去 walk”的路径。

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
    managed=<p> max_hh=<p> A_FLOOR=<p> C_des=<p> scratch=<p> A0=<p> A0_req=<p>`
  * `[reclaim] r6-prewarm: skbuff_free=<n> target=<n> rounds=<n>`
  * `[reclaim] r6-drain: sent=<n> A=<p> F4k=<n> skbuff_free=<n> phase=1`
  * `[reclaim] r6-drain: confirmed_empty=<0/1> fallback_slabs=<n> conf_pages=<n>
    A_conf0=<p> A_final_min=<p> seeded=<4>`
  * post-send（verify 通过后或 abort 时）打印：
    `r6-post: mm=<slabs/objs/active pre->post> skbuff_delta=(ds,dn) dma4k_delta=(ds,dn)
    pcp2=<pre>-><post> (want +1) hh=<pre>-><post> free=<pre>-><post> guard=<ok/fail>`
  * 成功 capture 后：`[capture] r6 stream: len=36544 peek=... valid=<0/1> slide=...
    2MB_aligned=...`（沿用现有 capture 输出习惯）。
- 退出码汇总：3=NO-DISCARD；5=DRAIN/PREP；6=SEND/VERIFY；既有链失败 pause/exit 不变。
- RUNBOOK 规定 host capture 见到 `ABORT-` 行后手动停止（tail -f 不 EOF）。

---

## 7. 数值示例（设备当前，动态值以运行时为准）

```
A0≈117512-526-11264 = 105722
A_FLOOR = max(10668+1024, 12104+8)+2048 = 14160
max_hh = 14368+1024 = 15392
C_des = 14160+15392+526+4096 = 34174 页
scratch = 68348 页 (≈267 MiB)
A0_req = 2*34174 + 14160 + 8192 = 90700 页
A_post ≈ A0 - C_des ≈ 71548 页
drain 阶段上线 ≈ free_after_scratch = F0 - 2*C_des ≈ 49164 页
target drain msgs（4k 载体约1页/条）≤ 49164 + 4096
prewarm skbuff free target = (F0 - 2*C_des) + 8192 ≈ 57.4k
D sockets ≈ ceil(53260 / 3276) ≈ 17（per_sock_cap 以 sk_sndbuf/5120-8≈3276 保守）
```
（`F0` 指预暖前 zoneinfo free_p；若预暖本身使 free_p 下降，§5.2 会用预暖后的
A0/C_des 重算并补预暖/校验。）
QEMU（glmatch，必要时配 `-m 1024/1536` 或 qemu-init 的 `glshape=1` 内存塑形，把
free_p 控制在设备量级 ~117k 页，避免 QEMU 2GB 空闲导致排空/prewarm 规模过大）；
所有阈值按运行时 `managed/min/low/high/A0` 动态计算，不硬编码设备值。若 QEMU A0
不满足 A0_req，在启动阶段 fail-closed 并在日志说明（调整 harness 内存/水位后重跑）。

---

## 8. 构建与静态验证

- 三目标：`ghostlock-dev-unix-null`、`ghostlock-scap-null`、`ghostlock-scap-null-d200`
  加 `-DGL_R6_CAPTURE_PREP=1`；其余历史目标保持原 flags 编译通过（旧分支不破坏）。
- 记录 build sha256、gcc 命令与 flags；`scripts/verify-offsets.py` 110/110。
- 实施前只读复核设备 `Image-hma` 偏移（state/usage/prio/normal/sched_class/pi_lock/
  pi_waiters/pi_top_task/pi_blocked_on/switched_from/GL_PAIR 语义），结果写入 EVIDENCE。
- 静态检查清单：R6 编译下无对旧 `spray_sockets`、旧 `capture_diff`、旧
  `SPRAY_FRAG_OFF`/`SPRAY_BYTES` 断言的未 gated 引用；所有 `send` 调用为单条且检查
  完整返回/errno；close→send 间无 syscall/printf；post-send 检查后才调用 gl_write。

---

## 9. QEMU v14 回归与强制诊断（实施后、上真机前）

1. v14 initramfs（`build/initramfs-v14.cpio.gz`/`-d200`），内嵌 sha 校验；新
   `run-v14-qemu.sh`；QEMU `glmatch=1`（wmem_max/rmem_max=8MiB、sysctl 校准 low≈设备
   profile，具体按 §7 动态日志记录）。给 `scripts/qemu-init.c` 增加可选 `glshape=1`：
   PID1 fork 一个 helper 子进程（child 持续 mmap/touch 匿名页并按 zoneinfo 读到
   free_p≈设备量级 ~117k 页后暂停驻留；parent 通过 pipe 等 child ready 后 exec
   /exploit），使 QEMU 的 free/max_hh/排空规模与真机同一数量级，避免 TCG 下百 MB
   级 prewarm/数十万条排空消息；glshape helper 同时充当“背景内存压力/持有者”。
2. 基本 run（r1+d200）：
   - 顺序 timeout ≥2400s；早停关键字含 `ABORT-CAPTURE-PREP|ABORT-DRAIN|
     ABORT-CAPTURE-SEND|ABORT-CAPTURE-VERIFY|ABORT-NO-DISCARD|Kernel panic|BUG: |...`。
   - 门限：prep/预暖/drain/confirmation 日志数值一致；`confirmed_empty=1`；
     post-send `mm guard ok`、`skbuff_delta=(0,0)`、`dma4k_delta=(0,0)`、
     `pcp2 pre->pre+1`、`hh` 不变；capture `valid=1`/2MB aligned；`B_PROOF_MARKER
     stage=1 uid=0 euid=0`；`HKIP-PID0-VERIFY PASS`；write2/3 rc=0；无 panic；second
     burst skipped。
   - 至少记录一次 normal capture 的 `hit`/peek 行为（stream 单 skb 直接 peek）。
3. **强制 fail-closed 测试**（GDB 或诊断 hooks，仅 QEMU）：
   - **H 强制**：在 final confirmation 后、close 前 GDB 将 S 的 pageblock bitmap 改为
     HIGHATOMIC（不改 hh；验证靠 PCP Δ + slabinfo）→ 预期 close 后 S 进 H 链表、
     frag order3 失败走 order-0 回退（4k/order0 slab 可从 cushion 分配成功）→
     `ABORT-CAPTURE-VERIFY`（pcp Δ≠+1 或 dma4k Δ 非0），**绝不 walk/panic**。
   - **ISO 强制**：同上把 S pageblock 改 ISOLATE → 预期 fail-closed abort。
   - **dma4k/skbuff 抢 S**：在 capture 前清空 dma-kmalloc-4k 空闲对象/强制其新 slab，或
     清空 skbuff 空闲（使 capture head 分配新 slab）；预期 slabinfo Δ 检查失败 →
     abort 不 walk。
   - **frag fallback 强制**：GDB 在 `alloc_skb_with_frags` 跳过 order3 分配（令其返回
     NULL）模拟回退 → 预期 `ABORT-CAPTURE-VERIFY`（pcp Δ≠+1），不 walk。
   - **drain 确认**：GDB/pagetypeinfo 检查 `free_area[3..10]` U/M/R 为空；故意让 order3
     块存在时检查 `(1,8)` 被正确识别并继续排空；人为制造 Δ 歧义（背景并发）验证 abort。
   - **PCP 退出**：确认 close 时 PCP count 未触发 bulk drain。
4. **背景压力/低内存**：QEMU 后台 fork/exit + anon churn 进程；重复基本 run 若干次，
   观察 PCP Δ 是否产生 false abort（若频繁，需缩小窗口/调整检查而非放宽到不安全）；
   低内存 run 验证 A0/A 检查 fail-closed。
5. **设备前最终只读核对**：偏移复核、设备 slabinfo 初态 `4*ns-nobj==0`、A0/Glib 门槛。

---

## 10. 真机 r6 计划（QEMU ACCEPT 后）

- 新 `handoff/RUNBOOK-R6.md`、日志 `/data/local/tmp/gl-full-r6.log`、
  `work/logs/dev-v8-full-r6.*`；旧日志保留。
- 只读预检（同 R5 + 新增）：
  * boot_id/uptime/boot reason/无残留 marker/proof；USB serial `HJS5T18A24021273`；
  * `/proc/slabinfo`：dma-kmalloc-4k 初态 `8*num_slabs==num_objs`（无 order-0 回退 slab；
    即 `F4k==0`）、skbuff/dma4k/mm_struct 行及 objsize/pages；
  * `/proc/zoneinfo`：唯一 populated zone DMA；解析 free/low/min/high/hh/managed/cma/
    protection/CPU2 pcp count；计算 A0/A_FLOOR/C_des/A0_req；要求 `A0≥A0_req` 且
    `A0≥2*C_des+A_FLOOR+8192`；否则等待设备空闲后再跑，不启动。
  * `/proc/self/cgroup` root memcg；wmem_max/rmem_max 可读、`SO_SNDBUF` 能力；
  * `tstamp_allow_data` 不需要；AF_UNIX stream可用（无需 netlink）；
  * RLIMIT_NOFILE ≥4096（实测32768）；/data/local/tmp 可写；loadavg 记录。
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

1. **排空确认到 close 的窗口（约 µs–ms）**：background 可能释放/合并出新的 order-3
   块并领先 S；或 compaction 在 background 触发并生成块。§2.3 的 slabinfo/PCP 检查无法
   区分“正确的 S”与“另一个 order-3 块被 frag 取走”（两者都走 order3 成功，pcp+1）。
   缓解：确认环紧贴 close、去掉窗口内一切 syscall/打印、A_FLOOR 使 kswapd 不活跃、
   窗口内不做 Direct compaction；QEMU 后台压力测试量化。
2. **PCP Δ 检查对 background 敏感**：窗口内 CPU2 PCP 计数变化会 false abort（安全，
   重试即可）；极端情况下 background 恰好变化 8（或 8 mod63）可能掩盖回退，概率极低，
   QEMU 评估。
3. **cushion 合并损失超过 4096 页**：运行时 A 检查会 abort（安全）；可增大 C_des 重试。
4. **K2-f1 后 target slab 的窗口风险**：K2-f1（close 70 ref memfds）到 K2-f2 之间，
   target slab 为 inuse=1 且被 freeze 在 CPU2 per-cpu partial 链（其它 CPU 不可见），
   但 background 若恰在 CPU2 分配 mm_struct 可拿走一个对象导致 close 后无法 discard
   （mm guard 会 fail-closed abort，不 walk）。O_PATH guard + 每 memfd 交替 O_PATH 已消除
   K2-f 的 dentry/inode/filp slab 页回吐；`security_file_free`/RCU filp 回收若在窗口内
   触发现有 PCP/slab/mm 检查变化也会 abort（安全）。QEMU/设备测试观测 false abort 率。
5. **设备 SELinux/权限**：AF_UNIX stream/O_PATH 已实测可用；/proc/zoneinfo/slabinfo
   可读；O_PATH open `/proc/A/mem` 在 exploit 运行时作为 uid2000 & A 同 uid 需与现有
   open_mem 相同权限（现有 open_mem 成功，O_PATH 权限更弱/不调用 mem_open，实施时验证）。

---

## 12. rev4 审查意见逐条闭合对照

| 审查意见（rev4） | rev5 处理 |
|---|---|
| Kernel P0-1：垫片实测有 order2/3/5 合并；假设施片永不被先耗/每报文12页不成立 | 不再使用“垫片不合并”证明；Phase 1/2 排空所有 UMR order≥3 块，垫片合并块被正常排空，运行时 A 实测且不足则 abort（§3.3）；捕获证明只依赖确认后 (G1)+(G2) |
| Kernel P0-2：`A=free-cma-hh` 非 UMR 上界、隐藏 D 可达 hh_p；H/ISOLATE S 无 fail-closed | 排空不再以 A 为池上界；A 仅作运行时水位/防预留门槛，D≤max_hh 仅用于垫片尺寸；H/ISO/未释放路径经 frag 回退导致 CPU2 PCP Δ≠+1（mod63）+slabinfo/mm guard 在 walk 前 abort（§2.3/§5.6） |
| Kernel P0-3：实际 errno ENOBUFS；失败≠已捕获；frag 失败 kfree_skb 释放 S；skbuff metadata 失败 | 所有错误一律 abort 不 walk；取消 ENOMEM/ENOMEM=已取走；单条 send；Phase2 用 slabinfo/skbuff Δ 及 pcp Δ 取证；head/frag 分配路径逐 item 对齐 |
| Exec P0-1：ENOBUFS/EMSGSIZE/partial sendmmsg | 单条 send + 精确 errno 分流（§2.4/§3.2/§6）；无 sendmmsg partial |
| Exec P0-2：H 正式 case、D2 仅 M/R、proof 撤回“S 恒 U/M/R”、加 D2-H | §5.6 正式 case（目标 slab 非 H 证明、A_FLOOR 防预留、唯一 compaction 残余 + hh 监控、post-send fail-closed）；QEMU 增 H/ISO 强制测试（§9.3） |
| Exec P1：QEMU 无 mm_slabinfo_read/缓存 slabinfo、SPRAY_FRAG_OFF/assert、frag order0 gfp、旧路径仍在、buddy_order3、SO_SNDBUF 未检、PCP/RCU 上界、scrub 偏移、candidate map、QEMU early-stop/timeout | R6 QEMU 也编译 /proc/slabinfo 解析（§5.1）；旧断言/offset 放非 R6 分支（§5.1）；frag order0 gfp 明确进入 PCPΔ fail-closed（§2.3）；旧 tight/second burst/scan 在 R6 关闭（§5.4.14）；SO_SNDBUF getsockopt 校验（§5.2/5.5）；PCP 用 CPU2 Δ 实测替代上界（§2.3）；scrub base+0x700（§4.2）；writeback probe 后读 MSG_PEEK 映射 3776+0x150（§4.3）；RUNBOOK 早停/超时更新（§9/§10） |
| Exec P2：数值/缓冲/标签/offset/rlimit | 动态公式与实测数值（§7）；64KiB slabinfo 实测13967B（§0.1）；stream valid/candidate 标注（§4.3）；设备偏移实施前复核（§8）；fd 预算重新计（§5.5） |
| 两份审查均确认 compact 模板/walk 术语与偏移正确 | 保留 compact 设计（§4.1），仅调整 payload 偏移到 frag `3776` |

---

## 13. 送审重点问题

1. §2.2/2.3 的 stream 单 skb 路径与 PCP Δ 模63 证明是否在任何分支（skbuff/dma4k slab 新页、
   frag order3/fallback、close PGD/filp RCU/dput、PCP bulk refill/drain、background）下成立？
2. §3.2 slabinfo `F4k=(8ns-nobj)/7` 及单条 Δ 确认在 background create/discard、SLUB
   cpu partial/node partial、slab 丢弃下是否严谨？是否存在 Δ 误判导致 order≥3 未空却
   确认成功？
3. §5.6 H/ISOLATE/compaction 分析与 fail-closed 是否闭环？A/hh 监控窗口定义是否足够？
4. §5.4 顺序中 O_PATH/K2/K3/drain/confirmation/close/send/post-verify 是否有未 gated
   的分配/syscall 或 old-path 干扰？fd/内存/时间预算是否可行？
5. QEMU 强制 H/ISO/fallback/slab 抢占测试与设备预检门限是否足以作为上真机 gate？
