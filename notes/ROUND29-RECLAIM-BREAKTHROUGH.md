# 第 29 轮：三个决定性修正

本轮推翻了上一轮的三条错误结论，并找到一个使 spray 真正生效的 bug。

---

## 一、纠正："目标总在上半"是选择性偏差

上一轮我写"实测 8/8 全部 bit15=1，是几何必然"。
实际的统计（把**所有**跑过 `RECLAIM_HOLD` 的日志都算上）：

```
下半 31   上半 27
```

接近五五开。上一轮只 `grep "upper half"`——那些按定义就是被门禁拦下的轮次，
所以必然全是上半。典型的选择性偏差。

而且 `reclaim-r28g` / `reclaim-r28j` 的 `mm slabs 19 -> 18`
证明 DISCARD 早就成功过，那两次目标都是 `bit15=0`。

## 二、纠正：`mm slabs` 不降是 SLUB 的正常缓存行为

这是本轮最重要的认识修正。做一个不带任何 groom 的隔离实验
（`exploit/tools/mm_ref_test3.c`）：fork 36 个 sleeper，然后全部 kill + reap。

```
[r3] start                slabs=36
[r3] after fork (no fds)  slabs=72     <- 新开 36 个 slab
[r3] after kill+reap      slabs=72     <- 完全不下降
[r3] after 2s             slabs=72
```

**连 fd 都没打开**，进程全部退出后 slab 数依然不降。

原因：SLUB 会把空 slab 留在 node partial 链表上缓存，等未来分配复用，
而不是立刻归还伙伴系统。这是 `min_partial` 机制的设计意图。

因此"`mm slabs` 没有下降"**完全不能证明 DISCARD 没有发生**。
上一轮基于这个指标的推论全部作废。

真正要看的只有两件事：
1. `nr_partial`（sysfs 的 `partial`）是否达到 `min_partial`
2. 目标页的**内容**是否变成我们的 marker

## 三、修复：`setxattr` 的 payload 必须 ≤ 8160，否则根本不进 kmalloc-8k

这是让 spray 从"完全无效"变成"真正生效"的关键 bug。

`fs/xattr.c: simple_xattr_alloc()`：

```c
len = sizeof(*new_xattr) + size;
new_xattr = kmalloc(len, GFP_KERNEL);
```

`sizeof(struct simple_xattr)` 在本构建上是 **32**（DWARF 确认，
`value` 在 offset 0x20），而 `KMALLOC_MAX_CACHE_SIZE = 8192`。

所以 payload 8192 字节会请求 **8224** 字节 —— 超过 kmalloc 最大尺寸类，
内核走 `kmalloc_large()` 直接从页分配器取页，**完全绕过 order-3 slab**。

实测对照（同为 64 次 setxattr）：

| payload | kmalloc-8k slabs 变化 |
|---|---|
| 8192（错误） | `24 -> 28`（delta 4，且 64 次调用后再不增长） |
| **8160（正确）** | `24 -> 92`（**delta 68**） |

8160 + 32 = 8192，正好填满 kmalloc-8k 的对象。

之前所有版本都用 8192，所以 256 次 spray 只产生 `delta 0~1`，
payload 从来没进过我们依赖的那个缓存。

## 四、修复生效后的实测

`work/logs/vm-f2.log`：

```
[reclaim] before free:          node-partial slabs=20 objects=615 partial=14
[reclaim] after seed/pre free:  node-partial slabs=20 objects=615 partial=14
[reclaim] order3 spray: armed=1 xattr=256 kmalloc-8k slabs 30 -> 87 (delta 57)
[reclaim] after spray:          node-partial slabs=19 objects=580 partial=13
[reclaim] mm slabs 20 -> 20 -> 19
```

两个指标首次同时出现：
- spray 真正分配了 57 个 order-3 slab
- 目标 slab 被 **DISCARD**（`mm slabs` 20→19，`node-partial slabs` 20→19）

## 五、其它确认

- `/proc/buddyinfo`：order-4 有 3 块、order-8 有 6 块、order-10 有 464 块空闲，
  高阶分配可行
- 普通匿名 mmap 的 16 页**物理不连续**（`contiguous=0`），
  所以 mmap 拿不到 order-4；但 `pagemap` 对 root 完整暴露 PFN
- `sizeof(struct page) = 64`，`/proc/kpageflags` 的 `KPF_SLAB` 在本内核恒为 0，
  vmemmap 在 QEMU 下不可达（线性映射可读，vmemmap 各候选地址全部 `Cannot access memory`），
  所以判据只能用**页内容**
- `struct page` 字段偏移（DWARF）：`flags+0x0 freelist+0x10 _refcount+0x1c slab_cache+0x30`

## 六、当前状态

| 环节 | 状态 |
|---|---|
| mm 泄漏 | ✅ 稳定 |
| spray 进入正确缓存 | ✅ 已修复（8160） |
| 目标 slab 被 DISCARD | ✅ 已观测（20→19） |
| 目标页被 spray 拿到 | ⬜ 待命中（需 bit15=0 且 spray 恰好取到该块） |

---

## 七、首次拿到 DISCARD 的完整因果证据

`work/logs/h3.log` 是本轮证据最完整的一次：

```
[reclaim] before free:          node-partial slabs=21 objects=651 partial=14
[reclaim] after seed/pre free:  node-partial slabs=21 objects=651 partial=14
[reclaim] after leaker release: node-partial slabs=20 objects=616 partial=13
[reclaim] order3 spray: armed=1 xattr=256
[reclaim] after spray:          node-partial slabs=20 objects=616 partial=13
[reclaim] mm slabs 21 -> 21 -> 20
```

算术完全自洽：目标 slab 有 36 个对象（boundary 1 + pre 34 + leaker 1），
全部释放后 `inuse` 归零；`slabs` 21→20（该 slab 从缓存消失）、
`objects` 651→616（-35，正是该 slab 上空闲对象的数量）、
`partial` 14→13。即**目标 32 KiB 块被 `discard_slab()` 还给了伙伴系统**。

也就是说回收链的前半段（泄漏 → 定位 → 清空 → 丢弃）已经打通。

## 八、DISCARD 需要一个额外的 free 事件来推进

对比两类运行：

| 序列 | 结果 |
|---|---|
| kill leaker → 读 /proc/slabinfo → spray | `slabs 21 -> 20`（丢弃发生） |
| kill leaker → 直接 spray | `slabs 22 -> 22`（停在 partial 链表上） |

`discard_slab()` 只在 `__slab_free()` 内部被调用。目标 slab 变空的那一刻若
`nr_partial` 已经达标，会当场丢弃；否则它只是挂在 partial 链表上，
**除非再来一次 free 事件重新走同一段代码**，否则不会有人再看它一眼。

而如果我们直接开始 spray，那是**分配**——伙伴系统不会因此丢掉这个空 slab，
SLUB 反而会把它从 partial 摘下来复用，页又回到 mm_struct 手里。

所以：在 spray 之前主动制造一次 `mm_struct` 的对象释放（关闭一个仍然打开的
seed fd）。实测 `n2.log` 因此得到 `mm slabs 22 -> 22 -> 21`。

## 九、仍然缺的一步

丢弃成功 ≠ 我们拿到页。目标块归还伙伴系统后，spray 要抢在别人之前命中它：

- 56 次 `setxattr` 会新开 56 个 order-3 slab（`kmalloc-8k` 从 ~30 涨到 ~86），
  这些新 slab 从伙伴系统的 order-3 链表取块
- 目标块刚被 `__free_pages(order=3)` 放回该链表，正常情况下应排在链表头部附近
- 但 `nudge` 那次 `mm slabs` 降到 21 后 marker 依然没出现，
  说明取到的不是目标块 —— 或目标块与相邻空块合并成了更高阶

这一点尚未解决，是本轮结束时的确切位置。

---

## 十、权威计数器：用 sysfs，不要用 /proc/slabinfo

一直以来的分析都建立在 `/proc/slabinfo` 的 `mm_struct` 数字上，而那个字段
很容易误读：它是**每个 slab 的对象数**口径，不是整个缓存的规模。
`/sys/kernel/slab/mm_struct/` 暴露的才是权威值：

```
total_objects    = 72       整个缓存的对象数
slabs            = 2        缓存里的 slab 数（2 x 36 = 72，自洽）
partial          = 0        node partial 链表上的 slab 数
objects_partial  = 0        这些 partial slab 上的空闲对象数
cpu_slabs        = 2        per-CPU 缓存持有的 slab 数
min_partial      = 5        SLUB 最多保留几个空 slab 不归还
objs_per_slab    = 36
order            = 3
slab_size        = 896
```

一个直接后果：**这个缓存全局通常只有 2 个 slab（72 个对象）**，
而 `min_partial = 5`。也就是说正常情况下 SLUB 根本不会把空 slab
还给伙伴系统 —— 缓存太小，远没到 `min_partial`。这正是 seed 存在的理由：
先撑起足够多的 slab，让 `nr_partial` 能到 5 以上。

## 十一、首个可复现的完整 DISCARD 证据链

`work/logs/z2.log`（门禁通过的一次下半目标）：

```
target 0xffffffde37280000 is a lower half (bit15=0), proceeding
before free:          total_objects=720 slabs=20 partial=14 objects_partial=399 cpu_slabs=4
after seed/pre free:  total_objects=720 slabs=20 partial=14 objects_partial=399 cpu_slabs=4
after post release:   total_objects=720 slabs=20 partial=14 objects_partial=371 cpu_slabs=4
before spray nudge:   total_objects=684 slabs=19 partial=13 objects_partial=364 cpu_slabs=4
after spray:          total_objects=684 slabs=19 partial=13 objects_partial=364 cpu_slabs=4
mm slabs 20 -> 20 -> 19
```

`total_objects` 720 → **684**，正好少 36 ——一个完整 slab 的对象数；
`slabs` 20 → **19**；`partial` 14 → **13**。三项互相印证：
**目标 32 KiB slab 被 `discard_slab()` 归还给伙伴系统。**

而且可以定位到它发生在哪一步：`post release` 之后目标仍满（20），
到 `before spray nudge` 时才变 19 —— 也就是关闭那 16 个 seed fd
（外加一次 procfs 访问）提供的 free 事件触发了它。

## 十二、还差最后一步

目标块已经回到伙伴系统，但 `setxattr` 的 256 次分配没有落在它上面
（`after spray` 的 `total_objects` 不变，说明这些分配确实走的是 kmalloc-8k，
方向正确；只是没取到目标那一块）。

原因很可能与下列之一有关：
1. 目标块被 `__free_pages(order=3)` 放回链表时，与相邻空块**合并成更高阶**，
   `kmalloc-8k` 的 order-3 请求于是从别处拆块
2. 目标块排在 order-3 链表尾部，而 256 次分配只消耗了链表头部
3. spray 与丢弃之间存在我们没看见的其它 order-3 竞争者

下一步需要把"丢弃"与"spray"之间的间隙压到最小，
并显式检查伙伴系统 order-3 链表的行为（`/proc/pagetypeinfo` 可按迁移类型
和阶数给出空闲块计数，可用它判断合并是否发生）。

---

## 十三、新的关键发现：`cpu_slabs` 才是真正的阻塞

用 sysfs 逐轮记录后，两类运行的差别非常清楚：

| 运行 | cpu_slabs | partial | 结果 |
|---|---|---|---|
| `z2`（成功丢弃） | 4 | **14** | `slabs 20 -> 19` |
| `po5`（未丢弃） | **19** | **0** | `slabs 22 -> 22` |
| `po8`（未丢弃） | 3 | 14 | `slabs 21 -> 21` |

`cpu_slabs=19, partial=0` 的含义是：19 个 slab 全部滞留在
**per-CPU partial 链表**里，node partial 链表是空的。
`discard_slab()` 只处理 node partial 链表上的空 slab，
所以这些 slab 永远不会被回收 —— 与被释放对象多少无关。

`put_cpu_partial()` 会把 partial slab 先挂到当前 CPU 的链表，
只有当该链表的 `pobjects` 超过 `cpu_partial`（本内核 = 13）时，
才调用 `__unfreeze_partials()` 把它们移到 node partial 链表。
8 个 CPU 各有一份这样的链表，所以"在哪个 CPU 上释放"直接决定
slab 最终落到哪里。

这解释了为什么同样是 `partial=14`，`z2` 能丢弃而 `po8` 不能：
前者 `cpu_slabs=4`（大部分已在 node 链表上），后者 `cpu_slabs=3` 但
目标 slab 恰好不在那 14 个里。

## 十四、本轮结束时的确切位置

已经打通并有日志证据的环节：

1. **mm 泄漏**（KASLR 开启下）—— 多次 `MM_LEAKED`，约束全中
2. **目标 slab 定位** —— 实测 36 对象/slab，`objects_in_slab` 与缓存一致
3. **`nr_partial` 达标** —— seed 释放后实测 `partial=14 >= min_partial=5`
4. **目标 slab 被 DISCARD** —— `z2.log`：`total_objects 720->684`（少 36，
   正好一个 slab）、`slabs 20->19`、`partial 14->13` 三项互证
5. **spray 进入正确缓存** —— payload 8160 后 `kmalloc-8k` 单批增 56~68 个 slab

尚缺：**spray 拿到的不是目标那块 32 KiB**。
当前证据指向 per-CPU partial 链表（`cpu_slabs` 高时目标 slab 根本
进不了 node 链表，也就谈不上被丢弃后重新分配）。

下一步的三个具体方向：
1. 把释放动作**固定在同一 CPU**（当前只 pin 了父进程，而 `post`/seed 的
   对象是在各自子进程退出时释放的，落在不同 CPU 上）
2. 用 `echo 1 > /sys/kernel/slab/mm_struct/shrink` 强制把 CPU 链表排空到
   node 链表，再释放目标 slab
3. 减少 CPU 数量（`-smp 2`）以压缩 per-CPU 链表的分裂程度，
   先验证机制再回到 8 CPU

---

## 十五、`shrink` 是一个有效杠杆（cpu_slabs 19 -> 0）

`echo 1 > /sys/kernel/slab/mm_struct/shrink` 实测有效：

```
before shrink:  slabs=22 partial=14 objects_partial=392 cpu_slabs=5
after  shrink:  slabs=22 partial=19 objects_partial=483 cpu_slabs=0
```

`cpu_slabs` 直接从 5（或 19）降到 **0**，`partial` 从 14 升到 19，
`objects_partial` 从 392 升到 483。也就是把所有滞留在 per-CPU 链表上的
partial slab 全部排到了 node partial 链表 —— 这正是 `discard_slab()` 唯
一会检查的地方。

这一步确实解决了一个真实障碍（此前测到 `cpu_slabs=19, partial=0`，
19 个 slab 对回收流程完全不可见）。

## 十六、但 DISCARD 只在"目标 slab 自己最后一个对象释放"的瞬间判定

`__slab_free()` 的丢弃检查是**绑定在被释放的那个 slab 上**的：

```c
if (unlikely(!new.inuse && n->nr_partial >= s->min_partial))
        goto slab_empty;          /* 对当前正在释放的 page 生效 */
```

它不会顺带检查 partial 链表上的其它空 slab。

因此顺序必须是：

1. 先把 `nr_partial` 抬高（seed）
2. 再把 per-CPU 链表排空（`shrink`），确保判定发生在 node 链表语境
3. **最后**才释放目标 slab 的最后一个对象 —— 只有这一刻才会真正判定它

一旦第 3 步执行完而没有丢弃，之后再怎么 free 都不会再回来看这个 slab。
之前把 `shrink` 放在 leaker 释放之后，恰好错过了这个时刻。

已把 `shrink` 移到 leaker 释放之前。实测 `sx3.log`：
`cpu_slabs` 3→0、`partial` 14→19 都符合预期，但 `slabs` 仍是 21 ——
即目标 slab 的最后一个对象释放时依然没有走到丢弃分支。

## 十七、本轮结束位置

已解决并验证：
- mm 泄漏（KASLR 下稳定）
- slab 几何实测（36 对象、896 字节、order-3）
- `nr_partial` 达标（seed 后实测 14~19 >= min_partial=5）
- per-CPU 链表排空（shrink，cpu_slabs 19→0）
- 目标 slab 已被 DISCARD 过一次（`z2.log`，slabs 20→19）
- spray 进入正确缓存（payload 8160，单批 56~68 个 order-3 slab）

未解决：目标 slab 的丢弃与"我们拿到那块 32 KiB"两件事还不能同时稳定发生。
`z2` 证明丢弃可行，但同一批设置下多数轮次 `slabs` 不变；
`shrink` 证明 per-CPU 链表可排空，但排空后目标 slab 仍未在释放瞬间被丢弃。

下一步应当直接测量"目标 slab 最后一个对象释放时，`nr_partial` 的实际值"
—— 需要在内核里打点（kprobe 或在 `__slab_free` 的丢弃分支上加计数），
而不是继续从用户态间接推断。
