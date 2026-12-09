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
