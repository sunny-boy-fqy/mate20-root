# 第 27 轮：页回收路线的两个真实障碍（都已定位）

> 本轮之前，文档说"下一步是实现页回收"。实际动手后发现两个**先于页回收**
> 的问题，且都有实测对照。本文只记录被日志证明的东西。

---

## 1. 修掉的 bug：`start_sleeper()` 杀掉了占住 mm 的子进程

### 现象

`mm_reclaim_probe` 在 4096 次 fork 之后 `mm_struct` 的 `slabdata` 仍然是 1，
`[groom] boundary` 永远找不到，直接退出：

```
[probe] uid=0 mm_struct size=896 objs/slab=36 slab_bytes=32768 slabs=1
mm_struct slab boundary not found
```

（`work/logs/mm-reclaim-qemu*.log`，第 26 轮及以前的所有运行都是这个结果。）

### 根因

```c
/* exploit/tools/mm_reclaim_probe.c 旧代码 */
static int start_sleeper_internal(struct proc_ref *process, int keep_live)
{
    process->pid = fork_sleeper();
    process->mem_fd = open_mem(process->pid);   /* /proc/<pid>/mem */
    if (process->mem_fd >= 0) {
        if (!keep_live) {
            kill(process->pid, SIGKILL);        /* <-- 立刻杀掉 */
```

`/proc/<pid>/mem` 的 `mem_open()` 走 `proc_mem_open()` →

```c
mm = mm_access(task, mode);
mmgrab(mm);        /* mm_count++ */
mmput(mm);         /* mm_users-- ; 本进程自己的引用还留一个 */
```

它抬的是 `mm_count`，**不抬 `mm_users`**。子进程被 SIGKILL 后
`exit_mm()` 把最后那个 `mm_users` 放掉 → `__mmput()` → `mmdrop()`，
虽然对象不会立刻并入 freelist（`mm_count` 还在），但 `mm_struct` 已经
**不再被任何 task 使用**，slab 里的 slot 也随之失去意义；
复核时看到 `slabdata` 完全不增长。

### 实测证据：存活子进程才会让 slab 增长

`exploit/tools/mm_slab_count.c`，同一次 boot 内分批 fork 并保持存活
（`work/logs/mm-slab-count-r27.log`）：

```
[baseline]            mm_struct  36  36  ... slabdata 1 1
[after 16 live forks] mm_struct  36  36  ... slabdata 1 1
[after 32 live forks] mm_struct  36  36  ... slabdata 1 1
[after 48 live forks] mm_struct  72  72  ... slabdata 2 2     <- 跨 slab
[after 64 live forks] mm_struct 108 108  ... slabdata 3 3
[after killing all]   mm_struct 108 108  ... slabdata 3 3     <- 不回落
```

两个结论：

1. **36 个存活子进程 = 1 个新的 mm_struct slab**（896B × 36 = 32256 ≤ 32768，
   与 `/proc/slabinfo` 报的 `objs/slab=36` 完全一致）；
2. **杀掉之后 slab 数不回落** —— 空 slab 留在 node partial 链表里，
   这正是页回收需要的性质（`min_partial=5`，`mm_struct.size=896` →
   `ilog2(896)/2 = 4` → 钳到 `MIN_PARTIAL=5`）。

### 修法

`start_sleeper()` 的 `keep_live` 从 0 改成 1：子进程保持存活，占住 slab slot。
修完后同一条链通过了 boundary 扫描：

```
[groom] boundary pid=207 previous_processes=0 mm_slabs=2
[groom] target child pid=242 pre=34 mm_slabs=2
[groom] post=36 mm_slabs=3
```

（`work/logs/reclaim-r27d.log`）

---

## 2. `Bad page state ... page still charged to cgroup` 不是 exploit 造成的

### 现象

`reclaim-r27d` 在 groom 阶段打出 **60 条** `BUG: Bad page state`，随后
panic。签名：

```
page dumped because: page still charged to cgroup
page->mem_cgroup:0fffff827b228028     (或 ...4374)
flags: 0x...284(error|referenced|workingset|private_2|head|unevictable|...)
PC is at get_page_from_freelist+0x178/0x9e0
LR is at __alloc_pages_nodemask+0x12c/0xfb0
   <- wp_page_copy+0x74  (COW 路径)
```

`page->mem_cgroup` 的值 `0x0fffff827b228028` 明显不是指针：
高 4 位被清零、低两位非零未对齐，且等于当时栈上的返回地址。

### 对照实验（关键）

`exploit/tools/fork_stress.c`：**不含任何 exploit 代码**，只做
`fork + 写 COW 页 + 子进程 pause`，512 个子进程。

```
work/logs/fork-stress-control.log
  count of "Bad page state"                  = 60      <- 与 exploit 运行相同
  page->mem_cgroup 分布:  45 × 0fffff9e4ee24374
                          14 × 0fffff9e4ee28028
  flags 分布:             41 × 0x4ee24374(...)
                          17 × 0x4ee28028(...)
  最终同样 panic 在 get_page_from_freelist
```

**同样的条数、同样的两种签名、同样 panic。**
结论：这个告警来自"内核在 QEMU 下大量 fork + COW"这一路径本身，
与 GhostLock 无关。

### 真正的根因：CMA 区域与厂商 kdump 预留区重叠

坏页的 pfn 是**固定的**，每次 boot 都一样（`bfc08 .. bfc45`，共 62 页）：

```
pfn 0xbfc08 -> phys 0xbfc08000 = 3068 MiB
pfn 0xbfc45 -> phys 0xbfc45000 = 3068 MiB
```

把它和内存布局对照：

```
[memory_dump]:kdump_reserved_addr_save: base:be000000, size:2000000
cma: Reserved 32 MiB at 0x00000000be000000
                              ^^^^^^^^^^ 0xbe000000 = 3040 MiB
0xbe000000 + 32 MiB = 0xc0000000 = 3072 MiB
```

**`0xbfc08xxx` 落在 `[0xbe000000, 0xc0000000)` 里面，也就是 CMA 区域内部。**
厂商的 `memory_dump/kernel_dump.c:kdump_reserved_addr_save()` 和
`dma-contiguous` 的 CMA 抢占的是同一段物理内存。结果是这段页既进了
CMA、又被当成普通可用页交给伙伴系统，页元数据（`mem_cgroup` 等）
没有被正确初始化，第一次分配就报 `page still charged to cgroup`。

### 修复：`cma=0`

`drivers/base/dma-contiguous.c:early_param("cma", early_cma)` 支持
`cma=` 参数，设成 0 就不再创建全局 CMA 区：

```bash
scripts/run-exploit.sh <binary> <name> <timeout> <glargs>
# run-exploit.sh 里 APPEND 已经带 cma=0
```

实测同一个 512 子进程压力测试：

| 运行 | bad page | oops | panic | 结果 |
|---|---|---|---|---|
| 无 `cma=0` | 60 | 1 | 1 | 崩溃 |
| 有 `cma=0` | **0** | **0** | **0** | 512 个子进程全部跑完 |

日志：`work/logs/fork-stress-control.log`（崩） vs
`work/logs/fork-stress-cma0.log`（干净）。

`cma=0` 已写进 `scripts/boot-offline.sh`、`scripts/run-exploit.sh`、
`work/qb.sh` 三处启动命令。

> 为什么之前没发现：这个污染只在"大量 fork + COW"时才被踩到，
> 而第 1-26 轮的 repro 都是少量线程，从没触发过。
> `work/PATCHES.md` 的 11 处补丁没有一处碰 CMA/页分配器，与此无关。

## 3. 下一步（顺序明确）

1. 用 `cma=0` 重跑完整页回收链，确认 `[reclaim]` 能跑完。
2. 页回收（DISCARD → `dma-kmalloc-4k` 反占）还没跑通过一次，
   这是拿到"地址已知 ∩ 内容可控"的唯一路径。

