# HMA 内核中 `mm_struct` 的最后一份引用与 slab 回收

适用源码为 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz`，内核版本为 **Linux 4.14.116**。下文脚注中的路径均相对于包内的 `Code_Opensource/kernel/`。跟踪能力按包内构建说明指定的 `merge_kirin980_defconfig` 核对。[^version]

**`a.md` 第六节的“等内核线程再被调度”应改为“借用任务被切出后，由切入任务在本次切换收尾归还旧引用”。** 原线程即使一直睡眠，这次归还也能完成。已有观测只给出了某时刻的 `mm_users=0、mm_count=1`。要判断实机上这个 `1` 属于谁，首先要知道采样发生在 `__mmput()` 末尾那次 `mmdrop()` 之前还是之后。[^switch][^base]

## 一、最后一份引用由谁归还

所有地址空间使用者合计占一份 `mm_count`，其中也包括通过 `mmget()` 取得临时使用权的内核调用方。若同一实例的 `mm_users` 已归零、`mm_count` 恰为一，而 `__mmput()` 尚未执行末尾的减计数，这个 `1` 就是使用者共用的基础引用。若该次减计数已经执行，采样仍为 `1`，应检查其余独立的结构引用。[^base]

| 候选来源 | 取得和归还条件 |
|---|---|
| 普通退出与调度借用 | 假设退出前 `(mm_users, mm_count)=(1,1)`，期间没有其他引用变化。`exit_mm()` 先 `mmgrab(mm)`，清空 `current->mm`，再调用同步的 `mmput()`。计数可依次经过 `(1,2) → (0,2) → (0,1)`。此例最后的 `1` 就是退出任务自身的 `active_mm` 借用。切入有 `mm` 的任务时，旧借用在本次切换收尾归还。若切入另一个没有 `mm` 的任务，这份源码会为新任务先加一，再为旧任务减一，净值可保持为一。应观察该 CPU 当前运行的借用者，包括 idle。[^exit][^switch] |
| 观测工具打开的映射文件 | 成功打开目标进程的 `/proc/<pid>/maps` 时，`proc_mem_open()` 会通过 `mmgrab()` 保留结构引用。对应文件实例到 `proc_map_release()` 才归还。若采样工具仍持有这个文件，它自身就足以解释最后的 `1`。[^proc] |
| Binder 映射 | `binder_alloc_mmap_handler()` 在映射成功路径取得结构引用。关闭 VMA 时会清理映射记录，配对的 `mmdrop()` 在 `binder_alloc_deferred_release()` 中执行。[^binder] |

**异步路径要看回调名和它减的是哪个计数。** 在包内内核源码中查到的 `mmput_async()` 唯一直接调用点，是 `binder_alloc_free_page()` 成功取得临时使用引用、随后尝试获取 `mmap_sem` 写锁失败的分支。仅当该调用将 `mm_users` 减到零时，才排入 `mmput_async_fn`。回调执行 `__mmput()`，到其末尾才归还基础引用。另一个名称相近的 `mmdrop_async()` 先将 `mm_count` 减到零，再排入 `mmdrop_async_fn`。后者能解释“计数已归零，销毁回调尚待执行”。[^async][^base]

## 二、怎样验证归零和对象释放

1. **从同一次分配开始记录。** 在测试构建中为每次成功分配的 `mm` 记录一个序号，并在已有有效引用的调用路径记录取得、交接和归还。对调度借用记录 CPU 及切入、切出任务，对文件和 Binder 引用记录对应持有者实例。这样既能区分地址复用，也能发现观测工具自己保留的引用。单 CPU 实验可简化调度记录，文件和工作队列引用仍需配对。[^base][^switch][^proc][^binder]
2. **确认基础引用何时归还。** 若涉及异步路径，将同一 work 的入队、执行及回调函数名关联到该次 `mm` 分配，再核对 `__mmput()` 末尾的减计数。回调已经开始时，地址空间拆除仍可能进行中。[^work][^base]
3. **以最后一次减计数命中零分支为归零证据。** 对正常初始化的实例，再配对来自 `__mmdrop()` 的 `kmem_cache_free` 事件，确认该对象已交还 SLUB。观察器若另取一份 `mmgrab()` 再轮询，就会给被测计数加一。释放后只用已记录的实例序号关联事件。[^destroy]

包内 defconfig 开启了 tracepoint 和事件跟踪，关闭了 Kprobes 和函数跟踪。`mmgrab()`、`mmdrop()` 是内联函数，`free_mm()` 是宏。现成的 `kmem` 和 `workqueue` 事件适合核对释放和回调。若要从多份引用中唯一确定持有者，应在测试构建的相关调用点补记录，并确认观测窗口内未丢事件。[^config][^destroy][^work]

## 三、如何判定同一块 slab 全空并回到 buddy

| 待验证的事实 | 本分支的判据 |
|---|---|
| 目标对象已释放 | 用分配实例和调用位置配对 `kmem_cache_free` 事件。该事件记录 `call_site` 和 `ptr`，在 `slab_free()` 返回后才发出。若最后一个对象触发即时回收，页释放事件可先出现在日志中。[^free-event] |
| 对象已释放，但同一 slab 还有其他活对象 | 核对这块 slab 自建立以来全部对象的分配与释放。若仍有另一笔有效分配尚未释放，该 slab 仍非空。关联时使用分配器记录的页及实际 order。此分支允许高阶分配失败后退回较低 order，仅凭 cache 的首选对齐推算 slab 基址可能会把对象归错。[^geometry] |
| slab 已全空 | frozen slab 的 CPU 本地 freelist 中可能有空闲对象，而 `page->inuse` 仍把这些槽位计入。可以用完整的逐对象记录判断是否还有使用者，或观察分配器自己的判空分支。`__kmem_cache_shrink()` 先 `flush_all(s)`，随后在 node partial 链表上检查 `page->objects - page->inuse == page->objects`，命中即移入待丢弃链表并调用 `discard_slab()`。普通释放路径还会考虑 `min_partial`。[^frozen][^shrink] |
| 原 slab 的页已进入 buddy 空闲链表 | `__free_slab()` 调用 `__free_pages()`，表明 SLUB 已将页交还页分配器。order 0 的页可能先进入每 CPU 页列表。要认定页已进入 buddy，应观察包含原 slab 页的空闲块进入 zone 的 `free_area`，合并后的块可能更大。[^buddy] |

`partial`、`cpu_slabs`、`slabs` 和 `total_objects` 都是汇总量。即使 sysfs 的 `shrink` 写入成功，这份实现返回的也是写入长度。对具体对象和具体 slab 的结论应以上述逐实例证据为准。[^shrink]

## 四、适合重复验证的替代对象

可在测试内核中定义一个固定大小、带 `kref` 的结构体，由测试代码独占一个 `kmem_cache`。创建 cache 时指定对象大小、对齐和构造函数。这份实现将带构造函数的 cache 排除在合并之外。每次实验记录实际 slab order，并将 release 回调计数保存在对象外部。[^isolation][^geometry][^kref]

- 保留一份测试引用，回调次数应为 `0`。归还最后一份后，回调执行一次并将对象交还测试 cache。[^kref]
- 对已确认属于同一 slab 的两个测试对象，先释放其一，保留另一个。此时可以同时验证“第一个对象已释放”和“该 slab 仍非空”。两者都释放后，再观察分配器的判空及交还页事件。这样可以重复验证 slab 回收，又能独立检查 `mm_struct` 实验中尚待归属的引用。[^shrink][^buddy]

[^version]: `Makefile:9` 起给出版本三元组。`README_Kernel.txt:18` 指定 ARM64 的 `merge_kirin980_defconfig`。
[^switch]: `kernel/sched/core.c:3632` 的 `context_switch()` 为切入任务取得借用。`kernel/sched/core.c:3639` 清空切出任务的 `active_mm` 并暂存到 `rq->prev_mm`。`kernel/sched/core.c:3662` 执行切换收尾。`kernel/sched/core.c:3477` 读取待归还的 `mm`，`kernel/sched/core.c:3527` 在 `finish_task_switch()` 中检查并归还它。
[^base]: `include/linux/mm_types.h:405` 和 `include/linux/mm_types.h:417` 说明两种计数的含义。`kernel/fork.c:904` 的 `mm_init()` 将两者初始化为一。`kernel/fork.c:1059` 的 `mmput()` 判断 `mm_users` 是否归零。`kernel/fork.c:1049` 是 `__mmput()` 末尾归还基础引用的位置。
[^exit]: `kernel/exit.c:538` 的 `exit_mm()` 取得结构引用，`kernel/exit.c:542` 清空 `current->mm`，`kernel/exit.c:548` 调用同步的 `mmput()`。
[^proc]: `fs/proc/task_mmu.c:301` 的 `proc_maps_open()` 调用 `proc_mem_open()`。`fs/proc/base.c:860` 取得结构引用。`fs/proc/task_mmu.c:318` 的 `proc_map_release()` 归还该引用。
[^binder]: `drivers/android/binder_alloc.c:776` 的 `binder_alloc_mmap_handler()` 调用 `mmgrab()`。`drivers/android/binder_alloc.c:946` 定义 `binder_alloc_vma_close()`。`drivers/android/binder_alloc.c:853` 的 `binder_alloc_deferred_release()` 执行配对的 `mmdrop()`。
[^async]: `drivers/android/binder_alloc.c:985` 的 `binder_alloc_free_page()` 尝试取得临时使用引用，写锁失败分支在 `drivers/android/binder_alloc.c:1019` 调用 `mmput_async()`。`kernel/fork.c:1075` 判断 `mm_users` 是否归零并排入工作，`kernel/fork.c:1070` 在回调中执行 `__mmput()`。`include/linux/sched/mm.h:54` 的 `mmdrop_async()` 判断的是 `mm_count`，其回调在 `include/linux/sched/mm.h:49` 执行 `__mmdrop()`。
[^work]: `include/trace/events/workqueue.h:38` 和 `include/trace/events/workqueue.h:87` 分别定义 `workqueue_queue_work` 和 `workqueue_execute_start`，均记录 work 及其回调函数。
[^destroy]: `include/linux/sched/mm.h:33` 定义 `mmgrab()`，`include/linux/sched/mm.h:42` 是 `mmdrop()` 的归零判断。`kernel/fork.c:1027` 的 `__mmdrop()` 调用 `free_mm()`。`kernel/fork.c:845` 将该宏定义为向 `mm_cachep` 释放对象。`kernel/fork.c:2465` 创建该 cache。
[^config]: `arch/arm64/configs/merge_kirin980_defconfig:291` 开启 tracepoint，下一行关闭 Kprobes。`arch/arm64/configs/merge_kirin980_defconfig:6623` 开启事件跟踪，`arch/arm64/configs/merge_kirin980_defconfig:6630` 关闭函数跟踪。
[^free-event]: `mm/slub.c:3318` 的 `kmem_cache_free()` 先调用 `slab_free()`，再发出跟踪事件。`include/trace/events/kmem.h:124` 定义事件字段，`include/trace/events/kmem.h:144` 定义 `kmem_cache_free` 事件。
[^geometry]: `mm/slub.c:1802` 的 `allocate_slab()` 尝试首选阶数，失败后改用 `s->min`。`mm/slub.c:1816` 写入此次 slab 的对象数量，随后取得实际 order。
[^frozen]: `mm/slub.c:1997` 的 `acquire_slab()` 说明了向 CPU 本地分配链表转移空闲槽位的记账方式。`mm/slub.c:2007` 在该分支将 `inuse` 设为对象总数，`mm/slub.c:2014` 设置 frozen 位。
[^shrink]: `mm/slub.c:3175` 的普通释放路径检查 `min_partial`。`mm/slub.c:4348` 的 `__kmem_cache_shrink()` 刷新 CPU 缓存，`mm/slub.c:4371` 判断当前 slab 全空，`mm/slub.c:4389` 丢弃它。`mm/slub.c:5745` 的 `shrink_store()` 返回写入长度。
[^buddy]: `mm/slub.c:1909` 的 `__free_slab()` 交还页。`mm/page_alloc.c:4685` 的 `__free_pages()` 按 order 分流。`mm/page_alloc.c:2765` 和 `mm/page_alloc.c:2831` 是两种配置下的每 CPU 页列表路径。`mm/page_alloc.c:1020` 和 `mm/page_alloc.c:1026` 是 `__free_one_page()` 将合并后的块加入 buddy 空闲链表的位置。
[^isolation]: `mm/slab_common.c:306` 的 `find_mergeable()` 对指定了构造函数的新 cache 跳过合并。`mm/slab_common.c:281` 的 `slab_unmergeable()` 排除已有的带构造函数的 cache。
[^kref]: `include/linux/kref.h:31` 的 `kref_init()` 初始化一份引用。`include/linux/kref.h:69` 的 `kref_put()` 在归零分支调用 release 回调。
