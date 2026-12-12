# Linux 4.14.116 源码答复

题号对应 `e.md`。行号从压缩包内 `Code_Opensource/kernel/` 起算，版本取自 `Makefile:9` 至 `Makefile:11`。上游对照使用 Linux stable 标签 `v4.14.116`。A、B、C 中只写数字的行号均指 `mm/slub.c`。

## A. `frozen` 的写入

### 1. 八处是否就是全部？

**按显式位域赋值计，是。按实际页的写回指令计，否。** `include/linux/mm_types.h:98` 声明 `frozen:1`。直接写 `page->frozen` 的有 482（从新计数值复制）、1845（新 slab 置 1）、3697（引导分配时置 0）。写局部副本 `new.frozen` 的有 2014（置 1）、2314、2423（置 0）、2722（按 `freelist` 取值）、3133（置 1）。

原子路径在 497、533 对 `page->freelist` 和 `page->counters` 整体作双字比较交换，成功才把其中的位写回。加锁回退路径在 508、547 调用 472 定义的辅助函数，由 482 写回。写回可以保留原值，例如 2273 复制计数后，2274 只减 `inuse`，2277 再提交。

### 2. 空 `freelist` 提交后是否得到 `frozen = 0`？

**是，以比较交换成功的那一次读取为准。** 2715 读取 `page->freelist`，2722 用 `freelist != NULL` 决定该位。读到 `NULL` 得 0，读到非空指针得 1。2721 单独设置 `inuse`。2724 至 2727 失败会重读，因此仅知道函数刚进入时为空，还不能确定最终值。

### 3. 新页首次走到 `load_freelist` 前是否解冻？

**否。** 1844、1845 初始化 `inuse` 和 `frozen`。新页在 2668 分配，2678、2679 把页上的空闲链表移到局部变量，2682 把该页设为 `c->page`。这里即使 `page->freelist` 已经为 `NULL`，也没有执行第 2 题的 `get_freelist()`。2835 返回这条空闲链，2843 条件为真时由 2844 直达 2815，2821 检查该页仍为冻结态。2672 刷新的是原来的 `c->page`。2856 可以解冻新页，但该分支直接在 2857 返回。

## B. `discard_slab()` 的调用

### 4. 是否只有所列五处直接调用？

**是。** 2377 在 `deactivate_slab()`，2447 在 `unfreeze_partials()`，3205 在 `__slab_free()`，4061 在 `free_partial()`，4389 在 `__kmem_cache_shrink()`。1947 是函数定义。

### 5. 五处是否使用同一个条件？

**否。** 下表中“条件为假”指筛选当前页的条件为假。临时丢弃链表的遍历只处理已经选中的页。

| 调用行 | 选择当前页的表达式 | 条件为假时当前页的去向 |
|---|---|---|
| 2377 | 2316 的 `!new.inuse && n->nr_partial >= s->min_partial` 选 `M_FREE`，2375 检查 `m == M_FREE` | 2318 的 `new.freelist` 非空则选 `M_PARTIAL`，需要换链时由 2354 加入节点 partial 链。否则 2330 选 `M_FULL`，2360 调用 `add_full()`。仅启用相应调试跟踪时才挂 `n->full`（1214、1218、1533）。 |
| 2447 | 2430 的 `!new.inuse && n->nr_partial >= s->min_partial` 将页选入 `discard_page`，2442 遍历 | 2434 调用 `add_partial()`，加到节点 partial 链尾。 |
| 3205 | 成功提交且 `n` 非空后，3175 的 `!new.inuse && n->nr_partial >= s->min_partial` 导向 3191 | 3182 的 `!kmem_cache_has_cpu_partial(s) && !prior` 为真，由 3185 加到节点 partial 链尾。否则保持原链表归属，3188 解锁并返回。 |
| 4061 | 遍历 `n->partial` 时，4050 的 `!page->inuse` 将页选入 `discard`，4060 遍历 | 页留在 `n->partial`，4054 调用 `list_slab_objects()`。 |
| 4389 | 4363 读取 `free = page->objects - page->inuse`，4371 的 `free == page->objects` 将页选入 `discard`，4388 遍历 | 若 4374 的 `free <= SHRINK_PROMOTE_MAX` 成立，4375 暂移至 `promote`，4383 拼回节点 partial 链头。其余页留在原链。 |

### 6. `slab_empty` 内是否再次检查阈值？

**否。** 3175 检查阈值，3176 跳到 3191。3192 只检查 `prior` 以选择 3196 的 `remove_partial()` 或 3200 的 `remove_full()`。3203 解锁，3205 调用 `discard_slab()`。

### 7. `free_partial()` 如何选择页，谁直接调用它？

**条件是 `!page->inuse`，直接调用者只有 `__kmem_cache_shutdown()`。** `free_partial()` 定义于 4042。4048 取得节点链表锁，4049 遍历 `n->partial`。4050 条件为真时，4051 摘页，4052 执行 `list_add(&page->lru, &discard)`。4078 定义的 `__kmem_cache_shutdown()` 在 4086 对遍历到的各节点调用它。

## C. 节点和 CPU 的 partial 链表

### 8. `nr_partial` 的四处写入是否齐全？

**是，按本文件对该字段的显式写入计。** 1959 在 `__add_partial()` 中加 1，1978 在 `remove_partial()` 中减 1，3637 在 `init_kmem_cache_node()` 中置 0，4373 在 `__kmem_cache_shrink()` 把空页移出节点 partial 链后减 1。

### 9. 三处判定看到什么状态？能否确定计数最近一次写入？

**能确定当次转换的冻结位。链表归属要分路径。仅凭判定行无法确定节点计数最近一次写在哪里。** `nr_partial` 属于整个节点的这个缓存，其他页入链、出链也会改变它。

| 判定行 | 当次判定时的冻结位 | 当前页所在的链表 | 能定位的计数写入 |
|---|---|---|---|
| 2316，`deactivate_slab()` | 2302、2303 读到页位为 1。2314 将局部 `new.frozen` 设为 0，2366 才尝试写回。 | 首次判定时是 CPU 当前页，两条 partial 链都不在。若 2370 重试，上一轮可已在 2354 把它暂挂 `n->partial`，或在 2360 按调试配置挂 `n->full`。 | 若上一轮加到 `n->partial`，该动作写 1959。上一轮移出时写 1978（2346）。首次进入没有固定的上一写入行。 |
| 2430，`unfreeze_partials()` | 2423 置 0，2425 的比较交换已成功，页位为 0。 | 2403 已从 `c->partial` 摘下，2434 尚未加到 `n->partial`，两条都不在。 | 2403 仅移动 CPU 链头。若前一轮持同一节点锁并在 2434 加入另一页，该次写在 1959。一般情形没有唯一上一写入行。 |
| 3175，`__slab_free()` | 到此要求 `n` 非空。3123、3137 对应 `was_frozen == 0`，这条分支保留 `new.frozen == 0`，3151 已提交。 | `prior` 非空时页已在 `n->partial`（3192、3196）。`prior` 为空时原为满页，两条 partial 链都不在，调试配置可跟踪于 `n->full`（3198、3200）。 | 3137 获取节点，3146 加锁，3151 写的是页计数。此前全节点的 `nr_partial` 写入历史仍取决于实际执行顺序。 |

### 10. 从节点 partial 链释放最后一个对象时走哪一处？

**若页一直留在 `n->partial`，走 3175。** 先核对题设，2316 的阈值比较为假后，还需要 2318 的 `new.freelist` 非空才会在 2319 选 `M_PARTIAL`。随后若最后一次释放发生时页仍在节点 partial 链上，3122 将 `new.inuse` 减到 0，3137 取节点，最后在 3175 重新读取当时的阈值。此时仍低于阈值，则空页留在节点 partial 链。若中间已由 `acquire_slab()` 冻结并摘链（2014、2016、2022），后续判定取决于新的页归属。

### 11. 第 3123 行为假时，是否保持 `n == NULL` 并跳过三处判定？

**是，以 3151 比较交换成功的那一轮为准。** 3099 把 `n` 初始化为 `NULL`。若上一轮取过节点锁，3109 至 3112 先解锁并清空 `n`。本轮 3123 为假就跳过唯一的取节点语句 3137，也跳过 3133 的冻结操作。因此 3156 成立，3162 为假，3172 返回。此次释放没有执行 2316、2430 或 3175。

**单凭 3156 成立，不能得出同一结论。** 若 3123、3125 均为真，3133 会新冻结该页，`n` 也保持为空。此时 3163 调用 `put_cpu_partial()`，它在 2485 或 2507 调用 `unfreeze_partials()` 时，可对被排出的页执行 2430。

### 12. `page->pobjects` 在哪里写？入链后是否随 `inuse` 更新？

**显式写入只有 2498。入链后不会随 `inuse` 的变化重新计算。** `put_cpu_partial()` 每次尝试入链时从 0 起算（2472），有旧链头时取其 `pobjects`（2476），若排空旧链则重新置 0（2488）。2495 加上当前页当时的 `page->objects - page->inuse`，2498 写入新页。2501 至 2502 的比较交换失败会重算后重试。入链成功后，即使 3122、3151 更新了这页的 `inuse`，原先记录的 `pobjects` 仍保留。`include/linux/mm_types.h:131` 至 `132` 把 64 位分支的该字段注明为近似计数。

### 13. `put_cpu_partial()` 将新页挂到链头还是链尾？

**挂到链头。** 2473 读出原链头 `oldpage`。2476、2478 用旧链头记录的数量做严格的大于比较，此时还没有加上新页的空闲对象。2499 执行 `page->next = oldpage`，2501 至 2502 的比较交换成功后，CPU 的 `partial` 链头即为 `page`。若这轮已在 2485 排空旧链，2487 先把 `oldpage` 置空，新页成为唯一节点。

本地上游 `v4.14.116` 的 `mm/slub.c:2239` 至 `2268`、`2822` 有相同的 CPU partial 计数、头插及取节点条件。衍生树在 `mm/slub.c:3116` 至 `3119` 增加了 `CONFIG_HW_SLUB_SANITIZE` 的回读检查，可在到达 3123 前返回。

## D. `mm_cachep` 的创建与合并

### 14. 启动时谁先执行？创建 `mm_struct` 之前有哪些缓存？

**先进入 `kmem_cache_init()`，在它内部执行并返回 `create_kmalloc_caches(0)`，之后才到 `kernel/fork.c:2465`。** `start_kernel()` 在 `init/main.c:662` 调用 `mm_init()`。后者在 535 调用 `kmem_cache_init()`，SLUB 实现在 `mm/slub.c:4629` 调用 `create_kmalloc_caches(0)`。随后才有 `init/main.c:780` 的 `fork_init()` 和 781 的 `proc_caches_init()`。`mm_cachep` 在后一个函数内赋值。

题面 D 的第一段引文有两处需要订正。包内 `kernel/fork.c:2465` 至 `2468` 传入的对齐参数是 `ARCH_MIN_MMSTRUCT_ALIGN`，标志是 `SLAB_HWCACHE_ALIGN | SLAB_PANIC | SLAB_ACCOUNT`。arm64 在此使用 2428 至 2430 的后备定义 0，实际对齐由 `mm/slab_common.c:353` 至 `373` 计算。上游 `kernel/fork.c:2241` 至 `2244` 的实参相同。

| 到 2465 之前可由源码确认的名称 | 依据与是否单独登记 |
|---|---|
| `kmem_cache`、`kmem_cache_node` | 两个引导根缓存。在 `mm/slub.c:4605`、`4613` 命名，按 4618、4625 的顺序在 4590 登记。`kmem_cache_node` 先初始化，`kmem_cache` 先登记。 |
| `kmalloc-*`、`kmalloc-rcl-*`、`dma-kmalloc-*` | 三组各有 `64`、`128`、`192`、`256`、`512`、`1k`、`2k`、`4k`、`8k` 九个后缀。例如 `kmalloc-rcl-192`、`dma-kmalloc-1k`。arm64 的最小档为 64，SLUB 上限指数为 `PAGE_SHIFT + 1`，此配置的页移位为 12，并启用 DMA 区。各项由专门的创建函数登记。见 `arch/arm64/include/asm/cache.h:39`、`40`、`58`，`arch/arm64/configs/merge_kirin980_defconfig:9`、`25`，`include/linux/slab.h:191` 至 `194`、`244`，`mm/slab_common.c:927` 至 `929`、`1005` 至 `1011`、`1072` 至 `1080`、`1106` 至 `1143`。 |
| `radix_tree_node`、`anon_vma`、`sighand_cache` | 这三个创建请求各带构造函数，因而各自登记根缓存。创建见 `lib/radix-tree.c:2338` 至 `2341`、`mm/rmap.c:442` 至 `444`、`kernel/fork.c:2442` 至 `2445`。排除合并见 `mm/slab_common.c:306` 至 `307`。 |
| `task_group`、`pool_workqueue`、`ftrace_event_field`、`trace_event_file`、`pid`、`anon_vma_chain`、`cred_jar`、`task_struct`、`signal_cache`、`files_cache`、`fs_cache` | 此前各子系统提出的创建名称。见 `kernel/sched/core.c:7085`、`kernel/workqueue.c:5705`、`kernel/trace/trace_events.c:3098` 至 `3099`、`kernel/pid.c:598`、`mm/rmap.c:445`、`kernel/cred.c:856`、`kernel/fork.c:503`、`2446`、`2450`、`2454`。其中成功成为别名的请求在 `mm/slab_common.c:474` 至 `476` 返回，只有新建缓存才走 484 和 405 的登记。 |

**单凭 defconfig 不能列出某一次启动的完整根链表。** 配置 283 给出默认合并策略，782 至 785 允许采用引导加载器的命令行。`init/main.c:642` 至 `646` 在 SLUB 初始化前处理参数，例如 `mm/slab_common.c:52` 至 `64` 的禁止合并选项会改变哪些创建请求单独登记。`vm_area_struct` 则明确在 2469 才请求创建。对照上游 `mm/slab_common.c:1079` 至 `1108`，衍生树增加了 `kmalloc-rcl-*` 一组，并用带单位的函数生成 DMA 缓存名，上游 DMA 名直接使用十进制字节数。

### 15. 根缓存从哪端插入？反向遍历先看哪个？

**用 `list_add()` 头插，反向遍历先看仍在链上的、登记最早的根缓存。** 本配置启用 `CONFIG_MEMCG` 与 SLUB，走 `mm/slab_common.c:235` 至 `236`。头插把新节点放在表头与原首节点之间（`include/linux/list.h:77` 至 `79`）。`mm/slab_common.c:321` 的宏从 `head->prev` 开始再逐项向前（`include/linux/list.h:428` 至 `429`、`515` 至 `518`）。本题启动阶段先看到第 14 题中的 `kmem_cache`；每项仍须通过合并条件。上游 `mm/slab_common.c:236`、`312` 采用同一顺序。

### 16. 能否从这份配置指名第一个合格项？

**不能保证存在合格项。** `mm/slab_common.c:303` 至 `304` 在禁止合并时直接返回 `NULL`。允许合并时，309 至 315 对请求大小取整并检查有效标志，321 至 338 依次检查候选能否合并、步长能否容纳对象、三个标志位是否逐位相同、步长是否满足对齐，以及剩余字节是否小于指针大小。344 返回第一项通过者，346 在遍历完仍无匹配时返回 `NULL`。后一种情况下，`mm/slab_common.c:484` 至 `486` 使用申请名新建缓存，名字就是 `kernel/fork.c:2465` 的 `mm_struct`。

**可以排除第 14 题的三组 `kmalloc` 缓存。** 本配置的 `SLAB_ACCOUNT` 是有效位（`arch/arm64/configs/merge_kirin980_defconfig:170`，`include/linux/slab.h:98` 至 `101`），`mm_struct` 在 `kernel/fork.c:2467` 请求该位。三组缓存来自 `mm/slub.c:4629` 的 `create_kmalloc_caches(0)`，普通组保留原标志，回收组增加 `SLAB_RECLAIM_ACCOUNT`，DMA 组增加 `SLAB_CACHE_DMA`（`mm/slab_common.c:1088` 至 `1098`、1141 至 1142）。三组都因 46 至 47、328 至 329 的掩码比较出局，大小恰好相同也一样。

题面没有给出启动时实际生效的合并、调试参数，也没有给出 arm64 的缓存写回粒度。前者影响是否进入遍历和哪些候选可用（`mm/slab_common.c:52` 至 `64`，`mm/slub.c:1495` 至 `1508`）。后者参与 `SLAB_HWCACHE_ALIGN` 的计算（`mm/slab_common.c:363` 至 `373`），本架构从寄存器取 `CWG`，仅在其为零时采用 `L1_CACHE_BYTES`（`arch/arm64/include/asm/cache.h:88` 至 `99`）。即使已知 `sizeof(struct mm_struct)`，登记顺序加 defconfig 也不足以指名一个必然被选中的旧缓存。上游 `mm/slab_common.c:312` 至 `337` 的选择顺序相同。衍生树在 290 至 293、317 至 320 对候选及请求分别增加了 `SLAB_HISI_NOTRACE` 检查，本配置在 715 启用 `CONFIG_HISI_PAGE_TRACE`。

### 17. 合并成功是否沿用五个字段？各值如何确定？

**是。执行这一语义的是返回原缓存指针的那一行。** `mm/slub.c:4653` 找到 `s`，4655 增加引用计数，4661 至 4667 调整根缓存及 memcg 子缓存的 `object_size`、`inuse`。别名登记成功后，4676 返回同一个 `s`。`mm/slab_common.c:474` 至 `476`、510 将它传回 `kernel/fork.c:2465`，所以 `mm_cachep` 读到的五个值就是该缓存已有的值。若别名登记失败，`mm/slub.c:4670` 至 `4672` 撤回这次引用并置 `s = NULL`。上游 `mm/slub.c:4229` 至 `4252` 的处理相同。

| 字段 | 从源码能确定的创建时取值 | 衍生树依据 |
|---|---|---|
| `s->size` | 对象步长。合并成功时它恰等于请求经两次对齐后的 `size`。两者都是最终 `align` 的整倍数，`align` 至少为指针大小，而允许的非负差严格小于指针大小，所以差只能为 0。新建时则由 `calculate_sizes()` 算入适用的元数据后再对齐。 | `mm/slab_common.c:309` 至 `311`、325、334、337、373，`mm/slub.c:3811`、3819、3909 至 3910。申请所用类型声明在 `include/linux/mm_types.h:371` 至 `571`。 |
| `s->oo` | `oo_make(order, s->size, s->reserved)`，记录首选页阶和该阶的对象数。创建时由 `calculate_order()` 选阶，其默认最小对象数用 `nr_cpu_ids` 计算。 | `mm/slub.c:3599` 至 `3614`、3911 至 3914、3932、3956。 |
| `s->min` | `oo_make(get_order(s->size), s->size, s->reserved)`，记录能容纳一个对象的最小页阶及该阶的对象数。成功合并的候选排除了 `SLAB_TYPESAFE_BY_RCU`，创建时 `reserved` 为 0。 | `mm/slub.c:3933`、3943、3953 至 3954，`mm/slab_common.c:42` 至 `44`、275。两个阶数字段的 `x` 都等于 `(order << 16) + ((PAGE_SIZE << order) - reserved) / size`，见 `mm/slub.c:212`、432 至 445。 |
| `s->cpu_partial` | CPU partial 对此缓存不可用时为 0。可用时，步长从大到小按 `>= PAGE_SIZE`、`>= 1024`、`>= 256`、其余四档，依次取 2、6、13、30 个对象。 | `mm/slub.c:133` 至 `139`、158 至 165、3791 至 3801、3984。 |
| `s->min_partial` | 将整数表达式 `ilog2(s->size) / 2` 限制在闭区间 `[5, 10]`，单位是 slab 页组数。 | `mm/slub.c:185`、192、3762 至 3768、3982。 |

**题设不足以给出一次启动的五个唯一数值。** 例如，`arch/arm64/configs/merge_kirin980_defconfig:617` 确定了 4 KiB 页，626 的 `CONFIG_NR_CPUS=8` 给出编译上限。选阶使用的是 `mm/slub.c:3601` 的 `nr_cpu_ids`，而 4098 至 4124 还允许引导参数改变选阶输入。把结构体各字段大小相加，即使计入了 ABI 填充，也只解决了申请大小这一项。

## E. `rt_mutex_dequeue()` 的调用

### 18. 全部直接调用点有哪些？

**共三处，都在 `kernel/locking/rtmutex.c`。** 对压缩包内核源码按完整标识符检索，另一次命中是第 312 行的函数定义。三个调用的实参写法均为 `rt_mutex_dequeue(lock, waiter)`。

| 调用者 | 衍生树行号 | 上游 `v4.14.116` 同文件行号 |
|---|---:|---:|
| `rt_mutex_adjust_prio_chain()` | 681 | 664 |
| `try_to_take_rt_mutex()` | 875 | 855 |
| `remove_waiter()` | 1110 | 1078 |

### 19. 三个调用点的 `lock` 实参从哪里取得？

三处都传入名为 `lock` 的变量。第一处在函数内给局部变量赋值，后两处在调用者传参时取得值。下表行号均指 `kernel/locking/rtmutex.c`。

| 调用行 | `lock` 的来源 | 上游 `v4.14.116` 对应行 |
|---|---|---|
| 681 | `rt_mutex_adjust_prio_chain()` 在 475 声明局部变量 `lock`，596 执行 `lock = waiter->lock`。554 至 555 还要求本轮的 `next_lock` 与 `waiter->lock` 相等。 | 458 声明，579 赋值，664 调用。 |
| 875 | `try_to_take_rt_mutex()` 的第一个形参就是 `lock`，声明在 828。函数体内没有给该指针重新赋值。 | 808 声明，855 调用。 |
| 1110 | `remove_waiter()` 的第一个形参也是 `lock`，声明在 1100。1104 初始化的是另一个局部变量 `owner`。 | 1068 声明，1078 调用。 |

### 20. 三处出队之前都读过队首吗？分别受什么判定约束？

**是。** 按本次调用或本轮循环中实际走到出队的路径，`kernel/locking/rtmutex.c` 有以下三种情况。

| 出队行 | 同一路径上先执行的 `rt_mutex_top_waiter(lock)` | 与等待者、所有者判定的关系 |
|---|---:|---|
| 681 | 678 | 本轮要重新排队。617 至 621 已排除锁链回环，678 处没有要求 `rt_mutex_has_waiters(lock)` 或所有者非空的条件。661 属于 630 的 `!requeue` 分支，该分支在 668 至 670 离开本轮。 |
| 875 | 868 | 855 至 856 在有所有者时提前返回，故到 868 时所有者为空。868 位于 863 的 `if (waiter)` 内，比较结果相等才继续到 875。这一分支没有另调 `rt_mutex_has_waiters(lock)`。 |
| 1110 | 1103 | 1103 在函数入口初始化 `is_top_waiter` 时取队首。1104 才读所有者，1118 才判断 `!owner || !is_top_waiter`，1125 才判断树中是否还有等待者。 |

上游 `v4.14.116` 的三个“读队首、出队”行号依次为 661、664，848、855，以及 1071、1078，分支关系相同。

### 21. `RB_EMPTY_NODE()` 如何展开？为真时会跳过擦除吗？

**是。** 两份源码的 `include/linux/rbtree.h:71` 至 `72` 都将 `RB_EMPTY_NODE(node)` 展开为 `((node)->__rb_parent_color == (unsigned long)(node))`。代入本题实参，比较的就是 `waiter->tree_entry.__rb_parent_color == (unsigned long)&waiter->tree_entry`。73 至 74 定义的 `RB_CLEAR_NODE` 把节点自身地址写入同一字段，供这个判断识别已清除的节点。

在 `kernel/locking/rtmutex.c:314` 至 `318`，条件为真就在 315 返回。条件为假才在 317 调用 `rb_erase_cached()`，随后在 318 执行 `RB_CLEAR_NODE()`。上游同函数对应 297 至 301。

## F. 等待树的队首与红黑树后继

### 22. `rt_mutex_top_waiter()` 的全部直接调用点有哪些？

**衍生树源码里共 17 处，全部在 `kernel/locking/rtmutex.c`。** 按调用表达式计数，包含条件编译的两个分支。核对了压缩包内的内核源码。另两个同名位置 `kernel/locking/rtmutex_common.h:63`、94 是按 `CONFIG_RT_MUTEXES` 二选一的函数定义。

| 调用者 | 衍生树调用行 | 上游 `v4.14.116` 同文件调用行 |
|---|---|---|
| `rt_mutex_adjust_prio_chain()` | 661、678、724、725、736、759、784 | 644、661、704、705、716、739、764 |
| `try_to_take_rt_mutex()` | 868、894、901、935 | 848、873、906，条件编译差异见下文 |
| `task_blocks_on_rt_mutex()` | 993、1004 | 961、972 |
| `mark_wakeup_next_waiter()` | 1057 | 1025 |
| `remove_waiter()` | 1103、1126 | 1071、1094 |
| `rt_mutex_next_owner()` | 1870 | 1829 |

衍生树在 892 至 903 加入 `CONFIG_HW_FUTEX_PI` 分支。启用时在 894 取队首，用于 895 至 897 的优先级比较。关闭时在 901 取队首，对应上游的 873。`arch/arm64/configs/merge_kirin980_defconfig:254`、375 分别启用 `CONFIG_HW_FUTEX_PI` 和 `CONFIG_RT_MUTEXES`，因此题中配置选中 894，17 个源码位置中保留 16 个。

### 23. 哪些调用有非空判定？哪里还要依赖调用方的队列状态？

**就调用前的源码条件而言，是。** `remove_waiter()` 在 1103 读取队首，其直接调用方并非都先确认树非空。这里不能一概断言 `rb_leftmost != NULL`。其余位置有的检查树根，有的已经在持锁期间插入了等待者，有的依赖接口约定的“等待者已入队”。

对正常维护并按约定加锁访问的等待树，队首随树一起更新。`kernel/locking/rtmutex.c:1717` 用 `RB_ROOT_CACHED` 初始化，两指针的初值见 `include/linux/rbtree.h:65`。向空树插入第一个等待者时，`kernel/locking/rtmutex.c:291` 至 308 保持 `leftmost = true`，`lib/rbtree.c:103` 至 104 把该节点记为队首。删除队首时，`include/linux/rbtree_augmented.h:172` 至 173 把队首更新为后继。下表行号均指衍生树的 `kernel/locking/rtmutex.c`。

| 调用行 | 是否经过 `rt_mutex_has_waiters(lock)` 非空判定 | 队首状态的依据 |
|---|---|---|
| 661、678 | 否 | 519 至 535 在 `task->pi_lock` 下取得仍在阻塞的等待者，554 核对其锁，596 至 605 取得同一把锁的 `wait_lock`。994 至 996 先入队再登记 `pi_blocked_on`。661 所在分支在 641 排除无所有者的情况，678 在本轮第一次出队之前。两处的非空依据都是已排队的等待者。 |
| 724、725 | 否 | 705 已重新入队。718 进入无所有者分支，724 比较队首，发生变化才在 725 再取一次，726 才释放 `wait_lock`。无所有者时仍可有等待者。 |
| 736、759、784 | 否 | 同样在 705 入队后。736 比较新队首，759 所在分支在 758 调整所有者任务的 PI 等待树，784 读取的仍是锁的等待树。对该锁的 `wait_lock` 持有到 788。 |
| 868 | 否 | 855 至 863 要求所有者为空且传入的 `waiter` 非空。825 至 826、859 至 861 说明，此形参非空时，调用方应已将其放进这把锁的等待树。非空结论依赖这个入队约定。 |
| 894、901 | 是，886 | 两个条件编译分支都在同一个非空判断内。 |
| 935 | 是，934 | 在此前可能出队的情况下，这里重新检查剩余队列。 |
| 993 | 是，992 | 取本次入队之前已有的队首。 |
| 1004 | 否 | 968 要求持有 `wait_lock`，994 已入队，1000 至 1001 在无所有者时返回。走到 1004 时树里已有本次插入的等待者。 |
| 1057 | 调用方已检查 | 1417 至 1423 的循环只在树非空时落到 1431。另一调用方在 1657 至 1659 遇空树就返回，1668 才调用。两条路径都在持有 `wait_lock` 时取队首。 |
| 1103 | 取决于调用方 | 1307 至 1308 显式检查树非空。另两处调用前分别判断操作返回值和锁的所有者（1846、1952）。这些条件本身不能确定队列中有几个等待者。1103 在函数入口就取队首，1110 的出队检查发生在它之后。 |
| 1126 | 是，1125 | 移除原等待者后才检查树，只有还有等待者才取新的队首。 |
| 1870 | 是，1867 至 1868 | 空树直接返回 `NULL`，只有非空分支会走到 1870。1860 至 1861 要求调用方串行化对锁的访问。 |

上游 `v4.14.116` 在 1071 同样在 `remove_waiter()` 入口取队首。第 22 题所列的衍生树新增调用 894 沿用 886 的非空判定。

### 24. 判空读哪个字段？题设中的 `rb_entry()` 值是多少？

**判空读 `lock->waiters.rb_root.rb_node`。** 题中配置启用 `CONFIG_RT_MUTEXES`。`kernel/locking/rtmutex_common.h:59` 返回 `!RB_EMPTY_ROOT(&lock->waiters.rb_root)`，而 `include/linux/rbtree.h:68` 用 `READ_ONCE((root)->rb_node) == NULL` 判空。题设令 `rb_node == NULL`，所以 `rt_mutex_has_waiters(lock)` 返回 0，由它保护的取队首分支会跳过。

**若单独求 67 至 68 行的 `rb_entry()`，结果与 `lock->waiters.rb_leftmost` 是同一地址。** 设题中非空的 `rb_leftmost` 值为 `p`。`include/linux/rbtree.h:66` 展开为 `container_of`，`include/linux/kernel.h:936` 至 941 从传入地址减去成员偏移。`kernel/locking/rtmutex_common.h:27` 至 28 声明 `tree_entry` 是结构体的首成员，偏移为 0，故结果为 `(struct rt_mutex_waiter *)p`。题设没有给出 `p` 的数值。完整函数随后在 69 检查 `w->lock != lock`，仅凭两个树指针的值无法确定该检查的结果。

上游 `v4.14.116` 在同一头文件的 49 读取树根、57 至 58 用缓存的队首求 `rb_entry()`，`tree_entry` 同样是 28 的首成员。

### 25. 什么时候更新 `*leftmost`？`rb_next()` 会读哪些字段？

**只有 `leftmost != NULL` 且 `node == *leftmost` 时才更新。** `include/linux/rbtree_augmented.h:164` 将 `leftmost` 声明为指向缓存槽的二级指针，172 至 173 检查该槽是否存在、槽中是否正好存着待删节点。`rb_erase_cached()` 在 `lib/rbtree.c:477` 至 478 传入 `&root->rb_leftmost`，所以删除当前最左节点时，缓存改为它的中序后继。若它是唯一节点，后继为 `NULL`。普通的 `rb_erase()` 在 459 至 460 为缓存槽传入 `NULL`，会跳过更新。

| `rb_next(node)` 的步骤 | 实际读取的字段 | 依据 |
|---|---|---|
| 先检查节点的空标记 | 读原节点的 `__rb_parent_color`。若等于节点自身地址，立即返回 `NULL`。 | `lib/rbtree.c:532` 至 533，`include/linux/rbtree.h:71` 至 72。 |
| 原节点有右子树 | 读原节点的 `rb_right`，转到右孩子，再沿所到节点的 `rb_left` 向下找最左者。 | `lib/rbtree.c:539` 至 543。 |
| 原节点没有右子树 | 用当前节点的 `__rb_parent_color` 取父指针。父节点存在时读父节点的 `rb_right`，若当前节点是它的右孩子就继续向上。最后返回遇到的第一个以当前节点为左孩子的父节点，或 `NULL`。 | `lib/rbtree.c:553` 至 556，`include/linux/rbtree.h:62` 用 `& ~3` 去掉父指针的低两位。 |

`rb_next()` 中的 `rb_left` 读取发生在转到右子树之后。外层 `__rb_erase_augmented()` 已在 167 至 168 分别读了原节点的 `rb_right` 和 `rb_left`。本题涉及的 `lib/rbtree.c`、`include/linux/rbtree.h`、`include/linux/rbtree_augmented.h` 与本地上游 `v4.14.116` 对照文件逐字节相同。
