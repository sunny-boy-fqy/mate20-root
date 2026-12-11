# b.md 五个问题的源码核对

依据本地 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz`。包内内核版本为 **4.14.116**，构建说明指定 ARM64 的 `merge_kirin980_defconfig`。下文行号均相对于压缩包内的 `Code_Opensource/kernel/`。出处见 `Makefile:8-12`、`README_Kernel.txt:18`。

该 defconfig 开启了 `CONFIG_RT_MUTEXES`、`CONFIG_BUG`、`CONFIG_HW_FUTEX_PI`、`CONFIG_HW_QOS_THREAD`、`CONFIG_HUAWEI_SCHED_VIP`、`CONFIG_CPUSETS`、`CONFIG_SLUB`、`CONFIG_MEMCG` 和 `CONFIG_SLAB_MERGE_DEFAULT`。它也开启了 `CONFIG_TRACEPOINTS`、`CONFIG_EVENT_TRACING` 和 `CONFIG_FTRACE` 基础设施，关闭了 `CONFIG_KPROBES` 和 `CONFIG_FUNCTION_TRACER`。结论适用于这份源码和配置，具体出厂映像、运行时开关和内联布局需要各自对应的证据。配置见 `arch/arm64/configs/merge_kirin980_defconfig` 第 119、170、188、249、254、281、283、288、291–292、375、476、6623、6629–6630 行。

## RQ1　空树与 `rt_mutex_top_waiter()` 的断言

**本地实现直接取 `rb_leftmost`，没有在函数内判空。** 包内可以确认这个版本的行为。要进一步断言“移除了上游判空”，需要对应的上游基线或变更记录，单个版本不能证明这个历史判断。函数正文见 `kernel/locking/rtmutex_common.h:62-72`。

```c
w = rb_entry(lock->waiters.rb_leftmost,
             struct rt_mutex_waiter, tree_entry);
BUG_ON(w->lock != lock);
```

`tree_entry` 是 `struct rt_mutex_waiter` 的首成员。`rb_entry()` 展开为 `container_of()`，按成员地址减去成员偏移。首成员偏移为零，所以在内核这个宏的地址计算中，空的 `rb_leftmost` 给出数值为零的基址。紧接着求值 `w->lock`，按成员寻址就是从该基址读取 `offsetof(struct rt_mutex_waiter, lock)` 处的字段。空指针成员访问在 C 中没有定义，不能据此断定会得到某个比较结果或执行到触发 BUG 的指令。定义见 `kernel/locking/rtmutex_common.h:27-32`、`include/linux/rbtree.h:66`、`include/linux/kernel.h:936-941`。

对一个有效的 `lock`，**足以安全通过这一条断言的条件**是缓存的最左节点属于一个仍然存活、可读的 waiter，并且该 waiter 的 `lock` 字段等于传入的 `lock`。单凭节点指针非空并不足够。调用者有时先用 `rt_mutex_has_waiters()` 检查 `waiters.rb_root` 是否非空，根与缓存的最左节点应在 `wait_lock` 保护下保持一致。链调整中多处调用共享同一函数语义。生成了几份内联代码、位于哪里，需要该次构建的调试信息（DWARF）才能核对。见 `kernel/locking/rtmutex_common.h:55-72`、`include/linux/rtmutex.h:23-33`、`kernel/locking/rtmutex.c:661-665`、`kernel/locking/rtmutex.c:678-681`、`kernel/locking/rtmutex.c:991-996`。

## RQ2　waiter 的比较规则与字段来源

**链首比较的是已登记的 waiter 与任务当前值组成的临时 waiter。重新入树比较的是刷新后的 waiter 与树中已有的 waiter。** 两处分别调用 `rt_mutex_waiter_equal()` 和 `rt_mutex_waiter_less()`。华为规则还要求运行时的 PI 支持位与启用位均有效、左右 waiter 均非空、双方的 `prio` 均不满足 `rt_prio()`。因此即使 `major_only` 屏蔽了华为比较式里的优先级比较，包装函数仍会先读取双方的 `prio` 来选择比较规则。见 `include/chipset_common/linux/hw_pi.h:39-51`、`include/chipset_common/linux/hw_pi.h:238-252`、`include/linux/sched/rt.h:9-14`、`kernel/locking/rtmutex.c:238-286`。

华为路径中，`can_all_pi(left, right)` 的完整返回条件为

```c
return (left && right && !left->major_only && !right->major_only);
```

- `waiter_equal()` 要求双方有效，`qos` 和 `vip_prio` 分别相等。如果 `can_all_pi()` 为真，还要求 `prio` 相等。`major_only` 参与这个开关，两个 waiter 的 `major_only` 本身可以不同。`deadline` 不参与华为这条比较。见 `include/chipset_common/linux/hw_pi.h:153-159`。
- `waiter_less()` 对两个有效 waiter 取三个条件的逻辑或。左侧 `qos` 更高、左侧 `vip_prio` 更高、或 `can_all_pi()` 为真且左侧 `prio` 数值更小，任一项成立即返回 1。它没有要求先比较的字段相等才看下一项。见 `include/chipset_common/linux/hw_pi.h:145-151`。
- 对有效 waiter，如果运行时开关关闭，或者任一 `prio` 落入实时优先级范围（含 deadline），使用通用规则。相等比较先比 `prio`，若相等且为 deadline 优先级，再比 `deadline` 是否相等。排序先判断左侧 `prio` 数值是否更小，未命中且左侧为 deadline 优先级时调用 `dl_time_before()`。见 `kernel/locking/rtmutex.c:238-286`、`include/linux/sched/deadline.h:15-20`。

`MIN_PREEMPT_QOS = VALUE_QOS_CRITICAL = 3`。枚举从 `VALUE_QOS_LOW = 0` 依次到 `VALUE_QOS_NORMAL`、`VALUE_QOS_HIGH`、`VALUE_QOS_CRITICAL`。`get_preempt_qos()` 取 `get_task_qos(p)` 的返回值，低于 3 归零，大于或等于 3 则保留原值。`get_task_qos()` 会综合任务设置和事务继承的 QoS，它返回的无效值也会被归零。`MIN_PREEMPT_VIP_PRIO = 10U`，`get_preempt_vip_prio()` 对 `p->vip_prio` 应用同样的阈值规则。见 `include/linux/sched.h:247-252`、`include/chipset_common/linux/hw_pi.h:30-36`、`include/chipset_common/linux/hw_pi.h:94-121`、`kernel/hwqos/hwqos_common.c:219-239`。

| 阶段 | 左右操作数及字段来源 | 包内源码 |
| --- | --- | --- |
| 首次登记 | 初始化将 `major_only` 置零。阻塞入队时从任务复制 `prio` 和 `dl.deadline`，以 `set_policy=true` 填入经阈值处理的 `qos` 和 `vip_prio`。此时根据任务所属 cpuset 写 `major_only`，非根 cpuset 为 1，根 cpuset 为 0。 | `kernel/locking/rtmutex.c:1181-1190`、`kernel/locking/rtmutex.c:982-996`、`include/chipset_common/linux/hw_pi.h:124-143` |
| 链首相等性 | `rt_mutex_adjust_prio_chain()` 在 `pi_lock` 下取 `task->pi_blocked_on` 为左侧，读取 waiter 已保存的字段。右侧的 `task_to_waiter()` 用当前任务的归一化 QoS/VIP、`task->prio` 和 `task->dl.deadline` 构造临时对象，未列出的 `major_only` 按 C 初始化规则为 0。相等且未开启死锁检测时退出，开启检测时将 `requeue` 置为 false，后续仍可沿链检测。 | `kernel/locking/rtmutex.c:519-535`、`kernel/locking/rtmutex.c:579-591`、`include/chipset_common/linux/hw_pi.h:132-136` |
| 出树、刷新、入树 | 出树按内嵌节点删除。随后将 `prio`、`deadline` 替换为当前任务值。`rt_mutex_waiter_fill_additional_infos()` 以 `set_policy=false` 刷新 `qos`、`vip_prio`，此调用不写 `major_only`。重新插入时用这组字段与树中已有 waiter 比排序。 | `kernel/locking/rtmutex.c:289-318`、`kernel/locking/rtmutex.c:678-705`、`include/chipset_common/linux/hw_pi.h:124-143` |

对应的刷新顺序如下。见 `kernel/locking/rtmutex.c:699-705`。

```c
waiter->prio = task->prio;
waiter->deadline = task->dl.deadline;
#ifdef CONFIG_HW_FUTEX_PI
rt_mutex_waiter_fill_additional_infos(waiter, task, false);
#endif

rt_mutex_enqueue(lock, waiter);
```

锁的 `waiters` 保存等待这把锁的任务，`wait_lock` 保护这棵树。链调整还可能在持锁者（`owner`）的 `pi_lock` 下更新其 `pi_waiters`。调度器用 `pi_top_task` 缓存提供最高继承优先级的任务，链遍历用 `pi_blocked_on` 找到任务自身正在等待的 waiter。见 `include/linux/rtmutex.h:23-33`、`include/linux/sched.h:1294-1304`、`kernel/locking/rtmutex.c:354-363`、`kernel/locking/rtmutex.c:730-762`、`kernel/sched/core.c:4725-4734`。

## RQ3　红黑树删除时更新哪些字段

`__rb_erase_augmented()` 先令 `child = node->rb_right`、`tmp = node->rb_left`。`!tmp` 表示没有左子树。`pc` 取被删节点的 `__rb_parent_color`，其中编码了父节点和颜色。`__rb_change_child()` 有父节点时检查 `parent->rb_left == old`，成立则更新左链接，否则更新右链接。在一棵有效树里，后者对应原右孩子。没有父节点时更新 `root->rb_node`。字段声明决定各次写入的位置，写入值取自树中接替旧节点的孩子，允许为空。这些赋值没有独立的任意 8 字节数据参数。见 `include/linux/rbtree.h:36-45`、`include/linux/rbtree_augmented.h:113-144`、`include/linux/rbtree_augmented.h:167-191`。

没有左子树的分支在重接父链接或根链接后执行

```c
if (child) {
        child->__rb_parent_color = pc;
        rebalance = NULL;
} else
        rebalance = __rb_is_black(pc) ? parent : NULL;
```

- **只有右孩子。** 在这个分支内，`child != NULL` 就会执行字段赋值，要求孩子是有效、可写的节点。它继承被删节点的父节点和颜色，本次删除无需再做颜色重平衡。见 `include/linux/rbtree_augmented.h:175-191`。
- **没有孩子。** 在 `!tmp && !child` 下没有孩子可供写入，也无需修正孩子的父指针，但父节点相应的链接或根链接仍会被清为 `NULL`。若删除的是有父节点的黑叶，随后需要重平衡。若被删节点还是缓存的最左节点，函数在改树前就已用 `rb_next(node)` 更新 `rb_leftmost`。见 `include/linux/rbtree_augmented.h:167-191`、`lib/rbtree.c:474-481`。
- **只有左孩子或有两个孩子。** 单凭 `child == NULL` 不能推出“没有孩子写入”。左孩子存在时，源码先更新该左孩子的父节点和颜色，再重接链接。有两个孩子时使用中序后继接替被删节点，并修正相关链接和颜色。见 `include/linux/rbtree_augmented.h:192-267`。

其他分支确有不同的写入语义。写 `NULL` 到链接、把编码好的父节点和颜色复制到元数据字段，这两种赋值本身都不解引用所写入的值。接收写入的节点或根必须有效，整个删除和旋转过程也会访问所涉及的节点。`__rb_erase_color()` 是重平衡实现的非内联入口。这里 rt-mutex 使用的 `rb_erase_cached()` 只在返回的 `rebalance` 非空时直接调用同一内部实现 `____rb_erase_color()`，其增强回调为空操作。见 `kernel/locking/rtmutex.c:312-318`、`lib/rbtree.c:243-267`、`lib/rbtree.c:425-448`、`lib/rbtree.c:474-481`。

## RQ4　SLUB 归还的阶数、buddy 合并和同阶再分配

**归还参数取该 slab 页的实际阶数。** `discard_slab()` 调用 `free_slab()`。普通缓存直接进入 `__free_slab()`，带 `SLAB_TYPESAFE_BY_RCU` 的缓存通过 RCU 回调延后处理。`__free_slab()` 执行 `int order = compound_order(page);`，最终调用 `__free_pages(page, order);`。题中的 `s->oo` 编码缓存的首选阶数和每个 slab 的对象数。创建 slab 时首选分配失败还会尝试 `s->min`，所以同一缓存也可能归还不同阶数的页。见 `mm/slub.c:1652-1658`、`mm/slub.c:1778-1818`、`mm/slub.c:1880-1909`、`mm/slub.c:1915-1951`。

1. **合并决定最终阶数。** `__free_pages()` 在页引用计数减至零后按阶分流。0 阶走单页释放路径，可先进入每 CPU 页缓存。高阶经 `__free_pages_ok()`，检查通过后在 zone 锁下进入 `__free_one_page()`。普通 buddy 路径中，有效、同 zone、同阶的空闲伙伴满足合并条件时，已有伙伴从该阶链表摘除，两块以较低页框号为基址合成更高一阶，再尝试继续合并。新归还的块到合并结束才进入最终阶数的链表。见 `mm/page_alloc.c:816-841`、`mm/page_alloc.c:944-1002`、`mm/page_alloc.c:1294-1306`、`mm/page_alloc.c:1384-1397`、`mm/page_alloc.c:4672-4690`。
2. **头插或尾插取决于合并结束后的检查。** 两种合并结果都到达 `done_merging`。默认用 `list_add()` 放到最终阶数、对应迁移类型链表的头部。如果阶数允许向上查看、页框有效，并且高一阶的伙伴也空闲，则用 `list_add_tail()` 放到尾部，以增加后续合并机会。故一次合并成功或失败，本身不能决定插入哪一端。见 `mm/page_alloc.c:1001-1028`。
3. **拆分保留低半。** `__rmqueue_smallest()` 从请求阶数向上查找指定迁移类型的首个非空链表，取表头。取到较高阶时，`expand()` 每一级将高地址半块放回相应阶的空闲链表，低地址半块继续拆分，达到请求阶数后返回。能否取回刚释放的物理页，还取决于选中的 zone 和迁移类型、当时的空闲块及并发分配。更早一层，SLUB 可能保留空 slab，下一次对象分配也可能使用现有 slab。仅凭释放先后无法建立同一物理块的必然对应。见 `mm/page_alloc.c:1785-1810`、`mm/page_alloc.c:1961-1983`、`mm/slub.c:2656-2676`、`mm/slub.c:3156-3176`、`mm/slub.c:3191-3205`。
4. **缓存可以合并，实际匹配仍有条件。** `CONFIG_SLAB_MERGE_DEFAULT=y` 默认允许合并，启动参数可以关闭它。无构造函数满足一项前提。`SLAB_ACCOUNT` 属于 `SLAB_MERGE_SAME`，候选缓存的相应标志必须匹配。`SLAB_HWCACHE_ALIGN` 参与对齐计算，较小对象可采用小于缓存行的对齐，还须满足显式对齐和架构下限。匹配时检查候选根缓存是否允许合并、对象步长是否为所需对齐的倍数，以及步长能否容纳对齐后的请求且多余空间小于一个指针宽度。见 `include/linux/slab.h:98-102`、`mm/slab_common.c:42-64`、`mm/slab_common.c:273-346`、`mm/slab_common.c:353-374`。

成功匹配后，新名字成为现有缓存的别名。`__kmem_cache_alias()` 可调大 `object_size`、`inuse`，实际分配沿用该缓存的对象步长、对齐和首选阶数。推算时须知道实际匹配的缓存，判断某个 slab 的归还阶数还须考虑该次分配是否回退。仅凭新名字、结构体大小和题中的两个标志无法唯一推出这些数值。见 `mm/slub.c:3909-3935`、`mm/slub.c:4648-4676`。

## RQ5　tracepoint 能把生命周期归因到哪一步

**分配与释放可以在无歧义的记录中配对，`call_site` 和 `ptr` 没有为每一代对象提供唯一身份。** `allocate_mm()` 和 `free_mm()` 使用 `mm_cachep`。`kmem:kmem_cache_alloc` 记录调用位置、返回指针、请求大小、分配大小和 GFP 标志，失败也可能得到空指针记录。`kmem:kmem_cache_free` 的事件专属字段只有调用位置与指针。两端的 `call_site` 表示各自调用分配器的位置，通常不同，同一调用点也可处理许多实例。只有区间覆盖完整、相关事件无丢失且同一非空地址的各次使用可区分时，才能据此配对。地址复用、跨 CPU 交错或漏记都会造成歧义。见 `kernel/fork.c:844-845`、`include/trace/events/kmem.h:12-59`、`include/trace/events/kmem.h:118-149`、`mm/slub.c:3024-3032`。

**对象释放事件记在 `slab_free()` 之后。** 通过缓存检查后，源码顺序为

```c
slab_free(s, virt_to_head_page(x), x, NULL, 1, _RET_IP_);
trace_kmem_cache_free(_RET_IP_, x);
```

若这次调用同步把空的高阶 slab 交回页分配器，`free_pages_prepare()` 内的 `kmem:mm_page_free` 会先于该次 `kmem:kmem_cache_free` 发出。页事件带页框号和阶数，触发点在 buddy 入链之前。保留 slab 或延迟回收时，此次对象释放可以没有对应的即时页事件。对象已可复用而旧的 free 事件尚未发出，也允许另一 CPU 的新分配事件先出现。见 `mm/slub.c:3313-3320`、`mm/slub.c:1927-1951`、`mm/page_alloc.c:1138-1145`、`mm/page_alloc.c:1384-1397`、`include/trace/events/kmem.h:151-170`。

**最后一份引用由谁持有，现有事件不足以回答。** `mm_users` 统计地址空间使用者，全部使用者合计在 `mm_count` 中占一份。`mmgrab()` 增加结构体的 `mm_count`，`mmdrop()` 减少它，减至零才进入 `__mmdrop()` 并最终 `free_mm()`。初始化失败的清理路径也会调用 `free_mm()`。分配器事件只记录内存操作，执行释放的线程也可能代其他持有者完成清理。要在测试构建中回答逐实例的“谁持有、谁做了最后一次减引用”，辅助日志需关联同一生命期，覆盖引用获取、移交及直接或异步释放的调用点，并记录逻辑持有者与原子减引用是否归零。只记对象地址、线程名或一次计数快照仍有歧义。见 `include/linux/mm_types.h:405-422`、`include/linux/sched/mm.h:33-57`、`kernel/fork.c:960-968`、`kernel/fork.c:1015-1060`。

| 工作队列事件 | 对一次可明确关联的 work 能证明什么 |
| --- | --- |
| `workqueue:workqueue_queue_work` | 已到达选定工作队列的投递点，事件含 `work` 和回调函数。该点甚至早于实际插入链表，只看到它还不能确认 worker 已执行回调。 |
| `workqueue:workqueue_execute_start` | worker 已开始分派这次 work，记录的 `function` 可用于识别回调。该事件紧邻实际函数调用之前，单独出现不能证明回调已返回或对象已释放。 |
| `workqueue:workqueue_execute_end` | 与同一次执行的 start 配对时，可以确认回调已返回。end 只记录 `work`，地址复用或重新投递时还须区分具体那次执行。 |

事件字段及调用顺序见 `include/trace/events/workqueue.h:11-25`、`include/trace/events/workqueue.h:38-59`、`include/trace/events/workqueue.h:87-116`、`kernel/workqueue.c:1471-1495`、`kernel/workqueue.c:2154-2173`。

回调名还决定可以推断哪个计数。`mmdrop_async()` 先减 `mm_count`，仅当结果为零才投递 `mmdrop_async_fn`，其回调执行 `__mmdrop()`。`mmput_async()` 在 `mm_users` 减至零后投递 `mmput_async_fn`，回调执行 `__mmput()` 并放掉使用者合计的那份 `mm_count` 引用。若还有其他结构体引用，后一种回调正常返回时 `mm_struct` 仍可存活。见 `include/linux/sched/mm.h:46-57`、`kernel/fork.c:1031-1049`、`kernel/fork.c:1064-1079`。
