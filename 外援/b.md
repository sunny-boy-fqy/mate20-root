

# `rt_mutex_adjust_prio_chain()` 分支条件与 rbtree 写入副作用的源码语义分析

## 摘要

本文分析 Linux 4.14 衍生内核中 `rt_mutex_adjust_prio_chain()` 的分支判定、`CONFIG_HW_FUTEX_PI` 引入的 waiter 比较字段来源，以及 `__rb_erase_augmented()` 单子节点路径的写入副作用。同时讨论 SLUB 回收高阶 slab 页后同阶再分配的一般条件，以及仅 tracepoint 可用时引用计数生命周期的可观测性限制。

本文不讨论具体对象构造、目标地址推导或实验操作步骤；核心是提出可在源码层面核实的问题，并保留验证这些问题所需的函数、字段、配置宏和观测事件。具体结构偏移以目标构建的 DWARF 为准。

适用对象为某 4.14 衍生内核，配置含 `CONFIG_HW_FUTEX_PI`、`CONFIG_HW_QOS_THREAD`、`CONFIG_HUAWEI_SCHED_VIP`、`CONFIG_CPUSETS`。

---

## 1. 研究问题

### RQ1：`rt_mutex_top_waiter()` 的空树断言语义

需要确认：

1. 在该构建中，`rt_mutex_top_waiter()` 是否移除了上游的 `rb_leftmost` 判空；
2. 若 `tree_entry` 偏移为 0，`rb_leftmost == NULL` 时 `rb_entry(NULL, ..., tree_entry)` 是否得到 `NULL`，随后 `w->lock` 是否等价于对 `NULL + offsetof(lock)` 的解引用；
3. 该断言的充分条件是否为：`lock->waiters.rb_leftmost` 非空，且其指向对象的 `lock` 字段等于锁地址；
4. 该断言在 `rt_mutex_adjust_prio_chain()` 多个调用点被内联时，源码层面的条件是否一致；构建层面的内联布局应由具体调试信息确认，而不宜仅凭调用点数量推断。

关键源码：

```c
static inline struct rt_mutex_waiter *
rt_mutex_top_waiter(struct rt_mutex *lock)
{
    struct rt_mutex_waiter *w;

    w = rb_entry(lock->waiters.rb_leftmost,
                 struct rt_mutex_waiter, tree_entry);
    BUG_ON(w->lock != lock);

    return w;
}
```

**问题边界**：只分析断言条件与空树语义，不讨论如何构造满足条件的对象。

---

### RQ2：`CONFIG_HW_FUTEX_PI` 下 waiter 比较字段的来源与阶段划分

需要确认：

1. `waiter_equal()` / `waiter_less()` 在链首比较时使用哪些字段；
2. `task_to_waiter(task)` 临时构造的字段与 waiter 原有字段如何对应；
3. 在 dequeue 与 enqueue 之间，`waiter->prio`、`waiter->deadline` 以及 `rt_mutex_waiter_fill_additional_infos(..., set_policy=false)` 具体覆盖哪些字段；
4. `major_only` 是否在该覆盖调用中被写入，还是在覆盖后仍保留原值；
5. `can_all_pi(left, right)` 的完整定义，以及 `MIN_PREEMPT_QOS`、`MIN_PREEMPT_VIP_PRIO` 的取值，特别是 `get_preempt_qos()` / `get_preempt_vip_prio()` 是否会将低于阈值的值归一化；
6. 因此，链首相等性判定与覆盖后的树操作，分别由哪些字段来源决定；不能笼统地说某个字段“始终可控”或“始终来自任务”。

关键源码：

```c
static inline int waiter_less(struct rt_mutex_waiter *left,
        struct rt_mutex_waiter *right)
{
        return (likely(left) && likely(right) &&
            ((left->qos > right->qos) ||
             (left->vip_prio > right->vip_prio) ||
             (can_all_pi(left, right) && (left->prio < right->prio)))) ? 1 : 0;
}
```

```c
if (rt_mutex_waiter_equal(waiter, task_to_waiter(task))) {
        if (!detect_deadlock)
                goto out_unlock_pi;
        else
                requeue = false;
}
```

```c
waiter->prio     = task->prio;
waiter->deadline = task->dl.deadline;
#ifdef CONFIG_HW_FUTEX_PI
rt_mutex_waiter_fill_additional_infos(waiter, task, false);
#endif
rt_mutex_enqueue(lock, waiter);
```

涉及字段包括 `qos`、`vip_prio`、`major_only`、`prio`、`deadline`。**问题边界**：只分析字段来源与比较结果的决定因素，不给出让分支继续或停止的操作配方。

---

### RQ3：`__rb_erase_augmented()` 单子节点路径的写入落点、写入值与副作用

需要确认：

1. `__rb_change_child()` 的写入落点由 `parent` 是否存在、`parent->rb_left` 是否等于被删除节点，以及节点字段布局如何决定；
2. 该路径的写入值是否受红黑树节点指针关系约束，而不是任意 8 字节常量；
3. 当 `child != NULL` 时，`child->__rb_parent_color = pc` 是否无条件执行；该副作用是否要求 `child` 是一个可解引用的节点地址；
4. 当 `child == NULL` 时，是否既没有子节点写入，也没有父指针修正副作用；
5. 其他分支，例如 `tmp != NULL`、双子树删除、`__rb_erase_color()` 重平衡，是否存在不依赖被写入值可解引用的写入路径。

关键源码：

```c
if (!tmp) {
        pc = node->__rb_parent_color;
        parent = __rb_parent(pc);
        __rb_change_child(node, child, parent, root);
        if (child) {
                child->__rb_parent_color = pc;
                rebalance = NULL;
        } else
                rebalance = __rb_is_black(pc) ? parent : NULL;
        tmp = parent;
}
```

```c
if (parent) {
        if (parent->rb_left == old)
                WRITE_ONCE(parent->rb_left, new);
        else
                WRITE_ONCE(parent->rb_right, new);
} else
        WRITE_ONCE(root->rb_node, new);
```

**问题边界**：只分析源码分支中的写入语义，不展开目标地址构造或具体树布局设计。

---

### RQ4：SLUB 回收 slab 页后同阶再分配的一般条件与不确定性

需要确认：

1. `discard_slab()` 经 `__free_slab()` 调用 `__free_pages(page, s->oo)` 后，页在 buddy 中的链表插入、合并与拆分行为；
2. `__free_one_page()` 中合并失败与合并成功时链表插入方式的差异，对下一次同阶分配取块顺序的影响；
3. 若目标块的 buddy 空闲并发生合并，目标块离开原 `free_area[order]` 后，`expand()` 拆分高阶块时低半与高半的归属；
4. 因此，“刚归还的页”与“下一次同阶分配”之间是否存在仅由释放顺序保证的必然对应关系，还是只能讨论一般条件与不确定性来源；
5. 在 `CONFIG_SLAB_MERGE_DEFAULT` 下，带 `SLAB_ACCOUNT`、`SLAB_HWCACHE_ALIGN` 且无构造函数的缓存是否参与合并；若参与合并，实际 order 与对齐推算会受到何种影响。

涉及函数包括 `discard_slab()`、`__free_slab()`、`__free_pages()`、`__free_one_page()`、`expand()` 以及缓存合并相关路径。**问题边界**：只分析回收与再分配的一般条件，不给出“必然取到同一块”的构造方法。

---

### RQ5：仅 tracepoint 可用时的可观测性限制

目标构建开启 tracepoint，关闭 Kprobes 与函数跟踪；`mmgrab()` / `mmdrop()` 为内联函数，`free_mm()` 为宏。需要确认：

1. `kmem:kmem_cache_alloc` / `kmem:kmem_cache_free` 的 `call_site` 与 `ptr` 字段，能否可靠配对一次分配与释放；
2. `kmem_cache_free()` 中 `slab_free()` 与 `trace_kmem_cache_free()` 的先后关系，以及即时回收时页释放事件与 trace 事件的日志顺序；
3. 仅靠 tracepoint 能否确定某一时刻引用计数的最后一份由谁持有，还是需要在测试构建的 `mmgrab()` / `mmdrop()` 调用点增加辅助日志；
4. `workqueue:workqueue_queue_work` / `workqueue_execute_start` 是否足以判断异步释放回调是否执行。

**问题边界**：只分析可观测性限制与可行观测点，不展开逐实例归零验证的实验步骤。

---

## 2. 分析范围与限制

本文以源码语义为单位，保留函数名、字段名、配置宏、比较逻辑、关键源码片段和 tracepoint 事件名，以便逐项核实。具体结构偏移、断点地址和构建相关汇编布局不作为本文论证依据；不同 4.14 衍生内核可能在断言、字段布局和比较函数上存在差异，需以目标源码树和 DWARF 为准。

本文讨论的“可观测性”限于 tracepoint 与调试信息能够提供的证据强度，不将单个事件的出现直接推广为完整链路的确定性结论。

---

## 3. 预期产出

对上述问题的回答应形成以下可核实结论：

1. `rt_mutex_top_waiter()` 在目标构建中是否存在空树保护，断言的充分条件是什么；
2. `CONFIG_HW_FUTEX_PI` 比较字段在链调整各阶段的来源，以及覆盖前后比较结果由哪些字段决定；
3. `__rb_erase_augmented()` 单子节点路径的写入值约束与副作用条件，以及其他分支是否存在不同写入语义；
4. SLUB 回收后同阶再分配取页的一般条件与不确定性来源，缓存合并是否影响 order 与对齐推算；
5. 仅 tracepoint 可用时，引用计数生命周期逐实例归因的能力边界，以及哪些问题必须借助构建期辅助日志。

---

## 4. 必须保留的数据与删除项

**必须保留**：

- 配置宏：`CONFIG_HW_FUTEX_PI`、`CONFIG_HW_QOS_THREAD`、`CONFIG_HUAWEI_SCHED_VIP`、`CONFIG_CPUSETS`、`CONFIG_SLAB_MERGE_DEFAULT`；
- 函数名：`rt_mutex_adjust_prio_chain()`、`rt_mutex_top_waiter()`、`waiter_less()`、`waiter_equal()`、`task_to_waiter()`、`rt_mutex_waiter_fill_additional_infos()`、`__rb_erase_augmented()`、`__rb_change_child()`、`__rb_erase_color()`、`discard_slab()`、`__free_slab()`、`__free_pages()`、`__free_one_page()`、`expand()`；
- 字段名：`qos`、`vip_prio`、`major_only`、`prio`、`deadline`、`rb_leftmost`、`waiters`、`wait_lock`、`owner`、`pi_lock`、`pi_waiters`、`pi_top_task`、`pi_blocked_on`；
- 常量/标志：`MIN_PREEMPT_QOS`、`MIN_PREEMPT_VIP_PRIO`、`SLAB_ACCOUNT`、`SLAB_HWCACHE_ALIGN`；
- 事件名：`kmem:kmem_cache_alloc`、`kmem:kmem_cache_free`、`workqueue:workqueue_queue_work`、`workqueue:workqueue_execute_start`；
- 关键源码片段与分支条件。
