**《j.md》逐题核对 · Linux 4.14.116 arm64**

源码取自 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz`。行号从 1 起算，路径以包内 `Code_Opensource/kernel/` 为根。版本见 `Makefile:9–11`。以下按 `../README_Kernel.txt:18` 指定的 `arch/arm64/configs/merge_kirin980_defconfig` 判断条件编译，简称“包内配置”。

包内配置启用了 `CONFIG_RT_MUTEXES`、`CONFIG_HW_FUTEX_PI`、`CONFIG_HW_QOS_THREAD`、`CONFIG_HUAWEI_SCHED_VIP`（分别见第 375、254、476、119 行），关闭了 `CONFIG_DEBUG_RT_MUTEXES`、`CONFIG_DEBUG_SPINLOCK`、`CONFIG_DEBUG_LOCK_ALLOC`（第 6575、6576、6579 行）。

**A1　`leftmost` 为真时写入，为假时不写。** 写入的值是传入的 `node`。完整定义在 `lib/rbtree.c:466–471`。头文件 `include/linux/rbtree.h:87–89` 只声明这两个接口。

```c
void rb_insert_color_cached(struct rb_node *node,
			    struct rb_root_cached *root, bool leftmost)
{
	__rb_insert(node, &root->rb_root, leftmost,
		    &root->rb_leftmost, dummy_rotate);
}
```

外层的 `bool leftmost` 在内层叫 `newleft`。内层的 `struct rb_node **leftmost` 接收的是缓存字段的地址。`lib/rbtree.c:97–106` 在进入平衡循环前执行 `if (newleft) *leftmost = node;`。这里直接采用调用者的判断。

**A2　否，删除操作不会在各个分支里分别更新缓存。** 只有删除当前缓存的最左节点时，才用它的中序后继更新缓存。完整定义见 `lib/rbtree.c:474–481`。

```c
void rb_erase_cached(struct rb_node *node, struct rb_root_cached *root)
{
	struct rb_node *rebalance;
	rebalance = __rb_erase_augmented(node, &root->rb_root,
					 &root->rb_leftmost, &dummy_callbacks);
	if (rebalance)
		____rb_erase_color(rebalance, &root->rb_root, dummy_rotate);
}
```

`include/linux/rbtree_augmented.h:162–175` 的 `__rb_erase_augmented()` 在调整树的结构前执行唯一一次缓存判断。

```c
	if (leftmost && node == *leftmost)
		*leftmost = rb_next(node);
```

`rb_erase_cached()` 传入 `&root->rb_leftmost`。对于有效的 `root`，条件等价于 `node == root->rb_leftmost`。第 175 行起才区分无左子树、仅有左子树和两棵子树都存在的情形。第 175–267 行没有第二处缓存赋值。缓存正确时，最左节点必然没有左孩子，所以实际更新发生在进入第 175 行的 `if (!tmp)` 之前。`lib/rbtree.c:479–480` 的重新平衡也没有再传入缓存字段的地址。

下面三个入口传入的第三个参数决定了是否维护缓存。

| 入口 | 传给 `__rb_erase_augmented()` 的第三个参数 | 维护最左节点缓存 | 依据 |
| --- | --- | --- | --- |
| `rb_erase_cached()` | `&root->rb_leftmost` | 是，满足上面的判断时 | `lib/rbtree.c:474–481` |
| `rb_erase_augmented()` | `NULL` | 否，短路跳过判断的右侧 | `include/linux/rbtree_augmented.h:270–278` |
| `rb_erase_augmented_cached()` | `&root->rb_leftmost` | 是，满足同一判断时 | `include/linux/rbtree_augmented.h:280–289` |

三个入口各自直接调用双下划线版本。`rb_erase_cached()` 不经过另外两个入口。

**A3　否，只有插入时写的是原 `node`。** `rb_leftmost` 的类型是 `struct rb_node *`（`include/linux/rbtree.h:57–60`）。插入赋值见 `lib/rbtree.c:103–104`。删除时写 `rb_next(node)` 的结果（`include/linux/rbtree_augmented.h:172–173`）。

`lib/rbtree.c:528–557` 给出后继的来源。有右子树时取右子树的最左节点（539–543），否则沿父链上行，找到第一个从左侧到达的祖先，无此祖先则返回 `NULL`（553–556）。第 532–533 行还单独处理了 `RB_EMPTY_NODE` 标记。删除树中唯一节点时，调用 `rb_next()` 的那一刻节点仍在树上，返回 `NULL` 的原因是没有后继。

**B4　是，出队和入队分别调用题中的两个缓存接口。** 本节未另注的行号均指 `kernel/locking/rtmutex.c`。

`rt_mutex_dequeue()` 定义在第 311–319 行。第 314–315 行检测到节点已有空标记就返回。其余情况下，第 317 行调用 `rb_erase_cached()`，第 318 行才给取下的节点加上空标记。标记的定义见 `include/linux/rbtree.h:70–74`。

```c
static void
rt_mutex_dequeue(struct rt_mutex *lock, struct rt_mutex_waiter *waiter)
{
	if (RB_EMPTY_NODE(&waiter->tree_entry))
		return;

	rb_erase_cached(&waiter->tree_entry, &lock->waiters);
	RB_CLEAR_NODE(&waiter->tree_entry);
}
```

`rt_mutex_enqueue()` 定义在第 288–309 行。第 294 行把 `leftmost` 设为真，搜索时只要向右走过一次，第 303 行就把它置为假。因此空树插入和搜索全程向左的插入都会更新缓存。第 307 行先连接节点，第 308 行调用 `rb_insert_color_cached()`。

```c
static void
rt_mutex_enqueue(struct rt_mutex *lock, struct rt_mutex_waiter *waiter)
{
	struct rb_node **link = &lock->waiters.rb_root.rb_node;
	struct rb_node *parent = NULL;
	struct rt_mutex_waiter *entry;
	bool leftmost = true;

	while (*link) {
		parent = *link;
		entry = rb_entry(parent, struct rt_mutex_waiter, tree_entry);
		if (rt_mutex_waiter_less(waiter, entry)) {
			link = &parent->rb_left;
		} else {
			link = &parent->rb_right;
			leftmost = false;
		}
	}

	rb_link_node(&waiter->tree_entry, parent, link);
	rb_insert_color_cached(&waiter->tree_entry, &lock->waiters, leftmost);
}
```

在 `[7]` 中，第 681 行先出队，第 699–700 行从任务刷新 `prio` 和 `deadline`，第 705 行再按新顺序入队。包内配置还会执行第 702 行，刷新 `qos` 和 `vip_prio`。这次传入的 `set_policy` 是 `false`，所以不会重写 `major_only`。依据为 `include/chipset_common/linux/hw_pi.h:102–106、116–143`。

**B5　否，`[6]` 没有调用 `try_to_take_rt_mutex()` 或 `rt_mutex_set_owner()`。** 按第 451–452 行的步骤说明，`[6]` 是第二次退出检查。第 609 行的 `check_exit_conditions_2()` 只出现在注释里。按源码出现顺序，第 617–622 行的判断块有三处调用形式。

| 行号 | 源码中的调用 | 何时执行 |
| --- | --- | --- |
| 617 | `rt_mutex_owner(lock)` | 只有 `lock == orig_lock` 为假时才计算逻辑或的右侧 |
| 618 | `debug_rt_mutex_deadlock(chwalk, orig_waiter, lock)` | 任一条件成立时进入该分支。包内配置下这行展开为空操作 |
| 619 | `raw_spin_unlock(&lock->wait_lock)` | 同一分支释放等待锁 |

第 620–621 行设置 `ret = -EDEADLK` 并跳到 `out_unlock_pi`。跳转目标处还有 `raw_spin_unlock_irq()`（811）和 `put_task_struct()`（813），它们在 `[6]` 的文本范围之外。调试宏的选择见 `kernel/locking/rtmutex_common.h:168–172` 和 `kernel/locking/rtmutex.h:22`。

如果按题中省略号把范围延伸到 `[7]` 注释前，第 630–678 行另外有两条互斥路径。下表按文本顺序列出，遇到提前返回时不会执行后续各行。

| 所属路径 | 按出现顺序列出的调用 |
| --- | --- |
| `!requeue`，释放当前任务 | 634 `raw_spin_unlock()`，635 `put_task_struct()` |
| 同一分支，检查锁主 | 641 `rt_mutex_owner()`。无锁主时 642 `raw_spin_unlock_irq()`，643 返回 |
| 同一分支，有锁主 | 647 `rt_mutex_owner()`，648 `get_task_struct()`，649 `raw_spin_lock()` |
| 同一分支，准备继续或结束 | 657 `task_blocked_on_lock()`，661 `rt_mutex_top_waiter()`，664 `raw_spin_unlock()`，665 `raw_spin_unlock_irq()` |
| `requeue`，准备执行 `[7]` | 678 `rt_mutex_top_waiter()`，保存重排前的队首 |

第 668–670 行让 `!requeue` 路径离开本轮，因而第 661 行和第 678 行不会在同一轮先后执行。`[7]` 的出队和入队也没有调用题中的两个函数。

**B6　否，`orig_lock` 和 `top_task` 都没有在循环里重新赋值。** 它们是第 3、6 个形参（465–470），进入函数时由调用者传入。第 409–419、432–439、612–615 行解释了它们的作用。前者标识发起这次链遍历的锁，允许为 `NULL`。后者标识发起遍历的任务。判断分别检查是否回到起点锁、当前锁是否由起点任务持有。

| 调用者 | 调用行 | `orig_lock` | `top_task` |
| --- | --- | --- | --- |
| `task_blocks_on_rt_mutex()` | 1036–1037 | `lock` | `task` |
| `remove_waiter()` | 1147–1148 | `lock` | `current` |
| `rt_mutex_adjust_pi()` | 1177–1178 | `NULL` | `task` |

本轮的 `lock` 取自 `waiter->lock`（596），沿链继续时 `task` 可以换成当前锁主（647、731）。`top_task` 始终保留调用时传入的值。在代理加锁的场景下，它还可能与 `current` 不同（437–439）。

**C7　是，`rt_mutex_set_owner()` 写入 `struct rt_mutex` 的 `owner` 成员。** `kernel/locking/rtmutex.c:54–63` 给出完整定义。

```c
static void
rt_mutex_set_owner(struct rt_mutex *lock, struct task_struct *owner)
{
	unsigned long val = (unsigned long)owner;

	if (rt_mutex_has_waiters(lock))
		val |= RT_MUTEX_HAS_WAITERS;

	lock->owner = (struct task_struct *)val;
}
```

第 57 行从传入的任务指针得到局部值。第 59–60 行在等待树非空时附加等待标志，第 62 行才把合成值写回。`rt_mutex_has_waiters()` 检查的是树根是否为空（`kernel/locking/rtmutex_common.h:57–60`，`include/linux/rbtree.h:68`）。

`owner` 排在 `wait_lock`、`waiters` 之后（`include/linux/rtmutex.h:30–33`）。仅凭它是第三个成员，无法确定通用字节偏移。`raw_spinlock_t` 的声明受架构和调试选项影响（`include/linux/spinlock_types.h:12–32`），成员之间还可能有对齐填充。第 34–42 行的两个条件块位于 `owner` 之后，不能把这些尾部成员计入 `owner` 前面的空间。

**C8　是，`kernel/locking/rtmutex.c` 中有三处直接调用。** 第 55 行是静态函数的定义，第 847 行在注释中，两处均不计入。

| 所在函数 | 调用行 | 用途 |
| --- | --- | --- |
| `try_to_take_rt_mutex()` | 946 | 成功取得锁，登记新锁主 |
| `rt_mutex_init_proxy_locked()` | 1743 | 为 PI futex 初始化代理持锁状态 |
| `rt_mutex_proxy_unlock()` | 1761 | 清理代理持锁状态 |

从上层用途看，`rt_mutex_lock()` 一类接口在快路径成功时就能完成加锁。进入慢路径后，代码通过 `try_to_take_rt_mutex()` 尝试取得锁，见 `Documentation/locking/rt-mutex-design.txt:412–439`。另外两处服务于 PI futex。`kernel/locking/rtmutex.c:1731–1736` 说明初始化时代理状态还没对其他任务可见，第 1751–1756 行说明清理时它已不再对其他任务可见。

第 688 行注释中出现的 `sys_sched_setattr()` 解释了等待者优先级变化的来源。第 678–705 行保存队首并重排等待者，整段没有调用 `rt_mutex_set_owner()`。

**C9　是，字段的原始值可以非零，同时 `rt_mutex_owner()` 返回 `NULL`。** 假定调用时持有 `wait_lock`，且没有其他并发修改。初始原始值为 0 时，标记后原始值为 `1UL`。读取锁主时屏蔽最低位，得到 `NULL`。`RT_MUTEX_HAS_WAITERS` 的定义见 `kernel/locking/rtmutex_common.h:115`。这是源码明确允许的过渡状态（`kernel/locking/rtmutex.c:30–51`，`Documentation/locking/rt-mutex.txt:48–69`）。

包内配置采用 `kernel/locking/rtmutex.c:155–163` 的比较交换循环。调用前提见第 150–153 行。若发生竞争，要以成功那轮读到的旧值为准。

```c
static inline void mark_rt_mutex_waiters(struct rt_mutex *lock)
{
	unsigned long owner, *p = (unsigned long *) &lock->owner;

	do {
		owner = *p;
	} while (cmpxchg_relaxed(p, owner,
				 owner | RT_MUTEX_HAS_WAITERS) != owner);
}
```

打开 `CONFIG_DEBUG_RT_MUTEXES` 时，采用同文件第 211–215 行的实现。条件编译的分界见第 145、206、228 行。

```c
static inline void mark_rt_mutex_waiters(struct rt_mutex *lock)
{
	lock->owner = (struct task_struct *)
			((unsigned long)lock->owner | RT_MUTEX_HAS_WAITERS);
}
```

两种配置都用 `kernel/locking/rtmutex_common.h:117–122` 读取锁主。局部变量上的掩码运算不会清除字段中保存的标志。

```c
static inline struct task_struct *rt_mutex_owner(struct rt_mutex *lock)
{
	unsigned long owner = (unsigned long) READ_ONCE(lock->owner);

	return (struct task_struct *) (owner & ~RT_MUTEX_HAS_WAITERS);
}
```

**C10　否，`try_to_take_rt_mutex()` 的可执行语句没有直接访问 `lock->owner`。** `kernel/locking/rtmutex.c:818–831` 要求调用者已经持有 `wait_lock` 且中断已关闭。函数借助下面三个辅助函数处理所有权。

| 行号 | 辅助函数 | 对所有权状态的操作 |
| --- | --- | --- |
| 850 | `mark_rt_mutex_waiters()` | 检查持锁前提后，无条件读取原值并置上等待标志 |
| 855–856 | `rt_mutex_owner()` | 读取并屏蔽标志。已有锁主时返回 0 |
| 946–948 | `rt_mutex_set_owner()` | 只有成功取得锁才登记新锁主，随后返回 1 |

这也解释了为什么返回 0 不代表整个函数没有写过字段。第 839–848 行的注释说明，等待标志可能只在过渡期间置位。第 928 行更新的是任务的 `pi_blocked_on`，第 934–935 行维护的是任务的 PI 等待树。

<details>
<summary>展开完整函数体（kernel/locking/rtmutex.c 第 828–949 行）</summary>

```c
static int try_to_take_rt_mutex(struct rt_mutex *lock, struct task_struct *task,
				struct rt_mutex_waiter *waiter)
{
	lockdep_assert_held(&lock->wait_lock);

	/*
	 * Before testing whether we can acquire @lock, we set the
	 * RT_MUTEX_HAS_WAITERS bit in @lock->owner. This forces all
	 * other tasks which try to modify @lock into the slow path
	 * and they serialize on @lock->wait_lock.
	 *
	 * The RT_MUTEX_HAS_WAITERS bit can have a transitional state
	 * as explained at the top of this file if and only if:
	 *
	 * - There is a lock owner. The caller must fixup the
	 *   transient state if it does a trylock or leaves the lock
	 *   function due to a signal or timeout.
	 *
	 * - @task acquires the lock and there are no other
	 *   waiters. This is undone in rt_mutex_set_owner(@task) at
	 *   the end of this function.
	 */
	mark_rt_mutex_waiters(lock);

	/*
	 * If @lock has an owner, give up.
	 */
	if (rt_mutex_owner(lock))
		return 0;

	/*
	 * If @waiter != NULL, @task has already enqueued the waiter
	 * into @lock waiter tree. If @waiter == NULL then this is a
	 * trylock attempt.
	 */
	if (waiter) {
		/*
		 * If waiter is not the highest priority waiter of
		 * @lock, give up.
		 */
		if (waiter != rt_mutex_top_waiter(lock))
			return 0;

		/*
		 * We can acquire the lock. Remove the waiter from the
		 * lock waiters tree.
		 */
		rt_mutex_dequeue(lock, waiter);

	} else {
		/*
		 * If the lock has waiters already we check whether @task is
		 * eligible to take over the lock.
		 *
		 * If there are no other waiters, @task can acquire
		 * the lock.  @task->pi_blocked_on is NULL, so it does
		 * not need to be dequeued.
		 */
		if (rt_mutex_has_waiters(lock)) {
			/*
			 * If @task->prio is greater than or equal to
			 * the top waiter priority (kernel view),
			 * @task lost.
			 */
#ifdef CONFIG_HW_FUTEX_PI
			struct rt_mutex_waiter *me = task_to_waiter(task);
			struct rt_mutex_waiter *top = rt_mutex_top_waiter(lock);
			bool can_steal = hw_pi_can_steal(me, top);
			if ((can_steal && rt_mutex_waiter_more(me, top)) ||
			    (!can_steal && !rt_mutex_waiter_less(me, top)))
				return 0;
#else
			if (!rt_mutex_waiter_less(task_to_waiter(task),
						  rt_mutex_top_waiter(lock)))
				return 0;
#endif

			/*
			 * The current top waiter stays enqueued. We
			 * don't have to change anything in the lock
			 * waiters order.
			 */
		} else {
			/*
			 * No waiters. Take the lock without the
			 * pi_lock dance.@task->pi_blocked_on is NULL
			 * and we have no waiters to enqueue in @task
			 * pi waiters tree.
			 */
			goto takeit;
		}
	}

	/*
	 * Clear @task->pi_blocked_on. Requires protection by
	 * @task->pi_lock. Redundant operation for the @waiter == NULL
	 * case, but conditionals are more expensive than a redundant
	 * store.
	 */
	raw_spin_lock(&task->pi_lock);
	task->pi_blocked_on = NULL;
	/*
	 * Finish the lock acquisition. @task is the new owner. If
	 * other waiters exist we have to insert the highest priority
	 * waiter into @task->pi_waiters tree.
	 */
	if (rt_mutex_has_waiters(lock))
		rt_mutex_enqueue_pi(task, rt_mutex_top_waiter(lock));
	raw_spin_unlock(&task->pi_lock);

takeit:
	/* We got the lock. */
	debug_rt_mutex_lock(lock);

	/*
	 * This either preserves the RT_MUTEX_HAS_WAITERS bit if there
	 * are still waiters or clears it.
	 */
	rt_mutex_set_owner(lock, task);

	return 1;
}
```

</details>

**D11　是，`struct rt_mutex` 的前三个成员依次为 `wait_lock`、`waiters`、`owner`。** 完整声明见 `include/linux/rtmutex.h:30–43`。

```c
struct rt_mutex {
	raw_spinlock_t		wait_lock;
	struct rb_root_cached   waiters;
	struct task_struct	*owner;
#ifdef CONFIG_DEBUG_RT_MUTEXES
	int			save_state;
	const char		*name, *file;
	int			line;
	void			*magic;
#endif
#ifdef CONFIG_DEBUG_LOCK_ALLOC
	struct lockdep_map	dep_map;
#endif
};
```

第 25–28 行说明各成员的用途。`wait_lock` 保护互斥锁内部状态，`waiters` 存放排序后的等待者并缓存队首，`owner` 记录带标志的锁主。两个条件块相互独立，包内配置均未选中。

**D12　是，`CONFIG_HW_FUTEX_PI` 扩展块在调试块之后、`prio` 之前。** 完整声明见 `kernel/locking/rtmutex_common.h:27–49`。

```c
struct rt_mutex_waiter {
	struct rb_node          tree_entry;
	struct rb_node          pi_tree_entry;
	struct task_struct	*task;
	struct rt_mutex		*lock;
#ifdef CONFIG_DEBUG_RT_MUTEXES
	unsigned long		ip;
	struct pid		*deadlock_task_pid;
	struct rt_mutex		*deadlock_lock;
#endif
#ifdef CONFIG_HW_FUTEX_PI
	unsigned int major_prio;
	int major_only;
#ifdef CONFIG_HW_QOS_THREAD
	int qos;
#endif
#ifdef CONFIG_HUAWEI_SCHED_VIP
	unsigned int vip_prio;
#endif
#endif
	int prio;
	u64 deadline;
};
```

两个红黑树节点用途不同。第 23–24 行说明，`tree_entry` 用于锁的等待树，`pi_tree_entry` 用于锁主任务的优先级继承等待树。每把锁只有队首等待者参与锁主的这棵树（`Documentation/locking/rt-mutex.txt:31–37`）。

| 声明行 | 成员顺序 | 编译条件 | 包内配置 |
| --- | --- | --- | --- |
| 28–31 | `tree_entry`、`pi_tree_entry`、`task`、`lock` | 无条件 | 保留 |
| 32–36 | `ip`、`deadlock_task_pid`、`deadlock_lock` | `CONFIG_DEBUG_RT_MUTEXES` | 省略 |
| 37–39 | `major_prio`、`major_only` | `CONFIG_HW_FUTEX_PI` | 保留 |
| 40–42 | `qos` | 扩展块内另需 `CONFIG_HW_QOS_THREAD` | 保留 |
| 43–46 | `vip_prio` | 扩展块内另需 `CONFIG_HUAWEI_SCHED_VIP` | 保留 |
| 47–48 | `prio`、`deadline` | 无条件 | 保留 |

`CONFIG_HW_FUTEX_PI` 单独开启时只保证增加 `major_prio`、`major_only` 两项。包内配置同时选中了两个内层选项，所以本树的这份配置会编入四个扩展成员。
