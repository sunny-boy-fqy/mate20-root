# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核（`kernel/locking/rtmutex.c`、
`include/linux/rtmutex.h`、`include/linux/rbtree.h`、
`include/chipset_common/linux/hw_pi.h`）。本树行号以 `Code_Opensource/kernel/` 为根。

只问代码本身：某个函数做什么、某个字段在何时被写、取值是什么、某个函数的调用点有哪些。
请按“是/否 + 依据的行”回答。

---

## A. `rb_leftmost` 的维护

```c
struct rb_root_cached {
	struct rb_root rb_root;      /* 0x00: struct rb_node *rb_node */
	struct rb_node *rb_leftmost; /* 0x08 */
};
```

1. `rb_insert_color_cached(node, root, leftmost)` 的实现是什么？请给出完整函数体，
   并说明它在什么条件下会写 `root->rb_leftmost`、写成什么值。
2. `rb_erase_cached(node, root)` 的实现是什么？请给出完整函数体，并说明它在哪些
   分支里会写 `root->rb_leftmost`（含 `__rb_erase_augmented` 与
   `rb_erase_augmented` 的展开），写成什么值。
3. 这两个函数写入 `rb_leftmost` 的值的类型是什么——是传给它们的 `node` 指针本身，
   还是某个由 `node` 推导出的其它地址？请给出推导所依据的行。

## B. `rt_mutex_adjust_prio_chain()` 在 `[6]`、`[7]` 两段做什么

```c
	/* [6] check_exit_conditions_2() protected by task->pi_lock and
	 * lock->wait_lock.
	 */
	if (lock == orig_lock || rt_mutex_owner(lock) == top_task) {
		debug_rt_mutex_deadlock(chwalk, orig_waiter, lock);
		raw_spin_unlock(&lock->wait_lock);
		ret = -EDEADLK;
		goto out_unlock_pi;
	}
	...
	prerequeue_top_waiter = rt_mutex_top_waiter(lock);

	/* [7] Requeue the waiter in the lock waiter tree. */
	rt_mutex_dequeue(lock, waiter);
	...
	waiter->prio = task->prio;
	waiter->deadline = task->dl.deadline;
	...
	rt_mutex_enqueue(lock, waiter);
```

4. `rt_mutex_dequeue()` 与 `rt_mutex_enqueue()` 的定义分别是什么（完整函数体）？
   它们各自调用 `rb_erase_cached` / `rb_insert_color_cached` 的哪一行？
5. `[6]` 这一段里出现的函数调用有哪些？请按出现顺序列出（函数名 + 行号）。
   这一段是否包含对 `try_to_take_rt_mutex()` 或 `rt_mutex_set_owner()` 的调用？
6. `[6]` 段的条件 `lock == orig_lock || rt_mutex_owner(lock) == top_task` 中，
   `orig_lock` 与 `top_task` 分别是在哪里赋值的（行号）？它们的语义分别是什么？

## C. `rt_mutex_set_owner()` 与 `owner` 字段

7. `rt_mutex_set_owner()` 的定义是什么（完整函数体）？它写的是 `struct rt_mutex`
   的哪个字段？按 `include/linux/rtmutex.h` 里 `struct rt_mutex` 的声明顺序推算
   该字段的字节偏移。
8. `rt_mutex_set_owner()` 的全部调用点有哪些？请逐个给出（所在函数 + 行号），
   并说明每个调用点所在的函数是由哪些更上层的入口调用的（逐层列到
   `sched_setattr`/`futex`/`rt_mutex_lock` 一类为止）。
9. `mark_rt_mutex_waiters()` 与 `rt_mutex_owner()` 的完整实现各是什么？请说明在
   `lock->owner` 为 0 时，调用一次 `mark_rt_mutex_waiters()` 之后该字段的取值，
   以及 `rt_mutex_owner()` 会返回什么。
10. `try_to_take_rt_mutex()` 的完整函数体是什么？请指出其中每一处对
    `lock->owner` 的读或写（行号 + 该处的条件）。

## D. 两处与上面相关的结构定义

11. `include/linux/rtmutex.h` 里 `struct rt_mutex` 的完整声明是什么？请按字段顺序给出
    （含 `wait_lock`、`waiters`、`owner` 以及任何 `CONFIG_*` 条件编译的字段）。
12. `kernel/locking/rtmutex_common.h` 里 `struct rt_mutex_waiter` 的完整声明是什么？
   请按字段顺序给出每个字段的字节偏移（可用 `pahole` 或按声明推算），并说明
   `CONFIG_HW_FUTEX_PI` 打开时多出的字段（`major_prio` 等）在什么位置。
