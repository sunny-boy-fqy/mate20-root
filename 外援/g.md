# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核（`kernel/sched/core.c`、`kernel/locking/rtmutex.c`、
`mm/slub.c`）。
下文每条都给出一段源码，并只问这段代码本身：哪个条件成立、哪个字段在何时被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 4.14.116 有差异，请指出差异处。

提问方手里只有内核源码；以下问题只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。若某个答案需要结构字段，
请按源码声明推算并指出依据的行。

---

## A. `rt_mutex_adjust_prio()` → `rt_mutex_setprio()` 写入 `p` 的字段

```c
/* kernel/locking/rtmutex.c */
static void rt_mutex_adjust_prio(struct task_struct *p)
{
	struct task_struct *pi_task = NULL;

	lockdep_assert_held(&p->pi_lock);

	if (task_has_pi_waiters(p))
		pi_task = task_top_pi_waiter(p)->task;

	rt_mutex_setprio(p, pi_task);
}
```

```c
/* kernel/sched/core.c:4670 */
static inline int __rt_effective_prio(struct task_struct *pi_task, int prio)
{
	if (pi_task)
		prio = min(prio, pi_task->prio);

	return prio;
}
```

```c
/* kernel/sched/core.c:4696 */
void rt_mutex_setprio(struct task_struct *p, struct task_struct *pi_task)
{
	...
#ifdef CONFIG_HW_FUTEX_PI
	unsigned int vip_prio = rt_mutex_calculate_vip_prio(p, pi_task);
	struct rt_mutex_waiter *waiter = pi_task ? task_top_pi_waiter(p) : NULL;
#endif

	prio = __rt_effective_prio(pi_task, p->normal_prio);
	if (p->pi_top_task == pi_task && rt_mutex_mix_prio_equal(p, prio, vip_prio, waiter))
		return;
	...
```

1. `prio` 算出之后、函数返回之前，写入了 `p` 的哪些字段？请把每一处赋值列出
   （字段名 + 行号），特别是 `pi_top_task`、`prio`、`sched_class`。
2. `p->sched_class` 的赋值是在哪个条件下发生的？请给出该条件表达式与所在行；
   若 `prio >= MAX_RT_PRIO`，`p->sched_class` 是否一定被赋成 `&fair_sched_class`？
3. `CONFIG_HW_FUTEX_PI` 打开时，`rt_mutex_mix_prio_equal()` 与
   `rt_mutex_calculate_vip_prio()` 是否可能让函数在写入 `p->prio` 之前就提前返回？
   请给出这两个函数里与 `prio`、`vip_prio` 比较的表达式和行号。

## B. `put_cpu_partial()` 的 `pobjects` 语义与 drain 时机

```c
static void put_cpu_partial(struct kmem_cache *s, struct page *page, int drain)
{
	struct page *oldpage;
	int pages;
	int pobjects;

	preempt_disable();
	do {
		pages = 0;
		pobjects = 0;
		oldpage = this_cpu_read(s->cpu_slab->partial);

		if (oldpage) {
			pobjects = oldpage->pobjects;
			pages = oldpage->pages;
			if (drain && pobjects > s->cpu_partial) {
				local_irq_save(flags);
				unfreeze_partials(s, this_cpu_ptr(s->cpu_slab));
				local_irq_restore(flags);
				oldpage = NULL;
				pobjects = 0;
				pages = 0;
				stat(s, CPU_PARTIAL_DRAIN);
			}
		}

		pages++;
		pobjects += page->objects - page->inuse;

		page->pages = pages;
		page->pobjects = pobjects;
		page->next = oldpage;
	} while (this_cpu_cmpxchg(s->cpu_slab->partial, oldpage, page) != oldpage);
```

4. `pobjects` 累加的是 `page->objects - page->inuse` 之和（整条链上的空闲对象数），
   还是链上的页数？给出依据的行。
5. 设链上已有 k 个页、`pobjects == k`，且每个页在被挂上链时只有一个空闲对象。
   现在挂第 k+1 个页：`unfreeze_partials()` 会在这次调用里执行吗？请按上面的
   `if (drain && pobjects > s->cpu_partial)` 判断，并指出 `cpu_partial` 取什么值时
   第几次插入时 `unfreeze_partials()` 会执行。
6. `drain` 这个形参在哪些调用点传 0、哪些传 1？请列出 `put_cpu_partial()` 的全部调用点。

## C. 冻结页被 free 到 `inuse == 0` 之后会发生什么

```c
	} else {
		...
		if ((!new.inuse || !prior) && !was_frozen) {
			if (kmem_cache_has_cpu_partial(s) && !prior) {
				put_cpu_partial(s, page, 0);
				...
			} else if (..., n->nr_partial >= s->min_partial) {
				...
			}
		}
		...
		if (likely(!n)) {
			if (was_frozen)
				stat(s, FREE_FROZEN);
			return;
		}
```

7. 对一个 `was_frozen == true` 的页再 free 一个对象：`(!new.inuse || !prior) && !was_frozen`
   是否恒为假（因为 `!was_frozen` 为假）？如果是，`n` 是否保持 NULL、函数是否在
   `if (likely(!n))` 处直接返回？
8. 按上一条，一个**已冻结**的页若被 free 到 `inuse == 0`，它此时是否仍然留在
   per-CPU partial 链上、且它的 `pobjects`（挂链时写入的字段）**没有被更新**？
9. 这样的页只有在 `unfreeze_partials()` 或 `deactivate_slab()` 被调用时才会离开链；
   请指出这两个函数里把页送出链的语句（以 `add_partial()` 或 `discard_slab()` 结尾）。

## D. `unfreeze_partials()` 的丢弃条件

```c
		if (unlikely(!new.inuse && n->nr_partial >= s->min_partial)) {
			page->next = discard_page;
			discard_page = page;
		} else {
			add_partial(n, page, DEACTIVATE_TO_TAIL);
			stat(s, FREE_ADD_PARTIAL);
		}
```

10. 这里的 `n` 是哪一个 node？它是从被解冻的那个页的 `page->slab_cache`/`page_to_nid`
    推导出来的，还是取自 CPU 缓存？给出依据的行。
11. 若某一页在链上时被 free 到 `inuse == 0`（见 C），而它被解冻的那一刻
    `n->nr_partial` 恰好小于 `s->min_partial`，那么它会被 `add_partial()` 挂到节点链上，
    即成为一个 `inuse == 0` 的部分页吗？
12. 一个 `inuse == 0` 且已经挂在节点 partial 链上的页，之后还会在什么情况下被
    `discard_slab()`？请列出源码里所有会检查 `!page->inuse`（或等价的 `slab_empty()`）
    并调用 `discard_slab()` 的位置（文件 + 行 + 所在函数）。

## E. `deactivate_slab()` 对“刚满的页”的处置

13. `deactivate_slab()` 在 `M_FREE` 分支里，对 `inuse == objects`（即刚刚写满）的页
    走的是哪条路径？是否也调用 `put_cpu_partial(s, page, 0)`？给出依据的行。
14. 该调用传入的 `drain` 参数是 0 还是 1？若为 0，是否意味着“把页挂上链，但这次
    调用不主动 drain”？
15. `slab_empty()` 的定义是什么？它检查 `page->inuse` 还是别的东西？
