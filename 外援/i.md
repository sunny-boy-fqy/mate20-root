# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核（`mm/slub.c`、`include/linux/slub_def.h`、
`include/linux/mm_types.h`）。本树行号以 `Code_Opensource/kernel/` 为根。

只问这段代码本身：哪个条件成立、哪个字段在何时被写、取值是多少。请按“是/否 + 依据的行”
回答。提问方只有源码，不使用任何构建产物或运行时测量。

---

## A. 一个曾经满的页，从同一个 CPU 逐个 free 到空，走哪条分支

设 cache 的 `s->objects = 36`、`s->cpu_partial = 13`、`s->min_partial = 5`、
`CONFIG_SLUB_CPU_PARTIAL=y`。页 P 在某一刻 36 个对象全部已分配（`page->inuse == 36`，
`page->freelist == NULL`，`page->frozen == 0`），P 既不在 CPU 链上也不在节点链上。
之后在同一 CPU 上，由用户态引起的 36 次释放（每次 free P 上的一个对象）依次发生，
期间没有发生任何分配、没有别的东西碰这个 cache。

```c
	prior = page->freelist;
	...
	new.counters = counters;
	if (prior) {
		...
	} else {
		...
		if ((!new.inuse || !prior) && !was_frozen) {
			if (kmem_cache_has_cpu_partial(s) && !prior) {
				put_cpu_partial(s, page, 0);   /* 见问题 3 */
				...
			} else if (..., n->nr_partial >= s->min_partial) {
				...
			}
		}
	}
	...
	if (likely(!n)) {
		if (was_frozen)
			stat(s, FREE_FROZEN);
		return;
	}
```

1. 第 1 次释放（`prior == NULL`、`was_frozen == 0`、`new.inuse == 35`）走哪条分支？
   `put_cpu_partial()` 的第三个实参在这次调用里是 0 还是 1？此时 `page->pobjects` 被写成多少？
2. 第 2 次到第 36 次释放时，`was_frozen` 分别是多少？`n` 是否一直为 NULL、函数是否
   一直在 `if (likely(!n))` 处返回？若是，`page->inuse` 从 35 递减到 0 的过程里，
   `page->pobjects` 有没有被重新计算过？
3. `__slab_free()` 里调用 `put_cpu_partial()` 的那一处，第三个实参在源码里是什么
   表达式？请给出那一行的原文。
4. 按上面的走向，第 36 次释放之后 P 处于什么状态（在 CPU 链上？在节点链上？
   `inuse` 是多少？`frozen` 是多少？）？此时**有没有**任何一行代码会因为
   `page->inuse == 0` 而调用 `discard_slab()`？
5. 如果上一条的答案是“没有”，那么在纯内核代码里，P 要经过哪些确切的事件才会
   被 `discard_slab()`？请对每一种事件给出函数名与行号，并说明该事件能否由
   用户态的系统调用序列（`fork`、`mmap`、`futex`、`socket`/`sendmsg`、`sched_setattr`）
   间接造成。

## B. `c->page` 快路径上的 `page->inuse`

```c
	if (likely(page == c->page)) {
		set_freepointer(s, tail_obj, c->freelist);
		...
		c->freelist = head;
		...
	}
```

6. 当 `page == c->page` 时，上面的快路径是否完全不修改 `page->inuse` 与
   `page->frozen`？请给出结论与依据的行。
7. 若 P 是 `c->page`，被 free 掉了若干个对象（都进了 `c->freelist`），此时
   `page->inuse` 的值还是原来的 36 吗？
8. 之后某个时刻 `deactivate_slab()` 处理 P 时（`mm/slub.c:2250` 起的两段），
   第一段把 `c->freelist` 逐个压回页里并对每个对象 `new.inuse--`；第二段用
   `if (!new.inuse && n->nr_partial >= s->min_partial)` 选 `M_FREE`。
   请按源码算出：如果 P 是 `c->page` 且 36 个对象全部被 free（都进了 `c->freelist`），
   那么走到第二段时 `new.inuse` 是多少？会不会选到 `M_FREE` 并最终 `discard_slab()`？
9. 什么确切的事件会调用 `deactivate_slab()`？请列出全部调用点（函数 + 行号），
   并指出其中哪些能在用户态通过系统调用被间接引起（例如“同 cache 的
   `___slab_alloc()` 发现 `c->freelist == NULL`”是否算一个）。

## C. 让一个已满的页确定性地变成“可丢弃”

10. 以 `A` 节第 4 问的状态为起点，若接下来从同一个 CPU 再分配 1 个该 cache 的对象，
    会发生什么（`c->page` 是谁、P 会不会被 `___slab_alloc()` 取回成 `c->page`）？
11. 若要**不依赖** `pobjects` 计数、也不依赖 `nr_partial` 的当前值，就让一个已知满页
    最终被 `discard_slab()`，源码里是否存在这样的路径？若有，请给出完整的分支序列
    （每一步的函数 + 行号 + 条件求值）；若没有，请说明哪一步是无法绕开的。
12. `free_partial()` 与 `__kmem_cache_shrink()` 这两个会扫描空页并调用 `discard_slab()` 的函数，
    分别由哪些入口调用？这些入口在用户态是否会被调用（例如 `slab_out_of_memory`、
    `kmem_cache_shrink`、`sysfs shrink`、`kmem_cache_destroy` 各自的调用者）？
