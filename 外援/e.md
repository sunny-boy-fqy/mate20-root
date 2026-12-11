# 以下几处代码的具体语义确认

对象：一个 Linux 4.14 衍生 arm64 内核（SLUB、红黑树、实时互斥锁）。
下文每条都给出一段源码，并只问这段代码本身：哪个分支会走到、字段在哪里被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 4.14 有差异，请指出差异处在哪。

提问方手里只有内核源码；以下问题都只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。
若某个答案需要结构大小，请按源码字段推算并指出依据的声明。

---

## A. `mm/slub.c`：`page->frozen` 的写入点

```c
/* mm/slub.c:2708  get_freelist() */
	do {
		freelist = page->freelist;
		counters = page->counters;

		new.counters = counters;
		VM_BUG_ON(!new.frozen);

		new.inuse = page->objects;
		new.frozen = freelist != NULL;

	} while (!__cmpxchg_double_slab(s, page,
		freelist, counters,
		NULL, new.counters,
		"get_freelist"));

	return freelist;
```

```c
/* mm/slub.c:1844  allocate_slab() 尾部 */
	page->inuse = page->objects;
	page->frozen = 1;
```

1. 该文件里 `struct page` 的 `frozen` 位（即 `page->counters` 的 `frozen` 位域）
   全部写入点有哪些？`mm/slub.c` 的 482、1845、2014、2314、2423、2722、3133、3697
   这八行是否就是全部？
2. `get_freelist()` 中 `new.inuse = page->objects` 与 `new.frozen = freelist != NULL`
   经 `__cmpxchg_double_slab()` 提交后，`page->frozen` 的新值由哪个表达式决定？
   当传入时 `page->freelist` 为 `NULL` 时该新值是多少？
3. `allocate_slab()` 把新页置为 `inuse = page->objects`、`frozen = 1`。
   该页第一次被 `___slab_alloc()` 使用、走到 `load_freelist:` 标签之前，
   是否有任何一处把它改成 `frozen = 0`？若有，给出该行。

---

## B. `mm/slub.c`：`discard_slab()` 的调用点

```c
/* mm/slub.c:1947 */
static void discard_slab(struct kmem_cache *s, struct page *page)
{
	dec_slabs_node(s, page_to_nid(page), page->objects);
	free_slab(s, page);
}
```

```c
/* mm/slub.c:2375  deactivate_slab() 尾部 */
	if (m == M_FREE) {
		stat(s, DEACTIVATE_EMPTY);
		discard_slab(s, page);
		stat(s, FREE_SLAB);
	}
```

4. `discard_slab()` 在本文件里的全部调用点有哪些（给出行号）？
   2377、2447、3205、4061、4389 这五行是否就是全部？
5. 上述五处调用各自的进入条件表达式是什么？请给出该表达式所在的行，
   并说明该表达式为假时该页的去向（`add_partial()` / 留在原链表 / 其它）。
6. `mm/slub.c:3205`（`slab_empty` 标签之后）在调用 `discard_slab()` 之前，
   是否再次检查 `n->nr_partial >= s->min_partial`？
7. `mm/slub.c:4061` 所在的函数里，`list_add(&page->lru, &discard)` 的条件是什么？
   该函数被哪些函数调用（给出调用点与行）？

---

## C. `mm/slub.c`：`n->nr_partial` 与三处同形判定

```c
/* mm/slub.c:2314  deactivate_slab() */
	new.frozen = 0;

	if (!new.inuse && n->nr_partial >= s->min_partial)
		m = M_FREE;
```

```c
/* mm/slub.c:2423  unfreeze_partials() */
			new.frozen = 0;

		} while (!__cmpxchg_double_slab(s, page,
				old.freelist, old.counters,
				new.freelist, new.counters,
				"unfreezing slab"));

		if (unlikely(!new.inuse && n->nr_partial >= s->min_partial)) {
```

```c
/* mm/slub.c:3175  __slab_free() 尾部 */
	if (unlikely(!new.inuse && n->nr_partial >= s->min_partial))
		goto slab_empty;
```

8. `n->nr_partial` 的全部写入点有哪些（给出行号）？1959、1978、3637、4373
   这四处是否就是全部？
9. 上述三处判定式字面相同。请分别给出进入该判定时：该页的 `frozen` 取值、
   该页当时所在的链表（`c->partial` / `n->partial` / 都不在）、以及
   `n->nr_partial` 最近一次被改写的行。
10. 一个页从 `c->page` 出发经 `deactivate_slab()` 处理时，若 `n->nr_partial <
    s->min_partial`，它归入 `M_PARTIAL` 这一支。此后该页变为 `inuse == 0` 时，
    上述三处判定里哪一处会处理它？给出该处的行。
11. `mm/slub.c:3123` 的条件 `((!new.inuse || !prior) && !was_frozen)` 为假时，
    局部变量 `n` 是否保持 `NULL`？由此，`if (likely(!n))` 这一支里是否完全不
    执行上述三处判定？
12. `page->pobjects` 在本文件里的全部写入点有哪些？一个页挂上
    `s->cpu_slab->partial` 链之后，它的 `inuse` 再发生变化时，链上已记录的
    `pobjects` 是否会被重新计算？
13. `put_cpu_partial()`（`mm/slub.c:2462`）的 drain 判定用的是
    `oldpage->pobjects > s->cpu_partial`，其中 `oldpage` 取自
    `this_cpu_read(s->cpu_slab->partial)`。新页被挂上链时是成为链头还是链尾？
    请给出 `page->next` 被赋值的那一行。

---

## D. `kernel/fork.c` 与 `mm/slab_common.c`：`mm_cachep` 的合并

```c
/* kernel/fork.c:2465 */
	mm_cachep = kmem_cache_create("mm_struct",
				     sizeof(struct mm_struct), ARCH_MMAP_RND_BITS,
				     SLAB_HWCACHE_ALIGN | SLAB_PANIC | SLAB_ACCOUNT |
				     SLAB_NOTRACK, NULL);
```

```c
/* mm/slab_common.c：find_mergeable() 的选择循环 */
	list_for_each_entry_reverse(s, &slab_root_caches, root_caches_node) {
```

14. 在 `arch/arm64/configs/merge_kirin980_defconfig` 这份配置下，
    `create_kmalloc_caches()`、`kmem_cache_init()` 与 `kernel/fork.c:2465`
    这一行的执行先后顺序是什么？此时 `slab_root_caches` 链表里已登记了哪些
    根缓存（给出名字）？
15. 新根缓存是被 `list_add()` 还是 `list_add_tail()` 插入 `slab_root_caches`？
    给出该行。据此，`list_for_each_entry_reverse()` 最先看到的是最早还是最晚
    登记的那一项？
16. 按 `find_mergeable()` 的判定（可合并标志、容量、`SLAB_MERGE_SAME` 各位、
    步长满足对齐、剩余差小于 `sizeof(void *)`）与第 15 问的顺序，第一个合格项
    是哪一项（给出名字）？
17. 合并成功时，`__kmem_cache_alias()` 是否把被合并缓存的 `s->size`、`s->oo`、
    `s->min`、`s->cpu_partial`、`s->min_partial` 一并沿用？给出执行这件事的行。
    `mm_cachep` 这五个值按源码推算各是多少？

---

## E. `kernel/locking/rtmutex.c`：`rt_mutex_dequeue()`

```c
/* kernel/locking/rtmutex.c:311 */
static void
rt_mutex_dequeue(struct rt_mutex *lock, struct rt_mutex_waiter *waiter)
{
	if (RB_EMPTY_NODE(&waiter->tree_entry))
		return;

	rb_erase_cached(&waiter->tree_entry, &lock->waiters);
	RB_CLEAR_NODE(&waiter->tree_entry);
}
```

18. `rt_mutex_dequeue()` 在同一份源码里的全部调用点有哪些（文件 + 行）？
19. 上述每一处调用，`lock` 实参来自哪里：函数形参、`waiter->lock`、还是某个
    局部变量？请给出该实参被赋值的那一行。
20. 上述每一处调用之前，是否调用过 `rt_mutex_top_waiter(lock)`？若有，给出该
    调用的行，并说明它是否位于 `rt_mutex_has_waiters(lock)` 或
    `rt_mutex_owner(lock)` 的判定之内。
21. `RB_EMPTY_NODE()` 的展开式是什么？该判断为真时函数直接返回，
    是否意味着此时不会调用 `rb_erase_cached()`？

---

## F. `kernel/locking/rtmutex_common.h` 与 `lib/rbtree.c`

```c
/* kernel/locking/rtmutex_common.h:63 */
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

```c
/* lib/rbtree.c:474 */
void rb_erase_cached(struct rb_node *node, struct rb_root_cached *root)
{
	struct rb_node *rebalance;
	rebalance = __rb_erase_augmented(node, &root->rb_root,
					 &root->rb_leftmost, &dummy_callbacks);
	if (rebalance)
		____rb_erase_color(rebalance, &root->rb_root, dummy_rotate);
}
```

22. `rt_mutex_top_waiter()` 的全部调用点有哪些（文件 + 行）？
23. 上述调用点里，是否存在某处其 `lock->waiters.rb_leftmost` 可能为 `NULL`、
    而该调用不在 `rt_mutex_has_waiters(lock)` 为真的分支内？请逐处说明。
24. `rt_mutex_has_waiters()` 判断的是 `lock->waiters.rb_root.rb_node` 还是
    `lock->waiters.rb_leftmost`？若前者为 `NULL`、后者非 `NULL`，
    `rb_entry()`（成员为偏移 0 的 `tree_entry`）得到的指针值按源码推算是多少？
25. `__rb_erase_augmented()`（`include/linux/rbtree_augmented.h`）开头的
    `if (leftmost && node == *leftmost) *leftmost = rb_next(node);`
    在什么条件下会执行？执行时 `rb_next()` 读取 `node` 的哪些字段？
