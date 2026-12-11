# 以下几处代码的具体语义确认

对象：一个 Linux 4.14 衍生 arm64 内核（SLUB）。
下文每条都给出一段源码，并只问这段代码本身：哪个分支会走到、字段在哪里被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 4.14 有差异，请指出差异处在哪。

提问方手里只有内核源码；以下问题都只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。
若某个答案需要结构大小，请按源码字段推算并指出依据的声明。

---

## A. `mm/slub.c`：`__slab_free()` 与 `n` 的赋值

```c
	do {
		prior = page->freelist;
		counters = page->counters;
		set_freepointer(s, tail, prior);
		new.counters = counters;
		was_frozen = new.frozen;
		new.inuse -= cnt;
		if ((!new.inuse || !prior) && !was_frozen) {
			if (kmem_cache_has_cpu_partial(s) && !prior) {
				new.frozen = 1;
			} else {
				n = get_node(s, page_to_nid(page));
				spin_lock_irqsave(&n->list_lock, flags);
			}
		}
	} while (!cmpxchg_double_slab(...));
```

1. `n` 在这一段之外是否还有赋值点？请列出所有给 `n` 赋非 NULL 值的分支
   及其条件表达式。
2. `new.frozen` 与 `was_frozen` 分别取自 `page.counters` 的哪几个位？
   `set_frozen()` / `clear_frozen()`（或等价的位运算宏）在该文件里的定义是什么？
3. 当 `prior == NULL` 且 `kmem_cache_has_cpu_partial(s)` 为真时，
   `new.frozen` 被置 1 之后 `page->freelist` 是否已被 `set_freepointer()`
   写成 `tail` 的下一节点？此时 `page` 是否已经通过 `put_cpu_partial()`
   挂到 `s->cpu_slab->partial`？（对应下面 `if (likely(!n))` 段）

---

## B. `mm/slub.c`：`put_cpu_partial()` 与 `pobjects`

```c
	do {
		pages = 0;
		pobjects = 0;
		oldpage = this_cpu_read(s->cpu_slab->partial);
		if (oldpage) {
			pobjects = oldpage->pobjects;
			pages = oldpage->pages;
			if (drain && pobjects > s->cpu_partial) {
				...
				unfreeze_partials(s, this_cpu_ptr(s->cpu_slab));
				oldpage = NULL;
				pobjects = 0;
				pages = 0;
			}
		}
		pages++;
		pobjects += page->objects - page->inuse;
		page->pages = pages;
		page->pobjects = pobjects;
		page->next = oldpage;
	} while (this_cpu_cmpxchg(s->cpu_slab->partial, oldpage, page) != oldpage);
```

4. `page->pobjects` 在本文件里的**全部**写入点有哪些？除本函数外是否还有别处写它？
5. 一次 `put_cpu_partial(s, page, drain)` 调用中，`page` 自身的
   `page->objects - page->inuse` 计的是插入**当时**的值还是之后会被更新？
6. `unfreeze_partials()` 被调用后，`s->cpu_slab->partial` 在被置 NULL 之前
   是否先取出了整条链？请给出取链的那一行。

---

## C. `mm/slub.c`：`unfreeze_partials()` 的两个分支

```c
		if (unlikely(!new.inuse && n->nr_partial >= s->min_partial)) {
			page->next = discard_page;
			discard_page = page;
		} else {
			add_partial(n, page, DEACTIVATE_TO_TAIL);
			stat(s, FREE_ADD_PARTIAL);
		}
	}
	if (n)
		spin_unlock(&n->list_lock);

	while (discard_page) {
		page = discard_page;
		discard_page = discard_page->next;
		stat(s, DEACTIVATE_EMPTY);
		discard_slab(s, page);
	}
```

7. `new.inuse` 在这里取自 `page.counters` 的哪一段？`new.frozen` 在该循环里
   被清成 0 的语句是哪一行？
8. `discard_slab()` 的实参是 `page`；`discard_slab()` 内部调用
   `__free_slab()` 时，释放的阶数取自 `compound_order(page)` 还是
   `s->oo` / `s->min`？请给出该行。
9. `add_partial()` 与 `remove_partial()` 对 `n->nr_partial` 的增减分别在哪些行？

---

## D. `mm/slub.c`：`min_partial` 与 `cpu_partial` 的取值

```c
static void set_min_partial(struct kmem_cache *s, unsigned long min)
{
	if (min < MIN_PARTIAL)
		min = MIN_PARTIAL;
	else if (min > MAX_PARTIAL)
		min = MAX_PARTIAL;
	s->min_partial = min;
}
```

```c
static void set_cpu_partial(struct kmem_cache *s)
{
	if (!kmem_cache_has_cpu_partial(s))
		s->cpu_partial = 0;
	else if (s->size >= PAGE_SIZE)
		s->cpu_partial = 2;
	else if (s->size >= 1024)
		s->cpu_partial = 6;
	else if (s->size >= 256)
		s->cpu_partial = 13;
	else
		s->cpu_partial = 30;
}
```

10. `MIN_PARTIAL`、`MAX_PARTIAL` 在源码里的定义值？`set_min_partial()` 的
    **全部调用点**及各自传入的 `min` 表达式是什么？
11. 若某缓存的 `s->size` 落在 `[256, 1024)` 区间，`set_cpu_partial()` 会把它
    归到哪一支，`s->cpu_partial` 等于多少？`s->size` 在该函数被调用时
    已经包含 `SLAB_HWCACHE_ALIGN` 造成的对齐填充吗（即 `calculate_sizes()` /
    `calculate_order()` 之后 `s->size` 的最终值由哪几行决定）？
12. `/proc/slabinfo` 的 `objsize` 一列取自 `s->size` 还是 `s->object_size`？
    请给出 `slabinfo_show_stats()`/`slab_show()` 中对应的格式化行。
13. `CONFIG_SLAB_MERGE_DEFAULT` 下，`find_mergeable()` 的选择顺序是什么？
    当一个带 `SLAB_ACCOUNT` 的缓存与被合并的缓存成为别名时，
    `s->cpu_partial`、`s->min_partial`、`s->oo`、`s->min` 是由
    `create_cache()` 中哪一步从被合并对象拷过来的？

---

## E. `mm/slub.c`：`__kmem_cache_shrink()` 与 `flush_all()`

14. `__kmem_cache_shrink()` 的**全部调用点**（函数名 + 调用条件）？
15. `flush_all()` 的实现：它遍历哪些 CPU、对每个 CPU 调用哪个函数、
    该函数是否会调用 `unfreeze_partials()`？
16. `__kmem_cache_shrink()` 在 node partial 链表那一趟里，
    对 `page->inuse == 0` 与 `page->inuse != 0` 分别做什么？
    这一趟是否检查 `min_partial`？

---

## F. `kernel/printk/printk.c`：`devkmsg_write()` 与 `log_store()`

```c
	size_t len = iov_iter_count(from);
	if (!user || len > LOG_LINE_MAX)
		return -EINVAL;
	if (devkmsg_log & DEVKMSG_LOG_MASK_OFF)
		return len;
	if (!(devkmsg_log & DEVKMSG_LOG_MASK_ON)) {
		if (!___ratelimit(&user->rs, current->comm))
			return ret;
	}
	buf = kmalloc(len+1, GFP_KERNEL);
	buf[len] = '\0';
	if (!copy_from_iter_full(buf, len, from)) { ... }
	line = buf;
	if (line[0] == '<') {
		u = simple_strtoul(line + 1, &endp, 10);
		if (endp && endp[0] == '>') {
			level = LOG_LEVEL(u);
			...
		}
	}
	printk_emit(0, level, NULL, 0, line, len);
```

17. `LOG_LINE_MAX` 在源码里的定义值？`printk_emit()` 的第 5、6 个参数
    （`dict`、`dict_len`）传 `NULL, 0` 时，`log_store()` 里 `lg->text`
    的长度取自哪个参数？
18. `log_store()` 写 `lg->text` 用的是 `memcpy` 还是对 NUL 敏感的
    `strscpy`/`strlen`？`struct printk_log` 的字段顺序与大小？
    `lg->text` 距离记录起始的偏移是多少？
19. `log_next_idx` 的全部赋值点？当 `log_next_idx + size > log_buf_len`
    （或等价条件）时是否被置 0？`LOG_BUF_MASK` 与 `log_buf_len` 的关系？
20. `___ratelimit()` 的判定用 `struct ratelimit_state` 的哪几个字段？
    `devkmsg_log` 的初值（`DEVKMSG_LOG_MASK_DEFAULT` 展开后）是什么？
    `user->rs` 在 `devkmsg_open()` / `devkmsg_release()` 里分别被怎样初始化/清零？
21. `devkmsg_write()` 里 `line` 在剥掉 `<N>` 前缀后，`len` 是否仍然包含前缀长度？
    传给 `printk_emit()` 的 `text_len` 是 `len` 还是 `len - prefix_len`？

---

## G. `kernel/printk/printk.c`：`devkmsg_log` 与 sysctl

22. `devkmsg_log` 的写入点？（`DEVKMSG_LOG_BIT_ON/OFF/LOCK` 三个位分别由哪里置位）
23. 该 sysctl 项在 `kern_table` 中的 `.mode` 与 `.proc_handler` 是什么？

---

## H. `kernel/locking/rtmutex.c`：`mark_wakeup_next_waiter()` 之后的字段状态

```c
static void mark_wakeup_next_waiter(struct wake_q_head *wake_q,
				    struct rt_mutex *lock)
{
	struct rt_mutex_waiter *waiter;

	raw_spin_lock(&current->pi_lock);

	waiter = rt_mutex_top_waiter(lock);
	rt_mutex_dequeue_pi(current, waiter);
	rt_mutex_adjust_prio(current);

	lock->owner = (void *) RT_MUTEX_HAS_WAITERS;

	preempt_disable();
	wake_q_add(wake_q, waiter->task);
	raw_spin_unlock(&current->pi_lock);
}
```

24. `RT_MUTEX_HAS_WAITERS` 的值？`rt_mutex_owner()` 的表达式？
    在 `lock->owner` 等于该值、且 `wait_lock` 已被释放、`waiter` 尚未运行时：
    `rt_mutex_owner(lock)` 的返回值是什么？
25. 该状态下 `lock->waiters.rb_root.rb_node` 与 `lock->waiters.rb_leftmost`
    分别是多少？`rb_leftmost` 是否仍指向 `waiter`？`waiter->lock` 是否仍等于 `lock`？
26. `rb_insert_color_cached(node, root, leftmost)` 的实现里，
    `root->rb_leftmost` 与 `node` 的关系被怎样使用？若 `leftmost == true`
    而 `node` 并不是树中最左节点，会发生什么？
27. `rt_mutex_adjust_prio_chain()` 中：
    - `[5] raw_spin_trylock(&lock->wait_lock)` 失败时跳到哪个标签？
      此后是否重新读取 `task->pi_blocked_on`？
    - `[9] if (!rt_mutex_owner(lock))` 成立时，该分支内除
      `wake_up_process(rt_mutex_top_waiter(lock)->task)` 之外还做了什么，
      返回值是多少？
    - `[7] rt_mutex_dequeue(lock, waiter)` 里 `RB_EMPTY_NODE(&waiter->tree_entry)`
      的判定表达式是什么？`RB_CLEAR_NODE` 把哪个字段写成什么？

---

## I. 地址与段

28. `kallsyms_show_value()` 的返回条件有哪些分支？`kptr_restrict == 0/1/2`
    分别走哪一支？`CAP_SYSLOG` 与 `has_capability_noaudit()` 之类的判定
    出现在哪一行？
29. `%pK` 的 `pointer()` 实现在 `kptr_restrict == 0` 与 `!= 0` 时分别
    输出什么？`%p`、`%px`、`%pS` 是否走同一函数？
30. `arch/arm64/kernel/vmlinux.lds.S` 中 `_text`、`__start_rodata`、`_sdata`、
    `__bss_start` 的定位：它们是否由同一组 `SECTIONS` 内的顺序偏移决定
    （即整镜像只有一个基址）？脚本里是否存在单独的 `ALIGN()`、独立的
    输出段或独立的 `PT_LOAD`，使其中某一段与 `_text` 的相对偏移
    不随整体基址平移？
31. `arch/arm64/kernel/relocate_kernel.S`（或该树中等价的自定位代码）在处理
    `R_AARCH64_RELATIVE` 时，是把 `r_addend` 原样写入槽位，还是再加一次
    基址修正？请给出对应的指令序列及其使用的寄存器。
    `CONFIG_RANDOMIZE_BASE` 下，算出的偏移被加到哪个基址上
    （`kaslr_offset()` 或等价宏的展开结果）？
32. `CONFIG_CFI_CLANG_SHADOW` 引入的符号（`__cfi_shadow` 或该树中的等价名）
    在源码/linker script 中被放进哪个输出段？给出 `vmlinux.lds.S` 中的对应行。
    `CONFIG_CFI_CLANG` 是否引入独立的 `__cfi_*` 输出段；若有，该段的
    `sh_flags` 由脚本中的哪个属性决定？这些段与 `.text` 的先后顺序是什么？
