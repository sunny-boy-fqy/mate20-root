# 冻结 slab 页的去向、`mm_cachep` 的最终归属、以及 rbtree 擦除的前置条件

## 摘要

以下三组语义目前无法只靠阅读源码闭合，请给出源码层面的确定答案：

1. 一个已置 `frozen` 的 slab 页，在什么前置状态下会走到三处 `discard_slab()`
   判定中的哪一处；它离开 per-CPU partial 链的全部路径是什么；是否存在
   "永远停在那里、既不进丢弃判定也永不变空"的稳定状态；
2. `mm_struct` 的缓存最终沿用的是哪一个根缓存，其 `size` / `oo` / `cpu_partial`
   / `min_partial` 按源码推算各是多少（这取决于创建顺序与合并选择，单看一处代码看不出）；
3. `rt_mutex_dequeue()` 之前 `rt_mutex_top_waiter()` 是否必然执行——也就是一个
   `waiters.rb_leftmost` 为 `NULL` 的 `rt_mutex` 能否被擦除。

## 分析范围与限制

- 只依据源码；不使用 `System.map`、`vmlinux`、DWARF 或运行态数据。
- 配置采用包内 `arch/arm64/configs/merge_kirin980_defconfig`，下文简称 defconfig。
- 上游对照采用 Linux 主线标签 `v4.14`。凡问“全部写入点/全部调用点”的，
  请给出**完整**列表（含经宏、函数指针、描述符数组间接写到同一地址的情形），
  并说明每一项在什么条件下发生。
- 需要结构大小时请按源码字段推算，并指出依据的声明。

---

## 1. 研究问题

### RQ1：`frozen` 页与三处丢弃判定

`mm/slub.c` 里同一个判定式出现了三次，但前置状态不同：

```c
/* A) unfreeze_partials()  mm/slub.c:2430 */
if (unlikely(!new.inuse && n->nr_partial >= s->min_partial)) {
        page->next = discard_page;
        discard_page = page;
} else {
        add_partial(n, page, DEACTIVATE_TO_TAIL);
}

/* B) __slab_free() 尾部  mm/slub.c:3175 */
if (unlikely(!new.inuse && n->nr_partial >= s->min_partial))
        goto slab_empty;

/* C) deactivate_slab()  mm/slub.c:2316 */
new.frozen = 0;
if (!new.inuse && n->nr_partial >= s->min_partial)
        m = M_FREE;
```

`frozen` 位在该文件里的写入位置有：`mm/slub.c:482`（`page->frozen =
tmp.frozen`）、`mm/slub.c:1845`（`allocate_slab()` 里 `page->inuse =
page->objects; page->frozen = 1;`）、`mm/slub.c:2014`、`mm/slub.c:2314`、
`mm/slub.c:2423`、`mm/slub.c:2722`（`get_freelist()` 里 `new.frozen = freelist
!= NULL`）、`mm/slub.c:3133`、`mm/slub.c:3697`。

**问题（1–6）**

1. 除上述八处以外，全树还有哪些位置会写一个 `struct page` 的 `frozen` 位？
   请给出文件与行。
2. `discard_slab()`（`mm/slub.c:1947`）在全树里有五处调用：`mm/slub.c:2377`
   （`deactivate_slab()` 的 `m == M_FREE` 分支）、`mm/slub.c:2447`
   （`unfreeze_partials()` 的 `discard_page` 链）、`mm/slub.c:3205`
   （`__slab_free()` 的 `slab_empty`）、`mm/slub.c:4061`
   （`__kmem_cache_shutdown()`）、`mm/slub.c:4389`（`__kmem_cache_shrink()`）。
   请对五处分别给出：进入条件表达式、该页在此之前所在的链表、以及 `frozen`
   的取值。除这五处外还有别的调用点吗？
3. `n->nr_partial` 的**全部**写入点有哪些？除 `add_partial()`（`mm/slub.c:1959`）、
   `remove_partial()`（`mm/slub.c:1978`）、`__kmem_cache_shrink()` 的扫描
   （`mm/slub.c:4373`）、`init_kmem_cache_nodes()`（`mm/slub.c:3637`）之外还有吗？
4. 一个页已经 `frozen == 1` 且 `inuse < objects`，它离开 `c->partial` 的全部路径
   有哪些（`c->partial` 的全部写入点，以及 `___slab_alloc()` 的 `new_slab:` 分支、
   `flush_all()`、`deactivate_slab()` 等）？对每条路径，请给出该页随后的
   `frozen` 取值，以及它当时所在的链表（`c->partial` / `n->partial` / 都不在）。
5. A、B、C 三处的判定式字面相同，三处的前置状态分别是什么？
   一个页从 `c->page` 被 `deactivate_slab()` 处理时，`n->nr_partial` 是否可能小于
   `s->min_partial`，从而使它归入 `M_PARTIAL` 而不是 `M_FREE`？此后该页若再变空，
   三处判定里还有哪一处会重新算一次 `n->nr_partial >= s->min_partial`？
   `__slab_free()` 的 `slab_empty`（`mm/slub.c:3205`）在判定之后直接丢弃、
   不再看 `nr_partial`，这个差别对上述情形有什么影响？
6. 只看上述三处判定：一个 `frozen == 1`、`inuse < objects` 的页，是否存在
   “既不满足任何一处的进入条件、又没有任何调用方会再处理它”的稳定状态？
   若存在，进入该状态的完整条件是什么，退出它需要哪一个事件？

### RQ2：`mm_cachep` 最终沿用的是哪个根缓存

```c
/* kernel/fork.c:2465 */
mm_cachep = kmem_cache_create("mm_struct",
                             sizeof(struct mm_struct), ARCH_MMAP_RND_BITS,
                             SLAB_HWCACHE_ALIGN | SLAB_PANIC | SLAB_ACCOUNT |
                             SLAB_NOTRACK, NULL);
```

```c
/* mm/slab_common.c：find_mergeable() 的选择循环（逆序） */
list_for_each_entry_reverse(s, &slab_root_caches, root_caches_node) {
```

**问题（7–10）**

7. 在 defconfig 下，`create_kmalloc_caches()`、`kmem_cache_init()` 与
   `kernel/fork.c:2465` 这一行的执行先后顺序是什么？此时 `slab_root_caches`
   链表里已经登记了哪些根缓存（给出名字）？
8. 按 `find_mergeable()` 的判定（可合并标志、容量、`SLAB_MERGE_SAME` 位、
   步长对齐、剩余差小于 `sizeof(void *)`）逆序遍历，第一个合格项是哪一项？
9. 若合并成功，`mm_struct` 这个别名沿用的 `s->size`、`s->oo`、`s->min`、
   `s->cpu_partial`、`s->min_partial` 按源码推算各是多少？请指出
   `calculate_sizes()` / `calculate_order()` / `set_cpu_partial()` /
   `set_min_partial()` 里决定这些值的那几行。
10. 若合并失败、`mm_cachep` 是独立根缓存，第 9 问的五个值又各是多少？

### RQ3：擦除前是否必然取队首

```c
/* kernel/locking/rtmutex.c:678-681 */
prerequeue_top_waiter = rt_mutex_top_waiter(lock);
/* [7] Requeue the waiter in the lock waiter tree. */
rt_mutex_dequeue(lock, waiter);
```

```c
/* kernel/locking/rtmutex_common.h:57-72 */
static inline int rt_mutex_has_waiters(struct rt_mutex *lock)
{
        return !RB_EMPTY_ROOT(&lock->waiters.rb_root);
}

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

**问题（11–14）**

11. `rt_mutex_dequeue()` 在同一份源码里的**全部**调用点有哪些（文件 + 行）？
    对每一处，`lock` 实参来自哪里：函数形参、`waiter->lock`、还是某个局部变量？
12. 对第 11 问的每一处，请说明在它之前是否调用过 `rt_mutex_top_waiter(lock)`；
    若有，给出该调用的行，以及它是否在 `rt_mutex_has_waiters(lock)` 或
    `rt_mutex_owner(lock)` 之类的判定之内。
13. `rt_mutex_top_waiter()` 在全树里的**全部**调用点有哪些（文件 + 行）？
    是否存在任何一处，其 `lock` 的 `waiters.rb_leftmost` 可能为 `NULL`
    而该调用**不在**任何“队首非空”的判定之内？
14. 若某个 `rt_mutex` 的 `waiters.rb_root.rb_node == NULL` 而
    `waiters.rb_leftmost` 非 `NULL`：`rt_mutex_has_waiters()` 与
    `rt_mutex_top_waiter()` 分别返回什么？这个状态能否由
    `rt_mutex_dequeue()` 自身（`rb_erase_cached()` 之后的
    `RB_CLEAR_NODE()`）产生？

---

## 2. 预期产出

- 一张“`frozen` 页 → 三处判定”的状态转移表，标注每处的进入条件、`nr_partial`
  的取值来源，以及第 6 问里那种稳定状态的入口与出口；
- `mm_cachep` 的最终归属（根缓存名）与五个参数值；
- `rt_mutex_dequeue()` 全部调用点的前置条件表，明确指出是否存在不需要
  “队首非空”就能到达 `rb_erase_cached()` 的路径。
