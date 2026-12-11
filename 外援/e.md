# 以下几处代码的具体语义确认

对象：一个 Linux 4.14 衍生 arm64 内核（SLUB、红黑树、实时互斥锁）。
下文每条都给出一段源码，并只问这段代码本身：哪个分支会走到、字段在哪里被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 v4.14 有差异，请指出差异处在哪。
凡问“全部写入点/全部调用点”的，请给出**完整**列表（含经宏、函数指针、
描述符数组间接写到同一地址的情形），并说明每一项在什么条件下发生。

提问方手里只有内核源码；以下问题都只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。
若某个答案需要结构大小，请按源码字段推算并指出依据的声明。

---

## A. `kernel/fork.c` 与 `mm/slab_common.c`：`mm_cachep` 最终落在哪个根缓存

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

1. 在 `arch/arm64/configs/merge_kirin980_defconfig` 这份配置下，
   `create_kmalloc_caches()`、`kmem_cache_init()` 与上面这行 `kmem_cache_create()`
   的执行先后顺序是什么？此时 `slab_root_caches` 链表里已经登记了哪些根缓存？
2. 按 `find_mergeable()` 的判定（可合并标志、容量、`SLAB_MERGE_SAME` 位、
   步长对齐、剩余差小于 `sizeof(void *)`）逆序遍历，
   第一个合格项是哪一项（给出它的名字）？
3. 合并成功时，`mm_struct` 这个别名最终沿用的 `s->size`、`s->oo`、`s->min`
   按源码推算各是多少？`s->cpu_partial` 与 `s->min_partial` 又各是多少？
   （`set_cpu_partial()` 与 `set_min_partial()` 见 `mm/slub.c`，
   `min_partial` 的初值来自 `kmem_cache_open()` 里的 `ilog2(s->size) / 2`。）
4. 若合并失败、`mm_cachep` 是独立根缓存，第 3 问的四个值又各是多少？

## B. `kernel/locking/rtmutex.c`：`rt_mutex_dequeue()` 的全部调用点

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

5. `rt_mutex_dequeue()` 在同一份源码里的**全部**调用点有哪些（文件 + 行）？
   对每一处，请说明 `lock` 实参来自哪里：是函数形参、还是 `waiter->lock`、
   还是某个局部变量；并给出该实参被赋值的那一行。
6. 对第 5 问列出的每一处，请说明在它之前是否调用过 `rt_mutex_top_waiter(lock)`；
   若有，给出该调用的行，以及它是否在 `rt_mutex_has_waiters(lock)` 或
   `rt_mutex_owner(lock)` 之类的判定之内。
7. `rt_mutex_top_waiter()` 在全树里的**全部**调用点有哪些（文件 + 行）？
   是否存在任何一处，其 `lock` 可能是一个 `waiters.rb_leftmost` 为 `NULL`
   的对象，而该调用**不在**任何“队首非空”的判定之内？

## C. 两个静态缓冲的全部写入点

```c
/* drivers/hisi/load_image/load_image.c:31 */
static u8 g_secboot_buffer[SECBOOT_BUFLEN];
```

```c
/* drivers/dma-buf/sync_debug.c:212 */
static char sync_dump_buf[64 * 1024];
```

8. 全树对 `g_secboot_buffer` 的**全部**写入点有哪些（文件 + 行 + 条件）？
   包含经 `virt_to_phys()` 把地址交给其它执行环境、
   经描述符数组、以及 `SECBOOT_BUFLEN` 范围内任意偏移写入的情形。
   该缓冲在启动流程与设备正常运行时分别有没有被写？
9. `sync_dump_buf` 同上：全树对它的**全部**写入点有哪些？
   它被 `debugfs_create_blob()` 之类的接口登记为输出缓冲后，
   是否有内核线程或中断路径会异步写它？
