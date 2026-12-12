# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核（`kernel/sched/core.c`、`kernel/locking/rtmutex.c`、
`mm/slub.c`）。
下文每条都给出一段源码，并只问这段代码本身：哪个条件成立、哪个字段在何时被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 4.14.116 有差异，请指出差异处。

提问方手里只有内核源码；以下问题只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。若某个答案需要结构字段，
请按源码声明推算并指出依据的行。

---

以下答案的本树行号以 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` 内的 `Code_Opensource/kernel/` 为根，上游行号取自本机的 `linux-4.14.116.tar.xz`。两份源码的版本均为 4.14.116（本树 `Makefile:9–11`，上游 `Makefile:2–4`）。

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

   **答 1. 是，这三个字段都有直接赋值，是否执行取决于分支。** `kernel/locking/rtmutex.c:354–364` 选择最高 PI 等待者的任务，无等待者则传 `NULL`。`kernel/sched/core.c:4670–4675、4709` 用 `p->normal_prio` 算出候选优先级，有等待者时取它与 `pi_task->prio` 的较小值。该函数体内对 `p` 的直接赋值如下。

   | 字段 | `kernel/sched/core.c` 中的赋值 |
   | --- | --- |
   | `pi_top_task` | `4734` 写 `pi_task`，在第一次提前返回检查之后。 |
   | `dl.dl_boosted` | `4791` 写 `1`，`4794` 写 `0`。转入 RT 或 Fair 分支且旧优先级属于 Deadline 时，分别在 `4798`、`4804` 写 `0`。 |
   | `sched_class` | `4795` 写 `&dl_sched_class`，`4801` 写 `&rt_sched_class`，`4807` 写 `&fair_sched_class`。 |
   | `rt.timeout` | Fair 分支中旧优先级满足 `rt_prio(oldprio)` 时，`4806` 写 `0`。 |
   | `prio` | `4810` 写算出的 `prio`。 |
   | `vip_prio` | 同时编译 `CONFIG_HW_FUTEX_PI`、`CONFIG_HUAWEI_SCHED_VIP`，且运行时 PI 扩展已启用、VIP 值发生变化时，`4812–4814` 写算出的 `vip_prio`。 |

   `normal_prio` 在 `4709` 只读。上游 `kernel/sched/core.c:3682、3731–3753` 有对应的非 VIP 写入。Deadline 分支的上游条件在 `3732–3733`，本树 `4788–4790` 在比较 Deadline 实体之前还要求 `dl_prio(pi_task->prio)`。上游无 `vip_prio` 写入。

2. `p->sched_class` 的赋值是在哪个条件下发生的？请给出该条件表达式与所在行；
   若 `prio >= MAX_RT_PRIO`，`p->sched_class` 是否一定被赋成 `&fair_sched_class`？

   **答 2. 否。** 通过 `kernel/sched/core.c:4714–4720、4739–4744、4758–4761` 的提前退出检查后，`4787` 的 `if (dl_prio(prio))` 选 Deadline，`4796` 的 `else if (rt_prio(prio))` 选 RT，`4802` 的 `else` 选 Fair，分别在 `4795`、`4801`、`4807` 赋值。`dl_prio()` 判断 `prio < 0`，`rt_prio()` 判断 `prio < MAX_RT_PRIO`，该常量为 `100`。因此 `prio >= 100` 且执行到这组分支才会在 `4807` 写 Fair。上游也有对应的退出检查和三条赋值分支。见 `include/linux/sched/deadline.h:13–20`、`include/linux/sched/rt.h:9–14`、`include/linux/sched/prio.h:22–23`，以及上游 `kernel/sched/core.c:3667–3668、3687–3688、3702–3705、3731–3750`。

3. `CONFIG_HW_FUTEX_PI` 打开时，`rt_mutex_mix_prio_equal()` 与
   `rt_mutex_calculate_vip_prio()` 是否可能让函数在写入 `p->prio` 之前就提前返回？
   请给出这两个函数里与 `prio`、`vip_prio` 比较的表达式和行号。

   **答 3. 是。** `kernel/sched/core.c:4715–4720` 在顶端任务指针相同且混合比较为真时直接返回。`4740–4744` 在写过 `pi_top_task` 后仅凭混合比较为真跳到 `out_unlock`，两条路均跳过 `4810`。

   `include/chipset_common/linux/hw_pi.h:86–92` 在运行时扩展关闭时用 `prio == p->prio && !dl_prio(prio)`。扩展开启时进入 `77–84` 的 `mix_prio_equal()`。若 `rt_prio(prio)` 为真，要求 `prio == p->prio && !dl_prio(prio)`。否则要求 `!rt_prio(p->prio) && prio_equal(p, prio, vip_prio, w)`。

   同一头文件 `54–74` 定义 `prio_equal()`。启用 VIP 时，无等待者或 `waiter->major_only` 为真则比较 `vip_prio_equal(vip_prio, p->vip_prio)`，两值相等或都小于 `MIN_INHERIT_VIP_PRIO`（`32` 行定义为 `10U`）即为相等。其余情况要求 `(vip_prio == p->vip_prio) && (prio == p->prio)`。未启用 VIP 时，无等待者或 `waiter->major_only` 为真即可通过，否则比较 `prio == p->prio`。

   `kernel/hw_pi/hw_futex_pi.c:58–81` 的 `rt_mutex_calculate_vip_prio()` 提供候选值。扩展关闭时返回当前 VIP 值（未编译 VIP 时返回 `0`）。扩展开启且编译 VIP 时，有等待者就取 `max(p->normal_vip_prio, pi_task->vip_prio)`，否则取 `p->normal_vip_prio`。编译 QoS 且 `qos == VALUE_QOS_CRITICAL` 时，再取 `max(vip_prio, MIN_INHERIT_VIP_PRIO)`。函数不比较常规 `prio`。上游 `kernel/sched/core.c:3667–3668、3687–3688` 只比较常规优先级并排除 Deadline。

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

   **答 4. 是挂链时采样的空闲对象累计数。** `mm/slub.c:2476` 取旧链头的累计值，`2495` 加上新页当时的 `page->objects - page->inuse`，`2498` 把结果写到新链头。页数另在 `2477、2494、2497` 读、加一、写回。arm64 的 `include/linux/mm_types.h:128–132` 分别声明 `pages` 和近似对象计数 `pobjects`。上游 `mm/slub.c:2242–2243、2260–2264` 相同。

5. 设链上已有 k 个页、`pobjects == k`，且每个页在被挂上链时只有一个空闲对象。
   现在挂第 k+1 个页：`unfreeze_partials()` 会在这次调用里执行吗？请按上面的
   `if (drain && pobjects > s->cpu_partial)` 判断，并指出 `cpu_partial` 取什么值时
   第几次插入时 `unfreeze_partials()` 会执行。

   **答 5. 按题给的 `if`，当且仅当 `drain != 0` 且 `k > s->cpu_partial`（已有链头）才会在这次插入前执行。** `mm/slub.c:2475–2485` 比较旧链头记录的值，`2494–2499` 才计入新页。设 `T = s->cpu_partial > 0`，从空链开始，每次插入都传 `1`，每页增加一个对象，中途没有其他操作，则第 `T+2` 次插入首次触发。例如 `T=2` 时，第 3 次插入前旧值是 2，等于阈值，第 4 次插入前旧值是 3，触发。若传 `0`，这条插入前分支跳过。

   完整函数在 `2501–2508` 还有插入后检查。若 `T=0`，无论 `drain` 的值，从空链开始的第 1 次插入就会在成功挂链后解冻。上游 `mm/slub.c:2241–2256、2260–2274` 的两处判断相同。

   本树 `mm/slub.c:3791–3800` 和上游 `mm/slub.c:3438–3447` 按相同顺序设置默认值。支持 CPU partial 时，按 `s->size` 从大到小依次匹配 `>= PAGE_SIZE`、`>= 1024`、`>= 256`、其余，分别取 `2、6、13、30`，在上述假设下分别于第 `4、8、15、32` 次插入前首次排空。不支持 CPU partial 时值为 `0`，此时不能假定一定会进入挂链路径。

6. `drain` 这个形参在哪些调用点传 0、哪些传 1？请列出 `put_cpu_partial()` 的全部调用点。

   **答 6. 共两处。** `mm/slub.c:2067` 的 `get_partial_node()` 在取得本次使用的第一个 slab 后，对随后取得的页传 `0`。`3162–3163` 的 `__slab_free()` 在本次成功提交将页从未冻结变为冻结时传 `1`。上游对应调用在 `mm/slub.c:1839、2862`，参数相同。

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

   **答 7. 是，以比较交换成功的那一轮为准。** `mm/slub.c:3099、3109–3112` 初始化或重置 `n`。`3121–3123` 读取旧冻结位、减少 `inuse`，旧值为真就跳过唯一取节点锁的分支（`3137–3146`）。`3151–3154` 成功提交新 freelist 和计数后，进入 `3156`，跳过只处理新冻结页的 `3162–3164`，在 `3170–3172` 记录 `FREE_FROZEN` 并返回。题面所贴的 `put_cpu_partial(s, page, 0)` 实际位于 `get_partial_node()`，这里的调用在比较交换之后并传 `1`。上游 `mm/slub.c:2802、2811–2871` 有相同的控制流。本树在 `3116–3119` 增加了 `CONFIG_HW_SLUB_SANITIZE` 的写后回读检查，该检查失败时会更早返回。

8. 按上一条，一个**已冻结**的页若被 free 到 `inuse == 0`，它此时是否仍然留在
   per-CPU partial 链上、且它的 `pobjects`（挂链时写入的字段）**没有被更新**？

   **答 8. 是，前提是该页原本仍在 per-CPU partial 链上。** 本次 `__slab_free()` 在 `mm/slub.c:3120–3123、3151–3172` 提交 freelist 和计数，保留冻结位，然后返回。它既没有修改 CPU 链头，也没有重算 `pobjects`。`2498` 是入链时显式写 `pobjects` 的位置。冻结位本身不能说明页在 CPU partial 链上，例如 `2828–2830` 会把链头取作 `c->page`。上游 `mm/slub.c:2819–2871、2264、2579–2581` 行为相同。

9. 这样的页只有在 `unfreeze_partials()` 或 `deactivate_slab()` 被调用时才会离开链；
   请指出这两个函数里把页送出链的语句（以 `add_partial()` 或 `discard_slab()` 结尾）。

   **答 9. 否。** `mm/slub.c` 里有两条从 CPU partial 链摘页的路径。`unfreeze_partials()` 在 `2399、2403` 取出链头并执行 `c->partial = page->next`。解冻后，`2434` 调用 `add_partial(n, page, DEACTIVATE_TO_TAIL)`，或在 `2430–2432` 暂存到待丢弃链，解锁后在 `2442–2447` 调用 `discard_slab(s, page)`。分配路径 `___slab_alloc()` 也会在 `2828–2832` 摘下链头作为 `c->page`。`slub_set_percpu_partial(c, page)` 展开后将链头移到 `page->next`（`include/linux/slub_def.h:60–66`）。

   `deactivate_slab()` 处理 CPU 当前页，见 `mm/slub.c:2517` 传入的 `c->page`。在 `2342–2355` 需要转入 `M_PARTIAL` 时调用 `add_partial(n, page, tail)`，`2366–2370` 提交失败会重新判定。最终为 `M_FREE` 时，`2375–2377` 调用 `discard_slab(s, page)`。上游 `mm/slub.c:2120、2143、2165–2171、2196–2213、2579–2583` 的路径相同。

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

    **答 10. `n` 是缓存 `s` 在该页所属 NUMA 节点上的 `kmem_cache_node`，即 `s->node[page_to_nid(page)]`。** `mm/slub.c:2399–2405` 从 `c->partial` 取页，执行 `n2 = get_node(s, page_to_nid(page))`。缓存指针取自形参 `s`，这里没有读取 `page->slab_cache`。`mm/slab.h:506–509` 的 `get_node()` 返回 `s->node[node]`。`mm/slub.c:2406–2412` 在节点变化时更新 `n` 并切换锁，节点相同时沿用已持有的锁。上游 `mm/slub.c:2165–2178` 相同。

11. 若某一页在链上时被 free 到 `inuse == 0`（见 C），而它被解冻的那一刻
    `n->nr_partial` 恰好小于 `s->min_partial`，那么它会被 `add_partial()` 挂到节点链上，
    即成为一个 `inuse == 0` 的部分页吗？

    **答 11. 是。** `mm/slub.c:2420–2428` 复制原计数并清除冻结位。若成功提交时 `new.inuse == 0` 且 `n->nr_partial < s->min_partial`，`2430` 的第二个条件为假，`2434` 执行 `add_partial(n, page, DEACTIVATE_TO_TAIL)`。`1957–1963、1966–1971` 将节点的 `nr_partial` 加一，把页挂到 `n->partial` 链尾，保留 `inuse == 0`。因此节点 partial 链可以包含完全空闲的页。上游 `mm/slub.c:2186–2201` 相同。

12. 一个 `inuse == 0` 且已经挂在节点 partial 链上的页，之后还会在什么情况下被
    `discard_slab()`？请列出源码里所有会检查 `!page->inuse`（或等价的 `slab_empty()`）
    并调用 `discard_slab()` 的位置（文件 + 行 + 所在函数）。

    **答 12. 对已经在节点 partial 链上且一直为空的页，有两处直接扫描回收。** `free_partial()` 和 `__kmem_cache_shrink()` 扫描时都不要求达到 `min_partial`。单纯的 `nr_partial` 增长不会主动触发对这页的复查。两树的 `mm/slub.c` 各有五处 `discard_slab()` 直接调用，下表前两处扫描节点链，后三处处理当次状态转换的页。

    | 所在函数 | 本树筛选行与条件 | 本树调用行 | 上游筛选行、调用行 |
    | --- | --- | --- | --- |
    | `free_partial()` | `4049–4052` 在缓存关闭时扫描 `n->partial`，将 `!page->inuse` 的页摘下暂存。调用者见 `4086`。 | `4061` | `3678`、`3689` |
    | `__kmem_cache_shrink()` | `4362–4373` 取 `free = page->objects - page->inuse`，若 `free == page->objects` 则移到待丢弃链。 | `4389` | `3947`、`3965` |
    | `deactivate_slab()` | `2316–2317` 要求 `!new.inuse && n->nr_partial >= s->min_partial`，`2375` 确认 `m == M_FREE`。 | `2377` | `2082`、`2143` |
    | `unfreeze_partials()` | `2430–2432` 按同一条件把解冻页暂存到 `discard_page`。 | `2447` | `2196`、`2213` |
    | `__slab_free()` | `3175–3176` 按同一条件跳到 `slab_empty`，处理本次释放后变空的页。 | `3205` | `2874`、`2904` |

## E. `deactivate_slab()` 对“刚满的页”的处置

13. `deactivate_slab()` 在 `M_FREE` 分支里，对 `inuse == objects`（即刚刚写满）的页
    走的是哪条路径？是否也调用 `put_cpu_partial(s, page, 0)`？给出依据的行。

    **答 13. 否。** `mm/slub.c:2316–2317` 只有在 `!new.inuse && n->nr_partial >= s->min_partial` 时才选 `M_FREE`，最终在 `2375–2377` 丢弃空页。判断满页要看归还 CPU 本地空闲对象后的状态（`2257–2283、2306–2312`）。若此时仍满，`new.inuse == new.objects > 0` 且 `new.freelist == NULL`，跳过 `2318` 的 `M_PARTIAL` 分支，在 `2329–2330` 选 `M_FULL`。转入该状态时 `2357–2360` 调用 `add_full(s, n, page)`。只有编译了相应调试支持且设置 `SLAB_STORE_USER` 时才实际挂入 `n->full`（`1211–1219、1533–1534`）。上游 `mm/slub.c:2082–2096、2123–2126、2141–2143` 同样没有在这里调用 `put_cpu_partial()`。

14. 该调用传入的 `drain` 参数是 0 还是 1？若为 0，是否意味着“把页挂上链，但这次
    调用不主动 drain”？

    **答 14. 第 13 题的路径没有这个调用，因此无实参。** 实际传 `0` 的是 `mm/slub.c:2067`，传 `1` 的是 `3163`。在启用 `CONFIG_SLUB_CPU_PARTIAL` 时，传 `0` 会跳过 `2478–2486` 的插入前排空检查，仍在 `2497–2502` 尝试挂链。只有 `s->cpu_partial` 非零时，才能据此断定本次调用不主动排空。若它为零，`2503–2508` 在挂链后仍会排空。上游 `mm/slub.c:1839、2862、2244–2252、2263–2274` 相同。

15. `slab_empty()` 的定义是什么？它检查 `page->inuse` 还是别的东西？

    **答 15. 此处的 `slab_empty` 是 `__slab_free()` 内的跳转标签。** `mm/slub.c:3175–3176` 用 `!new.inuse && n->nr_partial >= s->min_partial` 决定是否跳到 `3191` 的 `slab_empty:`。`new.inuse` 来自 `3114、3120–3122` 读取的页计数减去本次释放数 `cnt`，在 `3151–3154` 已成功提交。标签下的 `3192` 检查 `prior`，即 `3113` 读取的旧 freelist。原来有空闲对象时 `3196` 调用 `remove_partial()`，否则 `3200` 调用 `remove_full()`，随后 `3203` 解锁，`3205` 调用 `discard_slab()`。这段代码没有再次读取 `page->inuse`。上游 `mm/slub.c:2874–2875、2890–2904` 相同。
