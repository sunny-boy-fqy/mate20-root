# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核的 `mm/slub.c`（本树行号以
`Code_Opensource/kernel/` 为根）。`CONFIG_SLUB_CPU_PARTIAL=y`、
`CONFIG_SLUB_DEBUG=y`、`CONFIG_SLAB_FREELIST_HARDENED=y`。

只问代码本身：哪个条件成立、哪个字段在何时被写、取值是多少。请按“是/否 + 依据的行”
回答，不要给建议性方案以外的推测。提问方只有源码。

已知的前提（上一轮已确认，这里只作为背景，不必再答）：链的累计字段
`page->pobjects` 是挂链时采样的“空闲对象数”累加；对 `was_frozen` 的页再 free
会在 `if (likely(!n))` 处直接返回，不改链、不重算 `pobjects`；从空链开始、
每次插入一个空闲对象且 `drain=1` 时，第 `cpu_partial + 2` 次插入前才会
`unfreeze_partials()`。

---

## A. 解冻之后、我们的下一次 free 之前，页会不会被别的路径拿走

设页 P（36 个对象）被 `put_cpu_partial(s, P, 1)` 冻结在 CPU 链上，链上只有 P，
`P->inuse == 35`。随后在某次 `put_cpu_partial()` 里，插入前的
`oldpage->pobjects == 14 > s->cpu_partial (13)` 成立，于是 `unfreeze_partials()`
在插入新页之前执行，把 P 解冻。

1. `unfreeze_partials()` 处理 P 时 `new.inuse == 35`、`n->nr_partial >= 5` 成立，
   那么 P 会被 `add_partial(n, P, DEACTIVATE_TO_TAIL)` 放到节点链的尾部，对吗？
   请给出这次调用所在的行。

   **答 1. 是。** `mm/slub.c:2420–2428` 复制计数并清除冻结位。`2430` 中 `!new.inuse` 为假，因此无论 `nr_partial` 是多少，都会走 `2434` 的 `add_partial(n, page, DEACTIVATE_TO_TAIL)`。`1970` 调用 `__add_partial()`，`1959–1961` 将 `nr_partial` 加一并用 `list_add_tail()` 插到链尾。这里用的是解冻成功时的 `inuse`，不是挂链时的 `pobjects`。

2. 从 `unfreeze_partials()` 返回到我们的进程下一次对 P 上的对象调用
   `kfree()` 之间，**有没有任何路径**会把 P 从节点链上摘下来、变成 `c->page`
   或 `c->partial`？请只依据源码回答，并列出所有可能的摘链点（函数 + 行）。

   **答 2. 有。** `mm/slub.c:2439–2440` 返回前已放开节点链表锁，页不会为下一次释放保留。按“从节点 partial 链转入 CPU”这个限定，实际摘链点只有 `acquire_slab():2022` 的 `remove_partial(n, page)`，底层 `1977–1978` 删除链表项并递减 `nr_partial`。`get_partial_node():2050–2068` 在节点锁内调用它，首个成功取得的页在 `2063` 成为 `c->page`，随后取得的页在 `2067` 交给 `put_cpu_partial()`。`___slab_alloc():2828–2832` 取的是 CPU partial 链头，不是另一个节点摘链点。源码允许其他分配介入，不能断定两次操作之间一定发生过摘链。

3. 若 P 已经被 `___slab_alloc()` 摘成 `c->page`，此后对 P 上对象的 `kfree()`
   会走 `if (likely(page == c->page))` 的快路径吗？这条路径是否完全不修改
   `page->inuse` 与 `page->frozen`？

   **答 3. 曾经成为当前页不足以保证走快路径；成功的快路径本身确实不写这两个字段。** `mm/slub.c:3291–3298` 先执行释放钩子，有可能提前返回。进入 `do_slab_free()` 后，`3258–3267` 比较的是释放时所在 CPU 的 `c->page`。相等时，`3268` 接上对象链，`3273–3279` 比较交换 CPU 的 `freelist` 和 `tid`，失败就重新取 CPU 状态。若比较时页不相等，`3282–3283` 转入 `__slab_free()`。这段快路径没有写页计数，也不排除别的 CPU 同时修改页状态。

4. 在 P 是 `c->page` 且其 `c->freelist` 持有若干空闲对象的情况下，什么事件会调用
   `deactivate_slab(s, P, c->freelist, ...)`？请列出全部调用点（函数 + 行），
   并说明其中哪些能由用户态的系统调用序列（`fork`、`mmap`、`futex`、
   `socket`/`sendmsg`、`sched_setattr`、`kill`）间接引起。

   **答 4. 有三处直接传 `c->freelist`，另有一处传局部链的剩余部分。** `mm/slub.c` 中的调用如下：

   | 函数与行 | 调用条件 |
   | --- | --- |
   | `flush_slab():2517` | 刷新 CPU 当前 slab，传 `c->page, c->freelist`。 |
   | `___slab_alloc():2785` | `2775–2786` 节点不匹配，且请求节点具有普通内存；否则改为 `NUMA_NO_NODE` 重试。 |
   | `___slab_alloc():2796` | `2795` 的 `!pfmemalloc_match(page, gfpflags)` 为真。 |
   | `___slab_alloc():2856` | 新取得的页未在 `2843–2844` 转入 `load_freelist`，也未因调试检查失败重试。传 `get_freepointer(s, freelist)`，首对象由 `2857` 返回。 |

   以上条件检查缓存、节点或分配状态。仅凭题列系统调用名称，不能断定某次调用会让指定页进入这些分支。编译 `CONFIG_SLUB_DEBUG=y` 也不能替代 `2843` 对具体缓存的运行时判断。

5. `deactivate_slab()` 第一段把 `c->freelist` 逐个压回 P 并对每个对象
   `new.inuse--`。若 P 的 36 个对象全部已经通过快路径 free 进了 `c->freelist`，
   走到第二段时 `new.inuse` 的值是多少？会不会选中 `M_FREE` 并最终
   `discard_slab()`？请给出第二段里那条判断的原文与行号。

   **答 5. 第二段入口还剩 1，判断时为 0；是否丢弃还取决于节点计数。** 假设链完整、初始页计数为 36 且无并发变化，`mm/slub.c:2257、2273–2282` 只处理有后继的对象，因此第一段归还 35 个，留下最后一个。`2301–2314` 重新读取页计数，归还最后一个时在 `2308` 减到 0。`2316` 原文是 `if (!new.inuse && n->nr_partial >= s->min_partial)`。第二项也为真才在 `2317` 选择 `M_FREE`。`2366–2370` 提交失败会重判，最终提交成功且状态仍为 `M_FREE` 才在 `2375–2377` 调用 `discard_slab()`。

## B. 空页在节点链上的最终归宿

6. 一个 `inuse == 0` 的页若被 `add_partial()` 挂到了节点链上（即第 1 问里
   `n->nr_partial` 当时不足 `min_partial` 的情形），此后**除了**
   `free_partial()` 与 `__kmem_cache_shrink()` 之外，还有没有任何路径会把它
   `discard_slab()`？请列出全部（函数 + 行）。

   **答 6. 若页一直为空且留在节点 partial 链上，没有第三个直接扫描回收点。** 第 1 题的 `inuse` 为 35；这里另设 `inuse == 0` 且入链时节点计数低于阈值。`mm/slub.c:4049–4061` 的 `free_partial()` 和 `4362–4389` 的 `__kmem_cache_shrink()` 都会扫描节点链并移走空页。

   另外三处直接调用分别是 `deactivate_slab():2377`（处理 CPU 当前页）、`unfreeze_partials():2447`（处理从 CPU partial 链解冻的页）和 `__slab_free():3205`（处理本次释放变空的页）。同一物理页被重新取用后可以走这些路径，但它们都不会仅因节点计数增长而回头扫描原先的空页。`1947` 是函数定义。

7. `free_partial()` 与 `__kmem_cache_shrink()` 的调用者分别有哪些？
   （函数 + 行，逐层列到 `kmem_cache_destroy()` / `sysfs` / `slab_out_of_memory()`
   等入口为止。）其中有没有任何一个能由 uid 2000 的系统调用序列间接到达？

   **答 7. `free_partial()` 只有一个直接调用者；`__kmem_cache_shrink()` 在这两个实现文件中有三个直接调用点。** 以下 `S` 指 `mm/slub.c`，`C` 指 `mm/slab_common.c`。

   | 入口 | 内核调用关系 |
   | --- | --- |
   | 缓存销毁 | `kmem_cache_destroy()` 在引用计数降为零后，先调用 `shutdown_memcg_caches()`，成功后调用 `shutdown_cache()`（`C:845–851`）。前者也会对子缓存调用 `shutdown_cache()`（`C:783、806`）。`shutdown_cache()` 调 `__kmem_cache_shutdown()`（`C:551`），后者逐节点调 `free_partial()`（`S:4083–4086`）。 |
   | memcg 缓存销毁 | `memcg_destroy_kmem_caches()` 在 `C:756` 调 `shutdown_cache()`，之后同上。 |
   | 通用收缩接口 | `kmem_cache_shrink()` 在 `C:880` 调 `__kmem_cache_shrink()`。`S:5738–5747` 的 sysfs `shrink_store()` 调用的是这个公开接口。 |
   | memcg 缓存停用 | `C:733` 调 `__kmemcg_cache_deactivate()`，`S:4430` 注册延迟回调 `kmemcg_cache_deact_after_rcu()`，回调在 `S:4413` 调 `__kmem_cache_shrink()`。 |
   | 内存下线通知 | `slab_memory_callback()` 在 `S:4530–4531` 处理 `MEM_GOING_OFFLINE`，调用 `slab_mem_going_offline_callback()`，后者在 `S:4440` 调 `__kmem_cache_shrink()`。 |

   **`slab_out_of_memory()` 不是这里的收缩入口。** `S:2620–2652` 只做告警、统计和输出。上述调用关系本身不能证明 UID 2000 的可达性；题给的编译选项没有给出运行时访问权限、进程安全域或目标缓存的生命周期状态。

## C. 有没有不依赖 `pobjects` / `nr_partial` 的确定性路径

8. 给定一个已知地址的、36 个对象全部已分配的页 P（不在任何链上），只用
   用户态能引起的分配与释放序列（`fork` 产生 `mm_struct` 分配、进程退出产生释放，
   以及 `futex`/`socket`/`sched_setattr` 等不分配该 cache 的调用），
   **源码里是否存在一条必然导致 `discard_slab(P)` 的路径？**
   若有，请写出完整分支序列（每一步的函数 + 行 + 条件求值）；
   若没有，请指出是哪一步的哪个条件无法保证。

   **答 8. 否，题设不足以保证指定页最终被丢弃。** 一个反例是：最后一个对象归还后，页在解冻时已空，但节点仍低于保留阈值。`mm/slub.c:2430–2435` 允许把该空页保留在节点链上。题设没有保证此后发生缓存关闭、收缩或重新取用。`2316` 和 `3175` 的普通空页判断也都包含节点计数条件。知道页地址和初始占用数无法确定这些条件。这里能否定的是题设所称的必然性，不能由此推出这个页永远不会被回收。

9. 上一条里，如果允许我们先做“释放 P 上部分对象”，再让 P 被 `___slab_alloc()`
   取成 `c->page`，再释放其余对象，最后让 `deactivate_slab()` 被调用——这条序列
   能否让 P 在 `deactivate_slab()` 的第二段里满足 `!new.inuse`？请逐段给值。

   **答 9. 仅释放其余原有对象，不能保证 `!new.inuse`。** 题设遗漏了取页那次分配所返回的对象。`mm/slub.c:2821–2825` 将首对象的后继存入 `c->freelist`，把首对象返回给调用者。若该对象仍在用、其余对象全已归还，且没有其他变化，则实际存活对象数为 1。`2257–2283、2306–2314` 两段合计扣除本地空闲对象后，`new.inuse` 仍为 1，`!new.inuse` 为假。第一段结束时的具体计数还取决于是否有本地链尾对象留待第二段处理。题设没有给出各次释放所在的 CPU 或新分配对象的寿命，不能唯一确定每段的数值。

10. `slab_empty` 这个标签所在的那段（`mm/slub.c` 里 `__slab_free()` 末尾）与
    `deactivate_slab()` 的 `M_FREE` 分支，二者对 `prior`（原来的 `page->freelist`）
    的要求是否不同？请分别给出判断表达式。

    **答 10. 两处最终判空表达式相同，前面的控制流不同。** `mm/slub.c:3175–3176` 跳到 `slab_empty` 和 `2316–2317` 选择 `M_FREE` 都检查 `!new.inuse && n->nr_partial >= s->min_partial`，均未直接比较 `prior`。

    `__slab_free()` 中，`3113` 读取 `prior = page->freelist`。`3123` 先判断 `(!new.inuse || !prior) && !was_frozen`，`3125` 再判断 `kmem_cache_has_cpu_partial(s) && !prior`。若走新冻结分支，`n` 仍为空，在 `3156–3172` 返回。因此当该缓存支持 CPU partial 时，能走到 `3175` 的这一轮要求 `prior` 非空；不支持时则没有这一要求。标签下 `3192–3200` 按 `prior` 选择移出哪条链。

    `deactivate_slab()` 的第二段在 `2301–2314` 读取并合并空闲链。`2316` 没有旧链头非空的要求；只有判空和阈值的联合条件失败后，`2318` 才检查合并后的 `new.freelist`。
