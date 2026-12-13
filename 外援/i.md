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
2. 从 `unfreeze_partials()` 返回到我们的进程下一次对 P 上的对象调用
   `kfree()` 之间，**有没有任何路径**会把 P 从节点链上摘下来、变成 `c->page`
   或 `c->partial`？请只依据源码回答，并列出所有可能的摘链点（函数 + 行）。
3. 若 P 已经被 `___slab_alloc()` 摘成 `c->page`，此后对 P 上对象的 `kfree()`
   会走 `if (likely(page == c->page))` 的快路径吗？这条路径是否完全不修改
   `page->inuse` 与 `page->frozen`？
4. 在 P 是 `c->page` 且其 `c->freelist` 持有若干空闲对象的情况下，什么事件会调用
   `deactivate_slab(s, P, c->freelist, ...)`？请列出全部调用点（函数 + 行），
   并说明其中哪些能由用户态的系统调用序列（`fork`、`mmap`、`futex`、
   `socket`/`sendmsg`、`sched_setattr`、`kill`）间接引起。
5. `deactivate_slab()` 第一段把 `c->freelist` 逐个压回 P 并对每个对象
   `new.inuse--`。若 P 的 36 个对象全部已经通过快路径 free 进了 `c->freelist`，
   走到第二段时 `new.inuse` 的值是多少？会不会选中 `M_FREE` 并最终
   `discard_slab()`？请给出第二段里那条判断的原文与行号。

## B. 空页在节点链上的最终归宿

6. 一个 `inuse == 0` 的页若被 `add_partial()` 挂到了节点链上（即第 1 问里
   `n->nr_partial` 当时不足 `min_partial` 的情形），此后**除了**
   `free_partial()` 与 `__kmem_cache_shrink()` 之外，还有没有任何路径会把它
   `discard_slab()`？请列出全部（函数 + 行）。
7. `free_partial()` 与 `__kmem_cache_shrink()` 的调用者分别有哪些？
   （函数 + 行，逐层列到 `kmem_cache_destroy()` / `sysfs` / `slab_out_of_memory()`
   等入口为止。）其中有没有任何一个能由 uid 2000 的系统调用序列间接到达？

## C. 有没有不依赖 `pobjects` / `nr_partial` 的确定性路径

8. 给定一个已知地址的、36 个对象全部已分配的页 P（不在任何链上），只用
   用户态能引起的分配与释放序列（`fork` 产生 `mm_struct` 分配、进程退出产生释放，
   以及 `futex`/`socket`/`sched_setattr` 等不分配该 cache 的调用），
   **源码里是否存在一条必然导致 `discard_slab(P)` 的路径？**
   若有，请写出完整分支序列（每一步的函数 + 行 + 条件求值）；
   若没有，请指出是哪一步的哪个条件无法保证。
9. 上一条里，如果允许我们先做“释放 P 上部分对象”，再让 P 被 `___slab_alloc()`
   取成 `c->page`，再释放其余对象，最后让 `deactivate_slab()` 被调用——这条序列
   能否让 P 在 `deactivate_slab()` 的第二段里满足 `!new.inuse`？请逐段给值。
10. `slab_empty` 这个标签所在的那段（`mm/slub.c` 里 `__slab_free()` 末尾）与
    `deactivate_slab()` 的 `M_FREE` 分支，二者对 `prior`（原来的 `page->freelist`）
    的要求是否不同？请分别给出判断表达式。
