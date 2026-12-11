# `mm_struct` 释放条件不成立导致后续 slab 回收验证无法开始

## 一、问题陈述

当前研究目标是观察 `mm_struct` 对象释放后，其所在 slab 是否能变空并回到 buddy 分配器。

在授权实验环境中，当前进展和卡点如下：

1. 已能确定目标 `mm_struct` 的位置信息，并可按 slab 对齐推导其所在 slab 的基址；
2. 但目标 `mm_struct` 无法真正释放；
3. 因此目标 slab 无法变空；
4. `shrink` 虽然能改变 partial/cpu_slabs 计数，但不会丢弃仍含未释放对象的 slab；
5. 后续“对象释放后 slab 回收”的验证无法开始。

也就是说，当前卡点不在 slab 丢弃顺序，也不在 per-CPU partial 链表或伙伴合并，而在更前面的对象层：**`mm_struct` 的最后一个引用没有归零，`free_mm()` 没有执行。**

---

## 二、`mm_struct` 的释放语义：`mm_count` 才是对象释放闸门

`mm_struct` 有两个语义不同的引用计数：

- `mm_users`：表示是否仍有任务在使用该地址空间。归零后触发 `__mmput()`，用于拆除地址空间资源。
- `mm_count`：表示对象本身是否仍被持有。只有归零后才执行 `__mmdrop()`，最终调用 `free_mm()` 将对象归还 `mm_cachep`。

简化语义如下：

```c
mmput(mm)   -> mm_users 减一，归零则 __mmput()
mmdrop(mm)  -> mm_count 减一，归零则 __mmdrop() -> free_mm()
```

`__mmput()` 末尾只减少一次 `mm_count`。如果还有其他持有者，对象不会立即释放。

因此：

- `mm_users = 0` 只说明地址空间资源可以拆除；
- `mm_count = 0` 才说明对象可以回到 slab；
- 只要 `mm_count` 还有一份未归还，`free_mm()` 就不会发生，目标 slab 就不可能因该对象而变空。

---

## 三、`mm_count` 的常见来源：内核线程的 `active_mm` 借用

上下文切换时，如果下一个任务是内核线程（`next->mm == NULL`），内核会让它借用上一个任务的 `active_mm`，并增加 `mm_count`：

```c
if (!mm) {
    next->active_mm = oldmm;
    mmgrab(oldmm);      /* mm_count++ */
    enter_lazy_tlb(oldmm, next);
}
```

在 arm64 上，这种借用主要是记账行为，内核线程并不实际使用该用户地址空间，但 `mm_count` 的增加是真实的。

归还发生在后续调度路径中。例如 `finish_task_switch()` 在条件满足时执行：

```c
if (mm)
    mmdrop(mm);
```

关键点是：如果某个内核线程借用了该 `mm` 后长期处于睡眠状态，或者没有再次经历相应调度路径，这份引用就可能延迟归还。多个 CPU 上出现内核线程借用时，`mm_count` 可能对应多份引用；经过调度扰动后可能下降，但最后一份不一定立即消失。

此外，任务退出路径和异步 `mmput_async()` 路径也可能造成释放时机延迟，需要结合实验现象区分。

---

## 四、对象回到 slab 后仍需满足 SLUB 丢弃条件

即使 `mm_count` 归零、`free_mm()` 已执行，目标 slab 也不一定立即回到 buddy 分配器。SLUB 在释放对象时会根据 `inuse`、`frozen`、`nr_partial`、`min_partial` 等条件决定是否将空 slab 放入 partial 链表或丢弃。

`__kmem_cache_shrink()` 会扫描 partial 链表并丢弃全空 slab，但前提是目标 slab 中所有对象都已释放。如果该 slab 内仍存在其他未释放对象，`shrink` 不会丢弃它。

因此必须区分两个层次：

1. **对象层**：`mm_count` 是否归零，`free_mm()` 是否执行；
2. **slab 层**：目标 slab 是否全空，是否满足 `discard_slab()` 条件。

当前实验现象表明，问题主要卡在第 1 层；第 2 层的讨论只有在对象层释放已经发生的前提下才有意义。

---

## 五、当前实验现象

在受控实验中观察到：

- `mm_users` 可降为 0；
- `mm_count` 初始可能大于 1，经过调度扰动后可下降；
- 但最后 1 个引用可能长时间不消失；
- `shrink` 能改变 partial/cpu_slabs 计数，但目标 slab 不是全空，因此未被丢弃；
- `mm_struct` 仍留在 slab 中，`slabs/total_objects` 基本不变；
- 后续“对象释放后 slab 回收”的验证无法开始。

初步判断是：最后一份 `mm_count` 可能挂在以下来源之一：

1. 某个曾借用 `active_mm` 的内核线程尚未再次经历归还路径；
2. `mmput_async()` 的 workqueue 回调尚未执行；
3. 调试接口或其他内核路径持有的临时引用；
4. 目标 slab 中仍有其他对象未释放，导致 slab 层无法丢弃。

需要把“最后一份引用来源”和“目标 slab 是否全空”分开验证。

---

## 六、问题准确落点

问题落点可以概括为以下语义：

```c
if (!mm) { next->active_mm = oldmm; mmgrab(oldmm); }   /* 借 */
...
if (!prev->mm) { prev->active_mm = NULL; rq->prev_mm = oldmm; }  /* 记下 */
/* finish_task_switch(): mmdrop(rq->prev_mm) */        /* 等内核线程再被调度 */
```

只要有一个内核线程在某个 CPU 上借过这个 `mm` 后长期睡眠，这份引用就可能一直挂着。普通的调度扰动只能增加“CPU 切走过”的概率，不能保证“那个借过它的内核线程再被调度一次”，因此 `finish_task_switch()` 中的 `mmdrop(rq->prev_mm)` 不一定执行。

另一种可能是最后一份挂在 `mmput_async()` 的 workqueue 回调上，尚未执行。

因此，当前需要回答的不是“如何丢弃空 slab”，而是：

1. 最后一份 `mm_count` 究竟来自哪里；
2. 该持有者的归还条件是什么；
3. 在受控实验条件下，如何可靠观察并验证该引用归零；
4. 如果该路径在当前条件下不稳定，是否有其他更适合研究对象生命周期的内核对象或验证路径。

---

## 七、待验证问题

### 1. 引用计数归零条件

如何可靠识别最后一份 `mm_count` 的持有者，并验证其归还时机？可考虑：

- 通过内核跟踪或调试信息观察 `mmgrab/mmdrop` 的调用路径；
- 检查是否存在长期睡眠的内核线程持有 `active_mm` 借用；
- 检查 `mmput_async()` 的 workqueue 回调是否已执行；
- 在单 CPU、受控调度条件下观察引用计数变化，减少并发干扰；
- 区分“引用尚未归还”和“引用已归还但 slab 未丢弃”。

### 2. slab 丢弃条件

在对象释放后，如何确认目标 slab 是否全空？需要区分：

- 目标对象已归还 slab，但 slab 中还有其他对象；
- 目标对象尚未归还 slab；
- slab 已空但处于 frozen 或 partial 状态，尚未满足丢弃条件。

### 3. 替代研究载体

如果 `mm_struct` 回收路径在当前实验条件下不稳定，是否可以选择其他内核对象进行生命周期研究？评估维度应包括：

- 分配缓存是否独立；
- 对象大小与 slab 对齐是否稳定；
- 是否存在可观测的引用计数或回收路径；
- 是否适合在授权实验环境中进行重复验证。

---

## 八、结论

当前卡点不在 slab 丢弃顺序，而在 `mm_struct` 的对象层释放尚未完成。`mm_users = 0` 只说明地址空间资源可以拆除，不代表对象会回到 slab。`mm_count` 才是 `free_mm()` 的闸门。

因此，需要优先确认最后一份 `mm_count` 的来源与归还条件；只有对象真正归还 `mm_cachep` 后，才有必要继续分析目标 slab 是否全空以及 `shrink` 是否能将其丢弃。
