# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核（`kernel/locking/rtmutex.c`、`kernel/sched/core.c`、
`include/linux/rtmutex.h`、`include/chipset_common/linux/hw_pi.h`）。本树行号以
`Code_Opensource/kernel/` 为根。

只问代码本身：哪个条件成立、哪个字段在何时被写、取值是多少。请按“是/否 + 依据的行”
回答。提问方只有源码。

背景（只作为定位用，不必回答）：`sched_setattr()` 会走
`rt_mutex_adjust_prio_chain()`。我们在一个**自己写的假 `struct rt_mutex`** 上跑这条链，
并用逐字节读回的手段观测内核对该结构写了什么。实测结果是：

```
lock->wait_lock        (lock+0x00): 0 -> 0x10001
lock->waiters.rb_root  (lock+0x08): 0 -> 0xfffffff2a2a6bbf0
lock->waiters.rb_leftmost (lock+0x10): <我们填的假 waiter> -> 0xfffffff2a2a6bbf0
lock->owner            (lock+0x18): 保持 0
```

---

## A. `rb_leftmost` 在那个时刻到底是什么

1. `rt_mutex_adjust_prio_chain()` 的 `[7]` 里 `rt_mutex_dequeue(lock, waiter)` 与
   `rt_mutex_enqueue(lock, waiter)` 分别调用什么函数？请给出函数名与行号，并说明
   `rb_leftmost` 在这两个调用里分别由哪一行更新（是 `rb_erase_cached` /
   `rb_insert_color_cached` 内部，还是调用点显式赋值）。
2. 我们在 `[7]` 之后观测到 `rb_leftmost == rb_root.rb_node == 0xfffffff2a2a6bbf0`。
   按源码，这个值最可能是（a）`struct rt_mutex_waiter` 的地址、（b）`struct task_struct`
   的地址、还是（c）别的对象？请依据 `rt_mutex_enqueue()` 实参的来源与
   `container_of`/`RB_ENTRY` 的定义给出判断。
3. 有没有任何情形会让 `rb_root.rb_node` 或 `rb_leftmost` 直接存放**指向
   `struct task_struct` 的指针**（而不是指向某个含 `rb_node` 成员的结构体）？
   若有，请指出是哪条路径、哪一行。

## B. 这条链上到底有没有“取锁”这一步

4. `rt_mutex_adjust_prio_chain()` 里是否存在对 `try_to_take_rt_mutex()` 的调用？
   请给出结论与行号；若没有，请说明 `[6]` 那一段实际只做什么。
5. 在本内核里，`try_to_take_rt_mutex()`（`rtmutex.c:828`）的全部调用点有哪些
   （函数 + 行号）？其中哪些可以被 `sched_setattr()` 间接引起，哪些只能由
   `futex`/`rt_mutex_lock` 等加锁路径引起？
6. 若一条 `rt_mutex_adjust_prio_chain()` 走到了 `[7]`，是否意味着
   `try_to_take_rt_mutex()` 一定**没有**成功？请给出判断依据。

## C. 从这个结构里取一个 task 指针的可能路径

7. 假设我们手里有上面那个 `0xfffffff2a2a6bbf0`（指向某个 `struct rt_mutex_waiter`
   或类似对象），而内核会把它写回我们自己控制的内存。请列出源码里所有会把
   “某个 waiter 的 `task` 字段”或“当前 `task_struct` 指针”写进一个
   `struct rt_mutex`/`struct rt_mutex_waiter` 字段的语句（函数 + 行 + 写入的字段），
   并指出其中哪些发生在 `sched_setattr()` 驱动的链上、哪些不会。
8. `rt_mutex_set_owner()` 的定义与全部调用点是什么？它写入的字段在
   `struct rt_mutex` 里的偏移是多少（按 `include/linux/rtmutex.h` 与 `pahole` 都可能
   不一致，请以源码声明推算并给出字段顺序）？
9. `mark_rt_mutex_waiters()` 的实现是什么？它是否会修改 `lock->owner` 的某些位，
   而 `rt_mutex_owner()` 又如何从该字段还原指针？请给出两个函数的原文与行号，
   并说明在 `owner == NULL` 时，一次加锁尝试后该字段的取值。

## D. 若要在一个我们可控内容的页上完成一次加锁

10. 要让 `try_to_take_rt_mutex()` 在一把我们自己写的 `struct rt_mutex` 上返回真，
    源码要求同时满足哪些条件？请逐条列出（含 `mark_rt_mutex_waiters` 的影响、
    `rt_mutex_owner(lock)` 的判定、`rt_mutex_has_waiters()` 的判定、以及
    `CONFIG_HW_FUTEX_PI` 打开时 `hw_pi_can_steal()`/`rt_mutex_waiter_less()` 的分支）。
11. 上一条的条件里，哪些字段位于 `struct rt_mutex` 与 `struct rt_mutex_waiter` 内、
    因而可以事先写在可控页里？哪些字段必须由内核算出来？
12. 如果目的只是“让内核对一把假 `rt_mutex` 执行 `rt_mutex_set_owner()`”，
    在只用 `sched_setattr`、`futex`、`fork`、`mmap` 这几类系统调用的前提下，
    源码里有没有一条能被调用的路径？若有，请给出完整调用链（函数 + 行）；若没有，
    请指出缺哪一个前提。
