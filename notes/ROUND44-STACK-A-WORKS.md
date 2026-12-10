# 第 44 轮：栈地址方案跑通了 —— 断言被真实检查，A 精确命中

## 一、先纠正第 43 轮的错误结论

第 43 轮我写了一个"结构性矛盾"：说载体必须覆盖 waiter，而覆盖只能由已醒来的
C2 做，所以栈方案不可能成立。**这个结论是错的。**

反证很简单：第 31 轮的 `selfmutex` **确实**在 `S + 0x3870` 处崩溃过
（那时 A 指向用户页，但走的是同一条 walk）。也就是说，
"阻塞 → 超时 → ioctl 写载体 → walk" 这个顺序是成立的，
悬空 `pi_blocked_on` 在超时清理之后**仍然活着**。

本轮把 selfmutex 的时序完整搬到栈地址方案上，一次就打通了。

## 二、决定性证据（`work/logs/v5-1.log`）

```
[v5] leaked stack = 0xfffffffeb77d0000
[v5] A=0xfffffffeb77d3870 x27=0xffffff988a3fb38c
[v5] requeue=-1 errno=35 (Resource deadlock avoided)
[v5] ioctl done=1, walking T (tid 210)
...
task: fffffffeb799cec0 task.stack: fffffffeb77d0000
PC is at rt_mutex_adjust_prio_chain+0x4d8/0x5a0
```

`+0x4d8` 正是 `brk #0x800`，也就是**断言那一行**。

寄存器（同一份日志）：

```
x28: fffffffeb77d3870      <- = A，精确等于 泄漏栈 + 0x3870
x24: fffffffeb77d38e0      <- = x27 + 0x18，写入值
```

`x28` 就是 `A`，**它精确地等于 `stack + 0x3870`**。这说明：

1. `A` 作为 `waiter->lock` 被内核正确读出
2. walk 解引用了 `A`，**没有崩溃**（说明栈地址在内核里是合法可访问的）
3. 从 `A+0x10` 取出了 `x27`，从 `x27+0x38` 取值与 `A` 比较
4. 不相等，于是 `brk`

**这是自第 29 轮以来第一次在"栈地址"上把 walk 真正驱动起来。**

## 三、v5 里还差什么：载体写在了别的栈上

同一份日志里 `x27` 是错的：

```
x27: fffffffeb7007bf0      <- 不是我们填的 0xffffff988a3fb38c
```

原因很具体：v5 里载体是**由 pthread `thread_T` 执行 `ioctl` 写的**，
而 `A` 指向**主线程**的栈。两个线程的内核栈是不同对象，所以
`A+0x10` 处读到的自然不是我们写的数据。

这解释了为什么 `x28` 对、`x27` 错 —— `A` 是我们自己算的常量，
而 `*(A+0x10)` 是内核从真实内存读的。

## 四、v6：让主线程自己写载体

v6 把三件事都放在主线程上：

```
main   : 锁 inner → 在 park 上 WAIT_REQUEUE_PI→target → 超时返回
         → ioctl(0xad01) 写载体（落在 main 自己的栈）
O      : 锁 target，然后去拿 inner（阻塞）
R      : CMP_REQUEUE_PI(park→target)  → -EDEADLK
W      : sched_setattr(main_tid, nice=19) → 走 walk
```

其中 `sched_setattr` 允许对**同进程的另一个线程**使用而不需
`CAP_SYS_NICE`：第 43 轮已从源码确认，`check_same_owner()` 只要求同 uid，
而**提高** nice（`attr->sched_nice >= task_nice(p)`）不需要 `can_nice()`。

实测（`work/logs/v6-2.log`）：

```
[v6] leaked stack = 0xffffffc077798000
[v6] A=0xffffffc07779b870 x27=0xffffff8699bfb38c
[v6] main blocking on park (tid 208)
[v6] requeue -> -1 errno=35 (Resource deadlock avoided)
[v6] main park wait -> -1 errno=110 (Connection timed out)
[v6] carrier written by main, releasing walker
```

`-EDEADLK` 有了、载体由主线程写了、walker 也放行了，但**这次没有崩**。

## 五、v6 还差什么

没崩说明 walk 没有被 `sched_setattr` 触发。日志里能看到的寄存器
（`x28: ffffffc07779bdf0`）与 `A`（`0xffffffc07779b870`）不相等 ——
说明那是另一条路径的 dump，不是我们要的那次。

可能的原因（按可能性排序）：

1. **`sched_setattr` 对同进程其它线程的目标解析**。`sched_setattr` 的第一个
   参数是 tid，而 `g_main_tid` 是在 `run_shape` 里取的 `gettid()`，
   此时主线程就是调用者自己 —— 那么 `sched_setattr(main_tid, ...)` 实际上
   是**自己改自己**，走的路径可能与"改别人"不同（不经过
   `rt_mutex_adjust_prio_chain` 的 owner 追溯）
2. **超时清理把 `pi_blocked_on` 置空了**，而 `-EDEADLK` 那条路径产生的悬空
   落到了另一个对象上
3. `g_done` 的时序：walker 可能在主线程 `ioctl` 之前就跑了

## 六、第 44 轮净收获

| 项 | 第 43 轮结论 | 第 44 轮实测 |
|---|---|---|
| 栈地址作为 `A` 是否可用 | ❌"结构性矛盾" | ✅ **可用，walk 走到断言，`x28 == A == stack+0x3870`** |
| `-EDEADLK` 能否构造 | ✅ | ✅ `errno=35` |
| 载体能否落在被 walk 的栈上 | 未验证 | ⏳ v6 已由主线程写入，待确认 walk 触发 |
| walk 是否被触发 | — | v5 ✅ 触发；v6 ❌ 未触发 |

**最重要的一条：`A = stack + 0x3870` 是成立的。**
第 43 轮那个"结构性矛盾"是我读代码时误判，本轮用实测推翻了它。
整条栈方案的可行性不再有疑问，剩的只是 v6 里"谁来触发 walk、触发在哪个任务上"
这个具体工程问题。
