# 第 43 轮：`-EDEADLK` 的正确死锁拓扑，以及回滚后 C2 为何仍超时

## 一、先钉死 CVE 的确切代码位置

前几轮只知道"`remove_waiter` 清错了对象"。本轮把它定位到**具体调用点**。

`remove_waiter()` 有四个调用者，只有一个是错的：

| 行 | 调用者 | `current` vs `waiter->task` | 对错 |
|---|---|---|---|
| 1308 | `rt_mutex_slowlock()` 的失败路径 | **相同**（自己等自己） | 正确，无害 |
| 1847 | `rt_mutex_start_proxy_lock()` | **不同**（替别人排队） | **错！CVE 就在这里** |
| 1953 | `rt_mutex_timed_futex_lock()` 之类 | 视情况 | — |

1847 处的代码：

```c
int rt_mutex_start_proxy_lock(struct rt_mutex *lock,
                              struct rt_mutex_waiter *waiter,
                              struct task_struct *task)   /* <- 别人 */
{
        int ret;
        raw_spin_lock_irq(&lock->wait_lock);
        ret = __rt_mutex_start_proxy_lock(lock, waiter, task);
        if (unlikely(ret))
                remove_waiter(lock, waiter);   /* 内部清 current->pi_blocked_on */
        raw_spin_unlock_irq(&lock->wait_lock);
        return ret;
}
```

调用者是 `futex_requeue()`（`kernel/futex.c:2264`）：

```c
ret = rt_mutex_start_proxy_lock(&pi_state->pi_mutex,
                                this->rt_waiter,
                                this->task);       /* 被 requeue 的那个任务 */
```

`this->task` 是**等在 `uaddr1` 上的那个任务**，而执行 requeue 的是
`FUTEX_CMP_REQUEUE_PI` 的**调用者**——两者不同。所以：

- `current->pi_blocked_on` 被清掉（本来不该在这里清）
- **`this->task->pi_blocked_on` 保持指向那个已被 `rt_mutex_dequeue` 摘除的 waiter**

这就是悬空指针的来源。

## 二、`-EDEADLK` 必须由"第三方"发起（本轮实测确认）

第 42 轮 v3 的设计里，**父进程**既持有 `target` 又去 requeue，结果：

```
[v3] parent CMP_REQUEUE_PI -> -1 errno=35 (Resource deadlock avoided)
[v3] C2 park wait -> -1 errno=110 (Connection timed out)     <-- C2 超时！
```

父进程拿到了 `-EDEADLK`，但 **C2 超时返回**。说明 `-EDEADLK` 处理的是
**别的** waiter（父进程自己那条链），而不是 C2 的。

第 43 轮 v4 改成三方拓扑：

```
C2 (victim) : 拥有 inner，然后在 park 上 WAIT_REQUEUE_PI -> target
P  (owner)  : 拥有 target，然后去拿 inner（阻塞，因为 C2 持有）
R  (parent) : CMP_REQUEUE_PI(park -> target)
```

推理依据是 `__rt_mutex_start_proxy_lock()` 的死锁检测会沿 owner 链走：
R 处理 C2 的 waiter 时，`target` 的 owner 是 P，P 阻塞在 `inner` 上，
而 `inner` 的 owner 正是 C2 —— 链闭合成环，于是返回 `-EDEADLK`。

**这样 `-EDEADLK` 才真正是"为了 C2 的 waiter"而产生的。**

实测（`work/logs/v4-1.log`）：

```
[v4] leaked stack = 0xffffffc9f76f0000
[v4] C2 owns inner, A=0xffffffc9f76f3870
[v4] parent CMP_REQUEUE_PI(park->target)
[v4] parent requeue -> -1 errno=35 (Resource deadlock avoided)
[v4] C2 park wait -> -1 errno=110 (Connection timed out)
[v4] C2 carrier written, sched_setattr on self
[v4] C2 survived
```

**`-EDEADLK` 出现了，但 C2 仍然是 `ETIMEDOUT`。**

## 三、为什么 C2 还是超时——已定位到内核源码

`futex_requeue()` 的循环（`kernel/futex.c:2222`）：

```c
plist_for_each_entry_safe(this, next, &hb1->chain, list) {
        if (task_count - nr_wake >= nr_requeue)
                break;
        ...
        ret = rt_mutex_start_proxy_lock(&pi_state->pi_mutex,
                                        this->rt_waiter, this->task);
        if (ret == 1) {
                requeue_pi_wake_futex(this, &key2, hb2);
                drop_count++;
                continue;
        } else if (ret) {
                this->pi_state = NULL;
                put_pi_state(pi_state);
                /* We stop queueing more waiters and let user space deal with
                 * the mess. */
                break;                       /* <-- 关键：直接跳出，不唤醒 */
        }
        requeue_futex(this, hb1, hb2, &key2);
        drop_count++;
}
```

`ret` 非 0 且非 1 时走 `else if (ret)`：**清 `pi_state`、`break`**。

`break` 之后只做 `wake_up_q(&wake_q)` —— 而 `wake_q` 里放的是
`mark_wake_futex()` / `requeue_pi_wake_futex()` 加进去的条目。
C2 走的是 `else if (ret)` 分支，**从来没有被加进 `wake_q`**。

于是：C2 的 waiter 被 `rt_mutex_dequeue` 摘掉了（在
`__rt_mutex_start_proxy_lock` 内部），它的 `pi_blocked_on` 悬空了，
但**没有人唤醒它**。它只能等到自己的 `FUTEX_CLOCK_REALTIME` 超时
（v4 里设的是 5 秒），从 `futex_wait_requeue_pi` 里以 `-ETIMEDOUT` 返回。

**这正好就是我们想要的状态**：C2 醒来时，`pi_blocked_on` 是悬空的。
它随后写载体、调 `sched_setattr` —— 实测这两步都执行了
（`C2 carrier written`、`C2 survived`），**但 walk 没有崩，也没有写入**。

## 四、所以现在的真正问题变成：walk 为什么没被触发

`C2 survived` 说明 `sched_setattr` 返回了、没触发 `rt_mutex_adjust_prio_chain`。

可能的原因（下一轮要逐条排除）：

1. **超时路径把它清干净了**。C2 是以 `-ETIMEDOUT` 从
   `futex_wait_requeue_pi` 返回的。看 `kernel/futex.c` 里
   `futex_wait_requeue_pi()` 的收尾：

   ```c
   if (res == -ETIMEDOUT)
           ... 可能调用 fixup_pi_state_owner() 或清理 rt_waiter
   ```

   如果超时路径顺手修好了 `pi_blocked_on`，悬空就不存在了 ——
   那就必须让 C2 以 `-EDEADLK`（而不是超时）返回。

2. **`sched_setattr(0, ...)` 走的路径不看 `pi_blocked_on`**。
   第 42 轮已确认窗口：`selfmutex` 用同样的调用**能**触发 walk，
   但那是"同进程内 pthread 阻塞在 futex 上"的情形。
   C2 这里是主线程，阻塞已经结束，可能状态不同。

3. **载体里的 `A` 算错了**：C2 假设自己的栈 == 泄漏的 s1。
   第 41 轮实测复用是 3/7，**本轮可能没命中**。
   如果是这个原因，`A` 会指向一块无关内存，walk 会崩（但实测零 OOPS），
   所以**这一条基本可以排除** —— 没崩说明 walk 根本没跑。

## 五、第 43 轮净收获

| 项 | 结果 |
|---|---|
| CVE 的确切代码位置 | ✅ `rt_mutex.c:1847`，`rt_mutex_start_proxy_lock()` |
| `-EDEADLK` 的正确拓扑 | ✅ 必须第三方发起，且构成 P→inner(C2) 闭环 |
| 回滚后 C2 为何不醒 | ✅ 源码级：`else if (ret) { break; }` 不把 C2 放进 `wake_q` |
| C2 醒来后能否继续 | ✅ 实测可以（写了载体、调了 `sched_setattr`） |
| walk 是否被触发 | ❌ 没有（零 OOPS，`C2 survived`） |

下一轮的唯一目标：**让 `sched_setattr` 真正走进 `rt_mutex_adjust_prio_chain`**。
最可能的原因是我在第 4 节列的第 1 条 —— 超时路径把状态修好了，
所以要让 C2 以 `-EDEADLK` 而不是 `-ETIMEDOUT` 返回。
