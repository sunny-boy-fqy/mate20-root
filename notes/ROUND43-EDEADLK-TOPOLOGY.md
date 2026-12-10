# 第 43 轮：`-EDEADLK` 的正确死锁拓扑，以及回滚后 C2 为何仍超时

> ⚠️ **⚠️ 本文档第七节的"结构性矛盾"结论已被第 44 轮**实测推翻**，
> 栈地址方案是可行的，请以 [ROUND44-STACK-A-WORKS.md](ROUND44-STACK-A-WORKS.md)
> 与 [CURRENT-STATE.md](CURRENT-STATE.md) 为准。**
>
> 第 43 轮第七节断言"载体必须覆盖 waiter，而覆盖只能由已醒来的 C2 做，
> 所以栈方案不可能成立"。**这是错的。** 第 44 轮 v5 实测：`A = stack + 0x3870`
> 完全可行，walk 走到断言、载体数据被读到。反证也很简单：第 31 轮 `selfmutex`
> 确实在 `S+0x3870` 崩过，走的是同一条 walk。
>
> 本文档第一~六节（CVE 定位、`-EDEADLK` 拓扑、C2 超时的源码级解释）仍然成立。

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

---

## 六、追加：矛盾点已经明确 —— 悬空和"醒来"是两件互斥的事

第 4 节列的第 1 条假设本轮查实了**一半**，并且暴露出一个真正的矛盾。

### 6.1 超时路径确实会修复 `pi_blocked_on`

`futex_wait_requeue_pi()` 的收尾（`kernel/futex.c`）：

```c
debug_rt_mutex_free_waiter(&rt_waiter);
/*
 * Fixup the pi_state owner and possibly acquire the lock if we
 * haven't already.
 */
res = fixup_owner(uaddr2, &q, !ret);
if (res)
        ret = (res < 0) ? res : 0;
/* Unqueue and drop the lock. */
unqueue_me_pi(&q);
```

而 `fixup_owner()` 在几种情况下都会调到 `fixup_pi_state_owner()`：

```c
if (q->pi_state->owner != current)
        return fixup_pi_state_owner(uaddr, q, current);
...
if (WARN_ON_ONCE(rt_mutex_owner(&q->pi_state->pi_mutex) == current))
        return fixup_pi_state_owner(uaddr, q, current);
```

`fixup_pi_state_owner()` 会重新建立 owner 关系。**所以 C2 以 `-ETIMEDOUT`
返回时，那个悬空的 `pi_blocked_on` 已经被收拾干净了。**

这就解释了 v4 的实测现象：`C2 survived`、零 OOPS、`panic` 没变 ——
因为等到 C2 执行 `sched_setattr` 的时候，悬空指针早就不存在了。

### 6.2 矛盾就在这里

- **悬空**只由 `rt_mutex_start_proxy_lock()` 的失败路径产生
  （`rtmutex.c:1847`），而这条路径**在第三方 R 的上下文里**执行，
  被清的却是 **R 自己的** `pi_blocked_on`，受害任务 C2 的字段被留下来悬空
- **但 C2 完全不知道这件事**：它仍在 `futex_wait_requeue_pi()` 里睡着，
  没有任何人把它从等待队列里唤醒（第 3 节已说明它没进 `wake_q`）
- C2 唯一的出路是**超时**，而超时路径**必然**会调 `fixup_owner()`
  把悬空修好

也就是说：**"被留下悬空"和"能醒来继续执行"目前是互斥的。**

### 6.3 这三条出路

要让 C2 既保留悬空、又能继续执行，只有三种可能：

1. **让 C2 不是通过超时醒来，而是被别的东西唤醒**
   —— 例如另一个 `FUTEX_UNLOCK_PI` 或 `FUTEX_WAKE` 把它从队列里弄出来。
   但如果它被正常唤醒，`fixup_owner()` 同样会跑。
2. **让 C2 在悬空产生之后、但超时之前就被杀死/打断**，然后由一个
   *同栈*的新线程接手 —— 这条回到第 41 轮的"栈复用"思路，
   但要求新线程拿到同一块 `thread_stack`。
3. **根本不用 `sched_setattr` 去触发 walk**，而是找一个内核会**自动**
   对当前任务走 `rt_mutex_adjust_prio_chain` 的时机。
   例如 C2 醒来后立刻去拿另一把 PI 锁 —— 那时内核会遍历它的
   `pi_blocked_on` 链。而"醒来后去拿锁"这个动作可以发生在
   `fixup_owner()` 之前吗？不能，因为恢复用户态代码已经是之后的事了。

第 3 条是最值得试的：`fixup_owner()` 修的是 `pi_state` 的 owner 关系，
**但它是否一定把 `task->pi_blocked_on` 置回 NULL**，还需要直接核对
`fixup_pi_state_owner()` 的函数体。如果它只改 `pi_state->owner`
而不管 `pi_blocked_on`，那悬空其实**仍然存在**，
那么 v4 里 walk 没触发的真正原因就在别处（比如 `sched_setattr` 的路径）。

**这是下一轮要做的第一件事：把 `fixup_pi_state_owner()` 读到底，
确认它到底动没动 `pi_blocked_on`。**
这决定了整条路线是否还成立。

---

## 七、最重要的发现：一个**根本性的时序矛盾**

第 6 节的"矛盾"我写错了一半（[第 8 节](#八修正超时路径确实会清理但载体写入的时序才是真矛盾) 会纠正），
但继续追下去发现了一个更硬的矛盾，而且它是**结构性的**。

### 7.1 载体和 waiter 在同一块栈上，而且重叠

```
载体缓冲区 : stack + 0x3870 .. 0x3870 + 1288 = 0x3870 .. 0x3d78
rt_mutex_waiter : stack + 0x3bf0 .. 0x3bf0 + 96 = 0x3bf0 .. 0x3c50
```

`0x3bf0` 落在载体偏移 **`0x380`** 处 —— 这正是载体里 `waiter->lock` 的那个位置
（`0x380 + 0x38 = 0x3b8`，与第 32 轮反汇编里的 `#0x38` 对应）。

也就是说：**载体覆盖的就是那个 waiter 本身**。这正是整条利用链的设计基础 ——
用我们的数据盖住内核留下的死 waiter，让 `pi_blocked_on` 解引用到我们控制的内容。

### 7.2 但时序上三件事无法同时成立

要让 walk 解引用我们的数据，必须依次发生：

| # | 事件 | 谁来做 |
|---|---|---|
| 1 | 内核在 `stack+0x3bf0` 放下假 waiter | `FUTEX_WAIT_REQUEUE_PI`（C2 自己） |
| 2 | requeue 失败，waiter 被摘除，`C2->pi_blocked_on` 悬空 | 第三方 R |
| 3 | **用载体覆盖 `0x3870..0x3d78`（含那个死 waiter）** | 必须写 C2 自己的栈 |
| 4 | 对 C2 走 `rt_mutex_adjust_prio_chain` | 任何能 `sched_setattr(C2)` 的人 |

矛盾在于 **第 3 步和第 2/4 步互相排斥**：

- 写自己的内核栈只有一个入口：`ioctl(0xad01)`，它只能由**该栈的所属线程**
  自己执行（`copy_from_user` 到自己的栈帧）
- 但 C2 一旦从 `futex_wait_requeue_pi()` 返回（无论是超时还是被唤醒），
  它就会走到
  ```c
  if (ret && !rt_mutex_cleanup_proxy_lock(pi_mutex, &rt_waiter))
          ret = 0;
  ```
  而 `rt_mutex_cleanup_proxy_lock()` 内有
  ```c
  if (rt_mutex_owner(lock) != current) {
          remove_waiter(lock, waiter);     /* current == waiter->task，清理正确 */
          cleanup = true;
  }
  ```
  **把 `C2->pi_blocked_on` 置回 NULL**，悬空就此消失
- 所以 C2 执行第 3 步的时刻，一定是在悬空被清掉之后 —— 第 4 步再也走不通

反过来，如果设法让 C2 保持睡着（不超时、不被唤醒），那它就无法执行
`ioctl` 去写自己的栈，第 3 步永远做不到。

### 7.3 这不是实现问题，是设计问题

前面几轮的 `selfmutex` / `alias_test` 之所以能跑通，是因为它们把
**`A` 指向了另一个地址**（别名页），载体里只需要放"指向 A 的指针"，
不需要用载体去覆盖 waiter 本身：

```
*(A + 0x10) = x27        <- A 在别名页，这是我们的内存
waiter->lock = A         <- 载体里只写这一个字段
```

而栈地址方案里 `A` 就是载体自己的起点，**必须同时扮演"载体"和"被覆盖的 waiter"**
两个角色，于是撞上了 7.2 的矛盾。

### 7.4 唯一的出路：把 `A` 分离开

要让栈方案成立，必须**让 `A` 不等于载体起始地址**：

- 载体写在 `stack + 0x3870`，其中 `waiter->lock` 位于 `stack + 0x3ba8`
- 若 `A = stack + 0x3ba8`（即 `waiter->lock` 自己的位置），那么
  `*(A+0x10)` 会读到 `stack + 0x3bb8`（载体里可控）
- 于是 `x27 = *(stack+0x3bb8)` 是我们填的值，**可以是任意地址**
- 而断言 `*(x27+0x38) == A` 里的 `A` 变成 `stack+0x3ba8` —— 一个栈地址
- 那么 `*(x27+0x38)` 必须等于这个栈地址，**这要求 `x27+0x38` 处恰好存着它**
  —— 又回到"要么可控、要么已知道"的老问题

**所以栈方案的天花板就在这里**：`A` 必须在载体内部，而载体内部的值
同时也是"被覆盖的死 waiter 的字段"，两个角色互相牵制。

## 八、修正：超时路径确实会清理，但载体写入的时序才是真矛盾

第 6 节的表述不准确，这里更正：

- `fixup_pi_state_owner()` / `unqueue_me_pi()` 里 **`pi_blocked_on` 出现 0 次**（已统计），
  它们只动 `pi_state`，**不碰任务字段**
- 真正清掉悬空的是 `rt_mutex_cleanup_proxy_lock()` → `remove_waiter()`
  （`rtmutex.c:1953`），而那里 `current == waiter->task`，清理是**正确**的
- 所以"超时会把悬空修好"这个结论是对的，但**修它的不是 `fixup_owner`**，
  而是 `rt_mutex_cleanup_proxy_lock`

这处更正很重要，因为它说明：**清掉悬空的是 C2 自己醒来后做的**，
而不是别的路径顺手做的 —— 于是第 7.2 的矛盾才是真矛盾。

## 九、第 43 轮净收获

| 项 | 结果 |
|---|---|
| CVE 确切代码位置 | ✅ `rtmutex.c:1847` `rt_mutex_start_proxy_lock()` |
| `-EDEADLK` 需要第三方 + 闭环 owner 链 | ✅ 实测 |
| C2 超时的源码级原因 | ✅ `else if (ret) { break; }`，C2 从未进 `wake_q` |
| 清掉悬空的确切函数 | ✅ `rt_mutex_cleanup_proxy_lock()`，**不是** `fixup_owner` |
| 父进程可对同 uid 的 C2 调 `sched_setattr` | ✅ 实测返回 0（提高 nice 不需 `CAP_SYS_NICE`） |
| **栈方案的结构性矛盾** | ✅ **载体必须覆盖 waiter，而覆盖只能由已醒来的 C2 做** |

**这是一个真正的设计瓶颈**，不是再调几次时序能解决的。
下一轮应当把精力放在"如何让 `A` 与载体解耦"上，
或者回到已验证可行的别名路径（但那需要 `CAP_SYS_ADMIN` 才有的真实 PFN）。
