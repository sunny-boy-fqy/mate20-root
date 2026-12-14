# G1 候选 (ii)：erec carrier 扫描的安全分析（2026-12-14）

## 1. 错猜偏移时链读到什么（源码级，4.14.116 本树）

入口是 `sched_setattr(W)` → `__sched_setscheduler` → `rt_mutex_adjust_pi(W)`
（`kernel/locking/rtmutex.c:1157`）：

1. `waiter = task->pi_blocked_on`：**固定**的（悬空但地址合法的）W 内核栈地址；
   我们无法移动它——erec 拷贝把 payload 放在同线程同一栈区的固定位置，所以
   **stale waiter 地址处永远读到 payload 的同一个物理下标**（真正的 `GL_WAITER_OFF`）。
   扫描时“改候选偏移 X”只是改我们把它当作 fake waiter 的位置，**不改 stale 地址处的内容**
   ——除非 X 恰好等于真值。
2. 第一个读 payload 的指令是 `rt_mutex_waiter_equal(waiter, task_to_waiter(task))`：
   只读 `waiter->prio`（+0x50，4 字节）和（仅当 dl_prio）`waiter->deadline`（+0x58）——**不解引用**。
3. 若不等价（错猜的典型情况）：`next_lock = waiter->lock` 读 +0x38（payload 字），
   然后进 `rt_mutex_adjust_prio_chain(task, MIN_CHAINWALK, NULL, next_lock, NULL, task)`：
   - `if (next_lock != waiter->lock)` 仅比较；
   - `[4] lock = waiter->lock`；`[5] raw_spin_trylock(&lock->wait_lock)` ⇒ **第一次解引用 payload 指针**
     （`lock+0` 当自旋锁，且 `lock+0x18` 当 owner 读）；
   - `[7] rt_mutex_dequeue/enqueue(lock, waiter)` ⇒ `rb_erase_cached(&waiter->tree_entry, …)`
     把 `waiter+0x00/+0x08/+0x10` 当 rb 节点：`parent = value & ~3` 后
     `parent->rb_left/right` 的比较与**写入** ⇒ **第二次解引用 payload 指针（还会写）**；
   - `[9] if (!rt_mutex_owner(lock)) … wake_up_process(rt_mutex_top_waiter(lock)->task)`
     ⇒ 若 top_waiter 非空，把 `waiter->task`（+0x30，payload 字）当 task_struct 唤醒
     ⇒ `p->sched_class(+0x150)->…` **第三次解引用（必然 panic 的典型）**。
   
⇒ 结论：**错猜会真的把 payload 里的假指针当内核指针解引用，并可能写、并可能 wake_up_process
一个伪造 task**。lead 的担心成立。

## 2. “让任意 8 字节相位的假 waiter 都自洽”是**数学上不可能**的

设 payload 为 8 字节对齐的字序列 `w[i]`。对“窗口起点 s”要满足
`w[s+0x38] == L_fake_lock`（waiter->lock）且 `w[s+0x30] == T_fake_task`（waiter->task）。
相邻相位 `s+8` 的要求给出 `w[s+0x38] == w[(s+8)+0x30] == T_fake_task`。
两式合并 ⇒ `L_fake_lock == T_fake_task`，而这两个必须指向不同结构（lock 的 +0/+0x18 与
task 的 +0x150 语义不同）⇒ 矛盾。**不存在一个填充能让所有相位都安全**（周期填充同理：
周期 P 也需覆盖 P/8 个相位，同样冲突）。

## 3. 可行的替代思路（需要 review 拍板）

A. **相位外部确定**：先通过一条泄漏把“栈相位”降为已知（例如拿到 W 的 `task->stack` 或
   任何一个指向该栈的线性地址；KernelSnitch 目前只泄漏 mm）。有相位后只需 1 次对齐写入。
B. **可读侧信道做差分，且把错猜路径做成"绝不 wake/绝不写"**：
   - 观察量：S1 数据页在 walk 后是否被改（recv/MSG_PEEK 可读）；命中（[3'] 早退）不改 S1，
     错猜（[7]）会改 S1 ⇒ 有差分。
   - 但错猜路径仍有 §1 的两次解引用与一次 wake，**必须让它们落空且安全**：
     `lock = S1` 内假 lock（owner=0 ⇒ 走到 [9]）；`tree_entry` 指向 S1 内零区（rb_erase 写 S1）；
     `[9]` 的 `wake_up_process(top_waiter->task)` —— 需要让 `top_waiter == NULL` 或 task 合法，
     而 [7] 恰好会把 waiter 变 top ⇒ 除非 lock->waiters 预置一个"更小"的假 waiter 且其 task
     指向合法 task_struct（需要一个已知 task 地址 = 需要 slide，循环依赖）。
C. **接受一次受控测试**：真机上用 1 次候选偏移直接测（错则 panic 重启，KASLR 重随机），
   靠重启重试收敛——与"零操作/少 panic"的纪律冲突，需要用户明确同意。
D. **换通道**：用路线 B 的 pipe 读先拿到任意内核读（读 W 的内核栈直接量出 waiter 地址），
   再回到 A。B 的读需要先写(改 pipe->page)……但其 bootstrap 若可用则是确定性的。

**结论**：候选 (ii) 不能按"自洽填充"实现；G1 仍未关闭。建议优先 A/D（引入一个泄漏/读通道
把相位变已知），否则只能走 C（用户批准的真机单次试探）。
