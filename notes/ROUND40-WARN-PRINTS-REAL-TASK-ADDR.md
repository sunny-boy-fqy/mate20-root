# 第 40 轮：`task:` 那一行用的是 `%p` 而不是 `%pK`——WARN 路径也打印真实地址

## 一、线索

第 30 轮的资料里能看到 OOPS 横幅有这一行：

```
task: ffffffeeb7870fc0 task.stack: ffffffeeb7738000
```

一直以为它属于 OOPS，而 OOPS 会杀死任务，所以"读到它也没用"。
本轮回头核对时注意到：**同一份日志里，`WARNING:` 块里也有这一行**。

`work/logs/blind-1.log`：

```
WARNING: CPU: 0 PID: 206 at kernel/softirq.c:154 __local_bh_enable_ip+0x64/0xc0
Modules linked in:
CPU: 0 PID: 206 Comm: exploit VIP: 00 Tainted: G      D         4.14.116 #13
TGID: 206 Comm: exploit
Hardware name: linux,dummy-virt (DT)
task: ffffffeeb7870fc0 task.stack: ffffffeeb7738000      <-- 这里也有
```

而 `WARN` 在 `panic_on_warn == 0`（本内核默认）时**不杀死任务**
（`kernel/panic.c` 里只有 `if (panic_on_warn) { panic(...) }`）。

## 二、更关键的一点：这行用的是 `%p`，不是 `%pK`

在 vmlinux 里搜到的格式串是：

```
%stask: %p task.stack: %p
```

`%p`（不是 `%pK`）在 printk 里**总是打印真实地址**，不受 `kptr_restrict`
影响，也不受 `CAP_SYSLOG` 影响。

也就是说：**只要能让内核走一次 `show_regs()` 类的路径，就会把
`&current->task_struct` 和它的内核栈基址一起打到日志里，
而且值是真的。**

这解释了为什么前几轮的 OOPS 日志里能直接读到栈基址 —— 不是因为
`kptr_restrict=0`，而是因为这行根本没用 `%pK`。

## 三、这条路缺的是什么

已经确认成立的两件事：

1. 该行打印真实地址（格式串 `%p`，vmlinux 里搜到）
2. WARN 不杀任务（`panic_on_warn=0`）

缺的是：**一个 uid 2000 能主动触发、且不依赖崩溃的 WARN。**

本轮试过的候选（`exploit/tools/warn_hunt.c`）：

```
sched_setscheduler(9999)       无 WARN
setpriority(-1000)             无 WARN
sched_setattr(SCHED_DEADLINE)  无 WARN
prctl(PR_SET_MM, 0)            无 WARN
futex(999)                     无 WARN
mbind(...)                     无 WARN（CONFIG_NUMA 未开）
/proc/self/clear_refs 写入      成功但无 WARN
```

没有一个触发 WARN。

另一条更直接的候选 `SysRq`：

```
exploit/tools/sysrq_test.c
[sq] open sysrq-trigger: Permission denied
```

`/proc/sysrq-trigger` 对 uid 2000 也打不开。

## 四、已知会打印该行的 WARN 都不可控

日志里出现过的两个 WARN 点，都是别的故障的**副产品**：

```
kernel/softirq.c:154 __local_bh_enable_ip    WARN_ON_ONCE(in_irq() || irqs_disabled())
kernel/rcu/tree_plugin.h:329 rcu_note_context_switch
```

- 第一个要求 `in_irq() || irqs_disabled()`，用户态进不去
- 第二个是 RCU 状态异常，只在系统已经出问题时出现
- 而且它们都是 `WARN_ON_ONCE`，**每个点只响一次**

所以即便能触发，也只有一次机会（和 OOPS 一样的代价）。

## 五、这个发现的真实价值

它把"拿 task_struct / 栈地址"这条路的**性质**说清楚了：

- 不是"内核不肯告诉我们"，而是"我们没有办法让内核走到那条打印路径"
- 一旦有任何一个可主动触发的 `show_regs()`（WARN、SysRq、hung_task、
  softlockup、debug 接口），地址就白送，而且**不需要 root**

顺带一个直接收益：`%p` 这个事实说明**任何包含该格式串的日志行都可信**，
不必再去纠结 `kptr_restrict` 或 `dmesg_restrict` 对它的影响
（后者仍然管"能不能读日志"，那是另一回事）。

## 六、下一步

要继续在这条线上推，需要找**一个 uid 2000 能触发、且不杀任务的
`show_regs()`/`dump_stack()` 路径**。还没试过的候选：

1. **hung_task 检测**：`khungtaskd` 在任务 D 状态超时后会打印所有阻塞任务
   （`sched_show_task`）。如果我们能让自己进入长时间的 D 状态，
   内核会替我们打印 —— 但 `sched_show_task` 的输出格式是
   `comm state pid ppid flags`，**不含 `task.stack`**，所以这条大概不行
2. **softlockup 检测**：CPU 卡在某一处超过阈值会打印当前任务栈。
   用户态无法让内核 CPU 卡住
3. **`/proc/sys/kernel/hung_task_*` sysctl**：都不可写
4. **某个设备驱动的 ioctl 里有 `WARN_ON`**：需要在 `drivers/` 里搜
   可由 uid 2000 到达的 `WARN_ON_ONCE` 点

第 4 条是唯一还没扫过的方向，下一轮可以做：**在 vmlinux 里枚举
`WARN` 调用点，筛出那些参数不依赖特权状态的**，再逐个看能否从
`/dev/hwlog_exception` 的 ioctl 或 proc 写入路径到达。
