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

---

## 七、第二轮候选也全部失败（记录以免重复）

`exploit/tools/warn_hunt2.c` 又试了一批常见的"非特权代码里会 WARN"的路径：

```
[w2] RLIMIT_NPROC exhaustion (fork until EAGAIN)    -> forked 200，无 WARN
[w2] mmap 1TiB then touch (ENOMEM path)             -> ENOMEM，无 WARN
[w2] pipe stress                                     -> 无 WARN
[w2] sched_setaffinity(cpu 9999)                     -> EINVAL，无 WARN
[w2] prctl(op 1..69, 垃圾参数)                        -> 无 WARN
```

再加上第一轮的 `sched_setscheduler(9999)`、`setpriority(-1000)`、
`sched_setattr(SCHED_DEADLINE)`、`prctl(PR_SET_MM)`、`futex(999)`、
`mbind`、`/proc/self/clear_refs` —— **全部没有触发 WARN**。

这说明本内核在这些"明显该有 WARN_ON"的地方都没有放 WARN
（或者被厂商裁掉了），用户态能碰到的面比通常的发行版内核小得多。

## 八、诚实的状态评估

这个发现目前是**"机制成立、触发点没找到"**：

| 环节 | 状态 |
|---|---|
| `"%stask: %p task.stack: %p"` 用 `%p`，总是打印真实地址 | ✅ vmlinux 里搜到格式串 |
| WARN 在 `panic_on_warn=0` 时不杀任务 | ✅ 源码确认 |
| WARN 输出里确实含这一行 | ✅ 日志证据（`blind-1.log`） |
| 找到一个 uid 2000 可主动触发的 WARN | ❌ 两轮共 13 个候选全部失败 |

所以它还不能算作可用能力。要把它变成能力，需要的是一条
**确实走到 `show_regs()` 或 `dump_stack()` 的非特权路径**。

## 九、还剩下的、值得一试的具体点

1. **`/dev/hwlog_exception` 的 ioctl 走 `copy_from_user` + 一堆日志操作**，
   如果给它一个**未对齐或超长**的指针，`erecovery_write_from_kernel`
   里可能有 `WARN_ON`。本轮只查了 `erecovery_*.c` 与 `hwlogger/*.c`
   里没有 `WARN_ON`，但没查它调用的通用函数（printk 内部、
   `vmalloc` 边界等）
2. **`ioctl(0xad02)` 读空缓冲区会永久阻塞**（第 35 轮实测），
   而阻塞的任务如果被 `khungtaskd` 判定超时，内核会打印它的信息。
   但 `sched_show_task()` 的格式不含 `task.stack`，所以大概不行 ——
   除非本内核的 hung_task 打印路径也改过（`task:` 这个格式串就是厂商加的，
   值得确认它到底被谁调用）
3. **直接找那个格式串的调用者**：vmlinux 里没有对该 `.rodata` 地址的
   绝对引用（第 40 轮试过，0 处），说明是用 `adrp`+`add` 相对寻址的。
   下一轮可以对整个 `.text` 做一次**指令级扫描**，找出所有
   计算出 `0xffffff8009afb058` 的 `adrp/add` 组合，从而定位
   **究竟是哪个函数在打印这一行**。

第 3 条是最直接的：知道谁打印它，就知道该往哪个方向去触发。
这是一个纯离线分析，不需要真机，适合下一轮做。

---

## 十、完整调用链已定位：`__do_user_fault → __show_regs → show_regs_print_info`

第 8 节说"下一轮应当在 `.text` 里扫描 `adrp/add` 找出谁打印这一行"。
本轮做了，一路追到了底。

### 10.1 唯一的打印点

对整个镜像（199 个 `.text*` 段、共 22.7 MB）做 `adrp`+`add` 配对扫描，
找出所有计算出 `0xffffff8009afb058`（那个格式串）的位置：

```
sites computing the format string: 1
  0xffffff8008125f90  in show_regs_print_info
```

**只有一个**。反汇编：

```asm
show_regs_print_info:
  bl   dump_stack_print_info
  mrs  x2, sp_el0              ; x2 = current  (arm64: sp_el0 保存 current)
  ldr  x3, [x2, #32]           ; x3 = current->stack   (task_struct.stack = 0x20)
  mov  x1, x19                 ; x1 = regs
  adrp x0, 0xffffff8009afb000
  add  x0, x0, #0x58           ; "%stask: %p task.stack: %p"
  bl   printk
```

所以这行打印的正是 **`current`（task_struct）与 `current->stack`**。
`sp_el0` 在 arm64 上保存当前 `task_struct` 指针，`+0x20` 就是 `stack` 字段 ——
与第 36 轮 DWARF 得到的偏移一致。

### 10.2 谁调用它

```
BL sites targeting show_regs_print_info: 1
  0xffffff8008085fc0  in __show_regs
```

`__show_regs` 的调用者：

```
callers of __show_regs:
  0xffffff8008086200  in show_regs
  0xffffff800808ba44  in bad_el0_sync
  0xffffff8008099094  in __do_user_fault
```

**`__do_user_fault` 是用户态缺页处理路径。** 它的打印条件是
（`arch/arm64/mm/fault.c:306`）：

```c
if (unhandled_signal(tsk, sig) && show_unhandled_signals_ratelimited()) {
        ...
        __show_regs(regs);
}
```

也就是说：**一个没有信号处理器的用户态段错误**，在
`show_unhandled_signals` 打开时，会把 `task: <current> task.stack: <stack>`
打进内核日志 —— **完全不需要任何特权，也不需要让内核崩溃**。

### 10.3 但 `show_unhandled_signals` 默认是 0

`show_unhandled_signals` 由 `CONFIG_SYSCTL_EXCEPTION_TRACE` 暴露为
`/proc/sys/debug/exception-trace`（`0644`）。实测：

```
[sg] exception-trace = 0
[sg] child about to fault at 0x12345000
[sg] child exited status=0xb signal=11
[sg] parent still alive, uid=2000
（日志里没有 task: 行）
```

子进程确实因 SIGSEGV（signal 11）死了，但因为 `exception-trace = 0`，
内核没有 dump 寄存器，`task:` 行也就没出现。

再看 uid 2000 能不能把它打开：

```
[et] current exception-trace = 0
[et] /proc/sys/debug/exception-trace          open: Permission denied
[et] /proc/sys/kernel/print-fatal-signals     open: Permission denied
[et] after: exception-trace = 0
```

**不可写。**

## 十一、这一轮把"最后一环"彻底查清了

| 环节 | 结论 |
|---|---|
| `task:` 行的格式串 | `"%stask: %p task.stack: %p"`（`%p`，真实地址） |
| 唯一的打印函数 | `show_regs_print_info`（全镜像仅 1 处引用） |
| 它打印什么 | `current` 与 `current->stack`，正是我们要的两个值 |
| 上游调用者 | `__show_regs` ← `show_regs` / `bad_el0_sync` / `__do_user_fault` |
| 最易触发的入口 | `__do_user_fault`：一个没有 handler 的用户态 SIGSEGV |
| 触发的前置条件 | `show_unhandled_signals != 0` |
| 该条件当前值 | **0**（`/proc/sys/debug/exception-trace = 0`） |
| uid 2000 能否改 | **不能**（`EACCES`） |

**所以这条路是"差一个开关"**：机制完全成立、入口完全可达（一个故意的
段错误）、打印的内容正是最想要的两个地址，唯一的阻碍是那个 sysctl 默认关闭
且我们改不了。

真机上这个 sysctl 的值未知 —— 有些发行版/厂商镜像默认开 `1`。
如果真机上是 1，那么**攻击者只要故意制造一次未处理的段错误，
就能从日志里拿到自己的 `task_struct` 和内核栈基址**，配合第 39 轮的
`cap_effective = P` 构造，一次写即可提权。

这条应当列入**真机待验清单**的第一位。
