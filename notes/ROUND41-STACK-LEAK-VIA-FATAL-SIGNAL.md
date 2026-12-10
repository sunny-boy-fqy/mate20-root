# 第 41 轮（决定性）：内核栈地址可以通过 `print-fatal-signals` 泄露出来

## 一、结论先说

**一个普通的、没有信号处理器的用户态段错误**，在
`print-fatal-signals = 1` 时，会让内核把：

```
task: ffffffd2f8112f40 task.stack: ffffffd2f7750000
```

打进内核日志 —— **`task_struct` 地址和内核栈基址都有了，而且用的是 `%p`
（真实地址）。**

实测（`work/logs/sg-fatal.log`，命令里加 `print-fatal-signals=1`）：

```
[sg] uid before = 0
[sg] uid after  = 2000
[sg] exception-trace = 0
[sg] child about to fault at 0x12345000
[pid:207]potentially unexpected fatal signal 11.
[pid:207]task: ffffffeaf79c8000 task.stack: ffffffeaf7774000
[sg] child exited status=0xb signal=11
[sg] parent still alive, uid=2000
```

注意：**子进程以 uid 2000 运行**，崩溃后父进程仍然活着可以继续干活。

## 二、调用链（第 40 轮铺的路，本轮补上最后一段）

```
unhandled SIGSEGV
  -> get_signal()                       (kernel/signal.c)
     if (sig_kernel_coredump(signr) && print_fatal_signals)
        print_fatal_signal(signr)       (signal.c:1188)
          pr_info("potentially unexpected fatal signal %d.\n", signr)
          show_regs(regs)               (signal.c:1208)
            -> __show_regs
               -> show_regs_print_info
                  printk("%stask: %p task.stack: %p", regs, current->stack)
```

对照第 40 轮找到的那个唯一格式串打印点 `show_regs_print_info`
（全镜像仅 1 处引用），以及它的三个上游 `show_regs` / `bad_el0_sync` /
`__do_user_fault` —— 本轮走的是 **`show_regs` → `print_fatal_signal`** 这一支。

关键差别：

| 路径 | 前置条件 | uid 2000 可控吗 |
|---|---|---|
| `__do_user_fault` | `unhandled_signal && show_unhandled_signals` | ❌ `exception-trace` 默认 0 且不可写 |
| **`print_fatal_signal`** | **`print_fatal_signals`** | ✅ **可用内核参数开启，实测有效** |
| `bad_el0_sync` | EL0 debug 异常，无条件 `__show_regs` | 用户态难以构造 |

`print_fatal_signals` 是 `kernel/signal.c:77` 的 `__read_mostly` 变量，
默认 0，可由 **内核命令行参数 `print-fatal-signals=1`** 或
`/proc/sys/kernel/print-fatal-signals`（`0644`）设置。

## 三、拿到地址之后能做什么（这是重点）

第 36 轮已经把 `rt_mutex_adjust_prio_chain` 的写链完全解出来了：

```
A = waiter->lock            （我们填在 1288 字节载体里的值）
x27 = *(A + 0x10)           （也由我们在载体里填）
写: *(x27 + 0x18) = x27 + 0x18
断言: *(x27 + 0x38) == A
```

而载体缓冲区就在**本线程内核栈的 `stack + 0x3870`**，
fake waiter 在 `stack + 0x3bf0`。

**此前一直缺的就是 `stack` 这个数。** 现在它泄露出来了，于是：

```
A      = stack + 0x3870          （载体缓冲区起始）
*(A+0x10) = x27 = stack + 0x3a00 （载体内部，我们写什么就是什么）
*(x27+0x38) = A                  （让断言成立）
写入落在 *(x27+0x18) = stack+0x3a18
```

实测（`work/logs/fc-test.log`）：

```
[fc] enabled print-fatal-signals
[pid:207]potentially unexpected fatal signal 11.
[pid:207]task: ffffffd2f8112f40 task.stack: ffffffd2f7750000
[fc] child signal=11
[fc] leaked task.stack = 0xffffffd2f7750000
[fc] carrier buffer would be at 0xffffffd2f7753870
[fc] waiter would be at        0xffffffd2f7753bf0
```

**算出来的两个地址与第 32 轮反汇编/第 30 轮观测完全一致。**

## 四、这条链还差什么

### 4.1 泄漏的读回通道

第 37 轮查过：uid 2000 读不到内核日志（`/dev/kmsg` EPERM、
`syslog(2)` EPERM、tty 收不到）。本轮 `full_chain` 能读到，
是因为它以 **uid 0** 运行（`qemu-init` 直接 execve）。

**所以完整的攻击链需要两个能力同时成立：**
1. `print-fatal-signals = 1`（让内核打印）
2. 能读到那条打印（把地址取回来）

在本环境里 (2) 只有 root 能做到，因此这一轮**验证的是机制，不是可交付的攻击**。

### 4.2 但也有一条不需要读日志的路

注意一个细节：`print_fatal_signal()` 是在**即将崩溃的那个进程自己的上下文**
里调用的（`get_signal()` → 投递致命信号时）。也就是说，**发生段错误的
那个进程可以就是"我们的"进程**（比如一个线程），而**父进程/兄弟线程**可以
在它死之前或之后继续。

如果能让**同一个进程**既触发泄漏、又读到泄漏，就不需要任何特权。
但读日志本身需要 `/dev/kmsg`……

**不过还有一条**：第 38 轮发现 `prctl(PR_SET_DUMPABLE,1)` 之后能读
`/proc/self/mem` 和 `/proc/self/stack`。如果泄漏出来的栈地址能通过
某个**不需要特权的文件**读到，就能闭环。这值得下一轮专门查
（例如 `/proc/<pid>/syscall` 能否在 fork 后读到即将崩溃的兄弟进程的 sp）。

## 五、真机上的意义

`print-fatal-signals` 默认 0，但：

- 它是**内核命令行参数**，厂商镜像若加了 `print-fatal-signals=1` 就直接开
- 部分 ROM（尤其是带 debug 或 beta 标记的）会打开这类调试开关
- 而且**攻击者只要能写这个 sysctl 就赢了** —— 真机上
  `/proc/sys/kernel/print-fatal-signals` 若是 `0644` 则只有 root 能写，
  但若某个厂商服务把它放开，就是白送

因此这一条**从"机制存疑"升级为"只差一个默认值"**，应当列在真机待验第一位。

## 六、第 41 轮的净收获

| 项 | 之前 | 现在 |
|---|---|---|
| 内核栈地址 | 完全拿不到（R31-R39 反复确认） | ✅ **一个 SIGSEGV + `print-fatal-signals=1` 就能拿到** |
| task_struct 地址 | 同上 | ✅ 同一行日志里就有 |
| 触发代价 | OOPS（杀任务 + RCU stall） | 普通段错误，**只杀那个进程** |
| 需要特权吗 | 打印不需要；但读日志要 root | 打印确实不需要（uid 2000 实测） |
| 剩余缺口 | 栈地址 | **读回日志的通道**（或一个不需要特权的读取方式） |

这是自第 29 轮以来**第一次真正把"栈地址"这一环打通**。
整条链现在只剩"怎么把日志读回来"这一个问题。
