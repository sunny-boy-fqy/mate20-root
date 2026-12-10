# 当前状态与下一步（第 48 轮结束时）

> 本文档取代此前所有版本，是**唯一的权威状态**。每一条都附实测或源码依据。
> 逐轮细节见 `ROUND41` ~ `ROUND48` 各文档。

---

## 一句话

**漏洞已源码级确认（`rtmutex.c:1847`）；栈地址已经能拿到、载体数据已被内核读到、
walk 已走到断言；唯一卡在"泄漏到的地址"与"实际使用的栈"因 `fork`/`exec`
后的分配顺序而错配。** 另外实测确认了一个无权限检查的 vendor 接口
`/dev/hisi_perf_ctrl`，但它能力有限，不能解决读原语。

---

## 一、真实威胁模型（必须先看清这一条）

本环境里 `qemu-init` 是 PID 1，它 `execve()` 了探针，所以探针**默认是 root**。
真实设备上攻击者是 **uid 2000，零 capability**：

```
[ca] CapInh=0 CapPrm=0 CapEff=0
[ca] CAP_SYS_ADMIN no   CAP_MKNOD no   CAP_SYS_PTRACE no   CAP_SYS_NICE no
[ca] Seccomp: 0   NoNewPrivs: 0
```

**凡是在 root 下测出来的能力，都必须再在 uid 2000 下复核一遍。**
第 33 轮就吃过这个亏（线性别名突破依赖 root 才有的 pagemap PFN）。

---

## 二、漏洞本身：已确认

`kernel/locking/rtmutex.c` 里 `remove_waiter()` 有四个调用者，**只有 1847 行是错的**：

| 行 | 调用者 | `current` vs `waiter->task` | 对错 |
|---|---|---|---|
| 1308 | `rt_mutex_slowlock()` 失败路径 | **相同** | 正确，无害 |
| **1847** | **`rt_mutex_start_proxy_lock()`** | **不同** | **错！CVE 就在这里** |
| 1953 | `rt_mutex_cleanup_proxy_lock()` | 相同 | 正确，清理正确 |

1847 处（第 43 轮钉死）：

```c
int rt_mutex_start_proxy_lock(struct rt_mutex *lock,
                              struct rt_mutex_waiter *waiter,
                              struct task_struct *task)   /* <- 别人 */
{
        raw_spin_lock_irq(&lock->wait_lock);
        ret = __rt_mutex_start_proxy_lock(lock, waiter, task);
        if (unlikely(ret))
                remove_waiter(lock, waiter);   /* 内部清 current->pi_blocked_on */
        raw_spin_unlock_irq(&lock->wait_lock);
        return ret;
}
```

调用者是 `futex_requeue()`（`kernel/futex.c:2264`），`this->task` 是**等在
`uaddr1` 上的那个任务**，而执行 requeue 的是 `FUTEX_CMP_REQUEUE_PI` 的
**调用者**——两者不同。于是：

- `current->pi_blocked_on` 被误清（本来不该在这里清）
- **`this->task->pi_blocked_on` 保持指向已被 `rt_mutex_dequeue` 摘除的 waiter**

对照 `mark_wakeup_next_waiter()`（同文件 928 行）用的是 `task->pi_blocked_on`，
是对的。

---

## 三、已经能做的事（uid 2000 下也成立）

| 能力 | 依据 |
|---|---|
| `/proc/kallsyms` 读**全局符号**地址 | 实测 uid 2000 可读（`kptr_restrict=0`） |
| `/dev/hwlog_exception` + `ioctl(0xad01)` | 实测 uid 2000 `open` OK、`ioctl` 返回 0 |
| 1288 字节写入**自己线程的内核栈** | 上一条的直接结果（缓冲区偏移 `0x380` 命中 waiter） |
| 纯 futex PI 制造悬空 `pi_blocked_on` | 无需权限 |
| KernelSnitch 泄漏 `mm_struct` 地址 | uid 2000 下 4/4、7/7、8/8 |
| `/proc/self/{pagemap,stack,syscall,mem}` | **需先 `prctl(PR_SET_DUMPABLE,1)`** |
| `hisi_vip_prio` 写+读自己 | 往返正常（`0 -> 42 -> 42`） |
| `/dev/hisi_perf_ctrl` O_RDONLY + ioctl | 第 48 轮实测：节点 0644，uid 2000 可打开，`GET_DEV_CAP` 回读真实数据 `0x7` |

---

## 四、已经能做的事（仅 root，**不能用于真实攻击**）

| 能力 | 为什么不算 |
|---|---|
| `pagemap` 给真实 PFN → 线性别名 | PFN 需 `CAP_SYS_ADMIN`；只能靠"降权前保留 fd"（真实攻击无此条件） |
| `panic_on_oops = 0` | 需写 sysctl，uid 2000 不可写 |
| `/dev/kmsg` 读 OOPS / `memory  :` 行 | uid 2000 EPERM |
| `shrink` 排空 per-CPU 链表 | sysfs 不可写 |
| 线性映射别名（`linear_base + phys - 0x40000000`） | 依赖上面两条 |

---

## 五、写链的真实语义（第 36 轮修正过，务必以此为准）

`rt_mutex_adjust_prio_chain+0x4a8..0x4d8`：

```asm
+0x4a8  ldr  x0,  [x27, #24]      ; x0  = *(x27 + 0x18)
+0x4ac  add  x24, x27, #0x18      ; x24 = x27 + 0x18      <- 覆盖 x24
+0x4b0  cmp  x0,  x24
+0x4b4  b.eq +1372                ; 相等 -> 整个写块跳过
+0x4c0  bl   rb_erase_cached      ; 否则先把 *(x27+0x18) 当 rb_node 遍历
+0x4c4  str  x24, [x27, #24]      ; *(x27+0x18) = x27+0x18
+0x4d8  brk  #0x800               ; 断言 *(x27+0x38) == A
```

其中 `x27 = *(A + 0x10)`，`A = waiter->lock`（我们填的）。

**结论：这是自引用写 `*(P) = P`，`P = *(A+0x10) + 0x18`。**
不是"写 A"，也不能写任意值到任意地址。

两个真实可用的行为：
- **1-bit 探测**：`*(P) == P` 时整个写块被跳过，**零 OOPS**（`sf2.log` 实测）
- **破坏性自引用写**：否则先把 `*(P)` 当 rb_node 遍历（可能崩），再写 `*(P)=P`

---

## 六、栈地址方案：每一环都已验证，只差分配顺序命中（第 41–46 轮）

### 6.1 栈地址能拿到（第 41 轮）

**一个普通的、没有信号处理器的用户态段错误**，在 `print-fatal-signals=1` 时，
会让内核打印（用的是 `%p`，真实地址）：

```
task: ffffffd2f8112f40 task.stack: ffffffd2f7750000
```

**uid 2000 下有效，只杀那个进程、不碰内核。** 调用链：

```
__do_user_fault            (用户态缺页路径)
  -> __show_regs
    -> show_regs_print_info
      -> printk("%stask: %p task.stack: %p", regs, current->stack)
```

- 格式串用 **`%p` 而非 `%pK`**，总打印真实地址（不受 `kptr_restrict` 影响）
- `sp_el0` 保存 `current`，`+0x20` 就是 `task_struct.stack`
- 触发条件：`unhandled_signal(tsk,sig) && show_unhandled_signals`
  （`print_fatal_signal` 路径，见 `kernel/signal.c:1188`、`1208`）

另一条等效路径 `__do_user_fault` 需要 `/proc/sys/debug/exception-trace=1`
（默认 0，uid 2000 不可写）。

### 6.2 `A = stack + 0x3870` 可行（第 44 轮，**推翻了第 43 轮的"结构性矛盾"**）

第 43 轮曾断言"载体必须覆盖 waiter，而覆盖只能由已醒来的线程做"，故栈方案
不可能成立。**第 44 轮实测推翻。** 证据（`work/logs/v5-1.log`）：

```
[v5] leaked stack = 0xfffffffeb77d0000
[v5] A=0xfffffffeb77d3870 x27=0xffffff988a3fb38c
PC is at rt_mutex_adjust_prio_chain+0x4d8/0x5a0    <- brk 断言
x28: fffffffeb77d3870                              <- = A = 泄漏栈 + 0x3870
x24: ffffff96727fb38c                              <- = 我们填的 x27
```

`x28 == A`、walk 解引用 `A` 未崩、载体内容被读到。**栈地址方案的原理完全成立。**

### 6.3 只有"主线程 walk 兄弟线程"这个形状能触发 walk（第 44–46 轮）

| 形状 | 结果 |
|---|---|
| 主线程 walk 兄弟 pthread | ✅ 走到断言（v5） |
| 子进程 walk 主线程 | ❌ 不触发（v6） |
| 自己 walk 自己 | ❌ 不触发（v7） |

源码依据：`adjust_prio_chain` 入口 `waiter = task->pi_blocked_on; if (!waiter) goto out;`。
自己改自己走快速路径；跨进程改走另一条 `setprio` 路径。

### 6.4 载体必须由**被 walk 的那个线程**自己写

v5 里 `x28` 对、`x27` 错，就是因为载体由 pthread 写、`A` 却指向主线程栈
（两个线程的内核栈是不同对象）。**`A` 必须等于实际被 walk 线程的栈 + 0x3870。**

### 6.5 pthread 栈 vs fork 栈：不同池（第 44–45 轮）

- fork 子进程之间栈**高复用**（4/6 连续相同）
- **pthread 栈与 fork 栈从不同池**（0/6）——`pthread_create` 的 `clone()`
  带 `CLONE_VM`，分配路径不同
- 但 **pthread 栈跨进程复用 6/11**（第 45 轮），候选集只有约 23 个对象

### 6.6 槽位错配（第 46 轮）

- 同样的"第 1 个 pthread"在不同进程拿到**不同地址**（`A==B` 仅 1/5）
- 但第 1 个与第 2 个**总是不同**（`B!=C` 5/5）
- **所以不能用固定偏移修正错配**

### 6.7 最小干扰提高命中率（第 46 轮）

只做**一次** fork（泄漏）后直接建 pthread，跨进程命中率从 0/8 提到 **3/10**。
**越少 `clone`，复用越可靠。**

### 6.8 候选集很小（第 46 轮）

全库 409 个 `task.stack` 样本，低 24 位只有 **112 个不同值**，**全部是
`0x4000` 的整数倍**（16 KiB 槽位对齐），高频值集中在 `0x174000..0x19c000`。

### 6.9 枚举实测：集合里**确实包含正确答案**，但跨进程错配（第 45–46 轮）

v9/v10 枚举器实测：候选集里**确实有正确答案**（崩溃进程的真实栈就是候选之一），
但 `A` 用的值与实际栈**随机错配**，实测 **7/7 未命中**、零 OOPS。
错配时：内存有旧残留 → 崩在无关位置；内存干净 → walk 静默返回。两种都不是目标。

**一句话：链路每一环都验证过了，唯独"泄漏到的地址"与"实际使用的栈"
不能保证是同一个对象。这是一个纯粹的分配顺序问题。**

---

## 七、第 47–48 轮：`/dev/hisi_perf_ctrl`（无权限检查，但能力有限）

### 7.1 结构

`kernel/drivers/hisi/perf_ctrl/perf_ctrl.c`：misc 设备 `hisi_perf_ctrl`，
`module_init` 直接 `misc_register`，`perf_ctrl_open()` 直接 `return 0`，
**整个文件 `capable()`/uid/permission 检查计数为 0**。
`CONFIG_PERF_CTRL=y`，符号在 vmlinux 里（内建，非模块）。

### 7.2 实测（第 48 轮）

- **驱动注册成功**：`/proc/misc` 列出 `110 hisi_perf_ctrl`（initramfs 没建节点）
- 节点模式实测 **0644**（不是第 47 轮推测的 0666——devtmpfs 用设备注册时
  的模式覆盖）
- **uid 2000 可 O_RDONLY 打开**
- `GET_DEV_CAP` 回读真实内核数据 `0x7`；`GET_GPU_BUFFER_SIZE` 也返回 0
- **ioctl 编码必须与 case 常量完全一致**（dispatcher 门禁只看
  `_IOC_TYPE`/`_IOC_NR`，但 switch 匹配完整 cmd 值，方向位/大小位都要对）
- `SET_VIP_PRIO` 对自身和 pid=1 都返回 0，但 `/proc/self/hisi_vip_prio`
  回读仍为 0——**写路径成功但效果未证实**

### 7.3 局限

- 节点 0644，**只能读不能写**（O_RDWR 被拒）
- 读类返回的是**固定能力掩码/统计值**，**不是任意内核内存**
- **没有提供项目最缺的"任意内核内存读"原语**

结论：本环境里它**确实可达、确实无驱动级权限检查**，但**能力有限**，
不足以解决读原语问题。真机上唯一值得确认的是**节点模式**——若真机是 0666，
写类 handler 可能真可用，价值会显著上升。

---

## 八、已经排除的路（**不要重复尝试**）

| 思路 | 结论 | 依据 |
|---|---|---|
| 用户空间 fake `rt_mutex` | PAN 拦截（`permission fault`，PTE 有效但 AP 禁 EL1） | R31 |
| 静态 `.data` 构造两级链 | 0 处（离线扫描） | R32 |
| 跨 boot 预测栈偏移 | 散布 1.3 MiB（≈84 个 16 KiB 步长） | R31 |
| 一次 boot 多次 OOPS | 第一次就 RCU stall 拖死整机 | R32 |
| OOPS 后在同任务内继续 | 任务被 `do_exit`（`preempt_count 3`） | R31 |
| OOPS 横幅从 tty 读回 | 不会进 tty 输入队列（实测 40 秒零命中） | R37 |
| `syslog(2)` 读内核日志 | EPERM（`dmesg_restrict=1`） | R37 |
| KernelSnitch 扩展到内核地址 | `access_ok` 挡死（`addr_limit`） | R34 |
| `slabinfo` | 文件模式 `0400` | R39 |
| `numa_maps` | `CONFIG_NUMA` 未开 | R39 |
| `kstkesp`/`kstkeip` | arm64 不实现（恒 0） | R39 |
| 可写 sysctl | uid 2000 一个都没有 | R35 |
| mount / mknod 类 | 无 `CAP_SYS_ADMIN` / `CAP_MKNOD` | R37 |
| `hisi_vip_prio` 当数据通道 | 只有 `set_vip_prio` 会写该字段 | R37 |
| 从 `task_struct` 推算栈 | 78 样本 67 种差值 | R31 |
| 可主动触发的 WARN | 两轮 13 个候选全部无 WARN | R40 |
| `/proc/sysrq-trigger` | uid 2000 EACCES | R40 |
| 打开 `exception-trace` | uid 2000 EACCES | R40 |
| 第 43 轮"结构性矛盾" | **已推翻**：栈方案实测可行 | R44 |
| 固定偏移修正 pthread 槽位错配 | 槽位不稳定（1/5），不可用 | R46 |

---

## 九、关键偏移（DWARF 实测）

```
rt_mutex_waiter: tree_entry 0x00 | pi_tree_entry 0x18 | task 0x30
                lock 0x38 | major_prio 0x40 | prio 0x50 | size 96
waiter 位于 stack+0x3bf0；载体缓冲区 stack+0x3870，长度 1288
task_struct: stack 0x20 | vip_prio 0x6c | cred 0x8a8 | tasks 0x5f0
             pi_blocked_on 0x998
mm_struct:   owner 0x318 | start_stack 0x120 | size 0x360
cred:        uid 0x4 | cap_permitted 0x30 | cap_effective 0x38
             cap_bset 0x40 | cap_ambient 0x48 | size 168
erecovery:   ERECOVERY_WRITE_EVENT = _IO(0xAD,1) = 0xad01
             ERECOVERY_READ_EVENT  = _IO(0xAD,2) = 0xad02
             sizeof(struct erecovery_write_event) = 1288
perf_ctrl:   PERF_CTRL_MAGIC = 'x'
             GET_DEV_CAP = 24 | SET_VIP_PRIO = 25 | GET_SCHED_STAT = 1
             struct task_config { pid_t pid; unsigned int value; } = 8
             struct sched_stat (aligned) = 32
```

---

## 十、下一步

### 方向 A：解决"泄漏地址与实际栈的错配"（唯一能继续推进的本环境方向）

候选策略（按可行性）：

1. **让泄漏与攻击在同一个进程、同一个线程里完成**。
   需要一种"不杀进程就能让内核打印自己栈"的路径——目前只有 `print-fatal-signals`
   的段错误路径，但它会杀进程。`bad_el0_sync` 形状理想（无条件 `__show_regs`、
   只发 SIGILL），但 EL0 触发条件难构造（第 41 轮已记录，未解决）。

2. **用 1-bit 探测在 8–11 个候选里搜索**。
   第 36 轮的 `*(P)==P` 探测可无损判定。但每次探测失败会 panic，
   而真机 `panic_on_oops=1` 本来就是一崩一重启——最多 8–11 次 boot 可穷举。
   判据明确：命中时崩在 `+0x4d8` 且 `x24` == 我们填的 `x27`。

3. **缩短泄漏→攻击间隔**，提高 3/10 的跨进程命中率（第 46 轮已证明
   减少干扰有效）。

### 方向 B：真机差异（本环境无法验证）

| # | 待验项 | 若成立会怎样 |
|---|---|---|
| 1 | **`print-fatal-signals` 默认是否为 1**（机制已证实） | 一次故意段错误即可拿到 `task_struct` + 栈基址 → 配合 `cap_effective=P` 一次写提权 |
| 1b | `/proc/sys/debug/exception-trace` 默认是否为 1 | 同上（另一条等效路径） |
| 2 | **`/dev/hisi_perf_ctrl` 真机节点模式** | 若 0666，写类 handler（按 pid 改任意任务）可能真可用，价值显著上升 |
| 3 | `/dev/hwlog_exception` 的真实权限与 ioctl 行为 | 本环境靠 initramfs 预置 `0666`；真机若仅 root 可开，1288 字节栈载体失效 |
| 4 | SELinux 是否 enforcing 及其策略 | 本环境未生效（`attr/current` 返回 `kernel`）；enforcing 可能阻断上述路径 |
| 5 | 是否还存在本环境没有的厂商 proc/设备节点 | 可能提供新的内容可控或地址泄露面 |
| 6 | 真机 `mm_struct` slab 几何（对象数、order） | 本环境实测 36 对象/32KiB/order-3；真机若不同，第 27-29 轮的回收结论需重算 |

### 方向 C：换一条不需要读内核地址的提权路线

写链是自引用写 `*(P)=P`。去找一个"把 P 写成 P 自己"恰好等于提权的目标：

1. 某个**空链表判定**：把黑名单链表重置成自引用绕过检查
2. 某个 **self-pointer 完整性检查**：用"指针是否指向自己"判断初始化状态
3. 某个**引用计数**：`*(P)=P` 的低位可能把计数推到有利值

需要进一步在 vmlinux 里搜"自引用即有利"的判定点。

---

## 十一、一句话总结

**漏洞已确认、栈地址已能拿到、载体数据已能被读到、walk 已能走到断言——
整条链只剩"让泄漏到的地址等于实际使用的栈"这一个分配顺序问题；
`/dev/hisi_perf_ctrl` 实测可达但能力有限，不是读原语。**
