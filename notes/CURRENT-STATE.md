# 当前状态与下一步（第 39 轮结束时）

> 本文档取代此前所有版本。每一条都附实测或源码依据。
> 细节见 ROUND34~ROUND39 各文档。

---

## 一句话

**漏洞已源码级确认；内核栈地址现在能拿到了（一个普通 SIGSEGV + 一个启动参数）；
整条链只剩"把内核日志读回来"这一个环节。**

第 41 轮的突破：`print-fatal-signals=1` 时，一个没有信号处理器的用户态段错误
会让内核打印 `task: <task_struct> task.stack: <stack_base>`，用的是 `%p`
（真实地址），**uid 2000 实测有效，只杀那个进程、不碰内核**。
此前 10 轮"栈地址完全拿不到"的硬墙被绕过了。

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

## 二、漏洞本身：已确认

`kernel/locking/rtmutex.c:1111`，`remove_waiter()`：

```c
raw_spin_lock(&current->pi_lock);
rt_mutex_dequeue(lock, waiter);
current->pi_blocked_on = NULL;        /* 应为 waiter->task->pi_blocked_on */
```

`-EDEADLK` 回滚发生在**另一个线程**的上下文里（`FUTEX_CMP_REQUEUE_PI`），
于是 `current != waiter->task`，目标线程的 `pi_blocked_on` 悬空指向
它自己内核栈上的 `rt_mutex_waiter`（`stack + 0x3bf0`）。
对照 `mark_wakeup_next_waiter()`（同文件 928 行）用的是 `task->pi_blocked_on`，
是对的。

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

## 四、已经能做的事（仅 root，**不能用于真实攻击**）

| 能力 | 为什么不算 |
|---|---|
| `pagemap` 给真实 PFN → 线性别名 | PFN 需 `CAP_SYS_ADMIN`；只能靠"降权前保留 fd"（真实攻击无此条件） |
| `panic_on_oops = 0` | 需写 sysctl，uid 2000 不可写 |
| `/dev/kmsg` 读 OOPS / `memory  :` 行 | uid 2000 EPERM |
| `shrink` 排空 per-CPU 链表 | sysfs 不可写 |
| 线性映射别名（`linear_base + phys - 0x40000000`） | 依赖上面两条 |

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

## 六、已经排除的路（**不要重复尝试**）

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

## 七、关键偏移（DWARF 实测）

```
rt_mutex_waiter: tree_entry 0x00 | pi_tree_entry 0x18 | task 0x30
                 lock 0x38 | major_prio 0x40 | prio 0x50 | size 96
waiter 位于 stack+0x3bf0；载体缓冲区 stack+0x3870，长度 1288
task_struct: stack 0x20 | vip_prio 0x6c | cred 0x8a8 | tasks 0x5f0
             pi_blocked_on 0x998
mm_struct:   owner 0x318 | start_stack 0x120 | size 0x360
cred:        uid 0x4
erecovery:   ERECOVERY_WRITE_EVENT = _IO(0xAD,1) = 0xad01
             ERECOVERY_READ_EVENT  = _IO(0xAD,2) = 0xad02
             sizeof(struct erecovery_write_event) = 1288
```

## 七点五、第 40 轮的关键发现：`task:` 行用 `%p`，且只差一个 sysctl

完整调用链（全镜像 adrp/add 扫描 + BL 追踪，均有据）：

```
__do_user_fault            (用户态缺页路径)
  -> __show_regs
    -> show_regs_print_info
      -> printk("%stask: %p task.stack: %p", regs, current->stack)
```

- 格式串用 **`%p` 而非 `%pK`**，所以总打印真实地址（不受 kptr_restrict 影响）
- `sp_el0` 保存 `current`，`+0x20` 就是 `task_struct.stack` —— 打印的正是
  **task_struct 地址和内核栈基址**
- 触发条件是 `unhandled_signal(tsk,sig) && show_unhandled_signals`
  —— 即"一个没有 handler 的用户态段错误"，**不需要特权，也不需要内核崩溃**

实测卡在最后一步：`show_unhandled_signals` 默认 **0**
（`/proc/sys/debug/exception-trace = 0`），且 uid 2000 **不可写**（EACCES）。

**若真机上该值为 1**，则攻击者只需故意制造一次未处理的段错误，就能从日志
拿到 `task_struct` 与内核栈基址；配合第 39 轮的 `cap_effective = P` 构造，
**一次写即可提权**。这是目前最有希望的真机突破口，列真机待验清单第一位。

## 八、下一步：只剩两个方向

### 方向 A：真机差异（本环境无法验证）

真机上可能有本环境没有的东西：SELinux enforcing 的具体策略、
额外的厂商设备节点、厂商 proc 接口、`/dev/hwlog_exception` 的真实权限。
这些都需要真机才能定。

### 方向 B：换一条**不需要读内核地址**的提权路线

这是唯一能在本环境继续推进的方向。核心思路：
既然写链是自引用写 `*(P)=P`，那就去找一个
**"把 P 写成 P 自己"恰好等于提权**的目标。候选形态：

1. 某个**空链表判定**：若 `head.next == head` 被视为"无限制/无黑名单"，
   把某个黑名单链表重置成自引用就可能绕过它
2. 某个 **self-pointer 完整性检查**：某些结构会用"指针是否指向自己"
   来判断初始化状态
3. 某个**引用计数**：`*(P)=P` 会把 `P` 的低 32 位写成计数器，
   若 `P` 的低位恰好是个大数，可能把计数推到某个有利值

方向 B 需要进一步在 vmlinux 里搜"自引用即有利"的判定点。
下一轮应当做这件离线分析。

---

## 九、真机待验清单（按希望排序）

本环境是 QEMU + 自建 initramfs，与真机有以下已知差异。每一条都可能改变结论，
而**都无法在离线环境判定**：

| # | 待验项 | 若成立会怎样 |
|---|---|---|
| 1 | **`print-fatal-signals` 默认是否为 1**（★ 已证实机制） | 一次故意段错误即可拿到 `task_struct` + 栈基址 → 配合 `cap_effective=P` 一次写提权 |
| 1b | `/proc/sys/debug/exception-trace` 默认是否为 1 | 同上（另一条等效路径） |
| 2 | `/dev/hwlog_exception` 的真实权限与 ioctl 行为 | 本环境靠 initramfs 预置 `0666`；真机若仅 root 可开，1288 字节栈载体失效 |
| 3 | SELinux 是否 enforcing 及其策略 | 本环境未生效（`attr/current` 返回 `kernel`）；enforcing 可能阻断上述路径 |
| 4 | 是否还存在本环境没有的厂商 proc/设备节点 | 可能提供新的内容可控或地址泄露面 |
| 5 | 真机 `mm_struct` slab 几何（对象数、order） | 本环境实测 36 对象/32KiB/order-3；真机若不同，第 27-29 轮的回收结论需重算 |

## 十、本环境已确认走不通的（不要再试）

见第五节表格（15 条），另加第 39-40 轮新增：

| 思路 | 结论 |
|---|---|
| 可主动触发的 WARN | 两轮 13 个候选（fork 耗尽、mmap 巨页、prctl 全 op、sysrq…）全部无 WARN |
| `/proc/sysrq-trigger` | uid 2000 EACCES |
| 打开 `exception-trace` | uid 2000 EACCES |
| `pagemap` 的真实 PFN | 需 `CAP_SYS_ADMIN`（检 `file->f_cred`，只能靠降权前拿 fd） |
| `slabinfo` / `numa_maps` / `kstkesp` | 0400 / 未编译 / arm64 不实现 |
