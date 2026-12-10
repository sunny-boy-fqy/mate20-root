# 第 37 轮：崩溃回读通道确认不通，崩溃读方向到此为止

## 一、要验证的最后一环

第 36 轮把"读内核内存"拆成两半：

1. **泄露机制** —— 已证实：`rb_erase_cached(*(P))` 崩在 `*(P) + 常数偏移`
   处，所以崩溃地址编码了 `*(P)` 的值
2. **回读通道** —— 未证实：谁能把那个崩溃地址读回来

第 34 轮已测 uid 2000 下 `/dev/kmsg` 是 `EPERM`，但 `/dev/console` 和
`/dev/ttyAMA0` 都能 `open` 成功（只是 `read` 返回 `EAGAIN`）。所以本轮
带着**真实故障**去测：故障发生时，横幅会不会出现在 tty 的输入队列里。

## 二、实测：不会

`exploit/tools/oops_console.c`：父进程把 `/dev/ttyAMA0` 与 `/dev/console`
都设成 raw、排空队列，然后 fork 一个子进程用野生 `waiter->lock`
（`0xdead0000dead0000`）制造真实 OOPS，同时 poll 两个 fd 共 40 秒。

`work/logs/oc-test.log`：

```
[oc] panic_on_oops=0, uid=0
[oc] ttyAMA0 fd=3 console fd=4
[oc] queues drained
[oc] child pid=207 faulting now, polling tty for banner
[oc] banner seen on tty: 0
```

而同一份日志里故障确实发生了：

```
Unable to handle kernel paging request at virtual address dead0000dead0000
```

**横幅进了内核日志，但没有进 tty 的输入队列。**

## 三、为什么必然是 0

这不是实现缺陷，而是 tty 的语义：`read()` 返回的是**从外部（键盘/串口线）
收到的字符**，不是内核自己 `write()` 出去的内容。内核 console 输出走的是
`uart_write()` 那条路，与 tty 的输入队列是两个方向。

所以只要没有外部设备把字节送进来，tty 上永远读不到内核打印。

**结论：uid 2000 下不存在可用的 OOPS 回读通道。**
`/dev/kmsg` 是唯一的正规通道，而它 `EPERM`。

## 四、连带影响：1-bit 探测也变得很弱

第 36 轮那个"1-bit 无损探测"依赖"崩不崩"作为判据。但在 uid 2000 下：

```
panic_on_oops = 1        （第 34 轮实测：可读，但不可写）
```

所以"崩"= 整个系统 panic 重启。于是这个探测退化成：

- 若 `*(P) == P` → 走 `b.eq`，不崩，可以继续 —— **有信息**
- 若 `*(P) != P` → panic，本次 boot 结束 —— **也有信息，但代价是重启**

也就是说它只能在**"预期为真"**时安全使用；答错就重启。这仍然比什么都没有
强（可以用来验证一个强假设），但它不是可迭代的读原语。

## 五、这一轮排除掉了什么

至此，"从内核读数据"的候选通道已经全部检查过：

| 通道 | uid 2000 结果 |
|---|---|
| `/dev/kmsg` | EPERM |
| `/dev/console` | open OK，但收不到内核输出 |
| `/dev/ttyAMA0` | open OK，但收不到内核输出 |
| `/proc/self/pagemap` | EACCES |
| `/proc/<tid>/stack` | EACCES |
| `/proc/slabinfo` | EACCES |
| `/proc/kallsyms` | **OK**（但只给全局符号地址） |
| 崩溃地址回读 | 无通道 |

**唯一能读到东西的是 `/proc/kallsyms`，而它只给静态符号地址。**

## 六、于是项目卡在一个很明确的地方

需要的是一段**内容可控、地址已知**的内核内存。逐条核对现有能力：

| 能力 | 内容可控 | 地址已知 |
|---|---|---|
| 内核栈（1288 字节载体） | ✅ | ❌ |
| 别名页（需 pagemap） | ✅ | ❌（uid 2000 拿不到 PFN） |
| `/proc/kallsyms` 的全局变量 | ❌ | ✅ |
| `hisi_vip_prio` 写的 `task->vip_prio` | ✅（4 字节） | ❌ |
| `erecovery` 环形缓冲区 | ✅（1288 字节/条） | ❌（vmalloc 地址未知） |

最后一行值得再看一眼：`erecovery_trans_buf` 这个**全局变量**的地址是
已知的（`kallsyms` 能给），它**存着**那个 vmalloc 缓冲区的地址。
如果能读这个全局变量的值，就等于知道了缓冲区地址 —— 而缓冲区内容
是我们写的。

但读它需要读原语，而没有读原语。**这又是一个循环。**

## 七、下一步该往哪里想

环顾下来，缺的始终是"一只能读内核内存的眼睛"。有一条还没试过的路：

**用 `hisi_vip_prio` 的写 + 某个能观测的行为，把"值"变成"可见状态"。**

具体地：`set_vip_prio(task, prio)` 改的是 `task->vip_prio`，而
`/proc/<pid>/hisi_vip_prio` 能把它**读回来**。这是内核里少见的
"可写又可读"的字段。

- 写：`/proc/self/hisi_vip_prio`（uid 2000 可写，实测）
- 读：`/proc/self/hisi_vip_prio`（同文件，`seq_printf("%u\n", p->vip_prio)`）

如果我们能让**别的机制**把内核数据写进 `vip_prio`，再从这个文件读回来，
就得到一条"内核数据 → 用户可见"的通道。而 `vip_prio` 只有 4 字节、
位置固定，很难被别的机制改写……但这是目前唯一"可写又可读"的内核字段，
值得作为下一轮的思考起点。

另一条：`erofs`/`f2fs` 之类可挂载文件系统如果 uid 2000 能挂，
`add_key` payload 的地址或许能通过某种元数据暴露 —— 但这属于猜测，
需要先确认 uid 2000 有没有 `CAP_SYS_ADMIN`（大概率没有）。

---

## 八、补充审计：uid 2000 的能力位与 `hisi_vip_prio` 的实际用途

### 8.1 uid 2000 是**零能力**

`exploit/tools/cap_audit.c` 用 `setuid(2000)` 之后读 `/proc/self/status`：

```
[ca] uid after  = 2000 euid=2000 gid=2000
[ca] NoNewPrivs:        0
[ca] Seccomp:   0
[ca] CapInh=0 CapPrm=0 CapEff=0
[ca] CAP_CHOWN              no
[ca] CAP_DAC_OVERRIDE       no
[ca] CAP_SYS_PTRACE         no
[ca] CAP_SYS_ADMIN          no
[ca] CAP_SYS_NICE           no
[ca] CAP_MKNOD              no
... （全部 no）
```

`CapEff = 0`、`Seccomp: 0`、`NoNewPrivs: 0`。

这解释并印证了前几轮所有 `EPERM` / `EACCES`：不是策略特例，而是这个 uid
**一个 capability 都没有**。同时也说明：
- 不能 `mknod`（所以此前必须依赖 initramfs 里预置的 `/dev/hwlog_exception`）
- 不能 mount（`CAP_SYS_ADMIN` 无）—— 这条路直接排除
- 不能 `setpriority`/改调度策略绕过（`CAP_SYS_NICE` 无）

### 8.2 `hisi_vip_prio` 往返正常，但只对自己

`exploit/tools/vip_rw.c`：

```
[vr] uid=2000
[vr] vip_prio before = 0
[vr] write 42 -> 0 (ok)
[vr] vip_prio after  = 42 (ROUND TRIP OK)
[vr] pid1 vip_prio = -1 (unreadable)
[vr] write pid1 -> -13 (Permission denied)
```

确认了第 35 轮那个判断：它是内核里少见的**可写又可读**字段，
但只能操作**自己**（pid 1 读 `EACCES`、写 `EACCES`）。

### 8.3 但它当不了"内核数据通道"

第 37 轮开头设想"若能让别的机制把值写进 `vip_prio`，再读回来就有通道"。
读了 `kernel/sched/fair.c: set_vip_prio()`：

```c
p->vip_prio = prio;
#ifdef CONFIG_HW_FUTEX_PI
p->normal_vip_prio = prio;
#endif
```

**唯一**会写这两个字段的就是这个函数本身（由 `/proc/*/hisi_vip_prio` 和
`sched_perf_ctrl` 调用）。没有别的内核路径会往这里写。

而 `task_struct` 里 `vip_prio`（`0x6c`）周围是：

```
52  ptrace              56  static_vip        60  vip_depth
64  dynamic_vip (atomic64_t)
72  vip_entry (list_head: next/prev)
88  enqueue_time        96  dynamic_vip_start
104 normal_vip_prio     108 vip_prio
112 (list_head)         128 hisi_vip_last_queued
136 proc_qos
```

`dynamic_vip` 和 `enqueue_time` 之类确实由调度器更新，但要**读出**它们
只能靠 `/proc/*/hisi_vip_prio`，而那个文件只打印 `vip_prio` 一个字段。
所以通道不成立。

## 九、第 37 轮净结论：读通道彻底关死

本轮把"从内核取数据"这件事查到了尽头：

| 通道 | 结果 |
|---|---|
| `/dev/kmsg` | EPERM |
| `/dev/console` / `/dev/ttyAMA0` | open OK，但收不到内核输出（本轮带真实 OOPS 实测） |
| `/proc/self/pagemap` | EACCES |
| `/proc/*/stack`、`/proc/*/syscall`、`kstkesp` | EACCES / 0 |
| `/proc/slabinfo`、`sysfs` 的 slab 属性 | EACCES |
| 崩溃地址回读 | 无通道 |
| `syslog(2)` 系统调用 | EPERM（`dmesg_restrict=1`，本轮实测） |
| `/proc/kallsyms` | ✅ 唯一可用，但只给静态符号地址 |
| `hisi_vip_prio` | 可写可读，但只含自己写的值，无信息 |
| mount / mknod 类手段 | 无 `CAP_SYS_ADMIN` / `CAP_MKNOD` |

**uid 2000 在这台内核上没有任何能读到"内核运行时数据"的通道。**
能拿到的只有：静态符号地址（kallsyms）、mm_struct 地址（KernelSnitch 侧信道）、
以及自己写进去又读回来的值。

## 十、这对目标意味着什么

objective 要求"完成所有不需要真机的部分，交付可运行的 exploit"。
就目前证据看：

- 漏洞本身已在源码级确认（`rtmutex.c:1111`，`current` 应为 `waiter->task`）
- 悬空 `pi_blocked_on` + 1288 字节栈载体 + 诱导 walk，整条链路
  **在本环境（root）下已端到端跑通并观测到内核解引用我们填的值**
- 但从"能诱导内核解引用"到"能提权"，中间缺的是
  **一段内容可控且地址已知的内核内存**
- 而取得"地址已知"的所有通道在 uid 2000 下都被关闭

这不是"再试几个接口"能解决的：本轮已经把 uid 2000 的读取面穷举完，
逐项都有实测证据。要继续推进，需要的是一类**新的思路**
（例如某个尚未想到的、能把内核地址泄露到用户态的子系统），
而不是把已有实验再跑一遍。

真机上有两点是本环境无法验证、却可能改变结论的：
1. 真机 `/dev/hwlog_exception` 的权限与 ioctl 行为（本环境靠 initramfs 预置
   `0666` 节点，实测 uid 2000 可用；真机大概率也可用，因为它服务于
   用户态日志服务）
2. 真机 SELinux 处于 enforcing，可能进一步限制；也可能有本环境没有的
   设备节点或 proc 接口


## 十一、最后一条通道也关了：`syslog(2)`

`/dev/kmsg` 与 `syslog(2)` 是进入同一个 printk 环形缓冲区的**两条不同路径**。
后者（`klogctl`）的权限检查除了 `CAP_SYSLOG`，还有一种例外：
**若 `kernel.dmesg_restrict == 0`，任何进程都可以读**。

所以这一条值得单独测。`exploit/tools/syslog_probe.c` 实测：

```
[sl] uid=2000
[sl] dmesg_restrict = 1
[sl] SYSLOG_ACTION_SIZE_BUFFER -> -1 (Operation not permitted)
[sl] SYSLOG_ACTION_READ_ALL -> -1 (Operation not permitted)
```

`dmesg_restrict = 1`，且两个动作都 `EPERM`。

至此 **`/dev/kmsg`、`syslog(2)`、console、tty 四条通往内核日志的路全部关闭**，
"把崩溃地址读回来"这件事在 uid 2000 下没有任何可行手段。

## 十二、第 37 轮的完整结论

本轮做了三件事，全部是否定性的，但都带着实测证据：

1. **OOPS 横幅不会进入 tty 输入队列**（带真实故障实测，`banner seen on tty: 0`）
2. **uid 2000 是零能力**（`CapEff=0`，无 `CAP_SYS_ADMIN` / `CAP_MKNOD`）
3. **`syslog(2)` 也是 EPERM**（`dmesg_restrict=1`）

外加确认 `hisi_vip_prio` 虽然是"可写可读"，但其内容只来自我们自己的写入，
当不了内核数据通道。

因此"内核任意读"这条路在本内核 + uid 2000 的组合下**已经走到尽头**。

要继续推进 objective，需要的不是再找一个 proc 文件或 ioctl，
而是一类全新的思路。以下是我认为还没被排除、但都需要新洞察的方向：

1. **把一个内核地址"变成"用户可读的东西**：例如让内核把某个指针
   当作字符串/标量输出到某个我们可读的界面（`/proc` 里大量 `%u`/`%s`
   打印，若某个字段本来是地址却按数值打印，就能读出来）
2. **利用 `hisi_vip_prio` 的可见性做"写-观察"闭环**：它虽然只打印
   `vip_prio`，但 `set_vip_prio` 会引起调度器 re-enqueue。
   如果某条路径能把别的值搬进 `vip_prio`（目前没找到），就能读出来
3. **接受"没有任意读"，改走纯写路线**：第 36 轮证明写链是自引用写
   `*(P)=P`。如果能找到"把 P 写成 P 自己就等价于提权"的目标
   （例如某个"空链表"判定、某个 self-pointer 完整性检查），
   那就不需要读也不需要任意值

第 3 条是唯一不依赖读通道的方向，也是下一轮最该认真想的地方。
