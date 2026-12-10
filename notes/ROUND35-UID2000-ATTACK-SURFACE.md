# 第 35 轮：uid 2000 的完整可写面审计

## 一、为什么要做这件事

第 34 轮发现前几轮的"突破"多数依赖 root，于是本轮把 uid 2000 下
**所有可能提供"内容可控的内核内存"的入口**逐个查了一遍。

要找的东西很具体：一个能让 uid 2000 把**我们的数据**写进**内核内存**的接口，
而且那个内存的**地址可以由我们确定**（`/proc/kallsyms` 在 uid 2000 下可用，
但它只给全局符号地址）。

## 二、审计结果

### 2.1 sysctl（`/proc/sys/**`）

```
[sa] uid after  = 2000
[sa] total writable entries: 0
```

**一个都没有。** 连 `kernel.panic_on_oops` 都只可读不可写。

### 2.2 `/proc/self/*`

```
[wa] WRITABLE /proc/self/unexpected_die_catch
[wa] WRITABLE /proc/self/hisi_vip_prio
```

只有两个，都是华为定制节点（`CONFIG_HUAWEI_SCHED_VIP` 等）。

### 2.3 字符设备（`/dev/*`，可读写）

```
[da] RW /dev/ttyAMA0            (204, 64)
[da] RW /dev/null               (1, 3)
[da] RW /dev/full               (1, 7)
[da] RW /dev/zero               (1, 5)
[da] RW /dev/urandom            (1, 9)
[da] RW /dev/hwlog_exception    (10, 118)   <- 唯一有实质利用价值的
[da] RW /dev/random             (1, 8)
[da] RW /dev/console            (5, 1)
```

除 `hwlog_exception` 外都是标准设备，不提供可控的内核内存。
而 `hwlog_exception` 正是现有 1288 字节栈载体的来源 —— 它的能力已经在用。

## 三、两个 proc 节点分别写到哪里

### `hisi_vip_prio`

`fs/proc/base.c:1087` → `set_vip_prio(p, prio)`，写进
`task_struct.vip_prio`（偏移 `0x6c`，4 字节，来自 DWARF）。

同一功能还有一个变体入口 `kernel/sched/sched_perf_ctrl.c:319` 的
`perf_ctrl_set_vip_prio(void __user *uarg)`，它 `copy_from_user` 一个
`struct task_config { pid, value }`，然后 `find_process_by_pid(cfg.pid)`
再 `set_vip_prio`。**也就是说它可以按 pid 改任意进程的 `vip_prio`**。

### `unexpected_die_catch`

`fs/proc/base.c:1449` 把用户给的值写进
`task->signal->unexpected_die_catch_flags`（`unsigned short`，
即 2 字节）。目标 `signal_struct` 也是动态分配的。

### 这两个为什么还不够

它们都满足"内容可控"（我们决定写什么值），也满足"落在内核内存里"，
但**写入位置是固定的结构体字段，而结构体地址我们不知道**；
而且一个 4 字节、一个 2 字节，写不出一个指针。

要利用它们，前提仍然是"知道 task_struct 地址" —— 回到同一个缺口。

## 四、这一轮把攻击面收窄到了什么程度

uid 2000 能做的、与内核内存有关的操作，现在穷举如下：

| 入口 | 能写什么 | 地址可控吗 |
|---|---|---|
| `/dev/hwlog_exception` + `ioctl(0xad01)` | 1288 字节，落在**自己线程的内核栈** | ❌ 栈地址未知 |
| `/proc/self/hisi_vip_prio` | 4 字节，`task->vip_prio` | ❌ task 地址未知 |
| `/proc/self/unexpected_die_catch` | 2 字节，`task->signal->...flags` | ❌ 同上 |
| 纯 futex PI | 无直接写，但能制造悬空 `pi_blocked_on` | — |
| `/proc/kallsyms` | 只读，给全局符号地址 | ✅（但只是全局变量） |

结论很清楚：**所有"内容可控"的入口，地址都不可控；所有"地址可控"的，
内容都不可控。** 这个二分法在本内核 uid 2000 的权限下没有被打破。

## 五、和第 30-32 轮那个死结的关系

之前认为是"缺一个活进程的 task_struct 地址"。本轮把它的**等价形式**
确认得更彻底：

- 若能得到 task_struct 地址 → `hisi_vip_prio` 就能往
  `task+0x6c` 写任意 4 字节；但要提权需要写 `task->cred`（0x8a8）这个
  8 字节指针，而 `vip_prio` 只能写 4 字节且位置固定 —— **即使有 task 地址
  也不够**，还需要一个"能写任意偏移 8 字节"的原语。
- 而"能写任意偏移 8 字节"的原语正是第 32 轮那条
  `*(*(A+0x10)+0x18) = waiter->lock`，它需要 `A` 指向内核栈。

所以链条是：**要写 cred → 需要任意偏移写 → 需要 A 在栈上 → 需要栈地址**。
每一环都卡在"栈地址未知"。

## 六、下一步

本轮没有产生新的可用原语，但把"还能试什么"筛得更干净了。
剩下真正值得试的方向：

1. **重新审视 `hwlog_exception` 的其他 ioctl**（不止 0xad01）。
   它是个日志设备，可能还有读接口能把内核内存读回用户态 ——
   那就同时解决"读"和"地址"两个问题。
2. **找 `perf_ctrl` 的用户态入口**（`sched_perf_ctrl.c` 里的那些函数
   必然有 ioctl 包装），看是否有能返回地址或写入更大块的操作。
3. 放弃"写 cred"，改用其它提权目标（例如把某个 `capable()` 路径上的
   全局判断改掉）—— 但同样需要任意写。

第 1 条最有希望：`hwlog_exception` 是我们唯一确认 uid 2000 可用的
非标准设备，它的完整 ioctl 表还没查过。

---

## 七、`/dev/hwlog_exception` 的完整接口（本轮实测）

第 6 节说这是"唯一确认 uid 2000 可用的非标准设备"，本轮把它的 ioctl 表查完了。

### 只有两条命令

`drivers/hwerecovery/erecovery_common.h`：

```c
#define ERECIO 0xAD
#define ERECOVERY_WRITE_EVENT _IO(ERECIO, 1)   /* 0xad01 */
#define ERECOVERY_READ_EVENT  _IO(ERECIO, 2)   /* 0xad02 */
```

`erecovery_ioctl()` 就一个 `switch`，只有这两个 `case`，其余落 `default`
返回 `ERECOVERY_CMD_INVALID`。

### 读写是**闭环**

- `erecovery_write_event_user()`：栈上 `struct erecovery_write_event we = {0}`
  → `copy_from_user(&we, argp, 1288)` → 拷进 vmalloc 的环形缓冲区
- `erecovery_read_event()` → `erecovery_read_one_event()`：
  `copy_to_user(u_data, erecovery_trans_buf + erecovery_pos->r, 1288)`

`sizeof(struct erecovery_write_event) = 1288`（DWARF 实测），与写入长度一致，
所以**不存在"读出未初始化内存"的泄露**；而且 init 时
`memset(erecovery_trans_buf, 0, ERECOVERY_TOTAL_BUF_SIZE)` 已经把 64 KiB 清零。

实测（`work/logs/er2.log`，uid 2000）：

```
[er] uid=2000
[er] fd=3
[er] WRITE -> 0 errno=0 (Success)
[er] READ(after write) -> 0 errno=0 (Success)
[er] read back (64 bytes):
[er]  0000: 50 41 54 54 45 52 4e 30 08 09 0a 0b ...
```

写进去的 `PATTERN0` + 递增字节原样读回 —— 确认闭环、无泄露。

### 一个副作用要注意

缓冲区**为空时读会永久阻塞**（`erecovery_read_event` 里
`wait_event_interruptible(erecovery_wq, ...)`，且持有 `erecovery_mutex`）。
第一次探测就卡在这里，日志里只有 `[er] uid` 和 `[er] fd=3` 两行。
所以任何用到 `0xad02` 的代码必须先写后读。

## 八、但这一轮发现了一件更重要的事

`erecovery` 的几个全局变量都在符号表里：

```
ffffff800a792d78 d erecovery_mutex
ffffff800ae118e8 b erecovery_trans_buf     <- char *，指向那个 vmalloc 缓冲区
ffffff800ae118f0 b erecovery_pos           <- struct {u32 w; u32 r;} *
ffffff800ae118f8 b erecovery_wq
```

而 uid 2000 下 `/proc/kallsyms` 是可读的（`kptr_restrict=0`），
**所以这四个地址我们全知道**，而且 `erecovery_trans_buf` / `erecovery_pos`
是可以直接改写行为的"开关"：

- 把 `erecovery_trans_buf` 改成任意值 `X`，下一次 `read` 就会从 `X` 拷贝
  1288 字节到用户态 —— **这就是一个内核任意读原语**
- 把 `erecovery_pos` 改成任意值 `Y`，下一次 `read` 会从
  `*(char**)erecovery_trans_buf + Y.r` 开始拷贝

**问题只在于「怎么改它们」** —— 而这正好是我们唯一缺的东西：
一个不需要栈地址的写原语。

### 和第 32 轮那条写链的关系

第 32 轮那条写链是 `*(*(A+0x10)+0x18) = waiter->lock`，写入值等于 `A`。
如果用它去写 `erecovery_trans_buf`，写进去的值就是 `A` ——
一个指向我们自己页的内核地址。于是下一次 `read` 会从我们的页拷贝，
读回来的是我们自己的数据，没有用。

**除非 `A` 处恰好放着我们想读的东西** —— 但 `A` 是我们自己的页，不可能是内核数据。

所以要真正用上 `erecovery_trans_buf` 这个"读开关"，需要的写入值是
**任意 64 位**，而第 32 轮那条链只能写 `A`。

### 这给出一条新的、更短的目标

原来的目标是"写 `task->cred`"，需要任意偏移写。
现在多了一个目标：**把 `erecovery_trans_buf` 写成任意指针 `X`**，
就能读内核任意地址 —— 有了任意读，取 `task_struct` 地址就不再是问题
（`init_task.tasks` 链表走一遍即可）。

两个目标都需要"写入任意 64 位值"，而这正是当前写原语缺的能力：
它只能写 `waiter->lock`，也就是我们填的那个 `A`。

**所以真正的关键技术问题收敛成一句话：**
**如何让 `waiter->lock` 的值 ≠ `A`（即让写入值与 `A` 解耦）？**

回头看反汇编：

```asm
+0x7dc  ldr  x0,  [x19, #2456]   ; x0 = current->pi_blocked_on
+0x7e8  ldr  x24, [x0, #56]      ; x24 = pi_blocked_on->lock
+0x4c4  str  x24, [x27, #24]     ; *(x27+0x18) = x24
```

`x24` 是从 `current->pi_blocked_on + 0x38` 读出来的。
`pi_blocked_on` 指向**栈上那个 fake waiter**，而 `waiter->lock` 就在
载体缓冲区的偏移 `0x380 + 0x38 = 0x3b8` 处，是我们填的。

也就是说：**写入值 = `*(fake_waiter + 0x38)` = 我们填在缓冲区里的任意 64 位**。
它并不必须是 `A`！第 32 轮把它设成 `A` 只是为了让断言成立。

如果把它设成任意值 `V`，写入就是 `*(x27+0x18) = V`，其中
`x27 = *(A+0x10)`，而 `A` 仍然是 `waiter->lock`……

**这里有个矛盾**：`waiter->lock` 既是 `A`（决定 `x27`），又是被写入的值 `x24`。
两者是同一个字段，所以"写入值"和"解引用起点"被绑死了。

这是本轮发现的一个**真正的结构性约束**，值得记下来：这条写链
天然只能写 `A`。要写任意值，必须让 `x24` 与 `A` 分离 ——
而 `x24` 来自 `pi_blocked_on->lock`，`A` 也来自 `pi_blocked_on->lock`，
除非中途 `pi_blocked_on` 变化。

（一个可能：`+0x4c4` 之前有 `+0x4bc add x1, x19, #0x980` 和
`rb_erase_cached`，如果这些操作改写了 `pi_blocked_on`，
`x24` 就可能与 `A` 不同。这需要进一步核对寄存器存活区间。）

## 九、本轮净结论

- uid 2000 的可写面已穷举：**0 个可写 sysctl、2 个 proc 节点（都只写固定
  的 4/2 字节字段）、8 个可读写设备（唯一有实质能力的是
  `/dev/hwlog_exception`）**
- `/dev/hwlog_exception` 只有 write/read 两条命令，是闭环，无泄露
- 但它的全局控制变量（`erecovery_trans_buf` / `erecovery_pos`）**地址已知**，
  改写它们就能得到内核任意读 —— 前提是"能写入任意 64 位值"
- 而现有写链只能写 `A` 本身（写入值与解引用起点是同一个字段），
  这是本轮定位到的**关键技术障碍**

---

## 十、源码级确认：CVE-2026-43499 在本内核确实存在

这一轮顺手把漏洞本身在源码里定位到了**确切行号**，此前只知道"现象"
（`-EDEADLK` 后有悬空的 `pi_blocked_on`），没有指到具体代码。

`kernel/locking/rtmutex.c` 里有两处清 `pi_blocked_on`：

```c
/* 928 行，mark_wakeup_next_waiter() 内 —— 正确 */
raw_spin_lock(&task->pi_lock);
task->pi_blocked_on = NULL;          /* 清的是 waiter->task 的 */

/* 1111 行，remove_waiter() 内 —— 有缺陷 */
static void remove_waiter(struct rt_mutex *lock,
                          struct rt_mutex_waiter *waiter)
{
        ...
        raw_spin_lock(&current->pi_lock);
        rt_mutex_dequeue(lock, waiter);
        current->pi_blocked_on = NULL;        /* <-- 清的是 current 的 */
        raw_spin_unlock(&current->pi_lock);
```

`remove_waiter(lock, waiter)` 的语义是"把 `waiter` 从 `lock` 的等待队列里摘掉，
并清理**它所属任务**的 `pi_blocked_on`"。但第 1111 行清理的是
`current->pi_blocked_on` —— 只有在 `current == waiter->task` 时才等价。

而在 `-EDEADLK` 回滚路径上，调用者未必等于 `waiter->task`：
顶层 futex 调用是**另一个线程**在 `FUTEX_CMP_REQUEUE_PI` 里触发回滚，
`current` 是那个线程，`waiter->task` 是阻塞在 futex 上的目标线程。
于是：

- `current->pi_blocked_on` 被清掉（本来就不该由这里清）
- **`waiter->task->pi_blocked_on` 仍然指向那个已经被摘除的 waiter**

回滚返回后，目标线程的 `pi_blocked_on` 就悬空指向它自己内核栈上的
`rt_mutex_waiter`（即 `stack + 0x3bf0`）。之后任何让它进入
`rt_mutex_adjust_prio_chain()` 的操作（例如 `sched_setattr`）都会去解引用
这个悬空指针 —— 而那块内存正被 1288 字节的载体覆盖着。

### 反汇编对照

```
remove_waiter+240:  ldr x0, [x21, #2456]   ; x21 = current, 2456 = 0x998
                                            ; x0  = current->pi_blocked_on
remove_waiter+244:  cbz x0, +360
remove_waiter+248:  ldr x19, [x0, #56]     ; x19 = pi_blocked_on->lock
```

以及 `rt_mutex_adjust_prio_chain` 里那条我们已经用熟的链：

```
+0x7dc  ldr x0,  [x19, #2456]    ; current->pi_blocked_on
+0x7e8  ldr x24, [x0, #56]       ; ->lock
+0x4c4  str x24, [x27, #24]      ; *(x27+0x18) = waiter->lock
+0x4d8  brk #0x800               ; 断言
```

两者用的是**同一个偏移 0x998**，互相印证。

### 这条确认的价值

1. 漏洞不是"疑似"，而是源码里明确写错了（`current` 应为 `waiter->task`）
2. 由此可以确定：只要能让 `current != waiter->task`，就一定能得到悬空指针，
   不依赖任何运气或时序巧合
3. 也解释了为什么写链的"写入值"和"解引用起点"是同一个字段
   （都来自 `pi_blocked_on->lock`）—— 这是 CVE 的固有形状，不是实现细节

## 十一、第 35 轮净结论

| 项 | 结果 |
|---|---|
| uid 2000 可写 sysctl | 0 个 |
| uid 2000 可写 `/proc/self/*` | 2 个（都只写 task 内固定的 4/2 字节字段） |
| uid 2000 可读写字符设备 | 8 个，唯一有实质能力的仍是 `/dev/hwlog_exception` |
| `/dev/hwlog_exception` 命令表 | 只有 `0xad01`（写）/ `0xad02`（读），闭环无泄露 |
| `erecovery_*` 全局变量地址 | ✅ 全部可从 kallsyms 取（uid 2000 可读） |
| CVE-2026-43499 源码定位 | ✅ `rtmutex.c:1111`，`current` 应为 `waiter->task` |

**关键技术障碍（本轮新定位）**：现有写链
`*(*(A+0x10)+0x18) = waiter->lock` 里，"写入值"和"解引用起点 `A`"
是同一个字段（`pi_blocked_on->lock`），因此这条链只能写 `A` 本身，
不能写任意 64 位值。要改写 `erecovery_trans_buf`（从而得到任意读）
或 `task->cred`（直接提权），都需要"能写任意值"。

下一步该查的是：`x24`（写入值）与 `A`（解引用起点）在
`+0x7e8` 到 `+0x4c4` 之间是否可能分离 —— 即中间的
`rb_erase_cached`（`+0x4c0`）与 `str x24,[x27,#24]` 之间，
`x24` 是否被重新装载过。
