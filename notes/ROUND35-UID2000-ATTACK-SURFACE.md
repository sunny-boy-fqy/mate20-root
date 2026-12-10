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
