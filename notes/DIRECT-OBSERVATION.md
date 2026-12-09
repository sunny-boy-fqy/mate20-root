# 直接观测结果（第 9 轮，gdb + nokaslr）

前八轮全靠"崩在哪儿"反推。本轮用 gdb 在
`rt_mutex_adjust_prio_chain` 下硬件断点，**直接读到内核手里的指针和内存**。

## 观测命令

```bash
# 单进程内同时管理 qemu 与 gdb，避免后台进程被回收
python3 work/gdbwatch2.py exploit/build/window_stamp 25
```

## 抓到的东西

```
Thread 1 hit Breakpoint 1, rt_mutex_adjust_prio_chain (
    task=0xffffffc075926e40,
    chwalk=RT_MUTEX_FULL_CHAINWALK,
    orig_lock=0xffffffc07619ab90,
    next_lock=0xffffffc076091d90,
    orig_waiter=0xffffffc075703bf0,      <-- 调用者手上的真 waiter
    top_task=0xffffffc075925e80)
========= HIT =========
pi_blocked_on = 0xffffffc075707bf0       <-- task 自己的悬空指针
```

waiter 内存（`pi_blocked_on` 指向）：

| 偏移 | 值 | 字段 | 判断 |
|---|---|---|---|
| `+0x00` | `0x1` | `tree_entry.__rb_parent_color` | 内核写的 |
| `+0x08` | `0x0` | `rb_right` | 内核写的 |
| `+0x10` | `0x0` | `rb_left` | 内核写的 |
| `+0x18` | `0x1` | `pi_tree.__rb_parent_color` | 内核写的 |
| `+0x30` | `0xffffffc075926e40` | `task` | **= 传进来的 task** |
| `+0x38` | `0xffffffc076091d90` | `lock` | **= next_lock** |
| `+0x50` | `0x78` (120) | `prio` | 内核写的 |

**整个结构是完整的、内核自己写的**，没有我们 `poll` 的痕迹
（我填的是 `0xdead0000dead0000`，这里一个都没有）。

## 决定性的数字

```
orig_waiter   = 0xffffffc075703bf0
pi_blocked_on = 0xffffffc075707bf0
差            = 0x4000   ← 恰好等于 THREAD_SIZE（16 KiB 内核栈）
```

两个地址都在各自栈的**同一偏移 `0x3bf0`**：

```
栈 A: 0xffffffc075700000..704000   orig_waiter 在 +0x3bf0
栈 B: 0xffffffc075704000..708000   pi_blocked_on 在 +0x3bf0
```

## 这说明什么

1. **漏洞的行为被精确验证了**：walk 被调用时，`orig_waiter` 属于一个栈，
   而 `task->pi_blocked_on` 指向**相邻的另一个栈**同一帧位置。
   这正是 `remove_waiter()` 清错对象留下的错位。
2. **我们要盖的位置不是 `pi_blocked_on` 现在指的地方**。
   我一直在 T 自己的栈上盖章（`poll` 的栈数组），
   而 walk 读的是**另一个线程的栈**。
3. 也解释了为什么前八轮的对照实验总是"同样崩"——
   我的载荷从来没落在 walk 实际读的那块内存上。

## 下一步（有明确目标了）

不再猜偏移。需要做的是：让**盖章发生在 `pi_blocked_on` 实际指向的那个栈**上。
由于 `pi_blocked_on` 指向**相邻线程**的栈（同一帧偏移 `0x3bf0`），
可行路径是：

1. 让那个相邻线程（owner 线程）自己执行承载 syscall，
   使它的栈在 `+0x3bf0` 附近被写入；
2. 或者让 T 的 `pi_blocked_on` 指向**堆**（原计划的 slab 路线）。

`work/gdbwatch2.py` 现在能在一次调用内完成观测，
可以直接用来验证"盖章是否落在 `pi_blocked_on` 指向的地址上"——
用 gdb 在断点处写内存做对照，不需要再靠崩溃。

---

# 因果性证明（gdb 注入，不依赖任何载体）

## 方法

在 `rt_mutex_adjust_prio_chain` 的断点处，**直接改写**内核手里的
`task->pi_blocked_on->lock`，然后 `continue`，看 walk 是否改变行为。
这样把"内核读了什么"与"我们怎么把字节放进去"彻底分开。

```
python3 work/gdbinject.py exploit/build/window_stamp <noop|lockzero> 25
```

## 结果

| 模式 | 断点处 `waiter->lock` | 后续行为 |
|---|---|---|
| `noop`（只读不改） | `0xffffffc07639ca10`（有效 lock） | walk **继续**，再次命中断点 |
| `lockzero`（改成 NULL） | `(nil)` | walk **立刻死亡**，不再命中 |

`noop` 连跑 2 次都是 **2 次命中**；`lockzero` 始终只有 **1 次命中**。

## 这证明了什么

1. **内核确实在 `rt_mutex_adjust_prio_chain` 里解引用
   `task->pi_blocked_on->lock`** —— 把它改掉，执行流立刻改变。
2. 这是一条**不依赖任何 userspace 载体**的因果链：不需要 `poll`、不需要
   时机、不需要崩溃地址反推。
3. 因此"写原语的目标"是明确的：只要让 `pi_blocked_on` 指向**我们能控制的
   内存**，写进去的 `lock` 就会被内核当作指针使用。

## 为什么前八轮都没做到

`pi_blocked_on` 指向的栈，与 T 执行 `poll` 的栈**不是同一个**：

```
orig_waiter   = 0xffffffc075703bf0   (栈 A, +0x3bf0)
pi_blocked_on = 0xffffffc075707bf0   (栈 B, +0x3bf0, 相差 0x4000 = THREAD_SIZE)
```

T 在**自己**的栈上盖章，而 walk 读的是**相邻线程**的栈 —— 所以永远盖不到。
这也解释了为什么所有"对照组同样崩溃"：载荷从来没落到正确位置。

## 下一步（目标已收敛为一个具体动作）

让**承载 syscall 发生在 `pi_blocked_on` 所指的那个栈上**。
由于两个栈同属一个进程的相邻线程，可行做法：

1. 让 owner 线程（而不是 T）执行 `poll` 载体；
2. 然后用 gdb 断点验证 `pi_blocked_on->lock` 是否变成了我们填的值
   —— 这一步**不再需要靠崩溃判断**，直接看内存即可。

---

# 第 10 轮补充：第 9 轮那条结论**是错的**，已用 gdb 更正

第 9 轮写"`pi_blocked_on` 指向别的线程的栈"——错在拿
`orig_waiter`（属于**另一个线程**的 waiter）去和 `pi_blocked_on` 比。
用 gdb 直接读 `task_struct` 才是对的：

```
task->pid     = 208 (exploit)
task->stack   = 0xffffffc075728000
pi_blocked_on = 0xffffffc07572bbf0
offset        = 0x3bf0        inside own stack (16K) = 1
```

**`pi_blocked_on` 就在 task 自己的栈里**，偏移 `0x3bf0`。

## 那么为什么十轮都写不进去 —— 三个真实卡点

### 1. glibc 的 `poll()` 在 aarch64 上是 `ppoll`

| 入口 | 帧 | `do_sys_poll` 栈数组 | 覆盖 waiter(0x3bf0)? |
|---|---|---|---|
| `SyS_poll` | `0x50` | `0x3b28..0x3c18` | ✅ |
| `SyS_ppoll` | `0x90` | `0x3ae8..0x3bd8` | ❌ 差 `0x18` |

之前所有"poll 盖章"实验，实际用的都是 `ppoll`，落点比 waiter 浅 0x18，
**永远盖不到**。这一条解释了绝大部分失败。

### 2. `__NR_poll`（1068）在这份内核上返回 `ENOSYS`

```
[ws] raw poll returned -1 errno=38
```

所以没法简单地"绕开 glibc 直接调 poll"拿到那个 0x50 的帧。

### 3. ppoll 给零超时会立即返回，帧瞬间弹出

## 其它载体的覆盖情况（已算完）

关键在于 `struct poll_list` 的 `entries` 不在数组起始处，而在 `+0x10`：

| 载体 | `entries` 起 | 覆盖窗口 | 覆盖 waiter(0x3bf0)? |
|---|---|---|---|
| `SyS_poll` (帧0x50) | `0x3b38` | `0x3b38..0x3c28` | ✅ |
| `SyS_ppoll` (帧0x90) | `0x3ee8` | `0x3ee8..0x3fd8` | ❌ **差 0x2f8**（第16轮实测更正） |
| `select` | `0x3d68` | `0x3d68..0x3e68` | ❌ |
| `pselect6` | `0x3d48` | `0x3d48..0x3e48` | ❌ |

**`ppoll` 差 0x2f8**（第 16 轮实测更正；此前的"8 字节"来自错误的入口 sp）。

- `N_STACK_PPS = 30` 是编译期常量（`POLL_STACK_ALLOC=256`、`poll_list` 头 16B），
  加大 `nfds` 不会让栈数组变长，超出部分走 `kmalloc`；
- `do_sys_poll` 的数组偏移 `0xa8` 和帧 `0x420` 也都是编译期常量。

所以 **`ppoll` 够不到 waiter，且这不是调参能解决的**。gdb 实测也确认：
无论 slot 取 25/31/33，waiter 里都没有我们的标记。

## 最终结论：栈上盖章这条路在本内核上差 0x2f8 而不可用（第 16 轮实测更正）

唯一能覆盖的入口是 `SyS_poll`（帧 0x50），但 `__NR_poll`(1068) 返回 `ENOSYS`，
glibc 的 `poll()` 又只会走 `ppoll`。**差 0x2f8，且两侧都是常量。**

这解释了十轮里所有失败：不是时机、不是偏移算错，而是**这个内核的
`poll`/`ppoll` 入口组合恰好让仅有的可用入口比目标浅（第 16 轮实测：`ppoll` 差 `0x2f8`）**。

## 这条边界的意义

差 `0x18` 不是随手能补的：`do_sys_poll` 的数组偏移 `0xa8` 和
`N_STACK_PPS=30` 都是编译期常量，`nfds` 改变不了它。
要跨过 0x18，只有三条路：

1. 找到 `SyS_*` 帧为 `0x50` 且通向 `do_sys_poll` 的其它入口（已确认没有）；
2. 让 `ppoll` 的调用者帧变小（改内核，不现实）；
3. **不用栈，改用堆**（slab 路线）——这条路不受 0x18 制约，
   但仍卡在"没有可控可回读的内核内存"上。
