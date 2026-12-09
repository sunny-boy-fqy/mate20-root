# 第 22 轮：把"受控解引用"的精确语义测出来了

## 内核到底做了哪几步

崩溃点 `rt_mutex_adjust_prio_chain+0x1b8`，反汇编：

```
ldr  x24, [x28, #16]      ; x28 = 我们控制的 lock 值 A
                          ; A+0x10 = rt_mutex.waiters.rb_leftmost
ldr  x0,  [x24, #56]      ; top_waiter->lock   (rt_mutex_waiter.lock @ 0x38)
cmp  x28, x0
b.ne ...+0x4d8            ; 不等 -> BUG_ON
```

所以内核把 `waiter->lock` 当成 `struct rt_mutex *`，做的是：

```
top = *(u64 *)(A + 0x10)
lock2 = *(u64 *)(top + 0x38)
```

`struct rt_mutex`（pahole）：`wait_lock` @0, `waiters` @8（`rb_root_cached`），
`owner` @24；其中 `rb_leftmost` 在 `waiters` 内偏移 `0x10`。

## 三种实测反应，与上面的读链完全吻合

| 我们给 `lock` 的值 A | 内核反应 | 解释 |
|---|---|---|
| `0xdead0000dead0000`（未映射） | fault **at** `dead0000dead0000`，`PC=_raw_spin_trylock+0x1c` | 更早的 `_raw_spin_trylock(&A->wait_lock)` 就取 `[A]` 失败 |
| `sysctl_bootid`（已映射，内容为 0） | fault at **`00000038`** | `*(A+0x10)=0` 读成功，`0+0x38` 失败 |
| `init_task`（已映射，内容可寻址） | **无 fault，soft lockup** | `*(A+0x10)` 是合法指针，walk 走进去并卡在自旋 |

## 这意味着什么

### 1. 受控指针解引用（已证实）

`lock` 的 8 个字节完全由我们决定，内核对它做两级解引用。
三组不同的值 → 三种不同的、可预测的崩溃行为。

### 2. 它同时是一个"指针字段读预言"

当 `*(A+0x10)` 是个**指向指针的字段**（例如 `task_struct.stack`、
`tasks.next`），内核会把它当指针用；若它很小（如 0 或 1），
崩溃地址就是 `值 + 0x38` —— **把我们读到的值回显出来**。

限制：只能读**指针型**字段，且真机上一旦崩溃就 panic（一次一发）。

### 3. 任务链表可以走通（gdb 验证）

```
set $t = (struct task_struct *)((char *)$t->tasks.next - 0x5f0)
```

实测输出（节选）：

```
task=… pid=2  comm=kthreadd  stack=0xffffffc07712c000
task=… pid=3  comm=rcu_gp    stack=0xffffffc077130000
task=… pid=4  comm=kworker/0:0 stack=0xffffffc077134000
```

`task_struct.stack` 在 `+0x20`，`tasks` 在 `+0x5f0` —— 与 pahole 一致。
**只要能把 `tasks.next` 读出来，就能沿链走到自己的 `task_struct`，
再读 `stack`，得到自己内核栈的地址。**

## 现在的缺口（很具体）

要让 walk 干净地走完、进而产生**写入**，需要：

```
*(A + 0x10) = &fake_top_waiter        且   fake_top_waiter + 0x38 = A
```

这两条要求 A 处的内存**内容由我们控制**。候选：

| A 的来源 | 地址已知 | 内容可控 |
|---|---|---|
| 自己的内核栈（`g_buf` 落在 `stack+0x3870`） | ❌ 需泄露 | ✅ |
| `unix_sock`（`/proc/net/unix`） | ✅ | ❌ |
| `add_key` payload | ❌ | ✅ |

**只要有栈地址，第一条路立刻通** —— 因为 `g_buf` 的内容就是我们写的，
可以摆出完整的 fake `rt_mutex` + fake top waiter。

## 泄露栈地址的两条现实路径

1. **读预言 + 任务链表**：`A = &init_task.tasks.next - 0x10`，读出一跳；
   沿链重复直到 `comm == "exploit"`；再读 `stack`。
   本机可用 gdb 替代（已验证可行），真机上需要约 2×N 次崩溃，
   而 `PANIC_ON_OOPS` 只给一次 —— **真机上这条路不通**。
2. **找一个不需要栈地址的 A**：即某个"地址已知且内容可控"的内核对象。
   第 18 轮已确认 `unix_sock`（地址已知）与 `add_key`（内容可控）
   都落在 kmalloc-2048，但 `FREELIST_RANDOM` 让页内定位不可预测。

## 本轮结论

精确语义已经拿到：**控制一个两级解引用 + 一个指针读预言**。
剩下的唯一缺口是"地址已知且内容可控的内核内存"，
而本机上这个缺口被 `SLAB_FREELIST_RANDOM` 和栈地址不可泄露同时挡住。

---

# 追加（第 22 轮后半）：写路径的精确条件

## `_raw_spin_trylock` 会写，但只在特定旧值下

```
ldaxr  w2, [x0]
eor    w1, w2, w2 ror 16
cbnz   w1, out            ; 不相等就跳过写
add    w2, w2, #0x10000000
stxr   w1, w2, [x0]       ; *** 写入 ***
```

进入写入的条件是 `w2 == ror16(w2)`，等价于值形如：

```
0x00000000   0x00010001   0xdeaddead   0xffffffff   ...
```

即**高 16 位与低 16 位相同**。

写入内容恒为 `旧值 + 0x10000000`。

## 因此写原语的精确形状

```
目标地址 A 满足 *(u32*)A == ror16(*(u32*)A)
  ->  *(u32*)A 变为  旧值 + 0x10000000
```

这是一个**受限但真实**的 4 字节写：目标旧值必须是"回文半字"，
写入的增量固定为 `0x10000000`。

## 实测确认

`pid_max` 的 backing store 是 `0xffffff800a4025b4`，值 `0x8000`：

```
ror16(0x8000) = 0x80000000 != 0x8000   -> 不写
```

与代码逻辑一致。

## 为什么这个写原语还不够

要改 `cred`（`uid` 等）需要写入**任意值**，而这里只能写 `旧值 + 0x10000000`，
且要求旧值高半字等于低半字。`cred.uid = 2000 = 0x7d0`，不满足条件。

## 本轮净收获

| 能力 | 状态 | 证据 |
|---|---|---|
| 控制 `waiter->lock`（任意 64 位） | ✅ | 三组值 → 三种崩溃地址 |
| 两级受控指针解引用 `*(A+0x10)` → `*(...+0x38)` | ✅ | fault 地址精确对应 |
| 指针字段读预言（崩溃回显） | ✅ | `0x38 = 0+0x38`, `0x39 = 1+0x38` |
| 受限 4 字节写（旧值需"回文半字"） | ⚠️ 逐字确认，未端到端演示 |
| 自洽 fake `rt_mutex`（全部在己方栈内） | ⚠️ 构造完成，但**栈地址每次运行都变**，无法在单次运行内使用 |
| 任意写 / `cred` 提权 | ❌ 未实现 |

## 栈地址是新的硬约束

`g_buf` 落在内核栈上，构造 fake `rt_mutex` 需要它的**绝对地址**。
实测两次运行该地址不同（KASLR 关闭时依然变，因为栈由 slab/vmalloc 分配）。
用户态无法读取（`/proc/self/stack` 被拒、`stat` 的 `kstkesp` 为 0）。

所以"自洽 fake `rt_mutex`"这条设计虽已成型，**在没有栈地址泄露的情况下不可用**。
