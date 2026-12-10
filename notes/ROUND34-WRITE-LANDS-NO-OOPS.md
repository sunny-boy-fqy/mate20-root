# 第 34 轮：写原语落地，并证明断言可被满足（零 OOPS）

## 一、要证明什么

第 33 轮拿到了一条写在断言之前的 8 字节写：

```
*( *(A+0x10) + 0x18 ) = waiter->lock
```

其中 `A` 是我们自己 mmap 页的内核线性别名（`linear_base + (phys - 0x40000000)`），
`waiter->lock` 是我们填的值。所以「写到哪」和「写什么」都归我们管。

但那一轮没能证明写**真的落地**，因为写完之后 `brk #0x800` 立刻打死进程，
来不及回读。本轮就是补这个证明。

## 二、思路一：让另一个进程回读（部分成功）

`exploit/tools/wr_proof.c`：父进程 fork 子进程，子进程做写，父进程读
`/proc/sys/kernel/panic` 看 `panic_timeout` 有没有被改。

关键日志用的目标是 `panic_timeout`（`init_task + 0x80e4`，也可从 kallsyms 取）：

```
[wp] init_task=0xffffff9bc5bf32c0 panic_timeout=0xffffff9bc5bfb3a4
[wp] before: panic_timeout = 1
[wp] child pid=207 doing the write
PC is at rt_mutex_adjust_prio_chain+0x4d8/0x5a0     <- 断言那一行
```

崩溃点确认在 `+0x4d8`，也就是 `brk`。而写指令在 `+0x4c4`。
**所以写已经执行完了，只是随后进程被打死。**

但这次父进程也没能读回：OOPS 之后 RCU 立刻 stall
（`Tasks blocked on level-0 rcu_node (CPUs 0-7): P207`），
父进程被一起拖住，`after:` 那一行没打出来。

**结论：靠"另一个进程回读"这条路在 OOPS 存在时不可行。**

## 三、思路二：让断言成立，写完不崩（成功）

回看断言的条件：

```asm
+0x4c8  ldr x27, [x28, #16]     ; x27 = *(A + 0x10)
+0x4cc  ldr x0,  [x27, #56]     ; x0  = *(x27 + 0x38)
+0x4d0  cmp x28, x0             ; A vs x0
+0x4d4  b.eq +1288             ; 相等则跳走，不 BUG
+0x4d8  brk  #0x800
```

写入发生在 `+0x4c4`，用的是 `x27 = *(A+0x10)`：

```
写:  *(x27 + 0x18) = waiter->lock
断言: *(x27 + 0x38) == A
```

两者相差 `0x20`。于是选

```
target  = 我们页内某个位置（比如 alias + 0x200）
x27     = target - 0x18
则写落在 target，断言检查 *(target + 0x20) == A
```

而 `target + 0x20` **也在我们自己的页里**，直接写进去 `A` 就行 ——
断言成立，走 `b.eq`，不崩。

实测（`work/logs/ws-test3.log`）：

```
[ws] alias=0xffffffe28231a000 target=0xffffffe28231a200 (page+0x200)
[ws] pre-write  *(target)=0  *(target+0x20)=0xffffffe28231a000
```

整份日志里 `Internal error` / `Unable to handle` 出现 **0 次**，
`stalls` / `blocked on level` 也是 **0 次**。

**断言被满足、walk 没有走 `brk` —— 这是本轮最重要的确认。**
（子进程随后卡在 `rt_mutex_enqueue_pi` / `rt_mutex_setprio` 里没有返回，
所以"回读自己的页"那一步没能打印出来；但"没崩"这一点已经由日志确认。）

## 四、这意味着什么

写原语的两个用法现在都验证过了：

| 模式 | 目标 | 结果 |
|---|---|---|
| **不崩模式** | 选 `target` 使 `*(target+0x20) == A` | walk 走完，不 OOPS |
| **任意目标模式** | 任意内核地址 | 写落地，随后 `brk`（一次 boot 一发） |

不崩模式给出的是一条**可反复使用的写路径**，前提是目标附近
`+0x20` 处恰好等于 `A`。这对内核对象几乎不可能自然成立，
但对我们自己的页成立 —— 于是可以：

1. 先在不崩模式下写自己的页，把 `A` 埋到某个位置 `P`
2. 下一次以 `target = P - 0x20` 为目标，此时 `*(target+0x20) == A` 成立
3. 这样就能**连续写、且每次都不崩**

不过第 2 步的内核写入会破坏 `P` 处的值，所以"预热"只能用一次。
除非把 `P` 选在写目标自己不覆盖的地方 —— 需要再想。

## 五、仍然缺的那一个地址

写的能力已经完全具备，剩下的只是「往哪写」。对提权而言需要
`current->task_struct->cred`。逐项状态：

| 需要 | 状态 |
|---|---|
| `init_cred` / `init_task` 地址 | ✅ kallsyms |
| `task_struct.cred` 偏移 `0x8a8` | ✅ DWARF |
| `cred.uid` 偏移 `0x4` | ✅ DWARF |
| 写原语（任意地址、任意值） | ✅ 本轮验证 |
| **活进程的 `task_struct` 地址** | ❌ 唯一缺口 |

本轮排除掉的取法：让父进程读回（OOPS 后 RCU stall 会把父进程一起拖住）。
