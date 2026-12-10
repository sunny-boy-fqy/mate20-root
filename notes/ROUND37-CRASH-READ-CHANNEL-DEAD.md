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
