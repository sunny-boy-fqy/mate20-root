# 堆地址泄露：找到了（第 11 轮）

十轮以来堆路线一直被判定"缺可控可回读的内核内存"，因为
`/proc/slabinfo`、`/proc/vmallocinfo` 在 uid 2000 下都被拒。
**本轮找到了另一个面：`/proc/net/*` 会打印 `sk` —— 一个真实的堆指针。**

## 实测（uid 2000，无需任何 capability）

```
[s2] AF_UNIX dgram = 3
[s2] ---- /proc/net/unix (after unix socket) ----
       Num  RefCount Protocol Flags Type St Inode Path
       fffffff5754b7500: 00000002 00000000 00000000 0002 01  1068

[s2] ---- /proc/net/netlink ----
       sk
       fffffff576a5b800 ...
       fffffff576268800 ...
       fffffff57626f800 ...
```

`fffffff5754b7500` 就是 `struct sock`（`unix_sock`）的内核堆地址。
日志：`work/logs/...`（本轮 `sk2` 运行）。

## 为什么这解决了关键问题

| 之前 | 现在 |
|---|---|
| 拿不到任何堆地址 | ✅ `/proc/net/unix` 给 `sk` 指针，uid 2000 可读 |
| 无法把 fake waiter 指到可控内存 | ✅ 可以把 `pi_blocked_on` 指向一个**我们自己创建的 socket 对象** |
| 无法验证写入 | ✅ 该地址可控、可回读（配合 gdb 或 `MSG_PEEK`） |

`/proc/net/packet` 也打印 `sk`，但 `AF_PACKET` 需要 `CAP_NET_RAW`；
`AF_UNIX` / `netlink` 不需要特权，**这条路对普通应用可用**。

## 需要注意的细节

1. 打印的 `sk` 值末尾两位在各次运行里是 `00`，说明经过指针混淆/对齐处理的可能性低，
   但仍需在真机上确认（`kptr_restrict` 若为 1 会变成全 0）。
2. 地址是 `struct sock` 的基址，不是任意可写区；要用它当 fake waiter，
   得知道 `struct sock`（或 `unix_sock`）内部哪些字段可控、偏移多少。
   这需要按本机 pahole 实测，**不能照搬参考实现**。
3. `sk` 的生命周期与 socket 绑定：只要 socket 不关，地址就稳定。

## 下一步（具体、可验证）

1. 用 pahole 取 `struct unix_sock` / `struct sock` 的布局，找一块
   **用户能写入且偏移已知**的区域（例如 `sk_receive_queue` 挂的 skb 数据，
   或 `unix_sock` 的某些字段），作为 fake `rt_mutex_waiter` 的落点；
2. 用 `setsockopt`/`sendmsg` 把 fake waiter 写进该区域；
3. 让 `pi_blocked_on` 指向 `sk + 目标偏移`；
4. 用 `work/gdbinject.py` 同款手段在断点处**验证** `waiter->lock` 是否被读成我们的值。

这条路线不受"栈上差 0x2f8"的制约，也不再缺地址。

---

## 但"有地址"还不等于"能放内容"（本轮继续实测）

拿到 `sk` 地址之后，需要**在该对象内找一块 96 字节、我们可写、偏移已知**的区域。
本轮逐个排除了候选：

| 候选 | 结论 |
|---|---|
| `unix_sock` 自身字段 | ❌ 全是标量或内核指针，没有 96 字节连续可控区 |
| `sk_receive_queue` 上的 skb 数据 | ❌ skb 数据在**独立 kmalloc**，不在 `unix_sock` 内 |
| `sk_filter` → `bpf_prog` | ❌ `unprivileged_bpf_disabled=2`（本机），且 `bpf_prog` 头部是元数据不可控 |
| `sk_buff` 头部字段 | 需另取地址，且头部多数字段由内核填写 |

**所以现状是：有了地址，但没有"可控内容"的落点。**
这比之前（既没地址也没落点）前进了一步，但还不足以构造 fake waiter。

## 准确的下一步

需要一个**既是内核对象、又能承载用户数据**的目标。可行方向：

1. **`msg_msg`**：SysV 消息队列，`msgsnd()` 会把用户数据存进
   `struct msg_msg` 紧随其后的区域（`kmalloc`），内容完全可控。
   地址可通过 `/proc/sysvipc/msg`（若可读）或 gdb 取得。
2. **`sk_buff` 的线性数据区**：`sendmsg` 后 `skb->head` 指向 kmalloc 缓冲，
   内容可控；`/proc/net/unix` 不给这个地址，但可用 gdb 定位。
3. **`pipe_buffer` 页**：`write()` 写入的数据页，内容可控，地址需泄露。

这三条都需要"再泄露一个地址"，但目标对象的内容可控性已经明确。
`work/gdbinject.py` 可以在断点处直接验证这些候选是否可用。

---

## 本轮把"可控内容对象"逐个测了一遍（结果汇总）

| 原语 | uid2000 可用 | 内容可控 | 地址可得 |
|---|---|---|---|
| `/proc/net/unix` 的 `sk` | ✅ | — | ✅ **堆地址** |
| `/proc/net/netlink` 的 `sk` | ✅ | — | ✅ |
| `add_key`/`keyctl` payload | ✅ 成功（96B 可读写） | ✅ | ❌ 无地址 |
| SysV `msg_msg` | ❌ `msgget`=ENOSYS（`CONFIG_SYSVIPC` 未设） | — | — |
| `SO_ATTACH_FILTER` | ❌ `ENOMEM`（`bpf_prog_alloc` 失败） | — | — |
| `unprivileged_bpf_disabled` | =2 | — | — |
| `memfd_create` / `userfaultfd` / `io_uring` | ❌ 均 ENOSYS | — | — |
| `perf_event_open` | ❌ EACCES（paranoid=3） | — | — |

**结论：`
有一个已知堆地址` 和 `有一个完全可控的 96 字节对象` 这两件事各自成立，
但**没有任何一个原语能同时提供两者**。**

## 这就是当前的确切缺口

```
/proc/net/unix  ->  sk 地址           (地址 ✅  内容 ❌)
add_key payload ->  96B 完全可控      (地址 ❌  内容 ✅)
```

要把它们接起来，需要：
- 在 `struct sock`（地址已知）里找到 96 字节可控区，或
- 拿到 `user_key_payload`（内容可控）的地址。

前者已排查：`unix_sock` 字段全是标量/内核指针，无可控连续区；
后者需要额外泄露，本内核上暂未找到面。

## 这条路的价值（为什么仍然值得记下来）

这是**第一次**在 uid 2000 下拿到真实堆地址（`/proc/net/unix` 的 `%pK`），
推翻了之前"堆路线缺地址"的判断。缺口从此变成一个具体的、
可以针对性质疑的问题：**`struct sock` 里有没有 96 字节可控区？**
