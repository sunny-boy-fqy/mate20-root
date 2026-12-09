# 十二轮失败的真正根因：MCAST 在本内核走堆，不走栈

## 证据

`do_ip_setsockopt` 在本内核被 LTO 内联/改名成 `do_ip_setsockopt.isra.4`
（`0xffffff8009409e90`，帧 `0x180`）。反汇编里 MCAST 相关的拷贝点：

```
0x940a35c:  bl <memdup_user>          <- 堆分配，不是栈
0x940a850:  bl <memdup_user>
0x940a4e4:  cmp w23, #0x108           (MCAST_MSFILTER 大小检查)
0x940aa5c:  cmp w23, #0x108
```

唯一真正的栈缓冲拷贝是 `group_req` 那条：

```
0x940a228:  add x20, sp, #0x60
0x940a22c:  mov x2, #0xc              (12 字节)
0x940a234:  bl  <__arch_copy_from_user>
```

**它只拷 12 字节，目标是 `sp+0x60`，与 `MCAST_MSFILTER` 的 0x108 无关。**

## 对照参考实现

参考实现（`refs/ghostlock-hlk-al00/exploit/ghost1.c:920-923`）的注释：

```
MCAST 载体几何（本机 270 内核反汇编实测）：
  copy 深度 = SyS_setsockopt 0x60 + sock_common_setsockopt 0x40
            + udp_setsockopt 0x30 + do_ip_setsockopt 0x1b0 - dest(sp+0x38)
            = E-0x248
```

它的内核用的是**栈缓冲 `sp+0x38`**。我们的内核用 `memdup_user`。
**同一个源码、同样的调用，不同内核编译出来走完全不同的路径。**

## 为什么这解释了全部十二轮

我从第 1 轮起就用 MCAST 作为"盖章"载体，并反复困惑于：

1. 为什么盖章后 waiter 里没有标记 → **因为 MCAST 的数据根本没进栈**
2. 为什么"不盖章的对照组"崩溃方式一模一样 → **因为盖章本来就没发生**
3. 为什么换 slot、换偏移都不行 → **因为不存在那个栈缓冲**

**所有对照实验一致性，至此有了确定解释。**

## 这对剩余工作意味着什么

1. **不能照搬参考实现的载体几何** —— 必须按本机 vmlinux 重新测。
   这一点我在 `notes/CARRIER-GEOMETRY.md` 里写过，但没落实到 MCAST 上。
2. 本机真正能往栈上写的地方，第 11/12 轮已经扫完（`poll`/`ppoll`/`prctl`），
   全部差一点点或不可达。
3. 参考实现还用了**堆上的 fake task / fake lock / fake waiter**
   （`GHOST1.C` 的 `P4_FT_*`、`P2_LOCK*` 布局），那条路不依赖栈，
   但它需要"知道堆地址"——而第 11 轮已确认 `/proc/net/unix` 能给 `sk` 地址。

## 立刻可验证的推论

若第 3 点成立，则应当能用**堆上的 fake waiter** 完成写原语，
且完全绕开"栈上差 8 字节"的问题。验证方法现成：
用 `work/gdbinject.py` 在断点处把 `pi_blocked_on` 指到一个已知堆对象，
看 walk 是否消费它。

---

## 已用 gdb 验证：改了 prio 内核就按我们的走

在断点处直接改 `waiter->prio = 139`（原值 120），`continue` 之后：

```
BEFORE:  pid=160 waiter=...a8bbf0 lock=...9b3390 prio=120
plant :  pc=0x1 prio=139
AFTER :  STOPPED AGAIN  pc=0xffffff800811e3b0  (rt_mutex_adjust_prio_chain)
```

`prio` 从 120 改成 139 后，`rt_mutex_waiter_equal(waiter, task_to_waiter(task))`
不再成立，`requeue` 保持 true，walk **继续走到下一轮链**并再次命中断点。

**这证明：只要位置对、字段对，内核完全按我们的输入执行。**
剩下的不是"内核不配合"，而是"我们够不到那块内存"。

## 十二轮的完整因果链

| 结论 | 状态 |
|---|---|
| `pi_blocked_on` 在 task 自己栈上，偏移 `0x3bf0` | ✅ gdb 实测 |
| 内核确实解引用 `pi_blocked_on->lock` | ✅ 注入 NULL 立刻死 |
| 改 `waiter->prio` 能改变 walk 走向 | ✅ 本轮实测 |
| **MCAST 在本内核走 `memdup_user`（堆），不进栈** | ✅ 反汇编确认 |
| 本机能进栈且够深的载体 | ❌ `poll`=ENOSYS / `ppoll` 差 8B / `prctl` 不可达 |
| 堆路线：有地址、有内容，但两者不在同一对象 | ❌ 未解 |

前四条是十二轮真正积累下来的、可复现的事实。后两条是仍未解决的。
