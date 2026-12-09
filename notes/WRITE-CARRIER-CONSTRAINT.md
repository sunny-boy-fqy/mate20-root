# 写原语载体的深度约束（本轮定量结论）

这是本轮最有价值的产出：把"为什么写不进去"变成了一个**具体的数字约束**。

## 约束

原厂内核上，`rt_waiter` 与它的字段在 futex 系统调用入口 SP（记作 E）之下的位置：

| 目标字段 | 深度 |
|---|---|
| `rt_waiter` 基址 | **E-0x2e8** |
| `rt_waiter.lock` (+0x38) | **E-0x2b0** |
| `rt_waiter.task` (+0x30) | E-0x2b8 |
| `rt_waiter.prio` (+0x50) | E-0x298 |

这个数字已用**运行时证据**校正过（`work/logs/control3.log`）：
`x27`（`pi_blocked_on`）= `0xffffffe4356efbf0`，而 T 的内核栈是
`0xffffffe4356ec000..0xffffffe4356f0000`，落在偏移 `0x3bf0/0x4000`；
扣掉 `pt_regs`(0x110) 得 E，反推一致。

## 现有载体够不够

| 载体 | 内核链帧 | 栈上缓冲 | 覆盖窗口（深度） | 能否到 0x2b0 |
|---|---|---|---|---|
| `setsockopt(MCAST_MSFILTER, 0x108)` | 0x210 | `sp+0x70` | E-0x1a0 .. E-0x98 | ❌ 差 **0x110** |

按 T 的栈绝对偏移算（E 在 `0x3ef0`，waiter 在 `0x3bf0`）：

```
MCAST 写到 T-stack offset 0x3d50 .. 0x3e58
waiter 在              0x3bf0 （lock 在 0x3c28）
=> 载荷整体在 waiter 上方 0x160 字节处，方向相反，永远够不到
```
| `poll` 写回 | 0x470 | `sp+0xa8`, 240B | E-0x3c8 .. E-0x2d9 | ❌ 差 **0x29**（比 waiter 更深） |
| `ppoll` 写回 | 0x4b0 | 同上 | E-0x408 .. E-0x319 | ❌ 更差 |
| `select`/`pselect6` 回填 | 0x220 | `sp+0x98`, ≤256B | E-0x188 .. E-0x88 | ❌ 差 0x128 |

**结论：没有一个现成 syscall 能把数据写到 E-0x2b0。**
`poll` 差得最少（0x29），但它的窗口在 waiter **下方**（更深），加大 nfds 也不会
变浅——`N_STACK_PPS` 固定为 30，栈上只放 240 字节，其余走 kmalloc。

## 为什么这不是"再调一下偏移"能解决的

偏移是**编译器决定的内核栈布局**，不是可调参数。想命中 0x2b0 必须满足其一：

1. 找一个 `copy_from_user` 到**足够深的栈缓冲**（≥0x130 字节且目的地在
   E-0x2b0 附近）的 syscall——本轮已排查 poll/ppoll/select/pselect6/
   setsockopt/MCAST，均不满足；
2. 或者放弃"栈上盖章"，改成让 `pi_blocked_on` 指向**堆上可控 slab 页**
   （原计划的页回收路线），此时深度问题消失，但需要先有
   "把可控页放到已知内核地址"的原语；
3. 或者换一个 `rt_waiter` 生命周期更长的触发点（不是 `-EDEADLK` 回滚路径）。

## 已系统排查过的 syscall（本轮新增）

判据：需要 `copy_from_user` 的目的地在 **E-0x2b0 ± 0x40**，长度 ≥0x130。
下面是从 `System.map` + objdump 机械扫出来的每个候选的最深栈缓冲：

| syscall | 帧 | 最深栈缓冲 | 到达深度 | 判定 |
|---|---|---|---|---|
| `__NR_recvmsg` | 0x180 | sp+0xf8 | E-0x88 | ✗ 太浅 |
| `__NR_getsockopt` | 0x50 | sp+0x44 | E-0xc | ✗ |
| `__NR_keyctl` | 0x10 | — | E-0x10 | ✗ |
| `__NR_bpf` | 0xf0 | sp+0xc0 | E-0x30 | ✗ |
| `__NR_quotactl` | 0xe0 | sp+0x88 | E-0x58 | ✗ |
| `__NR_pselect6` | 0xa0 | sp+0x90 | E-0x10 | ✗ |
| `__NR_waitid` | 0xe0 | sp+0x48 | E-0x98 | ✗ |
| `__NR_timer_create` | 0x80 | sp+0x38 | E-0x48 | ✗ |
| `__NR_getdents64` | 0x70 | sp+0x40 | E-0x30 | ✗ |
| `__NR_poll` | 0x470 | sp+0xa8 | E-0x3c8（240B 到 E-0x4b8） | ✗ 比 waiter **更深**，方向相反 |
| MCAST setsockopt | 0x210 | sp+0x70 | E-0x1a0（到 E-0x98） | ✗ 比 waiter **更浅**，差 0x160 |

`poll` 的栈数组容量是编译期常量：
`POLL_STACK_ALLOC = FRONTEND_STACK_ALLOC = 256`，故 `N_STACK_PPS=30`、
只放 240 字节；加大 `nfds` 不会让它往下长，其余走 `kmalloc`。
**所以 poll 也救不了。**

## 堆路线（出路 2）为什么也不通 —— 本轮确认

| 前提 | 实测 |
|---|---|
| 需要一个**堆**地址给自己人肉造的 fake waiter | ❌ 没有。uid 2000 下 `slabinfo`/`vmallocinfo` 被拒，`iomem` 抹零，`kallsyms` 只给**静态**符号，不给任何 slab 对象地址 |
| 跨 cache 回收要能稳定预测 | ❌ `CONFIG_SLAB_MERGE_DEFAULT=y`：`mm_struct`/`cred_jar` 这类自建 cache 会被**合并**进通用 kmalloc cache，跨 cache 的 "free A-cache page, reallocate as B-cache" 不再有确定的 cache 边界 |
| `CONFIG_HARDENED_USERCOPY=y` | 缩小了可用作拷贝源/目的的用户指针范围 |

也就是说：**栈路线缺载体，堆路线缺地址**，两条都不通。

## 结论

在**原厂内核的当前栈布局**下，找不到一个 syscall 能把 ≥0x130 字节写到
`E-0x2b0`。这条"栈上盖章"的路要么靠一个还没发现的载体，要么放弃。

## 附带确认的事实

`-EDEADLK` 之后**不做任何盖章也会崩**（`work/logs/control3.log`，
`virtual address 00000002`），原因是 T 随后做 `sched_yield()` 循环，
系统调用复用了同一段栈，把 waiter 冲成垃圾。

所以：**T 在 futex 返回之后必须只做一个 syscall（盖章），然后纯用户态自旋**，
否则帧会被自己毁掉。`exploit/tools/stamp_v2.c` 已按这个约束实现，
并确实把崩溃值从 `2` 改成了 `-99`（证明写入发生了），只是落点还不够深。

---

# 阶段结论（第 3 轮末）

GhostLock 的**触发**已完全打通并可复现：

- `-EDEADLK` 回滚 3/3 稳定；
- 悬空 `pi_blocked_on` 保留；
- 内核确实沿它走进 `rt_mutex_adjust_prio_chain`，在 `waiter->lock` 的
  `raw_spin_trylock` 处崩（`LR=+0x88`）。

**但从"能崩"到"能写"这一步，本内核上两条路都被挡住了：**

| 路线 | 卡点 |
|---|---|
| 栈上盖章 | 没有任何 syscall 能把 ≥0x130 字节写到 `E-0x2b0`（11 个候选已系统排查） |
| 堆上 fake waiter | 拿不到任何堆地址；且 `SLAB_MERGE_DEFAULT=y` 让跨 cache 回收不可预测 |

这不是"再做几轮就能收尾"的距离，而是**缺一个原语**。诚实地说：
在只有 QEMU、没有真机可反复试错的条件下，我无法凭空造出这个原语。

能把真机阶段压到多薄，取决于这个原语。目前已经做到的是：

- `scripts/verify-offsets.py`：110 项设备偏移回归，重编内核后一条命令验证；
- `scripts/measure-carriers.py`：栈几何从 vmlinux 自动重算，不靠猜；
- `scripts/gen-target.py`：符号偏移从 `System.map` 自动回填；
- `exploit/src/kres.c`：slide 一次减法（真机上先跑 `scripts/probe-device-leaks.sh` 确认）；
- `scripts/boot-offline.sh`：一条命令把原厂内核启到用户态。

## 我建议的下一步（需要真机）

真机上有两件事是 QEMU 给不了的，而它们恰好能解锁上面两条路：

1. **真机 `/proc/slabinfo` 是否可读**（Android 上常因 SELinux 而拒，但厂商定制可能放开）。
   若能读，堆路线立刻可行。
2. **真机是否也有 `kptr_restrict=0`**。若有，`kallsyms` 同样给静态符号；
   配合 1 就可能拿到 slab 基址。

所以在真机跑一次 `scripts/probe-device-leaks.sh` 是当前信息量最高的一步。

---

# 第 4 轮补充：载体覆盖已精确到字节，但写原语仍未证实

用**运行时实测**深度（`x27` 给 `E-0x300`，不是脚本早先的 `E-0x2e8`）：

| | 深度 | poll 能否写 |
|---|---|---|
| `waiter` 基址 | `E-0x300` | — |
| `tree_entry` (+0x00) | `E-0x300` | ✅ 完整 24B |
| `pi_tree_entry` (+0x18) | `E-0x2e8` | ✅（parent+right） |
| `task` (+0x30) | `E-0x2d0` | ❌ |
| `lock` (+0x38) | `E-0x2c8` | ❌ |
| `major_only` (+0x44) | `E-0x2bc` | ❌ |
| `prio` (+0x50) | `E-0x2b0` | ❌ |

`poll` 能写 `waiter[0x00..0x27]`。**这足以覆盖两个 `rb_node` 的前段**，
但所有涉及 `lock` / `prio` / `major_only` 的判定都做不了。

**然而**：本轮所有"看起来写进去了"的崩溃信号，都被对照实验证明是
内核自身的残留状态（详见 `RB-WRITE-PATH.md` 的对照表 C/D 逐字节相同）。
所以写原语**仍未证实**。

## 缺的到底是什么（第 4 轮末的准确表述）

缺的不是"载体"（`poll` 已能写 `waiter[0..0x27]`），而是：

1. 一个**能让 `rb_erase_cached` 在我们控制的节点上执行**的时序
   （要求 `waiter_equal()==0`，而改它需要的字段都在 `+0x44` 之后，够不到）；
2. 以及一个**不依赖崩溃**的回读手段来验证写入确实发生。

两者都需要"可控且可回读的内核内存" —— 即仍未解决的堆侧原语。
