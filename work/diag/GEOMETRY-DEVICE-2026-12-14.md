# 真机栈几何静态重算（回应审查者致命问题 1）

方法：`work/ota/Image-hma` 是 raw arm64 Image，**file offset 0 == 链接时 `_text` 0xffffff8008080000**；
用 `work/diag/stackcalc/devdis.py <VA> <len>` 反汇编并沿实际调用链累计 `sp` 调整（含 LTO 内联）。

## 1. futex 侧：rt_mutex_waiter 深度

| 帧 | 符号/地址 | 指令证据 | 帧大小 |
|---|---|---|---|
| SyS_futex | `SyS_futex.cfi` @0xffffff80082b1320 | `sub sp, sp, #0xa0` | 0xa0 |
| do_futex | `do_futex.cfi` @0xffffff80082aaf7c | `stp x28,x27,[sp,#-96]!` + `sub sp, sp, #0x1c0` | 0x220 |
| futex_wait_requeue_pi | **无符号（LTO 内联进 do_futex）** | waiter 作为 x2 传入 `rt_mutex_wait_proxy_lock.cfi`（调用点 0xffffff80082ac210），前一条 `add x2, sp, #0xd0` | waiter@sp+0xd0 |

⇒ **waiter 深度 = 0xa0 + 0x220 − 0xd0 = E−0x1f0**
（审查者给的 "do_futex 0x60" 只算了第一个 `stp`，漏掉 `sub sp,#0x1c0`；实际 0x220。）

交叉参考：`exploit/include/geom.h` 里此前写的 **E−0x1d0** 是 **HLK-AL00 参考值**
（xiaobright/ghostlock-hlk-al00），不是 HMA-AL00 的实测；与本次 HMA Image-hma 静态值
E−0x1f0 的 0x20 差异不构成“HMA 运行时偏 0x20”的证据。HMA 的静态值为 E−0x1f0；该值也未经
运行中 HMA 动态实测。不要用 0x1d0 反推修改 `GL_WAITER_OFF`（现为 0x58）。

## 2. ioctl 载体侧：1288 字节 copy 落点

| 帧 | 符号/地址 | 指令证据 | 帧大小 |
|---|---|---|---|
| SyS_ioctl | `SyS_ioctl.cfi` @0xffffff800848b2c8 | `stp x28,x27,[sp,#-96]!` + 成对 stp | 0x60 |
| do_vfs_ioctl | `do_vfs_ioctl.cfi` @0xffffff800848a4a0 | `sub sp, sp, #0xb0` | 0xb0 |
| erecovery_ioctl | `erecovery_ioctl.cfi` @0xffffff8009e7fef4 | `stp x29,x30,[sp,#-16]!`；cmd 0xad01 → `bl erecovery_write_event_user.cfi` | 0x10 |
| erecovery_write_event_user | `.cfi` @0xffffff8009e7f638 | `stp x28,x19,[sp,#-32]!` + `sub sp, sp, #0x510`；`add x0, sp, #0` + memset(…,0x508)；`__arch_copy_from_user(dst=sp+0, src=user_arg, n=0x508)` | 0x530 |
| └ 缓冲区 | — | 用户 buffer 与 sp+0 **1:1** 拷贝 | sp+0 |

⇒ **载体载荷深度 = 0x60 + 0xb0 + 0x10 + 0x530 − 0 = E−0x650**

## 3. 静态结论（**不可直接写进二进制**）

按上面两数：`GL_WAITER_OFF(device) = 0x650 − 0x1f0 = 0x460`（若用 geom.h 的 0x1d0 则 0x480）。

**但静态推导在本仓库已被证伪过一次**：同一套方法算 QEMU(gcc) 得
`carrier 0x5f0 − waiter 0x2d0 = 0x320`，而真机/guest 实测（notes/EVIDENCE.md §九）是
`buffer=stack+0x3870`、`waiter=stack+0x3bf0` ⇒ **0x380**；静态值正好差 **0x60（= 一个完整
rt_mutex_waiter）**。也就是说：错 0x60 就整块错过 waiter，第一次写必然 panic。

## 4. 修复方案（已确认仓库已有安全校准器）

`exploit/src/geom.c` 已实现**不会 panic 的运行时校准**（`geom_calibrate()`）：
探测只在被覆盖位置填"真实的 rt_mutex + 真实 prio"，命中时 walk 在 [3'] 早退、
未命中时 waiter 保持内核原值 ⇒ 两种结果都不解引用攻击者数据。
它的 carrier 是 `poll(2)`：真机静态载荷深度为
`SyS_poll 0x60 + do_sys_poll 0x3f0 − copy_dst(sp+0x5c) = E−0x3f4`
（`do_sys_poll` @0xffffff800848dc24：`stp…[sp,#-96]!` + `sub sp,#0x390`；copy dst `add x21, x20, #0xc`，x20=sp+0x50）。

结论：**真机写阶段之前必须先跑 geom 校准**，用测得的 waiter 深度换算
`GL_WAITER_OFF = 载体载荷深度(0x650, 静态可信任的部分) − 实测 waiter 深度`；
校准失败/环境异常（geom.h 的 GEOM_ABORTED）就整体放弃，不写。
`GL_CARRIER_LEN` 仍为 0x508（= erecovery 结构体大小，静态可信）。

## 5. 更正（2026-12-14 下午）：0x60 之谜解开 = `logger_ioctl` 包装帧

`/dev/hwlog_exception` 的 `unlocked_ioctl` 不是 `erecovery_ioctl`，而是
`hw_logger.c` 的 **`logger_ioctl`**，它再按 cmd 分发到 `erecovery_ioctl`
（`build/Code_Opensource/kernel/drivers/staging/android/hwlogger/hw_logger.c:718`）。
把它加进两边的链后，静态方法与 QEMU 实测完全吻合：

| | QEMU (gcc) | 设备 (clang9+LTO) |
|---|---|---|
| SyS_ioctl | 0x40 | 0x60 (`SyS_ioctl.cfi`, `bl do_vfs_ioctl.cfi` @0x848b400) |
| do_vfs_ioctl | 0x90 | 0xb0 (`sub sp,#0xb0`) |
| logger_ioctl | **0x60** (`stp -96`) | **0x90** (`sub sp,#0x90`；**内联了 erecovery_ioctl**，直接 `bl erecovery_write_event_user.cfi` @0x919ad10) |
| erecovery_ioctl | 0x10 | 0（被 LTO 内联） |
| erecovery_write_event_user | 0x540（buffer@sp+0x30） | 0x530（buffer@sp+0, `movz w2,#0x508`） |
| **D_carrier** | **0x650** | **0x6d0** |
| futex waiter 深度 | 0x80+0x120+0x1c0−0x90 = 0x2d0 | 0xa0+0x220−0xd0 = **0x1f0** |
| **GL_WAITER_OFF** | **0x380** = 已验证的工作值 ✓ | **0x4e0** |

⇒ 静态推导方法**已被 QEMU 实测值 0x380 验证**；之前"静态不可信"的结论作废（只是少算了一帧）。

## 6. 但：设备上 erec 载体 **差 0x30 装不下整个 waiter**

设备 payload 长度固定 0x508（`movz w2,#0x508`）。waiter 起始在 payload 偏移 0x4e0，
字段到 +0x58（deadline）⇒ 0x4e0+0x58 = **0x538 > 0x508**。
即 tree_entry（0x00–0x17，写原语用）落在载荷内，但 **task(+0x30)/lock(+0x38)/prio(+0x50) 落在
载荷外**（保持内核原值）⇒ 捕获（需要 lock->owner=FT）不可行；写原语理论上可只靠 tree_entry，
但需要另行论证。

## 7. E 载体的精确定义与已排除项

需要一条 syscall 链：`copy_from_user(dst=sp+b, n=L)` 且
`D_c = Σframes − b ∈ [0x1f0, 0x1f0 + L − 0x58]`、`L ≥ 0x58`（waiter 完整落在载荷内）。
已查设备 Image-hma：
- `logger_ioctl` 的兄弟分支：zrhung D_c≈0x178（太浅）、memcheck D_c≈0x208 但 copy len 0x40
  （0x18+0x58=0x70 > 0x40，不够）、fdleak 大 copy 走 `sock_kmalloc` 堆、erecovery 0x6d0（差 0x30）；
- `ip_mc_msfilter`：设备上是 `sock_kmalloc` 堆缓冲，不是栈缓冲；
- `do_ip_setsockopt`：**订正（2026-12-14，M1）**——`do_ip_setsockopt` 确实有
  `copy_from_user(dst=sp+0x38, n=0x108)`（`add x0,sp,#0x38`@0x1fecfe8、`mov w2,#0x108`@0x1fecfec），
  长度 0x108 足够；旧记录"只有 0x8/0xc 字节、太短"是看错了目标指令。
  真实链为 SyS_setsockopt(0x60) → sock_common_setsockopt(0x40) → udp_setsockopt(0x30)
  → do_ip_setsockopt(0x1b0)，`D_c = 0x60+0x40+0x30+0x1b0−0x38 = 0x248`，
  `off = 0x248−0x1f0 = 0x58`。详见 `E-CARRIER-CANDIDATES.md`。

⇒ **结论（已订正）**：设备载体**已找到并定为 mcast IPv4 `MCAST_*_SOURCE_GROUP`**
（无 device-node 依赖）：`D_c=0x248`、`D_W=0x1f0` ⇒ `off=0x58`，余量 0x50；
逐帧证据与订正记录见 `E-CARRIER-CANDIDATES.md`。E 载体搜索**关闭**，
不再需要 IP_OPTIONS/msfilter/getsockopt 等候选。
