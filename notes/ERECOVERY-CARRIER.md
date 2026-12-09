# 第 19 轮：erecovery 载体 —— 找到了正确的深度，但被"窗口"挡住

## 为什么这轮值得做

前 18 轮里 `ppoll` 差 `0x2f8`、`prctl` 被 EPERM。本轮写
`work/scan_varlen.py` 补上最后一个盲区：**变长拷贝**（长度由参数传入，
不是立即数），共找到 **160 个**这类站点，之前全被扫描器丢弃。

## 找到的候选：`erecovery_write_event_user`

`work/scan_varlen.py` 输出里 `prctl_set_auxv` 只有 `0x168`，
但另一个更深：`erecovery_write_event_user`，自身深度 `0x510`。

用反汇编精确核对：

```
erecovery_write_event_user:
  sub  sp, sp, #0x540        <- 帧 0x540（不是扫描器估算的 0x510）
  add  x0, sp, #0x30         <- 缓冲区
  mov  x21, #0x508           <- 拷贝 1288 字节
  bl   __arch_copy_from_user
```

调用链（实测帧大小）：

```
SyS_ioctl            0x40
do_vfs_ioctl         0x90
erecovery_ioctl      0x10
                   ------
累计                 0xe0
```

实测入口 sp（gdb）：`stack+0x3d80`。于是

```
缓冲区 = 0x3d80 - 0x540 + 0x30 = 0x3870 .. 0x3d78
waiter = 0x3bf0
覆盖 ✅   偏移 = 0x3bf0 - 0x3870 = 0x380
```

**这是 19 轮里第一个「深度正确 + 用户可控 + uid 2000 可调用」的载体。**

## uid 2000 实测可调用

设备节点 `/dev/hwlog_exception` 在内核里注册成功（启动日志
`logger: created 128K log 'hwlog_exception'`），只是 initramfs 里没有 mknod。
自己 mknod 后：

```
[er] /proc/misc: 118 hwlog_exception
[er] open -> 3
[er] now uid=2000
[er] ioctl(0xad01) -> 0 errno=0 (Success)
```

`ERECOVERY_WRITE_EVENT = _IO(0xAD, 1) = 0xad01`。
（中途试过 `0x4501` 得到 EPERM —— 那是落到了 logger 自己的 write 路径，
命令值写错；`0xad01` 才是 erecovery。）

## 但载体在 walk 之前就消失了

我让 T 自己发 ioctl（缓冲区在 T 自己的栈上），然后 main 调 `sched_setattr(T)`
触发 walk。gdb 单次运行内实测：

```
WALK pid=165 waiter=0xffffffc075b1bbf0
  waiter+0x38 = 0xffffffc075f96890      <- 内核原值
  （我填的是 0xdead0000dead0000）        <- 不在
```

**标记没有落到 waiter 上。** 原因不是偏移算错（已核对 `0x380`），而是：

```
ioctl 返回 -> erecovery 的 0x540 帧被弹出
          -> T 回到用户态
          -> 随后 sched_setattr 让 T 重新进入内核，
             在同样的深度压入新帧，把 0x3870.. 整段覆盖掉
```

## 对照实验（必须做，而且它否决了）

| 版本 | `waiter+0x38` 填的值 | 结果 |
|---|---|---|
| 实验 | `0xdead0000dead0000`（非法指针） | 无 `rtmutex_common.h:69`，仅 soft lockup |
| 对照 | `0`（良性） | 同样无 BUG，soft lockup |

**两者表现一致 → 载体没有生效。** 这正是前几轮反复踩的坑，这次用对照提前拦住了。

## 结论：缺的是"拷贝后阻塞"

```
erecovery: 深度 ✅  可控 ✅  可达 ✅  但拷贝后立即返回，帧不保活 ❌
ppoll:     阻塞 ✅  可控 ✅  可达 ✅  但深度差 0x2f8 ❌
```

需要的载体必须**同时**满足：深度 ≈0x2d0、用户可控、**拷贝后阻塞在内核里**。

参考实现的 MCAST 在它的内核上正好是这样（`do_ip_setsockopt` 栈缓冲 +
随后阻塞在 socket 锁上）。**本内核同一条路径改成了 `memdup_user`，
所以既没有栈缓冲，也就没有"拷贝后阻塞"这个窗口。**

## 下一步（明确、可验证）

在 `work/scan_varlen.py` 的 160 个变长拷贝点里，筛出那些**拷贝后还会阻塞**
的（`mutex_lock_interruptible` / `wait_event` / `schedule` / socket lock），
且深度在 `0x2d0 ± 0x100`。这是一个可以机械筛选的条件，
不需要再猜。
