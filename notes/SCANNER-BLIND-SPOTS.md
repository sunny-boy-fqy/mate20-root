# 第 16 轮：扫描器的两个盲区，以及随之而来的一个诱人假象

## 做了什么

之前 `deep_carrier.py` 有两个盲区：

1. 只匹配紧跟在 `add x0, sp, #N` 后的调用，漏掉 `mov x0, x19`
   （x19 由 `add x19, sp, #N` 得来）；
2. 只追直接 `bl`，看不到通过函数指针调用的驱动 ioctl 处理函数。

新写 `work/scan_all_copies.py` 做全内核单遍反汇编，跟踪
`sp-派生寄存器 -> x0`，共找到 **958 个栈缓冲区拷贝点**（旧扫描器只看到几十个）。

## 一个诱人的假象，以及它为什么是假的

按"缓冲区起点深度 ≥ 0x2d0"过滤，得到 10 个候选，其中最像的一个：

```
thp_mt_wrapper_ioctl_set_coordinate
  frame 0x380, buf sp+0x40, copy len 412 (0x19c)
  own_depth = 0x340  ->  缓冲区覆盖深度 [0x1a4, 0x340]，包含 waiter 的 0x2d0
  offset of waiter inside buffer = 0x70
```

结构体 `thp_mt_wrapper_ioctl_touch_data` 经 pahole 确认正好 **412 字节**，
与反汇编里 `mov x2, #0x19c` 一致 —— 看起来完美。

**但 `scanner` 算的是「相对该函数自己 sp」的深度，不是相对系统调用入口。**
把调用链加上：

```
SyS_ioctl                            0x040
do_vfs_ioctl                         0x090
thp_mt_wrapper_ioctl                 0x0b0
thp_mt_wrapper_ioctl_set_coordinate  0x380
                                累计 0x500
buffer = sp+0x40  ->  起点深度 0x4c0
覆盖深度 [0x324, 0x4c0]
waiter 0x2d0  <- 差 0x54，不覆盖
```

**结论：这 10 个候选全部是「函数内深度」的假象，加上调用者帧后都太深。**

## 而且这条路在本机也走不通

```
[t] open(/dev/input_mt_wrapper) -> -1 errno=2 (No such file or directory)
```

该驱动由触摸屏硬件探测注册，QEMU 里没有该硬件，设备节点不存在。

## 修正后的结论

- 全内核 958 个栈拷贝点已扫；
- 按**入口相对深度**能覆盖 `0x2d0` 的，仍然只有 `prctl_set_auxv`（`0x2d8`）；
- 而它对 uid 2000 返回 `EPERM`。

**栈上盖章：仍然没有可用载体。** 但这次的"没有"是扫过 958 个点之后的结论，
而不是只看了几个 syscall。

## 方法论记录

`scan_all_copies.py` 的输出已加上明确警示：

```
NOTE: these are function-relative; add caller frames for entry depth.
      deep_carrier.py is the authoritative entry-relative scan.
```

避免下一次再把"函数内深度"当成"入口深度"。
