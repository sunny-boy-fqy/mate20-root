# 第 17 轮：按「覆盖」判据重扫全内核 —— 结论仍是不可用

## 修正的判据

前几轮只检查"缓冲区起点是否在 waiter 之下"，漏掉了**长缓冲区从较浅处向下延伸覆盖**的情况。
正确判据（`A` = 缓冲区起始地址，`L` = 长度，`E` = 系统调用入口）：

```
A <= E-0x2d0 < A+L      <=>      depth_start >= 0x2d0  且  depth_start-L < 0x2d0
```

新写 `work/coverage_scan.py`，同时用上 sp 派生目的地与**立即数长度**，
扫描全内核 **808** 个具备完整信息的拷贝点。

## 结果：只有 7 个能覆盖（忽略调用者帧），逐一排除

| 函数 | 自身深度 | 长度 | 允许的调用者帧 | 判定 |
|---|---|---|---|---|
| `fts_driver_test_write` | `0x328` | `0x320` | `< 0x2c8` | 触摸屏 proc 写接口，设备不存在 |
| `thp_mt_wrapper_ioctl_set_coordinate` | `0x340` | `0x19c` | **`< 0x12c`** | 实测调用链 `0x180` → **超 0x54** |
| `ts_ioctl_set_coordinates` | `0x51c` | `0x514` | `< 0x2c8` | 触摸屏 ioctl，设备不存在 |
| `dpufb_*` ×4 | `0x6f0..0x960` | 长 | `0x420..0x690` | 显示驱动，调用链远超预算 |

第 16 轮那个"看起来完美"的 `thp_mt_wrapper_ioctl_set_coordinate`：

```
允许 caller < 0x12c
实测 caller = SyS_ioctl 0x40 + do_vfs_ioctl 0x90 + thp_mt_wrapper_ioctl 0xb0 = 0x180
0x180 > 0x12c  ->  不覆盖
```

## 而且这些驱动在 QEMU 里根本无法触达

```
[d] /dev entries mentioning tp/ts/aft/touch/input:
    (empty)
```

`CONFIG_HUAWEI_TS_KIT_3_0=y` 等驱动被编译进内核，但设备由触摸屏硬件探测注册，
QEMU 的 `-machine virt` 没有该硬件，`/dev/ts_aft_set_info`、
`/dev/input_mt_wrapper` 全都不存在。

## 结论

**全内核 808 个完整拷贝点已按正确判据扫完，没有任何一个在可达前提下覆盖 `0x2d0`。**

| 载体类别 | 覆盖能力 | 可达性 |
|---|---|---|
| `poll` | ✅ | ❌ `__NR_poll`=ENOSYS |
| `ppoll` | ❌ 差 `0x2f8` | ✅ |
| `prctl_set_auxv` | ✅ 深度正好 | ❌ uid 2000 EPERM |
| 触摸屏驱动 ioctl | 部分 ✅ | ❌ 设备节点不存在（QEMU），真机也多为 root/system 专属 |
| 显示驱动 `dpufb_*` | ✅ | ❌ 调用链深度远超预算 |

栈上盖章这条路，现在是**用正确判据扫完全内核后确认不可用**，
不再是"还没找到"。
