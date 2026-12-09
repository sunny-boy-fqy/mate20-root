# 第 20 轮：把"深度"和"阻塞"两个条件放在一起筛

## 为什么之前的扫描都不够

前 19 轮分别检查过：

- **深度**：`deep_carrier.py` / `coverage_scan.py` / `scan_all_copies.py`
  —— 只看拷贝落在哪一层，不看拷贝后帧还在不在；
- **可达性**：逐个试 `poll`/`ppoll`/`prctl`/`erecovery`。

第 19 轮才发现载体必须**同时**满足三条：深度 ≈`0x2d0`、用户可控、
**拷贝后阻塞**（否则帧被弹出，walk 读到的是已被覆盖的内存）。
本轮把这三条做成一个筛选器。

## 两个新工具

| 工具 | 作用 |
|---|---|
| `work/find_blocking_carrier.py` | 沿 `SyS_*` 直接调用链走 5 层，记录每个栈拷贝的入口深度，并标记拷贝后是否出现阻塞函数 |
| `work/find_carrier_by_driver.py` | 补上 ioctl/fops 这类**函数指针**入口（直接 `bl` 链看不到），按 `0xd0 + own_depth` 估算入口深度 |

## 结果

### 直接调用链上：6 个候选，全部不阻塞

| 深度 | 阻塞 | 路径 |
|---|---|---|
| `0x2d8` | ❌ | `SyS_prctl > prctl_set_mm > prctl_set_auxv` |
| `0x314` | ❌ | `SyS_recvmmsg > ... > get_compat_msghdr` |
| `0x324` | ❌ | `SyS_sendmmsg > ... > get_compat_msghdr` |
| `0x274` | ❌ | `SyS_sendmsg > ... > get_compat_msghdr` |
| `0x254` | ❌ | `SyS_recvmsg > ... > get_compat_msghdr` |
| `0x228` | ❌ | `SyS_reboot > do_exit > ...`（非载体） |

`prctl` 已知 EPERM；`*msg` 系列走 32 位兼容路径；其余不适用。

### 驱动 ioctl/fops 表上：8 个，逐个核实

| 函数 | 入口深度 | 拷贝后阻塞 | 判定 |
|---|---|---|---|
| `ctrl_stat_write` | `0x2d8` | ❌ 拷贝后直接 `sscanf`/返回 | 不可用 |
| `pn547_dev_write` | `0x338`（write 链） | ✅ `i2c_master_send` | **设备 `dsm_nfc` 未注册** |
| `hcfgk_ioctl_get_cfg` | `0x2e0` | ❌ 只有 `copy_to_user` | 不可用 |
| `file_ioctl_req_page` | `0x2e8` | ❌ | 设备不可达 |
| `cxd224x_dev_write` | `0x3e4` | ❌ | NFC 驱动，无设备 |
| `fts_driver_test_write` | `0x3f8` | ❌ | 触摸屏，无设备 |
| `thp_mt_wrapper_ioctl_set_coordinate` | `0x410` | ❌ | 触摸屏，无设备 |
| `ts_ioctl_set_coordinates` | `0x5ec` | ❌ | 触摸屏，无设备 |

## 最有价值的发现：`pn547_dev_write`

这是**唯一**同时满足"深度够 + 拷贝后阻塞"的候选：

```
frame 0x290, buf sp+0x88, len 512 (MAX_BUFFER_SIZE)
write 链 SyS_write 0x50 + vfs_write 0x40 + __vfs_write 0xa0 = 0x130
buffer depth = 0x130 + 0x290 - 0x88 = 0x338
buffer spans [0x138, 0x338]  ->  covers 0x2d0  ✅
waiter offset inside buffer = 0x68
copy 之后调用 i2c_master_send()，天然阻塞  ✅
```

**但 `/proc/misc` 里没有 `dsm_nfc`**（该驱动依赖 I2C 硬件，QEMU 的
`-machine virt` 没有对应设备）。真机上这个节点通常存在。

## 顺带确认的

`/dev/hwlog_tag`（misc 115）的 `log_tag_write`：帧 `0xa0`、缓冲区 `sp+0x7d`，
入口深度只有 `0x153` —— 太浅，不适用。

## 本轮结论

**这是 20 轮里第一次用"深度+阻塞"双条件系统性筛选。**

- 直接调用链：6 个候选，全不阻塞；
- 驱动表：8 个候选，只有 `pn547_dev_write` 两条都满足，但 QEMU 无此设备。

`pn547_dev_write` 的真机可用性值得后续确认：
如果真机上 `/dev/dsm_nfc` 存在且非 root 可写，它就是一个完整可用的载体
（深度 `0x338` 覆盖 `0x2d0`，偏移 `0x68`，拷贝后阻塞在 I2C 传输）。

---

## 为什么 `pn547` 在 QEMU 里注定不可用

```
pn547_i2c_dt_ids[] = { {.compatible = "hisilicon,pn547_nfc"} }
CONFIG_I2C_DESIGNWARE_PLATFORM=y     (驱动在，但 QEMU 不提供该控制器)
```

`pn547` 是 **I2C 客户端驱动**，必须由一个匹配 `hisilicon,pn547_nfc` 的设备树
节点实例化。QEMU 的 `-machine virt` 既不提供 DesignWare I2C 控制器，
设备树里也没有该节点，所以：

- `/dev/dsm_nfc` 不会出现（`/proc/misc` 里确实没有）；
- 无法通过任何用户态手段触发 `pn547_dev_write`。

要在 QEMU 里让它可用，需要自己写 DTS 并挂一个 i2c 设备，
属于"改板级描述"，且 `i2c_master_send` 在无真实设备时会立即失败返回
（不阻塞），**即使强行探测到也无法获得"拷贝后阻塞"这个窗口**。

## 所以本机侧的载体筛选到此为止

| 条件 | 满足者 | 阻塞原因 |
|---|---|---|
| 深度够 + 可达 + 可控 | `ppoll` | 差 `0x2f8` |
| 深度够 + 可达 + 可控 | `prctl_set_auxv` | uid 2000 EPERM |
| 深度够 + 可达 + 可控 | `erecovery` | 拷贝后不阻塞 |
| 深度够 + 阻塞 + 可控 | `pn547_dev_write` | QEMU 无 I2C 设备 |
| 深度够 + 阻塞 + 可达 | **无** | —— |

**需要"拷贝后阻塞"才能保住栈帧，而本机所有"拷贝后阻塞"的点都依赖
QEMU 里不存在的硬件。**

这是一条结构性的边界，不是遗漏。
