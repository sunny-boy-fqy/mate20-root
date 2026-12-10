# 第 47 轮：`/dev/hisi_perf_ctrl` —— 一个**完全无权限检查**的内核接口

## 一、来源

第 46 轮把卡点收窄到"分配顺序"。本轮换了一个方向：不盯着栈地址，而是去
扫**华为定制、且权限模型看起来更松的内核接口**。目标很明确——找一个能把
内核数据回读到用户态的入口（整个项目最缺的就是"读原语"）。

在 `kernel/drivers/hisi/perf_ctrl/perf_ctrl.c` 找到了一个。

## 二、结构：misc 设备 + 一个不带任何检查的 ioctl 分发

```c
static struct miscdevice perf_ctrl_device = {
        .minor = MISC_DYNAMIC_MINOR,
        .name = "hisi_perf_ctrl",
        .fops = &perf_ctrl_fops,
};
...
static int __init perf_ctrl_dev_init(void) { return misc_register(&perf_ctrl_device); }
module_init(perf_ctrl_dev_init);
```

- `perf_ctrl_open()` 直接 `return 0`（没有任何权限判断）
- `perf_ctrl_ioctl()` 只检查 `uarg != NULL`、`_IOC_TYPE`、`func_id < MAX_NR`
- 整个文件里 `capable()` / uid / permission 检查的计数是 **0**

按命令号分发到 30+ 个 handler，覆盖 `get_*`（读）和 `set_*`（写）两类。

## 三、编译状态：**内建进内核**（不是模块）

```
recon/kernel_config.txt: CONFIG_PERF_CTRL=y
build/kout-arm64/System.map:
  ffffff8008117100 T perf_ctrl_set_frame_rate
  ffffff80081171f0 T perf_ctrl_set_frame_margin
  ffffff80081172d0 T perf_ctrl_set_frame_status
```

符号在 vmlinux 里，说明是 `=y` 内建。真机上只要驱动注册成功，节点就一定存在。

## 四、权限位：未显式设置 → 走默认 `0666`（注：属既有行为，本环境未直接验证）

`perf_ctrl_device` 没有给 `.mode`。Linux 的行为是：

- `misc_register()` → `misc_devnode()` 只在 `c->mode != 0` 时覆盖 `*mode`
- 否则交给 `drivers/base/core.c` 的 `default_devnode()`，它写 `*mode = 0666`

**结论（基于 Linux 的既有行为）：如果驱动注册成功，`/dev/hisi_perf_ctrl`
的模式是 `0666`，即任何 uid 都能打开。** 对一个没有权限检查的接口来说，
这意味着 uid 2000 拿到的是**完整、无限制**的内核操作面。

需要说明的核实程度：`exploit/tools/miscmode.c` 扫描了本环境 `/dev` 里所有
misc（major 10）字符设备，结果只有 `/dev/hwlog_exception`（`mode=666`），
而它是 initramfs 里**显式** `mknod -m 666` 建的，不是默认值。
所以"`.mode` 未设置 → 0666"这个结论依据的是 `drivers/base/core.c` 里
`default_devnode()` 的既有行为，**没有在本环境拿到直接的反证**；
核心设备目录（`drivers/base/core.c`）也没有被提取出来，无法贴出原文。
因此真机上仍需一并确认节点模式。

## 五、这个接口实际提供什么

### 5.1 读类（回读内核数据）

| handler | 行为 |
|---|---|
| `perf_ctrl_get_dev_cap` | 算一个 cap 掩码，`copy_to_user` 回用户态 |
| `perf_ctrl_get_sched_stat` | `copy_from_user` 进、`get_schedstat()`、再 `copy_to_user` 出（回显结构体） |
| `perf_ctrl_get_related_tid` | 按 pid 找到线程组，把**组内所有 tid** 写进 `rel_tid[]` 回用户态 |
| `perf_ctrl_get_ddr_flux` / `get_drg_dev_freq` / `get_thermal_cdev_power` / `get_gpu_*` | 各类统计回读 |

`get_related_tid` 值得单独说：它对**任意 pid** 调 `get_pid_leader_task()`，
遍历整个线程组并把 tid 列表回读。这给了"我能不能按 pid 影响另一个任务"的
一个旁路，但对"读任意内核内存"没有直接帮助。

**诚实的结论：这一组 `get_*` 是统计/配置回读，不是任意内存读。**
它们没有提供项目最缺的"读内核内存"原语。

### 5.2 写类（**按 pid 操作任意任务**）

这才是最有价值的部分，且**没有任何权限检查**：

| handler | 对目标任务做的事 |
|---|---|
| `perf_ctrl_set_vip_prio(uarg)` | `find_process_by_pid(cfg.pid)` → `set_vip_prio(p, cfg.value)` → **写 `p->vip_prio`** |
| `perf_ctrl_set_task_rtg(uarg)` | `sched_set_group_id(task.pid, task.grp_id)` → 改任务的 RTG 组 |
| `perf_ctrl_set_task_rtg_min_freq(uarg)` | 按 pid 改 RTG 最小频率 |
| `perf_ctrl_set_task_min_util / max_util` | 按 pid 改利用率限制 |

其中 `set_vip_prio` 在第 35 轮已经实测：uid 2000 可以通过
`/proc/self/hisi_vip_prio` 写读自己的 `vip_prio`。现在这个 ioctl 路径
**把同样能力扩展到任意 pid**，而且**不需要任何 capability**。

## 六、实测结果：本环境里**节点不存在**

`exploit/tools/perfctrl_probe.c` 在 uid 2000 下：

```
[pc] uid after=2000
[pc] stat /dev/hisi_perf_ctrl: No such file or directory
[pc] open(O_RDWR) = -1 (No such file or directory)
[pc] open(O_RDONLY) = -1 (No such file or directory)
```

QEMU 用的是 `linux,dummy-virt` 平台，日志里只有：

```
[pid:1] ddr_perf_ctrl_init: no compatible node found!
```

**驱动在 QEMU 里没有注册成功，节点不存在。** 这与"驱动是 `=y` 内建、
符号在镜像里"并不矛盾 —— 注册本身可能因为平台不匹配而失败，或者 initramfs
里没有对应的 udev/devtmpfs 规则。

## 七、判断：高价值，但**只能在真机验证**

| 项 | QEMU 实测 | 结论 |
|---|---|---|
| 驱动是否编译进内核 | ✅ 符号在 vmlinux，`CONFIG_PERF_CTRL=y` | 是 |
| 是否有权限检查 | ✅ 全文件 0 处 | 没有 |
| 设备节点模式 | 未显式设置 → 按 `default_devnode()` 惯例为 0666（本环境无反证，需真机确认） | **应全局可读写** |
| 节点是否存在 | ❌ 本环境不存在 | **无法在此验证** |

**为什么重要**：如果真机上 `/dev/hisi_perf_ctrl` 存在且按默认 0666 注册，
那么 uid 2000 就拥有一个**无任何权限检查、可按 pid 操作任意任务**的内核
接口。这本身就是一条独立的提权路径（可以影响任意任务的调度状态），
而且不需要 `CAP_SYS_ADMIN`、不需要栈地址、不需要 `print-fatal-signals`。

它**不直接**解决"读内核内存"，但：

1. 它绕开了第 41 轮以来一直卡着的"拿不到内核地址"问题
2. `set_vip_prio` 对任意 pid 的写入，配合别的副作用，可能形成可观测信道
3. 至少给"真机待验清单"加了一项**成本极低、收益很高**的验证

## 八、已加进真机待验清单

优先级提到**第 0 位**（在 `print-fatal-signals` 之前）：

> 检查真机上 `/dev/hisi_perf_ctrl` 是否存在、模式是否为 0666、
> uid 2000 能否打开并调用 `PERF_CTRL_SET_VIP_PRIO`。
> 若成立，这是一条不依赖任何漏洞的、无权限检查的内核写接口。

## 九、第 47 轮净收获

- 发现一个**无权限检查、内建进内核、按 pid 操作任意任务**的 vendor 接口
- 确认它**不提供任意内存读**，所以不是项目缺的那个读原语
- 确认在本环境不可达（节点不存在），**必须在真机验证**
- 这是本轮唯一实质进展；栈地址那条线的卡点（第 46 轮的分配顺序）未变
