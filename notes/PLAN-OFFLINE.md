# 离线阶段总计划（不需要真机的部分）

> 目标：把"必须上真机"的范围压到最小 —— 真机上只剩「换 KASLR slide + 跑一次」。
> 本文是活文档，每完成一项就更新状态。

## Goal

在本机建立 **可复现的 GhostLock 全链路离线验证环境**：
用华为 GPL 源码编译出的内核在 QEMU 里启动到用户态，然后在这台"和真机同源"的内核上
逐段验证 exploit 的每一环（栈几何、UAF、页回收、写原语、slide、cred 提权），
并把 exploit 编码完成、参数全部按本机实测值固化。

**判定标准**：QEMU 里 `uid=0` 跑通，且真机阶段只剩 slide 与重试次数两个未知量。

## 当前状态（阶段门）

| 阶段 | 内容 | 状态 |
|---|---|---|
| P0 | 内核在 QEMU 启动到用户态 | **进行中**，两个厂商特异性 blocker 已定位 |
| P1 | 离线栈几何自校准 | 待 P0 |
| P2 | 最小 UAF 复现 | 待 P0 |
| P3 | 页回收 / slab 原语 | 待 P2 |
| P4 | rb_erase 写原语 | 待 P3 |
| P5 | target 配置固化 | 部分完成（结构体偏移已实测） |
| P6 | exploit 编码 + 编译 | 待 P3/P4 |
| P7 | 端到端 QEMU uid=0 | 待 P6 |
| P8 | 真机薄层交接 | 待 P7 |

## P0 的两个 blocker（本轮发现）

### B1. HKIP/HHEE：`hkip_init_task` 走到真实 `hvc #0`

`drivers/hisi/hhee/hkip/critdata.c:133` → `include/linux/hisi/hkip.h:44`
→ `hkip_hvc4(HKIP_HVC_ROWM_SET_BIT, ...)`。

`hvc.S` 里 `hkip_hvc` 是 `alternative_if_not ARM64_HAS_HHEE`：
- 有 HHEE（真机）→ 打 `hvc #0`，陷入 EL2 由 HHEE 处理；
- 无 HHEE（QEMU）→ 应跳到 `hkip_hvc_dispatch` 用软件位图模拟。

QEMU 上 `hhee_enable` 默认按 `HHEE_ENABLE(1)` 判定，于是走 `hvc #0`，
QEMU 没有 EL2 固件 → `undefined instruction` panic（`hkip_init_task+0x1e8`）。

**解法（已验证）**：cmdline 加 `hhee_enable=false`（`early_param`，
`drivers/hisi/hhee/hhee_dev.c:178`），内核改走软件模拟路径，启动通过该点。

### B2. 厂商标表汇编 `.S` 与随包头文件不同源 → 块层一创建 queue 就崩

现象（`hhee_enable=false` 之后）：
1. `brd_init` → `mas_blk_busyidle_check_bio` → 读 `q+1016` 当 spinlock → 崩；
2. `brd.rd_nr=0` 后 → `loop_init` → `mas_blk_mq_init_allocated_queue` 读 `q+2720`
   当 `tag_set` → 拿垃圾指针 → 再读 `set+476` → 崩。

用 pahole 对照本机（用随包头文件 + 设备 config 编译）的 `request_queue`：
`tag_set @2736`、`mas_queue @1496`。而 `.S` 假定 `tag_set @2720`。

关键判断：**偏移不是整体平移**（`q+1016` 与 `q+1496` 对不上同一个差值），
说明 `block/mas_blk_*.S` 是从**另一个版本的源码**生成的（华为发布时把 `.c`
换成了预生成汇编，且这批汇编是旧快照）。因此这批 `.S` 本身不可用，
不能简单加减常数修。

**解法（待执行）**：把 9 个 `mas_*_S` 从编译中摘掉，用一个 C stub 文件提供
它们导出的符号（块层统计/空闲检测/延迟/刷写这些厂商附加功能置空）。
exploit 链不碰块层，QEMU 只用 initramfs，无块设备需求；
`task_struct`/`cred`/`rt_mutex_waiter`/`file_operations` 均不受影响。

## P1–P8 概要

- **P1 栈几何**：写 `geomfill` 式黑盒自校准 —— 用 `do_sys_poll` 的栈数组
  （本机 `E-0x3c8`，比 `rt_waiter` 的 `E-0x2d0` 深 0xf8）做盖章源，
  二分出真机/本机内核里 `rt_waiter->prio` 的真实落点。
- **P2 最小 UAF**：`FUTEX_WAIT_REQUEUE_PI` + `FUTEX_CMP_REQUEUE_PI` 造 `-EDEADLK`，
  用 `sched_setattr` 触发 walk，验证 `pi_blocked_on` 悬空（不要求提权，只要求可观测）。
- **P3 页回收**：KernelSnitch mm 泄漏 → 释放 order-3 slab → AF_UNIX DGRAM 3776B
  回收 kmalloc-4k → `MSG_PEEK` 读回，确认页 S 可控。
- **P4 写原语**：`rb_erase_cached` 的 right / leaf-zero 两变体落点与副作用实测。
- **P5 参数固化**：`prio=0x50`、`pid=0x6f0`、`cred 168/192`、`fops 240`、
  符号 offset（本机 `System.map` 实测）→ 生成 `target/hma-al00.h`。
- **P6 编码**：把 HLK 链（`refs/ghostlock-hlk-al00/exploit/ghost1.c`）移植到本机参数，
  静态 aarch64 编译，塞进 initramfs 由 `scripts/qemu-init` 拉起。
- **P7 端到端**：QEMU 内跑出 `uid=0`，并验证 HKIP `pid==0` 放行（读回 `task->pid`）。
- **P8 真机薄层**：一键脚本 + 现场只需替换的 3 个量（slide、栈深度、重试次数）。

## 真机仍然独占的部分（不可离线消除）

1. KASLR slide 实际值（本机可用 `fake sched_class` 回读，但首轮仍需一次真机读数）。
2. 真机 clang9+LTO 的栈帧几何（P1 的自校准程序要在真机跑一遍）。
3. 竞态时序（`panic_on_oops=1` + 无 KVM，TCG 时序不等于真机）。
4. HKIP/HHEE 的 EL2 行为（QEMU 里是软件模拟路径）。