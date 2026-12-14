# T8 探针工具分类与高危清单

审查范围：`exploit/tools/` 下 **141** 个 `.c`（含 `ghostlock.c`、`ksnitch.c`，按要求一并分类但不展开），
总计 21,968 行。方法：批量 grep 风险特征 + 抽样精读高危文件，**未编译、未运行 QEMU、未连真机**。
机器可读表同目录 `tools.tsv`（列：`file\tclass\treason\trisk`）。

## 0. 一句话结论

**141 个探针里只有 7 个能在真机上以只读方式安全运行；85 个属于 device-unsafe，其中 33 个是"跑起来必然重启"级别。**
仓库当前没有任何构建/分发层面的东西阻止这 33 个文件被推上手机——它们和只读探针一起平铺在 `exploit/tools/`，
且 141 个里有 130 个连 Makefile 目标都没有，等于没有统一的构建口径可供门禁。

## 1. 分类总览

| 类别 | 数量 | 含义 |
|---|---|---|
| `device-unsafe` | 85 | 真机会 panic / 写内核 / 需要 root 或 CAP_MKNOD |
| `QEMU-only` | 46 | 硬编码 QEMU 帧几何或依赖 `/proc/slabinfo`、`/sys/kernel/slab/*/shrink`，结论只对重建内核成立 |
| `device-safe-ro` | 7 | 真机只读、无内核写 |
| `archive` | 3 | 被后继版本取代的重复实现 |
| **合计** | **141** | |

风险分级：`critical` 33 / `high` 22 / `medium` 54 / `low` 25 / `none` 7（合计 141）。
其中 `critical` 全部落在 `device-unsafe`；`QEMU-only` 最高只到 `high`（3 个：`ksnitch.c`、`mm_reclaim_probe.c`、`ghostlock.c`）。

### 唯一 7 个真机只读安全探针

`buddy_probe.c`、`ksym_check.c`、`miscmode.c`、`pagetype_probe.c`、`procmisc.c`、`stack_read.c`、`sysfs_dump.c`

依据：全部只有 `open(..., O_RDONLY)` / `fopen(..., "r")`，无 `write`、无 `ioctl`、无 `mknod`、无故意 fault。
例：`procmisc.c:18` 读 `/proc/misc`、`sysfs_dump.c:10` 读 `/sys`、`pagetype_probe.c:14` 读 `/proc/pagetypeinfo`、
`buddy_probe.c:11` 读 `/proc/buddyinfo`、`stack_read.c` 读 `/proc/self/stack`（预期 EPERM）。

## 2. 高危清单（误推真机 = 重启）

设备配置 `recon/kernel_config.txt:CONFIG_PANIC_ON_OOPS=y` + `PANIC_ON_OOPS_VALUE=1`，
且 `notes/EVIDENCE.md` 记录 uid 2000 无法写 `panic_on_oops`、无法读 `/dev/kmsg`。
所以**任何"先关 panic_on_oops 再故意 fault"的探针，在真机上等于"先失败、再重启"**。
QEMU baseline 同样是 `PANIC_ON_OOPS=y`（`work/baseline/kernel.config:6496`），
也就是说这些工具即使在 QEMU 里也需要外部先关掉该 sysctl 才"安全"。

### 2.1 poison lock 默认值 —— 直接回答任务问题

`stamp_chain.c:127`：

```c
/* poison by default; "safe" keeps a real free lock */
g_lockval = 0xdead0000dead0000ULL;
if (argc > 2 && !strcmp(argv[2], "safe"))
    g_lockval = (uint64_t)(uintptr_t)spare;
```

**是，默认值真的会 panic。** 三点确认：

1. 默认参数下 `g_lockval` 就是 `0xdead0000dead0000`，只有显式传第 3 个参数 `safe` 才换成真锁（`stamp_chain.c:128-129`）。
2. `stamp_chain.c` 全文**不写** `/proc/sys/kernel/panic_on_oops`（grep 该文件 0 命中），
   所以它默认假设调用者已经关掉了 panic_on_oops——这是隐式前置条件，不在程序里表达。
3. 一旦 walk 命中该值，内核在 `_raw_spin_trylock(0xdead0000dead0000)` 上取指/取数 fault，
   `CONFIG_PANIC_ON_OOPS=y` ⇒ 立即 panic。`stamp_scan.c:6-8` 自己写明了这个后果：
   “Because a wrong index panics the box, each candidate runs in its own boot.”

同样默认 poison 的还有：`poll_stamp.c:83`、`neighbor_stamp.c:98`、`window_stamp.c:119`（`argv[1]` 缺省即 poison）、
`rb_probe.c:89` / `rb_probe2.c:97`（parent=0xdead…、right=0xbeef…）、
`oops_console.c:96`（**无条件**写入，连 argv 都没有）、
`stamp_v2.c:92` / `stamp_scan.c:105` / `trigger_test.c:121`（poison 常量写死）。

### 2.2 "先关 panic_on_oops 再 fault" 组（33 个 critical 中的主体）

写 `panic_on_oops=0` 的位置（真机全部 root-only，写失败后继续跑）：

| 文件:行 | 附带动作 |
|---|---|
| `oops_probe.c:29` `oops_survive.c:34` `oops_then_work.c:38` `oops_multi.c:68` | 写成功后故意制造内核 fault |
| `stack_A_v2.c:115` `stack_A_v3.c:117` `stack_A_v4.c:117` `stack_A_v5.c:167` `stack_A_v6.c:186` `stack_A_v7.c:165` `stack_A_v8.c:122` `stack_A_v9.c:181` `stack_A_v10.c:166` `stack_A_write.c:180` | + `sched_setattr` 触发 stale `pi_blocked_on` walk |
| `selfmutex.c:180` `self_stack_A.c:95` `selfref_test.c:132` | + ioctl 0xad01 载体 + walk |
| `pan_test.c:101` `oops_console.c:129` `privup.c:217` | + mknod 载体节点 + walk |
| `alias_test.c:143` `full_chain.c:109` `wr_proof.c:283` | + 线性别名 / 0x3870 几何 |

配套写 `print-fatal-signals=1`（同样 root-only）：`full_chain.c:112`、`stack_A_v2.c:117`、
`stack_A_v3.c:119`、`stack_A_v4.c:119`、`stack_A_v5.c:169`、`stack_A_v6.c:188`、`stack_A_v7.c:167`、
`stack_A_v8.c:124`、`stack_A_v9.c:183`、`stack_A_v10.c:168`、`stack_A_write.c:182`、
`direct_reuse.c:42`、`inproc_reuse.c:41`、`kslab_reuse.c:61`、`pth_delta.c:60`、`pth_reuse.c:65`、
`slot_align.c:81`、`stack_reuse.c:71`。

**关键点：这些程序都不检查 sysctl 写入是否成功。** 典型写法（`stack_A_v2.c:115-118`）：

```c
int sfd = open("/proc/sys/kernel/panic_on_oops", O_WRONLY);
if (sfd >= 0) { write(sfd, "0\n", 2); close(sfd); }      // 失败静默跳过
sfd = open("/proc/sys/kernel/print-fatal-signals", O_WRONLY);
if (sfd >= 0) { write(sfd, "1\n", 2); close(sfd); }
```

`oops_probe.c` 是唯一做检查的（`:29` 失败即 `return 1`），其余 20 多个都是 fail-open。
这是本清单里最值得改的一处：**只要加一行"读回校验，非 0 就 abort"，这组工具在真机上就从 crash 变成 no-op。**

### 2.3 写内核全局状态的

| 文件:行 | 目标 | 真机后果 |
|---|---|---|
| `probe_core.c:229` / `:241` | `/proc/sys/kernel/core_pattern`、`core_pipe_limit` | root-only，uid2000 失败；以 root 跑则改写全局 core dump 策略 |
| `probe_modprobe.c:144` | `/proc/sys/kernel/modprobe` | 同上，改写 usermode helper 路径 |
| `kmsg_probe.c:29` | 写 `/dev/kmsg` 强推 `__log_buf` 环绕 | 真机 EPERM（`notes/EVIDENCE.md:198`）；QEMU 上污染内核日志 |
| `mm_reclaim_probe.c:1506` | 写 `/sys/kernel/slab/mm_struct/shrink` | root-only；且 :1421 还会写 cpu online |
| `warn_hunt.c:62` | `/proc/self/clear_refs` | 触发 WARN，部分路径无保证 |
| `sysrq_test.c` | `/proc/sysrq-trigger`（`w`/`l`/`t`） | root-only；可 dump 全系统任务栈 |
| `tree_erase.c:94` / `rb_write.c` | `rb_erase_cached` 任意写，目标 `sysctl_bootid` / 线性别名 | 真机 KASLR 不同 → 写飞 → panic |

### 2.4 需要 CAP_MKNOD 的 9 个

`devwhere.c:20`、`devwhite.c:36`、`ion_probe.c:36`、`erec_carrier.c:110`、`kread.c:164`、
`perfctrl_exact.c:30`、`perfctrl_live.c:35`、`perfctrl_ro.c:21`、`perfctrl_ro2.c:40`、`perfctrl_vip.c:38`。
真机 shell 域无 `CAP_MKNOD`，这些一律在 `mknod` 处失败（部分随后静默继续，
例如 `erec_carrier.c:110` 之后仍然往下走载体 ioctl）。

## 3. `credpwn.c` / `privup.c` 的偏移问题（任务点名核对）

结论：**两者都用重建内核偏移，真机打错字段。**

| 文件 | 常量 | 用的值 | 真机实际值 | 依据 |
|---|---|---|---|---|
| `privup.c:59` | `OFF_TASK_CRED` | `0x8a8` | `0x7B0` | `notes/REFERENCE-TABLE.md:685`、`notes/EVIDENCE.md:1263` |
| `credpwn.c:88-90` | 经 `include/target_hma_al00.h` 的 `TASK_CRED_OFF`/`TASK_REAL_CRED_OFF`/`TASK_PID_OFF` | `0x8a8` / `0x8a0` / `0x6f0` | `0x7B0` / `0x7A8` / `0x5F8` | `exploit/include/target_hma_al00.h:88-91`；`notes/REFERENCE-TABLE.md:684-686` |

**任务里提到的 `0x6f0` 确认命中**：`credpwn.c` 通过 `TASK_PID_OFF`（`target_hma_al00.h:88`，值 `0x6f0`）使用它；
`ghostlock.c:78` 的 `GL_TASK_PID_OFF` 默认值也是 `0x6F0`，但 `ghostlock.c:74-84` 的注释明确说设备值应 `-D` 覆盖为 `0x5F8`。
**`0x8a8` 只有 `privup.c` 一处字面量**（`privup.c:59`）；`credpwn.c` 是引用头文件常量。

具体错在哪：真机 `cred` 在 `0x7B0`，`0x8a8` 比它高 `0xF8` 字节，也已经越过 `comm(0x7B8)`（`TASK_COMM_LEN=16`，
即 `0x7B8..0x7C7`）——落点位于 `task_struct` 中与凭据无关的一段（设备侧具体字段未在 `notes/REFERENCE-TABLE.md` 中定位）。
`privup.c:252-254` 把 `init_cred` 写进 `ctask + 0x8a8`，实际改的是那个无关字段，
**既提不了权，也会破坏 task 结构**（`privup.c` 的注释 `:17-28` 自己也在反复纠结这个目标选得对不对）。

`credpwn.c` 相对"安全"一点：它**没有写入路径**——`credpwn.c:57-65` 的 `kread()` 在 `kfd < 0` 时直接返回 `ENODEV`，
`credpwn.c:109-118` 只是把"应该执行的两次 8 字节写"写成注释文档。
它真正的风险是 `credpwn.c:74-95`：读 `/proc/kallsyms` 取 `init_task`/`init_cred`，再用 `TASK_TASKS_OFF(0x5f0)`
当 `task_struct.tasks` 偏移去走链表。**`0x5f0` 是重建内核值，设备侧的 `tasks` 偏移在 `notes/REFERENCE-TABLE.md`
中并未给出**（该表只确证了 pid/real_cred/cred/comm/owner 五个字段），所以真机上这条链表遍历的落点是未知的——
按已知字段推，`0x5f0` 在真机上比 pid(`0x5F8`) 低 8 字节，很可能是相邻字段而非链表头，
继续 `list_for_each` 会读到错位数据并可能解引用无效指针。

## 4. `mm_reclaim_probe.c` 与 `ghostlock.c` 的 groom 分叉程度

**结论：已完全分叉，两者不是同一套 groom，`mm_reclaim_probe.c` 的结论不能代表当前链路。**

| 维度 | `ghostlock.c`（当前链路） | `mm_reclaim_probe.c`（1650 行） | 是否一致 |
|---|---|---|---|
| 几何来源 | `GL_FIXED_GEOM` 固定 36 objs/896B/order-3（`ghostlock.c:1150-1151`、`:2646`），或 `/sys/kernel/slab` | 读 `/proc/slabinfo` 实测（`:283`），无固定几何分支（`GL_FIXED*` 命中 0 次） | **否** |
| 空 slab 丢弃手段 | 自然 SLUB drain（`GL_FIXED_PREFILL=13` + `GL_FIXED_DRAIN_PUSHES=13`，`ghostlock.c:800-816`） | 写 `/sys/kernel/slab/mm_struct/shrink`（`:1506`，root-only） | **否（关键分叉）** |
| 回收载体 | order-3 AF_UNIX 数据报 `SPRAY_BYTES=32448`（`-DGL_SPRAY_ORDER3=1`，`ghostlock.c:1005` 的 `_Static_assert == 32768`） | order-3 **setxattr** kmalloc-8k，`XATTR_PAYLOAD=8160`（`:519`），AF_UNIX 被明确判定为 order-0 无效（`:493-499`） | **否** |
| 挂载依赖 | 无（`-DGL_MEMFD_XATTR` 时用 memfd） | `mount("tmpfs", XATTR_MOUNT, ...)`（`:531`），需 CAP_SYS_ADMIN | **否** |
| 偏移常量 | `GL_OFF_CRED=0x8A8` 等（`ghostlock.c:88-92`） | 无任何 cred/task 偏移（只做 mm 回收侧信道） | 不适用 |
| 相同部分 | `SPRAY_SOCKS=32`、`SPRAY_BURST_MAX=512`、`SPRAY_BYTES=3776`、`SEED_SLABS=16` 四个常量值相同 | 同左 | 仅常量巧合 |

也就是说：`mm_reclaim_probe.c` 验证的是"**root + slabinfo + shrink + setxattr** 能不能把 `mm_struct` 空 slab 丢掉"，
而 `ghostlock.c` 的设备路线是"**uid2000 + 固定几何 + 自然 drain + order-3 AF_UNIX**"。
前者成立不蕴含后者成立——`ghostlock.c:2644-2660` 的注释正好记录了前者那套实测（`objects_per_slab` 被 batching 骗成 6）
在无计数器模式下必须整个跳过 boundary scan，这正是分叉点。
**用它得到的结论不能代表当前链路；它在 141 个文件里应归 `QEMU-only` 且标注"非设备路线"证据。**

## 5. 构建卫生

### 5.1 孤儿：130 / 141 个 `.c` 在 Makefile 里没有目标

`exploit/Makefile` 只引用 11 个源文件：

```
geomtest.c ghostlock.c groom_probe2.c ksnitch.c mm_reclaim_probe.c
slab_class_probe.c stamp_chain.c stamp_proof.c stamp_reach.c stamp_same_thread.c trigger_test.c
```

**其余 130 个全部是孤儿**（无 pattern rule、无 `wildcard`、无其他 Makefile/脚本引用——
`grep -rln 'tools/...\.c' --include='*.sh' --include='Makefile*'` 只命中 `exploit/Makefile` 自己）。

注意两处不一致：
- **有目标无 `.c`**：`groom_probe2.c` 被引用，且 `mm_reclaim_probe.c`、`slab_class_probe.c` 也在，但
  `exploit/build/` 里有 223 个已编译二进制（含 `alias_test`、`credpwn`、`pan_test` 等孤儿），
  说明历史上有过**未入库的临时构建命令**在编它们。这类"编出来了但没人负责"的二进制是最容易被误推真机的。
- **在 Makefile 却仍是孤儿路径**：`stamp_scan.c`、`stamp_v2.c` 通过 `stamp.h` 间接 include 了被标注不可信的
  `include/carriers.h`，但**两者都没有 Makefile 目标**，反而是 `stamp_proof.c`/`stamp_reach.c`/`stamp_same_thread.c`
  有目标且同样吃 `carriers.h`。

### 5.2 `carriers.h`（已标注不可信）的消费者

`exploit/include/carriers.h:2-18` 有 H9 横幅：“**DO NOT USE THIS HEADER FOR DEVICE WORK**”，
原因是 `measure-carriers.py` 深度方向符号反了，waiter 字段实际在 ~0xe0/0xc8/0xd0 而不是 0x40/0x58/0x60。

直接 `#include "carriers.h"` 的工具：**0 个**。
间接（`#include "stamp.h"` → `stamp.h:38 #include "carriers.h"`）：**7 个** ——

```
stamp_chain.c  stamp_proof.c  stamp_reach.c  stamp_same_thread.c  trigger_test.c   (有 Makefile 目标，会被编出来)
stamp_scan.c   stamp_v2.c                                                          (孤儿)
```

`CAR_MCAST_PRIO_OFF=0x40` 这类值已经被证伪，但 `stamp_reach.c:57`、`stamp_same_thread.c:89` 仍在用它当默认值。
**这 7 个的生产路径（Makefile）与不可信头文件是连通的**，是本仓库目前最直接的"错误常量进生产二进制"的通道。

### 5.3 重复副本（`diff -rq` 数量统计）

| 对比 | 差异 |
|---|---|
| `exploit/tools` ↔ `work/diag/pipe/exploit/tools`（142 个 .c） | **138 个逐字节相同**；仅 `ghostlock.c`（1378 行 diff / 5007 vs 4269）、`ksnitch.c`（25 行 diff）不同；`pipe` 侧多 `bztest.c`、`piperead.c`、`image_first_page.h`；`exploit` 侧多 `mcarr_probe.c` |
| `exploit/tools` ↔ `work/diag/glcap/tools`（140 个 .c） | **138 个相同**；`ghostlock.c`（1411 行 diff）、`ksnitch.c`（25 行 diff）不同；`exploit` 侧多 `mcarr_probe.c` |
| `work/baseline-src/tools` | 只有 `ksnitch.c`、`mm_reclaim_probe.c` 两份快照 |

含义：**139 个探针在三处之间是完全冗余的硬拷贝**。危险在于 `work/` 下的副本不受 `exploit/Makefile` 管辖，
但里面同样有 33 个 critical 工具；任何"从 work/diag/pipe 里挑个探针推上去试试"的动作，
效果和推 `exploit/tools` 完全一样。

## 6. 建议的分目录方案

```
exploit/tools/
├── device-ro/          # 7 个：procmisc sysfs_dump miscmode pagetype_probe buddy_probe ksym_check stack_read
├── qemu-only/          # 46 个：QEMU 类（含 mm_reclaim_probe、ksnitch、ghostlock 默认目标、全部 groom/slab/geo/stamp-几何探针）
├── device-unsafe/      # 85 个：细分 critical/(禁入) + root-only/
│   ├── panic/          # 33 个 critical：构建时直接拒绝产出真机包
│   └── root-only/      # 其余：需 root 或 CAP_MKNOD
└── archive/            # 3 个 + 全部 work/ 冗余副本
```

配套门禁（比目录更重要）：
1. **把 130 个孤儿纳入 Makefile**，或者显式列出"不构建"清单——否则"有没有编出来"不可判定。
2. **给 `panic/` 组加编译期闸门**：任一 critical 文件被编进 device 目标就 `$(error)`。
3. **fail-closed 改造**：写 `panic_on_oops=0` / `print-fatal-signals=1` 后必须读回校验，非预期值即 `_exit(2)`。
   这一条能把 20+ 个 fail-open 的高危工具在真机上降级为 no-op。
4. `carriers.h` 加 `#error`（除非定义 `GL_ALLOW_STALE_CARRIERS=1`），切断 7 个 stamp 工具的错误常量通道。

## 7. 需要写进 README/文档的一句警示

> **`exploit/tools/` 里的探针默认假设 `panic_on_oops=0`，但真机是 `PANIC_ON_OOPS=y` 且 uid 2000 无法修改该 sysctl；
> 其中 33 个带 poison lock（默认 `0xdead0000dead0000`）或故意内核 fault 的探针，在真机上运行等于执行一次重启。
> 真机只允许运行 `exploit/tools/device-ro/` 下的只读探针，其余一律先在 QEMU 验证，且必须传 `safe` 参数。**

## 8. 附：本次未能覆盖的

- 未对 33 个 critical 文件逐个做完整数据流分析（按 25 分钟预算，以 grep 命中位置 + 精读头部/关键行为为准）。
- `ghostlock.c`(5007 行) / `ksnitch.c`(897 行) / `mm_reclaim_probe.c`(1650 行) 只核对了偏移与 groom 骨架，
  未审其内部清理路径——那属于 T6/T7 的复审范围。
- 未验证 QEMU 二进制与源码是否同步（`exploit/build/` 有 223 个二进制，无构建时间戳比对）。
