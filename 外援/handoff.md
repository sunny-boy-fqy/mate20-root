# 交给专家的材料与请求

设备：HUAWEI HMA-AL00（Kirin 980），HarmonyOS 4.0.0，内核 `4.14.116 #1 SMP PREEMPT
Wed Jan 24 01:16:33 CST 2024`，clang 9.0.3。上下文只有 `uid=2000(shell)`、
`CapEff=0`、SELinux Enforcing。

## 一、材料清单（全在工作区里）

| 文件 | 大小 | 内容 |
|---|---|---|
| `work/ota/Image-hma` | 58 MB | 从设备同版本 OTA 的 `boot.img` 解出的 arm64 `Image`（`Image` 头 + 完整内核）。banner 与设备 `/proc/version` **逐字节相同** |
| `work/ota/Image-hma.kallsyms` | 9 MB | 从上面这份 Image 里解析出的 **205184 个符号**（地址 + 类型 + 名字），格式同 `/proc/kallsyms` |
| `work/ota/syms-hma.txt` | 197 B | 其中六个关键符号：`_text`、`empty_zero_page`、`init_cred`、`random_table`、`hkip_uid_root_bits`、`hkip_gid_root_bits` |
| `work/ota/NOTES.md` | 1 KB | 上面两样是怎么从 OTA 包里解出来的（可复现步骤） |
| `work/dev/device-info/config.txt` | 7069 行 | 设备的**完整内核配置**，即 `/proc/config.gz` 解压（该文件设备上可读，权限 `r--r--r--`） |
| `work/dev/device-info/proc-dump.txt` | 148 行 | `/proc/version`、`ro.build.description`、`ro.board.platform`、`/proc/cpuinfo`、`/proc/meminfo`、`/proc/zoneinfo`、`/sys/kernel/slab` 列表 |
| `notes/DEVICE.md` | — | 设备侧全部实测：哪些路径可读/被拒、`ioctl` 探测结果、侧信道数据、三次内核 panic 的日志定位 |
| `notes/OFFSETS-NEEDED.md` | — | 我们用到的每个结构偏移及其来源（`task_struct`、`mm_struct`、`cred`、`ctl_table`、`rt_mutex_waiter`） |
| `work/logs/dev-*.log` | — | 设备上每次运行的完整输出（含三次 panic 前的最后几行） |
| `exploit/tools/ghostlock.c` | 3400 行 | 客户端代码，能看到我们具体怎么 groom、怎么写、写哪些地址 |
| `build/Code_Opensource/kernel` | — | 与设备同版本的完整内核源码树（本机） |

设备上**不可读**的（已逐一确认，SELinux 或权限拒绝）：`/proc/kallsyms`、`/proc/slabinfo`、
`/sys/kernel/slab/*/`（属性文件）、`/proc/cmdline`、`/proc/device-tree/*`、`/sys/fs/pstore`
（`dr-xr-x--- system log`）、`/proc/iomem`、`/proc/timer_list`、`/proc/buddyinfo`、
`/proc/pagetypeinfo`、`dmesg`（`CONFIG_SECURITY_DMESG_RESTRICT=y`）。

## 二、当前卡住的两点

### 1. 没有可供 uid 2000 使用的内核地址来源

`CONFIG_RANDOMIZE_BASE=y`、`CONFIG_RELOCATABLE=y` 已确认编进内核；`/proc/kallsyms`
被拒、`kptr_restrict=1`、`/proc/cmdline` 与 `/proc/device-tree` 被拒，所以无法判断
启动时是否传了 `kaslr-seed`，也无法算出 slide。

已经试过：用 `Image-hma.kallsyms` 里的链接时地址直接写数据段（第一笔写
`random_table + 0x148`），结果内核 panic（`work/logs/dev-full-r1.log`，设备随后重启）。

### 2. 无法观测 mm_struct 缓存的 slab 计数，导致回收不可重复

`/proc/slabinfo` 与 `/sys/kernel/slab/*/` 都被拒，我们看不到 `partial` 页数、
`cpu_partial` 状态、`inuse`。因此在设备上无法确认：
- 目标页是否真的被 `discard_slab()`（`!new.inuse && n->nr_partial >= min_partial`）；
- 目标页是否落在**带外来对象**的 partial 页上（那样它永远不可能 `inuse == 0`）。

QEMU 上同一套代码（同一份源码 + 同一份 config）能跑通，但成功率不稳：三次里一次
`WRITE-LANDED`、两次目标页未被丢弃。设备上每次失败都会导致内核 panic 并重启，
代价高，不能靠多跑来收敛。

## 三、希望专家给出的三样东西（按价值排序）

### A（最有价值）一个 uid 2000 可读的内核指针泄漏

任何形式的都可以：`/proc` 或 `/sys` 下某个文件打印出内核指针、某个驱动 `ioctl`
返回结构里带内核地址、某个 `read()` 泄漏栈/堆内容。只要能在 shell 域读到**一个**
内核地址，slide 就能算出来，后面整条链就都通了。

材料足够做这件事：`Image-hma`（可反汇编）、`Image-hma.kallsyms`（205184 个符号）、
`config.txt`（哪些 `CONFIG_*` 打开）、`proc-dump.txt`（哪些路径存在）。

### B（已自行查清，不必再答）`CONFIG_HW_SLUB_DF=y` / `CONFIG_HW_SLUB_SANITIZE=y`

自查结论：`mm/slub.c:392` 的 `hw_check_and_set_canary()`、`1638`/`3246` 的调用点、
`3946` 的 `hw_random_free = get_random_long()`、`6457` 的 `SLAB_DOUBLEFREE_CHECK`
表明这只是**双重释放检查**（free 时写 canary、再 free 时校验），只在缓存带该 flag
时生效；它不改 `__slab_free()` 的 `!new.inuse && n->nr_partial >= s->min_partial`，
也不改 `unfreeze_partials()` 的 `discard_slab()`。`CONFIG_HW_SLUB_SANITIZE`
（`3116–3119`）只是快路径写完空闲指针后的回读校验。

因此下面这条**保留为待确认**，但优先级低于 A：

这两个是华为补丁（配置里还有 `# CONFIG_HW_SLUB_DF_BUGON is not set`）。
需要确认它们是否改变了：

- `__slab_free()` 里 `!new.inuse && n->nr_partial >= s->min_partial` 的判定；
- `unfreeze_partials()` 里对空页的 `discard_slab()`；
- `page->pobjects` 的维护。

如果华为补丁改变了丢弃条件，我们的 groom 在真机上就永远不可能成立，需要换手法。

### C 若不提供 A：一个不依赖 slab 计数的、确定性的 mm_struct slab 丢弃手法

约束：只能用 uid 2000 可用的系统调用（`fork`/`mmap`/`setxattr` 被拒/`sendmsg`/
`socket`/`futex`/`sched_setattr`），不能读 slabinfo，不能 `shrink`。
目标是让一块已知的 order-3 `mm_struct` slab（32 KiB，36 个对象）在**已知时刻**
被 buddy 回收，从而可以用 order-3 分配（32 KiB 的 AF_UNIX 报文）把它拿回来。

## 四、附：已验证可用的东西（不需要专家再确认）

- 载体：`ioctl(/dev/hwlog_exception, 0xad01, 1288 字节)` 返回 0；
- 侧信道：能在设备上多次取到 `mm_struct` 地址（`work/logs/dev-*.log` 里的
  `MM_LEAKED=0xffffff...`）；
- order-3 分配：32 KiB 的 AF_UNIX 报文（`SPRAY_BYTES=32448`）在设备上能发 512 个；
- `mm_struct` 几何：896 字节/对象、36 对象/slab、32768 字节/slab（order-3）；
- `cpu_partial`：896 字节对象落在 `size >= 256` 档 ⇒ **13**（`mm/slub.c:3791-3800`）；
- `min_partial`：**5**（`set_min_partial`，`mm/slub.c:3721-3734`）。
