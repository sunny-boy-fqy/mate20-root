# 真机目标（HMA-AL00）

> 状态：**已达成（2026-12-19，一次）**。R8 在真机上完整跑通 uid 2000 → uid 0
> （`B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic）；残余 R8-R1..R8 仍按概率性记录。
> 源码根：`build/Code_Opensource/kernel/`。靶场侧的结论见
> [END-TO-END.md](END-TO-END.md)、[EVIDENCE.md](EVIDENCE.md)。
>
> **阅读导航**：本文 §一~§五 与 §五·补* 是 2026-12-11 ~ 12-13 的侦察与早期真机
> 记录（每条都是当时的事实，许多已被后续进展取代——例如 `/proc/slabinfo`
> 后来实测**可读**，见 §五·补十三）；真机演进（r1..r8、载体 `0xad01`、order-3 AF_UNIX 报文、
> 零符号 slide 捕获、R4–R8 修复）见文末 **§十**。

---

## 一、三条要求

| # | 要求 | 状态（2026-12-19 更新） |
|---|---|---|
| (a) | groom 必须**无特权**（uid 2000、零 capability、SELinux 受限） | ✅ 真机实现：S2-free `task+0x5F8` 清零 + 固定几何 groom + order-3 AF_UNIX 报文（§十） |
| (b) | 需要真机的符号/数据地址 | ✅ 真机实现：零符号捕获 `sched_class` → slide（slide `0x147fa00000`，2 MB 对齐）+ 设备 `Image-hma` 反汇编定值偏移（`REFERENCE-TABLE.md §6.0`） |
| (c) | 全链**不经过任何间接调用**（真机 `CONFIG_CFI_CLANG=y`） | ✅ 只用 `rb_erase` 数据指针写，无 fops/无间接调用 |

---

## 二、真机内核 ≠ 靶场内核

### 设备基线（来自只读侦察，已归档）

| 项 | 值 |
|---|---|
| 型号 | HMA-AL00 (Mate 20), Kirin 980 |
| 系统 | 10.1.0.163(C00E160R1P8) / Android 10 / HarmonyOS 4.0.0 外壳 / EMUI 14 |
| 内核 | Linux 4.14.116，build 2024-01-24，clang 9.0.3，**LTO + CFI** |
| SELinux | Enforcing，shell uid=2000，`CapEff=0`，`CapBnd=0xc0` |
| 引导 | BL locked，vbmeta digest 固定，verity enforcing |
| 关键裁剪 | `CONFIG_NAMESPACES=n`、`USER_NS=n`、`AF_ALG=n`、`SCTP=n`、无 io_uring、`USERFAULTFD=n` |

排查过 2024–2026 的公开 LPE 清单后，**只有 GhostLock 同时满足"4.14 有代码"和
"本机可达"**（引入 2011、修复 2026-04，而本机 build 是 2024-01）。
其余候选都因引入版本太新、或依赖已被裁掉的配置（user ns / AF_ALG / SCTP）而排除。

### 配置差异

源码同一份，**配置不同**。`recon/kernel_config.txt` 来自真机世界可读的
`/proc/config.gz`，其中有：

```
CONFIG_CFI=y
CONFIG_CFI_CLANG=y
CONFIG_CFI_CLANG_SHADOW=y
CONFIG_CFI_CHECK_CACHE_NUM=512
CONFIG_KALLSYMS_ALL=y
```

而 `build/kout-arm64/.config`（我们启动的那份）完全没有 `CONFIG_CFI`。

后果：
1. QEMU 版靠"`ashmem_misc.fops` → 页内 fake 表 → 表项填 `.text` 中间的
   `str x1,[x2]; ret`"换任意写，这条路在真机上会被 CFI 拒绝。**必须换设计。**
2. 真机是 **LTO + CFI** 构建，代码布局与我们的 `CONFIG_LTO_NONE` 构建完全不同
   —— `build/System.map` 的偏移一个都不能直接用，连函数内偏移都不保证对应。

---

## 三、CFI 无关的链路（设计已定）

`rb_erase` 指针写本身可以重复用（每次换一对 fake lock + 一次 futex 时序），
不需要 fops。任意读用一个完全 CFI-free 的技巧：

```
写 #1: *(&random_table[5].data) = mm + MM_OWNER_OFF   (0x318)
       -> 读 /proc/sys/kernel/random/boot_id 得到 *(mm+0x318) = 我们的 task_struct
写 #2: *(task + 0x8a0) = init_cred                    (real_cred)
写 #3: *(task + 0x8a8) = init_cred                    (cred)
```

- `random_table[]` 是 `proc_do_uuid()` 的 `.data`，改它只是改一个**数据指针**，
  不经过间接调用 ⇒ CFI 不参与。`.data` 字段地址 = `random_table + 5*0x40 + 0x08`
  = `random_table + 0x148`（`maxlen=16`，`mode=0444`）。
- `init_cred` 是真 `struct cred`（uid 0、全 capability），只写指针、不写内容。
- `mm` 来自 KernelSnitch；`mm->owner` 就是本进程的 `task_struct`。

每一步都能用世界可读的 `/proc/sys/kernel/random/boot_id` 或 `getuid()` 验证。

> 踩过的坑：`.data` 里的指针槽在文件里是 0，真值由 `R_AARCH64_RELATIVE`
> 在启动时填（addend 是**绝对虚拟地址**，按有符号 64 位读会显示成负数，
> 比较时要 `& 0xffffffffffffffff`）。所以直接扫 `.data` 找指针值一无所获。

---

## 四、无特权 groom：机制已知，流水线未成（2026-12-12 状态；已被 §十 / EVIDENCE §九 取代）

### 机制（独立探针已跑通，`work/logs/groom2-r5.log`）

```
冻结（目标页第一次释放）→ 24 块对齐满 slab 各释放一个对象
  → 第 15 次插入触发 put_cpu_partial() 的 drain
  → 目标页此时仍非空，被 unfreeze_partials() 的 add_partial() 挂到 node 链表
  → 立刻放空目标页
  → __slab_free() 走 !new.inuse && n->nr_partial >= s->min_partial → discard_slab()
```

关键参数（源码推算，均为 `mm/slub.c`）：`MIN_PARTIAL=5`、`MAX_PARTIAL=10`、
`min_partial(896) = clamp(ilog2(896)/2) = 5`、`cpu_partial(896) = 13`、
drain 阈值是"第 15 次插入"（因为比较的是 `oldpage->pobjects > s->cpu_partial`）。

### 流水线里为什么不成

见 [OPEN-PROBLEMS.md §1](OPEN-PROBLEMS.md)。当前假设：冻结页在链头，
被"冻结后、drain 前"的那一次同 cache 分配摘走并解冻
（`slub_def.h:61-67` 的 `c->partial = p->next` + `slub.c:2828-2832` 的
`new_slab:` 分支 + `get_freelist()` 的 `frozen = freelist != NULL`）。

---

## 五、`.bss` 当 scratch 的候选（已按源码逐个排查）

| 符号 | 大小 | 源码里的写入点 | 能否一直全零 |
|---|---|---|---|
| `g_secboot_buffer` | 1 MiB | `drivers/hisi/load_image/load_image.c:277-279,392,468` | ⚠️ 安全启动流程会往里读，**真机上不能假设为零** |
| `sync_dump_buf` | 64 KiB | `drivers/dma-buf/sync_debug.c:212-217` | 只在 debugfs 转储时写，较好 |
| `g_mem_pool_tx_ring_dscr` | 128 KiB | `drivers/connectivity/hi11xx/hi1105/platform/oal/oal_mem.c:189,852,859` | 启动时 `memset_s` 清零后当 TX ring 用，坏 |
| `g_rscan_clean_scan_result` | ~10 KiB | 华为 rscan 结果缓冲 | 未查完 |

⚠️ 上一版笔记把 `g_secboot_buffer` 列为首选，理由是"QEMU 里没有对应 bootloader
流程"。**真机上不成立**：该驱动会主动往这个缓冲区读入数据。选 scratch 前必须
逐个核写入点，不能按"虚拟机上没用到"推断。

另外，`.bss` 当 `lock` 还有一个更硬的前置条件：见
[OPEN-PROBLEMS.md §2](OPEN-PROBLEMS.md) —— `rt_mutex_top_waiter()` 在
`rtmutex.c:678` 无条件执行，零页当 `lock` 会直接崩。

---

## 五·补、真机上取 slab 数字：`/proc/slabinfo` 是 0600，sysfs 是 0644（2026-12-11 笔记；**后实测 `/proc/slabinfo` 可读**，见 §十）

groom 需要 `objs_per_slab`（决定对象下标）与 `slabs`/`partial`（判据）。
`/proc/slabinfo` 权限是 `S_IWUSR|S_IRUSR`，非 root 打不开。但 `mm/slub.c` 里
每个计数器都是 `SLAB_ATTR_RO()`，落在 `/sys/kernel/slab/<cache>/` 下，默认 0644：

| 需要的东西 | sysfs 属性 | `mm/slub.c` |
|---|---|---|
| 每 slab 对象数 | `objs_per_slab` | 5379 |
| 总对象数 | `total_objects` | 5572 |
| slab 数 | `slabs` | 5566 |
| 节点 partial slab 数 | `partial` | 5465 |
| partial 中的对象数 | `objects_partial` | 5483 |
| per-CPU 链页数 | `cpu_slabs` | 5471 |

`ghostlock.c` 的 `cache_info()` 已经加了这条回退：`/proc/slabinfo` 打不开时
自动改读 sysfs。`exploit/build/ghostlock-dev`（`-DGL_SYSFS_ONLY=1`）强制走
这条路径，用来在 QEMU 里验证"完全没有 slabinfo"时 groom 仍然成立。

## 五·补四、源码里发现的一条候选泄漏：`fdleak` 的栈回溯 ioctl

`/dev/hwlog_exception` 的 `logger_ioctl()` 在 `LOGGER_LOG_EXCEPTION` 这个日志上会
依次转给 `zrhung_ioctl`、`fdleak_ioctl`、`erecovery_ioctl`、`memcheck_ioctl`
（`drivers/staging/android/hwlogger/hw_logger.c:713-745`）。
`CONFIG_HW_FDLEAK=y`（`recon/kernel_config.txt` 确认），而 `fdleak` 的三个命令里：

```c
/* include/chipset_common/hwfdleak/fdleak.h:74-84 */
struct stack_item { unsigned long long stack[FDLEAK_MAX_STACK_TRACE_DEPTH]; };
struct fdleak_stackinfo { ... struct stack_item list[MAX_PROBE_COUNT][MAX_STACK_TRACE_COUNT]; };

#define FDLEAK_ENABLE_WATCH  _IO(0xAC, 1)
#define FDLEAK_DISABLE_WATCH _IO(0xAC, 2)
#define FDLEAK_GET_STACK     _IO(0xAC, 3)
```

- `fdleak_check_parameter()` 只校验 `magic == 0x5366FEFA`、`pid > 0`、`wp_mask`；
- `fdleak_process_onoff()` **没有任何 capability / 权限判定**，直接
  `fdleak_insert_pid(op->pid, wpid)`；
- `FDLEAK_GET_STACK` 把**内核栈回溯的地址数组**拷贝到用户态。

⇒ 如果 shell 能对该节点发 ioctl（节点是 `crw-rw--w- root:log`，shell 在 `log` 组），
这条路径会给出**内核 text 地址**，也就是 KASLR slide 的来源。

**但只拿到 text 地址还不够**：本构建是 LTO+CFI，函数在镜像内的链接时偏移与
我们的 gcc 构建完全不同，所以 `地址 = 基址 + 偏移 + slide` 里的偏移未知，
单凭地址解不出 slide。要用它，必须先拿到**设备内核的链接时偏移**，
只有两条路：弄到设备的 `Image`/`System.map`，或用 clang 9 + LTO + CFI
按 `merge_kirin980_defconfig` 复现构建。

## 五·补三、真机只读侦察结果（2026-12-11，`192.168.1.4:5555`）

`adb devices` 已连上，`uid=2000(shell)`、`SELinux Enforcing`、`CapEff=0`、
`CapBnd=0xc0`、`Seccomp=0`；内核 `4.14.116 #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024 aarch64`，
与设备基线一致。

### 能读到的

| 项 | 结果 |
|---|---|
| `/proc/config.gz` | 可读（`CONFIG_CFI` 命中 5 次） |
| `/proc/sys/kernel/random/boot_id` | 可读 |
| `/proc/zoneinfo` | 可读（无地址） |
| `/sys/kernel/slab` 目录 | 可列，`mm_struct -> :A-0000896` |
| `/proc/modules` | 可读但地址列全 0 |
| `/dev/ashmem` | `crw-rw-rw-` |
| `/dev/hwlog_exception` | `crw-rw--w- root:log`；shell 在 `log` 组 ⇒ **可写不可读** |

### 读不到的（全部 Permission denied 或 EPERM）

```
/proc/kallsyms            /proc/sys/kernel/kptr_restrict   /proc/iomem
/proc/timer_list          /proc/sched_debug                /proc/vmallocinfo
/proc/self/stack          dmesg (klogctl EPERM)
/sys/kernel/slab/mm_struct/*   ← object_size、objs_per_slab、order、slabs、
                                  objects_partial、cpu_slabs、partial、total_objects 全部拒绝
/proc/slabinfo（0600）
```

### 三条后果（都改变实现）

1. **要求 (b) 目前无解**：这台设备上没有任何非特权的内核文本/数据地址来源。
   `kallsyms`、`kptr_restrict`、`dmesg`、`iomem`、`vmallocinfo`、`self/stack`、
   `slabinfo`、`sysfs slab` 全被封。KernelSnitch 只给 `mm_struct` 的堆地址，
   而 arm64 的线性映射与内核镜像各自随机化，堆地址推不出镜像 KASLR slide。
   ⇒ 现有"三次指针写（`random_table` → `mm->owner` → `cred`）"的设计
   **在真机上没有第一个落点**。
2. **groom 不能读任何 cache 计数器**：`objs_per_slab` 只能按源码推算成
   **36**（`/sys/kernel/slab/mm_struct -> :A-0000896` 直接印证 `s->size = 896`，
   order-3 → 32768/896 = 36；`cpu_partial = 13`、`min_partial = 5`）。
   原来靠 `slabinfo`/`sysfs` 做的"边界检测"要换成用**泄漏到的 `mm` 地址**
   反推：`S = mm & ~0x7fff`、槽位 `(mm - S) / 896`。
3. **载体的 fd 打开方式要改**：`/dev/hwlog_exception` 对 shell 是"可写不可读"，
   `open(..., O_RDWR)` 会被拒；必须 `O_WRONLY`。

## 五·补二、真机操作纪律

- **只读**：`id`、`getprop`、`cat`、`ls`、`head`、`zcat`、`dumpsys`。
- 不写 `sysfs`/`proc`、不 `mknod`、不 `kill`、不 `reboot`、不 `install`/`push`/`pull`。
- **在真机上执行 exploit 必须先取得用户明确许可。**
- 需要等待时起后台 job 用 `job_output(wait:true)`，不要自己 `sleep`。

## 五·补六、实测：`/dev/hwlog_exception` 的所有 ioctl 对 shell 都是 EACCES

设备恢复后按批准做了最小测试（`work/dev/fdleak_test.c`、`work/dev/ioctl_probe.c`，
跑完已删除）：

```
[p] open O_WRONLY -> 3 errno=0
[p] open O_RDONLY -> 3 errno=0
[p] open O_RDWR   -> 3 errno=0          ← 节点本身可打开（三种模式都行）
[p] LOGGER_GET_LOG_BUF_SIZE -> -1 errno=13
[p] FDLEAK_ENABLE wp=2..6   -> -1 errno=13
[p] FDLEAK_GET_STACK        -> -1 errno=13
```

errno 13 是 `EACCES`，来自 SELinux 的 `avc_has_perm`（驱动自己失败会返回 EPERM），
所以是**策略在驱动之前就拒了**。同一台设备上 `/dev/ashmem` 的 ioctl 能到驱动
（回 `ENOTTY`，因为命令号不对），说明 ioctl 并没有被全局禁止，是本节点的标签问题。

### 两条后果

1. **fdleak 栈回溯这条路死了**（它依赖 `_IO(0xAC,1/3)`）。
2. **更要紧：现有载体的那条 ioctl 也在同一个节点上**——
   `ioctl(fd, ERECOVERY_WRITE_EVENT = _IO(0xAD,1), buf)` 才是把 1288 字节
   拷到内核栈、覆盖悬空 `rt_waiter` 的那一步。如果 SELinux 连这条命令也按
   `ioctlcmd` 拒掉，那么**整个 GhostLock 触发路径在真机上就不成立**。
   策略里是否对 `0xad01` 单独放行，只能在设备上实测。

## 五·补五、fdleak 测试被设备掉线打断（2026-12-11 21:40）

用户已批准最小 fdleak ioctl 测试，探测程序编好
（`work/dev/fdleak_test.c`：对自身 pid 使能 PIPE watch → `pipe()` → GET_STACK
→ 打印栈里的内核地址 → disable），但 `adb` 在推送前掉线：

```
adb: failed to get feature set: no devices/emulators found
adb connect 192.168.1.4:5555 -> Connection refused
```

设备重新上线后要做的第一步就是跑它，判据是能否打印出 `.text` 范围的地址
（`0xffffff8xxxxxxx` 起）。注意即使打印出来，也还需要设备内核的链接时偏移
（见 [OPEN-PROBLEMS.md §3](OPEN-PROBLEMS.md)）。

## 五·补八、又扫了一轮地址来源，仍然全部为零

| 试过的 | 结果 |
|---|---|
| `/proc/self/stat` 字段 30/31（`kstkeip`/`kstkesp`） | `0`（arm64 不实现） |
| `/proc/self/syscall` | 末两列是用户态 `sp`/`pc` |
| `/proc/cmdline` | Permission denied（确认不了 `nokaslr`） |
| `/proc/version` | 可读：**Android clang 9.0.3（r353983c）**，与设备基线一致 |
| 其它 `/dev/*LOG` 节点 | `crw-rw---- root/system`，shell 打不开 |
| `cat /dev/hwlog_exception` | 返回空：logger 按 `current_euid()` 过滤条目，内核消息 uid 0 看不到 |
| `/proc/modules` | 地址列全 0 |

⇒ 到目前**没有任何** uid 2000 可读的内核地址来源。(b) 仍是硬阻塞。

## 五·补七、载体在真机上**可用**（实测 `0xad01` 返回 0）

```
[e] open /dev/hwlog_exception -> 3
[e] ioctl(0xad01, 1288B) -> 0 errno=0 (Success)
[e] CARRIER-OK
```

`struct erecovery_write_event` 正好 1288 字节（`u32 magic` + 4 字节填充 +
`struct erecovery_eventobj` 的 1280 字节：3×long + 128 + 16 + 3×long + 64 + 1024），
`erecovery_write_event_user()` 用 `copy_from_user` 把它整块拷到
`erecovery_ioctl()` 的栈帧上——就是我们量到的那个载体。

⇒ SELinux 是按 `ioctlcmd` 逐条放行的：`0xAC01-03`（fdleak）、`0xAE01`
（logger）都 EACCES，但 **`0xAD01` 放行**。所以 **GhostLock 的触发路径在真机上活着**。

## 五·补九、`/dev/hwlog_exception` 其实**可读**，问题是没有内核消息可读

源码：`logger_open()` 里 `reader->r_all = in_egroup_p(inode->i_gid) || capable(CAP_SYSLOG)`，
而节点是 `crw-rw--w- root:log`、shell 在 `log`(1007) 组 ⇒ **`r_all` 为真**，
读路径不受 `get_next_entry_by_uid()` 的 euid 过滤。之前 `cat` 为空只是因为它
把 `r_off` 初始化成 `log->head`（只收打开之后写入的条目），而设备空闲时没有新条目。

实测：`timeout 8 cat /dev/hwlog_exception` 被 EINTR 打断（读在等新条目），
8 秒内一条也没有。全设备只有这一个 hwlog 节点（没有 `hwlog_main` 之类）。
⇒ 这条通道要能用，必须先有代码在打开之后往这个日志里写条目。

## 五·补十、`外援/f.md` 答复后对 (b) 的复查（2026-12-12）

`f-answer.md` 确认的事实：

- 本树 `lib/vsprintf.c` **没有 `case 'x'`**，`%px` 落到默认分支；
- **无修饰 `%p` 也输出指针原值**，不做 `ptr_to_id` 散列；
- `%pK` 每格式化一次读一次 `kptr_restrict`，`%p` 一次都不读；
- `fs/proc/` 里唯一的 `%p` 家族调用是 `proc_sysctl.c:1082` 的 `pr_err("%pV")`；
- `hwlogger` 的 `r_all = in_egroup_p(inode->i_gid) || capable(CAP_SYSLOG)`，
  shell 在 `log` 组所以为真；用户写入的条目 `euid = current_euid()`，
  内核 `write_log_to_exception()` 固定 `euid = 0`；
- `erecovery` 事件的 `sizeof` 恰为 1288，读回长度恒等于它，且环形缓冲
  `vmalloc` 之后被 `memset` 清零，不存在未初始化区域可读。

按这份答复把"可读输出面"扫了一遍，仍然没有落点：

| 扫的对象 | 结果 |
|---|---|
| `fs/proc/` 全部 `%p` 家族 | 唯一处 `%pV`，且是 `pr_err`（进内核日志） |
| 全树 `seq_printf` 里 124 处 `%p` | 可读的都不是内核地址：`/proc/pid/timers` 打的是用户传入的 `sival_ptr`；`seq_hex_dump(DUMP_PREFIX_ADDRESS)` 只在 qat debugfs 与内核日志 |
| `sprintf/sysfs_emit/scnprintf` 里 28 处 | 唯一打内核指针的是 `cosm_sysfs.c`（Intel MIC，本机无此硬件）；其余 `%pOF` 打的是设备树节点名 |
| `write_log_to_exception()` | **全树无调用者**，只 `EXPORT_SYMBOL` 给外部 `.ko`，没有触发者 |

⇒ (b) 仍然没有落点。而且要注意：**即使拿到设备内核的链接时偏移，也还缺运行时
slide**——`/proc/cmdline` 被拒，无法确认启动时是否带 `nokaslr`；若无从取得
一个运行时地址，偏移表本身不能把任何符号定位到绝对地址。

## 五·补十一、pstore 也不行：文件 0444，但目录 0750

设备内核 `CONFIG_PSTORE=y`、`CONFIG_PSTORE_RAM=y`、`CONFIG_PSTORE_CONSOLE=y`——
如果有 ramoops 节点，`/sys/fs/pstore/console-ramoops` 就是一份**含地址的启动日志**
（`%p` 输出原值）。但源码里根 inode 是：

```c
/* fs/pstore/inode.c:455-457 */
	inode = pstore_get_inode(sb);
	...
		inode->i_mode = S_IFDIR | 0750;
```

目录 `0750 root:root` ⇒ uid 2000 连遍历都不行，单个文件虽是 `0444` 也读不到。

## 六、设备接上之后的第一批检查（只读）## 六、设备接上之后的第一批检查（只读）

```bash
adb shell 'id; getprop ro.build.version.release'
adb shell 'cat /proc/sys/kernel/kptr_restrict; cat /proc/sys/kernel/dmesg_restrict'
adb shell 'head -3 /proc/kallsyms'           # 地址是否非零
adb shell 'ls -l /dev/kmsg /dev/ashmem /dev/hwlog_exception'
adb shell 'cat /sys/kernel/slab/mm_struct/{objsize,object_size,objs_per_slab,order}'
adb shell 'cat /proc/sys/kernel/random/boot_id'   # 读通道是否世界可读
adb shell 'zcat /proc/config.gz | grep -E "CFI|HW_FUTEX_PI|HW_QOS|VIP" | sort'
```

判据：`/proc/kallsyms` 地址非零 ⇒ (b) 可用自然路径解决；否则要先解决 slide
（KernelSnitch 只给堆地址，拿不到文本段基址）。

---

## 七、下一步

1. 设备接上，跑第六节的检查；
2. 按 (b) 的结论决定符号来源；
3. 用 P0/P1（见 [CURRENT-STATE.md §五](CURRENT-STATE.md)）把 (a) 落地；
4. 全链在靶场以 uid 2000 跑通之后，再上真机。

---

## 五·补十二、真机第一次跑通到 groom（2026-12-12）

### 固件与内核

- 设备 `ro.build.description` = `HMA-AL00-user 104.0.0 HUAWEIHMA-AL00 121-CHN-LGRP1 release-keys`
- 用户提供的 `update_full_base.zip` 里 `VERSION.mbn` = `HMA-LGRP1-CHN 104.0.0.121`，**同一构建**
- 从 `UPDATE.APP` → `boot.img` → gzip → `Image-hma` 解出的内核对 `/proc/version`
  与设备**逐字节相同**；`scripts/kallsyms-extract.py` 解出 **205184 个符号**
  （`work/ota/NOTES.md`）

### 侧信道：真机可用（判据必须改成相对下降）

QEMU 调的"绝对阈值"判据在手机上失效：`t_dead=521ns` 推出的 `fast_ceiling=781ns`
低于手机单次 arena 访问的底噪（~1µs），19 个慢地址一个都过不了。
改成"**相对下降 ≥4 倍**或绝对低于 ceiling"后连续成功：

```
[ks] best=14/14 mm=0xfffffff02e3b0000
[ks] MM_LEAKED=0xffffffeff6bede80
[ks] MM_LEAKED=0xffffffefd8e28380 / 0xffffffefd8e2c600
[ks] MM_LEAKED=0xffffffeff058e580 / 0xffffffefd8c40700
```

另外 `clock_gettime` 偶发返回 0（`pile never became usable (best 22005 vs empty 0)`），
现在空桶基线取多次采样直到非零。

### spray：`mount(2)` 被 SELinux 拒，改走 /data

```
[reclaim] tmpfs mount failed (errno=13); using /data/local/tmp/glx as-is
[reclaim] spray armed=1
```

### 紧凑窗口原先根本没执行

`dev-groom-r5..r8` 里 `spray armed=1` 之后就没有 `tight spray` 行：放空+spray 那个块
被 `if (dw && dw_base >= 0)` 包着，而 `dw_base` 来自 slab 计数（真机没有）。
现在 `GL_FIXED_GEOM` 下无条件执行（`dev-groom-r9` 起）。


### 下一步的两个真机硬点（2026-12-12 收尾）

`dev-groom-r9`（紧凑窗口已无条件执行）给出：

```
[reclaim] tight spray: xattr=0
[reclaim] xattr readback: 0 page(s) carrying a kernel pointer in fake lock->owner
```

1. **`setxattr` 在 /data 上也失败**（返回 0，说明第一次 setxattr 就报错）。
   SELinux 对 shell 域禁止在 /data 上写 xattr。要拿到 32 KiB 的 order-3 分配，
   只剩参考实现用的 **AF_UNIX 大报文**：把 `SPRAY_BYTES` 从 3776（+skb_shared_info
   =4096）提到 ~32448，使 skb 数据区成为 order-3；同时要保证 socket 缓冲能容纳
   足够多的报文（否则 `MSG_DONTWAIT` 会 EAGAIN）。
2. **slide**：设备 `CONFIG_RANDOMIZE_BASE=y`，`/proc/cmdline` 与 device-tree 都被拒，
   无法确认是否 `nokaslr`。若随机化生效，需要先用"捕获真实 task 指针 + 优先级
   oracle"（`refs/ghostlock-hlk-al00/exploit/ghost1.c` 的 ks/reader 线程）求 slide。

### order-3 spray 在真机上可用了（`dev-groom-r10`）

```
[reclaim] tight spray: xattr=0
[reclaim] tight spray: af_unix=512 (order-3 datagrams)
```

`setxattr` 在真机被 SELinux 封死（`xattr=0`），于是当 xattr 计数为 0 时改用
**AF_UNIX 32448 字节报文**（`-DSPRAY_BYTES=32448 -DGL_SPRAY_ORDER3=1 -DGL_HDR=0`）：
skb 数据区 = 32448 + 320 = 32768，正好一块 order-3，512 个报文（约 16 MB）
全部发送成功。这是真机上第一个真正可用的 order-3 分配手段。

仍未验证：这些报文是否真的抢到了刚丢弃的那块 32 KiB。AF_UNIX 的报文可以用
`recv(MSG_PEEK)` 读回，所以链路跑通后可以用 HLK 的"捕获 owner"手法在同一批
socket 上确认。

### 页内假 task 的探针：泄漏与解析都成功，走链时内核崩溃（`dev-probe-r2`）

```
[ks] pile attempt 1: made=1024 latency=7161 (13.7x)
[ks] MM_LEAKED=0xffffffecc5bc6c80
[ks] pile attempt 1: made=1024 latency=8724 (16.7x)
[ks] MM_LEAKED=0xffffffee2c573f00
[probe] mm_b=0xffffffecc5bc6c80 S=0xffffffee2c570000 start_stack(before)=0x7ffeca1de0
[gl] CMP_REQUEUE_PI=-1 errno=35 (Resource deadlock avoided)
（此后设备 offline）
```

- 调低 `KS_PILE_MIN_X` 到 8、`KS_PILE_ATTEMPTS` 到 10 后，真机连续两次泄漏成功；
- `/proc/<pid>/stat` 第 28 字段解析成功（`0x7ffeca1de0`，正常的用户栈地址）；
- 但把 `waiter->task` 指向页内全零假 task（`S+0x1000`）后，走链**把内核搞崩**——
  说明 `rt_mutex_adjust_prio_chain` 对这个"task"的字段要求不止 pi_lock/pi_waiters
  （很可能走到了 `rt_mutex_setprio` → 调度器），全零假 task 不够，需要 HLK 那种
  完整构造（`ghost1.c` 的 PAGE_PAYLOAD_SLIDE）。

**结论**：真机上"回收 + 写原语"的验证仍缺一块，且每次失败都会让设备重启。
继续需要设备在线，并把 HLK 的 fake task 完整移植过来。

### xattr 这条路在真机上彻底封死（`dev-memfd-r2`）

```
[reclaim] memfd_create -> 579 errno=0
[reclaim] fsetxattr(user.k0, 32700 bytes) -> errno=13
[reclaim] tight spray: xattr=0
[reclaim] tight spray: af_unix=512 (order-3 datagrams)
```

- `mount(tmpfs)`：EACCES（之前 errno=13）
- `/data` 上的 `setxattr`：失败（`xattr=0`）
- `memfd_create` 成功，但 `fsetxattr` 仍是 **EACCES** —— 说明 SELinux 封的是
  `fsetxattr` 这个权限本身，不是文件系统。

⇒ 真机上唯一的 order-3 分配手段就是 **AF_UNIX 32448 字节报文**（`af_unix=512`）。
因为拿不到 xattr，也就没有"读回页面内容"的手段，回收是否命中只能靠写阶段间接判断。

### 真机第四次重启：回收仍未命中（`dev-devprobe-r5`，2026-12-13 01:45）

```
[groom] pad: 13 child(ren), live child slot=22
[leak] S=0xfffffff5b2878000 slot=2/36
[reclaim] target slab frozen by pre[32] (slot=2) on cpu 2
[reclaim] target page emptied first: 33 object(s)
[reclaim] pad released after the target page (13)
[reclaim] tight spray: af_unix=4096 (order-3 datagrams, order3 free after -1)
[probe] mm_b=0xfffffff6e9eecd00 S=0xfffffff5b2878000
[gl] W WAIT_REQUEUE_PI=-1 e=110
（此后设备 offline —— 内核 panic 重启）
```

这一版与 QEMU 上三连中的 `gl-unixprobeq-r24/r26/r27` 是**同一份源码、同一组编译参数**，
流程每一步都执行到了（burn 720、pad 13、冻结、放空 33 个、4096 条报文），
但走链时仍然崩了 ⇒ 真机上"目标页被丢弃并被报文收回"这一步仍未命中。

无法进一步判断的原因：真机没有 slab 计数可读（`/proc/slabinfo`、`/sys/kernel/slab/*`
全被拒），`/proc/buddyinfo` 也不可读（诊断打印成了 `-1`），所以看不到
`discard_slab()` 有没有发生、S 是不是我们的。

⚠️ 至此真机已因该探针重启 4 次。在拿到可观测手段之前，不再对真机做写操作。


---

# 附录：slide / 内核地址来源的调查（2026-12-13）

问题：真机上怎么拿到内核 slide（KASLR 偏移）或一个可读的内核地址？
结论先行：**每条已知路线在我们的设备上都被挡住**，详见下表与实测。

### 一、我们 QEMU 版是怎么"成功"的

`gl-cred-r35..r40` 六次 `PROOF: MARK_UID0 uid=0` 用的地址来自 `/syms.txt`：

- `scripts/qemu-init.c:179–198`：guest 以 **root** 读 `/proc/kallsyms`，把
  `random_table`、`empty_zero_page`、`init_cred` 等写进 `/syms.txt`（0644）；
- exploit 启动时读该文件拿到**运行时地址**。

也就是说 QEMU 版的"成功"依赖**带外符号源**，不是绕过 KASLR。真机上没有这个条件
（`/proc/kallsyms` 被拒，见 `notes/DEVICE.md`）。

### 二、其他项目的做法

| 项目 | 地址来源 | 依赖 |
|---|---|---|
| `refs/op7p`（OPPO/OnePlus，CVE-2026-43499） | `slide_leak_kernel_base()` → `perf_leak_kaslr_slide()`：`perf_event_open(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK, exclude_kernel=0)`，采样内核 IP，匹配 `futex_wake` 的静态偏移（`KIMAGE_TEXT_BASE + 0xfe5b0`）反推 slide；失败再退回"走 GhostLock 链读 `_stext`" | **perf 允许内核采样** |
| `refs/ghostlock-414-arm64`（Fire 7，4.14 arm64） | 同源的 `getkerneltextstart()`（`src/q3slide.c:46`）：用 `PERF_TYPE_TRACEPOINT` 打开 `sys_enter_getpid` 的 tracepoint（ID 从 `/sys/kernel/tracing/events/syscalls/.../id` 或 `/sys/kernel/debug/tracing/...` 读），读采样里的内核 IP | **tracefs + perf** |
| `refs/cybermeowfia/IonStack` | `kaslr_done` / `kaslr_step` / `kaslr_*_ptr`：用假 fops 指针**逐个猜 slide** | 猜错可恢复（靠可达的崩溃/回滚路径） |
| `refs/gh/LSPrivilege` | 按 `uname -r` 分发预编译的 `*.conf` 偏移档案；其工具 `tools/mtk-phys/mtk-phys.sh` 直接从 `/proc/kallsyms` 取 `_text`/`_stext` | **构建期能读 kallsyms**，运行期假定地址可见或 slide 已知 |
| `refs/gh/sesame-root` | 从 boot.img 离线解 kallsyms（`tools/extract_rs`），运行期用链接时地址 | 假定 **KASLR 关闭**或 slide 已知 |
| 我们 QEMU 版 | `/syms.txt`（init 以 root 从 `/proc/kallsyms` dump） | **带外符号源** |

### 三、在我们这台设备上的实测（都是只读探测）

```
$ cat /proc/sys/kernel/perf_event_paranoid
3
$ ./perf_probe                     # work/dev/perf_probe.c，交叉编译 aarch64 静态
perf_event_paranoid=3
perf_event_open(kernel sampling) -> -1 errno=13 (Permission denied)
perf_event_open(user only)       -> -1 errno=13
$ ls /sys/kernel/tracing/events/syscalls/sys_enter_getpid/id
No such file or directory
$ ls /sys/kernel/debug/tracing/events/syscalls/sys_enter_getpid/id
No such file or directory
$ cat /proc/sys/kernel/kptr_restrict
Permission denied
```

汇总（结合 `notes/DEVICE.md` 里之前逐项确认的权限）：

| 路线 | 本设备 | 依据 |
|---|---|---|
| perf 内核采样（op7p / Fire7 主路线） | ❌ `perf_event_paranoid=3` 且 `perf_event_open` 返回 EACCES | 上面的实测 |
| tracefs syscall tracepoint | ❌ 两个 tracing 路径都没有 `sys_enter_*` 事件目录 | 上面的实测 |
| `/proc/kallsyms` | ❌ 被拒 | `notes/DEVICE.md` |
| `kptr_restrict`（可读才能判断策略） | ❌ 无读权限 | 上面的实测 |
| `dmesg` | ❌ `CONFIG_SECURITY_DMESG_RESTRICT=y` + 无读权限 | `work/dev/device-info/config.txt` |
| `/proc/buddyinfo`、`/proc/slabinfo`、`/sys/kernel/slab/*` | ❌ 全被拒 | `notes/DEVICE.md` |
| 预编译符号档案（LSPrivilege 路线） | ⚠️ 我们有同源符号表（205184 个），但**不知道 slide**，无法把链接时地址变成运行时地址 | `work/ota/NOTES.md` |
| 猜 slide（IonStack 路线） | ⚠️ 每次猜错都是内核 panic 重启；且我们已确认 `CONFIG_RANDOMIZE_BASE=y`，候选空间 2 MB 对齐、范围大，真机上不可承受 | `work/dev/device-info/config.txt` |

#### 附记：从 OTA 的 boot.img 判定 KASLR 是否生效（2026-12-13）

`update_full_base.zip` → `UPDATE.APP` 内 `0x22d7b6a` 处的 boot.img，其头部
（`ANDROID!`，`page_size=2048`，`header_version=1`）里的命令行是：

```
loglevel=4 page_tracker=on ssbd=kernel printktimer=0xfff0a000,0x534,0x538
androidboot.selinux=enforcing unmovable_isolate1=2:192M,3:224M,4:256M buildvariant=user
```

`extra_cmdline` 为空。**没有 `nokaslr`。** 结合 `CONFIG_RANDOMIZE_BASE=y`、
`CONFIG_CMDLINE_FROM_BOOTLOADER=y`，以及设备树里存在的 `/chosen/kaslr-seed` 节点，
可以判定：**本设备的 KASLR 实际生效**，链接时地址不可用。

kaslr-seed 由 bootloader 在每次启动时随机注入（设备上该节点权限 0400，内容不可读），
OTA 内不含运行时随机数，因此 **OTA 无法提供 slide**。

复现：`unzip -p update_full_base.zip UPDATE.APP | dd bs=4096 skip=8888 count=8192 of=work/ota/boot-chunk.bin`，再读该 chunk 中 `0x22d7b6a - 8888*4096` 处的
`ANDROID!` 头，命令行在 `+64` 起 512 字节。

## 四、结论

1. **其他项目能成，是因为它们的设备允许 perf（`perf_event_paranoid<=2`）或允许读 kallsyms**；
   op7p 和 Fire 7 的 slide 全都来自 perf 采样到的内核 IP。
2. **HMA-AL00 把这两条都封死了**：`perf_event_paranoid=3`、无 tracefs syscall 事件、
   kallsyms/kptr_restrict/buddyinfo/slabinfo 全部不可读。
3. 我们 QEMU 版的"成功"是带外符号源，不能代表真机能力。
4. 因此在**当前设备的权限模型下**，不需要内核符号或 perf 的 slide 取得方式只剩
   "在设备内部自己制造一个地址泄漏"——也就是我们尝试过的那条（GhostLock 链），
   而它在本设备内核上不成立（`notes/EVIDENCE.md` 九·二十二补：adjust 链不取锁、
   没有路径把 `task_struct` 写进可控页）。

### 五、复现

```bash
### 只读探测（不会改动设备状态）
toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc -O2 -static \
    -o work/dev/perf_probe_arm64 work/dev/perf_probe.c
adb push work/dev/perf_probe_arm64 /data/local/tmp/perf_probe
adb shell 'cd /data/local/tmp && chmod 755 perf_probe && ./perf_probe'
```

---

## 十、真机演进记录（2026-12-12 ~ 12-19；以 `notes/EVIDENCE.md` 为准）

### 10.1 关键事实更正（相对前文）

| 原判断（前文） | 实测更正 | 依据 |
|---|---|---|
| `/proc/slabinfo` 0600 不可读 | **可读**（`mm_struct 396 396 896 36 8 ... slabdata 11 11 0`），可用于 guard | `EVIDENCE §九·三十三`（2026-12-17） |
| `/sys/kernel/slab/*` 可作 guard | 被拒（旧 guard 在设备上 FAIL-OPEN）；改用 `/proc/slabinfo` 并 fail-closed | `EVIDENCE §九·三十三` |
| xattr 路径（`setxattr`/`memfd fsetxattr`） | 设备 SELinux 全部 EACCES（`xattr=0`）；改用 AF_UNIX 报文 | `EVIDENCE §九·七` |
| AF_UNIX 32448B 报文是"order-3 分配" | 实为 16 KiB order-2 head + 16 KiB order-2 frag（`SKB_MAX_ALLOC=16064`）；**48832B**（frag 直接 order-3）与 R6 的 36544B stream、R7 的 3776B TPL dgram 才是直取 order-3 的载荷 | `2026-12-18-R5-review.md` |
| 链路需要 pipe/S2 后端才能清零 HKIP | S2-free：`rb_erase` 附带写把 `task+0x5F8` 清 8 字节（`GL_HKIP_PID_ZERO_COLLAT`）；QEMU 正向/负向均通过 | `EVIDENCE §九·三十一补` |
| 需要可读 kallsyms 或 perf 取 slide | 零符号：fake lock owner → `rt_mutex_setprio` 把 `&rt_sched_class` 写入 fake task（`FT+0x150`），`MSG_PEEK`/AF_UNIX drain 读回 → slide | `EVIDENCE §九·二十六/二十七/三十` |
| `E-0x1d0`（waiter 深度） | 那是 HLK-AL00 参考；HMA 静态 **0x1f0**（`D_c=0x248, D_W=0x1f0, off=0x58`），设备 `Image-hma` 逐帧复核自洽 | `2026-12-18-R5-review.md` §3 |
| 写原语"一条写同时满足 HKIP 放行与 rb_erase 安全" | 结构性不可能（两处约束互斥） | `EVIDENCE §九·二十八补` |

### 10.2 真机运行时间线（每次失败都 panic，除 R8）

| 轮次 | 日期 | 设备二进制 | 结果 | 根因 / 修复 | 证据 |
|---|---|---|---|---|---|
| r1 | 12-17 17:44 | `e30ab…` | kernel panic（~94s） | 首轮 walk panic；疑似回收 miss/目标页非我们；无实时捕获 | `EVIDENCE §九·三十三` |
| r2 | 12-17 19:05 | `a8c7e28e…` | clean failure `ABORT-NO-DISCARD`（guard=0） | 设备 `GL_FORCE_UNIX_SPRAY` 下 `armed=0`（`xattr` 目录缺失）+ ksnitch 后 20s 暴露窗口 → Fix A/B/C/D | `EVIDENCE §九·三十四` |
| r3 | 12-17 19:52 | `998226ff…` | clean failure（leaker A 的 KernelSnitch 三次 attempt 失败） | 侧信道噪声/失败，未到写阶段 | `EVIDENCE §九·三十四 §6` |
| r4 | 12-17 20:14（R3 二进制） | `998226ff…` | clean failure（guard ok=0，release 丢弃 125 slabs 全 order-0） | 后台漂移污染 partial slab + 新 slab 回退 order-0 → R4 order-3 shaping + 立即分配 pre/A/post | `EVIDENCE §九·三十四 §7-§8` |
| r5 | 12-17 21:22 | R4 `0b8cd289…` | kernel panic（guard ok=1 后首轮 PI walk） | 当时判断为页归属 miss；R8 证实根因是 waiter-stack 被覆盖 | `EVIDENCE §九·三十四 §11` |
| r6 | 12-18 | `c1809246…` | kernel panic（r6-post guard=ok 后首轮 walk） | 同上，walk-on-stale 残余/waiter 覆盖（R8 定因） | `EVIDENCE §九·三十四 §12` |
| r7 | 12-18 | `488646c9…` | kernel panic（r6-post guard=ok 后首轮 walk，`carrier landed` 后无 `sched_setattr`） | 同样在首轮 walk 立即 panic；独立 R5 审查已确认 walk 几何自洽 | `EVIDENCE §九·三十四` |
| **r8** | **12-19 13:14** | **`b88910f0…`** | **成功：uid 0 + proof marker，7 次 walk 全过，无 panic** | waiter-stack 覆盖修复（per-slot + 独立 5/4 CPU + nice -20 + 信号阻塞 + cmp_done 握手）+ core_ctl exact-singleton | `EVIDENCE §九·三十五` |

### 10.3 R8 真机成功要点

- 预检 `work/tmp/r8-precheck-final.out` PASS：`waiter_cpu=5 park_cpu=4`（core_ctl 扩张
  `{6}→{4,5,6}`、`{7}→{4,5,7}`）、`cma=26 hh=0`、r6fill 370000 + memhold 160000。
- 全链：`MM_LEAKED=0xffffffef74fb2a00` → `S=0xffffffef74fb0000 slot=12/36` →
  `r6-post guard=ok tpl_groups=1 tpl_msgs=9` → `[probe] write rc=0` →
  `r6 stream: mode=dgram_tpl msgs=9 valid=1 slide=0x147fa00000 2MB_aligned=1` →
  `WRITE-LANDED` → `HKIP-PID0-VERIFY PASS` → `write2/3 rc=0/0` →
  `B_PROOF_MARKER stage=1 uid=0 euid=0` → 子进程 `Uid: 0 0`、`CapEff=0000007fffffffff`。
- 设备未 panic：`sys.boot.reason=reboot,adb`、boot_id 未变（`4f05f298-…`）。
- 残余 R8-R1..R8-R8 仍按概率性记录（`work/diag/DEVICE-FIX-PLAN-R8.md` §3/§8.4）。

---

## 附：原 `PLAN-VMEMMAP-PIPE-LEAK.md` 要点（已并入；2026-12-13）

- vmemmap + pipe_buffer 页读通道（把 `mm_addr` 变成可读内核页）已在 QEMU 端到端成立
  （`EVIDENCE §九·二十七补`）；设备上 pipe 路径受 `pipe-max-size` 限制，未作为真机最终路径。
- 设备 `Image-hma` 反汇编证明 `task_struct`/`mm_struct` 偏移与重建内核差 0xF8/0x10
  （见 `REFERENCE-TABLE.md §6.0`）。
- 零符号 slide 主路径复核：`rt_mutex_setprio` 在 `core.c:4795/4801/4807` 写
  `p->sched_class`（由 `prio` 决定），`check_class_changed` 的
  `prev_class->switched_from` 是第二颗雷；fake task 需 9 个字段自洽；
  判据：boot_id 的第二 qword 是附带写值而非 `init_user_ns`。

## 十一、2026-12-29 A2 真机运行（合并 sink-lock 复验；详见 `notes/EVIDENCE.md` §九·三十九）

- fresh boot `a7cf6208-0a54-4259-97af-2382fc95a501`（`reboot,adb` / `normal:COLDBOOT`）；清旧
  `.gl-boot-once`；本轮 free_p 307k < 390000 ⇒ **未用 r6fill**，`am kill-all` 后 `memhold 160000`
  （`held=192359`）；12-26 的陈旧 `r6fill-r6.log` 重命名保留（预检 r6fill 检查为可选分支）。
- 设备二进制 `9430baa9021af644da2dbc27ae724f0e033c93709719dbcfc0c447e661002aa2`（1,359,136 B）。
- `20:30:07` 启动 → `+231.9s B_PROOF_MARKER stage=1 uid=0 euid=0` →
  `+232.7s [route-a-perm] … W1=0 W2=0` → `+233.1s CLEANUP(bootid-restore) rc=0`；
  walk/sink-lock 各 11、禁止项 0。
- A2 生效：`ls -ld /data/system/dropbox` rc=0 + 审计 `… dropbox_data_file:s0 tclass=dir permissive=1`；
  `getenforce=Enforcing`、域仍 `u:r:shell:s0`；DAC 阴性对照 `settings_secure.xml` 仍 rc=1。
- 与 12-26 的差异：多 2 次 walk（pair 7/8）与 A2 两笔写；设备 mcast 载体上 `carrier_rc=-1
  carrier_errno=99` 属既有现象（walk 仍完成、写落地）。
- 收尾：只读取证后 `adb reboot`（A2 后 `permissive_map.node` 指向 S 页，只能重启复位）。
