# HMA-AL00 内存态 root —— 成果总报告

> 设备：华为 Mate 20 (HMA-AL00) / Kirin 980 / HarmonyOS 4.0.0 / Linux 4.14.116
> 目标：**不解 bootloader 锁**，纯内存态提权，重启回滚
> 状态：**内核已在 QEMU 跑到用户态**；exploit 原语已实机验证一部分，
> **提权链未完成**。最新进展与未完成清单见 **[notes/OFFLINE-STATUS.md](OFFLINE-STATUS.md)**。

> ⚠️ 本文 §9 的“已完成/未完成”清单写于 QEMU 启动成功之前，
> 其中“QEMU 测试环境搭建”一条当时只是脚本就位、**内核并未真正启动**。
> 现在它真的启动了，以 `notes/OFFLINE-STATUS.md` 为准。

---

## 1. 一句话结论

内核源码已编译成功，全部**与编译器无关**的参数（结构体偏移、符号地址、HKIP 绕过点、slab 参数）已提取并交叉验证；
**与编译器相关**的参数（栈帧几何）在本机测得，但**不可移植到真机**，必须在真机上做黑盒自校准。

**内核映像无法、也不需要做到与真机逐字节相同** —— 见 §7。

---

## 2. 已完成的工作

### 2.1 环境侦察（只读）

| 项目 | 结果 |
|---|---|
| 连接方式 | 无线 adb `192.168.1.4:5555` |
| 内核 | `4.14.116 #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024` |
| 编译工具链 | clang 9.0.3 (r353983c) |
| 身份 | `uid=2000(shell)`，`CapEff=0`，`CapBnd=0xc0` |
| SELinux | Enforcing，`u:r:shell:s0` |
| Seccomp | 0（未启用） |
| bootloader | 已锁，AVB 1.1 green，dm-verity 强制，EROFS 只读 |
| `/proc/config.gz` | **世界可读** → 拿到完整 7069 行配置 |

**可打开的设备节点**（实测）：
```
/dev/binder    crw-rw-rw-  ✅
/dev/ashmem    crw-rw-rw-  ✅
/dev/ion       crw-rw-r--  ✅（虽是 system:system，shell 能 open）
```

**不可读**：`/proc/kallsyms`、`/proc/kcore`、`/dev/block/sdd40`、`dmesg`、`/data/update`、`/cache`

**CPU 拓扑**：
```
cpu0..3  capacity=317   A55 小核
cpu4..5  capacity=752   A76
cpu6..7  capacity=1024  A76 满血
```

### 2.2 漏洞选型

从大量候选中逐个排查，**排除了 13 条以上**（详见 `candidates/SHORTLIST.md`）：

| 已排除 | 原因 |
|---|---|
| CVE-2025-38352 (chronomaly) | 用户决定放弃；且是不同漏洞 |
| Copy Fail / DirtyFrag / DirtyClone | `CONFIG_CRYPTO_USER` 未开，无 AF_ALG |
| DiagSpill | `CONFIG_IP_SCTP` 未开 |
| CVE-2026-64563 | `PACKET_DIAG`/`NETLINK_DIAG`/`TIPC` 全未开 |
| Bad Epoll (CVE-2026-46242) | 6.4 引入，本机无 |
| Infinity Core (6 条) | 2022+ 引入或配置门控 |
| CVE-2026-64468 | 4.14.116 的 `binder_free_transaction()` 是 5 行 `kfree()`，无 `to_proc` |
| 所有 namespace 类 | `# CONFIG_NAMESPACES is not set` |
| io_uring / userfaultfd 类 | 均未编译 |

**选定：GhostLock (CVE-2026-43499)**

选它的理由：
- futex PI 的 `remove_waiter()` UAF，2011 年引入，2026 年才修
- 本机内核 build 于 2024-01 → **必然存在**
- 前置条件仅 `CONFIG_FUTEX_PI=y`（已确认）
- **有两台同代海思设备实机成功先例**：MRX-W09 (Kirin 990)、HLK-AL00 (荣耀 9X)，都是 4.14.116

**漏洞已在源码中确认**（`kernel/locking/rtmutex.c:1100`）：
```c
static void remove_waiter(struct rt_mutex *lock, struct rt_mutex_waiter *waiter)
{
    ...
    raw_spin_lock(&current->pi_lock);        /* 应为 waiter->task->pi_lock */
    rt_mutex_dequeue(lock, waiter);
    current->pi_blocked_on = NULL;           /* 应为 waiter->task->pi_blocked_on */
    raw_spin_unlock(&current->pi_lock);
```
函数体与上游 4.14 **完全一致，华为未修**。✅

### 2.3 内核编译

**产物**：`build/kout-arm64/vmlinux`（546 MB，ELF64 aarch64，**带完整 DWARF debug_info**）
**符号表**：`build/System.map`（164,886 行）

编译过程中打了以下补丁（每处都备份了 `.orig`）：

| # | 文件 | 修改 | 原因 |
|---|---|---|---|
| 1 | `Makefile` | `HOSTCC=gcc-9` | gcc-15 的 `-fno-common` 与 dtc 冲突 |
| 2 | `Makefile` | `CC=$(CROSS_COMPILE)gcc` | 华为硬编码 clang 路径不存在 |
| 3 | `Makefile` | 注释 5 处 `-Werror=*` | 厂商私有驱动大量警告 |
| 4 | `block/blk.h` | `elevator_exit` → `__elevator_exit` | 递归内联 |
| 5 | `fs/f2fs/sdp.h` | `static const int` → `#define` | 变长数组 |
| 6 | `drivers/scsi/ufs/ufshcd.h` | `inline` → `extern` 声明 | always_inline 无函数体 |
| 7 | `drivers/scsi/ufs/ufshcd.c` | 去掉 `inline` 定义 | 同上 |
| 8 | `.../hisi_fb_attrs.c` | `const uint32_t max_buf` → `#define` | 变长数组初始化 |
| 9 | `block/mas_blk_core.S`<br>`block/mas_blk_flush.S` | 剔除 `___kcrctab+*` 段 | MODVERSIONS 已关，CRC 桩导致链接失败 |
| 10 | `.config` | 关闭 `CONFIG_MODVERSIONS` | 同上 |

另需编译器包装器 `build/toolwrap/cc-wrap.sh`：过滤 clang 专有选项 + 强制去掉 `-Werror`。

**快速复现**：
```bash
cd build/Code_Opensource/kernel
export PATH=~/projects/mate20-root/toolchain/aarch64--glibc--stable-2020.02-2/bin:$PATH
make O=~/projects/mate20-root/build/kout-arm64 ARCH=arm64 CROSS_COMPILE=aarch64-linux- \
     CC=~/projects/mate20-root/build/wrapbin/aarch64-linux-gcc -j4
```

---

## 3. 提取到的关键参数（与编译器无关，可靠）

完整数据见 `build/layouts.json`、`build/symbols.json`。

### 3.1 `KIMAGE_TEXT_BASE = 0xffffff8008080000`

由 CONFIG 唯一决定：ARM64 39 位 VA + `PHYS_OFFSET=0x80000000` + 内核物理装载 `0x40080000`。
**与编译器无关。**

### 3.2 `struct rt_mutex_waiter` —— ⚠️ 华为魔改，最关键发现

本机 `CONFIG_HW_FUTEX_PI` + `CONFIG_HW_QOS_THREAD` + `CONFIG_HUAWEI_SCHED_VIP` **三个全开**，
在 `lock`(0x38) 与 `prio` 之间插入 **16 字节**私有字段：

```c
struct rt_mutex_waiter {          /* sizeof = 96 (0x60) */
    struct rb_node  tree_entry;   /* 0x00 */
    struct rb_node  pi_tree_entry;/* 0x18 */
    struct task_struct *task;     /* 0x30 */
    struct rt_mutex  *lock;       /* 0x38 */
    unsigned int    major_prio;   /* 0x40 */  ← 华为
    int             major_only;   /* 0x44 */  ← 华为
    int             qos;          /* 0x48 */  ← 华为
    unsigned int    vip_prio;     /* 0x4c */  ← 华为
    int             prio;         /* 0x50 */  ← 上游是 0x40
    u64             deadline;     /* 0x58 */  ← 上游是 0x48
};
```

**HLK 端口写死 `prio=0x40`（它那个固件没开这三个开关）。照抄会写偏 16 字节 → 内存破坏 → 秒崩。**

### 3.3 `struct cred`（`sizeof = 168`，`cred_jar` 对齐后 192）

| 字段 | 偏移 |
|---|---|
| `usage` | 0x00 |
| `uid` / `gid` / `suid` / `sgid` | 0x04 / 0x08 / 0x0c / 0x10 |
| `euid` / `egid` | **0x14 / 0x18** |
| `fsuid` / `fsgid` | 0x1c / 0x20 |
| `securebits` | 0x24 |
| `cap_inheritable` | 0x28 |
| **`cap_effective`** | **0x38** |
| `cap_bset` / `cap_ambient` | 0x40 / 0x48 |
| `security` | 0x78 |
| `user` / `user_ns` / `group_info` | 0x80 / 0x88 / 0x90 |

### 3.4 `struct task_struct`（`sizeof = 4032`）

| 字段 | 偏移 |
|---|---|
| `stack` | 0x20 |
| `usage` / `flags` | 0x28 / 0x2c |
| `prio` / `static_prio` / `normal_prio` / `rt_priority` | 0x140 / 0x144 / 0x148 / 0x14c |
| `sched_class` | 0x150 |
| `sched_task_group` | 0x470 |
| `tasks` | **0x5f0** |
| `atomic_flags` | 0x6b8 |
| **`pid`** / `tgid` | **0x6f0** / 0x6f4 |
| `real_parent` | 0x700 |
| **`real_cred` / `cred`** | **0x8a0 / 0x8a8** |
| `comm[16]` | 0x8b0 |
| `signal` | 0x8e0 |
| `seccomp` | 0x950 |
| `pi_lock` | 0x974 |
| `pi_waiters` / `pi_top_task` / `pi_blocked_on` | 0x980 / 0x990 / 0x998 |

### 3.5 `struct file_operations`（`sizeof = 240`）

| 字段 | 偏移 | | 字段 | 偏移 |
|---|---|---|---|---|
| `owner` | 0x00 | | `open` | **0x60** |
| `llseek` | 0x08 | | `flush` | 0x68 |
| `read` / `write` | 0x10 / 0x18 | | `release` | **0x70** |
| `read_iter` / `write_iter` | 0x20 / 0x28 | | `splice_read` | **0xb8** |
| `unlocked_ioctl` / `compat_ioctl` | 0x48 / 0x50 | | `show_fdinfo` | 0xd0 |
| `mmap` | 0x58 | | | |

### 3.6 关键符号（完整列表见 `build/symbols.json`）

| 符号 | 绝对地址 | 相对基址偏移 |
|---|---|---|
| `init_task` | `0xffffff800a3f32c0` | 0x23732c0 |
| `init_cred` | `0xffffff800a4030c0` | 0x23830c0 |
| `init_user_ns` | `0xffffff800a401a00` | 0x2381a00 |
| `policydb` | `0xffffff800a94d5c8` | 0x28cd5c8 |
| `selinux_enabled` | `0xffffff80095c13a8` | 0x15413a8 |
| `empty_zero_page` | `0xffffff800a804000` | 0x2784000 |
| `root_task_group` | `0xffffff800a808ac0` | 0x2788ac0 |
| `ashmem_fops` | `0xffffff80096fdef0` | 0x167def0 |
| `ashmem_misc` | `0xffffff800a6e3bd0` | 0x2663bd0 |
| `configfs_read_file` | `0xffffff80082fa0f0` | 0x2790f0 |
| `configfs_write_bin_file` | `0xffffff80082fa4a0` | 0x27a4a0 |
| `noop_llseek` | `0xffffff80082635b0` | 0x1e35b0 |
| `anon_pipe_buf_ops` | `0xffffff80095e6668` | 0x1566668 |
| `kmalloc_caches` | `0xffffff80095c01f0` | 0x15401f0 |
| `security_hook_heads` | `0xffffff80095c06a8` | 0x15406a8 |
| `fair_sched_class` | `0xffffff80095cdba8` | 0x154cba8 |
| `rt_sched_class` | `0xffffff80095cdca0` | 0x154cca0 |
| `g_hw_futex_pi_enabled` | `0xffffff800a92d2c0` | 0x28ad2c0 |

### 3.7 slab 参数（源码公式推算）

`nr_cpu_ids = 8` → `fls(8)=4` → `min_objects = 4*(4+1) = 20`；`slub_max_order = 3`

| cache | 对象大小 | order | objs/slab | cpu_partial |
|---|---|---|---|---|
| `cred_jar` | 192（`SLAB_HWCACHE_ALIGN` 对齐 64） | 0 | **21** | **30** |
| `sigqueue` | 160 | 0 | **25** | **30** |
| `pipe_buffer` | 40 | — | — | — |
| `PIPE_DEF_BUFFERS` | — | — | **16** | → `pipe->bufs` = 640B（kmalloc-1k） |

---

## 4. HKIP 绕过 —— 已在汇编层面验证

**HKIP 确实存在**（不是猜测）：

```
strings vmlinux | grep -i "root escalation"
→ "UID root escalation!"
→ "GID root escalation!"

nm vmlinux | grep hkip
→ hkip_check_uid_root   T
→ hkip_check_xid_root   T
→ hkip_compute_uid_root t
→ hkip_uid_root_bits    （位图）
```

**`hkip_check_uid_root` 反汇编**（`0xffffff8008ce5e20`）：

```asm
hkip_check_uid_root:
    stp   x29, x30, [sp, #-16]!
    mrs   x0, sp_el0
    ldr   w0, [x0, #1776]        ← task->pid，1776 = 0x6f0
    cbnz  w0, .Lcheck            ← pid != 0 才继续
    ldp   x29, x30, [sp], #16
    ret                          ← pid == 0 直接放行！
.Lcheck:
    ...
```

**`#1776 = 0x6f0` 与 `task_struct.pid` 完全一致。**

⇒ **`pid=0` 绕过成立，且是必需的**（`hkip_check_uid_root` 确实编译进去了）。

`hw_pi.h` 的检查点还有 `hkip_check_xid_root`（对 uid/gid 变更），同样对 `pid==0` 放行。

---

## 5. `g_hw_futex_pi_enabled` —— 推导结论：恒为 1

这个值决定 `rt_mutex` 比较逻辑走华为分支还是上游分支。

**推导链**：
1. 全树只有 `kernel/futex.c:4216` 一处写它：`g_hw_futex_pi_enabled = (futex_cmpxchg_enabled ? SUPPORT_FUTEX_PI : 0);` —— **只置 0x1，永不置 `USER_SPACE_ENABLE`(0x2)**
2. `is_hw_futex_pi_enabled()` 要求 `== 0x3` → **恒为 false**
3. 设备 `/vendor/etc/init`、`/system/etc/init`、`/odm/etc/init`、`init.kirin980.rc` 全部 grep 无 `hw_futex_pi` 写入（已实测）
4. arm64 无 `CONFIG_HAVE_FUTEX_CMPXCHG`（只有 um/s390/m68k/arc/sh/xtensa 有）
5. 所以走 `futex_detect_cmpxchg()` 的运行时探测：`access_ok(NULL)` 成立 → `ldxr` fault → `-EFAULT` → `futex_cmpxchg_enabled = 1`

**结论：`g_hw_futex_pi_enabled == 1`。**

连锁推论：

| 影响 | 结果 |
|---|---|
| `hw_rt_mutex_waiter_less/equal/more()` | 恒返回 -1 → 回退上游 `prio` 比较 |
| chainwalk | **`RT_MUTEX_FULL_CHAINWALK`**（完整死锁检测，**对利用有利**） |
| 结构体布局 | **仍是华为的**（编译期 `CONFIG_HW_FUTEX_PI=y`）→ `prio` 仍在 **0x50** |

> ⚠️ 两件事不矛盾：**布局**由编译期 CONFIG 定，**比较逻辑**由运行期变量定。

**`-EDEADLK` 不会 panic**：`CONFIG_DEBUG_RT_MUTEXES` 未开 → `rtmutex.h` 非 debug 版 →
`rt_mutex_handle_deadlock()` 里 `if (res != -EDEADLOCK || detect_deadlock) return;`，
futex 路径 `detect_deadlock=true`，那个 `WARN(1, "rtmutex deadlock detected")` **永不执行**。

---

## 6. 栈帧几何 —— ⚠️ 本机已测，但**不可移植**

### 6.1 本机（gcc 8.4 + `CONFIG_LTO_NONE`）实测

| 调用链 | 帧 | 数据落点深度 |
|---|---|---|
| `SyS_futex`(0x80) → `do_futex`(0x120) → `futex_wait_requeue_pi`(0x1c0)，waiter 在 `sp+0x90` | 合计 0x360 | **`E-0x2d0`** |
| `SyS_setsockopt`(0x50) → `sock_common`(0x10) → `udp`(0x10) → `ip`(0x30) → `do_ip`(0x180)，copy 到 `sp+0x60` | 合计 0x220 | **`E-0x1c0`** |
| `SyS_poll`(0x50) → `do_sys_poll`(0x420)，栈数组在 `sp+0xa8` | 合计 0x470 | **`E-0x3c8`** |
| `SyS_pselect6`(0xa0) → `core_sys_select`(0x1a0)，fd_set 在 `sp+0x98` | 合计 0x240 | **`E-0x1a8`** |
| `SyS_recvfrom`(0x140) → `sock_recvmsg`(0x30) → `___sys_recvmsg`(0x180)，copy 到 `sp+0x80` | 合计 0x2f0 | **`E-0x270`** |

**MCAST 载体在本机不成立**：拷贝区 `E-0x1c0` 比 `rt_waiter` `E-0x2d0` **浅 0x110 字节**，够不到。

### 6.2 与真机的差异（决定性证据）

| | 栈深度 | 编译器 |
|---|---|---|
| 本机构建 | `E-0x2d0` | gcc 8.4，`CONFIG_LTO_NONE` |
| **HLK 真机**（同 4.14.116 海思） | **`E-0x1d0`** | clang 9，`CONFIG_LTO_CLANG=y` |
| **差值** | **0x100（256 字节）** | 内联差异 |

**HLK 的 `MCAST_WAITER_OFF=0x78` 建立在深度差 0x78 的前提上；本机这个差值是 -0x110。**
⇒ 直接照抄必然失败。

### 6.3 唯一正确做法：真机黑盒自校准

HLK 的 `geomfill` 手法：
```
整段拷贝区填已知值 prio=120
  → 若 walk 早退存活  ⇒ 盖章点命中了 waiter->prio
  → 若 walk 崩溃      ⇒ 没命中
二分调整填充边界，反推出真实偏移
```
**这是黑盒测量，不需要任何内核映像。** 跑几次、崩几次，就把 `E-0x???` 测出来了。

---

## 7. 为什么“逐字节相同的内核”不可能

这是本报告最重要的一节，**任何声称能做到的说法都是错的**。

| # | 障碍 | 证据 |
|---|---|---|
| 1 | **构建路径硬编码进产物** | 我的 vmlinux 里有 `/mnt/disk/jenkins/ci/workspace/chipset_pipeline_release/...` —— 华为 Jenkins 的绝对路径，写进 DWARF 和 `.file` 指令 |
| 2 | **签名私钥不存在** | `CONFIG_MODULE_SIG_KEY="huawei_signing_key.pem"`、`CONFIG_MODULE_SIG_FORCE=y`。GPL 只要求开源码，不要求公开私钥 |
| 3 | **版本串/构建时间编译期烧入** | 我的：`#3 SMP PREEMPT Tue Dec 8 22:20:32 CST 2026 (gcc 8.4.0)`；真机：`build 2024-01-24 (clang 9.0.3)` |
| 4 | **GPL 包不保证逐 commit 对应固件** | `HMA-AL00-TL00_...` 覆盖两个机型，通常是维护分支快照 |

**任何一条单独就足以否定。叠加起来，概率为零。**

### 但逐字节相同**不是 exploit 需要的**

| exploit 真正依赖 | 是否与编译器相关 | 可靠性 |
|---|---|---|
| 结构体偏移 | ❌ 仅由 CONFIG 决定 | ✅ **已逐项验证** |
| `KIMAGE_TEXT_BASE` | ❌ 仅由 CONFIG 决定 | ✅ 可靠 |
| 符号偏移 | ⚠️ 布局顺序大体稳定 | ⚠️ 需真机 slide |
| HKIP 逻辑 | ❌ 源码逻辑 | ✅ 汇编已验 |
| slab 参数 | ❌ 源码公式 | ✅ 可靠 |
| **栈帧几何** | ✅ **编译器决定** | ❌ **必须真机实测** |

### 结构体偏移的验证方法（可复现）

把 `task_struct` / `cred` / `rt_mutex_waiter` 三个结构体定义里出现的**全部 CONFIG** 抽出来，
和设备 `/proc/config.gz` 逐项比对：

```
三个结构体内引用的 CONFIG 总数: 82
设备 vs 本机构建失配数:        0
```

⇒ **这些偏移是可靠的。**

---

## 8. 清理记录

### 已删除（临时/可重建）

| 项 | 大小 |
|---|---|
| `/tmp/vmlinux.dis`（全量反汇编） | 252 MB |
| `/tmp/cg.json`、`funcs.txt`、`*.py` | 11 MB |
| `/tmp/block_S_backup`、`/tmp/block_backup_*` | 40 MB |
| `~/clang-r353983c`（下载失败未使用） | 203 MB |
| `~/qemu-arm64/*.deb`、`bb.tmp` | 12 MB |
| `build/offtest`（偏移验证小程序） | 84 KB |

### 已保留（**绝不删**）

| 项 | 大小 | 说明 |
|---|---|---|
| `build/kout-arm64/vmlinux` | 546 MB | **核心产物** |
| `build/kout-arm64/`（含 5816 个 `.o`） | 5.2 GB | 增量编译依赖 |
| `build/Code_Opensource/kernel/` | 1.2 GB | 已打补丁的源码 |
| `build/System.map` | 6.6 MB | 符号表 |
| `build/backup/` | 196 KB + 19 MB | 配置与 `.S` 原始版备份 |
| `toolchain/` | 330 MB | 交叉工具链 |
| `refs/` | 168 MB | 参考实现 |
| `notes/`、`candidates/`、`recon/` | 332 KB | 全部文档与侦察数据 |
| `build/*.json` | 24 KB | **结构化参数（新增）** |

---

## 9. 当前状态与后续

### 已完成 ✅

- 环境侦察
- 漏洞选型与源码确认（**CVE 确切位置 `rtmutex.c:1847`，第 43 轮**）
- 内核编译（546 MB vmlinux + 164886 行符号表）
- 全部结构体偏移提取（82 项 CONFIG 零失配验证）
- 符号表提取（45 个关键符号）
- HKIP 绕过汇编验证
- `g_hw_futex_pi_enabled` 推导
- 栈帧几何测量（本机）
- QEMU 测试环境搭建（initramfs + 静态 aarch64 init + 启动脚本）
- 写原语证实（第 21 轮）+ **写链语义修正为自引用写（第 36 轮）**
- **内核栈地址泄漏（第 41 轮）**：SIGSEGV + `print-fatal-signals=1`，
  内核打印 `task:`/`task.stack:` 真实地址，uid 2000 有效
- **栈方案 `A = stack + 0x3870` 可行（第 44–45 轮）**：walk 走到断言，
  载体数据被读到（**推翻第 43 轮"结构性矛盾"**）
- **pthread 栈跨进程复用测量（第 45 轮）**：6/11，候选集仅约 23 个对象
- **`/dev/hisi_perf_ctrl` 无权限检查接口的实测（第 47–48 轮）**：
  节点 0644、uid 2000 可 O_RDONLY、读类回读真实数据，但非任意内存读
- 文档与结构化数据

### 未完成 ⏳

**本环境内（核心卡点）**

1. **"泄漏地址 × 实际栈"错配** —— 栈地址方案每一环已验证，只差让泄漏到的地址
   等于被 walk 线程的 `stack + 0x3870`。纯分配顺序问题（第 46 轮）。
   候选策略：同进程内不杀进程打印自己栈（`bad_el0_sync`，触发难）；
   或用 1-bit 探测在 8–11 个候选里搜索（每次失败要 panic）。

**真机才能定**

2. **真机栈几何自校准** —— 唯一能保证正确的路径
3. 真机时序标定（TCG 时钟 ≠ 真机）
4. `print-fatal-signals` / `exception-trace` 的真机默认值（栈地址泄漏的前提）
5. `/dev/hisi_perf_ctrl` 真机节点模式与是否存在
6. 端到端 `uid=0` 执行与调试

### 环境已就绪

```bash
TIMEOUT=250 bash scripts/boot-offline.sh [exploit-binary]   # 启动到用户态
python3 scripts/verify-offsets.py                            # 重编后偏移回归（110 项）
```

⚠️ `scripts/run-qemu.sh` 是**旧的、不工作的**入口（`-cpu max` 会让内核在
`has_ssbd_mitigation()` 撞无保护 `hvc` 而 panic，缺 `hhee_enable=false`，
且厂商标表汇编会让任何 `request_queue` 创建 oops）。用 `scripts/boot-offline.sh`。
详见 `notes/OFFLINE-STATUS.md` 与 `work/PATCHES.md`。

注意：该内核**无 `CONFIG_VIRTIO`、无 `CONFIG_DEVTMPFS`**，所以 QEMU 只能用 initramfs，
且 `/dev` 必须是 cpio 里的静态设备节点。PID 1 是自编译的静态 aarch64 C 程序
（`scripts/qemu-init.c`），不用 busybox（可下载到的都是 32 位 ARM）。

---

## 10. 风险与回滚

| 风险 | 概率 | 应对 |
|---|---|---|
| kernel panic + 自动重启 | **高（预期内）** | 重启后重跑，通常 1~3 次成功 |
| bootloop | 低 | eRecovery / 强制重启 |
| 数据损坏 | 低 | **先备份** |
| `HKIP_ATKINFO` 留痕 | 确定 | 操作克制，不反复刷 |

**回滚：重启即可。** 不动 boot/vbmeta/system 任何分区。

`CONFIG_PANIC_ON_OOPS=y` + `CONFIG_PANIC_TIMEOUT=5`：真内存破坏 → 5 秒后自动重启。
但正常的 `-EDEADLK` 回滚**不会**触发 panic（见 §5）。

---

## 附录：文件索引

| 文件 | 内容 |
|---|---|
| `notes/REPORT.md` | **本文件**，成果总报告 |
| `notes/GHOSTLOCK-PARAM-TABLE.md` | 参考实现参数逐项对照（606 行） |
| `notes/GHOSTLOCK-PLAN.md` | 原定计划 |
| `notes/OFFSETS-ARM64.md` | 早期手算偏移（部分已被实测取代） |
| `notes/CVE-2025-38352-*.md` | 已放弃的漏洞（存档） |
| `notes/CHRONOMALY-PORT-TABLE.md` | chronomaly 参数表（不同漏洞，存档） |
| `candidates/SHORTLIST.md` | 漏洞筛选记录 |
| `recon/kernel_config.txt` | 设备完整配置（7069 行） |
| `build/layouts.json` | **结构化结构体布局** |
| `build/symbols.json` | **结构化符号表** |
| `build/stack-geometry.json` | **结构化栈帧几何** |
| `build/System.map` | 完整符号表 |
| `scripts/` | QEMU 环境脚本 |