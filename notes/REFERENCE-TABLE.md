# GhostLock (CVE-2026-43499) 参考实现参数对照表

> 目标机：HMA-AL00 / Kirin 980 / HarmonyOS 4.0.0 / Linux 4.14.116
> 本文只做**参数对照**，不下结论、不写 exploit。

---

## 0. 参考实现的谱系（先分清谁是谁）

| 代号 | 仓库 | 漏洞 | 内核 | 对本机的价值 |
|---|---|---|---|---|
| **IonStack** | `NebuSec/CyberMeowfia` → `IonStack/CVE-2026-43499` | **CVE-2026-43499** | 6.1+（Pixel 9/10 系） | 原始实现，链设计参考 |
| **GH-4.14-arm64** | `R0rt1z2/GhostLock` 分支 `4.14-arm64` | CVE-2026-43499 | 4.14（Fire 7 第12代） | **同代内核，最接近** |
| **HLK** | `xiaobright/ghostlock-hlk-al00` | CVE-2026-43499 | 4.14.116 | **同内核版本 + 同厂商**，最有价值 |
| **OP7P** | `Octobersama/OnePlus7P_4.14_Jailbreak` | CVE-2026-43499 | 4.14.180/190 | 4.14 符号表结构参考 |
| ~~chronomaly~~ | `farazsth98/chronomaly` | **CVE-2025-38352**（不同漏洞） | 5.10.157 | ⚠️ **不是 GhostLock**，只能当方法论参考 |
| **aresin** | `NothingFumo/ghostlock-aresin` <https://github.com/NothingFumo/ghostlock-aresin> | CVE-2026-43499 | **4.14.186**（Redmi K40 Gaming / POCO F3 GT，Dimensity 1200） | **4.14 上用 KernelSnitch 泄漏 KASLR 的成功先例**；待逐文件对比其 `kernelsnitch/` |

**重要更正**：`refs/chronomaly` 是 CVE-2025-38352（POSIX CPU timer UAF），和 GhostLock 不是同一个漏洞。
它的 `SIGQUEUE_*` / `CRED_JAR_*` 参数**不能**直接用于 GhostLock。本文把它单列，避免混淆。

---

### 0.1 `ghostlock-aresin` 待查清单（用户 2026-12-13 提供，尚未取到源码）

已知信息（来自用户转述，未在本仓库验证）：

- 该项目把 **"Kernel address leak (KernelSnitch)"** 列为**已完成阶段**，
  输出指标为 `bf_tol_hits=1, best_hits=4`；
- 另一份 POCO F3 GT 适配记录了 `[+] slide = 0` 或 `slide = xxx` 的 slide 检测逻辑；
- 内核 **4.14.186**、ARM64，与本机 4.14.116 只差小版本。

要对比的点（对应本仓库 `exploit/tools/ksnitch.c`）：

1. **目标对象**：它是否只瞄准 `mm_struct`？`bf_tol_hits` / `best_hits` 这组指标
   看起来是"暴力搜索 + 哈希比对"的通用流程，可能覆盖了 mm 之外的其它分配；
2. **哈希计算输入**：`jhash2` 的输入长度/种子是否与我们的 `hash_futex()` 一致；
3. **命中判定**：多少条约束、什么阈值算命中（我们的实现要求 13 条全中/或 4 条以上）；
4. **时序校准**：采样次数、`cpu_partial`/`pile` 规模、阈值（我们的实现因
   Kirin 980 底噪 ~1µs 改成了"相对下降 ≥4 倍"）；
5. **是否有独立的 slide 泄漏路径**（而不只是 `mm`）。

> 注意：本节内容未经本仓库实测，仅作线索记录；报告给用户的结论必须以
> `work/logs/` 下的实际日志为准。

### 0.2 可行性判定：三条地址来源逐条核（2026-12-13）

#### (1) `ghostlock-aresin`（4.14.186，Dimensity 1200）——**不提供 slide，不可照搬**

落地代码与自述（本地 `refs/ghostlock-aresin/`）：

- `PROGRESS.md:43`：**"root 下 exploit 直接从 kallsyms 解析 `_stext` 得 `kaslr_base`
  （slide 侧信道不再必需）"**；
- `PROGRESS.md:48`：**"slide 侧信道锚点（0x1c5c658 swapper 串）保留但未在真机验证"**；
- 全仓库 `grep bf_tol_hits\|best_hits` **零命中**（用户提到的指标不在该仓库里）；
- `src/fops.c:224 leak_kernel_base()` 的注释明确写："convert the slid runtime VA to
  its direct-map alias using the **already-known kaslr_base**" —— 先有 base，才谈别名。

⇒ 它的 slide 来自**开发机的 root + `/proc/kallsyms`**；它的轨道是"已知 slide 之后怎么用"，
不是"怎么得到 slide"。**判定：对本机不可行**（我们是 uid 2000、kallsyms 不可读）。

#### (2) `gh/GhostLock-Huawei-HWWLZ` 的物理映射别名——**公式清楚，但前提与本机实测冲突**

公式（`src/util.c:279`）：`alias(x) = PAGE_OFFSET | (KERNEL_PHYS_LOAD - PHYS_OFFSET
+ (x - KIMAGE_TEXT_BASE))`，用别名读静态数据符号（如 `ashmem_misc.fops`）→ 读
`fops->open` 函数指针 → `base = open_ptr - (ASHMEM_OPEN - KIMAGE_TEXT_BASE)`。

本机三个常量（已逐条核实）：

| 常量 | 值 | 来源 |
|---|---|---|
| `PAGE_OFFSET` | `0xffffffc000000000` | `arch/arm64/include/asm/memory.h:69`，`VA_BITS=39` |
| `PHYS_OFFSET` | `0` | 设备 `/proc/zoneinfo` 的 `zone DMA start_pfn: 0`，且 `managed 1436852 × 4 KiB` 恰等于 `MemTotal` |
| `KERNEL_PHYS_LOAD` | `0x80000` | `arch/arm64/Makefile:129 TEXT_OFFSET := 0x00080000` 与 boot.img 头 `kernel_addr=0x80000` 两处独立一致 |

**但一致性核对失败**：按 `__va(x) = x - PHYS_OFFSET + PAGE_OFFSET`，我们**自己泄漏并验证过**
的 `mm_struct` 地址换算出的物理地址是：

| 环境 | 泄漏的 mm | 换算物理地址 | 实际内存 | 结论 |
|---|---|---|---|---|
| QEMU（2 GB） | `0xffffffc5f77b8e00` | 23.9 GB | 2 GB | 不可能 |
| 设备（6 GB） | `0xffffffefd8e28380` | 191.4 GB | 6 GB | 不可能 |

`arch/arm64/mm/init.c:594–611` 里 `memstart_addr = round_down(memblock_start_of_DRAM(), …)`，
QEMU virt 的 DRAM 起于 `0x40000000` ⇒ `memstart_addr = 0x40000000`，那么线性映射里的对象
应落在 `[0xffffffc000000000, 0xffffffc080000000)`；实测 mm 远高于此。

⇒ **前提不成立**：要么 `mm` 不是线性映射里的对象（那我们此前对"泄漏到 mm"的解释要重审），
要么本机的线性映射基址并非 `PAGE_OFFSET`（`CONFIG_HKIP_PRMEM=y`、`CONFIG_HW_SYN_LINEAR_RETRY=y`
这两个华为补丁可能与上游布局不同）。

**判定（2026-12-13 由独立子代理 `mapper` 实验查清）：字面公式不成立，本机不可用。**

实测结论（QEMU guest 内 root，287 份日志 / 962 个泄漏指针统计）：

- 泄漏到的 `mm` **确实都在 direct map 里**，但 **direct map 的虚拟基址 D 每次启动随机**：
  arm64 4.14 的 KASLR 会把 `memstart_addr` 随机下移 1 GiB 的整数倍（`arch/arm64/mm/init.c`
  的 `memstart_addr -= ARM64_MEMSTART_ALIGN * …`；`SECTION_SIZE_BITS=30` ⇒ 对齐 1 GiB），
  实测 delta ∈ 0…253 GiB，620 次启动出现 234 个不同基址。
- 物理侧不随机：guest 的 System RAM 固定 `[0x40000000, 0xc0000000)`，`KERNEL_PHYS_LOAD = 0x40080000`。
- 于是正确形式是 `alias(x) = D + (0x40080000 − 0x40000000 + (x − _text))`，
  其中 `D = PAGE_OFFSET + (0x40000000 − memstart_addr)`。两次实测：
  - r1：D 使 `alias(_text) = 0xffffffe880080000`，字面公式给 `0xffffffc000080000`，差 162 GiB；
  - r2：`0xffffffebc0080000` vs `0xffffffc000080000`，差 175 GiB。
- 我方 `mm` 反推的"20+ GB 物理地址"矛盾即由此而来：`mm − PAGE_OFFSET` 里混入了 delta。

**关键缺点**：guest 用户态读不到 `memstart_addr`（无 `/proc/kcore`，`CONFIG_PROC_KCORE` 未开；
无 `/dev/mem`、`/dev/kmem`），QEMU 里靠 `/dev/kmsg` 的 `"memory :"` 行取 D，
而**本设备 `/dev/kmsg` 被拒**（dmesg_restrict + SELinux），且 254 个 delta 候选里猜错就写到
未映射地址 → 内核 panic。⇒ 这条路在本设备上没有可用的 D 来源，**不可行**。

#### (3) KernelSnitch 直接泄漏 slide——**本仓库未实现**

`exploit/tools/ksnitch.c` 只在候选线性映射基址上做桶碰撞判定，输出的是 `mm` 地址；
没有任何读取 text/base 的哈希比对逻辑。用户给出的"4.14 上有成功先例"在本仓库可查到的
证据里**找不到支撑**（见 (1)）。**判定：未实现、无本机证据。**

#### 结论与决定性实验

| 路线 | 判定 | 决定它的实验 |
|---|---|---|
| aresin 路线（root kallsyms） | ❌ 不可行 | 不需要实验：本机 kallsyms 被拒 |
| 物理映射别名 + boot_id 读 | ⚠️ 前提冲突，待定 | QEMU 里以 root 读 `/proc/kcore`，确认 `mm` 落在哪个映射区、线性映射基址到底是多少 |
| KernelSnitch 泄漏 slide | ❌ 未实现 | 需要先有可用的实现与 4.14 实证（本仓库没有） |
| perf / tracefs / iomem / zone 局部 | ❌ 已被权限拒绝 | `work/dev/perf_probe.c` 实测 |

## 1. 结构体偏移（最容易踩雷的部分）

### 1.1 `struct rt_mutex_waiter` — ⚠️ 华为魔改，与所有上游参考实现不同

本机 config 实测：
```
CONFIG_HW_FUTEX_PI=y
CONFIG_HW_QOS_THREAD=y
CONFIG_HUAWEI_SCHED_VIP=y
# CONFIG_DEBUG_RT_MUTEXES is not set
# CONFIG_DEBUG_LOCK_ALLOC is not set
# CONFIG_DEBUG_SPINLOCK is not set
```

华为在 `include/chipset_common/linux/hw_pi.h` + `kernel/locking/rtmutex_common.h` 里，
在 `lock` 和 `prio` 之间插入了 **4 个字段**：

```c
struct rt_mutex_waiter {
    struct rb_node   tree_entry;      /* 0x00 */
    struct rb_node   pi_tree_entry;   /* 0x18 */
    struct task_struct *task;         /* 0x30 */
    struct rt_mutex   *lock;          /* 0x38 */
#ifdef CONFIG_HW_FUTEX_PI
    unsigned int major_prio;          /* 0x40  ← 新增 */
    int          major_only;          /* 0x44  ← 新增 */
# ifdef CONFIG_HW_QOS_THREAD
    int          qos;                 /* 0x48  ← 新增 */
# endif
# ifdef CONFIG_HUAWEI_SCHED_VIP
    unsigned int vip_prio;            /* 0x4c  ← 新增 */
# endif
#endif
    int  prio;                        /* 0x50  ← 上游是 0x40 */
    u64  deadline;                    /* 0x58  ← 上游是 0x48 */
};
```

| 字段 | 上游 4.14 | **HMA-AL00** | GH-4.14 | HLK | OP7P | IonStack(6.x) |
|---|---|---|---|---|---|---|
| `tree_entry` | 0x00 | **0x00** | 0x00 | 0x00 | 0x00 | 0x00 |
| `pi_tree_entry` | 0x18 | **0x18** | 0x18 | 0x18 | 0x18 | 0x18/0x28 |
| `task` | 0x30 | **0x30** | 0x30 | 0x30 | 0x30 | 0x30/0x50 |
| `lock` | 0x38 | **0x38** | 0x38 | 0x38 | 0x38 | 0x38/0x58 |
| `major_prio` | — | **0x40** | — | — | — | — |
| `major_only` | — | **0x44** | — | — | — | — |
| `qos` | — | **0x48** | — | — | — | — |
| `vip_prio` | — | **0x4c** | — | — | — | — |
| **`prio`** | 0x40 | **0x50** | 0x40 | **0x40** | 0x40 | 0x44 |
| **`deadline`** | 0x48 | **0x58** | 0x48 | 0x48 | 0x48 | 0x48 |
| `sizeof` | 80 | **96** | 80 | 80 | 80 | 88 |

**这张表最重要的一行是 `prio`。**

HLK 端口是 Honor 9X（HarmonyOS 2.0），它的 config 里 `CONFIG_HUAWEI_SCHED_VIP` 大概率没开，
所以 `prio` 仍在 0x40，代码里也写死了 `*(u32*)(w + 0x40) = prio`。

**本机（HarmonyOS 4.0）三个 VIP/QOS 开关全开 → `prio` 在 0x50。**
直接搬 HLK 的盖章偏移会把 139 写进 `major_prio`，而真正的 `prio` 保持栈上垃圾值。
后果：`rt_mutex_waiter_less()` 用垃圾 prio 比较 → rb 树走错分支 → `rb_erase_cached` 的写落在错误地址。

> ⚠️ **这是移植的第一号阻塞点。必须先在本机 vmlinux 上用 pahole 确认 0x50 再动手。**

### 1.2 `struct rt_mutex`

```c
struct rt_mutex {
    raw_spinlock_t      wait_lock;   /* arm64: 4 字节 (u16 owner + u16 next) */
    struct rb_root_cached waiters;   /* 8 + 8 = 0x10 */
    struct task_struct *owner;       /* 0x18 */
};
```
`sizeof = 32 (0x20)`，`waiters @ 0x08`，`owner @ 0x18`。**上游与华为一致，无差异。**

### 1.3 `struct cred`

本机 config：`# CONFIG_HKIP_PROTECT_CRED is not set`、`# CONFIG_DEBUG_CREDENTIALS is not set`、
`CONFIG_KEYS=y`、`CONFIG_SECURITY=y`。

```c
struct cred {              /* sizeof = 168 (0xa8)，cred_jar 对齐后 192 (0xc0) */
    atomic_t usage;        /* 0x00 */
    kuid_t   uid;          /* 0x04 */   kgid_t gid;    /* 0x08 */
    kuid_t   suid;         /* 0x0c */   kgid_t sgid;   /* 0x10 */
    kuid_t   euid;         /* 0x14 */   kgid_t egid;   /* 0x18 */
    kuid_t   fsuid;        /* 0x1c */   kgid_t fsgid;  /* 0x20 */
    unsigned securebits;   /* 0x24 */
    kernel_cap_t cap_inheritable; /* 0x28 */
    kernel_cap_t cap_permitted;   /* 0x30 */
    kernel_cap_t cap_effective;   /* 0x38 */
    kernel_cap_t cap_bset;        /* 0x40 */
    kernel_cap_t cap_ambient;     /* 0x48 */
    /* KEYS: jit_keyring + 4 个 keyring 指针 */
    void *security;        /* 0x78 */
    void *user;            /* 0x80 */
    void *user_ns;         /* 0x88 */
    void *group_info;      /* 0x90 */
    struct rcu_head rcu;   /* 0x98 */
};
```

| 字段 | 上游 4.14 | **HMA-AL00** | GH-4.14 | HLK | OP7P | IonStack |
|---|---|---|---|---|---|---|
| `uid` | 4 | **4** | 4 | 0 | 4 | 4 |
| `euid` | 20 | **20** | 20 | 0 | 20 | 20 |
| `egid` | 24 | **24** | 24 | 0 | 24 | 24 |
| `fsgid` | 32 | **32** | 32 | 0 | 32 | 32 |
| `securebits` | 36 | **36** | — | 0 | 36 | 36 |
| `cap_inheritable` | 40 | **0x28 (40)** | — | 0 | 40 | 40 |
| `cap_effective` | 56 | **0x38 (56)** | — | 0 | (未列) | (未列) |
| `security` | 120 | **0x78 (120)** | — | 0 | 120 | 120 |
| `user` | — | **0x80 (128)** | — | 0 | — | — |
| `user_ns` | — | **0x88 (136)** | — | 0 | — | — |
| `group_info` | — | **0x90 (144)** | — | 0 | — | — |
| `sizeof` | 168 | **168** | — | — | 168 | — |

> - HLK 全填 0 是因为它走 `cred = &init_cred` 整块替换，不需要逐字段偏移。
> - `kernel_cap_t` 在本机是 `__u32 cap[2]`（`_LINUX_CAPABILITY_U32S_3 = 2`，8 字节），
>   五个 cap 连续排在 `0x28..0x50`。
> - OP7P / IonStack 都只定义了 `CRED_CAPS_OFF = 40`，那是 **`cap_inheritable` 起点**；
>   它们不需要 `cap_effective` 单独偏移（走整块 `init_cred` 替换）。
> - **本机要写 full caps，必须打 `0x38`（`cap_effective`），不是 0x28。**
>   五个 cap 全写（`0x28..0x50`）最稳，等价于 `init_cred` 的 cap 状态。

### 1.4 `struct sigqueue`（仅 chronomaly 用，GhostLock 不用）

```c
struct sigqueue {
    struct list_head list;   /* 0x00 */
    int              flags;  /* 0x10 */
    kernel_siginfo_t info;   /* 0x18, 128 字节 */
    struct user_struct *user;/* 0x98 */
};                           /* sizeof = 160 (0xa0) */
```

| 项 | chronomaly (5.10) | **HMA-AL00 (4.14)** |
|---|---|---|
| `sizeof(struct sigqueue)` | 80 | **160** |
| `list.next` | 0 | **0** |
| `list.prev` | 8 | **8** |
| `flags` | 16 | **0x10 (16)** |
| `info.si_signo` | 24 | **0x18 (24)** |
| `user` | 72 | **0x98 (152)** |
| `objs_per_slab` (order-0, 4K) | 51 | **25** |

> 这就是为什么 chronomaly 的参数**一个都不能用**：对象大小差一倍，`user` 偏移差 80 字节。

---

## 2. Slab / 堆喷参数

本机 allocator config：
```
CONFIG_SLUB=y
CONFIG_SLAB_MERGE_DEFAULT=y      ← ⚠️ 与 chronomaly 要求的 =n 相反
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_SLUB_CPU_PARTIAL=y
CONFIG_MEMCG=y
```

`set_cpu_partial()`（`mm/slub.c:3771`）规则：

| object size | cpu_partial |
|---|---|
| ≥ 4096 | 2 |
| ≥ 1024 | 6 |
| ≥ 256 | 13 |
| **< 256** | **30** |

| 参数 | chronomaly(5.10) | GH-4.14 | HLK | **HMA-AL00 计算值** |
|---|---|---|---|---|
| `cred_jar` 对象大小 | 192 | — | — | **192**（168 → HWCACHE_ALIGN 到 64 的倍数） |
| `cred_jar` slab order | — | — | — | **0**（4K 页，21 objects） |
| `cred_jar` objs/slab | — | — | — | **21** |
| `cred_jar` cpu_partial | — | — | — | **30**（192 < 256） |
| `sigqueue` 对象大小 | 80 | — | — | **160** |
| `sigqueue` slab order | — | — | — | **0**（4K 页，25 objects） |
| `sigqueue` objs/slab | 51 | — | — | **25** |
| `sigqueue` cpu_partial | 30 | — | — | **30**（160 < 256） |
| `pipe_buffer` 大小 | 40 | 0x28 | 0x28 | **0x28 (40)** |
| `PIPE_DEF_BUFFERS` | 16 | 16/32 | 32 | **16** |
| `pipe->bufs` 大小 | 16×40=640 | — | 32×40=1280 | **640 → kmalloc-1k** |

**推导过程（可复现）**：`nr_cpu_ids = 8` → `fls(8)=4` → `min_objects = 4*(4+1) = 20`；
`slub_max_order = PAGE_ALLOC_COSTLY_ORDER = 3`；`slab_order()` 对 160/192 都满足
order=0 且 `rem(96/64) <= 4096/16=256`，故两者都是 **order-0**。
`set_cpu_partial()` 对 160 和 192 都落进 `< 256 → 30` 分支。

### 2.1 ⚠️ cache 合并：`SLAB_ACCOUNT` 的真正作用

本机 `CONFIG_SLAB_MERGE_DEFAULT=y`，但两个目标 cache 的处理**不同**：

```c
/* mm/slab_common.c:39-49 */
#define SLAB_NEVER_MERGE (SLAB_RED_ZONE | SLAB_POISON | SLAB_STORE_USER | \
                          SLAB_TRACE | SLAB_TYPESAFE_BY_RCU | SLAB_NOLEAKTRACE | \
                          SLAB_FAILSLAB | SLAB_KASAN)
#define SLAB_MERGE_SAME  (SLAB_RECLAIM_ACCOUNT | SLAB_CACHE_DMA | SLAB_ACCOUNT)
```

`SLAB_ACCOUNT` **不在** `SLAB_NEVER_MERGE` 里！`find_mergeable()` 里它的作用是：

```c
/* mm/slab_common.c:337-339 */
if ((flags & SLAB_MERGE_SAME) != (s->flags & SLAB_MERGE_SAME))
    continue;      /* ← 只与"同样带 SLAB_ACCOUNT"的 cache 合并 */
```

| cache | 创建方式 | `SLAB_ACCOUNT` | 会不会被合并 |
|---|---|---|---|
| `cred_jar` | `kmem_cache_create("cred_jar", 168, 0, SLAB_HWCACHE_ALIGN\|SLAB_PANIC\|SLAB_ACCOUNT, NULL)`（`kernel/cred.c:856`） | **有** | 只与其它 `SLAB_ACCOUNT` cache 合并。192 字节的 memcg cred cache 是它自己，**实际独立** |
| `sigqueue_cachep` | `KMEM_CACHE(sigqueue, SLAB_PANIC)` = `kmem_cache_create("sigqueue", 160, __alignof__(struct sigqueue), SLAB_PANIC, NULL)`（`kernel/signal.c:3878`） | **无** | 160 字节无 `SLAB_ACCOUNT` → **会**与其它 160 字节的普通 cache 合并 |

> **更正**：我上一版说"`SLAB_ACCOUNT` 阻止合并"是错的，它只是**限制合并对象**。
> 结论仍成立（`cred_jar` 实测独立），但理由不同 —— 是"带 ACCOUNT 的 cache 是独立的
> memcg root cache"而不是"永不合并"。
>
> 对 GhostLock 的影响：它不用 sigqueue，所以 `sigqueue_cachep` 被合并**不影响** GhostLock。
> 但若将来想改用 chronomaly 那套 cross-cache，160 字节的 sigqueue 会与 `kmalloc-192`?
> 不会 —— 160 落到 kmalloc-192 bucket 吗？见下。

### 2.2 `CONFIG_MEMCG=y` 的额外影响

本机 `CONFIG_MEMCG=y` + `CONFIG_MEMCG_SWAP=y`。`SLAB_ACCOUNT` 的 cache 会走
`memcg_kmem_get_cache()` → 每个 memcg 一份 `kmem_cache` 副本。
`init_cred` / 新建 cred 都在 root memcg 里，路径一致，**不额外增加难度**，
但 `cred_jar` 的 `objs/slab` 仍按 192 算（order-0, 21 个）。

---

## 3. 内核符号偏移（✅ 已从本机 vmlinux 实测填入）

**本机 `KIMAGE_TEXT_BASE = 0xffffff8008080000`**（`readelf -h` 的 Entry point，
由 CONFIG 唯一决定：ARM64 39 位 VA + `PHYS_OFFSET=0x80000000` + 物理装载 `0x40080000`）。

数据来源：`build/System.map`（164,886 行）→ `build/symbols.json`。
下表「偏移」列 = 绝对地址 − `KIMAGE_TEXT_BASE`。

| 符号 | 偏移 | 绝对地址（链接期） |
|---|---|---|
| `init_task` | 0x23732c0 | `0xffffff800a3f32c0` |
| `init_cred` | 0x23830c0 | `0xffffff800a4030c0` |
| `init_user_ns` | 0x2381a00 | `0xffffff800a401a00` |
| `policydb` | 0x28cd5c8 | `0xffffff800a94d5c8` |
| `selinux_enabled` | 0x15413a8 | `0xffffff80095c13a8` |
| `empty_zero_page` | 0x2784000 | `0xffffff800a804000` |
| `root_task_group` | 0x2788ac0 | `0xffffff800a808ac0` |
| `ashmem_fops` | 0x167def0 | `0xffffff80096fdef0` |
| `ashmem_misc` | 0x2663bd0 | `0xffffff800a6e3bd0` |
| `configfs_read_file` | 0x27a0f0 | `0xffffff80082fa0f0` |
| `configfs_write_file` | 0x27a7c0 | `0xffffff80082fa7c0` |
| `configfs_write_bin_file` | 0x27a4a0 | `0xffffff80082fa4a0` |
| `noop_llseek` | 0x1e35b0 | `0xffffff80082635b0` |
| `generic_file_splice_read` | 0x21eee0 | `0xffffff800829eee0` |
| `anon_pipe_buf_ops` | 0x1566668 | `0xffffff80095e6668` |
| `anon_pipe_buf_nomerge_ops` | 0x15666b8 | `0xffffff80095e66b8` |
| `kmalloc_caches` | 0x15401f0 | `0xffffff80095c01f0` |
| `security_hook_heads` | 0x15406a8 | `0xffffff80095c06a8` |
| `fair_sched_class` | 0x154dba8 | `0xffffff80095cdba8` |
| `rt_sched_class` | 0x154dca0 | `0xffffff80095cdca0` |
| `g_hw_futex_pi_enabled` | 0x28ad2c0 | `0xffffff800a92d2c0` |

> **`selinux_state` 在本机没有独立符号**。OP7P 用的 `selinux_state` 是 4.14.180/190 的
> 演进结果；本机 4.14.116 里只有一个全局 `selinux_enabled`（`0xffffff80095c13a8`）。
> 改 SELinux 状态的路径需按本机布局另找 —— 见 §6 的待办。

> **绝对地址含 KASLR slide，运行时需加 slide**；上表是链接期地址，不能直接用。

### 3.1 KASLR slide 获取方式对比

| 方案 | 用于 | 本机可行性 |
|---|---|---|
| `random_boot_id` + `sysctl_bootid` 双读差分 | GH-4.14 / OP7P | ✅ `CONFIG_RANDOMIZE_BASE=y`、`CONFIG_RANDOMIZE_MODULE_REGION_FULL=y` |
| `nfnetlink_log` loggers[0..1] | GH-4.14 / OP7P | ✅ **`CONFIG_NETFILTER_NETLINK_LOG=y` 已实测确认存在** |
| fake `sched_class` 指针回读（`rt_mutex_setprio` 写入 `p->sched_class`） | HLK | ✅ 纯本机机制，不依赖信息泄露配置 |
| `/proc/kallsyms` | 通用 | ❌ 已被 `kptr_restrict` 屏蔽（实测 denied） |

> **本机有两条独立路径可用**（boot_id 差分 + nfnetlink_log），
> 比 GH-4.14 / OP7P 任一个都宽裕。
> 建议主用 HLK 的 `sched_class` 回读（因为任意写原语本来就要做，属于顺带），
> 再用 boot_id / nfnetlink 做**交叉验证**（slide 必须 2MB 对齐，可自检）。

### 3.2 CPU 拓扑（影响绑核，已实测）

```
cpu0..3   capacity=317    A55 小核
cpu4..5   capacity=752    A76
cpu6..7   capacity=1024   A76（满血）
cpu4 max freq = 1920 MHz
```

Kirin 980 = 4×A76 + 4×A55，但同一 A76 簇内 freq/capacity 又被 DSU 分区成 752/1024 两档。

**绑核建议**（对应 HLK 的 cpu0/1/2/3 角色分配）：

| 角色 | HLK (8核 同构) | **HMA-AL00 建议** | 理由 |
|---|---|---|---|
| 跨 cache CPU A | cpu3 | **cpu6** | 大核、capacity 最高，竞态窗口最稳 |
| 跨 cache CPU B | cpu2 | **cpu7** | 与 A 同簇，cache 行为一致 |
| cred 喷射 CPU | cpu1 | **cpu0** | 小核，慢，避免干扰大核竞态 |
| 主控 / 父进程 | cpu0 | **cpu1** | 小核 |

> ⚠️ A76 与 A55 之间**不共享 L2**，跨簇抢 cache 会引入不可控延迟。
> 所有需要时序精确的操作（盖章、竞态）必须绑在 **cpu6/cpu7 同一簇**。

---

## 4. 触发参数（futex PI）

本机 futex config：`CONFIG_FUTEX=y`、`CONFIG_FUTEX_PI=y`、`CONFIG_HW_FUTEX_PI=y`、`CONFIG_RT_MUTEXES=y`。

### 4.1 `remove_waiter()` 的 bug 点（已在本机源码确认）

`kernel/locking/rtmutex.c:1100`：
```c
static void remove_waiter(struct rt_mutex *lock, struct rt_mutex_waiter *waiter)
{
    ...
    raw_spin_lock(&current->pi_lock);          /* ← 应该是 waiter->task->pi_lock */
    rt_mutex_dequeue(lock, waiter);
    current->pi_blocked_on = NULL;             /* ← 应该是 waiter->task->pi_blocked_on */
    raw_spin_unlock(&current->pi_lock);
```
**函数体与上游 4.14 完全一致，华为没有修这个 bug。** ✅ 漏洞存在。

### 4.2 触发链参数

| 参数 | GH-4.14 | HLK | OP7P | **HMA-AL00** |
|---|---|---|---|---|
| `FUTEX_WAIT_REQUEUE_PI` | ✅ | ✅ | ✅ | ✅ |
| `FUTEX_CMP_REQUEUE_PI` | ✅ | ✅ | ✅ | ✅ |
| `FUTEX_LOCK_PI` / `UNLOCK_PI` | ✅ | ✅ | ✅ | ✅ |
| `RT_MUTEX_FULL_CHAINWALK` 生效 | — | — | — | ⚠️ **受 `is_hw_futex_pi_enabled()` 影响** |

**华为的 `RT_MUTEX_FULL_CHAINWALK` 被条件化**（`kernel/locking/rtmutex.c:1795`）：
```c
ret = task_blocks_on_rt_mutex(lock, waiter, task,
    likely(is_hw_futex_pi_enabled()) ? RT_MUTEX_MIN_CHAINWALK
                                     : RT_MUTEX_FULL_CHAINWALK);
```

#### 4.2.1 `g_hw_futex_pi_enabled` 的运行期值 —— 已推导，结论确定

`is_hw_futex_pi_enabled()` 要求 `g_hw_futex_pi_enabled == 0x3`
（`SUPPORT_FUTEX_PI(0x1) | USER_SPACE_ENABLE(0x2)`，见 `hw_pi.h:39-46`）。

代码里**唯一**写这个变量的地方是 `kernel/futex.c:4216`：
```c
g_hw_futex_pi_enabled = (futex_cmpxchg_enabled ? SUPPORT_FUTEX_PI : 0);
```
即**只置 0x1，永远不置 0x2**。全树 grep 无第二处写入，
设备 `/vendor/etc/init`、`/system/etc/init`、`/odm/etc/init`、`/init.rc`
及 `init.kirin980.rc` 中也**没有任何** `hw_futex_pi` 的写入（已实测 grep，全部为空）。

再确认 `futex_cmpxchg_enabled`：
- arm64 的 `arch/arm64/Kconfig` **没有** `select HAVE_FUTEX_CMPXCHG`
  （只有 um/s390/m68k/arc/sh/xtensa 有），本机 config 里也没有该符号。
- 所以走 `futex_detect_cmpxchg()` 的 `#ifndef CONFIG_HAVE_FUTEX_CMPXCHG` 分支：
  ```c
  if (cmpxchg_futex_value_locked(&curval, NULL, 0, 0) == -EFAULT)
      futex_cmpxchg_enabled = 1;
  ```
- arm64 的 `futex_atomic_cmpxchg_inatomic()` 第一句是
  `if (!access_ok(VERIFY_WRITE, _uaddr, sizeof(u32))) return -EFAULT;`
  `access_ok` = `__range_ok(0, 4)`，`0 + 4 <= addr_limit + 1` → **成立**，
  所以 NULL 能过 `access_ok`；随后 ldxr 在 NULL 上 fault，经 `_ASM_EXTABLE` 转 fixup 返回 **-EFAULT**。
- ⇒ `futex_cmpxchg_enabled = 1` ⇒ `g_hw_futex_pi_enabled = 1`。

**结论：`g_hw_futex_pi_enabled == 1`，`is_hw_futex_pi_enabled()` 恒为 false。**

由此连锁推出三条**确定**结论：

| 影响 | 结果 |
|---|---|
| `hw_rt_mutex_waiter_less/equal/more()` | 恒返回 **-1** → 回退到上游 `prio` 比较逻辑 |
| `task_blocks_on_rt_mutex()` 的 chainwalk | 走 **`RT_MUTEX_FULL_CHAINWALK`**（完整死锁检测，**对利用有利**） |
| `rt_mutex_waiter` 的 4 个华为字段 | **仍然占位**（结构体布局是编译期的，与运行期开关无关）→ `prio` 仍在 **0x50** |

> ⚠️ **这两件事不矛盾，务必分清：**
> - **布局**由编译期 `CONFIG_HW_FUTEX_PI=y` 决定 → `prio` 在 **0x50**，`deadline` 在 **0x58**。
> - **比较逻辑**由运行期 `g_hw_futex_pi_enabled` 决定 → 走上游 `prio` 比较。
>
> 所以 HLK 的 `w + 0x40 = prio` 盖章**在本机是错的**（会写进 `major_prio`），
> 但本机的比较路径又确实只看 `prio` 字段。**必须把 0x40 改成 0x50。**

`task_to_waiter()` 同理：`CONFIG_HW_QOS_THREAD && CONFIG_HUAWEI_SCHED_VIP` 都开时，
`hw_pi.h:133` 处的宏会构造带 `.qos`/`.vip_prio` 的复合字面量，
而它**不是** `hw_rt_mutex_waiter_less()` 那种受运行期开关控制的路径——
`rt_mutex_waiter_equal()` 在 `#ifdef CONFIG_HW_FUTEX_PI` 分支里先调 `hw_rt_mutex_waiter_equal()`，
返回 -1 才落回 `prio` 比较。所以最终仍只看 `prio`。✅ 上述结论自洽。

#### 4.2.2 对利用的实际影响

- `FULL_CHAINWALK` 是**必要的**：GhostLock 依赖 `task_blocks_on_rt_mutex` 里的完整
  PI 链遍历来触发 `remove_waiter()` 的 `-EDEADLK` 回滚。
- 本机默认就走 `FULL_CHAINWALK`，**不需要任何 sysctl 操作**，这是好消息。
- 但因为是 `FULL_CHAINWALK`，链上任何一环 owner 变化都会让 walk 提前返回，
  所以 `owner` 线程的 nice 值、锁链深度这些参数比 HLK（若走 MIN）更敏感。

#### 4.2.3 `-EDEADLK` 不会触发 WARN / panic（已确认）

本机 `# CONFIG_DEBUG_RT_MUTEXES is not set` → `rtmutex.c` 走 `kernel/locking/rtmutex.h`
（非 debug 版本），其中：
```c
#define debug_rt_mutex_print_deadlock(w)  do { } while (0)
static inline bool debug_rt_mutex_detect_deadlock(struct rt_mutex_waiter *w,
                                                  enum rtmutex_chainwalk walk)
{
    return walk == RT_MUTEX_FULL_CHAINWALK;
}
```
唯一会 `WARN(1, "rtmutex deadlock detected")` 的地方是 `rt_mutex_handle_deadlock()`：
```c
if (res != -EDEADLOCK || detect_deadlock)
    return;                       /* ← futex 路径 detect_deadlock=true，直接返回 */
rt_mutex_print_deadlock(w);
```
因为 futex 的 `__rt_mutex_start_proxy_lock()` 恒传 `FULL_CHAINWALK`，
`detect_deadlock == true`，**这个 WARN 分支不会被执行**。

配合 `CONFIG_PANIC_ON_OOPS=y` / `PANIC_TIMEOUT=5`，结论是：
**正常的 `-EDEADLK` 回滚不会 panic。** 只有真正的内存破坏（rb 树走错）才会 oops → 5 秒后重启。

### 4.3 MCAST 盖章几何 —— ✅ 已实测，❌ 但本机不成立

**本机反汇编实测（gcc 8.4 + `CONFIG_LTO_NONE`）**：

| 调用链层 | 栈帧 |
|---|---|
| `SyS_setsockopt` | 0x50 |
| `sock_common_setsockopt` | 0x10 |
| `udp_setsockopt` | 0x10 |
| `ip_setsockopt` | 0x30 |
| `do_ip_setsockopt.isra.4` | 0x180 |
| `copy_from_user` 目标 | `sp + 0x60` |

```
copy_depth = 0x50 + 0x10 + 0x10 + 0x30 + 0x180 − 0x60 = 0x1c0   →  E-0x1c0
```

**futex 侧实测**：

| 调用链层 | 栈帧 |
|---|---|
| `SyS_futex` | 0x80 |
| `do_futex` | 0x120 |
| `futex_wait_requeue_pi.constprop.12` | 0x1c0 |
| `rt_waiter` 在 rpi 帧内偏移 | `sp + 0x90` |

```
rt_waiter_depth = 0x80 + 0x120 + 0x1c0 − 0x90 = 0x2d0   →  E-0x2d0
```

**⇒ 差值 = 0x1c0 − 0x2d0 = −0x110**

**MCAST 拷贝区比 `rt_waiter` 浅 0x110 字节，根本够不到。MCAST 载体在本机不成立。**

HLK 的公式 `waiter_off = 0x248 − 0x1d0 = 0x78` 在本机变成负数，说明这两个深度
**完全由编译器内联决定**，不可移植。

#### 4.3.1 已扫描的其他候选载体

用「从 293 个 `SyS_*` 入口做调用图 DFS，累加栈帧」的办法，对 78,089 个函数、
242 个可达 `copy_from_user` 点算绝对深度，找 `≥ E-0x2d0` 的：

| 载体 | 数据落点深度 | 是否够深 |
|---|---|---|
| `SyS_poll` → `do_sys_poll`（栈数组在 `sp+0xa8`） | **`E-0x3c8`** | ✅ 深 0xf8 |
| `SyS_prctl` → `prctl_set_auxv` | `E-0x2d8` | ✅ 勉强 |
| `SyS_recvfrom` → `___sys_recvmsg` | `E-0x270` | ❌ 差 0x60 |
| `SyS_pselect6` → `core_sys_select` | `E-0x1a8` | ❌ 太浅 |
| `SyS_setsockopt`（MCAST） | `E-0x1c0` | ❌ 太浅 |

**`do_sys_poll` 是本机唯一明显够深的通用载体**（`SyS_poll` 0x50 + `do_sys_poll` 0x420，
栈数组 `sp+0xa8`，最多容纳 30 个 `struct pollfd` = 240 字节可控数据）。

⚠️ 但注意：**这些数字同样受编译器影响**。真机上 `do_sys_poll` 的帧大小可能不同，
所以 §6.3 的黑盒自校准仍然是必需的。

**`setsockopt(MCAST_BLOCK_SOURCE)` 的权限问题（已确认无阻碍）**：
`do_ip_setsockopt` 里 `setsockopt_needs_rtnl()` 只控制是否持 RTNL 锁，
**不是权限检查**；`ip_mc_source()` 也不检查 `CAP_NET_ADMIN`。
实测 shell 有 `CapBnd=0xc0`、能创建 UDP socket → 这条路技术上通，只是深度不够。

---

## 5. 载体与目标对象

| 组件 | GH-4.14 | HLK | OP7P | **HMA-AL00 实测** |
|---|---|---|---|---|
| `/dev/ashmem` | ✅ | ✅ | ✅ | ✅ `crw-rw-rw- root root` |
| `/dev/ion` | — | ✅ | — | ⚠️ `crw-rw-r-- system system`，**shell 可 open**（实测 OK） |
| `/dev/binder` | — | — | — | ✅ `crw-rw-rw-` |
| `/sys/kernel/config` | ✅ | — | ✅ | ⚠️ `dr-xr-xr-x root root`，**空且不可写** |
| `AF_UNIX` DGRAM | ✅ | ✅ 3776B | ✅ | ✅ |
| `CONFIG_ION` | — | ✅ | — | ✅ |
| `CONFIG_ASHMEM` | ✅ | ✅ | ✅ | ✅ |
| `CONFIG_CONFIGFS_FS` | ✅ | — | ✅ | ✅ 已编译，但挂载点为空 |

**`/sys/kernel/config` 是空的** → configfs 的 `read_file`/`write_bin_file` 只能当**函数指针目标**
（fake fops 指向真实函数地址），不能真的去 open configfs 文件。这与 GH-4.14/OP7P 用法一致，OK。

`fake_fops` 偏移（本机 4.14.116 `struct file_operations`，**size = 240**）：

| 字段 | 偏移 | GH-4.14 | OP7P | **HMA-AL00（本机源码算）** |
|---|---|---|---|---|
| `owner` | 0x00 | ✅ | — | ✅ |
| `llseek` | 0x08 | ✅ | ✅ | ✅ |
| `read` | 0x10 | — | — | ✅ |
| `write` | 0x18 | — | — | ✅ |
| `read_iter` | 0x20 | ✅ | ✅ | ✅ |
| `write_iter` | 0x28 | ✅ | ✅ | ✅ |
| `iterate` | 0x30 | — | — | ✅ |
| `iterate_shared` | 0x38 | — | — | ✅ |
| `poll` | 0x40 | — | — | ✅ |
| `unlocked_ioctl` | 0x48 | ✅ | ⚠️ 0x50 | ✅ |
| `compat_ioctl` | 0x50 | ✅ | ⚠️ 0x58 | ✅ |
| `mmap` | 0x58 | ✅ | ⚠️ 0x60 | ✅ |
| **`open`** | **0x60** | ✅ | ⚠️ 0x70 | ✅ |
| `flush` | 0x68 | ✅ | — | ✅ |
| **`release`** | **0x70** | ✅ | ⚠️ 0x80 | ✅ |
| `fsync` | 0x78 | — | — | ✅ |
| `fasync` | 0x80 | — | — | ✅ |
| `lock` | 0x88 | — | — | ✅ |
| `sendpage` | 0x90 | — | — | ✅ |
| `get_unmapped_area` | 0x98 | — | — | ✅ |
| `check_flags` | 0xa0 | — | — | ✅ |
| `flock` | 0xa8 | — | — | ✅ |
| `splice_write` | 0xb0 | — | — | ✅ |
| **`splice_read`** | **0xb8** | ⚠️ 0x98 | ⚠️ 0xc8 | ✅ |
| `setlease` | 0xc0 | — | — | ✅ |
| `fallocate` | 0xc8 | — | — | ✅ |
| **`show_fdinfo`** | **0xd0** | 0（不用） | 0（不用） | ✅ 字段存在 |

**关键更正（相对我上一版）**：
- `open` 是 **0x60**（不是 0x68），`release` 是 **0x70**（不是 0x78）——GH-4.14 是对的，我上一版算错了。
- `splice_read` 是 **0xb8**（不是 0xc0）。
- **4.14 确实有 `show_fdinfo`（0xd0）**。GH/OP7P 把它填 0，是因为 4.14 的 ashmem
  **没有实现** `show_fdinfo`（函数指针本身为 NULL），不是字段不存在。
- 4.14 **没有** `copy_splice_read`（6.5+ 才有），所以 ashmem 的 `splice_read` 走
  `generic_file_splice_read`。
- OP7P 整体 +8 的偏移是 4.14.180/190 自身演化的结果，**不能**套到 4.14.116。

---

## 6. 提权终局对比（⚠️ 下表 HMA 列是"重建内核"的偏移，**不是真机**）

> ### 6.0 更正（2026-12-13，用设备 `Image-hma` 反汇编定死）
>
> 下表的 HMA 列取自 `build/layouts.json`，那是**我们自己 gcc 重建的内核**；
> 真机（OTA 的 `Image-hma`，LTO+CFI）布局不同。确证方式：按
> `file_off = addr - 0xffffff8008080000` 直接反汇编 `work/ota/Image-hma`
> （注意 `.text` 高位区是 CFI 跳转表 `b <real>` thunk，要顺着 thunk 找真实函数体）。
>
> | 字段 | 重建内核 | **真机** | 证据 |
> |---|---|---|---|
> | `task->pid` | 0x6f0 | **0x5F8** | `hkip_check_uid_root`: `mrs x19,sp_el0` → `ldrsw x8,[x19,#1528]` |
> | `real_cred` | 0x8a0 | **0x7A8** | `exit_creds`: `ldr/str x[0,#1960]` |
> | `cred` | 0x8a8 | **0x7B0** | 同函数 `#1968` |
> | `comm` | 0x8b0 | **0x7B8** | `init_task+0x7b8` 文件实测 `"swapper"` |
> | `mm->owner` | 0x318 | **0x328** | `mm_update_next_owner`: `ldr x8,[x0,#808]; cmp x8,sp_el0` |
> | `prio` / `normal_prio` / `sched_class` | 0x140/0x148/0x150 | **同左（未变）** | 真机 `rt_mutex_setprio` 体：`#320`/`#328`/`str x8,[x19,#336]` |
> | `usage` | 0x28 | **同左（未变）** | 真机 `__put_task_struct` 体：`ldr w8,[x19,#40]` |
> | `pi_waiters.rb_leftmost` / `pi_top_task` | 0x988/0x990 | **0x890/0x898** | 真机 `rt_mutex_setprio` 体：`#2192`（减 0x18 得 waiter）/ `#2200` |
> | `pi_lock` / `pi_blocked_on` | 0x974/0x998 | **0x87C/0x8A0（按 -0xF8 推断）** | 与上面 pi_* 同一 -0xF8 位移 |
>
> **独立复核（lead，2026-12-13）**：本节更正我用设备 `Image-hma` 反汇编逐条验过。
> 注意 `kallsyms` 里的地址落在 **CFI 跳转表**（`b <真实函数体>`），必须顺 thunk 找本体：
> - `hkip_check_uid_root` → 本体 `0xffffff80093ebd3c`：
>   `mrs x19, sp_el0; ldrsw x8, [x19, #1528]` ⇒ **`pid = 0x5F8`** ✓；
> - `exit_creds` → 本体 `0xffffff80081c027c`：
>   `ldr x8, [x0, #1960]; str xzr, [x0, #1960]` ⇒ **`real_cred = 0x7A8`** ✓
>   （`cred` 随其后 +8 = `0x7B0`）。
> 两条都与本节一致 ⇒ **本项目此前用 `build/layouts.json` 的偏移做真机链路是错的**，
> 真机上会打到 `pi_blocked_on`（oops）而不是 cred。
>
> ⇒ 规律：**0x150 之前的字段与重建一致；之后的字段整体 -0xF8**（0x5F8 起的
> `pid/cred/comm` 与 `pi_*` 块都符合）。`mm_struct` 则是整体 -0x10。
>
> **后果（会直接炸）**：真机 `task+0x8a0` 是 `pi_blocked_on`，写 `init_cred` 进去
> 不会提权，且下一次 PI/futex 操作会把它当 `rt_mutex_waiter` 解引用 ⇒ oops
> （`PANIC_ON_OOPS=y`）。用 `mm+0x318` 取 `owner` 打到的是 `ioctx_table`（NULL）⇒
> `uuid[8]=0` 触发 `generate_random_uuid`，boot_id 恒为随机 UUID。
> 另注：§6.1 里"`#1776 = 0x6f0` 已汇编验证"是对**重建 vmlinux** 验的，不是设备。
>
> 真机常量（`work/ota/Image-hma.kallsyms`）：`rt_sched_class 0xffffff800a35b430`、
> `fair_sched_class 0xffffff800a35af30`、`init_cred 0xffffff800b3d4060`、
> `random_table 0xffffff800b662220`、`empty_zero_page 0xffffff800b873000`、
> `hkip_uid_root_bits 0xffffff800ba71000`、`hkip_gid_root_bits 0xffffff800ba72000`。
>
> 同一表格里 `rt_sched_class @ 0x154dca0`、`init_cred @ 0x23830c0` 等**都是重建的
> 偏移**，真机不可用。

| 步骤 | GH-4.14 | HLK | OP7P | **HMA-AL00（重建内核偏移，真机见 §6.0）** |
|---|---|---|---|---|
| 拿 slide | boot_id 双读 | fake sched_class 回读 | boot_id 双读 | **fake sched_class 回读**（`rt_sched_class` @ 0x154dca0） |
| 写 `task->pid = 0` | — | ✅ `T+0x830` | — | **`T+0x6f0`** ← 必须，绕 HKIP |
| 写 `real_cred` | — | ✅ `T+0x9F0` | — | **`T+0x8a0`** |
| 写 `cred` | — | ✅ `T+0x9F8` | — | **`T+0x8a8`** |
| 目标 cred | 改 euid 递减 | `&init_cred` 整块 | `&init_cred` | **`&init_cred` 整块**（`init_cred` @ 0x23830c0） |
| SELinux | `selinux_enforcing=0` | `policydb.permissive_map` 伪造 ebitmap | `selinux_state+4=0` | **`policydb` @ 0x28cd5c8**，布局待 pahole 补 |
| fscrypt keyring | — | ✅ 交接 | — | 需要（访问 `/data/data`） |
| HKIP `hkip_check_uid_root` | — | `pid==0` 放行 | — | **✅ 已汇编验证，同 HLK** |

### 6.1 HKIP 检查点 —— ✅ 已验证存在，`pid==0` 绕过成立

**不是推测，是实测**：

```bash
strings vmlinux | grep -i "root escalation"
# → "UID root escalation!"
# → "GID root escalation!"

nm vmlinux | grep hkip
# → hkip_check_uid_root   T  0xffffff8008ce5e20
# → hkip_check_xid_root   T
# → hkip_compute_uid_root t
# → hkip_uid_root_bits    （位图）
```

**`hkip_check_uid_root` 反汇编**：
```asm
hkip_check_uid_root:
    stp   x29, x30, [sp, #-16]!
    mrs   x0, sp_el0
    ldr   w0, [x0, #1776]        ← task->pid，1776 = 0x6f0
    cbnz  w0, .Lcheck            ← pid != 0 才继续检查
    ldp   x29, x30, [sp], #16
    ret                          ← pid == 0 直接放行！！
.Lcheck:
    sxtw  x1, w0
    mov   x2, #0x7fff
    cmp   x1, x2
    b.hi  .Lfull                 ← pid > 32767 走完整路径
    ...                          ← 否则查 hkip_uid_root_bits 位图
```

**`#1776 = 0x6f0`，与 `pahole` 测出的 `task_struct.pid` 完全一致。**

> ⚠️ **更正（见 §6.0）**：以上反汇编来自**我们重建的 `vmlinux`**（gcc、无 CFI）。
> 真机 `Image-hma` 的同一个函数是 `ldrsw x8, [x19, #1528]`，即 **`pid = 0x5F8`**。
> 「`pid==0` 放行」的逻辑结论不变，但偏移必须换成 0x5F8；且 §九·十一补 已证明
> `pid=0` 这笔与写原语冲突，真机链改用 HKIP 位图置位。

⇒ **`pid=0` 绕过成立，且是必需的**（HKIP 确实编译进去了）。

`hw_pi.h` 里还有 `hkip_check_xid_root`（checked at `prepare_creds` / `commit_creds`
的 uid/gid 变更路径），同样对 `pid==0` 放行。

> 之前我推测"`CONFIG_HKIP_PROTECT_CRED` 未开 → 可能整块检查都不在"是**错的**。
> HKIP 的 uid/gid 检查是**独立于** `HKIP_PROTECT_CRED` 的，确实存在。

---

## 7. 待办：本机必须重新推导的清单

### 7.0 已解决（不必再查）

| 项 | 结论 | 依据 |
|---|---|---|
| `g_hw_futex_pi_enabled` 运行期值 | **恒为 1**（`USER_SPACE_ENABLE` 位永不置位） | 全树仅 `futex.c:4216` 一处写入；arm64 无 `HAVE_FUTEX_CMPXCHG`；init 脚本实测无写入 |
| chainwalk 类型 | **`FULL_CHAINWALK`**（对利用有利） | 由上一条推出 |
| `rt_mutex_waiter` 字段偏移 | **`prio=0x50`、`deadline=0x58`**（编译期布局） | `CONFIG_HW_FUTEX_PI/QOS/VIP` 全开 |
| `-EDEADLK` 是否 panic | **否** | `detect_deadlock=true` 短路 `rt_mutex_handle_deadlock()` |
| `struct cred` 偏移 | 已算出（§1.3） | 源码 + config |
| `struct rt_mutex` 偏移 | `waiters=0x08`、`owner=0x18`、size=0x20 | 源码 |
| `struct file_operations` 偏移 | 已算出（§5），size=240 | 源码 |
| `sigqueue`/`cred_jar` objs/slab | 25 / 21，均 order-0 | `slab_order()` 推算 |
| `/dev/ashmem` 可打开 | ✅ 实测 `ASHMEM OPEN OK` | 设备实测 |
| `/dev/ion` 可打开 | ✅ 实测 `ION OPEN OK`（尽管是 0664 system:system） | 设备实测 |
| `/sys/kernel/config` 为空 | ✅ 只当函数指针目标用 | 设备实测 |

### 7.1 已全部完成 ✅（vmlinux 已编译，以下均已实测填入）

| # | 项 | 结果 |
|---|---|---|
| 1 | `KIMAGE_TEXT_BASE` | **`0xffffff8008080000`** |
| 2 | `task_struct` 全部偏移 | ✅ §1.4 / `build/layouts.json` |
| 3 | 全部符号偏移 | ✅ §3 / `build/symbols.json` |
| 4 | `SyS_futex` / `do_ip_setsockopt` / `SyS_setsockopt` 栈深度 | ✅ §4.3 / `build/stack-geometry.json` |
| 5 | `rt_mutex_waiter` 布局复核 | ✅ **`prio=0x50` 确认**，与推算一致 |
| 6 | HKIP 是否存在 | ✅ **存在**，"UID root escalation!" 已找到，汇编已验 |
| 7 | `struct selinux_state` | ⚠️ 本机**无此符号**，只有 `selinux_enabled`；布局另需查（见 7.2） |
| 8 | `cred_jar` objs/slab | ✅ 21（order-0），按 `slab_order()` 公式复算 |
| 9 | `CONFIG_NETFILTER_NETLINK_LOG` | ✅ `=y`，slide 泄露有两条独立路径 |
| 10 | `ashmem` / `configfs` 函数地址 | ✅ §3 |

### 7.2 剩余待办（**全部需要真机**）

| # | 项 | 为什么必须真机 |
|---|---|---|
| 11 | **栈帧几何自校准** | 本机 gcc/no-LTO 测出的 `E-0x2d0` 与 HLK 真机 clang/LTO 的 `E-0x1d0` 差 0x100，**编译器内联决定，不可移植** |
| 12 | 载体选择确认 | 本机扫描显示 `do_sys_poll`(`E-0x3c8`) 唯一够深，但真机帧大小未知 |
| 13 | KASLR slide 实测 | 链接期地址需加 slide 才能用 |
| 14 | `selinux_state` / `policydb` 实际布局 | 本机无 `selinux_state` 符号，需从 `policydb` 入手 |
| 15 | CPU 绑定策略 | 已测：cpu0-3=317(A55)、cpu4-5=752、cpu6-7=1024(A76满血)；跨 cache 操作须绑 cpu6/7 |
| 16 | `hw_futex_pi_enabled` 回读 | 0600 不可读，拿到写原语后可回读交叉验证 §5 |

---

## 8. 结论

### 8.1 上游 4.14 的 GhostLock 端口有三处不能直接搬

1. **`rt_mutex_waiter.prio` 必须从 0x40 改成 0x50** —— ✅ **已用 pahole 证实**
   华为 `HW_FUTEX_PI`+`QOS`+`VIP` 在编译期插了 16 字节，`deadline` 相应 0x48 → 0x58。
   HLK 端口写死 0x40，**搬过来必然打偏**。

2. **`g_hw_futex_pi_enabled` 恒为 1** —— ✅ 推导完成
   比较逻辑走上游 `prio`，chainwalk 是 `FULL_CHAINWALK`。
   这是**好消息**：不需要任何前置 sysctl，死锁检测默认全开。
   但**布局仍是华为的**，第 1 条不受影响。

3. **栈帧几何完全不可移植** —— ⚠️ **本机实测已证实**
   本机 `E-0x2d0` vs HLK 真机 `E-0x1d0`，**差 0x100**。
   更严重：**MCAST 载体在本机深度不够**（`E-0x1c0` < `E-0x2d0`）。
   唯一够深的通用载体是 `do_sys_poll`（`E-0x3c8`）。
   **必须在真机上做黑盒自校准。**

### 8.2 可靠性分级

| 类别 | 可靠性 | 依据 |
|---|---|---|
| 结构体偏移 | ✅ **可靠** | 三结构体内 82 个 CONFIG 逐项比对，**0 失配** |
| `KIMAGE_TEXT_BASE` | ✅ 可靠 | 仅由 CONFIG 决定 |
| HKIP 绕过 | ✅ 可靠 | 汇编级验证 |
| `g_hw_futex_pi_enabled` | ✅ 可靠 | 纯逻辑推导 + 设备 init 脚本 grep |
| slab 参数 | ✅ 可靠 | 源码公式 |
| 符号偏移 | ⚠️ 布局稳定，地址需 slide | `System.map` |
| **栈帧几何** | ❌ **必须真机实测** | 编译器内联决定 |

### 8.3 已排除的风险

- `-EDEADLK` 回滚路径**不会**触发 `WARN`（`detect_deadlock=true` 短路），
  正常失败不会 panic；只有真内存破坏才 oops → `PANIC_TIMEOUT=5` 后重启。
- MCAST 权限：`setsockopt(MCAST_BLOCK_SOURCE)` **不需要** `CAP_NET_ADMIN`。

### 8.4 与 chronomaly 的关系

那是 **CVE-2025-38352**（POSIX CPU timer UAF），与 GhostLock 是**不同漏洞**。
其 `SIGQUEUE_*` / `CRED_JAR_*` 参数**全部作废**（对象大小差一倍：80 vs 160）。

---

## 9. 设备偏移定值（原 `OFFSETS-NEEDED.md`，已并入；2026-12-13）

- 设备 `Image-hma` 反汇编定值在本文件 **§6.0**（`task_struct` 比重建内核小 0xF8：
  `pid 0x5F8 / real_cred 0x7A8 / cred 0x7B0 / pi_lock 0x87C / pi_blocked_on 0x8A0 /
  sched_class 0x150`；`mm_struct` 小 0x10：`owner 0x328`）。
- 符号表来源：`work/ota/Image-hma.kallsyms`（205184 个符号），或
  `scripts/kallsyms-extract.py` 从 Image 离线解出（4.14 压缩 kallsyms：token_table →
  index → markers → names → offsets；本机构建逐符号核对，地址无一处不符）。
- 设备常量（`Image-hma.kallsyms`，链接时值）：`_text 0xffffff8008080000`、
  `init_cred 0xffffff800b3d4060`、`random_table 0xffffff800b662220`、
  `hkip_uid_root_bits 0xffffff800ba71000`、`hkip_gid_root_bits 0xffffff800ba72000`、
  `empty_zero_page 0xffffff800b873000`、`fair_sched_class 0xffffff800a35af30`、
  `rt_sched_class 0xffffff800a35b430`。
- 运行时 slide 来源：零符号捕获（`EVIDENCE §九·二十六/二十七/三十`，真机 R8 实测
  `slide=0x147fa00000 2MB_aligned=1`）；`/proc/kallsyms`、perf、tracefs、dmesg、
  kptr_restrict、`/proc/cmdline`、device-tree、pstore 在本设备全部被拒（附记：
  boot.img cmdline **无 `nokaslr`**，KASLR 生效）。
- 旧脚本 `scripts/device-run.sh` 仍可用 System.map 换算五个符号生成 `/syms.txt`。

## 10. A2（伪装 SELinux permissive）常量（2026-12-29，真机已验证）

- `struct policydb`（size `0x1f0`=496；`pahole -C policydb build/kout-arm64/vmlinux` 与设备 kallsyms
  `policydb 0xffffff800b9be4f8` → `policy_rwlock 0xffffff800b9be6e8` 一致）：
  `permissive_map @ +0x1c8`（`struct ebitmap`：`node@0`、`highbit@8`、`protectable@12`，16 B；
  `CONFIG_HKIP_SELINUX_PROT=y`），其后 `len @ +0x1d8`。
- `struct ebitmap_node`（64 B）：`next@0`、`maps[6]@8..55`、`startbit@56`；`EBITMAP_SIZE=384`
  （`EBITMAP_UNIT_NUMS=6`）。
- 设备链接地址 `policydb 0xffffff800b9be4f8`；QEMU `build/System.map` `policydb 0xffffff800a94d5c8`
  （两者 size 均 `0x1f0`，偏移一致）。
- 读侧语义：`security_compute_av`/`_user`（`ss/services.c:1152`/`:1198`）用
  `ebitmap_get_bit(&policydb.permissive_map, scontext->type)`（`ss/ebitmap.c:259`，先判
  `highbit < bit`）置 `AVD_FLAGS_PERMISSIVE`；`avc_denied`（`avc.c:1007`）据此放行。
- 本实现：伪造 node 于 `S+0x800`（`next=0`、`startbit=1098`、`maps[1]=~0`、`maps[0]=0` 留给 W1
  附带写），W1 `gl_write(pair7, policydb+0x1c8, S+0x800)`、W2 `gl_write(pair8, policydb+0x1d0,
  S+0x880)` ⇒ 确定性放行 type **1162..1225**；`maps[0]` 被附带写覆盖成 `&permissive_map.node`
  ⇒ 另放行 1137..1161（bit39..63 恒 1）与随 slide 变化的低位集合。
- 真机实测（2026-12-29）：`pdb=0xffffff9ade9be4f8`（= 链接 + slide `0x1ad3000000`）、
  `node=0xffffffef8a8f8800`、`value=0xffffffef8a8f8880`（`highbit` = low32 = `0x8a8f8880`）。
- **禁忌**：A2 窗口内禁止读 `/sys/fs/selinux/policy`——`ebitmap_write`（`ss/ebitmap.c:484`）按绝对
  `rounddown(bit,64)` 分组序列化伪造 map 会多写 **36 B**（3 组 1088/1152/1216），而
  `security_read_policy`（`services.c:3590`）只按 `policydb.len` 分配 `vmalloc_user`
  ⇒ 越界写 36 B + `plm->len` 膨胀导致越界读 36 B（约 0.9% 跨 guard page）；写侧 `put_entry`
  （`policydb.h:377-386`）**无边界检查**、恒返回 0。
