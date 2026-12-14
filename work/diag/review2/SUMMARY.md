# 只读代码审查总报告（第二轮，2026-12-14）

> 审查方式：8 个只读子代理并行 + lead 独立交叉复核。**全程未修改任何代码/配置，未跑 QEMU，未连设备。**
> 各分报告（本目录）：`ksrc.md`（内核源码级）、`prim.md`（写原语）、`groom.md`（groom/S2/spray）、
> `chain.md`（零符号链/cred/HKIP/cleanup）、`scripts.md`（脚本/Makefile）、`docs.md`（文档-代码-日志一致性）、
> `device.md`（真机可行性）、`tools.md`+`tools.tsv`（141 个探针分类）。
>
> **版本锚点（重要）**：审查期间 `exploit/tools/ghostlock.c` 被其他 agent 并发修改了多次
> （3797 → 4977 → 5044 → 4972 → 5061 → 5107 行，最后修改 20:14）。
> 本报告的**行号以下述锚点为准**：`sha256 72358454…` / **5107 行** / mtime 20:14:34。
> 该文件仍在被修改，若行号漂移请用文中给出的**函数名与代码片段**定位。
> 所有结论都已在该锚点上重新核对：`GL_PAIR_COUNT` 仍是 10、`locks[0]` 仍被用两次
> （`:4520`、`:4726`）、S2 守卫仍是 `g_s2_resized <= 0 || g_s2_nfd_pipes < 2`（`:451`）。
> 各分报告内标注了自己写作时的锚点版本，行号会有漂移，但**结论一致**。

---

## 0. 一句话结论

**内核侧推理是对的，"能不能在真机上成功"是错的。** 写原语（rb_erase 单子节点路径）、
漏洞成因（`remove_waiter()` 清错 `pi_blocked_on`）、零符号 slide 捕获机制、HKIP 语义
—— 这些逐条核对**全部成立**。但设备交付路径上有一条**编译期就断掉的链**，
加上 **3 条会静默把失败当成功**的设计缺陷，以及**一批把 QEMU 结论冒充设备事实**的工具/文档。

**当前状态下不存在任何一个能在真机上完成提权的二进制。** 这不是概率问题。

---

## 1. 必须最先知道的 5 条（按影响排序；另见 §2.5 的 B1/B4 两条同样致命）

### A1【Critical｜已实证】S2 的载体前提在编译期就不成立：本内核没有 `kmalloc-16k` cache

这是本轮最重要的发现，且它推翻了项目文档里一路沿用的核心假设
（`work/diag/progress-B.md:57,86,174,212`、`notes/BPF-READBACK.md:44,69` 全部写着
"`kcalloc(256,40)=10240B` ⇒ kmalloc-16k ⇒ order-3 slab、2×16 KiB 对象"）。

源码链（`build/Code_Opensource/kernel/`，逐行核对）：

| 步 | 位置 | 内容 |
|---|---|---|
| 1 | `recon/kernel_config.txt:281` | `CONFIG_SLUB=y` |
| 2 | `include/linux/slab.h:244` | SLUB 分支 `KMALLOC_SHIFT_HIGH = PAGE_SHIFT + 1` = **13** |
| 3 | `include/linux/slab.h:267` | `KMALLOC_MAX_CACHE_SIZE = 1 << 13` = **8192** |
| 4 | `mm/slub.c:4131` | `if (size > KMALLOC_MAX_CACHE_SIZE) { ret = kmalloc_large(...); return ret; }`（**在 `kmalloc_slab()` 之前**） |
| 5 | `mm/slab_common.c:1106-1130` | `create_kmalloc_caches()` 只建 `3..13` 号 ⇒ 最大 **kmalloc-8k**；`kmalloc_info[]` 里的 `kmalloc-16k/32k/64k` **从不注册** |
| 6 | `mm/slab_common.c:934` | `kmalloc_caches[NR_TYPES][KMALLOC_SHIFT_HIGH+1]` 长度 14（下标 0..13），index 14 越界 |

⇒ `10240 > 8192` ⇒ 走 `kmalloc_large()` ⇒ `get_order(10240) = ilog2(10239)-12+1 = **2**`
⇒ **order-2 的 16 KiB 整页 buddy 分配，不是任何 slab。**

旁证：`work/logs/diag-slabgeom.log:996-999` 从 guest `/proc/slabinfo` 读到的最大 kmalloc cache
就是 `kmalloc-8k`（`objsize=8192 objs/slab=4 pages/slab=8 -> order=3`），**没有 kmalloc-16k 行**。

**后果**：旧版 `s2_verify_and_arm()` 的守卫 `if (g_s2_newslabs <= 0) return -1;`
（现版本已改为 `resized`/`nfd_pipes`）恒真 ⇒ S2 永久 fail-closed ⇒ `gl_bytezero` 永不 arm
⇒ 设备目标 `GL_HKIP_PID_ZERO` 必然打 `HKIP-BYPASS-UNAVAILABLE` → `gl_park_safe()` 永久 pause。
日志实证：14 份 `work/logs/s2v-*.log`，`S2-VERIFY-OK` 出现 **0 次**。

> **对并发修改后的现状**：当前版本已把守卫换成 `resized>0 && nfd_pipes>=2` +
> redirect/readback 自证，注释也改成了 order-2 语义，之后又升级到 order-3/order-4 双档
> （`F_SETPIPE_SZ(2 MiB)`，`bufs_per_pipe=512`）。但 **S2 仍然 0 次成功**：
>
> - `work/logs/s2v-r16.log:1295-1296`（order-2 档）：
>   `readback: read=64/64 hits=cand0:pipe-1 cand1:pipe-1` → `S2-VERIFY-FAIL`，
>   逐 pipe 回读全是 `word0=0x5353535353535353`（预热的 `'S'` 填充）
>   ⇒ 两次 redirect **根本没打到任何 pipe 的 `bufs[0].page`**（`rc=0` 只代表 walk 跑了）。
> - `work/logs/s2v-r17.log:1281-1301`（order-3 档）同样 `hits=-1/-1`，且 buddy 计数给出了
>   **决定性解释**：resize 期间 `order3: 161 → 96（−65）`、`order4: 88 → 89（+1）`
>   ⇒ 目标 order-3 块被释放时**与伙伴合并成了 order-4**，因此后续 order-3 请求
>   **永远拿不到它**（拿到的都是别处拆出来的）。这就是 r16/r17 全 miss 的根因，
>   也说明"猜两个候选 + 事后自证"这条路在 **buddy 合并**面前不可收敛。
>
> 失败成因已从"cache 不存在"变成"目标块被合并走 / 候选地址错"，**阻塞并未解除**。

### A2【Critical】`gl_write` 返回 0 与"这一笔写是否落地"毫无关系 —— 有日志实证

`exploit/src/glstage.c:447-462` 唯一的错误判定是 `sched_setattr` 返回 0 就 `return 0`。
但：
- 载体返回值只被存进 `g_carrier_rc` 并打印，**从未参与控制流**；mcast 分支的
  `setsockopt` 在 `copy_from_user` 失败时返回 `-EFAULT`（`net/ipv4/ip_sockglue.c:1072-1075`），
  与"copy 成功、family 校验失败返回 `-EADDRNOTAVAIL`"（`:1076-1080`）**返回值上无法区分**，
  前者意味着栈上什么都没写。
- `sched_setattr` 也不是"walk 跑了"的充分条件：`rt_mutex_adjust_pi()` 在 `waiter == NULL`
  或 `rt_mutex_waiter_equal(...)` 时直接 return（`kernel/locking/rt_mutex.c:1167-1170`），
  系统调用照样返回 0。
- **实证**：`work/logs/scapq-r3.log:1202-1204` 里 `write2/3 rc=0/0`，紧接着
  `RESULT: uid=2000 euid=2000` —— 两笔 cred 写都"成功返回"但完全没生效。
- 五笔链里 `real_cred`/`cred`/HKIP/cleanup 四笔**都没有任何读回校验**。

### A3【Critical】同一个伪 (lock, waiter) 对被复用两次，rbtree 状态已被第一次 walk 改脏

`exploit/include/glstage.h:49-53` 明确要求"每笔写一对"，但 `locks[0]` 被用了两次：
`ghostlock.c:4520`（`GL_CHAIN_PROBE` 的 probe 写）与 `ghostlock.c:4726`（`GL_CHAIN_CRED` 的 write1）。
而 3 个设备目标**同时定义**了这两个宏（`Makefile:205/215/246`），即这是**默认路径**。

伪 lock 的 rbtree 根/leftmost 是**静态写在载荷里**的（`glstage.c:322-323`），
第一次 walk 会 `rt_mutex_dequeue()`（`rtmutex.c:312-319` → `rb_erase_cached` + `RB_CLEAR_NODE`）
和 `rt_mutex_enqueue()`（`:286-304` → `rb_link_node` + `rb_insert_color_cached`），
**都往我们载荷里的 rb_node 写字节**。第二次进入时若 `parent` 成为自环，
`rb_insert_color_cached` 的 `while ((parent = rb_parent(node)) && rb_is_red(parent))`
会**死循环**（软锁死，无 oops 日志，表现为设备卡死）。

另：`GL_PAIR_COUNT=10` 的实际占用是 0..9 **刚好用完、零余量**
（0=probe/write1、5=bytezero、6=S2_VERIFY_ONLY、7/8=S2 redirect、9=cleanup）。

### A4【Critical｜QEMU 侧已证实】`init_cred` 被 write2/write3 的附带写污染，落点已精确算出

上一轮审查（C5）把这条列为"待 GDB 核实"，**本轮用日志算术定死了**。

机理：伪造 waiter 的 `rb_right=0`、`rb_left=target` ⇒ 走 `rbtree_augmented.h` 的
`else if (!child)` 分支 ⇒ `*(target)=value`（主写），随后 `__rb_change_child()`
（同文件 `:134-144`）比较 `parent->rb_left`（即 `value+0x10`，实为 `init_cred.sgid=0`）
与 fake node 地址，不等 ⇒ 走 else ⇒ **`*(u64*)(value + 0x8) = target`**。

write2 写 `task+0x7A8 ← init_cred`，write3 写 `task+0x7B0 ← init_cred`，
两笔附带写都落在 `init_cred+8`，write3 胜出 ⇒ `init_cred+8` = `task+0x7B0`。
而 `struct cred` 布局（`build/layouts.json`）：`usage`0x0 `uid`0x4 **`gid`0x8 `suid`0xC**
⇒ **`init_cred.gid` 与 `init_cred.suid` 被改成一个内核指针的两半**。

**日志验证（15 份 `gl-cred-r*.log`，14/15 精确匹配）**：把 `/proc/<pid>/status` 的
`Gid:` 首字段与 `Uid:` 第三字段（suid）拼成 64 位，恰好等于 `mm->owner + 0x8A8`
（= `GL_OFF_CRED` 默认值 = write3 的 target）。例：
`gl-cred-r35.log` `mm->owner=0xffffffd6f81a2f40` → 拼出 `0xffffffd6f81a37e8 = owner+0x8A8` ✔

复核脚本：
```bash
python3 - <<'X'
import re,glob,os
for f in sorted(glob.glob('work/logs/gl-cred-r*.log')):
    u=open(f,errors='ignore').read()
    mo=re.search(r'mm->owner = (0x[0-9a-f]+)',u)
    m=re.search(r'Uid:\t\S+\t\S+\t(\S+)\t\S+\s*\nGid:\t(\S+)',u)
    if mo and m:
        w=(int(m.group(1))<<32)|int(m.group(2)); t=int(mo.group(1),16)+0x8a8
        print(os.path.basename(f), hex(w), hex(t), w==t)
X
```
**含义**：QEMU 那 6 次 `PROOF: MARK_UID0` **不是干净提权**，而是在一个共享静态
`init_cred` 已被破坏的内核里跑出来的（`init_cred` 是所有内核线程共享的）。
注：`euid`/`fsuid`/`cap_*` 未被碰，所以提权本身仍然生效——但 `getgid()` 会返回垃圾，
且 `hkip_compute_gid_root()` 依赖 `sgid==0` 才继续通过。

### A5【Critical】8 个文档/工具把 QEMU 重建内核的偏移当成设备事实

| 位置 | 问题 |
|---|---|
| `exploit/include/target_hma_al00.h:88,90,91` | `TASK_PID_OFF 0x6f0`、`REAL_CRED 0x8a0`、`CRED 0x8a8` 全是 QEMU 值，却标 `[D]`（"read out of the device"）；设备真值 `0x5F8/0x7A8/0x7B0` |
| 同上 `:115` | 27 个 `SYM_*` **全部**是 QEMU 值（如 `SYM_INIT_CRED 0x23830c0` vs 设备 `0x3354060`） |
| `scripts/gen-target.py:65-71` | "安全门"引用未定义变量 `SYSMAP` ⇒ 一触发就 `NameError` 崩栈；补上后 `--allow-overwrite-device` 仍会把 QEMU 值写进设备头；门判据是文件名子串 `"hma"`，`cp` 一下即绕过 |
| `scripts/measure-carriers.py:196,203-205` | H9 只修了 print（`:160,174-176`），`--write` 模板仍是旧公式 ⇒ 写出来还是 `carriers.h` 的 `0x40/0x58/0x60` |
| `exploit/Makefile:245,253` | `ghostlock-dsym` / `ghostlock-dev` 号称设备目标，却**没传** `-DGL_OFF_REAL_CRED/-DGL_OFF_CRED/-DGL_OFF_MM_OWNER`（`:204/:214` 的两个 dev-nosym 目标传了）⇒ 用 QEMU 默认 `0x8A0/0x8A8/0x318` ⇒ 真机上把 `init_cred` 写进 `pi_blocked_on` ⇒ 不提权 + `CONFIG_PANIC_ON_OPS=y`（`recon/kernel_config.txt:6571`）重启 |

---

## 2. 分维度结论摘要

### 2.1 内核源码级（`ksrc.md`）— 主体成立

| 断言 | 结论 |
|---|---|
| `remove_waiter()` 清 `current->pi_blocked_on`（漏洞本体） | ✅ 成立（`rtmutex.c:1100-1112`，调用点 `:1847`） |
| ownerless `owner==0` 在 `[9]` 早退 | ✅ 成立（仅在 `requeue==true` 分支；`!requeue` 分支 `:641` 另有一处早退） |
| `[10]/[11]` → `rt_mutex_setprio()` 写 `p->sched_class` | ✅ 成立（`sched/core.c:4696`，写点 `:4810-4818`） |
| rb_erase 单子节点：主写 `*(T)=pc`，附带写 `*(parent+8/+0x10)=child`，无 BUG_ON | ✅ 成立 |
| `hkip_check_uid_root()`：`pid==0` 走 `def_value=true` 放行 | ✅ 成立（`hkip.h:52-62`；`task_pid_nr` = `tsk->pid`，`sched.h:1698`） |
| `sysctl_bootid` 是 `static char[16]`，`random_table[5].data` 指向它 | ✅ 成立（`random.c:2120,2219`），另有 `if(!uuid[8]) generate_random_uuid()` 的**写**副作用（`:2145`） |
| `__slab_free` 的 `!new.inuse && nr_partial>=min_partial`；`__kmem_cache_shrink` 绕过 min_partial | ✅ 成立 |
| `do_sys_poll` 只 `__put_user(revents)`（偏移 6） | ✅ 成立 ⇒ C6 的 geom 回读假设彻底不成立 |
| `kcalloc(256,40)` → kmalloc-16k order-3 | ❌ **不成立**（见 A1） |
| "设备随机化是因为 `CONFIG_RANDOMIZE_MEMORY`" | ❌ **本树 arm64 无此 Kconfig**；随机化来自 `CONFIG_RANDOMIZE_BASE` 的 `memstart_offset_seed`（`arch/arm64/kernel/kaslr.c:129`）。结论（必须运行期取基址）不变，理由要改 |
| 文档里引用的路径标记 `[3']` | ❌ 本树 `grep -n "3'" rtmutex.c` = 0 命中；`[3]` 才是早退点 |

### 2.2 写原语（`prim.md`）— 内核侧推理正确，工程侧有 3 个 Critical

- 内核侧（rb_erase 语义、伪造 waiter 布局、chain walk 早退条件、`bz_pg` 地址算术）**全部核对正确**。
- P1 = A3（伪 pair 复用）；P2 = A2（rc=0 无意义）；
- **P3【Critical】`stamp.c` 的 `MCAST_MSFILTER` 载体在内核里根本不落栈**：
  `net/ipv4/ip_sockglue.c:1114-1131` 的 `MCAST_MSFILTER` 分支用 `memdup_user()`（堆分配），
  而**真正落栈的是另一个 optname** `MCAST_*_SOURCE_GROUP`（同文件 `:1060-1075`，`struct group_source_req greqs;` + `copy_from_user(&greqs,...)`）。
  ⇒ `stamp.h:18-25` 的整段几何说明与该 optname 无关，stamp 系列工具的偏移推导建立在错误前提上。
  （注：`glstage.c` 的 `GL_CARRIER_MCAST` 用的是 **46 = MCAST_JOIN_SOURCE_GROUP**，是正确的那个。）
- **H9 与 `stamp.c` 哪个对：两边都不完全对。** `stamp.c:82` 的方向**确实反了**（`+ (PRIO−LOCK)`
  应为 `−`），H9 这半对；但 **H9 给的替代值 `task=0xd0` 算错了，应为 `0xc0`**
  （三者共用同一 base，`PRIO−TASK = 0x50−0x30 = 0x20`，故 `task = 0xe0 − 0x20 = 0xc0`；
  H9 误把 TASK 当成上游的 0x40 而非本设备的 0x30）。这个错值已被抄进
  `carriers.h:6` 与 `stamp.c:1-13`。
- **H9 实际未修完**：`measure-carriers.py` 只改了 print（`:168-176`），
  生成头文件的 `:203-207` 仍是反向式 —— 跑一次 `--write` 就会把修复**静默回滚**。
- **P6【High】**：`GL_WAITER_OFF=0x98` 的推导表把 `SyS→sock→ip→do_ip` 直连了，
  漏掉 `udp_setsockopt`（而 `measure-carriers.py:110-113` 反而**加**了 `f_udp`）。
  上线用的是文档版（0x98），若 `udp_setsockopt` 帧非零则 0x98 系统性偏小，
  而余量只有 0x10 ⇒ **应把 0x98 降级为未验证假设**。
- **P8【High】**：400ms 超时不是时序上界，而是**机制载荷** —— 它制造"requeue 未发生"
  才让 W 走 `handle_early_requeue_pi_wakeup` 的早退（`futex.c:3403-3407`），
  从而不调 `rt_mutex_cleanup_proxy_lock`、保住陈旧 `pi_blocked_on`。
  **改成 NULL 会让原语永久 hang**，不能当"清理超时"来简化。
- **新发现（无人问但已核实）**：`task_struct.size = 0xfc0`，而 donor 覆盖
  `0x1000..0x1fc0`、FT 覆盖 `0x1400..0x23c0`，**重叠 0xbc0 字节**，且
  `lock->owner=FT`、`waiter->task=donor` 两个指针都是活的。当前恰好无害
  （活字段不相交、重叠区 pi_* 全为 0），但**无任何断言保护**。

### 2.3 groom / S2 / spray（`groom.md`）— S2 是死路，groom 另有 4 个独立缺陷

| 编号 | 结论 |
|---|---|
| G1 = A1 | kmalloc-16k 不存在 ⇒ S2 前提不成立 |
| G2 | "两个 16 KiB 对象落在同一 order-3 slab" 的模型错；且 `g_s2_cand[1] = +0x4000` 无条件推导，对 upper-half 目标是**错地址** |
| G3【High】 | `buddy_order3()` 打开 `/proc/buddyinfo` 卡在 tight-release 与 sendmmsg burst 之间 —— 正是本文件自己反复警告的"打开文件会偷走刚丢弃的块"陷阱 |
| G4【High】 | `slot==0` 时 `freeze_idx=0` 释放的 `pre[0]` 不在目标 slab ⇒ 静默不丢弃；而设备 `-DGL_MIN_SLOT=0` 让 slot 0..29 全放行 |
| G5【High】 | `slot==35 && g_pad_n==0` ⇒ `first=-1` 静默跳过，只释放 34/35 个对象，`hit` 被 `(void)` 丢弃无断言 |
| G6【High】 | 设备上 discard guard **fail-open**：`g_reclaim_ok` 恒 1，`ABORT-NO-DISCARD` 永不触发 |
| G10【Medium】 | 常驻子进程实际 ≈1978（burn 720 + ballast 576 + seeds 576 + pad/pre/post ≤106），不是文档说的 720+576 |
| G11 | `skb_shared_info=320` 核对**通过**（逐字段 48+17×16） |

### 2.4 链阶段（`chain.md`）— 提权链不可达，三条独立证明

- **证明 A（代码路径）**：`ghostlock.c:4615-4618` S2 失败即 `for(;;) pause()` 永久停驻；
  而 S2 是 `gl_bytezero` 的唯一 arm 点（`:539`）⇒ HKIP 必失败（`:4837-4839`）⇒ 永远写不到 write2/3。
- **证明 B（QEMU 证据）**：所有 `s2v-*.log` 中 `S2-VERIFY-OK` 出现 **0 次**。
- **证明 C（真机证据）**：`dev-devprobe-r3/r4/r5.log` 末行全是 `WAIT_REQUEUE_PI=-1 e=110`，
  **从未打印 `carrier landed` / `sched_setattr`** ⇒ 真机上写原语从未跑完一次。

### 2.5 真机可行性（`device.md`）— 4 条硬阻塞，且任务前提有误

**任务里"真机 4 次 panic 重启"这句话没有日志支撑**：
`dev-devprobe-r1.log` **不存在**；r2 只有一行 `adb: no devices/emulators found`；
r3/r4/r5 的 `panic`/`Unable to handle`/`WRITE-LANDED` 计数**全为 0**。
且 `WAIT_REQUEUE_PI=-1 e=110`（ETIMEDOUT）**不是失败信号** —— QEMU 的成功日志里
同样是 `e=110`（`gl-unixprobeq-r24.log:1151` 紧接 `:1152 [gl] carrier landed on tid 8192`）。
真机真正的判据是 `glstage.c:444`（`carrier landed`）与 `:452`（`sched_setattr`）
**两行全部缺席** ⇒ 真机从未进入写阶段、从未触发 walk。
至于"是否 panic"**既不能证实也不能证伪**（adb 通道在载体前一行就截断了，需串口日志）。
**归因修正**：真机的失败点不是"groom 未丢弃"也不是"第一笔写打错对象"，
而是 **B1 —— 载体几何装不下 waiter**（见下）。

**B1（device 报告新增，Critical）**：真机实际跑过的 `ghostlock-devprobe`
（`Makefile:119-120`）**没有** mcast 覆盖 ⇒ 用的是 `glstage.h:32` 的默认
`GL_WAITER_OFF=0x380`（QEMU 值）。设备正确值是 `0x4e0`，而设备 erec 载体
`L=0x508` **几何上装不下**整个 waiter（`0x4e0+0x58=0x538 > 0x508`）。
⇒ 即使载体代码跑通，也永远覆盖不到 waiter。这解释了"从未进入写阶段"。

**B4（Critical）**：QEMU 上那 6 次 uid 0 走的是 **HKIP 位图写**（`GL_HKIP_BITMAP_WRITES`），
源码注释自己写着 "THIS IS NOT USABLE ON THE DEVICE"；而设备的 HKIP 分支
（`GL_HKIP_PID_ZERO`）**从未在任何日志里执行过一次**：
`grep -rl "hkip pid0" work/logs/` = **0**。

### 2.6 脚本/Makefile（`scripts.md`）— H7/H8/H9 均未真正修完

- H12（`device-run.sh` 门禁 + 双 argv）**确实修好了**；残留 mktemp 泄漏、dry-run 也建文件。
- H7：脚本措辞修了，**头文件没修**（见 A5）。
- H8：门是**坏的**（`SYSMAP` 未定义），一触发就崩。
- H9：只修了 print，**生成器仍写旧公式**。
- 新发现：`measure-carriers.py:111` 漏加 `f_fwrp` 栈帧 ⇒ 算出 `E-0x110`，
  而正确值是 `0x2d0`（与 `REFERENCE-TABLE.md:575-583` 的实测一致）⇒ reach 判据**假阳性**。
- `detect-ghostlock.py:120-125` 的"可疑地址→MEDIUM"判据恒不生效（`medium = medium or high` 且 high 此时为 False）。
- `Makefile:223` 的 `GL_HKIP_ONE_WRITE` 全仓库 **0 次引用**（注释声称的"一笔写"不存在）。

### 2.7 文档一致性（`docs.md`）— 数字互相打架

- **成功率有 4 套口径**：`4/7`、`5/7`、`5/9`、`2/7` 散落在 8 份文档里，无一标注统计区间。
  实测 `grep -c RECLAIM_HOLD gl-unixprobeq-r{24..32}` = `1,0,1,1,0,1,0,0,1`
  ⇒ r24–r30 是 **4/7**，r24–r32 是 **5/9**；**"5/7"在任何区间都不成立**，
  却在 `CURRENT-STATE.md:89`、`EVIDENCE.md:1028/1058` 各写一次。
- `CURRENT-STATE.md:33` 引用的 `work/logs/proof-edeadlk.log` **不存在**（实际在 `work/baseline/`）。
- 交付物 sha 无法追溯：同一二进制出现 3 个 sha，**无一与磁盘现状相符**。
- `notes/` 实际 13 份，`README:21/44` 仍写 10、`INDEX:20` 写 9。
- "8 目标全部编译通过"：那批二进制 mtime 18:38–18:39，而 `ghostlock.c` 之后被改过 4 次。

### 2.8 探针工具（`tools.md` / `tools.tsv`）— 141 个里只有 7 个真机只读安全

| class | 数量 |
|---|---|
| device-unsafe | **85**（critical 33 / high 19 / medium 33） |
| QEMU-only | 46 |
| device-safe-ro | **7** |
| archive | 3 |

- 唯一真机只读安全：`buddy_probe.c`、`ksym_check.c`、`miscmode.c`、`pagetype_probe.c`、
  `procmisc.c`、`stack_read.c`、`sysfs_dump.c`。
- `stamp_chain.c:127` 默认 poison lock `0xdead0000dead0000`，只有 `argv[2]=="safe"` 才换真锁；
  且全文无 `panic_on_oops` 检查 ⇒ 设备 `CONFIG_PANIC_ON_OOPS=y` 下命中即重启。
- `credpwn.c`/`privup.c` 用 QEMU 偏移 `0x8a8/0x6f0`，真机上打错字段。
- 130/141 是孤儿（Makefile 只引用 11 个 `.c`），但 `exploit/build/` 有 **223 个二进制**，
  含 `alias_test`、`credpwn`、`pan_test` 等孤儿 —— 这些"编出来没人负责"的二进制最易被误推真机。

---

## 3. 上一轮审查（`CODE-REVIEW-2026-12-14.md`）的复核结果

| 旧编号 | 旧结论 | 本轮复核 |
|---|---|---|
| C1 | pipe 在释放后才创建 | ✅ 修对了（但**前提本身错了**，见 A1） |
| C2 | 先盲写后验证 | ⚠️ 改成了恒 fail-closed（安全但 S2 永久不可用）；**新版改为 redirect+readback 自证，仍然 0 次命中** |
| C3 | fail closed 实际没关 | ✅ 真闭合（`gl_park_safe` + slide 门槛） |
| C4 | cleanup 越界附带写 | ✅ 真闭合（scrub 区） |
| C5 | init_cred 污染（待核实） | ✅ **本轮已用日志定死**（见 A4），且比旧描述更严重 |
| C6 | geom 校准不可用 | ✅ 成立（`do_sys_poll` 只回写 revents） |
| C7 | gl_write 不校验触发结果 | ⚠️ 只加了 `sched_setattr` 检查，**仍不足以判断写是否落地**（见 A2） |
| H1 | 设备目标缺 S2 | ✅ 成立 |
| H2 | 第二段 spray 用错载荷 | ✅ 成立（现 `:4246` 用 `g_xattr_payload`） |
| H4 | GL_SLOTS 无余量 | ✅ 8→16 已改（但 `GL_PAIR_COUNT=10` 反而**零余量**，见 A3） |
| H9 | measure-carriers 方向反了 | ⚠️ 只修了 print，生成器未修；且 `stamp.c` 用的是**错误的 optname**（见 2.2 P3） |
| H12 | device-run 参数/门禁 | ✅ 已修好 |

**chain 的两项独立结案（可直接关闭任务里的疑问）**
- **`0x5F8` vs `0x6F0` 没有混用**：传 `0x6F0` 的只有 2 个 QEMU 目标
  （`Makefile:160` `ghostlock-scap-full`、`:184` `ghostlock-scapq-full`），
  4 个设备目标全走默认 `0x5F8`。唯一真实的两套常量混用是**死宏
  `GL_LINK_SYSCTL_BOOTID`**（全仓库只有 `#define`，零引用，见 §2.6）。
- 附带写逐笔复核：`rb_right==0 && rb_left!=0` 走 Case 1，**恒落 `value+8`**
  （不是 +0x10）。真炸三处：`init_cred+8`（A4）、`mm->user_ns`（write1）、
  DIRECTMAP 路径的 `tgid`。

**旧审查漏掉/说错的**：
1. A1（kmalloc-16k 不存在）—— 旧审查完全没看出来，这是整条 S2 链的死因。
2. A3（伪 pair 复用）—— 旧审查的 H4 只看"量"，没看"同一对被复用两次"。
3. A4 的精确落点 —— 旧审查列为"待核实"，本轮用日志算定。
4. P3（`MCAST_MSFILTER` 不落栈）—— 旧审查完全没涉及。
5. `gen-target.py` 的 `SYSMAP` NameError —— 旧审查说"H8 已修"，实际门是坏的。

---

## 4. 建议修复顺序

**P0：先止血（在任何人再碰真机之前）**
1. 在 `README`、`notes/CURRENT-STATE.md`、`notes/DELIVERY.md` 顶部加一句硬警告：
   **"当前不存在能完成真机提权的二进制；S2/HKIP 链路为 fail-closed 死路。"**
   并修正"4 次 panic 重启"这类无日志支撑的表述。
2. 把 A5 里"设备目标缺 cred 偏移"的 2 个 Makefile recipe（`:245` `ghostlock-dsym`、`:253` `ghostlock-dev`）
   补上 `-DGL_OFF_REAL_CRED=0x7a8 -DGL_OFF_CRED=0x7b0 -DGL_OFF_MM_OWNER=0x328`，
   或直接删掉这两个目标（它们与 `-dev-nosym` 几乎重复且更危险）。

**P1：让"成功"有意义（不改架构就能做）**
3. `gl_write` 增加读回校验（A2）；载体 `-EFAULT` 视为硬失败。
4. `gl_write` 加"每对只用一次"的运行期断言（A3）。
5. `GL_PAIR_COUNT` 10 → 12/16，并给 `CHAIN_PROBE` 单独一对。

**P2：修复 S2 或放弃它**
6. **立刻关掉 S2 盲写**（`device.md` §7-1）：`rc=0` 而 readback 全 miss 时，
   那两次 redirect 是**对未知内核页的 8 字节写**，真机上就是 panic 源。
   在能自证命中之前，应改回 fail-closed。
7. 若保留 S2：候选地址**不能靠推导**，且必须先解决 buddy 合并
   （r17 已证 `order3 −65 / order4 +1`）。在合并面前"猜候选 + 事后自证"不可收敛。
8. 若放弃 S2：`device.md` §7-4 给了一个方向 —— 本内核 `task_pid_nr()` 就是
   `return tsk->pid;`（`sched.h:1698`），`pid`/`tgid` 在 `sched.h:1136-1137` **相邻**，
   理论上**一次 8 字节写可同时清 pid**，不需要 `bufs` 地址；但 VALUE 必须
   低 32 位为 0 且可解引用（4 GiB 对齐难题），且 `tgid` 偏移需在 `Image-hma` 交叉验证。
   **这是当前整条真机链的唯一缺口，也是最值得投入的方向。**

**P2.5：真机载体几何**
9. `ghostlock-devprobe`（`Makefile:119-120`）没有 mcast 覆盖 ⇒ 用 QEMU 的
   `GL_WAITER_OFF=0x380`，而设备 erec 载体 `L=0x508` 装不下设备 waiter
   （`0x4e0+0x58 > 0x508`）。要么给它加 mcast 覆盖（`0x98/0x108`），
   要么明确标注该目标不可上真机。
10. 把 `src/geom.c` 的 poll 校准器链进设备目标（当前未链接，见 C6），
    真机只做校准、不做写 —— 但注意 `do_sys_poll` 只回写 `revents`（偏移 6），
    现有的"整块回拷"假设不成立，校准器本身需要重写。
11. 加编译期硬断言，防止"设备二进制混用 QEMU 常量"（例如把
   `GL_OFF_REAL_CRED` 的默认值改成编译错误，强制每个目标显式传）。

**P3：修复工具链的一致性**
8. `gen-target.py`：定义 `SYSMAP`，默认数据源改成设备 kallsyms，`build/System.map` 只能写 `*_qemu.h`。
9. `measure-carriers.py`：修 `f_fwrp` 漏帧 + `--write` 模板；`carriers.h` 重新生成或删除。
10. `target_hma_al00.h`：把 `[D]` 标注改成真实来源，或拆成 `*_qemu.h` / `*_device.h`。
11. 探针工具分目录：`qemu-only/`、`device-ro/`、`archive/`，并给 20+ 个写 `panic_on_oops=0`
    却不检查写入结果的工具加 fail-closed。

---

## 5. 已确认正确、可以保留的部分

- 漏洞成因分析（`remove_waiter()` 清 `current->pi_blocked_on`）与 exploit 全链前提 ✅
- `gl_write` 的 rb_erase 语义与内核源码逐字一致，QEMU 的 `WRITE-LANDED` 证据可信 ✅
- 零符号 slide 捕获（`slide = leaked - GL_LINK_RT_SCHED_CLASS`）与五个派生地址链路自洽 ✅
- 设备常量（`rt_sched_class`/`init_cred`/`random_table`/`empty_zero_page`/`hkip_*`）
  与 `work/ota/Image-hma.kallsyms` **全部一致** ✅
- `GL_BOOTID_SLOT = 0x148`：按 `struct ctl_table`（`include/linux/sysctl.h:117-128`，
  arm64 无 PREL32，`procname 0x0 / data 0x8 / maxlen 0x10 / mode 0x14 / child 0x18 /
  proc_handler 0x20 …` ⇒ `sizeof = 0x40`），`random_table[5].data = 5*0x40+0x08 = 0x148` ✅ 正确
  （`random.c:2214-2221` 确认 index 5 = boot_id；chain.md 另用镜像 `.rela.dyn` 做过独立验证，
  但那条依赖既存分析、未在本轮重跑，这里只把源码推导记为已确证）
- mcast 载体 `GL_CARRIER_MCAST`（optname 46 = `MCAST_JOIN_SOURCE_GROUP`）
  的落栈推导（`ip_sockglue.c:1060-1075`）✅ 正确
- pipe 字节写 `gl_bytezero` 的 merge 分支算术 ✅ 正确
- `skb_shared_info = 320` ✅ 正确
- 110 项偏移回归的**数量**对得上（58+5+45+2）✅（但值的来源是 QEMU，见 A5）

---

## 6. 附录：分报告与证据索引

| 文件 | 主题 | 主要发现数 |
|---|---|---|
| [`ksrc.md`](ksrc.md) | 内核源码级断言复核（1329 行） | 20 条，含 **2 条推翻项目核心假设** |
| [`prim.md`](prim.md) | 写原语 glstage/stamp/carriers | 2 Critical / 6 High / 4 Medium / 3 Low |
| [`groom.md`](groom.md) | SLUB groom / S2 / spray | 11 条（2 Critical） |
| [`chain.md`](chain.md) | 零符号链 / cred / HKIP / cleanup（398 行） | 三条独立证明"真机不可达" |
| [`scripts.md`](scripts.md) | scripts/ + Makefile + 设备头文件 | 17 条（S1–S17） |
| [`docs.md`](docs.md) | 文档-代码-日志一致性（499 行） | 27 条（D01–D27） |
| [`device.md`](device.md) | 真机可行性静态归因（627 行） | 4 条硬阻塞 B1–B4 |
| [`tools.md`](tools.md) / [`tools.tsv`](tools.tsv) | 141 个探针分类 | 85 unsafe / 46 QEMU-only / 7 safe / 3 archive |

**8 个分报告合计约 4,600 行**，全部标注了各自的行号锚点版本（审查期间
`ghostlock.c` 被并发修改 4 次，见文首版本说明）。

复现所有数字的关键命令见各分报告的「证据」小节；`docs.md` §8 另附可复现的只读命令清单。
