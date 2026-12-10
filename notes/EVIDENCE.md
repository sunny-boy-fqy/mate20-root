# 实测证据索引

> 本文件只收录**有日志/反汇编/源码依据**的结论，每条给出来源文件。
> 结论过期或相互矛盾的，以本文件为准；历史轮次文档仅作过程记录。

---

## 一、靶场与环境（已验证）

| 结论 | 依据 |
|---|---|
| 华为 HMA-AL00 原厂内核（4.14.116）可在 QEMU TCG 跑到用户态，8 核，`hw_futex_pi_enabled=1` | `work/baseline/qemu-boot-ok.log` |
| 110 项关键结构体偏移与设备一致 | `python3 scripts/verify-offsets.py`（110/110） |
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

| 思路 | 结论 | 依据 |
|---|---|---|
| 用户空间 fake `rt_mutex` | PAN 拦截（PTE 有效但 AP 禁 EL1） | R31 |
| 静态 `.data` 构造两级链 | 0 处命中 | R32 |
| 跨 boot 预测栈偏移 | 散布 1.3 MiB（≈84 个 16 KiB 步长） | R31-CORRECTION |
| 一次 boot 多次 OOPS | 第一次即 RCU stall 拖死整机 | R32 |
| OOPS 横幅从 tty 读回 | 不进 tty 输入队列（40 秒零命中） | R37 |
| `syslog(2)` 读内核日志 | EPERM（`dmesg_restrict=1`） | R37 |
| `/dev/kmsg` 读 OOPS | uid 2000 EPERM | R34 |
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
