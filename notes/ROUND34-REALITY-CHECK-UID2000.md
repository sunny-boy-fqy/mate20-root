# 第 34 轮（重要修正）：以 root 测出的能力，大部分在 uid 2000 下不成立

## 一、发现的时机

前几轮所有突破——线性映射别名、`panic_on_oops` 关闭、`/dev/kmsg` 读日志、
`/proc/self/pagemap` 取 PFN——都是**以 uid 0 跑的**。

原因是 `scripts/qemu-init.c` 是 initramfs 的 PID 1，它直接
`execve("/exploit", ...)`，所以探针天然是 root。而真实设备上攻击者是
uid 2000（`ksnitch.c` 里就有 `setgid(2000); setuid(2000);`，正是为了模拟）。

`exploit/tools/uid_test.c` 把这件事一次性查清楚了：

```
[ut] uid before = 0
[ut] uid after  = 2000
[ut] /dev/kmsg                     fd=-1  Operation not permitted
[ut] /proc/self/pagemap            fd=-1  Permission denied
[ut] /proc/kallsyms                fd=3   OK
[ut] /proc/self/stack              fd=-1  Permission denied
[ut] /proc/slabinfo                fd=-1  Permission denied
[ut] /proc/sys/kernel/panic_on_oops fd=3  OK（可读）
[ut] /sys/kernel/slab/mm_struct/shrink fd=-1 Permission denied
[ut] /dev/hwlog_exception          fd=-1  No such file or directory
[ut] panic_on_oops writable as uid2000: Permission denied
```

## 二、这意味着什么

| 原语 | uid 0 | uid 2000（真实场景） | 影响 |
|---|---|---|---|
| `/dev/kmsg` | ✅ | ❌ EPERM | 读不到 `memory  :`（线性基址）、读不到 OOPS 的 `task.stack` |
| `/proc/self/pagemap` | ✅ | ❌ EACCES | **取不到 PFN → 线性别名 невозмо** |
| `/proc/self/stack` | ✅ | ❌ EACCES | 拿不到内核栈回溯 |
| `/proc/slabinfo` | ✅ | ❌ EACCES | 读不到 slab 统计 |
| `panic_on_oops` 可写 | ✅ | ❌ EACCES | 关不掉 panic，一崩就死 |
| `/dev/hwlog_exception` | ✅ | ✅ **OK** | 载体可用（见第四节修正） |
| `/proc/kallsyms` | ✅ | ✅ **OK** | 唯一在 uid 2000 下仍然可用的 |

**只有 `/proc/kallsyms` 在 uid 2000 下可用**（`kptr_restrict=0`，
所以它给出真实地址）。

## 三、必须诚实收回的结论

第 33、34 轮那几条"突破"全部建立在上表左列（uid 0）之上：

1. **线性映射别名** —— 需要 `pagemap` 取 PFN，uid 2000 下拿不到。
   而且需要 `/dev/kmsg` 取 `linear_base`，同样拿不到。
2. **`panic_on_oops = 0`** —— uid 2000 下不可写，所以一崩就 panic，
   连"一次 OOPS"的余裕都没有。
3. **从 OOPS 日志读 `task.stack`** —— 需要 `/dev/kmsg`，不可用。
4. **`shrink` 排空 per-CPU 链表** —— sysfs 节点不可写。

也就是说：**这些机制在机制层面是真的（实验确实做出来了），
但在真实威胁模型下都够不着。** 这必须写清楚，否则会把项目带向错误的方向。

## 四、修正：`/dev/hwlog_exception` 其实可用（这是好消息）

第一版审计报 `ENOENT`，但那是我自己的 bug：测试里用
`mknod("/tmp/hw", ...)` 重新建节点，而 uid 2000 没有 `CAP_MKNOD`，
建节点失败，`open` 自然 `ENOENT`。

initramfs 里**本来就**有 `/dev/hwlog_exception`（`mknod -m 666`，
见 `scripts/mk-initramfs.sh`），直接打开它即可。重测：

```
[ut] /dev/hwlog_exception   fd=3  OK
[ut]   ioctl(0xad01) -> 0    （成功）
```

**uid 2000 下这条 1288 字节栈载体完全可用，ioctl 也返回成功。**
这是整个写原语的根基，它的存活含义很大。

## 五、修正后的真实能力清单（uid 2000）

| 能力 | 状态 |
|---|---|
| `/proc/kallsyms` 读全局符号地址 | ✅ |
| KernelSnitch 泄漏 `mm_struct` 地址 | ✅（前几轮在 uid 2000 下实测成功 4/4、7/7、8/8） |
| `-EDEADLK` 制造悬空 `pi_blocked_on` | ✅（纯 futex，不需要权限） |
| 1288 字节栈覆盖载体 | ✅ 实测 uid 2000 下 `open` + `ioctl(0xad01)` 都成功 |
| 线性映射别名 | ❌ 需要 pagemap + kmsg |
| `panic_on_oops=0` | ❌ |
| OOPS 日志读栈地址 | ❌ |
| 写原语的"任意目标"模式 | ❌（依赖别名） |

## 六、下一步必须调整方向

之前所有"提权"设想都建立在"能拿到一个内核可写地址"上，而拿到它的手段
（别名、kmsg、pagemap）在 uid 2000 下都不成立。

所以真正要解决的问题回到：

> **只用 `/proc/kallsyms` + 纯 futex 行为 + 侧信道，
> 如何得到一个可写的内核地址？**

`kallsyms` 能给出所有**全局符号**的地址（`init_task`、`init_cred`、
`modprobe_path`、`core_pattern`、各种 `.data` 变量）。这些都是**已知地址**。
缺的只是"内容可控"那一半 —— 而这一半必须来自别处
（悬空 waiter 在栈上，但栈地址拿不到）。

这正是第 30-32 轮那个死结的原样。本轮的价值是把"看似已经突破"的假象
拆掉了：那些突破依赖 root，而攻击者不是 root。


## 七、修正后的结论：不是"全军覆没"，而是"少了两条路"

把两版审计合起来，uid 2000 下的真实能力是：

### 还活着（这是基础）

| 能力 | 依据 |
|---|---|
| `/proc/kallsyms` 读**全局符号**地址 | 实测 `fd=3 OK`（`kptr_restrict=0`） |
| `/dev/hwlog_exception` + `ioctl(0xad01)` | 实测 `fd=3 OK`、`ioctl -> 0` |
| 1288 字节内核栈覆盖 | 上一条的直接结果 |
| 纯 futex PI 制造悬空 `pi_blocked_on` | 无需任何权限 |
| KernelSnitch 泄漏 `mm_struct` 地址 | 前几轮在 uid 2000 下 4/4、7/7、8/8 |

### 死掉了

| 能力 | 原因 |
|---|---|
| 线性映射别名（地址已知 ∩ 内容可控） | 需要 pagemap + kmsg |
| `panic_on_oops = 0` | 不可写 |
| 从 OOPS 日志读 `task.stack` | 需要 /dev/kmsg |
| `shrink` 排空 per-CPU 链表 | sysfs 不可写 |
| "一次 boot 多次尝试" | 一崩就 panic |

### 所以第 33 轮的"突破"该怎么定位

线性别名那套**在机制上是真的、也确实做出来了**，但它依赖 root 才有的
两个读取点，因此**不能用于真实攻击**。它的价值在于：证明了
`*(*(A+0x10)+0x18) = waiter->lock` 这条写链的语义、以及断言可以被满足。
这些认识仍然有效，只是**不能再指望用别名页去承载 A**。

于是"内容可控的内核地址"仍然只能来自**内核栈**（载体写得进去），
而栈地址仍然只能靠侧信道或泄漏拿到 —— 回到第 30-32 轮那个死结，
但这次是带着"写链语义已经完全清楚"回来的。

## 八、下一步（收窄到一个具体问题）

已知：
- 载体能把任意 1288 字节写进**自己线程的内核栈**（uid 2000 下也可用）
- 写链是 `*(*(A+0x10)+0x18) = waiter->lock`，`A` 必须指向那 1288 字节里
- `A` 需要是**内核地址**

所以问题精确化为：**在没有 pagemap / kmsg / OOPS 的前提下，
如何知道自己内核栈的地址？**

之前试过的路子：
- `/proc/<tid>/stack` → uid 2000 下 EACCES
- `stat` 的 `kstkesp` → arm64 为 0
- KernelSnitch → 只能测 `mm`，不测栈
- 跨 boot 预测 → 散布 1.3 MiB，不可行

一个尚未试的方向：**KernelSnitch 的哈希输入是 `(mm, address)`**。
如果能让它去测"某个内核地址是否与我们的 pile 同桶"，
原则上可以二分搜索内核地址空间。但这需要内核地址参与哈希，
而 ste 的地址是我们自己 mmap 的 —— 目前的设计只反推 `mm`。
值得重新审视能否把待测地址从"用户页地址"换成"内核地址"。

## 九、KernelSnitch 能否扩展到内核地址（结论：不能）

第 8 节末尾提到一个待试方向："KernelSnitch 的哈希输入是 `(mm, address)`，
若能把待测地址从用户页换成内核地址，原则上可二分搜索内核地址空间。"

读了 `kernel/futex.c: get_futex_key()` 之后这条路被明确堵死：

```c
address -= key->both.offset;

if (unlikely(!access_ok(rw, uaddr, sizeof(u32))))   /* 用户地址范围检查 */
        return -EFAULT;

if (!fshared) {                                     /* FUTEX_PRIVATE_FLAG */
        key->private.mm = mm;
        key->private.address = address;
        get_futex_key_refs(key);
        return 0;                                   /* 不查页表 */
}
```

两点关键事实：

1. **私有 futex 只做 `access_ok` 就返回，完全不查页表** —— 所以
   `address` 可以是一个**尚未映射**的用户地址（这正是 KernelSnitch
   能"探测"任意用户地址同桶的前提）。
2. 但 `access_ok` 在 arm64 上是 `__range_ok(addr, size)`，它拿
   `current_thread_info()->addr_limit`（用户态 = `TASK_SIZE`）做上界比较。
   **内核地址直接越界，返回 `-EFAULT`，哈希根本不会发生。**

所以内核地址无法进入 `jhash2` 的输入，KernelSnitch 只能反推 `mm`，
无法用于搜索内核地址空间。这条路到此为止。

## 十、第 34 轮净结论

本轮做的是**校准**，而不是又一层"突破"：

1. **查清了真实威胁模型**（uid 2000）下哪些原语还活着。
   结论：载体设备、`ioctl(0xad01)`、`/proc/kallsyms`、纯 futex、
   KernelSnitch（mm 泄漏）都活着；`/dev/kmsg`、`pagemap`、
   `/proc/*/stack`、`slabinfo`、`shrink`、`panic_on_oops` 写全部死掉。
2. **收回了第 33 轮"线性别名"那条突破的实战价值**（机制为真、但用不了），
   同时保留了它带来的认识：写链语义、断言可满足。
3. **用一次不崩模式证明了写原语确实执行**（`*(target+0x20)==A` 时
   walk 走完、零 OOPS）。
4. **排除了 KernelSnitch 扩展到内核地址的可能**（`access_ok` 挡死）。

至此，"内容可控的内核地址"仍然只能来自内核栈，而栈地址的取得方式
在 uid 2000 下只剩侧信道一条路，且已确认 futex 侧信道不适用。

**这是一个真实的卡点，需要新的想法，而不是继续跑实验。**
