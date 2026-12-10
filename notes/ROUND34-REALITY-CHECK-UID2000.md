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
| `/dev/hwlog_exception` | ✅ | ❌ ENOENT | **1288 字节载体可能也打不开** |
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

## 四、`/dev/hwlog_exception` 这一条尤其要重查

日志里 `open("/dev/hwlog_exception")` 返回 `ENOENT`，而 `/proc/misc` 里
`hwlog_exception minor=118` 确实存在。原因是我 `mknod` 到 `/tmp/hw` 时
uid 已经是 2000，`mknod` 失败（没有 CAP_MKNOD），所以 `open` 自然 ENOENT。

而 `erecovery_write_event_user` 这条 1288 字节栈载体是整个写原语的根基。
如果 uid 2000 连设备节点都建不出来、也打不开，
那么**写原语在真实场景下同样不成立** —— 除非设备上 `/dev/hwlog_exception`
本来就存在且对 uid 2000 / group log 可写（真机很可能如此，
因为 hwlog 是给用户态日志服务用的）。

这一点本轮无法在 QEMU 里验证（initramfs 是我们自己搭的），
必须记为**真机待验项**。

## 五、修正后的真实能力清单（uid 2000）

| 能力 | 状态 |
|---|---|
| `/proc/kallsyms` 读全局符号地址 | ✅ |
| KernelSnitch 泄漏 `mm_struct` 地址 | ✅（前几轮在 uid 2000 下实测成功 4/4、7/7、8/8） |
| `-EDEADLK` 制造悬空 `pi_blocked_on` | ✅（纯 futex，不需要权限） |
| 1288 字节栈覆盖载体 | ⚠️ 取决于真机上 `/dev/hwlog_exception` 的权限 |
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
