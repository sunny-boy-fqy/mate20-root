# 第 39 轮：`file->f_cred` 解释了全部权限现象，并确认三条硬限制

## 一、承接上轮的教训

第 38 轮发现"整堵墙是 `dumpable`"，并留下一条方法论：
**凡是判过"不可用"的接口，都要回头问"真的是权限不够，还是自我限制"。**
本轮按这条做，逐个核实到内核源码里的那一行。

## 二、`pagemap` 的 PFN：真的需要 `CAP_SYS_ADMIN`，但检查的是 `f_cred`

源码（`fs/proc/task_mmu.c`）：

```c
pm.show_pfn = file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN);
```

而 `file_ns_capable()`（`kernel/capability.c:448`）：

```c
if (security_capable(file->f_cred, ns, cap) == 0)
        return true;
```

用的是 **`file->f_cred`**，也就是**打开这个文件时的凭证**，不是当前进程的。

实测（`exploit/tools/pfn_final.c`）：

```
[pf] as root:      entry=0x8100000000042302 pfn=0x42302
[pf] uid after = 2000 (fd kept from root)
[pf] via kept fd:  entry=0x8100000000042302 pfn=0x42302 (n=8)
[pf] fresh fd:     entry=0x8100000000000000 pfn=0
```

**先以 root 打开的 fd，降权到 uid 2000 之后照样能读到真实 PFN。**

这条对真实攻击没有直接用（攻击者不可能先用 root 打开 fd），但它解释了一个
很关键的一般性事实：**内核里大量"权限检查"检的是文件的打开凭证，不是
当前进程的凭证。** 所以"我在降权后打不开它"并不等于"这个接口对我永久关闭" ——
要看有没有办法在降权前就拿到那个 fd，或者有没有别的进程替我们打开。

## 三、`slabinfo`：纯粹的权限位限制

```c
#define SLABINFO_RIGHTS (S_IWUSR | S_IRUSR)     /* 即 0400 */
proc_create("slabinfo", SLABINFO_RIGHTS, NULL, &proc_slabinfo_operations);
```

`slabinfo_open()` 里没有任何检查，拒绝发生在文件模式上（`0400`，只有 root）。
**这条是真限制，没有绕过空间。**

## 四、`/proc/self/stat` 的 `kstkesp` / `kstkeip` 确实是 0

`work/logs/mp-test.log` 里 `/proc/self/stat` 的完整输出解出来：

```
字段 26 startcode  = 4194304           (0x400000，用户态)
字段 27 endcode    = 4667809           (用户态)
字段 28 startstack = 548972524528      (用户态栈)
字段 29 kstkesp    = 0
字段 30 kstkeip    = 0
```

arm64 不填这两个字段（它们只为部分架构实现）。**没有内核栈信息。**

## 五、`numa_maps` 在这个内核上不存在

```
[mp] === /proc/self/numa_maps (fd=-1 No such file or directory)
```

`CONFIG_NUMA` 未开启。所以"从 NUMA 接口拿物理位置"这条路本来就不存在。

## 六、`smaps` 系列不含地址泄露

`/proc/self/smaps` 与 `smaps_rollup` 都能读（uid 2000 + dumpable），
但内容只有用户态 VMA 的范围与统计，没有物理帧号、没有内核地址。

## 七、`/proc/self/attr/current` 返回 `kernel`

```
[mp] === /proc/self/attr/current (fd=3 OK)
[mp]     kernel
```

说明 SELinux 在本环境里没有生效（返回的是"kernel"而非某个 SELinux 域）。
这印证了此前"日志里没有 avc denied"的观察：**本环境没有 SELinux 拦截**，
所有拒绝都来自常规 DAC/capability 检查。

真机上 SELinux 处于 enforcing，可能会额外限制一些东西 —— 这是本环境
无法验证、但已知存在的差异。

## 八、第 39 轮净结论

把"读内核地址"的三条候选路逐条核实到源码：

| 路 | 限制的本质 | 能否绕过 |
|---|---|---|
| `pagemap` 的 PFN | `file_ns_capable(file, ..., CAP_SYS_ADMIN)`，检 `f_cred` | 只有在降权前拿到 fd 才行（真实攻击不可用） |
| `slabinfo` | 文件模式 `0400` | 否 |
| `/proc/*/stat` 的 `kstkesp` | arm64 不实现 | 否 |
| `numa_maps` | `CONFIG_NUMA` 未开 | 否 |
| SELinux | 本环境未生效 | —（真机可能不同） |

至此可以确定地说：**在本环境里，uid 2000 拿不到任何内核内存地址**
（除了 `/proc/kallsyms` 给的静态符号地址，以及 KernelSnitch 侧信道给的
`mm_struct` 地址）。

## 九、但 `f_cred` 这个发现值得往一个方向想

既然权限跟"谁打开的 fd"绑定，那有没有一个**持有 root 凭证的文件描述符**
是攻击者能间接利用的？

- `/dev/hwlog_exception` 是 initramfs 里 `mknod -m 666` 建的，uid 2000 能开，
  但打开时的 `f_cred` 就是 uid 2000 自己 —— 拿不到额外能力
- 真正有用的是"由 root 进程打开、但 fd 能被我们继承"的文件。
  本环境里 PID 1 是 qemu-init，它 `execve` 了 exploit 本身，
  所以**exploit 继承的 fd 就是 PID 1（root）打开的**！

这一条值得实测：**如果 `qemu-init` 在 `execve` 之前打开了某个 fd 并让它
可继承（不带 `O_CLOEXEC`），那 exploit 就持有一个 root 凭证的 fd。**

不过回到 objective：真实设备上不存在"PID 1 帮我们预先打开 fd"这种情况。
这条只能解释本环境，不能算作攻击能力。

## 十、下一步

本环境的读取面已经核实到底。要继续推进 objective，只有两种可能：

1. **真机上存在本环境没有的差异**（SELinux 策略、额外的设备节点、
   厂商 proc 接口），需要真机才能验证
2. **换一条不需要"读内核地址"的提权路线**。第 36 轮证明写链是自引用写
   `*(P)=P`；如果存在某个"把 P 写成 P 自己就等于提权"的目标
   （例如某处 self-pointer 完整性检查、空链表判定），就不需要读也不需要
   任意值。这是唯一不依赖读通道的方向，也是最该认真想的
