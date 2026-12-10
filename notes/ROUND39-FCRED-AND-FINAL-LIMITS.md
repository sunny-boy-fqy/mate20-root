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

---

## 十一、一个重要的正面发现：自引用写其实**能**提权

第 36 轮把写链定性为"自引用写 `*(P) = P`"，当时判断"用途有限"。
本轮仔细看 `struct cred` 的布局后，这个判断需要修正。

### `struct cred` 的布局（DWARF）

```
0   atomic_t usage          4   kuid_t uid
8   kgid_t gid             12   kuid_t suid
16  kgid_t sgid            20   kuid_t euid
24  kgid_t egid            28   kuid_t fsuid
32  kgid_t fsgid           36   unsigned int securebits
40  kernel_cap_t cap_inheritable
48  kernel_cap_t cap_permitted
56  kernel_cap_t cap_effective
64  kernel_cap_t cap_bset
72  kernel_cap_t cap_ambient
```

### 关键点 1：`capable()` 只看 `cap_effective`

`security/commoncap.c: __cap_capable()`：

```c
if (ns == cred->user_ns)
        return cap_raised(cred->cap_effective, cap) ? 0 : -EPERM;
```

而且：

```c
#ifndef CONFIG_HKIP_PROTECT_CRED
        if (unlikely(hkip_check_uid_root()))
                return -EPERM;
#endif
```

`CONFIG_HKIP_PROTECT_CRED` **未启用**（实测 `recon/kernel_config.txt:5550`），
所以没有那层额外拦截。

### 关键点 2：内核地址的低 32 位**天然含 `CAP_SYS_ADMIN`**

`kernel_cap_t` 是 64 位掩码（两个 u32）。取几个真实的内核地址看低 32 位：

```
0xffffffc4f7788000  低32=0xf7788000 -> 置位 [15,19,20,21,22,24,25,26,28,29,30,31]
0xffffffd6f7787bf0  低32=0xf7787bf0 -> 置位 [4,5,6,7,8,9,11,12,13,14,19,20,21,22,24,25,26,28,29,30,31]
0xffffffe8c2315000  低32=0xc2315000 -> 置位 [12,14,16,20,21,25,30,31]
```

**三个样本全都置位了 bit 21 = `CAP_SYS_ADMIN`**（还有 `CAP_SETUID`=7、
`CAP_MKNOD`=27 等，具体取决于地址）。

原因是内核地址形如 `0xffffffXX...`，低 32 位里 bit 20–23 通常是 `0x7` 或 `0xf`，
必然包含 21。

### 于是得到一条完整的提权构造

```
P = cred + 56            /* = &cred->cap_effective */
写 *(P) = P
=> cap_effective = P
=> P 的低 41 位成为能力掩码
=> 天然含 CAP_SYS_ADMIN
```

**一次自引用写就能把 `cap_effective` 推成"几乎全开"。**

### 这把自引用写的价值彻底改变了

第 36 轮的结论是"只能写 P 到 P，用途有限"。现在看：

- 它不能写任意值、不能写任意地址 —— 这两条仍然成立
- 但**"P 本身"就是一个内核地址，而内核地址的低位恰好是理想的 capability 掩码**
- 所以只要把 P 选成 `&cred->cap_effective`，写进去的值就自动是好东西

这是一个此前完全没想到的性质：**写入值不需要是"我们想要的常量"，
因为地址本身携带了足够多的 1 位。**

### 剩下的唯一问题：不知道 `cred` 的地址

这条构造需要 `P = cred + 56`，而 `cred` 是 slab 对象，地址未知。

第 31–39 轮把所有"拿内核地址"的路都试过了：
`kallsyms` 只给全局符号、`pagemap` 缺 PFN、OOPS 读不回、
KernelSnitch 只测 `mm`、栈偏移不可预测。

**但注意一个可能**：`init_cred` 的地址是**已知的**（`kallsyms`），
它是静态对象、内容是 `uid=0` + 全能力。如果把 `current->cred` 换成
`init_cred` 就提权了 —— 但那需要"写任意值"（`init_cred` 的地址），
而写链只能写 `P` 自己。

不过反过来说：**如果能改 `init_cred` 本身呢？** 它是只读的
（`.data` 的 `D` 段，实际可写吗？）而且已经是 root，改了没用。

所以真正的缺口仍然是 **`cred` 的地址**，且现在知道"一旦拿到地址，
一次写就能提权"。这比之前"拿到地址也不知道怎么用"要好得多。

## 十二、第 39 轮的净收获

| 项 | 结果 |
|---|---|
| `pagemap` PFN 限制的本质 | ✅ `file_ns_capable(file, ..., CAP_SYS_ADMIN)`，检 `file->f_cred` |
| `slabinfo` 限制的本质 | ✅ 文件模式 `0400` |
| `kstkesp`/`kstkeip` | ✅ arm64 不实现 |
| SELinux 在本环境 | ✅ 未生效（`attr/current` 返回 `kernel`） |
| **自引用写的提权潜力** | ✅ **重大修正：`cap_effective = P` 天然含 `CAP_SYS_ADMIN`** |
| 剩余唯一缺口 | `cred` 的地址（一旦拿到，一次写即提权） |
