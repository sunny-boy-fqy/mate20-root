# 多层调用链扫描（第 12 轮）

第 11 轮只追了一层调用。本轮 `work/deep_carrier.py` 追到 **4 层**，
把每一层的帧大小累加，才算 `copy_from_user` 的真实深度。

## 结果：找到了三个"接近 0x300"的深拷贝

```
depth=0x2d8  via SyS_prctl > prctl_set_mm > prctl_set_auxv
depth=0x324  via SyS_sendmmsg > __sys_sendmmsg > ___sys_sendmsg > get_compat_msghdr
depth=0x314  via SyS_recvmmsg > __sys_recvmmsg > ___sys_recvmsg > get_compat_msghdr
```

**这是 11 轮以来第一次出现"深度落在 0x300 附近"的候选。** 之前一层扫描
给出的是 0 个。

## 逐个核实

### `prctl` 的 auxv：深度算得对，但**两条路都进不去**

> 补记：深度 `0x2d8` 本身没问题（见下），但实测发现**根本到不了那个拷贝点**。

| 入口 | 实测 | 原因 |
|---|---|---|
| `PR_SET_MM_MAP` / `MAP_SIZE` | `EINVAL` | `# CONFIG_CHECKPOINT_RESTORE is not set`，`prctl_set_mm_map()` 整段被编译掉 |
| `PR_SET_MM_AUXV` | uid 2000 实测 **`EPERM`** | `if (!capable(CAP_SYS_RESOURCE)) return -EPERM;`（CapEff=0 后被拒，已实测） |

uid 2000 两个都进不去，所以 `prctl_set_auxv` 的 336 字节拷贝**对非特权进程不可达**。
即使可达，也还差 `0x28`。

#### 深度推导（保留作为记录）

源码 `kernel/sys.c`：

```c
static int prctl_set_auxv(struct mm_struct *mm, unsigned long addr, unsigned long len)
{
        unsigned long user_auxv[AT_VECTOR_SIZE];     /* 42 * 8 = 336 字节 */
        if (len > sizeof(user_auxv)) return -EINVAL;
        if (copy_from_user(user_auxv, (const void __user *)addr, len))
                return -EFAULT;
        user_auxv[AT_VECTOR_SIZE - 2] = 0;           /* 末 16 字节被强制清零 */
        user_auxv[AT_VECTOR_SIZE - 1] = 0;
        ...
}
```

反汇编实测（本机 vmlinux）：

| 函数 | 帧 |
|---|---|
| `SyS_prctl` | `0xb0` |
| `prctl_set_mm` | `0xc0` |
| `prctl_set_auxv` | `0x1a0` |

缓冲区在 `prctl_set_auxv` 的 `sp+0x38`（`add x0, sp, #0x38` 后接
`__arch_copy_from_user`）。累加：

```
E = 0x3ef0
dest = E - 0xb0 - 0xc0 - 0x1a0 + 0x38 = 0x3c18
waiter = 0x3bf0
=> prctl 的缓冲区落在 waiter 上方 0x28，差 0x28
```

**方向是对的（比 waiter 深），但差 0x28 且不可调**：帧大小、缓冲区偏移、
`AT_VECTOR_SIZE` 全是编译期常量。

其它限制：
- `PR_SET_MM_MAP` 的 auxv 拷贝长度是寄存器传入的 `auxv_size`，
  可以小于 336，但**起始地址**不变；
- 末 16 字节会被 `AT_NULL` 覆盖，即 `waiter+0x50..+0x5f` 保不住
  （正好是 `prio`/`deadline`，本来也不需要）。

### `sendmmsg` / `recvmmsg`：`0x314/0x324`，但拷的是 `compat` 结构

`get_compat_msghdr` 只在 32 位兼容路径上，且拷贝的是固定大小的
`struct compat_msghdr`（几十字节），不是可控的大缓冲。
64 位进程根本走不到。

## 结论

12 轮下来，**能到 0x300 附近的载体一共只有 3 个，全部不可用**：

| 载体 | 深度 | 不可用原因 |
|---|---|---|
| `SyS_poll` | 覆盖 `0x3bf0` | `__NR_poll`=ENOSYS（arm64 原生表无 poll） |
| `SyS_ppoll` | `0x3ee8` | 差 0x2f8（第16轮实测更正） |
| `prctl` auxv | `0x3c18` | 差 0x28，**且非特权不可达**（CHECKPOINT_RESTORE=n / 需 CAP_SYS_RESOURCE） |
| `sendmmsg`/`recvmmsg` | `0x314/0x324` | 仅 32 位兼容路径，拷固定小结构 |

**栈上盖章：已穷尽。** 不是没找到，是三个候选全部差一点点且都不可调。

---

## 第 15 轮复核：几何修正后 prctl 反而"看起来可用"，但实测仍 EPERM

用实测锚点（`SyS_futex` 入口 sp = 栈内 `0x3ec0`，waiter = `0x3bf0`）重算，
目标深度是 **`0x2d0`** 而不是 `0x300`。按此重扫：

```
depth=0x2d8  via SyS_prctl > prctl_set_mm > prctl_set_auxv
```

只有这一个候选。`0x2d8` 对应的缓冲区起点是 `stack+0x3be8`，
而 waiter 在 `stack+0x3bf0` —— **偏移仅 8 字节，落在 336 字节缓冲区内。**

一度以为找到了可用载体。但实测：

```
[c2] uid=2000  PR_SET_MM_AUXV -> -1 errno=1 (EPERM)
```

`prctl_set_mm()` 里 `if (!capable(CAP_SYS_RESOURCE)) return -EPERM;`，
setuid(2000) 后 `CapEff=0000000000000000`，所以被拒。

（中途我用 opt=13 测出"成功"，那其实是 `PR_SET_MM_EXE_FILE`，
`PR_SET_MM_AUXV` 的正确值是 **12**。用 12 再测即 EPERM。）

**结论不变：栈上盖章在本内核上确实没有可用载体。**
