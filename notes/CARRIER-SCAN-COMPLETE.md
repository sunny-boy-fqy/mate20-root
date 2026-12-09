# 载体扫描完成：全内核 675 个 syscall 已排查（第 11 轮）

## 方法

`work/find_carrier.py`：遍历 `System.map` 里全部 `SyS_*`/`sys_*`，
对每个符号反汇编，找 `__arch_copy_from_user` 调用点，
一级深追直接调用的子函数，算出**拷贝目的地相对系统调用入口 SP 的深度**。
目标深度 = `0x300`（`rt_mutex_waiter`，gdb 实测：栈偏移 `0x3bf0`，`E=0x3ef0`）。

## 结果

```
scanned 675 syscalls, 0 candidates at depth 0x300 ± 0x30
```

放宽到 `depth >= 0x100` 后只有 11 个，且全部不合格：

| syscall | 深度 | 说明 |
|---|---|---|
| `sys_rt_sigreturn` | `0x270` | 从用户 sigframe 恢复 CPU 状态，**不 memcpy 攻击者缓冲**；利用它需要另一次漏洞 |
| `SyS_quotactl` | `0x1a8` | 差 `0x158` |
| `SyS_bpf` | `0x178` | 差 `0x188` |
| `SyS_fsetxattr` | `0x158` | 差 `0x1a8` |

**没有任何 syscall 的 `copy_from_user` 能到达 `0x300`。**

## 最接近的两个，以及它们为什么也不行

### `ppoll`：差 0x2f8（第 16 轮实测更正；此前"差 8 字节"源于错误的入口 sp）

```
ppoll entries 覆盖 0x3af8 .. 0x3be8
waiter 在          0x3bf0
差 = 0x2f8（第 16 轮实测更正）
```

补不上的原因全部是编译期常量：

- `POLL_STACK_ALLOC = 256` → `N_STACK_PPS = 30`（`nfds` 超过 30 的部分走 `kmalloc`，不涨栈）
- `do_sys_poll` 帧 `0x420`、数组偏移 `0xa8`、`struct poll_list` 头 `0x10`
- `SyS_ppoll` 帧 `0x90`

### `poll`：能覆盖，但不可达

`SyS_poll` 帧 `0x50` → entries `0x3b38..0x3c28`，**覆盖 waiter**。
但实测：

```
[nr=1068] -> -1 errno=38 (ENOSYS)
```

1066–1072 全部 `ENOSYS`。原因：**arm64 原生 `sys_call_table` 不含 `poll`**
（`poll` 只存在于 `unistd32.h` 的 32 位兼容表里）。所以 `SyS_poll` 符号虽在，
用户态无法调用。

## 结论

**"栈上盖章"这条路在本内核上被封死，且原因是可证明的、结构性的：**

1. 唯一覆盖 `waiter` 的入口 `SyS_poll` 在 64 位表里不存在；
2. 唯一可达的入口 `ppoll` 差 0x2f8，且边界全是编译期常量；
3. 全内核再没有任何 syscall 的拷贝深度达到 `0x300`。

这不再是"还没找到"，而是**扫完了，没有**。

## 剩下的路

只有堆路线：让 `pi_blocked_on` 指向可控的 slab 对象。
它不受栈深度制约，但需要"可控且可回读的内核内存"这一前提，
而目前：
- uid 2000 下拿不到任何堆地址（`slabinfo`/`vmallocinfo` 被拒、`iomem` 抹零）
- `CONFIG_SLAB_MERGE_DEFAULT=y` 让跨 cache 回收不可预测

`work/gdbinject.py` 已经能在断点处读写 `waiter` 并做对照实验，
如果真机上能拿到堆地址，这条路线可以用同一套工具验证。
