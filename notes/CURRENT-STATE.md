# 当前状态与下一步（第 25 轮结束时）

> 本文档取代 `notes/NEXT.md` 的时效性。权威细节见
> [OFFLINE-STATUS.md](OFFLINE-STATUS.md)，本文只给"现在到哪、下一步做什么"。

---

## 一句话

**写原语已证实**，但还没把它变成能改 `cred` 的任意写；
缺的不是技巧，而是"地址已知 ∩ 内容可控"的那个内核对象。

---

## 已经稳的东西（可复现）

| 能力 | 证据 |
|---|---|
| 原厂内核在 QEMU 跑到用户态 | `work/baseline/qemu-boot-ok.log` |
| 110 项结构偏移对得上 | `scripts/verify-offsets.py` → 110/110 |
| `nokaslr` 下 slide=0，vmlinux 符号可直接用 | `notes/GDB-OBSERVATION.md` |
| gdb 观测基础设施 | `work/gdbwatch2.py`、`work/gdbinject.py` |
| `-EDEADLK` + 悬空 `pi_blocked_on` | 多轮复现 |
| **栈上 1288 字节覆盖悬空 waiter** | `exploit/tools/erec_carrier.c` |
| **内核解引用我们填的 `waiter->lock`** | 三组值 → 三个精确匹配的崩溃地址 |
| futex 桶计时侧信道 | `exploit/tools/ksnitch.c`，三相确认通过 |
| KASLR slide | `/proc/kallsyms` 在 uid 2000 下给真实地址 |

## 关键几何（全部实测，不是推算）

```
rt_mutex_waiter 在 task 自己内核栈的 stack+0x3bf0
系统调用入口 sp 在 stack+0x3ec0        -> waiter 深度 0x2d0
rt_mutex_waiter 布局（pahole + 实测）:
   tree_entry 0x00 | pi_tree_entry 0x18 | task 0x30 | lock 0x38
   major_prio 0x40 | major_only 0x44 | qos 0x48 | vip_prio 0x4c
   prio 0x50 | deadline 0x58         size 96

erecovery 载体:
   SyS_ioctl 0x40 + do_vfs_ioctl 0x90 + erecovery_ioctl 0x10 = 0xe0
   erecovery_write_event_user 帧 0x540, 缓冲区 sp+0x30, 长度 1288
   缓冲区起点深度 0x5f0 -> 覆盖 [0xe8,0x5f0] -> waiter 在偏移 0x380
```

## 内核做的两级解引用（写原语的核心）

```
x24 = *(u64 *)(A + 0x10)      ; A = waiter->lock（我们控制）
x0  = *(u64 *)(x24 + 0x38)
```

要让它不崩、干净走完，需要 A 处内容可控且地址已知。

## 四类候选，已全部排除

| 候选 | 地址已知 | 内容可控 | 排除依据 |
|---|---|---|---|
| 线程内核栈 | ❌ | ✅ | `/proc/<tid>/{stack,syscall,personality}` 均 EPERM；`stat` 的 `kstkesp`=0 |
| `add_key` payload | ❌ | ✅ | `/proc/keys` 只给序列号 |
| `unix_sock` | ✅ | ❌ | 字段全为标量/内核指针 |
| 静态 `.data` | ✅ | ❌ | 扫 0x408610 字节，满足两级链的 0 处 |

安全开关：`kptr_restrict=0`、`perf_event_paranoid=3`、`dmesg_restrict=1`、
`SLAB_FREELIST_RANDOM=y`、`SLAB_MERGE_DEFAULT=y`、`PANIC_ON_OOPS=y`。

## 已验证：futex 桶计时侧信道可泄露 `mm`

参考实现（`refs/ghostlock-hlk-al00/exploit/ghost1.c`）不用任何泄露接口，
而是靠 `KernelSnitch` 侧信道拿 `mm`，再走页回收把 `mm_struct` 那一页换成
可控的 `AF_UNIX` skb 数据。

在 QEMU 的 `nokaslr` 启动中，GDB 直接观察 `hash_futex` 的 key 得到实际
`current->mm`。同一轮 `ksnitch` 搜索结果与该值完全相同，8/8 个三相确认地址
命中 pile 桶；另取 48 个预测碰撞地址和 48 个非碰撞地址做交叉检查，结果为
8/8 慢、48/48 快。可复核日志：
[ksnitch-qemu-mm-verified.log](/home/fangqiyu/projects/mate20-root/work/logs/ksnitch-qemu-mm-verified.log)
和 [ksnitch-gdb-mm-verified.log](/home/fangqiyu/projects/mate20-root/work/logs/ksnitch-gdb-mm-verified.log)。

本轮实测：

```
A: empty=2220ns, pile=75380ns (34.0x), scan 16384 页
B: pile 拆掉后，确认地址恢复到约 4.1–4.2us
C: 重建 pile 后，8 个候选升到约 40–67us
GDB current->mm 与 ksnitch 结果均为 0xffffffc075660e00
```

QEMU 上 `futex_hashsize=2048`。`ksnitch` 会从 `/proc/slabinfo` 读取 `mm_struct`
cache 几何，再扫 arm64 高地址区间中的 slab 对象。全区间结束地址用 `0` 表示
`2^64`，避免 `start + span` 回绕成 0 后搜索被跳过。QEMU 全区间复跑也得到
`MM_LEAKED=0xffffffc075665780`，见
[ksnitch-qemu-full-va-range.log](/home/fangqiyu/projects/mate20-root/work/logs/ksnitch-qemu-full-va-range.log)。
HMA-AL00 的只读 `/proc/slabinfo` 报告 stride 896B、36 objects/slab、8 pages/slab。
QEMU 的 `slab_class_probe` 发送 64 个 3776B AF_UNIX datagrams 后，`dma-kmalloc-4k`
active 对象数增加 56，排空后回落；`kmalloc-4k` 计数不变。手机 `/proc/slabinfo`
也有 `dma-kmalloc-4k` cache。喷射计数应跟踪这个 cache。

## 下一步

1. **[本机可做]** 实现并验证页回收：设备 `/proc/slabinfo` 报告
   `mm_struct` cache stride 896B / 36 obj / order 3，
   用 `AF_UNIX` DGRAM 3776B 载荷重占该页。
2. 把验证过的页内 fake waiter 接入当前 HMA 利用链，继续验证写原语和
   `cred` 替换。端到端 root 尚未完成。
3. 完成 QEMU 侧链路后再准备真机验证；本项目当前没有在手机上运行 exploit。

## 方法论备忘（避免重犯）

- 每条结论必须有**对照运行**（去掉输入后必须不同）。
- 跨运行的地址不能混用（每次 boot 的 mmap / 栈地址都变）。
- 函数内相对深度 ≠ 入口相对深度，加调用链帧才算。
- 参考实现的几何参数是按**它的**内核测的，不能照搬
  （本内核 MCAST 走 `memdup_user`，根本没有栈缓冲）。
