# HMA-AL00 内存态 root 项目

> 华为 Mate 20 (HMA-AL00) / Kirin 980 / HarmonyOS 4.0.0 / Linux 4.14.116
> 目标：**不解 bootloader 锁**，纯内存态提权，重启回滚
> 漏洞：**GhostLock (CVE-2026-43499)** —— futex PI `remove_waiter()` UAF

---

## 现在到哪一步了

- **原厂内核已在 QEMU 跑到用户态**（稳定，零 panic）
- **`-EDEADLK` 回滚 + 悬空 `pi_blocked_on` 稳定复现**
- **KASLR slide 已解决**：uid 2000 下 `/proc/kallsyms` 仍给真实地址
- **写原语已证实**：内核解引用了我们填进 `rt_waiter.lock` 的值
- **提权（uid=0）未完成** —— 卡在"地址已知 ∩ 内容可控 = ∅"

### 已证实的写原语（第 21 轮）

载体：`erecovery_write_event_user`（`/dev/hwlog_exception`，`ioctl 0xad01`），
1288 字节栈拷贝落在 T 自己的栈上，缓冲区偏移 `0x380` 正好覆盖悬空 waiter。

只改 `waiter->lock` 的 8 字节，内核崩溃地址精确跟随：

| 填入 `lock` | 内核报错地址 | PC |
|---|---|---|
| `0` | `00000000` | `_raw_spin_trylock+0x1c` |
| `0xdead0000dead0000` | `dead0000dead0000` | `_raw_spin_trylock+0x1c` |
| `0xdead0000dead1111` | `dead0000dead1111` | `_raw_spin_trylock+0x1c` |

内核做的两级解引用（反汇编 + 实测吻合）：

```
x24 = *(u64 *)(A + 0x10)     ; A = 我们控制的 lock 值
x0  = *(u64 *)(x24 + 0x38)
```

详见 [notes/WRITE-PRIMITIVE-PROVEN.md](notes/WRITE-PRIMITIVE-PROVEN.md)、
[notes/DEREF-CHAIN.md](notes/DEREF-CHAIN.md)。

### 卡在哪：地址 × 内容 的交集为空

要让 walk 干净走完、进而产生写入，需要 A 处 0x40 字节**内容可控**且**地址已知**。
四类候选全部实测排除（第 23 轮）：

| 候选 | 地址已知 | 内容可控 |
|---|---|---|
| 线程内核栈 | ❌ | ✅ |
| `add_key` payload | ❌ | ✅ |
| `unix_sock` | ✅ | ❌ |
| 静态 `.data`（扫 0x408610 字节） | ✅ | ❌ |

### 正在走的路：futex 桶计时侧信道（第 24–25 轮）

参考实现不靠任何泄露接口，而是用 **`KernelSnitch`**：
私有 futex 的哈希键是 `(current->mm, address, 0)`，桶号由 `mm` 决定；
拥塞一个桶后，同桶地址的 `FUTEX_WAKE` 会慢 20~35 倍。

已在本机跑通（`exploit/tools/ksnitch.c`）：

```
A: pile=69168ns (22.5x)   scan -> 7 个慢地址
B: 拆掉 pile -> 同一批地址 2080ns     (快)
C: 重建 pile -> 同一批地址 171208ns   (又慢)      <- 三相确认通过
对照: 200 个随机地址中 0 个慢                     <- 信号是地址特定的
```

**第 26 轮：哈希模型已用 gdb 真实值校准。**
读到的真实参数：`futex_hashsize = 0x400`、`futex_hash_bucket` 64 字节、
key 用**页对齐地址**（`address -= address % PAGE_SIZE`）+ `addr%PAGE` 作 initval。

```
jhash2(0x75ba0e00, 0xffffffc0, 0x485000, 0, 0x9ea) & 0x3ff == 630
内核实际返回的桶号                                          == 630   ✅
```

交替对照：拥塞期间 pile 慢 10~14 倍，其它三个地址纹丝不动 ——
信号确实与地址相关。

**未解决**：爆破 `mm` 仍 0 解，需在同一次运行内取得
`(mm, pile, confirmed[])` 三元组后才能定位。

完整清单见 **[notes/OFFLINE-STATUS.md](notes/OFFLINE-STATUS.md)**。

---

## 从哪里开始读

| 想了解 | 读这个 |
|---|---|
| **进展 / 证据 / 还没做什么** | **[notes/OFFLINE-STATUS.md](notes/OFFLINE-STATUS.md)** ← 先读 |
| **各 syscall 栈帧几何（实测）** | [notes/CARRIER-GEOMETRY.md](notes/CARRIER-GEOMETRY.md) |
| 内核算过哪些补丁、为什么 | [work/PATCHES.md](work/PATCHES.md) |
| 全部实测数据与结论 | [notes/REPORT.md](notes/REPORT.md) |
| 参数对照表 | [notes/GHOSTLOCK-PARAM-TABLE.md](notes/GHOSTLOCK-PARAM-TABLE.md) |

---

## 快速开始

```bash
# 一键看状态
bash scripts/status.sh

# 启动原厂内核到用户态（TCG，约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 带 payload 启动
TIMEOUT=250 bash scripts/boot-offline.sh exploit/build/stamp_chain

# 从 cmdline 给 payload 传参，免重打 initramfs
TIMEOUT=180 bash work/qb.sh "0xe0"
```

### 改内核后必须重跑

```bash
python3 scripts/verify-offsets.py          # 110 项设备偏移回归
python3 scripts/measure-carriers.py --write # 重算栈帧几何，刷新 carriers.h
python3 scripts/gen-target.py               # 刷新符号偏移
```

这三步是硬约束：`carriers.h` 和 `target_hma_al00.h` 里的数字都是
**编译器产物**，重编一次就可能变；脚本是唯一的真相来源。

---

## 已经证明的东西

| 项 | 证据 |
|---|---|
| 原厂内核能到用户态，`hw_futex_pi_enabled=1`，8 核 | `work/baseline/qemu-boot-ok.log` |
| 110 项关键结构体偏移与设备一致 | `python3 scripts/verify-offsets.py` |
| `-EDEADLK` 回滚可稳定复现（3/3） | `work/baseline/proof-edeadlk.log` |
| 超时能把 waiter 拉回用户态（信号不行） | `work/baseline/proof-timeout-unblock.log` |
| slide 可由 `kallsyms` 直接得到（uid 2000） | `work/logs/kres3.log` |
| 内核沿悬空 `pi_blocked_on` 走进 walk 并崩在 `waiter->lock` | `work/logs/scan_0x58.log` |
| **栈上盖章能命中 waiter** | ✅ `erecovery` 载体，偏移 `0x380`（第 21 轮） |
| **内核解引用我们填的 `waiter->lock`** | ✅ 三组值 → 三个精确匹配的崩溃地址 |

---

## 还没做的（离"能 root"还差这些）

1. **缺"地址已知 ∩ 内容可控"的内核对象** —— 有了它才能让两级解引用
   干净走完。四类候选已全部实测排除，见
   [notes/ADDRESS-CONTENT-GAP.md](notes/ADDRESS-CONTENT-GAP.md)
2. **页回收原语** —— 现在 fake waiter 只能落在**栈**上（生命周期极短）。
   需要把 mm 的 order-3 slab 释放掉、用 AF_UNIX 3776 字节 skb 抢回来。
   前提是先拿到 `mm` 地址；正在用 futex 桶计时侧信道攻这一步（第 24–25 轮，
   三相确认已通过，`mm` 爆破模型尚未对齐）。
3. **`rb_erase_cached` 写原语** —— 有了持久 fake waiter 之后才谈得上。
4. **提权** —— `pid=0` 绕过 HKIP，`real_cred/cred = init_cred`。
5. **端到端 uid=0**。

参考实现的体量是 3900~4000 行，且大量依赖真机时序标定；这部分没有捷径。

---

## 必须真机才能定的事情

- 真机 clang9+LTO 的栈帧几何（虽然本机已用工具测出，真机要再测一次，
  `scripts/measure-carriers.py` 的思路可以照搬，但需要在真机上取 vmlinux）
- 竞态时序（TCG 时钟 ≠ 真机）
- HKIP / HHEE 的 EL2 行为（QEMU 走软件位图）

---

## 目录

```
scripts/        启动、测量、回归、状态
exploit/        exploit 源码（include/ + src/ + tools/）
notes/          文档：状态、几何、报告、参数表
work/           日志、补丁说明、baseline 证据
build/          内核构建产物（勿删，5816 个 .o 支撑增量编译）
refs/           参考实现
toolchain/      aarch64 交叉工具链
```
