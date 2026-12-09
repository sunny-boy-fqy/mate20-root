# 第 27 轮：KernelSnitch 哈希模型独立验证通过

> 本轮做了一件前 26 轮没做的事：**把哈希模型当成可证伪的命题去验证**，
> 而不是只复述它。

---

## 验证方法

`/tmp/verify2.c`（逻辑已固化进本文档）用**三组互相独立的向量**检查：

```c
ks_hash(mm, addr) = jhash2([mm_lo, mm_hi, page_lo, page_hi], 4, addr % 4096)
                    & (futex_hashsize - 1)
```

### 向量 1：gdb 真值（来自 `notes/KERNELSNITCH-WORKS.md`）

gdb 在 `hash_futex` 断点处直接读到内核的输入与返回桶号：

```
mm = 0xffffffc075ba0e00   addr(page) = 0x485000   offset = 0x9ea
内核返回的桶号 = 630        hashsize = 0x400
```

代入模型：

```
ks_hash(0xffffffc075ba0e00, 0x4859ea) & 0x3ff = 630   ✅ PASS
```

### 向量 2：8 个三相确认地址必须同桶（来自 `work/logs/ksnitch-qemu-mm-verified.log`）

那次运行 `best=8/8`，报告的 `mm=0xffffffc075660e00`。把 8 个候选地址
逐个代入：

```
0x7fab8902b0 -> 893     0x7fa8fc0c30 -> 893
0x7faa1bbc08 -> 893     0x7faca22f40 -> 893
0x7fa8edf528 -> 893     0x7fac73f828 -> 893
0x7fa8e66160 -> 893
0x7faac60130 -> 893
=> 8/8 全部落在 893 号桶                            ✅ PASS
```

**这是最强的一条证据**：8 个地址是独立测出来的，模型的预测全部命中。

### 向量 3：被拒绝的 15 条约束确实不自洽（来自 `work/logs/reclaim-r27g.log`）

`reclaim-r27g` 里 `best=2/15`，mm 被拒。扫描整个 2GB 线性映射：

```
能同时满足的约束数上限 = 3/15
（分布：0 条 2379402 个 mm，1 条 17277 个，2 条 67 个，3 条 12 个）
=> 不存在满足全部 15 条的 mm，拒绝是正确的          ✅ PASS
```

**这条验证说明拒绝逻辑是对的**，不是哈希模型错。

三组向量全部通过。模型本身可信。

---

## 那为什么 r27e/f/g/h 一直失败？—— 是测量质量，不是模型

对照成功与失败的运行，差别只有两个数字：

| 运行 | 线程数 | pile 耗时 | 减速 | scan nslow | 结果 |
|---|---|---|---|---|---|
| `ksnitch-qemu-mm-verified.log` | 128 | **75380ns** | **34.0x** | **749** | 8/8 确认，mm 通过 |
| `reclaim-r27g.log` | 512 | 35300ns | 16.7x | 1849 | 15 条互相矛盾 |
| `reclaim-r27f.log` | 128 | 17456ns | 8.5x | 1854 | 2 条，拒绝 |
| `reclaim-r27h.log` | 128 | 27520ns | 13.1x | 1852 | 1 条，拒绝 |

成功那次 `nslow=749`，失败的都在 1850 左右 —— **超过一半的扫描地址被判成"慢"**，
候选集自然全是噪声。注意 `r27f` 和 `r27h` 也是 128 线程，所以线程数不是唯一变量。

### 找到的真正变量：fork 时机

`mm_reclaim_probe` 原先把 `post`(36) 和 `seeds`(16×36=576) 共 **612 个子进程**
放在 KernelSnitch **测量期间** fork 出来（见修改前的第 472、486 行）。
612 个 runnable task 挤在 8 个 TCG vCPU 上，直接把测时基线抬高、抖动放大。

参考实现 `refs/ghostlock-hlk-al00/exploit/ghost1.c` 是反过来的：
`ks_worker(g_leak)` 先把 mm 拿到，之后才 fork seeds（见该文件 3508 行附近）。

### 修法

把 `post` 与 `seeds` 的 fork **移到 leak 成功之后**。
这两个 slab 只服务于后续的 free 阶段（决定 SLUB 是否真的丢弃目标 slab），
对 leak 本身没有几何作用，移后不影响正确性。

见 `exploit/tools/mm_reclaim_probe.c` 里的长注释。

---

## 另一处被本轮推翻的东西

上一轮我加过一条判据 `ns3 * 2 > ns1`（要求 C 相回到 A 相同量级的慢速），
**那是错的**，已撤销：

```
成功运行里 0x7fab8902b0: ns1=48448  ns2=4240  ns3=66076   <- ns3 > ns1
成功运行里 0x7fa8e66160: ns1=40180  ns2=4148  ns3=66188   <- ns3 > ns1
gdb 验证那轮           : ns1=67420  ns2=4252  ns3=7864    <- ns3 << ns1，但 mm 是对的
```

`ns3/ns1` 的比值取决于重建 pile 后的 settle 时间和线程调度，
**不是稳定判据**。真正稳定的判据是"ns3 明显大于空桶基线"，
再加"恢复出的 mm 必须重现全部约束"。

---

## 当前状态

| 环节 | 状态 |
|---|---|
| 哈希模型 | ✅ 三组独立向量验证通过 |
| 拒绝假 mm 的逻辑 | ✅ 验证过（15 条不自洽时正确拒绝） |
| 页回收前置：`cma=0` | ✅ 见 [ROUND27-RECLAIM-BLOCKERS.md](ROUND27-RECLAIM-BLOCKERS.md) |
| 页回收前置：groom 顺序 | ✅ 已修（本轮） |
| 端到端 mm 泄漏（在 groom 环境内） | ⏳ 等本轮修复后的运行结果 |
| 页回收 DISCARD → skb 反占 | ❌ 未跑通 |
