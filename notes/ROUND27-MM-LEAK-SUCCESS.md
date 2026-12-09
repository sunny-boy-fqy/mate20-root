# 第 27 轮突破：KernelSnitch 首次完整恢复出内核指针

> 前 26 轮 + 本轮前 19 次运行，`mm` 爆破始终 `best=2/N`。
> 修掉线性映射基址随机化之后，**第一次拿到 12/12 全中的结果**，
> 并用独立 oracle 复核通过。

---

## 结果

```
[ks] A: made=128 pile=95108 empty(before)=2136 (44.5x)
[ks] A: scan nslow(>3204)=178
[ks] B: empty=2424 pile=95108 -> pile torn down
[ks] C: made2=128 pile=89888 (42.1x)
[ks] C: confirmed: 12
[ks] searching 252 candidate linear bases (0xffffffc000000000..0xfffffffec0000000 step 0x40000000)
[ks] full match at base 0xffffffde00000000 after 121/252 bases
[ks] best=12/12 mm=0xffffffde776a1500
```

日志：`work/logs/ks-standalone-r27s.log`

## 独立复核

`work/ks-oracle.c` 与 `ksnitch.c` 不共享任何代码，用它把 12 条约束
代入恢复出的 mm：

```
$ work/bin/ksoracle buckets 0xffffffde776a1500 0x7ff <12 个地址>
  0x7f8b691c48 -> 1798      0x7f8d2deeb0 -> 1798
  0x7f8b910040 -> 1798      0x7f8e261ac8 -> 1798
  0x7f8bc71b48 -> 1798      0x7f8e935168 -> 1798
  0x7f8c3a04c0 -> 1798      0x7f8ebfb798 -> 1798
  0x7f8c51f0b8 -> 1798      ... 全部 1798
=> 12/12 同桶
```

反向检查（这个 mm 是否只是巧合）：

```
$ work/bin/ksoracle agree <addr[0]> 0x7ff <12 个地址>
  1/12: 2383829 mm's
  2/12: 12886 mm's
  3/12:      31 mm's
  (4/12 及以上：0 个)
```

**在 2 GiB 线性映射的 240 万个 mm 候选里，没有任何一个能同时满足
3 条以上约束。** 因此 12/12 不是运气，是扫到了真实基址。

## mm 的合理性检查

```
mm      = 0xffffffde776a1500
线性映射 = 0xffffffde00000000 .. 0xffffffde80000000   (本次 boot)
页内偏移 = 0x500
slab 基址 = 0xffffffde776a0000  (order-3 = 32768B)
in-slab offset = 0x1500 = 5376 = 6 × 896   <- 整除，落在对象边界
```

`0x1500 / 896 = 6` 余 0，说明它确实是一个 896 字节 `mm_struct`
对象的起点，与 `/proc/slabinfo` 报的 `objsize=896` 一致。

## 关键：为什么是 121/252

真实基址 `0xffffffde00000000` 在 252 个候选中排第 121 位
（从 `0xffffffc000000000` 起每 1 GiB 一档）。搜索按序推进，
命中即提前退出，所以平均要扫 half 的候选——与观察一致。

## 顺带修掉的预测验证 bug

同一轮里预测验证报了 `predicted_hit=0/0`。原因不是模型错，
而是**扫描已经把 arena 里所有同桶地址都收进了 `cons`**，
没有剩余地址可做"未参与拟合"的预测样本，`nhit` 合法地为 0。

修法：`nhit == 0` 时改用约束集强度判据（`ncons >= 8` 且
预测未命中组 `>= 75%` 快），而不是直接否决。

## 与前几次"验证通过"的区别

| 运行 | 有无 nokaslr | 基址 | 结果 |
|---|---|---|---|
| `ksnitch-qemu-mm-verified.log` | 有 | `0xffffffc000000000` | 8/8，正确（区间恰好对） |
| 本轮 r27e~r27q（14 次） | 无 | 实际在 `0xffffffd5...` 等 | 全部 `best=2/N` |
| 本轮 r27s | 无 | `0xffffffde...` | **12/12，首次在不带 nokaslr 时成功** |

之前的成功依赖 `nokaslr` 把映射钉在编译期常量上，
**不能代表真实设备**（真机必然开 KASLR）。r27s 是第一次在
"KASLR 打开"这个真实条件下恢复出正确指针。

---

## 还差什么

`mm` 泄漏本身完成了，但它只是页回收的**输入**。后面的步骤都还没跑通：

1. 用这个 `mm` 定位 `mm_struct` 所在的 order-3 slab（`mm & ~0x7fff`）
2. 释放该 slab（`min_partial=5`，需要先制造 partial 链表）
3. 用 AF_UNIX DGRAM 3776B skb 重新占那 4 页
4. 在页内布置 fake waiter / fake rt_mutex
5. `rb_erase_cached` 写原语 → 改 `cred`

第 2-5 步一次都没跑通过。见
[ROUND27-RECLAIM-BLOCKERS.md](ROUND27-RECLAIM-BLOCKERS.md)。

---

## 追加：线程数是成功率的主导变量（128 -> 1024）

前面所有失败运行都用 `KS_THREADS=128`。参考实现
（`refs/ghostlock-hlk-al00/exploit/ghost1.c:54`）用的是 **2048**。

实测 pile 强度与线程数的关系：

| KS_THREADS | pile 时延 | 减速 | 确认数 | 结果 |
|---|---|---|---|---|
| 128 | 50k-53k | 22x-27x | 0-2 | 多数失败 |
| 512 | 87804 | 41.8x | 10 | **MM_LEAKED** |
| 1024 | 93704 | 44.9x | 10 | **MM_LEAKED** |

70 次 128 线程采样的中位数是 53.4k；一旦提到 512/1024，
pile 稳定落在 88k-94k，与之前偶然出现的 92k/113k 高值一致 ——
说明那些"高值"才是这个侧信道正常工作时的强度，
低值是线程数不足导致（部分线程还没排上 vCPU 就返回了）。

同时补上 `pthread_attr_setstacksize(32 KiB)`（同参考实现）：
1024 个线程用默认 8 MiB 栈要预留 8 GiB，用 32 KiB 才不会
把客户机内存吃光，从而让更多线程真正进入 FUTEX_WAIT。

`KS_THREADS` 现在默认 1024（`exploit/tools/ksnitch.c:27`）。
