# 第 27 轮核心发现：线性映射基址被随机化，之前所有 `mm` 搜索都扫错了区间

> 这是本轮最重要的一条。它解释了第 24-26 轮以及本轮前 18 次运行
> **为什么 mm 爆破永远失败**，而且失败得很"干净"——总是 `best=2/N`。

---

## 现象

每一轮 KernelSnitch 的侧信道都是健康的：

```
[ks] A: made=128 pile=79200 empty(before)=2092 (37.9x)
[ks] B: empty=2056 pile=79200 -> pile torn down
[ks] C: made=128 pile=85452 (39.9x)
[ks] C: confirmed: 13
[ks] best=2/13 mm=0xffffffc001dead80       <- 永远是这个形状
```

三相确认通过、候选地址横跨几十 MB、C 相 pile 重建成功，
但**恢复出的 mm 永远只能满足 2 条约束**，而且落点总在
`0xffffffc0001xxxxx` 这种靠近内存区底部的位置。

每换一批候选，确认数在 5~15 之间波动，`best` 始终是 2。
这不是"测量质量差"，是模型参数用错了。

## 根因

`ksnitch` 搜索 mm 用的是命令行传入的区间。启动脚本一直传：

```
glargs=0xffffffc000000000,0xffffffc080000000
```

这来自 `arch/arm64/include/asm/memory.h`：

```c
#define VA_BITS       (CONFIG_ARM64_VA_BITS)      /* = 39 */
#define PAGE_OFFSET   (UL(0xffffffffffffffff) - (UL(1) << (VA_BITS - 1)) + 1)
                      /* = 0xffffffc000000000 */
```

**但这是编译期常量，不是运行期真值。** 这个厂商内核在启动时把整个
线性映射平移了。内核自己会打印真值，从 109 次 boot 的日志里收集
`memory  :` 那一行：

```
memory  : 0xffffffc000000000 - 0xffffffc080000000      <- nokaslr
memory  : 0xffffffd580000000 - 0xffffffd600000000      <- r27q
memory  : 0xfffffff180000000 - 0xfffffff200000000      <- ksym 那次
memory  : 0xfffffffec0000000 - ...                     <- 观测到的最大基址
```

统计 109 个不同值：

| 属性 | 结果 |
|---|---|
| 最小 | `0xffffffc000000000` |
| 最大 | `0xfffffffec0000000` |
| 全部 1 GiB 对齐 | ✅ |
| 可能基址数 | **252** |

也就是说：**硬编码的 `0xffffffc0...` 只有在加了 `nokaslr`、
且重定位恰好落在最低端时才正确。**

### 为什么之前的"验证"没发现

`work/logs/ksnitch-qemu-mm-verified.log` 那两次成功的运行，
cmdline 里都带着 `nokaslr`：

```
console=... nokaslr glargs=0xffffffc000000000,0xffffffc080000000
```

`nokaslr` 把线性映射钉在 `0xffffffc000000000`，所以那两次的搜索区间
恰好是对的，`MM_LEAKED` 也确实正确（8 条约束 8/8 命中，独立 oracle
`work/ks-oracle.c` 复核通过）。

而**本轮所有不带 `nokaslr` 的运行**，搜索区间与真实线性映射
**完全没有交集**：

```
搜索区间   : 0xffffffc000000000 .. 0xffffffc080000000
真实映射   : 0xffffffd580000000 .. 0xffffffd600000000
交集       : NONE
```

在这样的区间里暴力搜索，最好情况就是随机命中 2 条约束，`best=2/N`
是**必然结果**，与侧信道质量和候选质量都无关。

## 修法

`exploit/tools/ksnitch.c` 不再信任调用方传的区间，改为枚举
**全部 252 个 1 GiB 对齐的候选基址**（每个扫 2 GiB）：

```c
#define KS_LINEAR_BASE_MIN  0xffffffc000000000ull
#define KS_LINEAR_BASE_MAX  0xfffffffec0000000ull
#define KS_LINEAR_BASE_STEP 0x40000000ull      /* 1 GiB */
#define KS_LINEAR_SIZE      0x80000000ull      /* 2 GiB RAM */
```

主循环对每个基址起 4 个 worker 线程扫描，**一旦某个 mm 满足全部约束
立即提前退出**：

```c
if (best_count == ncons) {
    printf("[ks] full match at base %#llx after %u/%u bases\n", ...);
    break;
}
```

总计算量 252 × 2 GiB / 896 B ≈ 6 亿次哈希，4 线程分担；
正常情况会在扫到真实基址时立刻停止。

## 验证数据（修前 / 修后）

修前（r27q，健康的三相确认但不带 nokaslr）：

```
[ks] C: confirmed: 13
[ks] best=2/13 mm=0xffffffc001dead80       <- 落在错误区间，必然错
```

修后：见 `work/logs/ks-standalone-r27r.log`（本轮运行中）。

## 附带修掉的三个真实 bug

这一轮在找上面这条根因的过程中，先修掉了三个各自独立、
都能用日志数字对上的缺陷：

| # | 缺陷 | 证据 |
|---|---|---|
| 1 | `drop_pile()` 只 `usleep` 不 `join`，未退出的线程在重建 pile 后继续等同一地址，C 相测的是空桶 | C 相 4550ns vs 空桶 2140ns；修后 87636ns (42.6x) |
| 2 | 空桶基线在 pile 建好之后才测，把 128 线程争抢 CPU 的成本算进基线 | `empty=4708`（脏）vs `2080`（干净），阈值从 3120 涨到 7062 |
| 3 | 扫描每页塞 1024 个相邻 4 字节槽，`KS_SCAN=16384` 只覆盖 16 页/64KB，产生"邻近页也慢"的假碰撞 | 候选挤在 4 个相邻页/36KB；修后横跨 53MB/13 个远隔页 |

另外两处判据修正：

- B 相原先只复测 A 相最慢的 16 个地址，改为复测**全部**慢地址
  （220/223 都会"变快"，排序无法区分真碰撞与噪声）
- C 相判据由绝对阈值改为 **pile 的 10%**，因为真碰撞的
  `ns3/pile` 实测落在 12%~88%，空桶只有 3%

---

## 方法论教训

**"侧信道工作正常"不等于"搜索结果有意义"。**
本轮前十几次运行里，A/B/C 三相全部健康（pile 30-40x、teardown 干净、
重建成功、候选横跨几十 MB），唯独搜索区间是错的。
如果一个结论每次都以同一种"接近但不对"的方式失败，
应该先怀疑**输入参数**，而不是继续调判据。
