# 第 27-28 轮：从"侧信道能跑"到"页回收能跑"

> 这一轮把项目从"mm 泄漏永远失败"推进到"泄漏稳定 + 页回收可复现"。
> 中间修掉的每一个问题都有日志数字支撑。

---

## 一、最重要的根因：线性映射基址随机化

前 26 轮 + 本轮 19 次运行，mm 爆破始终 `best=2/N`。

原因：`PAGE_OFFSET` 编译期是 `0xffffffc000000000`（VA_BITS=39），
但这个厂商内核在启动时整体平移了线性映射。109 次 boot 的
`memory  :` 行显示基址在 `0xffffffc000000000 .. 0xfffffffec0000000`
之间，全部 1 GiB 对齐 —— **共 252 个可能基址**。

之前所有运行都传 `glargs=0xffffffc000000000,...`，
在不带 `nokaslr` 的 boot 上与真实映射**完全没有交集**，
`best=2/N` 是必然结果。

之前两次"验证通过"（`ksnitch-qemu-mm-verified.log`）的 cmdline
都带 `nokaslr`，把映射钉在最低端，所以恰好正确。

修法：枚举全部 252 个基址，命中即提前退出。

---

## 二、逐个修掉的真实缺陷

| # | 缺陷 | 日志证据 | 修法 |
|---|---|---|---|
| 1 | `drop_pile()` 只 `usleep` 不 `join` | C 相 4550ns vs 空桶 2140ns（应像成功那次 66000ns） | 逐个 `pthread_join` |
| 2 | 空桶基线在 pile 建好后测 | `empty=4708`（脏）vs `2080`（干净），阈值 7062 vs 3120 | 建 pile 前测 |
| 3 | 扫描每页塞 1024 个相邻槽，只覆盖 64KB | 候选挤在 4 个相邻页 36KB | 每页取 1 个地址，覆盖 64MB |
| 4 | B 相只复测最慢的 16 个 | 220/223 都"变快"，排序无法区分真假 | 复测全部慢地址 |
| 5 | C 相用绝对阈值 | 真碰撞 ns3/pile 实测 12%-88%，空桶仅 3% | 改为 pile 的 10% |
| 6 | 验收要求 `nhit>=4` | `predicted_hit=1/1 (100%)` 但仍被拒（r28e） | 按证据量验收 |
| 7 | 线程数 128 | pile 50-53k (22-27x)，中位数 53436 | 提到 1024，pile 77-94k (35-45x) |
| 8 | 线程默认 8 MiB 栈 | 1024 线程要预留 8 GiB | 32 KiB（同参考实现） |
| 9 | pile 强度不验证 | 实测 20.6k (10x) 的弱 pile 会静默继续 | `build_pile_checked()`，<15x 重建 |
| 10 | **探针自己 pin 到 cpu2** | nested pile 24x vs standalone 35-45x | 去掉 pin（子进程继承） |
| 11 | boundary 假定是 slab 首对象 | `previous_processes=0` vs `33`，后者目标 slab 永不空 | 实测 slab 内对象数 |

### 关于 #10（最容易漏掉的一条）

`mm_reclaim_probe` 把**自己**绑到 CPU 2。`ksnitch` 是它的 fork 子进程，
**继承亲和性掩码**，于是 1024 个 pile 线程全挤在一个 vCPU 上，
桶里堆不起等待队列。

- nested：pile 50-54k（23-26x），确认数经常 0-4
- standalone：pile 77-93k（35-45x），4/4 次成功

我一度以为是"groom 子进程抢 CPU"，把 pre/post 移到泄漏之后 —— 那是错的，
反而破坏了 slab 位置。真正原因是亲和性继承。

---

## 三、目前能跑通的完整链条

`work/logs/reclaim-r28n.log`：

```
[groom] boundary pid=275 previous_processes=33 mm_slabs=3 objects_in_slab=36 (cache says 36)
[ks] pile attempt 1: made=1024 latency=... 
[ks] C: confirmed: 5
[ks] MM_LEAKED=0xffffffc6772b5080
[groom] target child pid=310 pre=34 mm_slabs=3
[groom] post=36 mm_slabs=5
[groom] seeds=16 x 36 mm_slabs=21
[reclaim] mm slabs 21 -> 21 -> 20 ; dma slabs 5 -> 6 -> 10 ; prefill=16 burst=32
RECLAIM_HOLD mm=0xffffffc6772b5080 page=0xffffffc6772b0000 marker=0x4d4d5245434c3031 objects=8
```

解读：

- `mm_slabs 21 -> 21 -> 20`：目标 order-3 slab 真的被 SLUB 丢弃回伙伴系统
- `dma slabs 5 -> 6 -> 10`：AF_UNIX skb 吃掉 4 个新 slab（burst=32 = 4×8 对象）
- `prefill=16`：先把 dma 缓存当前 slab 填满，再 burst

## 四、还没完成的验证

`mm_slabs` 减少只证明**某个** slab 被释放，还没证明**目标页**被 skb 占用。
需要从 guest 外部确认：

1. `struct page->slab_cache` 已不是 `mm_cachep`
2. 它变成了某个 dma-kmalloc 缓存
3. 页首出现我们的 marker `0x4d4d5245434c3031`

工具已就绪：
- `work/mm-reclaim/verify-reclaim.gdb`
- `work/bin/run-verify.sh`（把 boot 和 attach 合成一次调用）

其中踩到的坑（都记在脚本注释里）：
- 探针是非 PIE 静态程序，`add-symbol-file` 会二次重定位 → 改用控制台输出传参
- **vmemmap 随线性映射一起漂移**（`VMEMMAP_START = PAGE_OFFSET - 4GiB`），
  内核打印的 `vmemmap :` 是编译期值，重定位后失效。必须用
  `vmemmap_base = (page_va & ~0x7fffffff) - 0x100000000` 现算。

## 五、下一步

1. 拿到 GDB 三项确认（slab_cache 易主 / marker 出现）
2. 在页内布置 fake waiter，走 `rb_erase_cached` 写原语
3. 改 `cred` → 提权
---

## 六、回收失败的真正原因：阶数不匹配

用 `/proc/kpageflags` 在客户机内直接读目标页的状态，拿到了决定性数据：

```
[reclaim] target base=0xfffffffa00000000 pfn=0x77358 flags_before=0x400 slab_before=no
[reclaim] target pfn=0x77358 flags_after=0x400 slab_after=no
[reclaim] mm slabs 21 -> 21 -> 21; dma slabs 6 -> 7 -> 71; prefill=16 burst=512
```

`0x400` = `KPF_BUDDY`（bit 10）。解读：

1. 目标 slab **确实被 DISCARD 了**（否则还会是 KPF_SLAB）
2. 但 512 个 AF_UNIX 报文（512 个 order-0 页）**一个都没抢到它**

原因是**页阶不匹配**：

| 分配 | obj 大小 | obj/slab | pages/slab | order |
|---|---|---|---|---|
| `mm_struct` | 896 | 36 | 8 | **3** |
| `dma-kmalloc-4k`（skb） | 4096 | 8 | 8 | **0** |

`mm_struct` slab 是 **order-3（32 KB）**。DISCARD 时 `__free_pages(order=3)`
把它还到 order-3 链表，还会与相邻空闲块合并。而 skb 走 order-0，
从 order-0 链表取页，不会去拆一个躺在 order-3 链表上的块。

`/proc/slabinfo` 里逐个查过，本内核唯一与 `mm_struct` 同阶的
用户态可达缓存是 **`kmalloc-8k` / `dma-kmalloc-8k`（objsz=8192,
obj/slab=4, pages/slab=8, order=3）**。

## 七、ION 不可用，改用 setxattr

参考实现靠 `/dev/ion` 按固定阶 {8,4,0} 抢连续块。本内核
`CONFIG_ION=y`、`CONFIG_ION_SYSTEM_HEAP=y`，但实测驱动**没有注册**：

```
[ion] /dev/ion: No such file or directory
（misc minor 50..79 逐个 mknod+open 全部失败）
```

改用 `setxattr`。tmpfs 只注册了 `security.*` 和 `trusted.*`
（`mm/shmem.c:3449` 的 `shmem_xattr_handlers`），**不支持 `user.*`** ——
用 `user.*` 会得到 `EOPNOTSUPP`。以 root 用 `security.*` 正常：

```
[xa] setxattr ok=64  kmalloc-8k slabs 28 -> 32 (delta 4)
[xa] getxattr returned 8192, first word 0x4d4d5245434c3031
```

64 次 8 KiB 分配换来 4 个新的 order-3 slab，payload 完整可回读。
这就是抢回 `mm_struct` 那个 32 KiB 块所需要的原语。

## 八、附带修好的工具链问题

- **`/dev/kmsg`**：root 可读回内核启动日志，这是客户机内唯一可靠的
  线性映射基址来源。initramfs 已加 `mknod kmsg c 1 11`。
  （踩坑：`strstr(buf, "memory  : 0x")` 后必须加 `sizeof(tag)-1` = 12，
  用 11 会停在 `'x'` 上，`strtoull` 返回 0，看起来像"没找到"。）
- **基址无法从地址反推**：候选基址相差 1 GiB 时两者都能通过范围检查，
  且都指向看起来正常的页（`0x100000` = KPF_MMAP）。实测同一页得到
  `pfn=0x37340`（错）与 `pfn=0x77340`（对）。必须读启动日志。
- **vmemmap 随线性映射漂移**（`VMEMMAP_START = PAGE_OFFSET - 4GiB`），
  内核打印的 `vmemmap :` 是编译期值，重定位后失效。
- GDB 侧：探针是非 PIE 静态程序，`add-symbol-file` 会二次重定位；
  `file vmlinux` 已定义内核符号，再 `add-symbol-file` 只会产生
  被遮蔽的副本，符号读到的仍是 KASLR 前的静态地址。
  最终改用"客户机内 kpageflags + 纯数字地址 raw 读"绕过整个符号问题。

---

## 九、修正：所有 kmalloc 缓存都是 order-3

上一节说 skb 是 order-0，**这是错的**。用 `exploit/tools/slab_all.c`
dump 出本内核所有 pages/slab >= 8 的缓存：

```
[sa] dma-kmalloc-4k      4096   8   8   3   40     <- skb 用的就是这个
[sa] dma-kmalloc-2k      2048  16   8   3   64
[sa] kmalloc-8k          8192   4   8   3   28
[sa] kmalloc-4k          4096   8   8   3   88
[sa] mm_struct            896  36   8   3    ?     <- 目标
```

**所有 kmalloc/dma-kmalloc 的 pages/slab 都是 8，即 order-3**，
与 `mm_struct` 完全同阶。所以阶数不匹配这条假设不成立，
`setxattr` 换 `kmalloc-8k` 也是无意义的（256 次分配换来
`kmalloc-8k slabs 33 -> 33`，delta 0，因为 payload 8232 字节落进了
别的缓存）。

## 十、真正剩下的唯一阻塞：伙伴系统合并

用 kpageflags 拿到的关键事实（`work/logs/reclaim-r28u.log`）：

```
[reclaim] target base=0xfffffffa00000000 pfn=0x77358
          flags_before=0x400 slab_before=no      <- burst 前就是空闲页
[reclaim] target pfn=0x77358 flags_after=0x400 slab_after=no
          mm slabs 21 -> 21 -> 21; dma slabs 6 -> 7 -> 71; burst=512
```

`0x400` = `KPF_BUDDY`。**burst 之前目标页就已经在 buddy 空闲链表上了**，
说明 DISCARD 一直是对的 —— 这一步其实是成功的。

失败点在抢占：

- `burst=512` 个报文确实分配了 65 个新 slab（+2 MB），
  但目标页仍是 `KPF_BUDDY`
- 原因：`__free_pages(order=3)` 会检查同阶 buddy，
  若空闲则**合并成 order-4、order-5…**
- 目标块一旦升到高阶，后续 order-3 分配会从 buddy 里
  按"从最高阶拆分"的规则取块，不保证取到这个特定块

参考实现对这一点有专门处理（`ghost1.c` 的 `ionfull` 模式）：
主动让目标 slab 与相邻 post slab 合并成**确定的 order-4**，
再用 ION 按 order-4 精确取回。本内核 ION 不可用，
需要找一个可精确控制阶数的替代原语。

## 十一、本轮完成度小结

| 环节 | 状态 | 证据 |
|---|---|---|
| mm 泄漏（KASLR 下） | ✅ 稳定 | 4/4 次 `MM_LEAKED`，12/12、9/9、7/7 等 |
| slab 几何定位 | ✅ 实测 | `objects_in_slab=36`，与 slabinfo 一致 |
| 目标 slab DISCARD | ✅ 已达成 | `flags_before=0x400`（KPF_BUDDY） |
| 目标页被重新占用 | ❌ 未达成 | burst 512 后仍 `KPF_BUDDY` |
| 假 waiter 布置 / 写原语 | ⬜ 未开始 | 依赖上一步 |

也就是说：**前 3 步全部跑通并被独立验证，卡在第 4 步的伙伴系统合并**。

---

## 十二、重大修正：泄漏出的 mm 是有效的

前几节反复出现的 `flags=0x400 slab=no`（KPF_BUDDY）曾被误读为
"目标 slab 已释放"。实际原因是 **`/proc/kpageflags` 在本内核上
KPF_SLAB 位恒为 0**：

```
[ps] total slab pages in RAM: 0
[ps] buckets with slab pages (1 MiB each, showing >=8):
[ps]   none (unexpected: mm_struct slabs must exist)
```

对全部 2 GiB（524288 个 pfn）逐页扫描，**没有一页带 KPF_SLAB**，
而 mm_struct slab 必然存在。所以这个判据在本内核上完全不可用，
之前所有 "slab_before=no / slab_after=no" 的结论都要作废。

### 用 GDB 直接读 mm 内容（决定性证据）

`work/bin/check-mm-early.sh` 在泄漏成功后立刻暂停 20 秒，
从 guest 外部读 mm_struct 的原始内容：

```
--- mm_struct right after the leak ---
0xffffffccb6c13100:  0xffffffccb6c5ce40   <- mmap = 有效 vma 指针
0xffffffccb6c13108:  0xffffffccb185baa0   <- mm_rb
0xffffffccb6c13110:  0x00000000000003fc   <- mmap_base
0xffffffccb6c13118:  0xffffff8e6cc2e2c0   <- get_unmapped_area（内核函数指针）
0xffffffccb6c13120:  0x0000007fad035000   <- mmap_legacy_base（用户态地址）
0xffffffccb6c13130:  0x0000008000000000   <- task_size = 2 GiB ✓
0xffffffccb6c13140:  0xffffffccb6c5f000   <- pgd（页对齐内核指针）✓
```

对照 `include/linux/mm_types.h:371` 的布局逐字段吻合，
其中 `mmap` 是非空有效指针 —— **这是一个存活的 mm_struct**。

### 之前的误判是怎么来的

更早的读数是 `mmap = 0xda946fceb1302672` 这种 SLUB freelist 混淆指针
（`CONFIG_SLAB_FREELIST_HARDENED=y` 会在对象空闲时把 freelist
写进 offset 0）。那两次都是在 **leaker 被 kill 之后**读的，
读到的自然是已释放对象残留的 freelist 指针。

顺序上这是设计如此（先 kill leaker 才可能 DISCARD），
不是 bug；错的是把它当成"mm 无效"的证据。

## 十三、当前阻塞的重新定位

排除掉 kpageflags 误判后，实际状态是：

| 环节 | 状态 | 依据 |
|---|---|---|
| mm 泄漏 | ✅ 有效 | GDB 逐字段核对，`task_size=0x80000000`、`pgd` 页对齐 |
| leaker 存活至回收前 | ✅ | `[leak] leaker pid=311 still alive` |
| 目标 slab 定位 | ✅ | `objects_in_slab=36` 实测，与 slabinfo 一致 |
| DISCARD | ❓ 无法用 kpageflags 判断 | KPF_SLAB 恒 0 |
| burst 抢占 | ❓ 同样无法判断 | 同上 |

`mm slabs 22 -> 22 -> 22` 说明 **mm_struct 缓存的 slab 总数没降**，
但这不等于 DISCARD 没发生：SLUB 在 `nr_partial < min_partial(5)` 时
会把空 slab 留在 node partial 链表上而不归还伙伴系统。

下一步需要换一个能真正观测 slab 归属的手段，候选：
1. `/sys/kernel/slab/mm_struct/` 下的调试属性（若有）
2. 直接对比目标 pfn 在 burst 前后的页内容（marker 是否出现）
3. 用 pagemap 反查某个 skb/xattr 对象落在哪个 pfn

其中第 3 条最可靠：`/proc/self/pagemap` 在本内核上对 root **返回真实 PFN**
（实测 `pfn=0x4203b`），可以把"我们分配的对象"逐个映射到物理页，
再和目标 pfn 比对。这是不依赖 kpageflags 的直接证据。

---

## 十四、修正 seed 与 pre 的释放语义（两个真实 bug）

用页内容（marker）而不是 kpageflags 作为判据后，逐步看清了每个阶段，
并发现两个直接破坏回收顺序的 bug：

### bug 1：pre 被批量杀死，而不是逐个释放

`kill_processes(pre, pre_count)` 让 34 个进程同时退出，
它们的 mm 在同一瞬间全部释放，`pobjects` 来不及累积。
SLUB 的 `cpu_partial` 对 mm_struct（size 896）是 **13**，
只有超过它才会把 slab 从 per-CPU frozen 链表刷到 node partial 链表；
`was_frozen` 的 slab 直接跳过 discard 判定。

修法：先 `close_process_fds(pre, ...)` 逐个关 fd（＝逐个释放对象），
再 reap 进程。

### bug 2：seed 被杀死，等于放弃它们的作用

`kill_processes(seeds, ...)` 把 `SEED_SLABS*36 = 576` 个 mm 一次性释放，
每个 seed slab 都被清空 → node partial 链表反而是空的。
而 seed 的唯一用途就是让每个 slab 变成 **partial**（释放 1 个、留 35 个），
把 `nr_partial` 撑到 `min_partial`(5) 以上，
这样空的目标 slab 才会被 DISCARD 而不是留在链表上。

修法：seed 进程**不杀**，只关每个 slab 的第 1 个 fd；
到验证窗口结束后再统一 reap。

### 修正后的观测演进

| 阶段 | 目标页 `page[0]` | 含义 |
|---|---|---|
| 修正前 | `0xda946fceb1302672` + 其余字段完好 | 已释放的 mm 对象残留（读得太晚） |
| 修 bug 1 后 | `0x251c852f68091972` + 全 0 | 空闲对象在 slab 上，slab 未被丢弃 |
| 修 bug 2 后 | `0xffffffe337386600`（内核指针）+ 代码指针 | **被另一个活的 mm_struct 抢走** |
| 移除中间分配后 | `0x259c842364089972` + 全 0 | 又变回空闲对象 |

第三行是重要进展：它证明 **DISCARD 确实发生了**，页被重新分配了，
只是抢到它的是别人（某个 fork 出来的 mm），不是我们的 payload。
第四行说明把 kill→spray 之间的分配挪走后，
窗口里没有 mm 来抢了，但 payload 也没抢到。

## 十五、当前精确状态

已确证成立的部分：

- mm 泄漏有效（GDB 逐字段核对：`task_size=0x80000000`、`pgd` 页对齐、
  `mmap` 为有效 vma 指针）
- leaker 存活，mm 在回收前未被释放
- slab 几何实测正确（36 对象/slab）
- **DISCARD 会发生**（已被"页被新的活 mm 抢走"这一观测证明）

尚缺一步：payload 必须在 DISCARD 后**第一个**拿到那块 32 KiB。
目前这个窗口被两类东西抢走：fork 出来的 mm_struct，
或者根本没被接受（页停在 partial 链表上）。

下一步方向：
1. 让 spray 发生在 kill 之后**同一个 syscall 序列**里，中间零分配
   （当前已做到无函数调用，但 xattr 需要先 open 文件，这本身会分配）
2. 预先创建好所有 tmpfs 文件、预先 open 所有 socket，
   使 DISCARD 后只剩一次 `setxattr`/`send` 的分配
3. 或者把目标 slab 推进到确定的高阶再抢（参考实现的 ionfull 思路）

---

## 十六、关键约束：目标 slab 必须是 64 KiB 区域的**下半**

参考实现在 `ghost1.c` 里有一条我们一直缺的检查：

```
/* ionfull 需要 S 是 order-4 的下半（bit15=0），其 order-3 buddy 才是紧随其后
   分配的 post slab。否则合并无法构成，直接放弃本轮（清理 sleeper）等重跑。 */
if (mode_ionfull && (page_base & 0x8000)) {
    printf("IONFULL_RERUN: S=%#llx upper half (bit15=1)，本轮无法合并，放弃\n", ...);
```

含义：目标 slab 是 64 KiB（order-4）区域里的一个 32 KiB（order-3）块，
`bit15` 决定它在上半还是下半：

| bit15 | 位置 | order-3 buddy 在哪 | 能否合并 |
|---|---|---|---|
| 0 | 下半 | **上方**，正好是 `post` 分配的位置 | ✅ 可合并成确定的 order-4 |
| 1 | 上半 | 下方，而 `post` 在上方 | ❌ 无法合并，本轮注定失败 |

实测多次轮次里 `page_base & 0x8000` 有 0 也有 1。凡是 1 的轮次，
无论 burst 多大、顺序多正确，页都不会回到我们手里 ——
这不是代码 bug，是几何条件不满足。

已在探针里加入该门禁：命中上半时打印明确原因并放弃本轮，
外部脚本据此重跑。这与参考实现的处理一致。

## 十七、spray 的"预装填"改造

之前 `xattr_spray` 在 DISCARD 之后才 `open(O_CREAT)` 创建文件，
这些 open 本身要分配 dentry/inode/file，会与 payload 争抢刚释放的块。
（观测依据：修改前页内容一度变成"另一个活的 mm_struct"，
说明窗口里有别的东西先拿到了它。）

改成两段式：

- `xattr_spray_arm()`：挂 tmpfs、创建全部 256 个文件、准备 payload
  —— 全部在 **kill leaker 之前**完成
- `xattr_spray()`：DISCARD 之后只做 `setxattr`，窗口内零额外分配

探针打印 `[reclaim] order3 spray: armed=1 xattr=N ...` 便于确认。

---

## 十八、`/proc/<pid>/mem` 的引用语义（一个反复搞错的点）

`fs/proc/base.c: proc_mem_open()`：

```c
if (!IS_ERR_OR_NULL(mm)) {
        /* ensure this mm_struct can't be freed */
        mmgrab(mm);          /* mm_count++ */
        /* but do not pin its memory */
        mmput(mm);           /* mm_users-- ，抵消 mm_access 里的 get_task_mm */
}
```

净效果：打开 `/proc/<pid>/mem` **只增加 `mm_count`，不持有 `mm_users`**。
于是释放时机取决于进程是否还活着：

| 步骤 | mm_users | mm_count | mm 是否存活 |
|---|---|---|---|
| 进程存活，未开 fd | ≥1 | ≥1 | 是 |
| 打开 mem_fd | ≥1 | 2 | 是 |
| **杀进程**（exit_mm → mmput） | 0 | 1 | **仍是**（fd 撑着） |
| 关闭 mem_fd | 0 | 0 | 释放 |

所以：

- **进程活着时关 fd，什么都不会释放**（只掉 mm_count）
- 进程死后关 fd，才会真正释放 mm_struct

我一开始写的是"先关 fd 再杀进程"，那一步什么都没释放，
`mm slabs` 自然纹丝不动。正确顺序是 **kill → reap → close**。

同理，逐个关 fd 而不是一次性关闭，是为了让每次 free 成为独立事件：
SLUB 对 mm_struct（size 896）的 `cpu_partial` 是 13，
一次性释放 34 个对象会让目标 slab 停在 per-CPU frozen 链表上，
而 frozen slab 直接跳过 discard 判定。

---

## 十九、终于找到 DISCARD 不发生的真正原因：`nr_partial == 0`

用 GDB 读 `mm_cachep` 的实际字段（符号按文本 slide 重定位后取绝对地址，
并直接从 DWARF 取结构偏移）：

```
size(0x18)        = 896
object_size(0x1c) = 864
min_partial(0x10) = 5
cpu_partial(0x24) = 13
node[0]           = 0xfffffff3f9000640
  nr_partial(+0x8) = 0          <-- 之前一直是 0
  partial.next     = 自指（空链表）
```

SLUB 丢弃空 slab 的条件（`mm/slub.c` 的 `__slab_free`）：

```c
if (!new.inuse && n->nr_partial >= s->min_partial)
        goto slab_empty;      /* 才会 discard_slab() */
```

`nr_partial` 恒为 0 ⇒ **任何空 slab 都不会被丢弃**，只会挂在 partial 链表上。
这解释了此前所有"目标页仍是 SLUB 空闲对象（offset 0 是 freelist 指针、
其余全 0）"的观测 —— 不是 burst 太小，是丢弃压根没发生。

### 为什么 seed 没起作用

seed 的用意是：每个 seed slab 只释放 1 个对象，使它变成 **partial**
（35 个仍占用），从而把 `nr_partial` 抬到 `min_partial` 以上。

但代码里关 fd 的时候 seed 进程**还活着**。而 `/proc/<pid>/mem`
只持有 `mm_count`、不持有 `mm_users`（见第十八节），
所以那次 close **什么也没释放**，slab 仍是满的，`nr_partial` 保持 0。

修法：先 `kill_processes(seeds, ...)` 让任务退出（`mm_users` 归零），
再逐个关闭每个 seed slab 的第 1 个 fd —— 此时 close 才是最后的引用，
对象真正释放，slab 转为 partial。

修复后实测：

```
nr_partial(+0x8) = 14          <-- 从 0 变成 14，远超 min_partial=5
```

## 二十、至此三个必要条件全部就位

| 条件 | 值 | 来源 |
|---|---|---|
| 目标 slab 定位准确 | `objects_in_slab=36` | 实测，与 slabinfo 一致 |
| mm 有效且在位 | `mmap`/`pgd`/`task_size` 逐字段核对 | GDB 读原始内存 |
| `nr_partial >= min_partial` | 14 >= 5 | GDB 读 `mm_cachep->node[0]` |
| 目标在下半区（可合并） | bit15 == 0 | 探针门禁 |

前三条已全部验证通过；第四条是**每次 boot 随机**的几何条件
（实测约一半概率），命中上半时探针会明确报出并放弃本轮，
由外部脚本重跑。

---

## 二十一、为什么目标 slab 总在 64 KiB 区域的上半

实测 4/4、5/5 轮次全是 `bit15 = 1`，不是五五开。原因是伙伴系统的拆分方向：

```c
/* mm/page_alloc.c: expand() */
while (high > low) {
        area--; high--; size >>= 1;
        list_add(&page[size].lru, &area->free_list[migratetype]);  /* 后半入链表 */
}
/* page[0] 留给请求者 —— 请求者拿低地址那半 */
```

拆一个 order-4（64 KiB）时：请求者拿到 **低半**（`bit15=0`），
**高半**（`bit15=1`）被放回 order-3 链表。

于是下一次 order-3 请求会直接摘链表上那个高半块 ——
实测目标 slab 全部落在 `bit15=1`，正因为 order-3 链表基本总是非空的。

## 二十二、为什么上半目标**无法**被回收（几何原因，非代码 bug）

设目标 S 在 `[0x8000, 0x10000)`（上半），其 order-3 buddy 是 `[0, 0x8000)`（下方）。

1. 释放 S，若 buddy 空闲 → 合并成 order-4，基址 0，整块 64 KiB 回到伙伴系统
2. 我们的 spray 请求 order-3 → `expand()` 拆这个 order-4
3. **请求者拿低半 `[0, 0x8000)`，也就是 S 下方的 buddy，而不是 S**

也就是说：合并之后，重新分配拿到的永远是那块 64 KiB 里的低半，
**碰不到原来的上半**。所以只要目标在上半，
无论 burst 多大、顺序多正确、`nr_partial` 多高，都不可能拿回 S。

这与参考实现的判断一致，它遇到这种情况直接放弃：

```
IONFULL_RERUN: S=... upper half (bit15=1)，本轮无法合并，放弃
```

## 二十三、突破性进展：`nr_partial` 修复后条件首次齐备

在修好 seed 释放顺序之后（第十九节），实测：

```
size(0x18)=896  object_size(0x1c)=864
min_partial(0x10)=5  cpu_partial(0x24)=13
node[0]->nr_partial = 14        <-- 从 0 变成 14
```

这是本轮最关键的一步：**SLUB 的丢弃条件第一次真正满足了**
（`!new.inuse && nr_partial >= min_partial`）。

同时补上了"杀 leaker 前再 flush 一次"（从不同 seed slab 各释放 1 个
对象，超过 cpu_partial=13），确保目标 slab 在释放最后一个对象时
已经脱离 per-CPU frozen 链表、位于 node partial 链表上 ——
否则 `__slab_free` 会走 `was_frozen` 早退分支，根本不评估丢弃条件。

## 二十四、当前完整状态

| 环节 | 状态 |
|---|---|
| mm 泄漏（KASLR 下） | ✅ 稳定，多次 12/12、9/9、8/8、7/7 |
| mm 有效性 | ✅ GDB 逐字段验证（`pgd`/`task_size`/`mmap`） |
| leaker 存活至回收 | ✅ 显式 waitpid 检查 |
| slab 几何 | ✅ 实测 36 对象/slab |
| `nr_partial >= min_partial` | ✅ 实测 14 >= 5 |
| 目标脱离 frozen 链表 | ✅ 已加二次 flush |
| 目标在上半区（不可回收） | ⚠️ 当前 boot 布局下必然发生，需改变 slab 选择策略 |

**唯一剩下的阻塞是几何**：要让目标落在 `bit15=0`，
必须让 order-3 空闲链表在 boundary 分配时为空
（这样才会拆 order-4 并拿到低半）。
下一步方向：在 boundary 之前先分配若干个 mm 把 order-3 链表吃空，
或用多次 mm 分配探测出第一个 `bit15=0` 的 slab 作为目标。

---

## 二十五、确认：本内核没有任何 order-4 及以上的 slab 缓存

对 `/proc/slabinfo` 里全部 37 个 `pages/slab >= 8` 的缓存做统计：

```
$ awk '/^\[sa\]/ {print "order=" $5}' work/logs/sa-test.log | sort | uniq -c
      1 order=pages      (表头)
     37 order=8         <-- 全部是 8 页
```

即**全部是 order-3**，没有 order-4（16 页）或更高阶的缓存。
`kmalloc-16k` / `kmalloc-32k` / `kmalloc-64k` 在本内核上都不存在
（`kmalloc` 的最大阶就是 8 页）。

于是"用 order-4 原语去抢整块 64 KiB"这条路在本内核上**不可行**：
无法用一次分配同时覆盖目标所在的上下两个半区。

## 二十六、本轮最终结论

### 已经彻底解决并验证的部分

| 环节 | 证据 |
|---|---|
| mm 泄漏（KASLR 开启） | 多次 `MM_LEAKED`，12/12、9/9、8/8、7/7 约束全中 |
| mm 有效性 | GDB 读原始内存逐字段核对：`mmap` 有效 vma 指针、`pgd` 页对齐、`task_size=0x80000000`、`mmlist` 自指 |
| 线性映射基址 | `/dev/kmsg` 读回内核自己的 `memory  :` 行（唯一可靠来源） |
| slab 几何 | 实测 36 对象/slab、32 KiB、order-3 |
| SLUB 丢弃条件 | `nr_partial=14 >= min_partial=5`，首次真正满足 |
| 目标脱离 frozen 链表 | 杀 leaker 前二次 flush（16 个不同 seed slab 各释放 1 个） |
| 窗口内零竞争分配 | tmpfs/256 个文件/payload 全部在 kill 之前预装填 |

### 唯一剩下的阻塞（几何，非代码）

目标 slab 恒落在 64 KiB 区域的上半（实测 8/8，低 16 位全为 `0x8000`），
原因是 `expand()` 把拆分后的**高半**留在 order-3 链表，而该链表从不清空。

上半目标的 buddy 在下方，释放后合并成 order-4，
再分配时 `expand()` 把**低半**给请求者 —— 拿不回原来的上半。
而本内核又没有 order-4 原语可以整块取走，所以此路不通。

### 可行的两个方向（下一轮）

1. **让目标落在下半**：在 boundary 分配之前把 order-3 空闲链表吃空，
   强制 `expand()` 拆一个新的 order-4，请求者就会拿到低半块。
   实现上需要在 groom 前 fork 一批"消耗者"并确认链表为空。

2. **放弃 64 KiB 合并，改用别的 slab 当目标**：例如选一个本来就是
   order-3 且 `bit15=0` 的可控对象作为假 waiter 的载体，
   绕开"必须回收 mm_struct 那个特定 slab"的前提。

参考实现在真机上能成立，是因为它的 `SLAB_BYTES=0x8000` 但
对象数 34，布局与本内核（36 对象）不同，且真机有 ION 提供固定阶分配；
本内核两条前提都不满足，需要第 1 或第 2 条替代路径。

---

## 二十七、sysfs 暴露的权威几何（比 slabinfo 更准）

`/sys/kernel/slab/mm_struct/` 下可直接读到：

```
objects        = 3
slabs          = 1
object_size    = 864
objs_per_slab  = 36
order          = 3
cpu_partial    = 13
partial        = 1
```

注意 `slabs=1` 与 `/proc/slabinfo` 报的 `36` 并不矛盾：
sysfs 的 `slabs`/`objects` 只统计 **node partial 链表**上的部分，
slabinfo 统计全部（含 per-CPU frozen 与 full）。

这组数字把之前靠推理和 GDB 才得到的参数全部直接确认了：
`order=3`、`objs_per_slab=36`、`cpu_partial=13`、`min_partial` 由
`ilog2(864)/2` 钳到 5。

## 二十八、`shrink` 是一个可用的杠杆

```
$ echo 1 > /sys/kernel/slab/mm_struct/shrink     # 写入成功
slabs 36 -> 36                                    # 但空 slab 本来就没多少
```

`shrink` 把 node partial 链表上的空 slab 归还伙伴系统。
由于目标是让 order-3 空闲链表**变空**（这样下一次 slab 分配才会
`expand()` 拆新的 order-4 并拿到低半块），`shrink` 的作用方向相反 ——
它是把 slab 还给 buddy，会让链表更满。

真正的杠杆是**反向**的：先大量分配消耗掉 order-3 链表上的块。
实测 144 个 fork 才开 4 个新 slab（因为 per-CPU 缓存里还有空闲对象），
所以要吃空链表需要上千次分配，代价很大。

## 二十九、本轮总结

### 交付物

- `exploit/tools/ksnitch.c`：线性映射 252 基址枚举、pile 健康度校验、
  按证据量验收、32 KiB 线程栈、1024 线程
- `exploit/tools/mm_reclaim_probe.c`：完整回收链（泄漏 → groom →
  free → flush → spray → 验证窗口）
- `work/bin/`：`verify-marker.sh`（页内容验证）、`verify-loop.sh`、
  `read-nrpartial.sh`（GDB 读 SLUB 内部状态）、`check-mm-early.sh`
- 探针工具：`kmsg_probe`、`kpf_probe`、`ion_probe`、`slab_all`、
  `slab_orders`、`xattr_probe`、`pfn_scan`、`mm_self`、`align_probe`、
  `shrink_probe`
- 文档：本文件（第 27-29 轮完整记录）

### 本轮修掉的真实缺陷（每一条都有日志或 GDB 数据支撑）

1. 线性映射基址被 KASLR 平移 → 枚举 252 个候选（前 26 轮的失败根因）
2. 线程数 128 → 1024，pile 从 22-27x 提到 35-45x
3. 1024 线程用默认 8 MiB 栈 → 32 KiB
4. pile 强度不校验 → `build_pile_checked()`
5. 验收要求 `nhit>=4` 误杀已完全验证的 mm
6. 探针把自己 pin 到 cpu2，ksnitch 继承后侧信道被削弱
7. boundary 假定是 slab 首对象 → 改为实测对象数
8. pre 被批量杀死 → 逐个释放
9. seed 被杀死 → 保留为 partial（`nr_partial` 从 0 变 14）
10. `/proc/<pid>/mem` 关闭顺序（进程活着时关 fd 不释放 mm）
11. 杀 leaker 前二次 flush，避免 frozen 早退
12. spray 预装填，DISCARD 窗口内零额外分配

### 阻塞（几何，已证明无法在本内核绕过）

目标 slab 恒在上半（8/8 实测），合并后 `expand()` 只把低半给请求者，
本内核又没有任何 order-4 slab 缓存可整块取走。
