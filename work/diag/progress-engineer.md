# 接手工程师进度（engineer，2026-12-14 19:20 起）

接手说明：全新代理接手，先独立核对源码/日志再动手；真机零操作，QEMU 只走
`scripts/qemu-serial.sh`（workspace flock + pgrep 自保）。

## 19:20 现场核对（与前任说法不一致处已标注）

- 工作区有未提交改动（审查修复），`make -C exploit build/ghostlock-scapq-s2v|scapq-full|dev-unix-nosym`
  全部编译通过（仅未使用函数告警）。
- 独立核实了 lead 的更正（**Critical**，见下），前任"S2 是 kmalloc-16k slab"的模型是错的。

## CRITICAL：本内核没有 kmalloc-16k cache，S2 不是 slab（已独立核验源码）

证据（`build/Code_Opensource/kernel/`，设备 config `work/dev/device-info/config.txt`）：

| 位置 | 事实 |
|---|---|
| `include/linux/slab.h:240-247` | `#ifdef CONFIG_SLUB` 分支：`KMALLOC_SHIFT_HIGH = (PAGE_SHIFT + 1)` = **13**，`KMALLOC_MAX_CACHE_SIZE = 8192` |
| `mm/slab_common.c:1106-1112` | `create_kmalloc_caches()` 只建 `KMALLOC_SHIFT_LOW(3)..KMALLOC_SHIFT_HIGH(13)` ⇒ 最大 cache 是 `kmalloc-8k`；`kmalloc-16k/32k/64k` 从不注册 |
| `fs/pipe.c:1116` | `F_SETPIPE_SZ`：`bufs = kcalloc(nr_pages, sizeof(struct pipe_buffer))`；1 MiB ⇒ `nr_pages=256`，`sizeof=40` ⇒ **10240 B** |
| `mm/slub.c:__kmalloc` | `size > KMALLOC_MAX_CACHE_SIZE` ⇒ `kmalloc_large(size)` ⇒ 页分配器，`get_order(10240)=2` ⇒ **一个 16 KiB order-2 页** |
| 设备 config | `CONFIG_SLUB=y`、`# CONFIG_SLAB is not set`、`CONFIG_SLABINFO=y` |

推论（全部成立）：

1. `kmalloc16k_slabs()` 查的 `/sys/kernel/slab/kmalloc-16k/slabs` **永远不存在**，
   `/proc/slabinfo` 里也永远没有这一行 ⇒ 该函数**在任何环境都返回 -1**；
2. 前任 C2 加的 `if (g_s2_newslabs <= 0) return -1;` 恒真 ⇒ **S2 结构性 fail-closed**。
   这解释了 `s2v-r12/r13` 的 `S2-GUARD-FAIL newslabs=-1`，也与"12 次 s2v 0 次 VERIFY-OK"一致；
   **不是概率问题，也不是设备缺 sysfs**；
3. "两个 16 KiB 对象落在同一 order-3 slab 的 S2 与 S2+0x4000"的注释也是错的：
   order-2 是页分配，不存在 slab 对象；正确机制是**被丢弃的 32 KiB order-3 块被 buddy
   拆成两个 order-2 半块**，两次 `F_SETPIPE_SZ` 的 bufs 数组各占一半 ⇒ 候选仍是 S2/S2+0x4000 ✓；
4. pipe 预暖必须早于释放窗口（C1 的修法保留）：`kcalloc(16,40)=640 B` 走 kmalloc-1k，
   该 cache 是 order-3 slab，会把刚释放的 32 KiB 先切走。

## T1 计数修复 + S2 落位自证

代码（`exploit/tools/ghostlock.c`）：

- 删除 `kmalloc16k_slabs()` / `slab_sysfs_by_fragment()` / `slabinfo_slabs()` / `g_s2_slabs_pre`；
  `s2_prewarm_pipes()` 不再读任何 slab 计数；
- `s2_reclaim_and_park()` 打印 `S2-PIPES-ARMED resized=N/64 (order-2 pipe bufs; there is no
  kmalloc-16k cache: KMALLOC_SHIFT_HIGH=13)`；`struct s2_pkt.newslabs → resized`；
- `s2_verify_and_arm()` 改成**重定向 + 读回自证**：
  - fail-closed 门槛换成 `resized<=0 || delivered<2`（真的没分配出 bufs 数组才拒绝，不再看 slab）；
  - 对两个候选各做一次 `gl_write(lock, fake_task, cand, PG(cand))`（`buf[0].page` 在 +0）；
  - 对每条 pipe `read(4095)`（留 1 字节 ⇒ 永不走 `anon_pipe_buf_release()` 的 put_page）：
    读回的 `word0` 指向的正是 bufs 数组自身，其前 8 字节就是 `buf[0].page`
    ⇒ `word0 == PG(cand)` 是自证命中；未改动的 pipe 读到 0x53 热身填充；
  - 两个候选都试、命中哪个打印哪个，并打印 `HIT cand0/cand1: pipeN word0=...`、
    `VERDICT: S2-VERIFY-OK candidateK bufs=... pipe=N`；
- `<sys/...>` 修复了 `s2_acquire()` 的一个潜在死锁：静态 fd 表初值 0（stdin），
  只填了 `nfds/2` 条时其余槽是 fd 0；现在全表先置 -1，并用 `g_s2_nfd_pipes` 作循环上界。

QEMU 运行（见下节"日志"）：`work/logs/s2v-r15.log`（超时 1500s，未到 VERDICT 就被 host
超时终止：两次完整 groom 需要 >25 min）、`work/logs/s2v-r16.log`（超时 2700s，重跑）。

### T1 第一次判决（s2v-r16）：计数修复生效，但落位失败 ⇒ 机制修正

`work/logs/s2v-r16.log`（2700s 预算，两个 groom 都完成，全程无 panic）：

```
[s2] prewarmed 64/64 pipes before the groom (release window is the only order-2 allocation window)
...
[s2] waited 0 x 200us for discard (pre=65 cur=64)
[s2] resized 64/64 prewarmed pipes to 1 MiB
[s2] S2-PIPES-ARMED resized=64/64 (order-2 pipe bufs; ...)
[s2] discard-guard pre=65 post=64 ok=1 order3free=150
[s2] acquired S2=0xffffffd216c18000 ... pg=0xffffffbf485b0600/0xffffffbf485b0700 resized=64 delivered=64
[s2] redirect cand0 0xffffffd216c18000 buf[0].page <- pg=0xffffffbf485b0600 rc=0
[s2] redirect cand1 0xffffffd216c1c000 buf[0].page <- pg=0xffffffbf485b0700 rc=0
[s2] readback: read=64/64 hits=cand0:pipe-1 cand1:pipe-1
[s2] VERDICT: S2-VERIFY-FAIL (no pipe bufs at either candidate)
```

结论：**计数/门禁修复生效**（resized=64、S2 地址与 PG 都正常、两笔重定向 rc=0、64 条 pipe
全部读回），但被丢弃的 order-3 块**没有被两个 order-2 请求拿走**（64 条 pipe 全是 0x53 热身填充）。
不是 guard 误杀，是 buddy 落位问题。

机制级原因（源码 + 实测一致）：

- order-2（16 KiB）请求在 buddy 里优先由 **pcp（per-CPU page list）/order-2 空闲链表**满足；
  `order3free=150` 说明 order-3 链表里有一大批空闲块，order-2 请求根本没碰到它们
  ⇒ 只做 64 个 1 MiB resize 不可能保证命中。
- 正确的匹配是**同阶**：`F_SETPIPE_SZ(2 MiB)` ⇒ `kcalloc(512,40)=20480 B` ⇒
  `kmalloc_large` ⇒ `get_order(20480)=3` ⇒ 从 **order-3 链表头**分配，而刚丢弃的块正是被
  `list_add` 插在 order-3 链表头的那个 ⇒ `pipe->bufs` 恰好等于块基址 S2（单一候选，
  没有 S2/S2+0x4000 歧义）。这正是路线 B 已验证 BYTEZERO-OK 5/5 的做法
  （`work/diag/pipe/exploit/tools/bztest.c`：`close(ring)` 释放 order-3 块 +
  `F_SETPIPE_SZ(2 MiB)`，`bufs=r->kva`）。
- 2 MiB 是 root-only：`pipe-max-size` 默认 1 MiB，超过需要 `CAP_SYS_RESOURCE`
  （`fs/pipe.c` `pipe_set_size()`）。QEMU 里 `--s2` 子进程在父进程 `setresuid(2000)` 之前
  fork，仍是 root ⇒ 可用；**真机 uid 2000 不可用**，会自动回退到 1 MiB/order-2 路径
  （设备风险，见最终报告的"仍未完成"）。

已实现（`s2_reclaim_and_park`）：先对全部预暖 pipe 做 `F_SETPIPE_SZ(2 MiB)`（order-3，主路径），
若一个都没成功（设备）再回退 `1 MiB`（order-2，fallback）；并打印
`[s2] buddy before/after resize: order2/order3/order4` 与 `bufs_per_pipe`/`buf_order`。
父进程按子进程报告的 `bufs_per_pipe`（512 或 256）初始化 byte-write 后端。

### T1 第二次判决（s2v-r17，2 MiB/order-3 同阶）：仍 0 命中，buddyinfo 揭示真因

```
[s2] waited 0 x 200us for discard (pre=66 cur=65)
[s2] buddy before resize: order2=191 order3=161 order4=88
[s2] resized 64/64 prewarmed pipes to 2 MiB (order-3 bufs)
[s2] buddy after resize:  order2=191 order3=96 order4=89
[s2] acquired S2=0xffffffc660798000 ... bufs_per_pipe=512 order=3
[s2] redirect cand0/cand1 rc=0
[s2] readback: read=64/64 hits=cand0:pipe-1 cand1:pipe-1
[s2] VERDICT: S2-VERIFY-FAIL
```

数字读法：64 个 order-3 请求只吃掉 64 个 order-3 块（161 → 96，另外 1 个是并发活动），
**我们的块不在这批里**；`order3 -1 / order4 +1` 与"被丢弃的 32 KiB 块在 `__free_one_page()`
里与空闲 order-3 buddy **合并成 order-4**"一致（`include/linux/buddy` 语义：合并后的块
`list_add` 到 order-4 链表头）。所以 order-2/order-3 请求都够不到它。

⇒ 改为**同阶 order-4**：`F_SETPIPE_SZ(4 MiB)` ⇒ `kcalloc(1024,40)=40960 B` ⇒
`kmalloc_large` ⇒ `get_order(40960)=4` ⇒ 拿到合并后的 64 KiB 块，`pipe->bufs` = `S2 & ~0x8000`
（64 KiB 基址）；候选改为"64 KiB 基址"和"其上 32 KiB 半块"，两笔重定向都落在同一个 64 KiB
块内（误写只碰 bufs 数组未使用的条目：0x8000 偏移 < 40960 数组长度）。2 MiB 作为次选
（无合并的启动），1 MiB 作为设备回退。r18 运行中。

顺带核实并驳回了一条外部审查结论（"readback 读的是 warm 填充、不是 bufs 内容"）：
`fs/pipe.c:1130-1145` 扩容时把 head buffer 拷到 `bufs[0]` 并 `curbuf = 0`；
`pipe_read()` 用 `copy_page_to_iter(buf->page, buf->offset, chars, to)`。所以只要重定向落在
`bufs[0].page`（数组 +0），读回必然是 `PG(cand)`，0x53 只能说明**重定向没落到任何 bufs 数组**。
readback 没钝化，真因是 buddy 阶数不匹配。

### T1 第三次判决（s2v-r18，4 MiB/order-4）：**S2-VERIFY-OK**（T1 达成）

```
[s2] buddy before resize: order2=165 order3=132 order4=97 order5=60
[s2] resized 16/16 pipes to 4 MiB (order-4 bufs)
[s2] buddy after resize:  order2=165 order3=130 order4=80 order5=61
[s2] acquired block=0xffffffe958e10000 candidates=0xffffffe958e10000/0xffffffe958e18000
     pg=0xffffffbfa5638400/0xffffffbfa5638600 resized=16 delivered=64 order4=16 order3=0 order2=0
[s2] redirect cand0 0xffffffe958e10000 buf[0].page <- pg=0xffffffbfa5638400 rc=0
[s2] redirect cand1 0xffffffe958e18000 buf[0].page <- pg=0xffffffbfa5638600 rc=0
[s2] HIT cand0: pipe12 word0=0xffffffbfa5638400 == PG(0xffffffe958e10000)
[s2] readback: read=64/64 hits=cand0:pipe12 cand1:pipe-1
[s2] VERDICT: S2-VERIFY-OK candidate0 bufs=0xffffffe958e10000 pipe=12 word0=PG(0xffffffe958e10000)
[s2] bytezero arm rc=0 remaining=1
```

判据逐条：
1. `new_kmalloc16k_slabs > 0` **不再是正确判据**（无此 cache）；替代判据 `resized=16/16` +
   父进程读回自证成立。
2. 重定向后 `read(4095)` 的 `word0 == PG(S2&~0x8000)` **自证命中**（日志直接打印该值）。
3. 两候选都试、命中哪个打印哪个：`hits=cand0:pipe12 cand1:pipe-1` ⇒ 命中 64 KiB 基址候选。
4. 命中 pipe 序号 = **12**（第 13 条 4 MiB pipe）。

随后 panic（**与 S2 无关**，是 `GL_S2_VERIFY_ONLY` 的旧测试写）：
`PC=rb_erase_cached+0xcc, x0=0x20000000, fault@0x20000010`——该段用 `value=0x20000000`
写 `mm->total_vm`，而 rb_erase 写原语把 value 当 `__rb_parent_color` 解引用，value 必须是
可解引用内核指针（与 progress-A 22:37 hkip1 同类问题）。S2 的两次重定向值都是 vmemmap 页指针
（可解引用）所以未 fault；bytezero 已经 arm 成功（rc=0, remaining=1）。scapq-full 无此段。

## T2 设备形态端到端（`ghostlock-scapq-full`）

| 运行 | 结果 | 关键日志 |
|---|---|---|
| `t2-full-r1` | S2-VERIFY-OK（pipe2）+ bytezero arm rc=0；**随后 panic** | `[s2] VERDICT: S2-VERIFY-OK ... pipe=2`；`kernel BUG at kernel/locking/rtmutex_common.h:69`（`BUG_ON(w->lock != lock)`）|
| `t2-full-r2` | capture 未落地，必输轮 | `[capture] FT.sched_class @payload+0x1530 = ... (sent ...)` 未变化、`SLIDE=0x672462bb60 2MB_aligned=0` |
| `t2-full-r3` | 重跑中（见最终报告） | `work/logs/t2-full-r3.log` |

**r1 的 panic 归因（重要，不是 S2 的问题）**：probe 写（`GL_CHAIN_PROBE` 的 `mm->total_vm`）用
`locks[0]`，write1 又用 `locks[0]` ⇒ 同一伪 (lock,waiter) 对第二次 walk 读到脏 rb_node ⇒
`rt_mutex_common.h:69 BUG_ON(w->lock != lock)`。这正是 review2 P1-4/A3 的预测，已在源码修复：
`s1_pair()` 单次使用断言 + 专用 pair 编号（probe=10、write1=0…）+ `GL_PAIR_COUNT=11`。
（副作用：设备二进制因 `GL_S2_ALLOW_BLIND_REDIRECT` 未定义 ⇒ `s2_verify_and_arm()` 恒返回 -1 ⇒
 链写代码被 GCC 判为不可达而整体删除；这是"设备 S2 不可行"在二进制里的自证，见最终报告。）

## 最终报告（交付摘要）

### T1（计数修复 + S2 落位自证）：**达成**
- 推翻前提（源码级，已独立核验）：`CONFIG_SLUB` ⇒ `KMALLOC_SHIFT_HIGH = 13` ⇒ **不存在 kmalloc-16k**；
  pipe bufs 10240/20480/40960 B 分别落到 **order-2/3/4 页分配**（`kmalloc_large`）。
  前任 C2 的 `newslabs<=0` 门槛是恒真死门（12 次 s2v 0 次 VERIFY-OK 由此解释）。
- 修好：删死门 → redirect + `read(4095)` 读回自证（`word0 == PG(cand)` 才算命中）。
- 失败谱系（实测）：1 MiB/order-2 64 次 0 命中（r16）；2 MiB/order-3 64 次 0 命中（r17，
  `buddy order3 -65 / order4 +1` ⇒ 被丢弃的 32 KiB 被 `__free_one_page()` 合并成 **order-4**）；
  **4 MiB/order-4 命中**（r18）：`HIT cand0: pipe12 word0=0xffffffbfa5638400 == PG(0xffffffe958e10000)`、
  `VERDICT: S2-VERIFY-OK candidate0 bufs=0xffffffe958e10000 pipe=12`、`bytezero arm rc=0 remaining=1`。
  命中地址 = `S2 & ~0x8000`（64 KiB 基址），实测第 **13** 条 pipe。

### T2（设备形态端到端）：中间轮次失败记录（**最终判决见下文"T2 最终判决（t2-full-r6）：跑通"**）
- `t2-full-r1`：完整设备形态二进制里复现 **S2-VERIFY-OK（pipe2）+ bytezero arm rc=0**；
  随后 panic = review2 P1-4/A3 的 **pair 复用**（`kernel BUG at rtmutex_common.h:69`,
  `BUG_ON(w->lock != lock)`；probe 与 write1 都用 locks[0]）——**已修**（`s1_pair()`+专用 pair）。
- `t2-full-r2`：capture 未落地（`FT.sched_class` 未变、`SLIDE 2MB_aligned=0`）⇒ groom 抽奖。
- `t2-full-r3`：页面未清空（新加断言 `target-slab release: hit=33 want=34 WARN`）⇒ 首次 walk panic。
- 判据状态（**仅指 r1–r3 这几轮**）：capture 抖动；bytezero 只到"arm 成功"；`PROOF`/`CLEANUP` 未取得。
  **这些都被 r6（见"T2 最终判决"）与 m2-run-r1 覆盖：T2 已跑通，PROOF/CLEANUP 均已取得。**
- 结论：T2 的剩余障碍是 **groom/walk 抽奖**（与 S2 无关），单轮 ~15 min、成功率历史上 5/9 量级。

### T3（设备二进制/文档）：**完成（但语义收口为"设备 S2 fail-closed"）**
- `exploit/build/ghostlock-dev-unix-nosym` sha256 `18ce18d0696c9faa9f71afb109b4f034edb130cac1dd7efeb8bbd469eba8bf67`；
  `strings | grep -cE '^/proc/kallsyms|^/syms.txt'` = **0**。
- `ghostlock-scapq-full` sha256 `da910cf0a23e142e639f598c178dc7c899aecd055b6ac86bb0917e24b92b442c`（当前；`t2-full-r6` 当时用的是 `76771953…`、`m2-run-r1` 用的是 `fe0541b9…`，均早于后续门禁改动）。
- 文档：`DEVICE-RUN-PLAN-A.md`（§0.5–§0.7 + sha）、`progress-A.md`（S2 结论）、
  `REVIEW-FIXES-A.md`（第二轮审查逐条处置）。
- 设备二进制因 P0-2 的编译期门禁（`GL_S2_ALLOW_BLIND_REDIRECT` 未定义）而**不含可达的链写**
  （GCC 删除了 S2 成功后的死代码）⇒ "device-ready" 口径正式撤回，与 review2 结论一致。

### 仍未完成 / 风险
1. **Critical：设备 S2 不可行**（4 MiB pipe 需 `pipe-max-size≥4 MiB`+CAP_SYS_RESOURCE，uid2000 只有 1 MiB；
   1/2 MiB 已实测 0 命中）⇒ bytezero 不可用 ⇒ **HKIP pid=0 链路在真机被阻断**。
2. HKIP 备选评估：B（VMEMMAP_START）**不可行**（负 memstart ⇒ 未映射）；A（dmz）~50% panic 上界；
   C 只能拿到控制台 PROOF（`force_sig(SIGKILL)`，首个 capable()/fork 即死）。
3. A4：write2/3 附带写污染共享 `init_cred`（gid/suid），历史 QEMU PROOF 都在这被污染的内核里产生。
4. ~~P6：`GL_WAITER_OFF=0x98` 仍是未验证假设~~ → **已解决（M1）**：真实值 **0x58**，
   逐帧反汇编复核（`E-CARRIER-CANDIDATES.md` 推导表）+ `_Static_assert` 编译期钉住 +
   `GL_DEVICE_BUILD`/`GL_CARRIER_MCAST` 门禁；见 `REVIEW-FIXES-A.md` P2-7。
5. **真机** groom 的 discard guard 是 fail-open（计数不可读），miss 即 panic；**真机** T2 端到端未完成（QEMU 设备形态 T2 见下文最终判决 `t2-full-r6`：已跑通，PROOF/CLEANUP 均已取得）。

## 补充：T2 r4/r5 的两个关键发现（都已修）

1. **capture 回归（我自己引入的）**：slide 捕获依赖 walk 走 **owner 分支**后调用
   `rt_mutex_setprio(FT)` 把 `&rt_sched_class` 写进 `FT+0x150`。只有 **pair 0** 的 fake lock
   带 `owner=FT`（`gl_build_page` 只对 pair 0 设了 `put64(plk+0x18,FT)` 和 waiter prio=200）。
   我按 P1-4 把 probe 写从 pair0 改到 pair10 后，probe 的 walk 停在 lock 上、不再写 sched_class
   ⇒ `[capture] FT.sched_class ... = (sent ...)` 未变、`SLIDE 2MB_aligned=0`（r4/r5 都是这个）。
   修法：`GL_CAPTURE_PAIR`（默认 10，与 `GL_PAIR_PROBE` 对齐）在 `gl_build_page` 里给该 pair
   设 owner=FT + prio=200。**这一条说明 r4/r5 的失败与 groom 抽奖无关，是纯代码回归。**
2. **order-4 落位也会 miss**：r5 的 buddy 是 `order4 93→77`（16 次请求 -16，**没有 +1 合并**）
   ⇒ 该 boot 里被丢弃的 32 KiB 块**留在 order-3 链表**（没有向上合并），4 MiB 请求自然拿不到。
   ⇒ 只在 order-4 上押注不够，必须**同一次运行里两阶都试**：8 条 4 MiB（order-4）+ 40 条 2 MiB
   （order-3），候选仍是"64 KiB 基址 / 其上 32 KiB 半块"。已改并重建（`ghostlock-scapq-full`
   sha256 `76771953e0eb15ff8e03cd52fc2d9b6f9d8a6c3e578931f6982ff9d22072c505`），r6 用该二进制。

### T2 最终判决（t2-full-r6）：**跑通（QEMU 设备形态）**
见 `work/logs/t2-full-r6.log`：capture `SLIDE=0x1fa1a00000 2MB_aligned=1` →
`S2-VERIFY-OK candidate0 bufs=0xfffffffc61330000 pipe=0` → `bytezero arm rc=0` →
write1/bytezero/write2/write3 → `PROOF: MARK_UID0 uid=0 euid=0 pid=207` +
`child status: Uid: 0 0 4294967292 0` + `CapEff 0000007fffffffff` →
`CLEANUP(post-chain) rc=0`（r6 时该串尚未改名；M3 之后同一调用为 `CLEANUP(bootid-restore)`）。
panic/BUG/`UID root escalation` 计数全 0。
两条保留：① xattr 捕获（`DRAIN-CAPTURE-OK` marker 属 AF_UNIX 构建）；② **M2 订正**：`self-stat`
的 Pid 永远不可能变 0（HKIP 读 `task->pid`，getpid/proc 读 `task->tgid`+命名空间），且 pid=207
就是被换 cred 的那个 leaker —— 该判据按设计不成立，已改为 boot_id oracle 差分读回（见 M2 节）。
QEMU `hhee_enable=false` 使 HKIP 绕过只能在真机证明。第三次踩坑（capture 回归）已记录在上文。

## 验收 REJECT 后的修正（M1–M4，2026-12-14 22:2x）

- **M1（Critical，载体几何）**：`GL_WAITER_OFF` 0x98 → **0x58**（5 个设备目标）。
  我用 `work/ota/Image-hma` 独立复核了逐帧证据（kallsyms 多数是 CFI thunk，需跟 `b` 到真实体）：
  SyS_setsockopt real@0x1ed8a54 `stp x28,x27,[sp,#-96]!`=0x60，且 `cmp w22,#1; b.ne` 分出
  SOL_SOCKET 走 `bl sock_setsockopt.cfi`（0x80，**不是本路径**）、否则 `ldr x8,[x23,#40];
  ldr x24,[x8,#104]; blr x24` → sock_common_setsockopt real@0x1ede86c `sub sp,#0x40` →
  `blr sk_prot->setsockopt` → udp_setsockopt real@0x202cc68 `stp x22,x21,[sp,#-48]!`=0x30 →
  `bl do_ip_setsockopt`@0x202cccc（ip_setsockopt 已 LTO 内联）；do_ip @0x1fecd44 `sub sp,#0x1b0`，
  copy `add x0,sp,#0x38`@0x1fecfe8 + `mov w2,#0x108`@0x1fecfec。
  ⇒ D_c = 0x60+0x40+0x30+0x1b0−0x38 = **0x248**，off = 0x248−0x1f0 = **0x58**。
  另复核 futex 侧：SyS_futex 0xa0 + do_futex 0x220（`stp…!` 0x60 + `sub #0x1c0`），
  waiter 以 `add x2,sp,#0xd0`@0x22b124 传入 ⇒ D_W = 0x2c0−0xd0 = **0x1f0** ✓。
- **M2（High，pid=0 判据）**：判据改为 boot_id oracle 差分：`random_table[5].data = task+0x5F8`，
  读 boot_id 得到 pid 的 4 字节（BEFORE），byte 写后再读必须 `00000000`（AFTER），打印
  `HKIP-PID0 readback BEFORE/AFTER` + `HKIP-PID0-VERIFY … PASS/FAIL`。新增 `GL_PAIR_ORACLE`
  （复用 pair 6；与 `GL_S2_VERIFY_ONLY` 的 S2-intact 探针互斥——后者只在该构建里且会 park）。
  旧的 `/proc/self/stat` Pid 判据已删除并注明"按设计不可能成立"。
- **M3（High，cleanup 语义）**：保留现实现（指向自有页 + park，比写回 `&sysctl_bootid` 更安全：
  避免 16 字节静态数组被 `value+8` 附带写越界），把 `DEVICE-RUN-PLAN §5` 改成**实际行为 + 理由**；
  日志原因字符串 `post-chain` → `bootid-restore`（与文档/判据一致）。
- **M4（Medium，文档）**：`E-CARRIER-CANDIDATES.md` 推导表按真实链重写 + 订正记录（旧 0x98 的
  两处错误：混用 SOL_SOCKET 分支的 0x80、把已被 LTO 内联的 ip_setsockopt 重复计帧）；
  `GEOMETRY-DEVICE §7` 的"do_ip 栈拷贝 0x8/0xc 太短"改为实测 0x108@sp+0x38；
  `DEVICE-RUN-PLAN-A` 修：`GL_PAIR_COUNT=11`、设备二进制"含 S2/bytezero/cleanup"→ 已被 DCE 的
  fail-closed 表述、`scap-drain-r3` 不再当设备形态证据、G1 的 0x58、§5 cleanup 实况、sha 全部更新。
- 重建（0 error）后的当前 sha（R2/R5 门禁后，全部重新生成）：
  `ghostlock-dev-unix-nosym` = `18ce18d0696c9faa9f71afb109b4f034edb130cac1dd7efeb8bbd469eba8bf67`；`ghostlock-scapq-full` = `da910cf0a23e142e639f598c178dc7c899aecd055b6ac86bb0917e24b92b442c`；
  `ghostlock-scapq-s2v` = `dc2de7967975ba0977d88c4198d8a283139ba4800597a63001898a696e84fe0b`；`ghostlock-dev-nosym` = `db8a081585daebcf26a204e55ce7647fd2b9ee21343bc05949c57b46fca1f25d`（旧 `334a2658…` 已删除重建）。
  **零符号口径**：`dev-unix-nosym`/`dev-nosym`/`dsym`/`devprobe` 四个的
  `strings|grep -cE '^/proc/kallsyms|^/syms.txt'` 均为 0；`ghostlock-dev` 是
  带 kallsyms 符号源的调试变体（recipe 未定义 `GL_NO_KALLSYMS`，计数为 1），不计入。
- M5（设备 pipe-max-size 只读探测）**未做**：真机零操作。

## M2 新判据的实测 PASS 日志（2026-12-14 22:4x）

运行：`scripts/qemu-serial.sh 2700 ghostlock-scapq-full m2-run-r1`（二进制 `fe0541b9…`，含 M1 静态断言/M2 oracle/M3 字符串）。
**尝试次数 = 1**（首轮即命中，未消耗 4 次预算）。

关键行（`work/logs/m2-run-r1.log`）：

```
[s2] VERDICT: S2-VERIFY-OK candidate0 bufs=0xffffffce18150000 pipe=2 word0=PG(...)
[s2] bytezero arm rc=0 remaining=1
[gl] HKIP-PID0 readback BEFORE: boot_id=cf000000-cf00-0000-b8e7-e6f096ffffff
[gl] HKIP-PID0 readback AFTER:  boot_id=00000000-cf00-0000-b8e7-e6f096ffffff
[gl] HKIP-PID0-VERIFY: byte-write rc=0, pid bytes 00000000-cf00-0000-b8e7-e6f096ffffff
 (want 00000000) -> PASS
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
[gl] CLEANUP(bootid-restore): boot_id data -> 0xffffffce2d11a020 rc=0; parking for ever
```

读法：
- **BEFORE 的首 4 字节 = `cf000000`** = pid 207（0xCF）小端 ⇒ ① oracle 重定向到 `task+0x6F0` 成功，
  ② 顺带证明 QEMU 布局里 `task+0x6F0` 就是 pid（与 HKIP 在设备上 `ldrsw [task+0x5F8]` 的语义对应，
  设备偏移 0x5F8 由 `-DGL_TASK_HKIP_INDEX_OFF=0x5f8` 提供）。
- **AFTER 的首 4 字节 = `00000000`** ⇒ `gl_bytezero()` 的 4 字节写**确实落在 `task+0x6F0`**；
  `HKIP-PID0-VERIFY ... -> PASS`。
- 崩溃计数 0（`Kernel panic|Unable to handle|kernel BUG|Internal error|root escalation` 全 0）。
- 说明（不影响判据）：`boot_id` 读出的字符串自带尾 `\n`，所以 `(want 00000000) -> PASS`
  落在日志下一行；判据本身是 `HKIP-PID0-VERIFY` 行 + 紧随的 `-> PASS`。
- 同轮其它判据：capture `SLIDE=… 2MB_aligned=1`、`PROOF: MARK_UID0 uid=0`、
  `CLEANUP(bootid-restore) rc=0`；groom 仍偶发 `WARN: page NOT fully emptied`（这轮 hit=34 want=35
  但 capture/S2/链都成立）。

## `--carrier-only` 零写预检模式（代码已加，QEMU 冒烟通过 1 次）

用户决定"真机先不上"，所以该模式**只保留、不再刷验证**；但代码落地时顺手做的一次 QEMU 冒烟已通过：

- 触发方式：`./gl 0xffffffc000000000 0xffffffc080000000 --carrier-only`（也接受 `GL_CARRIER_ONLY=1`）。
- 行为：跳过 groom/捕获/S2/所有 `gl_write`；只建 futex 线程 + 让 waiter 停在 PI futex +
  由该线程发出载体系统调用（设备构建 = mcast `setsockopt`，QEMU 构建 = erec ioctl），
  打印 `CARRIER-ONLY carrier landed` 后 **park**。`gl_carrier_only(1)` 让 `gl_write()` 在
  "carrier landed" 之后立刻返回 1，**不调用 `sched_setattr`** ⇒ `rt_mutex_adjust_pi()` 不跑、
  陈旧 `rt_mutex_waiter` 不被 walk、不写任何内核对象。载体系统调用自身只有 `copy_from_user`
  写它自己的栈上缓冲（syscall 正常行为）。
- 判据（日志）：出现
  `[gl] CARRIER-ONLY carrier landed on tid <N> (carrier_rc=…)` 与
  `[gl] CARRIER-ONLY: RESULT=PASS …`；且**不得**出现 `[gl] sched_setattr` 或 `write1`。
- QEMU 冒烟（`work/logs/carrier-probe-q1.log`，设备二进制 + mcast 载体）：
  `carrier landed on tid 207 (carrier_rc=-1)` + `RESULT=PASS carrier_probe_rc=1`，
  panic 计数 0，`[gl] sched_setattr`/`write1` 计数均为 0。`carrier_rc=-1`=setsockopt 返回
  EINVAL（假组地址的预期结果，说明 copy 已执行完）。
- **判据的诚实边界**：`carrier landed` 只证明"载体线程真的跑起来了、载体 syscall 返回了"，
  **不证明 0x58 的栈几何**（几何只有在 `sched_setattr` 触发 walk 时才被检验，而那一步有写、
  有 panic 风险，不在本模式）。它能零风险地排掉"载体根本没跑起来/被 SELinux/权限挡住"这一整类。
- QEMU 冒烟后设备二进制重建（加了该模式，含 3 处 `CARRIER-ONLY` 字符串）：
  sha256 `18ce18d0696c9faa9f71afb109b4f034edb130cac1dd7efeb8bbd469eba8bf67`。

## 备注：M2 PASS 日志与当前二进制的对应关系

`work/logs/m2-run-r1.log` 由 `ghostlock-scapq-full` = `fe0541b9…`（当时）取得；当前
`scapq-full` = `da910cf0…`。两者差别只有四处**不影响默认路径**的改动：新增 `--carrier-only`
运行时分支（默认不进入）、`GL_DEVICE_BUILD`/`GL_CARRIER_MCAST` 编译期门禁（QEMU 构建不定义
`GL_DEVICE_BUILD`，不触发）、`s1_pair()` 注释、`PAIR-REUSE` 提示措辞（由 "fail closed" 改为
"DIAGNOSTIC ONLY"，见 R4）。`ghostlock-scapq-s2v` 现为 `dc2de796…`；
5 个设备目标已全部重建（`dev-unix-nosym` = `18ce18d0…`，`dev-nosym` = `db8a0815…`）。
A4 的两个选项见
`REVIEW-FIXES-A.md` 末尾"A4 附带写污染：两个明确选项"。
