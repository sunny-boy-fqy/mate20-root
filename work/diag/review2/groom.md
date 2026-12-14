# T3 审查：SLUB groom + S2 第二块 32 KiB 回收 + order-3 spray

审查对象：`exploit/tools/ghostlock.c`
审查时该文件正被其他 agent 并发修改（4977 → 5007 → 5044 行）。**本报告所有行号以
md5 = `f8186694c9179a4337de6200260548b7`、5044 行这一版为准**；若行号漂移，用文中给出的
函数名/代码片段定位。
方式：只读（grep 定位 + read 分段），未编译、未跑 QEMU、未连设备。

上一轮审查（`work/diag/CODE-REVIEW-2026-12-14.md` C1/C2/C3/H2/H4、修复记录
`work/diag/REVIEW-FIXES-A.md`）的结论逐条独立复核，结果放在第 3 节（"修复是否闭合"）。

---

## 0. 结论摘要

**S2（第二块 32 KiB 回收 → 可字节写内核目标）不是"概率不中"，而是在本内核上
编译期就不可达。** 它依赖的 `kmalloc-16k` slab cache 在 CONFIG_SLUB 下根本不存在，
因此：

- `kmalloc16k_slabs()` 在任何环境（QEMU / 真机）都返回 -1；
- C2 修复加的守卫 `if (g_s2_newslabs <= 0) return -1;` **恒真**，S2 永远 fail-closed；
- `S2-VERIFY-OK` 在 12 次 s2v 运行中出现 **0 次**，与"概率"无关；
- 下游 `GL_HKIP_PID_ZERO`（真机 HKIP pid=0 绕过）因此永不 arm，
  `gl_bytezero()` 从未被真正执行过一次 → **整条真机提权链的第 5 步是死路**。

在此之上还有 3 条独立的、即使砸掉 S2 也必须修的缺陷（G3/G4/G5），以及 3 条真机
可行性问题（G6/G7/G10）。

| 编号 | 严重度 | 一句话 |
|---|---|---|
| G1 | Critical | kmalloc-16k cache 不存在 → S2 前提不成立，S2 恒 fail-closed |
| G2 | Critical | S2 的"两个 16 KiB 对象落在同一 order-3 slab"是错的；且 resize 是 order-2，最多只占 32 KiB 的一半 |
| G3 | High | `buddy_order3()` 的 /proc 打开挤在 tight-release 与 burst 之间，正好偷走刚丢弃的 order-3 块 |
| G4 | High | `slot==0` 时 freeze 对象错（free 了别的 slab），设备 `-DGL_MIN_SLOT=0` 允许该值 → 静默不丢弃 |
| G5 | High | `slot==35` 且 `g_pad_n==0` 时窗口首个对象越界被跳过 → 目标 slab 永不空，静默失败且无断言 |
| G6 | High | 设备上 discard guard **fail-open**：`g_reclaim_ok` 恒 1，`ABORT-NO-DISCARD` 永不触发 |
| G7 | Medium | fd 预算检查把 socketpair 数当 fd 数，实际需求 2176 而阈值 1216 |
| G8 | Medium | Phase A 预排空被 `if (0)` 禁用，但注释仍声称必需（死代码/文档矛盾） |
| G9 | Medium | 无条件的 `pre[1]/pre[2]` 额外释放发生在关键窗口前，扰动布局 |
| G10 | Medium | 真机常驻子进程 ~1977 个，且每个 fork 继承当时全部 fd；ulimit/NPROC/内存未评估 |
| G11 | Info | `skb_shared_info = 320` **核对通过**（例外：这一条是"没问题"的确认） |

---

## 1. S2 段（G1 / G2 / G13）

### G1【Critical】`kmalloc-16k` cache 不存在 ⇒ S2 全程 fail-closed

**事实（代码侧）**

`exploit/tools/ghostlock.c:278`
```c
static int kmalloc16k_slabs(void)
{
	const char *paths[2] = { "/sys/kernel/slab/kmalloc-16k/slabs",
				 "/sys/kernel/slab/kmalloc-cg-16k/slabs" };
```
`exploit/tools/ghostlock.c:490`
```c
	if (g_s2_newslabs <= 0) {
		printf("[s2] S2-GUARD-FAIL: resize created no kmalloc-16k slab "
		       "(newslabs=%d) -> no redirect writes\n", g_s2_newslabs);
		return -1;
	}
```

**事实（内核侧，本仓库 `build/Code_Opensource/kernel/` 与 `recon/kernel_config.txt`）**

1. `recon/kernel_config.txt:281` `CONFIG_SLUB=y`（`:280` `# CONFIG_SLAB is not set`）。
2. `include/linux/slab.h:244`（`#ifdef CONFIG_SLUB` 分支）
   `#define KMALLOC_SHIFT_HIGH (PAGE_SHIFT + 1)` ⇒ 12+1 = **13**。
3. `include/linux/slab.h:267` `#define KMALLOC_MAX_CACHE_SIZE (1UL << KMALLOC_SHIFT_HIGH)`
   ⇒ **8192**。
4. `mm/slab_common.c:1106-1130` `create_kmalloc_caches()` 只在
   `KMALLOC_SHIFT_LOW(3) .. KMALLOC_SHIFT_HIGH(13)` 上建 cache，最大 **kmalloc-8k**；
   `kmalloc_info[]`（`:1004` 起）里的 `kmalloc-16k/32k/64k` 名字**从不注册**。
5. `kcalloc(256, sizeof(struct pipe_buffer))`，`struct pipe_buffer` = 40 字节
   （`include/linux/pipe_fs_i.h:21-27`：page 8 + offset/len 8 + ops 8 + flags 4 + pad +
   private 8）⇒ 10240 B > 8192 ⇒ `mm/slub.c:4131`
   `if (unlikely(size > KMALLOC_MAX_CACHE_SIZE)) ret = kmalloc_large(size, flags);`
   ⇒ `get_order(10240)` = **order-2 的 16 KiB 整页分配**，来自 buddy，不来自任何 slab。

**后果**

- `/sys/kernel/slab/kmalloc-16k/` 与 `/proc/slabinfo` 的 `kmalloc-16k` 行在任何构建形态下
  都不存在 → `kmalloc16k_slabs()` 恒 -1 → `g_s2_slabs_pre = -1`（`:315`）→ `:611-617`
   `newslabs` 保持 -1 → `:490` 守卫恒真。
- 所以 `S2-VERIFY-OK` **不是命中率问题，是永不可达**。日志实证：
  `work/logs/` 下 13 个 `s2v-*.log`，含 `S2-VERIFY-OK` 的 **0 个**；
  `work/logs/s2v-r13.log` 预热阶段即 `[s2] prewarmed 64/64 pipes before the groom
  (kmalloc-16k slabs=-1)`，随后 `[s2] S2-GUARD-FAIL: resize created no kmalloc-16k slab
  (newslabs=-1) -> no redirect writes`。
- 这个守卫是"安全"的（不会误写），但它把 S2 变成了永久 no-op；而 S2 是
  `GL_HKIP_PID_ZERO` 的唯一载体。

**下游影响（必须与 lead 的真机结论合并看）**

`exploit/tools/ghostlock.c:4717-4732`（`GL_HKIP_PID_ZERO` 分支）：
```c
                rp = gl_bytezero(idx, 0);
                ...
                if (rp != 0) {
                        printf("[gl] HKIP-BYPASS-UNAVAILABLE: refusing the credential "
                               "swap (a bitmap write would fault under HHEE)\n");
                        gl_park_safe(hwfd, "hkip-unavailable");
```
`gl_bytezero()` 只在 `gl_bytezero_init()` 成功后可用（`exploit/src/glstage.c:82-102`
置 `g_bz.ready`），而 `gl_bytezero_init()` 只在 `s2_verify_and_arm()` 里被调用
（`ghostlock.c:552`）。S2 fail-closed ⇒ `ready==0` ⇒ `gl_bytezero` 返回 -1 ⇒ 每次真机运行
都会走到 `HKIP-BYPASS-UNAVAILABLE` → `gl_park_safe` 永久 pause。
**即：4 个设备目标（`ghostlock-dev` / `-dsym` / `-dev-nosym` / `-dev-unix-nosym`，
`exploit/Makefile:160/184/205/254` 均带 `-DGL_S2_INTEGRATION=1 -DGL_HKIP_PID_ZERO=1`）
在 HKIP 这一步 100% 停住，后面的 write2/write3（real_cred/cred）永不执行。**

**建议修法（三选一，按代价排序）**

1. **放弃"kmalloc-16k"这个词，改成真正的 order-1/order-2 语义**：`F_SETPIPE_SZ` 的
   `kcalloc(nr_pages,40)` 在 nr_pages=128 时是 5120 B（kmalloc-8k slab 内，order-3 slab
   有 4 个 8 KiB 对象），nr_pages=256 时是 10240 B（order-2 整页）。想让 bufs 数组落进
   一个**已知 KVA 的 slab 对象**，应取 `F_SETPIPE_SZ = 128*4096 = 512 KiB`
   （`kcalloc(128,40)=5120` → kmalloc-8k，order-3 slab、4 obj/slab、步长 8192），
   并在 groom 里改用 **kmalloc-8k** 的丢弃块（`A=5120` 的 setxattr 路径本来就在用
   kmalloc-8k！）。此时 `S2+0`、`S2+0x2000` 两个候选才有"同一 order-3 slab 的两个对象"的
   真实含义，`page_struct_for()` 的 `(off>>6)` 公式也仍然成立。**这是唯一不需要新原语的修法**，
   但它要求 groom 丢弃的是 8 KiB 对象所在的 order-3 slab（kmalloc-8k 的 slab 是
   order-3、4 obj，与 mm_struct 的 order-3/36 obj 是不同 cache，需要第二套 groom 参数）。
2. **改找另一种"已知 KVA + 可字节写"的载体**：例如 `msg_msg` 首段（`kmalloc-8k`，
   `CONFIG_CHECKPOINT_RESTORE`？需核实）或 `setxattr` 的 kmalloc-8k 对象本身
   （但它是只读 value，无法字节写）。
3. **删掉 S2，改用"直接改 task_struct 里的 pid 字段"以外的 HKIP 绕过**：例如
   `GL_HKIP_PID_ZERO_DIRECTMAP`（Makefile 明确标注 "NOT a device path"，因为一次 8 字节
   指针写会把 tgid 半区写成指针高位，且 HHEE 下 bitmap 页只读）。

无论选哪条，`kmalloc16k_slabs()` 与 `g_s2_newslabs` 这套门槛都应删除或重写——
它现在只提供"看起来在验证"的假象。

### G2【Critical】"两个 16 KiB 对象落在一个 order-3 slab 的 S2+0 / S2+0x4000" 是错的

**事实**：`exploit/tools/ghostlock.c:566-578`（`s2_reclaim_and_park` 上方注释）
```c
 * The block that the groom just returned to the buddy allocator is the one
 * whose address we know (the leaker's mm sits in it).  Two 1 MiB pipes each
 * make F_SETPIPE_SZ allocate kcalloc(256, 40) = 10240 bytes, which comes from
 * the kmalloc-16k cache: one order-3 slab (32 KiB) holding two 16 KiB objects,
 * i.e. the two candidates S2+0 and S2+0x4000.
```
以及 `ghostlock.c:611-618`：
```c
	for (int i = 0; i < g_s2_npipes; i++) {
		r[i] = fcntl(g_s2_pipe_fd[i][1], F_SETPIPE_SZ, 1024 * 1024);
```
`GL_S2_PIPES` = 64（`:141`），`s2_prewarm_pipes()`（`:309`）会把 **64 条** pipe 全部
prewarm 并在释放窗口后全部 resize，而不是注释说的"two 1 MiB pipes"。

**事实（kernel）**：由 G1 第 5 条，10240 B 走 `kmalloc_large` → `alloc_pages(order=2)`，
得到一块 **16 KiB 的 buddy 块**，不存在"slab"这层概念。

**后果（两层）**

1. order-2 分配**只能吃掉被丢弃的 32 KiB 块的一半**（buddy 会把 order-3 块拆成两个
   order-2）。因此 `S2` 与 `S2+0x4000` **不可能同时**是 bufs 数组：第二条 pipe 的
   order-2 块要么来自别处的空闲 order-2，要么是被拆开的另一半——而"哪一半"由
   `expand()` 的顺序决定（同 `ghostlock.c:2898-2914` 自己引用的 `mm/page_alloc.c`
   `expand()` 语义：order-N 拆分时保留 LOW 半、HIGH 半入 free_area[N-1]）。
   即：候选地址的推导**混淆了 "slab 对象下标" 与 "buddy 拆分顺序"**，两者不是一回事。
2. 64 条 pipe 全部 resize ⇒ 64 次 order-2 请求同时涌向刚释放的这块区域，
   第一条拿到目标块（或抢走了它），后续 63 条把周围的 order-2/order-3 全部打散。
   `s2_verify_and_arm` 随后按"两个候选"去写 `buf[0].page`（`:505-513`），一旦两个候选
   都不是 bufs 数组，就是**对无关内核页的 8 字节写**（正是 C2 想防的事）。

**建议修法**：见 G1 建议 1。若保留 pipe 方案，至少：
(i) 只 resize 需要的条数（2 条），其余 pipe 在 resize 前 close（注意 prewarm 的 64 条是为
    "命中率"准备的，但代价是 64 次 order-2 分配，与"精确占位"目标冲突）；
(ii) 把候选地址的推导改成"同一个 order-3 块内的两个 16 KiB 半块"，即
   `S2` 与 `S2+0x4000` 只有在**目标块是 lower 半**时才成立（`target_page & 0x8000 == 0`）；
   对 upper 半目标，候选应是 `S2` 与 `S2-0x4000`。当前代码无条件用 `+0x4000`
   （`:475` `g_s2_cand[1] = g_s2_cand[0] + 0x4000;`），对 upper 半目标是**地址错的**。

### G13【Low，文档/实现不一致，并入 G2】注释里"four pipe fds"/"两条 pipe"与实际 64 条不符

`ghostlock.c:123-132` 注释仍写 "the child passes S2 plus the **four** pipe fds back"，
`:570` 写 "Two 1 MiB pipes"，实际 `GL_S2_PIPES=64`、每 pipe 2 fd ⇒ **128 fd**。
`REVIEW-FIXES-A.md` 里已承认"pipe 参数漂移（源码现为 64）"，但注释未同步，后续审查者
仍会被误导。另：`ghostlock.c:2369-2371`
```c
#if GL_S2_PIPES * 2 > 253
#error "GL_S2_PIPES too large for one SCM_RIGHTS message (SCM_MAX_FD=253)"
#endif
```
这条断言是对的（128 ≤ 253），保留。

---

## 2. spray 段（G3 / G7 / G11）

### G3【High】`buddy_order3()` 把 /proc 打开塞进了 tight-release → burst 的关键窗口

**事实**：`exploit/tools/ghostlock.c:3908-3931`
```c
        if (g_xattr_armed) {
#ifdef GL_FORCE_UNIX_SPRAY
            int calls = 0;   /* device rehearsal: only the AF_UNIX path is usable */
#else
            int calls = xattr_spray(g_xattr_payload, XATTR_MAX_CALLS);
#endif
            long b3_before = buddy_order3();          /* ← 这里 */
            printf("[reclaim] tight spray: xattr=%d (order3 free before %ld)\n",
                   calls, b3_before);
            ...
            if (calls <= 0) {
                ...  sendmmsg 分批 burst ...
```
而 `buddy_order3()`（`:913-941`）做的是 `open("/proc/buddyinfo")` + `read()`。

**后果**：设备形态下 `GL_FORCE_UNIX_SPRAY` 恒定义（`exploit/Makefile:160/205/215/254`），
所以 `calls` 恒 0，**真正干活的只有后面的 sendmmsg burst**；而 `b3_before` 在 burst
**之前**执行，等于在"刚把 36 个 mm_struct 对象全部 free、目标 order-3 块刚进 buddy"与
"我们抢它"之间插入了一次 /proc 打开 + seq_file 读。这正是本文件自己在别处反复警告的陷阱，
例如 `:3900-3905`：
```
 * report_mm_cache() opens /proc/slabinfo, and a single open allocates a
 * struct file/dentry -- exactly enough to take the order-3 block we
 * just freed.
```
以及 `:4274-4280` "No diagnostics here: reading /proc/slabinfo opens a file, which
allocates, and this is the window that must stay clean."

**结论：这不是推测，是代码与自己的注释直接冲突。** `b3_before` 必须在 burst 之后取
（或整个删掉，因为设备上它没有任何判定作用——真正的判定在 `:4024` 的 `slab_sysfs("slabs")`，
而那条在设备上也是 -1，见 G6）。

**建议修法**：把 `long b3_before = buddy_order3();` 移到 `if (calls <= 0) { ... }` 块之后；
若只是日志，加 `#ifndef GL_FORCE_UNIX_SPRAY` 编译掉。

### G11【Info / 核对通过】`SKB_SHARED_BYTES = 320` 成立

任务问"320 字节假设是否有源码依据"。**有，且成立**：

`ghostlock.c:1034-1044`
```c
#ifdef GL_SPRAY_ORDER3
_Static_assert(SPRAY_BYTES + SKB_SHARED_BYTES == 32768,
               "order-3 datagram must fill one 32 KiB block");
#endif
```
按 `build/Code_Opensource/kernel/include/linux/skbuff.h:490-519` 逐字段算：
`_unused/nr_frags/tx_flags/gso_size/gso_segs` = 8；`frag_list` 8 → 16；
`hwtstamps`(ktime_t=s64) 8 → 24；`gso_type/tskey/ip6_frag_id` 12 → 36；
`dataref`(atomic_t, 4 字节对齐) → 36..40；`destructor_arg`(8 对齐) → 40..48；
`frags[MAX_SKB_FRAGS]`，`MAX_SKB_FRAGS` 由 `skbuff.h:301-305`
`#if (65536/PAGE_SIZE + 1) < 16` 否 ⇒ `17`，`skb_frag_struct` 在 64 位上为
8(page)+4(page_offset)+4(size)=16（`skbuff.h:315-326`）⇒ 17×16 = 272；
**总计 48 + 272 = 320**。且 `CONFIG_HW_PACKET_TRACKER` 未设
（`arch/arm64/configs/merge_kirin980_defconfig:6050` `# CONFIG_HW_PACKET_TRACKER is not set`），
否则会多 12 字节并把 `SKB_DATA_ALIGN(320)` 推到 384、把整块推到 order-4。
`32448 + 320 = 32768`，两者都 64 字节对齐 ⇒ `SKB_DATA_ALIGN` 不改变尺寸 ⇒
`kmalloc_large(32768)` → order-3。**这条假设是安全的**，但脆弱：任何打开
`CONFIG_HW_PACKET_TRACKER` 的构建都会静默变成 order-4。建议加注释锚定这个 config 依赖。

### G7【Medium】fd 预算检查少算一倍

**事实**：`exploit/tools/ghostlock.c:2398-2404`
```c
        if (file_limit.rlim_cur != RLIM_INFINITY &&
            file_limit.rlim_cur < 2 * SPRAY_SOCKS + 2 * GL_S2_PIPES + 64)
            printf("[gl] WARNING: RLIMIT_NOFILE=%llu may be too small for "
                   "2x%d spray fds + 2x%d S2 pipe fds\n", ...
```
`2 * SPRAY_SOCKS` 把"**socketpair 数**"当成了"fd 数"。实际：
`setup_sockets()`（`:1478-1499`）对 `kind<2` × `SPRAY_SOCKS` 各建一个 `socketpair`，
**每个 socketpair 占 2 个 fd** ⇒ 拍照 fd 用量 = `2 * 2 * SPRAY_SOCKS` = **2048**，
加 S2 的 128 个 = **2176**；而阈值是 `2*512 + 2*64 + 64 = 1216`。
`SPRAY_SOCKS=512` 只在设备目标里定义（`Makefile:160/205/215/254`），QEMU 形态是 32。

**后果**：真机 `RLIMIT_NOFILE` 若是常见的 1024/4096，检查会**误判为"够用"**
（1216 < 4096 通过），随后 `setup_sockets()` 在第 ~500 个 socketpair 处返回 -1 →
`goto fail_after_leak`，整轮 groom 白做（groom 已花掉几分钟）；或更糟，`spray_sockets`
半初始化后 `send_burst()` 用到 -1 fd。Android shell 的 `RLIMIT_NOFILE` 常见 32768，
但不同 ROM/`ulimit -n` 差异大，必须按真实 fd 数检查。

**建议修法**：阈值改成 `4 * SPRAY_SOCKS + 2 * GL_S2_PIPES + 64`，并把它从 WARNING
升级为 fail-fast（`return 1`），在 groom 之前就失败。

---

## 3. groom 段（G4 / G5 / G8 / G9 / G10）

### G4【High】`slot == 0` 时 freeze 用了别的 slab 的对象，设备构建允许该值

**事实**：`exploit/tools/ghostlock.c:3553-3557`
```c
    size_t freeze_idx = 0;
#ifdef GL_FIXED_GEOM
    if (g_gl_slot > 0 && (size_t)g_gl_slot <= pre_count)
        freeze_idx = pre_count - (size_t)g_gl_slot;
```
`pre_count = objects_per_slab - 2 = 34`（`:2712`），填充顺序为
`pre[0..33]` → leaker A（见 `:3509-3513` 注释）。设 leaker 在目标 slab 的 slot 为 `s`
（`g_gl_slot`，由 `:2934` `(shared->mm - target_page) / 896` 得出）：

- `s = 1` ⇒ `freeze_idx = 33` ⇒ `pre[33]` 在 slot 0 ✔
- `s = 34` ⇒ `freeze_idx = 0` ⇒ `pre[0]` 在 slot 0 ✔
- `s = 35` ⇒ 条件 `g_gl_slot <= pre_count`（35 ≤ 34）**假** ⇒ `freeze_idx = 0`。
  此时 `pre[0]` 落在目标 slab 的 slot 1（因为 A 在 slot 35，往前数：pre[33]=slot34…pre[0]=slot1），
  **仍在目标 slab 内**，所以"任意一个满 slab 的对象"原则下仍能 freeze 目标 slab ✔（侥幸）
- `s = 0` ⇒ 条件 `g_gl_slot > 0` **假** ⇒ `freeze_idx = 0` ⇒ 释放 `pre[0]`。
  但 s=0 意味着 A 占 slot 0，目标 slab 的其余 35 个对象是 `post[0..34]`，
  **`pre[0]` 根本不在目标 slab 里**（它在 A 之前的那一块），于是 freeze 落在**另一个 slab**上，
  目标 slab 从未被 freeze → 后续 `unfreeze_partials()` 排空链上也没有它 →
  `discard_slab()` 永不执行 → 静默失败（日志表现为 `mm slabs` 不变，
  而被 G6 的 fail-open 掩盖成 "ok=1"，继续走到 walk → 崩溃）。

**为什么这是现实风险而不是理论**：设备四个目标都带 `-DGL_MIN_SLOT=0`
（`exploit/Makefile:160/184/205/215/254`），`:2953` 的早退门槛
`if (slot < GL_MIN_SLOT)` 在 `GL_MIN_SLOT=0` 时**永不触发**，所以 slot=0..29 全部放行。
而 `notes/EVIDENCE.md §九·四补`（被 `:2941-2952` 引用）明确记录
"every run at slot 5..16 failed" —— 现在这些 slot 在设备上**全部会走到 walk**。

**建议修法**（两处，都很小）：
1. `:3553` 的 freeze 选择改为按 slot 分类：
   `if (s >= 1 && s <= pre_count) freeze_idx = pre_count - s;`
   `else if (s == 0) { /* 用 post[0] */ }`
   `else /* s == 35 */ freeze_idx = 0;`
   即 s==0 时要 freeze `post[0]`（它在目标 slab 的 slot 1），而不是 `pre[0]`。
2. 同时把设备构建的 `-DGL_MIN_SLOT` 从 0 提回 ≥1（QEMU 是 30），或把
   `:2953` 的条件改成 `if (slot < GL_MIN_SLOT || slot == 0)`。

### G5【High】`slot == 35` 且 `g_pad_n == 0` 时窗口首个对象越界被静默跳过

**事实**：`exploit/tools/ghostlock.c:3853-3870`
```c
            long a_pos = (long)g_pad_n + (long)pre_count;   /* index of A */
            long first = a_pos - (long)g_gl_slot;
            long last = a_pos + ((long)objects_per_slab - 1 - (long)g_gl_slot);
            for (long k = first; k <= last; k++) {
                if (k == a_pos)
                    continue;               /* A is killed last, below */
                struct proc_ref *r = NULL;
                if (k >= 0 && k < (long)g_pad_n)
                    r = &g_pad[k];
                else if (k >= (long)g_pad_n &&
                         k < (long)g_pad_n + (long)pre_count)
                    r = &pre[k - (long)g_pad_n];
                else if (k > a_pos && k - a_pos - 1 < (long)objects_per_slab)
                    r = &post[k - a_pos - 1];
                if (r && r->pid > 0) { ... hit++; }
            }
```
边界核对（`objects_per_slab=36`、`pre_count=34`）：

| `g_gl_slot` | `first` | `last` | 实际释放 | 判断 |
|---|---|---|---|---|
| 0 | `a_pos` | `a_pos+35` | `post[0..34]` | ✔ 35 个 |
| 34 | `a_pos-34` | `a_pos+1` | `pre[0..33]`? 实为 `pad`/`pre` 依 `g_pad_n` | ✔ 需 `g_pad_n` 足够 |
| 35 | `a_pos-35 = pad_n-1` | `a_pos` | `pad[pad_n-1]` + `pre[0..33]` | ⚠ 见下 |

`slot=35` 时 `first = g_pad_n - 1`：
- `g_pad_n >= 1`：`first` 落在 `pad[g_pad_n-1]`（最后一个 pad 子进程），后面接
  `pre[0..33]`，共 35 个 + A = 36 ✔（这正是 `:3845-3847` 注释说的
  "the page reaches back into the padding children"）。
- **`g_pad_n == 0`**：`first = -1`，三个 `if/else if` 全部不匹配 ⇒ `r = NULL` ⇒ 静默跳过，
  只释放 34 个对象 ⇒ 目标 slab 永远剩 1 个活对象 ⇒ 永不 `inuse==0` ⇒ 永不 `discard_slab()`
  ⇒ 静默失败（又被 G6 掩盖）。**注意这里没有 OOB 写**（`k >= 0` 判断兜住了），
  所以是"安全地失败"，但**没有任何断言/日志告诉使用者"少释放了一个对象"**——
  `hit` 变量在 `:3886` 被 `(void)hit;` 丢弃。

`g_pad_n == 0` 不是不可能：`want = objects_per_slab`（36）或
`objects_per_slab - 1 - slot_b`（`:2684-2686`），若 `start_sleeper_nofd()` 在第 1 次就失败
（真机 `NPROC` 上限、内存不足）`made = 0`，`:2691` `g_pad_n = 0`，代码**不报错继续**。

**建议修法**：
1. 把 `hit` 打出来并与期望值（`objects_per_slab - 1`）比较，不等则打印
   `S2-TIGHT-RELEASE-SHORT`（或至少 WARNING），并据此设置一个"不要走 walk"的标志。
2. `pad` 至少 fork 1 个，失败则 fail-closed（`goto fail_with_leak`）。
3. 增加 `if (first < 0)` 的显式提示——现在这种情况等于"目标 slab 里有不归我们管的对象"，
   从设计上就不该继续。

### G8【Medium】Phase A 预排空被 `if (0)` 永久禁用，注释仍声称必需

**事实**：`exploit/tools/ghostlock.c:3558-3569`
```c
    /* Phase A: drain whatever is already on this cpu's chain, so the target's
     * own freeze starts from a known-empty chain.  14 pushes of one free
     * object each makes pobjects exceed cpu_partial (13) and put_cpu_partial()
     * calls unfreeze_partials() before inserting the 15th page. */
    if (0) {
        int pushed = 0;
        for (int s = 0; s < GL_PREFILL + 1; s++) {
```
`if (0)` 让整段（含 `printf`）恒不执行。注释却仍然把它描述成"必需的第一步"。

**后果**：不是功能 bug（死代码不执行），但**是审查陷阱**：读代码的人会以为链上已经排空。
而且它与 `:3630-3642` 的 `GL_FIXED_PREFILL` 13 次 push 是两套互相竞争的解释
（一套说"先排空再 freeze"，另一套说"13 次 prefill 后 freeze 是第 14 次 push"）。
`GL_FIXED_DRAIN_PUSHES` 的注释（`:790-816`）自己承认
"relying on 13 prefills + 1 push leaves the count short about 40% of the time"。

**建议修法**：删掉 `if (0)` 块（或 `#if 0`），并在 `GL_FIXED_PREFILL` 处注明
"Phase A 已废弃，13 次 prefill 的语义是 X"。当前 40% 的 drain 失败率是这条链路
最大的不确定性来源之一，留着两套矛盾的注释只会让下一轮审查继续绕圈。

### G9【Medium】无条件的 `pre[1]/pre[2]`、`post[0]` 额外释放扰动关键窗口

**事实**：`exploit/tools/ghostlock.c:3645-3660`
```c
        for (int extra = 1; extra <= 2 && extra < (int)pre_count; extra++) {
            if (pre[extra].pid <= 0)
                continue;
            kill(pre[extra].pid, SIGKILL);
            ...
            report_mm_cache("DIAG extra pre free (want +1 once)");
        }
```
以及 `:3678-3687`：
```c
        if (objects_per_slab > 0 && post[0].pid > 0) {
            kill(post[0].pid, SIGKILL);
            ...
            report_mm_cache("DIAG control: post[0] freed (want +1)");
        }
```
这两段被标为 "DIAG"，但**没有 `#ifdef` 包裹**，在生产路径上无条件执行。
`pre[1]`、`pre[2]` 是目标 slab 附近的**任意**对象（不保证在目标 slab 内），
`post[0]` 则明确在目标 slab 之后那一块。三者都会向 per-CPU partial 链 push，
且 `report_mm_cache()` 自身打开 `/sys/kernel/slab/...`（`slab_sysfs`，`:743-760`）
——又是一次"在关键窗口里做分配"（与 G3 同类问题，但在更早的阶段）。

**建议修法**：用 `#ifdef GL_DIAG_FREE` 包起来；或至少在 `GL_FIXED_GEOM` 设备构建里
把它们编译掉（设备上 `report_mm_cache` 全是 -1，本来也没有信息量）。

### G10【Medium】真机资源预算没有评估（进程数 / fd / 内存）

按当前源码统计**常驻子进程**（都 `pause()` 不退出，每个持有一个 `mm_struct`）：

| 组 | 数量 | 出处 |
|---|---|---|
| burn | ≤ **720** | `:817` `#define GL_BURN 720`，`:2508-2522` |
| pad | ≤ 36（通常 1..36） | `:2682-2693`，`calloc(objects_per_slab+1)` |
| pre | **34** | `:2712` `pre_count = objects_per_slab - 2` |
| post | **36** | `:3030-3041` |
| ballast | ≤ **576** | `:821` `#define GL_BALLAST 576`，`:3060-3092` |
| seeds | **16 × 36 = 576** | `:730` `SEED_SLABS 16`，`:3095-3105` |
| held/leaker | 1..6 | `MAX_HELD_PROCESSES 4096` |

合计 **≈ 1977 + 若干**。任务里"720 子进程 + 576 压舱"的说法**低估了一半**：
`burn(720) + ballast(576) + seeds(576) + pad/pre/post(≤106) ≈ 1978`。

三个真机风险：
1. **`RLIMIT_NPROC`**：Android 默认对 shell 常是 `ulimit -u` 无限制或很大，但
   `fork()` 失败在 `:2513` / `:2541` 处是 `break`（静默少 fork），
   `g_burn_n`/`g_ballast_n` 会变小 —— G5 的 `g_pad_n==0` 场景就是这么来的。
2. **内存**：1978 个进程 × (task_struct ~9 KiB + 内核栈 16 KiB + mm_struct 896 B +
   page tables) ≈ **50–60 MiB 内核内存**，全部计入 kernel 无 swap。设备 8 GB 里
   `slab`/`vmalloc` 是否够要实测；`notes/DEVICE.md:575` 只记了计数器不可读，没记内存余量。
3. **fd 继承**：`fork_sleeper()` 只在 `g_child_sweep` 时清 fd（`:1290-1296`），
   而 pad/pre/post/ballast/seeds 都是 `start_sleeper_nofd()`/`start_sleeper()`
   的普通路径；`setup_sockets()`（2048 fd）在 seeds **之后**调用（`:3202`），
   所以这批子进程**不**继承 socket fd —— 这点是对的。但 S2 子进程
   （`:4366` `s2_spawn()`）在 `setup_sockets()` **之后**，靠 `:349-359` 的
   "关掉 3..maxfd 除 sv[1] 外全部" 清理，逻辑正确但会遍历 2048+ 个 fd，耗时。
   `PR_SET_PDEATHSIG` 已加（`:348`），父死子亡 ✔。

**建议修法**：把上述计数打成一行启动日志（`[groom] residents: burn=%zu pad=%zu pre=%zu
post=%zu ballast=%zu seeds=%zu total=%zu`），并在 fork 失败时区分"资源不足"与"其它"，
真机首次运行前用 `ulimit -u`/`ulimit -n`/`MemAvailable` 做一次前置检查。

---

## 4. 对上一轮审查修复的复核（C1 / C2 / C3 / H2 / H4）

| 编号 | 声称 | 复核结论 | 证据 |
|---|---|---|---|
| **C1**（pipe 在释放后才创建） | 修了 | **机制上修对了，但前提错了**：`s2_prewarm_pipes()` 确实在 `--s2` 子进程 main 里、groom 之前调用（`:2382-2387`），释放后只做 `F_SETPIPE_SZ`（`:611`）。所以"640 B `kcalloc(16,40)` 先把 32 KiB 切成 kmalloc-1k slab"这条链**确实被切断**。但 resize 的 10240 B 根本不来 slab（G1），所以切断了一条不存在的因果链。 | `ghostlock.c:309`（prewarm）、`:2382`（调用点）、`:611`（resize） |
| **C2**（先盲写后验证） | 修了 | **没修好，改成了恒 fail-closed**：门槛 `g_s2_newslabs > 0` 永不可满足（G1）。安全性是"对"的（不会盲写），代价是 S2 永久不可用。**这不是"设备缺 sysfs"，是设计层面死路。** | `ghostlock.c:490`、`278-291` |
| **C3**（失败路径不统一） | 修了 | ✔ 复核通过：`gl_park_safe()`（`:2337-2352`）在 `g_cap_slide` 为 0 时**不写**恢复（`:2345`），只打印并 `pause()`；S2 失败路径（`:4520-4529`）改为 park 而非 return；armed pipe 不 close。 | `ghostlock.c:2337`、`:4520` |
| **H2**（第二轮 burst 用 `g_xattr_payload`） | 修了 | ✔ 复核通过：`:4284` `burst_payload = g_xattr_payload ? g_xattr_payload : aligned_payload`。缓冲 `malloc(XATTR_PAYLOAD=32700)`（`:3328`），以 `SPRAY_BYTES=32448` 读取**不越界**。 | `:3328`、`:4284-4287` |
| **H4**（`GL_SLOTS` 8→16） | 修了 | ✔ `exploit/src/glstage.c:36` `#define GL_SLOTS 16`，`:379` `g_slot_next++ % GL_SLOTS`。 | 同左 |
| **Medium**（`GL_S2_PIPES=64` 与旧日志 16 不符） | 已注明 | ✔ 但注释未同步（G13） | `:123-132`、`:570` |

**净结论：C1 修的是一条不存在的因果链；C2 把"盲写"换成了"永不做"；
C3/H2/H4 是真闭合的。** 所以 `REVIEW-FIXES-A.md` 的待办第 2 条
（"C1/C2/C3 修复后的 S2 端到端验证…确认 `S2-VERIFY-OK`"）**在现有设计下永远无法完成**，
这一条应该改成"重新设计 S2 载体"。

---

## 5. 事实 / 推测 分界

**事实（有源码或日志直接支撑）**

- G1 全部 5 条、G2 的 `kmalloc_large` 分支、G3 的调用顺序、G4/G5 的索引算术、
  G6 的 fail-open、G7 的 fd 计数、G9 的无 `#ifdef`、G10 的常量值、
  G11 的 `skb_shared_info=320` 推导。
- `S2-VERIFY-OK` 在 13 个 `work/logs/s2v-*.log` 中出现 0 次。

**推测（未实测，需 QEMU/GDB 或真机确认）**

- G4 中 `slot==0` 的实际发生率：取决于 KernelSnitch 泄漏落在哪个 slot。
  `GL_MIN_SLOT=0` 让 0..29 全放行，但历史日志只观察到 5..35。
- G2 第 2 点"upper 半目标时候选地址应为 `S2-0x4000`" —— 这是从
  `ghostlock.c:2898-2914` 自己引用的 `expand()` 语义推出的，未在 QEMU 打印过
  `target_page` 的 bit15 与两次 order-2 返回地址的实际关系。
- G10 的内存估算（50–60 MiB）是 `sizeof(task_struct)≈9 KiB + 16 KiB 栈` 的粗算，
  未用真机 `/proc/meminfo` 核对。

---

## 6. 给 lead 的三条行动建议（按优先级）

1. **冻结 S2 相关的一切调参**（`GL_S2_PIPES`、`newslabs` 门槛、64 条 pipe 的 resize）——
   在 G1 的设计错误修掉之前，任何 S2 参数调整都不会产生 `S2-VERIFY-OK`，
   只会制造"又跑了一轮"的假进展。
2. **先修 G3**（一行移动）和 **G6**（设备上把 `g_reclaim_ok` 改成显式 fail-closed 或
   引入一个不依赖 sysfs 的替代判据，如 `GL_XATTR_READBACK` 的 owner 检查）。
   这两条决定了"即使 groove 成功，walk 会不会在错误的页上 panic"。
3. **S2 的替代方案**按 G1 建议 1 走（kmalloc-8k / `F_SETPIPE_SZ=512 KiB`），
   因为它复用已有的 setxattr kmalloc-8k groom 知识，不需要新原语；
   同时把 `GL_HKIP_PID_ZERO` 的真机链在文档里标为"阻塞于 S2 重设计"，
   避免继续按"只差一次成功运行"排期。

---

## 7. 版本说明（重要，阅读前必看）

**本报告的每一处 `file:line` 都锚定 `exploit/tools/ghostlock.c` 的
5044 行 / md5 `f8186694c9179a4337de6200260548b7` 这一版。**

审查期间该文件被**另一个 agent 并发修改**（与本次审查无关，lead 已知情）：

| 时间 | 行数 | md5 | 备注 |
|---|---|---|---|
| 18:54（本审查开始前） | 4977 | `a73f23b70a38767b2995843527c47219` | 首次读取 |
| 18:55 | 5007 | — | 首次并发变更 |
| 19:05 | **5044** | **`f8186694c9179a4337de6200260548b7`** | **本报告锚定版本** |
| 19:23 之后（当前） | 4972 | `6195cfe1…` | 已含下述部分修复 |

**当前版本已经被改掉的部分**（据 lead 转述的另一 agent 修复，本报告未再核对）：

- `s2_prewarm_pipes()` 上方新增了「本内核没有 kmalloc-16k cache，S2 实际是 buddy
  order-2 分配」的注释；
- `S2-PIPES-ARMED` 的打印改成 order-2 语义。

即：本报告 **G1/G2** 描述的"kmalloc-16k 前提不成立"这一**结论层面已被承认**，
但**代码层面的守卫是否已拆除，本报告不覆盖**——在锚定版本里，
`s2_verify_and_arm()` 中的旧守卫仍然存在：

```c
	if (g_s2_newslabs <= 0) {
		printf("[s2] S2-GUARD-FAIL: resize created no kmalloc-16k slab "
		       "(newslabs=%d) -> no redirect writes\n", g_s2_newslabs);
		return -1;
	}
```
（锚定版本 `:490`）

因此：**在确认当前 4972 行版本的该守卫已被删除或被 order-2 语义替代之前，
G1 的下游结论（S2 恒 fail-closed → `gl_bytezero` 永不 arm →
`HKIP-BYPASS-UNAVAILABLE` → 4 个设备目标 100% 停住）仍然成立。**
复核 G1 只需在当前版本上重跑一条命令：

```
grep -n "newslabs <= 0" exploit/tools/ghostlock.c
```

若仍有匹配，则下游结论不变；若已无匹配，需另行核对新的 order-2 语义是否能真正
给出"所述 16 KiB 块就是目标 order-3 块的一半"的证据（本报告 G2 指出的
`+0x4000` 候选推导问题在新语义下**依然存在**，需一并看）。

其余条目（G3/G4/G5/G6/G7/G8/G9/G10/G11）落在 `buddy_order3()` 调用位置、
freeze/释放索引推导、discard guard、fd 预算、`if (0)` 死代码、进程预算、
`skb_shared_info` 推导上，均**不依赖 S2 的载体语义**，行号可能漂移但结论可直接沿用。

> 免责：本报告为只读审查，未编译、未跑 QEMU、未连设备；所有"事实"均有
> `file:line` 或内核源码/日志支撑，"推测"已在第 5 节单列。行号会随并发编辑漂移，
> 请以文中代码片段为准重新定位。
