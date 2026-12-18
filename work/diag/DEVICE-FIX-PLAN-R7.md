# 真机修复方案 R7：dma-kmalloc-4k slab 模板穷举捕获（修复 R6 真机 walk panic）

日期：2026-12-18
状态：待两名独立审查员审查（ACCEPT 前不得修改 exploit 代码/上真机）

## 0. 背景：R6 真机结果与根因分析

### 0.1 真机 R6 执行事实（boot_id `db5a8fa9-09e0-42a0-9fba-0c24396dc626`）
- 预检 PASS（含用户指示的 `work/tmp/r6fill` 预占 + `memhold 160000`）；capture READY。
- host 日志：`r6-early hh0=0 free=162065`，`r6-guards`，`r6-prep free=99034
  A=99034 A_FLOOR=14273 C_des=18369 scratch=36738 A0=99034 A0_req=59203`，
  prewarm `target=74591 N=89343 keep=11168 freed=78175`，
  Phase1 `sent=57248 A=23367 F4k=24 skbuff_free=20934`，
  Phase2a/final `confirmed_empty=1 fallback_slabs=25/26 conf_pages=1 A_conf0=23424`，
  `r6-post: mm=83/2988/2766->82/2952/2765 skbuff_delta=(0,0) dma4k_delta=(0,0)
  pcp0=340->pcp1=341 hh=0->0 free=23424->23424 guard=ok`。
- 但进入 GhostLock stage 后首轮 `gl_write`（写 `mm_b+total_vm` 的 probe）：
  `[probe] mm_b=0xffffffc121b1c280 S=0xffffffc00cae8000`
  → `W LOCK_PI/O LOCK_PI/CMP_REQUEUE_PI/W WAIT_REQUEUE_PI` → `carrier landed on
  tid 15168; triggering walk` 后 **无 `sched_setattr(...)` 行、无 `[probe] write
  rc=0`、无 capture/slide/marker**，host capture EOF；设备重启
  （`sys.resettype=abnormal:AP_S_PANIC`，`sys.boot.reason=kernel_panic,fatal_exception`），
  新 boot_id `8288b274-ea4c-4d32-9725-d2ac5c68ad2f`。无 marker/proof 残留；
  设备 `gl-full-r6.log` 3204B 全零（f2fs checkpoint 未落盘）。

### 0.2 已排除的假设
- **不是 mcast carrier 拷贝几何错误**：carrier 返回 `errno=EADDRNOTAVAIL`
  （gsr_source.ss_family 读到的字节恰为 waiter->task 低 16 位，证明 copy 深度
  `0x58` 正确），且 `carrier_ok` 检查通过后才触发 walk。
- **不是 `hw_futex_pi_enabled==3` 的运行期差异**：构造临时 initramfs 在 QEMU 将
  `/proc/sys/kernel/hw_futex_pi_enabled` 写 3 后跑 R6（`work/logs/v14-hp-g3.log`）：
  流程不 panic，probe 返回 `rc=-1`、capture `valid=0` 并 fail-closed park；真机是
  sched_setattr 内 panic，故不是该变量。
- **不是 device/QEMU 内核编译几何差异的已证伪部分**：R5 独立审查已逐帧核对
  Image-hma 的 futex waiter 深度 `0x1f0`、mcast carrier 深度 `0x248`、task/waiter
  字段、CFI 快路径、HW_FUTEX_PI；R6 compact 模板偏移也按 Image-hma 核对一致；
  设备 `unix_stream_sendmsg` 反汇编确认 `36544=0x8ec0`、`3776=0xec0`、
  `max_page_order=3` 与 QEMU 源码一致。

### 0.3 主要根因假设（R5 审查 + 设备配置差异）
1. R6 `r6-post` 的门（mm slab -1/-36、skbuff/dma4k Δ0、pcp+1、hh）只证明
   “有 order-3 成功、mm slab 被释放”，**不证明 capture frag 拿到的物理块就是 S**。
2. 设备带 `BUILD_WITH_AQ=true`（编译定义 `CONFIG_HARMONY_PERFORMANCE_AQ` 等，
   见 `build/Code_Opensource/kernel/Makefile:780`），包含 QEMU 复现内核没有的
   proactive compaction / `compaction_capture` / AQ 路径；设备 600+ 后台进程
   会在 final confirmation 之后、`close(A)`/capture 之前/期间产生新的 order≥3
   空闲块（kcompactd/后台驱动/文件系统等）。
3. `close(A)` 释放的 mm_struct slab 所在 pageblock 默认为 `MIGRATE_MOVABLE`
   （mm_cache 的 order3 slab 分配对 MOVABLE free list 是 single_page steal，
   `can_steal_fallback(3,UNMOVABLE)` 为 false，pageblock 类型不变，见
   `mm/page_alloc.c:2108-2125,2133-2165`），`__free_pages_ok` 按 pageblock
   migratetype 把它放到 MOVABLE order-3 表中。
4. capture 的 skb frag 分配是 `gfp=GFP_KERNEL_ACCOUNT`（UNMOVABLE）的 order3；
   `__rmqueue_smallest(order3, UNMOVABLE)` 为空后，`__rmqueue_fallback` 会从
   `MAX_ORDER-1` 向下扫描 RECLAIMABLE/MOVABLE 表并**优先取最大 order 的块**
   （`mm/page_alloc.c:2379-2445`）。因此只要窗口内有任何一个后台 order≥4 块，
   或后台在 S 之前/之后释放另一个 order-3 块，单条 capture 就可能取到非 S 块；
   S 仍留在 free_area，页内容是旧 mm_struct slab 数据 → 首轮 walk 读取伪 task
   后 panic。这与真机现象完全一致。R6 细化了 fail-closed，但该残余恰是 rev5.4
   §11.1/§11.3 明确列出的设备残余，在设备首次执行即触发。

## 1. R7 核心改动：穷举 dma-kmalloc-4k slab 并用模板把每个对象写满

目标：不再赌“单次 order3 分配 = S”，而是在 `close(A)` 后**持续分配 dma-kmalloc-4k
的新 slab（order-3），直到分配器出现一次 order0 fallback slab**；此过程会按
buddy 的“最大 order 优先”顺序把窗口内**所有**可被 UNMOVABLE fallback 取走的
order≥3 块（包括 S、与 S 合并的块、后台新造块）逐一拿成 dma4k slab，并把每个
slab 的 8 个 4KB 对象（即 8 个页，含 S 页）全部写入相同的 compact 模板，从而无论
S 是哪一个块，其 4KB 页基址 S+0 都必然被模板覆盖。访问路径为：

- `len=3776` 的 AF_UNIX SOCK_DGRAM 消息：`data_len=0, header_len=3776`，
  `__alloc_skb` 先取 skbuff_head_cache 空闲对象（prewarm 保证），再从
  `dma-kmalloc-4k` 取 4KB head 对象（`kmalloc_reserve` 加 `__GFP_DMA`），用户
  3776B payload 拷入对象偏移 0；`skb_shared_info` 在对象偏移 `0xEC0=3776`。
- 模板长度 `0xA00`，全部字段（device task fields ≤0x8A0、QEMU ≤0x998、pairs
  ≤0x6E0、PRV 0x700..0x9FF）均在 0..0x9FF，远小于 0xEC0，不会被
  skb_shared_info 覆盖。
- dma4k cache 每次新 slab 为 order-3（8 objects，8 pages）。在新 slab 被分配时，
  SLAB_FREELIST_RANDOM 可能先分配任意一个对象；因此采用
  “1 条探测消息判断新 slab 类型 + 7 条补齐消息”的方式：8 条相同 payload
  消息会把该 slab 的 8 个对象全部写满模板，S 页所在 4KB 对象一定被覆盖。
- 当前 R6 的 stream capture 一次只分配一个 order3 frag，且 skbuff_head/dma4k
  对象靠 seed 释放；R7 改为让 dma4k cache 在 final baseline 时保持**满**（free=0），
  close(A) 后立即开始逐 slab 捕获。

### 1.1 模板构造（`glstage.c` / `glstage.h`）
新增（或复用/重构现有 compact 模板 helper）：
```c
void gl_build_obj_template(uint8_t *payload, size_t len, uint64_t S,
                           struct gl_page *out);
```
- `tpl[0xA00]` 字段与 R6 compact 完全一致：
  - T=S+0：`0x18 state=0`、`0x28 usage=0x100`、`0x6c vip_prio=0`、
    `0x11c cpu=0`、`0x13c on_rq=0`、`0x140 prio=140`、`0x148 normal_prio=90`、
    `0x150 sched_class=S+0x700`（PRV 哨兵）；其余 0。
  - 11 对 lock/waiter：`0x160 + i*0x80`，lock `+0x00 wait_lock=0`、
    `+0x08 rb_root=0`、`+0x10 rb_leftmost=W0`、`+0x18 owner=(i==10?S:0)`；
    W0=`lock+0x20`，`+0x38 lock=lock`，其余 0（0x60B）。
  - `0x700..0x9FF` 全 0（覆盖 device pi_lock 0x87c/pi_waiters 0x888..0x898/
    pi_blocked_on 0x8a0 与 QEMU 0x974..0x998）。
- `memset(payload,0,len)`；在 payload 偏移 0 复制 `tpl` 的 0xA00 字节；
  `len` 必须 ≥0xA00；调用时 `len=3776`。
- 断言/编译门：`0xA00 <= 3776` 且 `0xA00 <= 0xEC0`（skb_shared_info 起点）；
  模板内所有 `S+off` 地址基于同一个 S；`out->base=S, out->task=S,
  out->lock/waiter/fops` 与 pairs 指向模板内地址。
- 旧 `gl_build_page_compact` 可保留给旧目标/对照；R7 设备/QEMU 目标使用新
  helper（或让其内部复用同一 tpl 构造代码，避免两套偏移漂移）。
- `scripts/verify-offsets.py` 增加模板关键字段/边界检查（可读取 `glstage.c`
  静态常量或 QEMU vmlinux 偏移交叉核对）；保证 121/121 基础上新增全过。

### 1.2 捕获 socket 与预置
- `r6_setup_sockets`：`r6_cap` 由 SOCK_STREAM 改为 **SOCK_DGRAM** 对；
  `SO_SNDBUF/SO_RCVBUF=8MiB` 并 getsockopt 校验 ≥16MiB 的逻辑不变。
- 容量：`GL_R7_TPL_MSGS_MAX=2048`；一对方可容纳 `per_sock_cap=3268`
  （`(16777216-1)/5120-8`），2048<3268；基线/预检要求 `sndbuf` 实测一致。
- step0 的 `mlock(r6_cap_payload,36544)`（静态缓冲仍 36544B）与
  `VmLck>=36864` 检查保留不变；实际只用前 3776B（`gl_build_obj_template
  (r6_cap_payload, 3776, S, &g_gl_page)`）。`r6_peek_buf` 复用前 3776B。
- step0 对 r6_cap 的 1024B warm send/recv 保留（DGRAM 亦支持；只验证能力，
  收发后队列为空），或改为仅 getsockopt；实施时保持改动最小并记录。

### 1.3 固定窗口顺序（替换 R6 step9-14）
保留 step0-8（early/guards/K2-f1/Phase1/Phase2a 不变）。之后：

1. **step9 K2-f2**：关闭 16 个 ballast memfd（同 R6）。
2. **step10 seed release R=8（从旧 step11 前移）**：`recv(r6_seed[1], ..., 3776)`
   8 次；检查 `r6_seed_post` 的 skbuff/dma4k slabs/objs 不变、`skbuff_free>=64`、
   `dma4k_free>=2`、F4k 有效（与原逻辑相同）。这些空闲 dma4k 对象由下一步
   final confirmation 消耗。
3. **step11 final confirmation**：`r6_confirm_empty(&r6_cres_final)`（同 R6），
   此时它先消耗 seed 释放的空闲 dma4k 对象，再排空所有可被 UNMOVABLE
   fallback 取走的 order≥3 块，直到观测到某条确认消息产生 order-0 fallback
   slab（delta=(1,1)）。确认结束条件保证 dma4k 最后一个 slab 已满（8 个对象
   全部在用），即 **dma4k 全局 free=0**。新增检查：`r6_cache_free(
   &r6_cres_final.slab_end.dma4k)==0`，否则 ABORT-CAPTURE-PREP。
4. **step12 final baseline（在 final confirmation 之后读取）**：
   - `r6_pre_s`/`r6_pre_z` 读取（cached slabinfo/zoneinfo）。
   - 必须：`dma4k free == 0`（缓存满，非 ≥2）；`r6_f4k_calc(&dma4k,&r6_f4k_post)
     >0`；`skbuff_free >= GL_R7_TPL_MSGS_MAX + 64`（≥2112，确保后面最多
     2048 条模板消息不触发 skbuff 新 slab）；`hh == hh0`；`A_final >= floor+256`；
     CPU2 `pcp_batch>8` 且 `pcp0 <= pageset_high-2`（保留 R6 基线门）。
   - 记录 mm/skbuff/dma4k 计数、free_pre、pcp0、A_final 等。
5. **step13 close(A) → 立即开始模板消息**：`close(r6_leak_mem_fd)` 成功后，
   **在返回用户态后不执行任何其他 syscall/print/分配**，立刻发送第一条 3776B
   模板 dgram（`send(r6_cap[0], r6_cap_payload, 3776, MSG_DONTWAIT)`，必须返回
   3776）。之后进入模板捕获循环（section 1.4）。
6. **step14 post 检查**（section 1.5），失败 `ABORT-CAPTURE-VERIFY` exit(6)，
   不进入 walk；通过则 `g_reclaim_ok=1` 并继续 GhostLock stage。

### 1.4 模板捕获循环（精确算法）
常量：`GL_R7_TPL_LEN=3776`、`GL_R7_TPL_MSGS_MAX=2048`。
起点状态：baseline `cur = r6_pre_s`（dma4k free=0；所有现有 slab 满）；
`groups=0; tpl_msgs=0; terminated=0; cur_f4k=r6_f4k_post`。

```
while (!terminated) {
  if (tpl_msgs >= GL_R7_TPL_MSGS_MAX) abort("tpl max msgs");
  send(r6_cap[0], r6_cap_payload, 3776, MSG_DONTWAIT) == 3776; tpl_msgs++;
  r6_slab_read(&s1);  // 失败/字段缺失 -> abort
  if (s1.skbuff.ns != pre.skbuff.ns || s1.skbuff.no != pre.skbuff.no) abort;
  r6_f4k_calc(&s1.dma4k,&f4_1) 必须有效；
  ds = s1.dma4k.ns - cur.dma4k.ns;
  dn = s1.dma4k.no - cur.dma4k.no;
  df = f4_1 - cur_f4k;
  if (ds==1 && dn==8 && df==0) {
      /* 新分配了一个 order-3 dma4k slab，首对象已写模板；补齐剩余7个对象 */
      if (tpl_msgs + 7 > GL_R7_TPL_MSGS_MAX) abort("tpl max during fill");
      for (k=0;k<7;k++) send(...,3776)==3776; tpl_msgs+=7;
      r6_slab_read(&s2);
      require s2.skbuff ns/no == pre; require s2.dma4k.ns==s1.ns &&
      s2.dma4k.no==s1.no; require r6_cache_free(s2.dma4k)==0;
      require f4(s2)==f4_1;
      groups++; cur=s2; cur_f4k=f4_1;
  } else if (ds==1 && dn==1 && df==1) {
      /* 新分配了一个 order-0 fallback slab（1 object，满） */
      require r6_cache_free(s1.dma4k)==0;
      if (groups==0) abort("no order3 slab captured");
      terminated=1; cur=s1; cur_f4k=f4_1;
  } else {
      abort("unexpected template slab delta ds=%ld dn=%ld df=%ld ...");
  }
}
```
说明：
- 每次 `r6_slab_read` 均来自已打开缓存 fd（无路径打开/分配）；send 只做 dgram
  分配（skbuff 取已有空闲对象、dma4k 取新 slab 对象），不触发文件/proc 分配。
- 如果 `close(A)` 后窗口内出现后台 order≥3 块（含与 S 合并的 order4+ 块），
  dma4k 新 slab 的 order3 `__rmqueue`/fallback 会把它们逐一消耗成 dma4k slab；
  每个被消耗 slab 的 8 个对象由本循环写满模板。当循环首次看到 `(1,1)` 时，
  所有可被 UNMOVABLE fallback 取走的 order≥3 块已被耗尽，S 必然在已填充的
  `groups` 个 slab 之一（若 S 未被后台偷走）。
- Case A 的“先发1条、读 slabinfo、再发7条”保证每个新 slab 一定补满8个对象，
  与 SLAB_FREELIST_RANDOM 的对象顺序无关；S+0 页必在某个对象基址上。
- 若 `groups==0`（第一条就是 fallback），说明没有任何 order3 被拿到（如 H/ISO
  pageblock 或 S 未释放/被 steal），fail-closed abort exit(5)，不 walk。
- 若 2048 条消息仍未看到 fallback，fail-closed abort（不 walk；最多消耗
  2048 页≈8MiB，A 仍远高于 A_FLOOR；任何 slab delta 异常/ skbuff 变化也 abort）。

### 1.5 Post 精确检查（step14）
读取 `r6_post_s`/`r6_post_z`（cached），要求：
- `terminated==1 && groups>=1`。
- dma4k 精确记账：
  - `post.dma4k.ns - pre.dma4k.ns == groups + 1`
  - `post.dma4k.no - pre.dma4k.no == 8*groups + 1`
  - `post_f4k - pre_f4k == 1`
  - `r6_cache_free(post.dma4k) == 0`
- skbuff：`post.skbuff.ns==pre.skbuff.ns && no==pre.no`（无新 skbuff slab），
  `r6_cache_free(post.skbuff) >= 64`；`pre_free_skbuff >= GL_R7_TPL_MSGS_MAX+64`
  已在 baseline 校验，故本次最多消耗 `tpl_msgs` 个空闲对象。
- mm：`post.mm.ns == pre.mm.ns - 1 && post.mm.no == pre.mm.no - 36 &&
  post.mm.active < pre.mm.active`（A 的 slab 确实被释放）。
- zone：`post.hh == hh0 == pre.hh`；`A_post >= floor + 256`；
  CPU2 `pcp_batch>8`；记录 `free_pre/free_post`、`pcp0/pcp1`（**不再要求
  pcp1==pcp0+1**：旧 gate 用于证明 skb frag order3 无 fallback；R7 的
  dma4k CaseA/CaseB 精确 delta 已直接证明 order3 分配成功与终止，且终止的
  CaseB 会消耗 1 个 order0 PCP 页并可能触发正常 PCP refill；所以 PCP 只记录，
  不作为安全门。仍需 hh 不变/A 下限/mm guard 防止副作用）。
- 记录日志（保持既有关键字以兼容 check-v14-log）：
  `[reclaim] r6-post: mm=... skbuff_delta=(0,0) dma4k_delta=(groups+1,8*groups+1)
   f4k_delta=1 tpl_groups=groups tpl_msgs=tpl_msgs pcp0=..->pcp1=.. hh=..->..
   free=..->.. guard=ok|fail`
  `r6-post guard=ok` 是唯一通过标记；失败 `r6_abortf(6,"ABORT-CAPTURE-VERIFY",...)`。
- 通过后 `g_reclaim_ok=1;` 设置 mm_before_free/mm_mid_free 等统计字段，
  继续 `[gl] spray done, entering GhostLock stage`。

### 1.6 首轮 probe walk 后的回读（dgram MSG_PEEK 扫描）
- 新增 `capture_r6_dgram_peek(int fd, const uint8_t *sent, uint8_t *peek_buf,
  size_t msg_len, long nmsgs)`（替代 `capture_r6_stream_peek`）：
  - 先 `setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &zero)`（0）。
  - 对 `k=0..nmsgs-1`：设置 `SO_PEEK_OFF = k*3776`（每轮显式设置以消除
    dgram 偏移语义歧义），`recv(fd, peek_buf, 3776, MSG_PEEK|MSG_DONTWAIT)`
    必须返回 3776；从 `peek_buf+0x150` 读 u64 `v`，与 `sent+0x150` 的哨兵
    `S+0x700` 比较；合法候选：`v>=0xffff000000000000 && v!=s &&
    ((v - GL_LINK_RT_SCHED_CLASS) & 0x1fffff)==0`；首个匹配设置
    `g_cap_slide=v-GL_LINK_RT_SCHED_CLASS`，valid=1，记录 `k`，停止扫描。
  - 任何一次 `recv` 短读/错误或全部 `nmsgs` 未匹配 → valid=0，`g_cap_slide=0`；
    不做消费（无 MSG_PEEK 的 recv）、不 close 该 socket。
  - 打印 `[capture] r6 stream: mode=dgram_tpl msgs=%ld scan_idx=%ld len=3776
    peek=3776 valid=%d slide=%#llx 2MB_aligned=%d`（保留 `r6 stream:` 前缀
    兼容 check-v14-log.py 的 `r6 stream:.*valid=1` 正则；RUNBOOK 更新具体行）。
  - 只有 valid=1 才进入 SLIDE-CHAIN/write1；valid=0 沿现有逻辑 park，不再
    写任何东西。
- dgram 消息全部保留在 `r6_cap[1]` 接收队列；**不 recv 真正消费、不 close**
  （S 页由对应 skb head data 对象持有，后续 pair 写链继续复用该页）。
- 旧 `capture_r6_stream_peek` 仅在非 R7/旧调试构建保留；R7 设备/回归目标走
  新函数。`gl_park_safe` scrub `base+0x700` 不变（S 仍由 socket 持有，scrub
  在对象 payload 内安全）。

## 2. 代码改动清单（审查通过后实施）
1. `exploit/src/glstage.c` / `include/glstage.h`：新增 `gl_build_obj_template`；
   复用同一 compact tpl 字段构造；静态断言 0xA00<0xEC0/3776。
2. `exploit/tools/ghostlock.c`（`GL_R6_CAPTURE_PREP` 或新 `GL_R7_TPL_CAPTURE`
   分支；建议在 R6 flag 下设子门，保持旧 R6 二进制可复现）：
   - 常量/静态：`GL_R7_TPL_MSGS_MAX 2048`、`GL_R7_TPL_LEN 3776`；
   - `r6_setup_sockets` 生成 `r6_cap` SOCK_DGRAM；warm 适配；
   - step10/11/12 顺序：seed release 前移、final confirm 后查 dma4k free0、
     baseline 新门；
   - close→立即首条模板 send + `r6_tpl_capture_loop`；post 精确检查；
   - `capture_r6_dgram_peek` 及 `[capture]` 日志；
   - QEMU-only 测试 hooks 更新（见 §4）。
3. `exploit/Makefile`：设备目标加 R7 宏（或 R6 flag 内部默认 R7；保留旧 R6
   产物哈希记录）；重建 `ghostlock-dev-unix-null` 及 QEMU 目标；新 sha 记录
   EVIDENCE/RUNBOOK。
4. `scripts/check-v14-log.py`：保留 `r6 stream:.*valid=1`/`r6-post.*guard=ok`，
   新增强制标记检查（`tpl_groups=`、`mode=dgram_tpl` 可选；不要破坏旧日志）。
5. `scripts/r6-device-precheck.py`：更新期望 gl sha 为新 device sha；其余
   precheck 不变（memhold/r6fill/streamtest 等）；可记录新 R7 所需 sndbuf≥16MiB。
6. `handoff/RUNBOOK-R7.md`（或 RUNBOOK-R6 增补）：更新 R7 二进制 sha、成功行
   `[capture] r6 stream: mode=dgram_tpl ... valid=1 slide=... 2MB_aligned=1`、
   `r6-post ... tpl_groups=... dma4k_delta=(G+1,8G+1) f4k_delta=1 guard=ok`、
   失败/panic 停止规则、QEMU AQ gate；保留旧 RUNBOOK/R6 证据。
7. `notes/EVIDENCE.md`/`CURRENT-STATE.md`：R7 审查/实现/QEMU/真机记录。

## 3. 数值/容量校验（设备当前参数示例）
- 设备 R6 基线：free≈23.4k 页、A≈23.3k、floor14273、skbuff_free≈20.9k、
  dma4k free0（R7 需确认 final confirm 后；QEMU 中验证）。
- 无后台块正常情况：groups=1（S 本身），tpl_msgs=9（8 条填 S slab +1 条
  fallback 终止）；内存 +8 页（S slab）+1 页（fallback）；S 页被 template
  覆盖；skbuff 消耗9。
- 最坏允许情况下：2048 条消息消耗 2048 页≈8MiB；A 仍 ≥floor+256（设备
  23300-2048≈21252；QEMU 19300-2048≈17252>14529）；超过即 fail-closed。
- 一个 2MB order-9 后台块需要 512 条消息（64 个 order3 slab×8 对象）才被
  穷举完；2048 条上限可覆盖 8MB 后台 order≥3 块；每个 slab 8 对象全部模板。
- dgram 消息队列容量：2048×5120B=10.5MB < getsockopt sndbuf 16MiB（per_sock_cap
  3268），且发送端每条约 3776B payload；预检实测 16MiB 不变。
- 若 `post` 出现 `groups==0`/delta 不符/ skbuff 新 slab/2048 上限/hh/A/mm
  任一失败 → 不 walk、exit(5/6)，设备保持可用。

## 4. QEMU 回归与强制测试计划
（QEMU kernel 重建：用户已授权“按照相应参数重新编译我们自己的 QEMU 内核”。
正在 `build/kout-arm64-aq` 以 `BUILD_WITH_AQ=true` 编译 AQ 内核，用于覆盖设备
proactive compaction/HARMONY 路径；若构建可用，R7 还须在 AQ 内核跑基本/压力
回归，并据新 System.map/布局重编 QEMU 测试目标。若构建不可用，须记录并说明，
不静默跳过设备残余 gate。）

1. **基本回归**：最终 R7 QEMU binary + initrd（d200/r1）在现有 QEMU 内核：
   SUCCESS、`r6-post ... tpl_groups>=1 ... guard=ok`、
   `[capture] r6 stream: mode=dgram_tpl ... valid=1`、HKIP PASS、write2/3 rc0/0、
   B marker stage1 uid0 euid0、0 panic。
2. **强制 fail-closed**（更新 hooks/GDB）：
   - H/ISO（GDB 把 S pageblock 改 HIGHATOMIC/ISOLATE）：final confirm 后 close；
     template loop 第一条应为 `(1,1)` → groups==0 → `ABORT-CAPTURE-PREP`;
     无 walk/panic。
   - PCPHIGH（GDB 置 pcp0=high-1）：baseline `pcp0<=high-2` abort；
   - 新 **TPL_MULTI**（QEMU-only hook）：在 close 之后、第一条模板 send 之前释放
     一条预先持有（step0 发送并排队）的 48832B dgram order-3 块，制造“S 之外
     还有一个后台 order3 块”；预期 groups=2、tpl_msgs=17、S 页模板在扫描中被
     找到（scan_idx>0），完整链 SUCCESS、0 panic；验证多块穷举和 dgram peek
     扫描。
   - **TPL_SKB_LOW**（或 GDB/测试 hook 在 baseline 前消耗 skbuff 空闲使
     free<2112）：baseline abort；验证 skbuff 预暖门。
   - 旧 AMBIG/ORDER3 确认路径保留/重测（seed release 前移后 confirm 行为不变）；
     旧 STEAL_DMA/STEAL_SKB/FALLBACK 钩子若不再适用，改为等价的新 R7 fail-closed
     测试并在计划/日志中明确替代关系，不得静默删测。
3. **规模/压力**：`glshape=160000` SUCCESS、lowmem fail-closed、`glnoise=1`
   与 5 次 `glstress=1` 背景压力（0 panic，可解释 abort）；AQ 内核 ready 后
   追加 AQ 默认/低内存/背景运行。
4. 所有最终 QEMU 结果更新 `work/diag/R6-QEMU-GATE-SUMMARY.md`（或 R7 汇总）、
   EVIDENCE、RUNBOOK、sha；任何 QEMU fail-closed测试 0 panic 才可请残余签署。

## 5. 真机 R7 执行与残余风险
- 设备当前状态：R6 panic 后新 boot_id `8288b274-…`，无 marker/proof；R7 上真机
  前按 RUNBOOK-R7 重新 precheck（按用户此前签署需再次明确残余风险签署，或沿用
  R6 签署并注明新计划变更；本计划要求明确记录）。
- 前置：新 device binary sha 记录、verify-offsets、QEMU gates完成（至少 §4.1-2
  全部、§4.3 AQ 若可用）、两名独立审查员 ACCEPT。
- `r6fill` 预占：用户 2026-12-18 中途指示后使用的 `work/tmp/r6fill`
  （sha256 `864af88668094a40d3162f9b1ca3472bbd832b295d693b07a83dba715ad220d7`，
  仅 anon mmap+touch 到 prehold free target，设置/继承 oom_score_adj=-1000，
  无文件/系统写）在 R6 已成功把 ~500k free 塑到 370k 供 memhold 160k 使用；
  R7 RUNBOOK 将其列为可选前置（仅当 free_p>390k 时，target370000，且预检脚本
  硬门仍要求 memhold held∈[150k,230k]/VmRSS/free∈[130k,210k]）；若不使用则需
  等待自然落入 [320k,390k]。该 helper 纳入本次独立审查范围。
- **残余风险（必须记录/签署）**：
  1. 后台在 `close(A)` 之前/期间把 S 块偷走（背景任务做 order3+ 分配，非仅造
     空闲块）；本循环会继续到 fallback 且 groups>=1，但若 S 已被偷走则 S 无
     模板，walk 仍可能 panic（无法无内核读证明；R7 把“窗口内有其他空闲块”
     从必错变为可穷举处理，但不能证明 0 概率）。设备 AQ/proactive 行为仍需
     显式残余签署。
  2. 后台在窗口内制造的 order≥3 空闲页总量 >8MiB 或持续不断导致 2048 上限
     abort（安全，不 walk）；记录并重试需新授权。
  3. 后台 skbuff/slab 计数变化导致保守 abort（安全）。
  4. 终止 CaseB fallback 会消耗 1 个 order0 PCP 页并可能 PCP refill，PCP count
     不再作为精确门；hh/A/mm/dma4k/skbuff 精确门保留；PCP 异常仍记录。
  5. 失败时（ABORT）不 walk；真机若仍发生 walk panic，立即停止、记录、不自动
     重试（遵守 R6 RUNBOOK 纪律）。
- RUNBOOK-R7 成功判据保持：`r6-post ... guard=ok`、
  `r6 stream ... valid=1`、`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
  `B_PROOF_MARKER stage=1 uid=0 euid=0`、无 panic/重启/ADB 断连；成功即停、
  不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot。

## 6. 送审问题
1. R7 的“dma4k 新 slab 逐对象模板填充 + 直到 order0 fallback 才终止”的捕获
   是否逻辑闭合？是否存在我遗漏的分配路径会让 S 未被模板覆盖（例如 dma4k
   新 slab 不是 order3、对象顺序、skb_shared_info 覆盖、close 后 free 状态）？
2. dma4k 精确 delta 门 `(ns+1,no+8)` / `(ns+1,no+1)`、groups>=1、skbuff 不新
   slab、mm guard、hh/A 检查是否足以 fail-closed？PCP 精确门移除是否可接受？
3. 2048 条上限/8MiB 预算、队列容量、A floor 余量、step10-12 顺序（seed 前移、
   confirm 后 free0）是否有漏洞？
4. QEMU 强制测试矩阵（H/ISO/TPL_MULTI/TPL_SKB_LOW/PCPHIGH/AMBIG/scale/stress
   + AQ 内核）是否充分；是否需要修改 RUNBOOK/precheck/verify-offsets/日志正则？
5. r6fill 纳入 R7 前置/残余是否合适？

---

## 7. rev2 修订（审查闭合；本节优先于上文冲突处）

两名独立审查员（A/B）对 rev1 给出 REJECT（无，或若干，P0/P1；详见 verifier 记录）。rev2 采纳其
全部可修项，并把无法在内核只读接口下消除的页归属缺口明确升级为**必须重新签署的新残余风险**
（不得并入 R6 旧签署）。

### 7.1 明确的新残余风险（上真机前必须重新 AskUserQuestion 签署）
- **R7-R1 dma4k 全局计数 alias/抢占/后台对象 stealing**：`/proc/slabinfo` 的 ns/no 是全局
  dma 缓存计数，`r6_cache_free()` 只是 node-partial free（`slub.c:6330-6348` 不含 per-CPU
  freelist/partial；dma4k 的 cpu_partial=2）。后台 dma4k 分配/释放、CPU2 抢占或中断都可能
  让 Case A/Case B delta 发生错误归因，或在 1+7 填充间偷走我们新 slab 的对象；所有计数门
  通过仍可能 S 未被模板覆盖 → walk panic。rev2 将 dma4k 精确 delta 降级为**诊断/保守 abort
  gate**，不再声称证明 S 身份。
- **R7-R2 不可达 migratetype / ISOLATE 窗口**：S 的 pageblock 若为 HIGHATOMIC/CMA/ISOLATE
  （含 `has_unmovable_pages()` 对 M/CMA 提前返回 false，`page_alloc.c:8097-8101` 导致的
  `set_migratetype_isolate()` 窗口，`page_isolation.c:23-95`），dma4k UNMOVABLE fallback
  （仅 R/M，`page_alloc.c:1991-2000`）取不到 S。窗口内若另有其他 order≥3 块，循环可
  groups>=1、所有 post 门通过，S 仍无模板 → walk panic。内部只增加 `hh0==0` early gate
  （`r6_early_init` 及 baseline；高于0直接 abort），但 ISOLATE 无 zoneinfo 可读接口，列为残余。
- **R7-R3 S 被后台拆成 order0/1/2**：后台 order0-2 分配/compaction migration 若在低阶链表空时
  切 S，终止的 order-0 fallback 只分配1页，S 其他页可逃逸；现有门不可检测，列为残余。
- **R7-R4 后台把 S 直接分给其他缓存/任务**（compaction_capture/AQ、其他 order3+ 分配）；
  新增 QEMU 后台 dma4k churn/CPU2 噪声/低阶拆分注入测试与 AQ 内核回归，但不能证明概率为0。
- **R7-R5 r6fill/memhold/zram/无运行期监控**：r6fill（继承 oom_score_adj=-1000，无 mlock，可被
  zram swap/OOM）与 memhold 同类；预检脚本新增解析/存活/oom/RSS/sha 硬门，但 gl 运行期父进程
  仍无法监控，列为残余。
- **R7-R6 PCP 精确门移除**：终止 CaseB order-0 fallback 会消耗 PCP 页并可能 refill，旧
  `pcp1==pcp0+1` 不再适用；PCP 仅记录诊断，不能替代物理归属证明。
- 说明：reviwer A 曾建议改用 48832/36544 直接 order-3 frag；rev2 仍采用 dma4k 方案是为保留
  可精确 abort 的 slab 计数路径，但明确承认其非证明性；若项目不接受 R7-R1..R4，应停止真机或
  先重建/研究带可读回/更强归属证明的方案。

### 7.2 修订后的硬门与实现细节（闭合 B P1-1/P1-2/P1-4..P1-8、A P1/P2）
1. **close→首条 send（修 B P1-2）**：固定窗口伪代码唯一化：
   `baseline读 -> close(r6_leak_mem_fd) -> 进入 r6_tpl_capture_loop()，循环迭代0 即为 close 后
   第一条 send`。禁止循环外再发首条；close 前不得有 printf/测试 hook/额外 slab 读取
   （device build 编译期排除所有 hook 与日志；baseline 最后一条指令到 close 之间仅做纯内存
   比较，无 syscall）。所有循环 abort 用既有 `ABORT-CAPTURE-PREP/SEND/VERIFY` tag（匹配
   runner early-stop 正则），不新增未匹配 tag。
2. **早期 hh0==0（A P1-4）**：`r6_early_init` 要求 `z.hh==0`，否则 ABORT-CAPTURE-PREP；
   baseline/post 仍要求 hh==0。若 QEMU forced H/ISO GDB 需要模拟真实 H 计数，则在 GDB
   同时增加 `nr_reserved_highatomic` 计数以使 hh gate 生效；ISOLATE 场景列为 R7-R2 残余。
3. **A 预算与循环内 zone 门（A P1-2/B P1-1）**：
   - baseline 硬门：`A_final >= floor + 256 + GL_R7_TPL_MSGS_MAX + 64`（≥ floor+2368；覆盖
     最大 order10 块 1024 条 + 第二块 + 终止消息余量），否则 abort。
   - 循环每完成一个 Case A/B 组后，用已缓存 fd 调 `r6_zone_read` 检查 `hh==0 &&
     r6_zone_A(z)>=floor+256 && sched_getcpu()==GL_GROOM_CPU`，不满足立即 ABORT；记录
     A/hh。
   - `GL_R7_TPL_MSGS_MAX=2048`；若跑满未终止 abort（不 walk）。
4. **buffer/geometry/内存语义（A P1-1/P2-1/P2-3/P2-7）**：
   - 文档/日志把 `r6_cache_free` 改称 `slabinfo_nodepartial_free`；baseline 额外精确检查
     `r6_pre_s.dma4k.ns/no/f4k == r6_cres_final.slab_end.dma4k.ns/no/f4k`（confirm→baseline 无
     变化，把背景 dma4k slab 变化转保守 abort）；CPU2 无空闲对象依据 confirm 的 `(1,1)` 新
     slab 分配路径论证（非 slabinfo free==0 证明）。显式校验 slab geometry（dma4k
     4096/8/8、mm 896/36/8）；dma4k 最后终止 slab 是 order0 1对象，不是8对象（修 P2-1 措辞）。
   - baseline 校验 `r6_cap[0]` getsockopt SO_SNDBUF≥16MiB 且 `GL_R7_TPL_MSGS_MAX <=
     r6_per_cap(3268)`；skbuff baseline 硬门改为 `slabinfo_free >= MAX + 512`（≥2560），post
     仅要求 skbuff ns/no 不变（不因 CPU partial 隐藏而假 fail）；truesize 实际 4416B，容量
     2048×5120=10.0MiB<16MiB。
   - 分离 `pre_f4k/cur_f4k/post_f4k`；`tpl_msgs/groups/terminated` 提升为文件作用域/全局，
     供 capture 回读使用；`gl_build_obj_template` 调用仍在 leak 后/step0 mlock 前；静态断言
     `GL_R6_TPL_LEN(0xA00) <= 3776 && <= 0xEC0`。
5. **日志/检查脚本（B P1-7/P2-5/P2-8）**：
   - `r6-post` 打印实测值（`skbuff_delta=(实测)`、`dma4k_delta=(实测)`、`f4k_delta=实测`、
     `tpl_groups/tpl_msgs`、`pcp`、`hh`、`A`、`free`、`guard=ok`），不使用公式占位；
     `[capture] r6 stream: mode=dgram_tpl msgs=%ld scan_idx=%ld len=3776 peek=3776 valid=%d
     slide=... 2MB_aligned=%d`。
   - `scripts/check-v14-log.py` 增加 `--r7`（或自动检测 `mode=dgram_tpl`）强制校验
     `tpl_groups>=1`、`f4k_delta=1`、`dma4k_delta=(G+1,8G+1)`、`valid=1`；保留旧 R6 兼容；
     代码/日志不得出现 `"tight spray"|"order3 spray"|"fixed window"`（脚本第37行会判 FAIL）。
   - `run-v14-qemu.sh`/`run-v14-forced.sh` 输出过滤增加 `tpl_groups|tpl_msgs|mode=dgram_tpl`；
     early-stop 正则沿用已有 ABORT-*。
6. **设备预检与 r6fill（B P1-4/P1-5/P2-11）**：
   - `scripts/r6-device-precheck.py`：硬比较 `/data/local/tmp/gl` sha256 == R7 新 device sha；
     新增解析 `/data/local/tmp/r6fill-r6.log`（`R6FILL pid=... free=... target=... held=...
     zone=DMA`），若使用则要求 pid 存活/oom_score_adj==-1000/VmRSS>=4*held-4096/sha
     `864af886…`/无双实例，并把 r6fill 纳入 `PS_BEGIN`/GL 检查；保留 memhold/r6fill 双进程
     检查。
   - 扩展 `work/tmp/streamtest.c`（或新增 `work/tmp/dgramtest.c` 由 RUNBOOK push 运行，输出
     追加/写入 `/data/local/tmp/streamtest-r6.log`）：AF_UNIX DGRAM pair、SO_SNDBUF=8MiB
     getsockopt≥16MiB、连发3条3776B带序号消息、`SO_PEEK_OFF=3776`+MSG_PEEK 返回第2条、
     `SO_PEEK_OFF=0`+MSG_PEEK 仍返回第1条且队列未消费；precheck 解析新的 `dgram_*` 行硬门。
     RUNBOOK-R7 写明该临时二进制 push/运行/删除流程。
   - RUNBOOK-R7 §2.5 复核同时检查 `MH_ALIVE/FILL_ALIVE`、两者 oom/RSS、§0.3 quiescence
     [320k,390k]、memhold target160000/held[150,230k]、free[130,210k]/cma≤8192/hh0。
7. **测试矩阵修订（B P1-3/P1-6/P1-7/P2-6；A P2-2/P2-4）**：
   - `TPL_MULTI`：step0 在大量空闲时创建并持有 48832B DGRAM 消息（可多个，如16条）确认
     其 frag 为 order3（模板 payload 双拷贝）；在 **final confirmation 之后、baseline 读取
     之前** 对这些 held 消息 `recv`/close 释放（此窗口不在 close→首 send 禁 syscall 内），
     同时释放其 skbuff 对象（不触碰 dma4k；baseline 仍要求 dma4k ns/no/f4k 与 confirm 相等；
     skbuff 门按 +512 余量仍过）。close 后模板循环预期：首条 delta 必为 `(1,8,0)`；若释放块
     与 S 均被取到则 groups=2、tpl_msgs=17；若合并为高阶则 groups 按 chunk 数增多，断言
     为 `groups>=2` 且 `dma4k_delta=(G+1,8G+1)`、`f4k_delta=1`、`valid=1`、
     `scan_idx∈[0,8G]`；不得硬断言 scan_idx>0；并 GDB 在 walk 前读 `r6_cap[1]` 队列中
     S 所在 skb head data 地址/内容确认模板覆盖。
   - `H/ISO` no-other-block：GDB 修改 S pageblock（H 同时计入 nr_reserved_highatomic）；
     断言首条 delta `(1,1,1)`、groups==0、ABORT-CAPTURE-PREP、不 walk；另 `H/ISO+TPL_MULTI`
     作为**暴露 R7-R2 残余**的诊断（预期可能进入 walk→panic，**不纳入成功 gate**，只在 QEMU
     分析中明确记录残余；不得用其宣称 fail-closed）。
   - `TPL_SKB_LOW`（替代旧 STEAL_SKB）：QEMU-only hook 在 baseline 前用 128B dgrams 消耗
     skbuff 空闲至 slabinfo free < MAX+512（动态读 slabinfo 停止，使用既有 warm pairs
     容量，注意 dma-kmalloc-512 order2 页消耗与 A 门），预期 baseline ABORT；另加
     `TPL_SKB_NEWSLAB`：在 baseline 后/循环前继续发送直到 skbuff 新 slab（ns/no 改变），
     预期循环 post/sKB 检查 ABORT。
   - 旧 FALLBACK 钩子废弃：由 H/ISO（groups0）与 GDB 强制 dma4k order3 alloc 失败测试
     （模拟 order3 不可用，首个 CaseB groups0 abort）替代；旧 STEAL_DMA 由 TPL_MULTI+
     dma4k delta 异常用例替代并在 gate summary 写明替代关系；ORDER3/AMBIG/PCPHIGH/scale/
     lowmem/glnoise/stress5 必须重跑（seed 前移后确认新顺序）。
   - QEMU 后台 dma4k slab churn/CPU2 抢占注入：新增 QEMU helper/hook（仅 QEMU）用高频率
     小 skb/dma4k 分配或定时器在模板循环期间制造 dma4k slab 计数变化，预期要么保守
     ABORT、要么在 GDB 可验证 S 模板覆盖时成功；若出现偏偏通过导致 panic，记录为 R7-R1。
8. **几何验证（B P1-8）**：`scripts/verify-offsets.py` 新增检查（QEMU vmlinux / layouts）：
   `sizeof(skb_shared_info)==320`、`SKB_DATA_ALIGN(3776)+320==4096`、`SMP_CACHE_BYTES==64`、
   `CONFIG_HW_PACKET_TRACKER` 未开（recon/kernel-config 与 Makefile）、dma4k geometry
   4096/8/8、mm 896/36/8、`task_struct` QEMU/设备模板字段范围、`glstage.c` 模板常量/静态
   断言；脚本支持 `VMLINUX=...`/`LAYOUTS=...` 参数以校验 AQ 内核。
9. **AQ QEMU 门（B P1-8；用户授权重建）**：`build/kout-arm64-aq` 已用
   `BUILD_WITH_AQ=true` 重建完成（Image/vmlinux/System.map 时间戳 Dec18 18:57，包含
   `CONFIG_HARMONY_PERFORMANCE_AQ` 编译路径；pahole 确认 `task_struct.capture_control`
   字段存在、pid=0x6F8/real_cred=0x8A8/cred=0x8B0/pi_lock=0x97C，mm total_vm=0xC8/
   owner=0x328，System.map `rt_sched_class=0xffffff80095cdca0`、`init_cred=0xffffff800a4031a0`、
   `random_table=0xffffff800a66e1a8`、`empty_zero_page=0xffffff800a803000`、
   `hkip_gid_root_bits=0xffffff800aa0a000`、`hkip_uid_root_bits=0xffffff800aa0b000`）。
   在 AQ 内核上已运行当前 R6（AQ 编译目标+新 initrd）：日志 `work/logs/aq-r6-d200.log`
   SUCCESS（r6-post guard=ok、walk/probe rc=0、capture valid=1、HKIP PASS、
   B_PROOF_MARKER stage=1）。R7 实施后必须用 AQ 布局/新链接常量重编译 R7 QEMU 目标、
   重跑 verify-offsets（AQ layouts）、basic/forced/background（含 glnoise/stress/新
   dma4k churn），记录 AQ Image/System.map/initrd sha；若 AQ 路径产生上述残余失败，
   必须如实记录并重新签署，不得静默回退旧 QEMU 结果。
10. **Makefile/构建**：新增 `GL_R7_TPL_CAPTURE` 宏（同时保留 `GL_R6_CAPTURE_PREP`），
    `ghostlock-scap-null`, `ghostlock-scap-null-d200`, `ghostlock-dev-unix-null` 加该宏；
    另新增 AQ QEMU 目标（`ghostlock-scap-null-aq` 等）以 AQ 布局/链接常量编译；重建所有
    initrd 并记录 sha；device 新 sha 需写入 precheck/RUNBOOK/EVIDENCE 并重新审查后上真机。

## 8. rev2 审查结论与实施记录（2026-12-18）
- 审查员 A/B 对 rev2 均 **ACCEPT**（A 条件式：须完成 R7-R1..R6 新残余 AskUserQuestion 签署、
  R7 自身 QEMU/AQ gate、实施前 P2 修正；B 无阻塞 P2）。实施中 P2 落实：
  - TPL_SKB_NEWSLAB 仅 QEMU-only，#ifndef GL_DEVICE_BUILD；device close→首 send 无 hook/打印由
    编译期排除；
  - 设备预检脚本已加 R7 gl sha 硬比较（`488646c9f8823de83fbca5f5dfa9d326823aaa035122e9332a343feb1a412bd0`）、
    dgram SO_PEEK_OFF 行硬门、r6fill 日志/pid/oom/VmRSS/sha/重复实例门；
  - `streamtest.c` 扩展 DGRAM 3776B 3-msg SO_PEEK_OFF 预检（binary 已重编）；
  - baseline floor 使用 `r6_zone_a_floor(&r6_pre_z)`；baseline A 要求 `floor+256+MAX+64`；
    baseline 检查 confirm→baseline dma4k ns/no/f4k 一致、slab geometry、cap sndbuf/capacity；
  - 实施实测发现：R7 final confirmation 的 order-0 fallback slab 分配可能触发 PCP refill，
    使 baseline `pcp0` 可 > `high-2`（TPL_MULTI QEMU: pcp0=199 high=186），故 R7 baseline 保留
    `pcp_batch>8` 检查、**移除 pcp0<=high-2 门**（PCP 在 R7 仅诊断，post 也不做 pcp 精确门）；
    原 PCPHIGH forced 测试因此退役（计划 rev2 中“baseline pcp0 gate”按此修订）。
  - QEMU 初步 R7 结果：`r7-qemu-basic1.log`（旧临时 initrd）SUCCESS：r6-post mm guard ok、
    skbuff Δ0、dma4k_delta=(2,9)、f4k_delta=1、tpl_groups=1、tpl_msgs=9、guard=ok；
    scan_idx=7 valid=1；HKIP PASS/write2/3/B marker。`v14-r7-multi.log`（TPL_MULTI）SUCCESS：
    groups=3 msgs=25 dma4k_delta=(4,25) f4k_delta=1 scan_idx=7 valid=1 marker PASS，0 panic。
  - 当前最终构建哈希：device `ghostlock-dev-unix-null` `488646c9f8823de83fbca5f5dfa9d326823aaa035122e9332a343feb1a412bd0`；
    `ghostlock-scap-null` `68995b0c012d7d767c78d6280bab732252f7ea20a09e4b9cb19b1827a6bbcd78`；
    `ghostlock-scap-null-d200` `dc2047efd7cf5cee4843ee619f9317918317f4d1dc3d4a0bbd961a7f66eb61c1`；
    initramfs-v14 `1a490c2c913d703a64b09387e8c9fd999a4a2ea916e3f3c4997bb8abfb27b182`；
    initramfs-v14-d200 `bb36ce4891337682550bbc77954a0dc3bf31614620ce8dde4306b06652210f99`。
  - QEMU 现有最终门禁运行见 work/logs/v14-r7-*（basic d200/r1、forced H、AMBIG 等）及 EVIDENCE。
