# 真机 v8 R6 方案：r5 PI walk panic 根因分析与 capture 确定性修复（rev3，48832B order-3 frag 方案；待复核）

日期：2026-12-17
前置：r5 真机（`ghostlock-dev-unix-null` sha
`0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`）在首次 PI walk 处
kernel panic（`notes/EVIDENCE.md` §九·三十四 §11、`work/logs/dev-v8-full-r5.log`）。
已停止，未重试；R5 基线快照已提交（git `5fb5dc6`）。

> rev3 相对 rev2 的核心改动（按两轮独立审查的 REQUIRED CHANGES）：
> 1. **tight spray 改为 48832B datagram**（head=16KiB order-2，frag=**32KiB order-3**；
>    payload 在 offset 0 与 16064 各放一份 fake page）。frag 的 order-3 请求直接取
>    `free_area[3]` 头（不受 `free_area[2]` backlog 影响），且上半区(bit15=1)目标与
>    buddy 合并为 order-4/更高阶时，有限个 tight 报文内必能拆到 S；解决 rev2 P0-3。
> 2. **内存预算重写**：shape 256MiB；reserve 计入 `low + CmaFree + PCP + 32MiB margin
>    + tight_reserve(2048×50KiB=100MiB)`；priming 由同一 48832B 报文完成（每报文
>    1×order-2 head + 1×order-3 frag，一次流同时排空低阶与 order-3）；解决 rev2 P0-2。
> 3. **预暖严格两阶段**（先 512×24 小报文全发完，再 512×22 收），运行时读 /proc/slabinfo
>    校验 `skbuff_head_cache` 与 `dma-kmalloc-512` 几何及实测空闲对象数
>    `num_objs-active_objs >= N + tight + 2048`；解决 rev2 P0-1。
> 4. **禁止第二次 send_burst**（rev2 P0-1 execution）；tight 发送数必须 == SPRAY_BURST_MAX，
>    否则 `ABORT-TIGHT-SPRAY`；`SPRAY_BURST_MAX=2048`。
> 5. **显式宏 `GL_R6_CAPTURE_PREP`** 只对 dev-unix-null / scap-null / scap-null-d200
>    开启（Makefile），显式包含 `GL_NO_SHRINK`/`GL_SPRAY_ORDER3`/`GL_HDR==0` 前提；
>    其他历史目标行为不变。
> 6. **zoneinfo/meminfo 解析**按 `Node N, zone NAME` 分块 + 关键字状态机；要求唯一
>    populated zone 且名称为 DMA；`managed_sum*4` 与 `MemTotal` 误差≤4096 kB；读 CmaFree、
>    PCP count；所有日志/printf 在 priming 之前完成；priming 后到 close(A) 期间只允许
>    K2-f 的 close、Fix C cached slabinfo 预采样、close(A)（S 此时仍被 A memfd 钉住）。
> 7. K2-c kill/waitpid 改为 fail-closed（EINTR 重试、校验 SIGKILL、计数）；K2-e RCU settle
>    1s（EINTR 安全）；occ stop/join 明确在 K2-c 之后、A 已死；K2-f 按 ref/数组索引关闭
>    并校验 70/16；36/35/pad0 断言；RLIMIT_NOFILE 预算显式断言。
> 8. 版本号改 **v14**（仓库现有 v13 为外部未提交原型产物，保留不动、不作证据）；
>    QEMU 脚本/统计/门限/构建矩阵/真机 RUNBOOK-R6 预检阈值补全。
> 9. §1.2 的 HW futex PI 措辞修正（默认 `g_hw_futex_pi_enabled=1` ⇒ is_hw=false；
>    若运行期被写为 0x3，`dynamic_qos_enqueue` 会因 `g_sysctl_qos_sched` 缺 bit 立即返回，
>    仍不影响 walk 结果）。

## 0. 结论摘要

1. **walk 本身在设备上的几何/结构与 QEMU 一致**（§1，逐指令复核 `Image-hma`）；r5 panic
   与 QEMU 历史同类（guard ok=1 但 spray 未命中 S → walk 在空/脏 fake lock 上 panic）同型：
   **walk 前 S 没有被 payload 覆盖**。
2. **QEMU capture 延迟证据**：v8..v12 全部 11 次成功运行的
   `[capture] unix scan: peeks=` 落在 392..1298（hit socket 27..92；QEMU 每 socket
   ~14 个 32448B 报文），S 要等数百到 ~1300 个报文才被 split/命中。主因是 close 前
   kill A 时释放的 1024 个 16KiB 内核栈（order-2）+ pre/post 70 + ballast 16 等低阶
   空块先被 buddy 消耗。设备额外有：自身 `skbuff_head_cache`（order-1）slab 扩展在
   close 后首个页分配可能直接拆 S；后台 order-3 分配直接偷 `free_area[3]` 头的 S。
3. **rev3 机制**：
   - K1：ksnitch 成功先 `drop_pile()`（leader 仍 park 持 mm），release 时不再集中释放
     1025 个 order-2 栈。
   - K2：fixed window 中先对 70 个窗口 pre/post 与 16 个 drain ballast 孩子
     `open_mem`（mmgrab）→ kill+waitpid（栈/页表/任务结构提前释放）→ occ stop/join →
     RCU settle 1s → K3 → 按原顺序 close 70+16 fds 产生与 r5 等价的 70 free + 16 push
     （目标 slab 在 K3 全程 FULL inuse=36）。
   - K3：shape 256MiB → 两阶段 skbuff 预暖（约 11264 空闲对象）→ 读 zoneinfo/
     meminfo/wmem_max/slabinfo 计算并校验预算 → 发 N 个 48832B priming 报文（≤2048，
     同时排空 free_area[2]/[3] 低阶）→ close fds → Fix C 预采样 → close A memfd
     （discard S）→ tight spray 2048 个 48832B 报文 → guard → walk。
   - 48832B 报文的两个 payload 副本（head@0、frag@16064）都建 fake page：
     * S 未合并：close 后 S 在 free_area[3] 头；tight 第 1 个报文的 head order-2 请求
       若 free_area[2] 空则拆 S（payload@0 落在 S），否则 frag order-3 直接取 S
       （payload@16064 落在 S）⇒ **第 1 个报文必命中**（仅需 window 极小）；
     * S 与 buddy 合并为 order-4（含 bit15=1 上半区）：frag 请求按 UNMOVABLE 阶扫描，
       最坏第 2 个报文命中（上半区：第 1 个 frag 拿低半 buddy、S 被压回 free_area[3]；
       第 2 个 frag 拿 S）；若与 order-3 残留/更高阶合并，按 priming 后的阶梯/阶数
       上界 ≤255 个报文，tight 2048 覆盖；
     * migratetype fallback 残留按 pageblock ≤128 个 order-3 块计，仍在 tight 余量内；
       QEMU-only diag 记录 buddy order2/3/4 + pagetypeinfo 验证。
4. **可证伪性**：QEMU v14 r1+d200（加跑直至覆盖一次 bit15=1 上半区，最多4次）全部
   SUCCESS；`capture-prep` 行含 zone DMA/free/low/CmaFree/PCP/slabinfo 实测值；
   `tight spray: af_unix=2048`；`peeks ≤64 && hit socket ≤4`；`burst_sends=0`；
   guard `A -> A-1 ok=1` 且 total_objects −36；全链 PASS。未达门限则停止重析，不上真机。

---

## 1. 排除 walk 几何/结构差异（`work/ota/Image-hma` 反汇编复核）

### 1.1 载体/waiter 栈几何

- `SyS_setsockopt` 真体 `0xffffff8009f58a54`（帧 0x60）→ `sock_common_setsockopt`
  `0x9f5e86c`（`sub sp,#0x40`）→ `udp_setsockopt` `0xa0acc68`（帧 0x30）→
  `do_ip_setsockopt` `0xa06cd44`（`sub sp,#0x1b0`）；MCAST_JOIN_SOURCE_GROUP(0x2e) 在
  `0xa06cfac` 验 `optlen==0x108`、`0xa06cfe8` `add x0,sp,#0x38; mov w2,#0x108`
  ⇒ copy 目标 = E−(0x60+0x40+0x30+0x1b0)+0x38 = **E−0x248**。
- `SyS_futex` `0x82b1320`（帧 0xa0）→ `do_futex` 真体 `0x82aaf7c`（`-96`+`0x1c0`
  =0x220，futex_wait_requeue_pi 内联）；cmd=11 在 `0x82ac204` `add x2,sp,#0xd0` 调
  `rt_mutex_wait_proxy_lock` `0x82450c4` ⇒ waiter=**E−0x1f0**。
- 偏移 0x58 = `GL_WAITER_OFF`，`GL_CARRIER_LEN=0x108` 覆盖 waiter 到 0xb8；与
  `glstage.c` 静态断言一致；设备 r1 `--carrier-only` PASS。

### 1.2 设备 PI walk 真实路径/偏移（与 payload 对齐）

- `rt_mutex_adjust_pi` `0x8244b38`：pi_lock `+0x87c`、pi_blocked_on `[x0,#2208]=0x8a0`、
  waiter->prio `[x23,#80]=0x50`、waiter->lock `[x23,#56]=0x38`；`0x8244cf0..d04` 调
  `rt_mutex_adjust_prio_chain(W,0,NULL,next_lock,NULL,W)`。
- `rt_mutex_adjust_prio_chain` `0x8243e68`：`wait_lock=[lock+0]`、owner `[lock+0x18]`、
  top_waiter `[lock+0x10]`→`w->lock=[w+0x38]==lock`（`0x82441ac`）；rb_erase_cached
  写原语；`pi_waiters=0x888`、leftmost `0x890`、`pi_top_task=0x898`、
  `pi_blocked_on=0x8a0`；`rt_mutex_enqueue` `0x82449e4`；enqueue_pi `0x82434c8` 用
  `[FT+0x888]`/写 `FT+0x890`；`rt_mutex_setprio` 调用 `0x82444c8`。
- `rt_mutex_setprio` `0x81e12e0`：`normal_prio 0x148`、`prio 0x140`、`sched_class 0x150`、
  `on_rq 0x13c`、`cpu 0x11c`、`pi_top_task 0x898`、`vip_prio 0x6c`、`usage 0x28`、
  `pi_lock 0x87c`。`0x81e17fc` 写 `&rt_sched_class` 到 FT+0x150；`0x81e1800` 写 prio；
  `check_class_changed` `0x81e1af4..1b9c`：旧类 `[PRV+0x90]`（S+0x1890，payload 清零区）
  =0 ⇒ 跳过；新类 `switched_to` 走 CFI 跳表调用 `switched_to_rt` 读 `on_rq=0` 返回；
  `0x81e16c0..16ec` 旧类 dequeue 间接调用被 `on_rq==1` 跳过（payload FT+0x13c=0）。
- HW futex PI：默认 `g_hw_futex_pi_enabled=1`（仅 SUPPORT 位，`futex.c:4215`）⇒
  `is_hw_futex_pi_enabled()` = false，`rt_mutex_calculate_vip_prio` 走 `p->vip_prio=0`；
  若运行期被写 0x3，`rt_mutex_adjust_and_return_qos` 可能进入
  `dynamic_qos_enqueue`，但 `g_sysctl_qos_sched=0x281` 缺 0x2 位默认立即返回；两种
  情况 walk 结果一致（prio=30 与 W->prio≥100 使 mix/equal 比较相同）。
- 结论：S 上是 payload 时设备 walk 应完成写原语 + 写 FT+0x150，不因结构/偏移/CFI 崩。
  r5 panic 最可能 S 非 payload（QEMU 历史同类 miss：`NULL pointer dereference at 0x38`）。

### 1.3 payload 布局核对（GL_HDR=0）

- 当前 32448B：head payload[0..16063]→S..S+0x3EBF；frag payload[16064..32447]→
  S..S+0x3FFF；关键字段均在 S+0x0..S+0x1890（<0x3EC0）。
- R6 48832B：head 16064 字节不变；frag payload[16064..48831]（32768 字节）→
  S..S+0x7FFF；在 payload+16064 以 len=32768 重建 fake page（相对偏移 0..0x1558），
  PRV 区（相对 0x1800）为零；capture 候选偏移不变（head 0x1550 / frag 0x5410）。
- `rb_erase_cached` 分支写 `*(target)=S`、读 `S+0x10=0` 写 `S+0x8=target`（清零区）。

---

## 2. 根因、zone/内存与释放时序证据（实测）

### 2.1 QEMU capture 延迟（v8..v12）

- 表同 rev2：peeks 392..1298，hit socket 27..92。QEMU `sysctl_wmem_max=SK_WMEM_MAX
  = SKB_TRUESIZE(256)*256 = 229376`，`sk_sndbuf=2×=458752`；32448B 报文 truesize
  = `(16064+320+320)+16384 = 33088`，每 socket 允许 14 条（13×33088=430144<458752；
  14×33088=463232≥458752 拒绝下一条），与 `peeks=800, hit socket=57`（57×14=798）吻合。
- 设备 `wmem_max=8388608`，`sk_sndbuf=16MiB`；每 socket 容量远大于本方案用量。

### 2.2 设备 zone 布局（实测；`work/dev/device-info/proc-dump.txt:47,68-107`）

- `MemTotal 5747408 kB`；`Node 0, zone DMA managed=1436852 pages`；
  1436852×4=5747408 kB = MemTotal ⇒ **所有 managed 页都在单一 populated zone DMA**；
  设备当前 `/proc/zoneinfo` 中 Normal/Movable 均 `managed 0` 且 `pages free 0`
  （即使被打印也 managed=0）；`low=10668 pages≈42.7MiB`、`min=2269`、`high=12104`。
- `CONFIG_ZONE_DMA=y`、`CONFIG_MEMORY_AFFINITY` 未开；`arch/arm64/mm/init.c:
  max_zone_dma_phys()/zone_size_config()` 支持此布局；QEMU `-m 2048` 内存全部 <4GiB，
  `arch/arm64/mm/init.c` 的 `arm64_dma_phys_limit=min(4GiB,end)=2GiB` ⇒ Normal managed=0，
  同样单 DMA zone（工作日志 `work/logs/lp-layout-r1.log:1012-1014` 可证）。
- 源码：`__kmalloc_reserve` 无条件 `flags |= __GFP_DMA`（`net/core/skbuff.c:141`），
  `skbuff_head_cache` 是 `SLAB_CACHE_DMA`；大报文 head（order-2）走 DMA zone；
  frag 在 `alloc_skb_with_frags` 用 `sk->sk_allocation=GFP_KERNEL`（`net/core/sock.c:
  2863`，无 DMA/MOVABLE/ACCOUNT），在单 DMA zone 下与 head 落同一 zone，且两者
  都是 `MIGRATE_UNMOVABLE`（无 `__GFP_MOVABLE`），与 mm_struct slab 页同 free lists。
- CMA：`CONFIG_CMA=y`、`cma=32MB` config；设备实测 `CmaTotal=1024000 kB`（1 GiB CMA
  reserve）、`CmaFree=0 kB`（随时间可变）。`pages free` 含 `NR_FREE_CMA_PAGES`，而
  UNMOVABLE watermark 会扣除 CMA 页 ⇒ 预算必须减 `CmaFree`；同时计入 zoneinfo 中
  各 CPU pageset `count:` 之和（PCP pages）。
- slab 几何（设备 `/proc/slabinfo` 实测）：
  - `skbuff_head_cache` 320B, 25 对象, 2 页/slab（order-1）；
  - `dma-kmalloc-512` 512B, 32 对象, 4 页/slab（**order-2**；小报文 data 走这个
    `__GFP_DMA` cache；`kmalloc-512` 同名几何但非小报文所用）；
  - `task_struct` 3776B, 8 对象/8 页（order-3）；`mm_struct` 896B, 36 对象/8 页；
    `kmalloc-8k` 4 对象/8 页；`kmalloc-1k` 32 对象/8 页。
- 设备 `/proc/buddyinfo`、`/proc/pagetypeinfo`、`/proc/cmdline` 被 SELinux 拒读；
  `/proc/zoneinfo`、`/proc/meminfo`、`/proc/slabinfo`、`/proc/sys/net/core/wmem_max`
  可读（实测）。

### 2.3 现有 R4 释放顺序关键事实

- 目标 slab SL1 burst 后 FULL（36 对象）；A 的 mm 对象由 kill A 前打开的 `leak_mem_fd`
  （proc_mem_open mmgrab）保持分配。
- prefill 13 个 ballast push 在 open A memfd 前完成；`s->cpu_partial=13`（mm_struct
  896B<1024）；`put_cpu_partial` 旧 `pobjects>13`（`mm/slub.c:2462-2510`, 严格大于）
  触发 `unfreeze_partials`；16 个 drain push 提供余量（即使链被背景清空也能 drain）。
- 一旦 70 个 pre/post 对象开始 free，目标 slab 可能在几十次 free 内被 thaw 到 node
  partial（inuse>0，所有 CPU 可见）⇒ **priming 必须在它们都还活着（目标 FULL）时做**，
  故需 K2 的 fd pin deferred-free。

### 2.4 释放时序事实（rev3 修正）

- 内核栈：`!VMAP_STACK`, `THREAD_SIZE_ORDER=2`, `THREAD_INFO_IN_TASK`；任务 TASK_DEAD
  切换时 `finish_task_switch` → `put_task_stack(prev)` → stack_refcount 0 →
  `free_thread_stack` → `__free_pages(page,2)`（`sched/core.c:3540`，`fork.c:370-388`）。
  子进程 pin CPU2，waitpid 返回前栈已释放（K2-c 阶段，早于 priming）。
- task_struct：`release_task()` 经 `call_rcu(delayed_put_task_struct)`（`exit.c:175-225`）
  异步 `__put_task_struct` → `free_task`（含 `signal_struct` 等）；70 个连续 burst 孩子
  最多约 8-9 个 order-3 task_struct slab 可能整块归还；K2-e 留 1s settle，残余才会在
  priming 后出现（且 48832 priming/tight 会按 order-3 消耗）。
- K2-f 的 `close(fd)`：`mem_release` → `mmdrop` → `__mmdrop` →
  `mm_free_pgd`（PGD 页 `free_page` 进 PCP，不立即合并；`arch/arm64/mm/pgd.c`）→
  `free_mm` → `kmem_cache_free`；同时释放 86 个 `struct file`（filp 320B/25/2 页 order-1）
  以及 proc inode/dentry（若 dcache 不保留）。最坏释放量以 order-1/2 页计在数十页内，
  会被 tight 的 48832 请求与 2048 报文余量吸收。

---

## 3. R6 修复方案（rev3）

改动：`exploit/Makefile`（给 3 个 R6 目标加宏/调整 SPRAY 参数）、
`exploit/tools/ksnitch.c`（K1）、`exploit/tools/ghostlock.c`（K2/K3/48832/capture）、
新增 `work/tmp/run-v14-qemu.sh`、`handoff/RUNBOOK-R6.md`、initramfs v14。

### 0. 编译门控与参数（Makefile）

- 仅以下目标定义 `-DGL_R6_CAPTURE_PREP=1 -DSPRAY_BYTES=48832 -DSPRAY_BURST_MAX=2048`：
  - `ghostlock-dev-unix-null`（设备，另保留 GL_PREWALK_DELAY_MS 等）
  - `ghostlock-scap-null`、`ghostlock-scap-null-d200`（QEMU）
  - 其余历史目标（unixprobeq/captureq/unixcapture/scap/unixcapture/nosym/neg/hkipneg 等）
    **不加**该宏，编译行为保持原样（仅 K1 的 ksnitch 改动全局生效）；仍全量编译回归。
- `ghostlock.c` 顶部（GL_R6_CAPTURE_PREP 下）：
  `#if !defined(GL_FIXED_GEOM) || !defined(GL_FORCE_UNIX_SPRAY) ||
   !defined(GL_SPRAY_ORDER3) || !defined(GL_NO_SHRINK) || GL_HDR != 0 → #error`；
  `_Static_assert(SPRAY_BYTES == 48832)`、`SPRAY_BURST_MAX == 2048`。
- payload 布局（R6）：
  - `XATTR_PAYLOAD` 默认 49152（R6）；`SPRAY_FRAG_LEN = PAGE_ALIGN(SPRAY_BYTES-SKB_MAX_ALLOC)
    = 32768`，`SPRAY_FRAG_OFF = SPRAY_BYTES - SPRAY_FRAG_LEN = 16064`；
    `_Static_assert(SPRAY_FRAG_OFF == 16064 && SPRAY_FRAG_LEN == 32768)`；
    `GL_SPRAY_HAS_FRAG_COPY` 下第二次 `gl_build_page(g_xattr_payload+SPRAY_FRAG_OFF,
    SPRAY_FRAG_LEN, ...)`；`SPRAY_FRAG_OFF+SPRAY_FRAG_LEN <= XATTR_PAYLOAD`。
  - 32448 路径保持原断言（非 R6 目标编译不变）。
- 48832 报文分配（源码核对）：`len>SKB_MAX_ALLOC(16064)` ⇒ `data_len=PAGE_ALIGN(32768)
  =32768`, `header_len=16064`；head `alloc_skb(16064)`→16384B **order-2**（`__GFP_DMA`）；
  frag `alloc_skb_with_frags(..., max_page_order=3)`：npages=8≥8 → `alloc_pages(order=3,
  GFP_KERNEL&~DIRECT_RECLAIM|COMP|NOWARN|NORETRY)` 成功时为 **32KiB order-3 连续块**
  （失败才退化 order1/0；预算保证 free>low+margin，成功）。truesize =
  `(16064+320+320)+32768 = 49472`。
- `SPRAY_BURST_MAX=2048` 用于 R6 tight 计数；第二次 `send_burst` 在 R6 下禁用。

### K1（必需）：ksnitch 成功先 `drop_pile()` 再发布 state=1

`exploit/tools/ksnitch.c` `model_ok` 分支：

```c
if (model_ok) {
    free(slow); free(cand); free(cons);
    munmap(arena, arena_len);
    /* R6: join 1024 waiter threads; leader keeps mm (mm_users=1) parked. */
    drop_pile();
    if (g_shared_mm_result && g_shared_mm_state) {
        *g_shared_mm_result = best;
        __atomic_store_n(g_shared_mm_state, 1, __ATOMIC_RELEASE);
    }
    printf("[ks] MM_LEAKED=%#llx\n", (unsigned long long)best);
}
```

- leader 在 `start_ksnitch_child` 的 park 循环（`ghostlock.c:2604-2658`）保持 mm；
  waiter 退出仅 mm_users 1025→1；mm 地址/slab、`mm->owner` 不变；K1 对 A/B 均生效；
  `pin_threads` 断言 `nthr>0 && npin==nthr` → `1 of 1` 通过；更新 975-995 注释。
- 对 standalone `ksnitch` / `mm_reclaim_probe` 行为变化：成功即 join 1024 线程后返回/停驻；
  纳入编译与（可选）一次运行回归。

### K2：deferred mm-free + 显式计数 + occ stop + RCU settle

位置：fixed release window（当前约 5044-5180 行）；R6 改动全部包在
`#ifdef GL_R6_CAPTURE_PREP` 内。

固定顺序（A 相关保持原样）：

1. 现有：`report_mm_cache("DIAG before fixed release window")`；
   `open leak_mem_fd(A)`；打印 A memfd；kill A + waitpid；usleep 50ms；`drop_active_mm()`；
   usleep 100ms；`drop_active_mm()`。（occ 线程此时仍运行。）
2. **K2-a/b（open，全量先验）**：
   - 断言 `objects_per_slab==36 && pre_count==35 && g_pad_n==0`，否则打印
     `ABORT-CAPTURE-PREP` + fflush + exit(5)。
   - 构造 70 个窗口 ref 数组：k=win_first(0)..win_last(70)，跳过 a_pos(35)：
     `pre[0..34]`（k=0..34）与 `post[0..34]`（k=36..70 → post[k-36]）；要求数量精确
     ==70、每个 ref 非空、`pid>0 && mem_fd==-1`（GL_NO_SHRINK 初值 -1）；否则 fail-closed。
   - 对每个 ref 依序 `open_mem(pid)` 存 `r->mem_fd`；任何失败打印 ref/pid/errno 并
     exit(5)（退出时 close 已开 fds、PDEATHSIG 收孩子；未 close A、未 walk）。
   - 16 个 drain ballast：`idx(k)=1+(GL_FIXED_PREFILL+k)*objects_per_slab`，k=0..15
     （max 1009<1152）；校验 `g_ballast && idx<g_ballast_n && pid>0 && mem_fd==-1`；
     数量必须 ==16；逐个 `drain_fds[k]=open_mem(pid)`；失败 exit(5)。
3. **K2-c（kill+waitpid，fail-closed）**：
   - 对 70 refs 与 16 ballast：`int kr=kill(pid,SIGKILL);` 允许 `kr==0 || errno==ESRCH`；
     `waitpid(pid,&st,0)` 循环重试 EINTR；要求 `WIFSIGNALED(st) && WTERMSIG(st)==SIGKILL`；
     任一不符打印明细并 exit(5)。然后 `pid=-1`。
   - 此时 86 孩子已死，其内核栈/页表/任务结构释放（prio 参照 §2.4），但 mm_struct 对象
     仍被 fd 的 mm_count 钉住 ⇒ 目标 slab **FULL inuse=36**，不在任何 partial 链上。
4. **K2-d（occ stop/join）**：`__atomic_store_n(&g_occ_stop,1); for(i<occ_made)
   pthread_join(occ_tids[i],NULL); occ_made=0;`（occ 在 A kill/churn 与 K2-c 期间存活；
   A 已死后停止；8 个线程的 order-2 栈在 priming 前释放）。确认变量作用域（occ_tids/
   occ_made 声明在 fixed block 之前），后续原 5486 行 stop/join 因 `occ_made==0` 为 no-op。
5. **K2-e（RCU settle）**：`r6_sleep_ms(1000)`（usleep 循环处理 EINTR，累计 1000ms）；
   让 `delayed_put_task_struct`（task_struct order-3、signal_struct 等）回调在
   shape/prewarm/priming 前完成。
6. **K3（捕获准备；目标仍 FULL）**（见下）。
7. **K2-f（按序 close 70+16 fds）**：
   - 按窗口 ref 数组顺序（原 pre0..34→post0..34，跳过 A）：若 `r->mem_fd>=0`，
     `int cr=close(r->mem_fd); r->mem_fd=-1; if(cr==0) hit++;` 统计；要求 `hit==70`；
     再按 k=0..15 close `drain_fds[k]`（返回0才计数）要求 `drain_pushes==16`；
     任一不符打印并 exit(5)（不 close A、不 walk；循环内不 printf）。
   - 这 70 次 close 在 CPU2 父上下文执行 `mem_release→mmdrop→__mmdrop→free_mm→
     kmem_cache_free`，对象集合/顺序与 r5 child-exit free 等价；16 次 close 等价原 16
     ballast push 的 `put_cpu_partial`。`fixed_hit=hit; fixed_drain_pushes=drain_pushes`。
   - 之后现有 Fix C pre-sample（GL_DEVICE_BUILD 下 cached `/proc/slabinfo` fd 读取；
     此时 S 仍被 A memfd 钉住，允许；再之后除 close A 外无 /proc/printf/malloc）。
8. 现有 `close(leak_mem_fd)` → discard S；返回后直接 tight spray。

### K3：capture-prep（K2-e 之后、K2-f 之前；目标 FULL）

R6 新增 helper（设备与 QEMU 共用，非 R6 目标不编译）：

#### K3-0 shape 256MiB（设备与 QEMU 均执行）

- `int r6_shape_mem(unsigned mb)`：要求 `mb==256`；读 `/proc/meminfo`：
  `MemFree>=16MB && MemAvailable>=512MB`（且 `mb <= ma/2048` 同条件）；`mmap` 256MiB
  `MAP_PRIVATE|MAP_ANONYMOUS`，逐页触碰，`munmap`；打印
  `[reclaim] capture-prep: shape 256MB: MemFree <a> -> <b> kB`；mmap/条件失败 →
  `ABORT-CAPTURE-PREP` exit(5)。（QEMU 也执行，使预算/路径被实际覆盖；时间在 TCG
  下可接受。）
- 目标 FULL，shape 不分配 mm_struct/order-3；其匿名页为 MOVABLE/CMA，munmap 后释放，
  随后的 priming 排空低阶。

#### K3-1 预暖（严格两阶段；`spray_sockets[0]`）

- `spray_sockets[0]` 在 `GL_SPRAY_ORDER3` 下空闲（`prefill_dma_cache` 提前 return，
  `send_prefill` 不调用；tight/capture 只用 `[1]`）。
- **阶段 1**：对所有 i=0..511 的 socket `pair=spray_sockets[0][i]`：
  `sendmmsg(pair[0], mmsg24, 24, MSG_DONTWAIT)`，每个消息 iov=64B 静态 buffer；
  要求返回 24；共 12288 个小报文同时排队（峰值 live=12288）。**全部 512 个 socket
  发完后才开始阶段 2；两阶段之间不得有任何 sk_buff/dma-kmalloc 分配。**
- **阶段 2**：对所有 i=0..511：`recvmmsg(pair[1], mmsg22, 22, MSG_DONTWAIT, NULL)`
  （iov 128B），要求返回 22；共释放 11264；每 socket 留下第 23、24 个（2 live）。
- 对应对象：每个小报文 `__alloc_skb(64)` → sk_buff（skbuff_head_cache，order-1）
  + data `SKB_DATA_ALIGN(64)+320=384` → **`dma-kmalloc-512`**（512B/32 对象/4 页，
  order-2）。`sizeof(sk_buff)=272` 对齐 320，`skb_shared_info=320`；小报文 truesize
  = `(192+320+320)=832`（`skb_put` len=64，`SKB_WITH_OVERHEAD(512)=192`）。
- 保留对象全局下标 `24i+22, 24i+23`，最大相邻间隔 23：
  * skbuff_head_cache 25 对象/slab（order-1）：23<25 ⇒ 每 slab ≥1 live，全部
    partial；理论空闲 = 12288−1024 = **11264**（另有未分配空槽/已有 partial 另计，
    以实测为准）。
  * dma-kmalloc-512 32 对象/slab（order-2）：23<32 ⇒ 每 slab ≥1 live，也不归还页。
  * 内存：skbuff slabs ≈492×8KiB≈3.9MiB；dma-kmalloc-512 slabs ≈384×16KiB≈6MiB；
    live data 1024×512B=0.5MiB；合计 ≈10.4MiB（在预算读取前已消耗）。
  * QEMU 每 socket wmem：24×832=19968B（阶段1峰值，远<458752）；阶段2后剩 2×832；
    后续 priming ≤4×49472=197888B；合计 ≤199552B <458752（设备 16MiB）。tight 在
    `[1]` 独立 socket，不受影响。

#### K3-2 运行时读取与预算（预暖后、priming 前；全部日志在此打印）

- 解析 `/proc/zoneinfo`（**按 `Node N, zone NAME` 分块**；块内关键字 `pages free`、
  `low`、`managed`、以及各 cpu pageset 行 `count:`）：
  * 只统计 `managed>0` 的 zone；要求恰好 1 个且 name == `DMA`（head 用 `__GFP_DMA`；
    若唯一 populated zone 非 DMA 则 head 分配无法满足 → fail-closed）；
  * 计算 `zone_free_pages`、`low_pages`、`managed_pages`、`pcp_pages=Σ count`；
  * 失败/字段缺失/条件不符 → 打印并 exit(5)。
- 解析 `/proc/meminfo`（关键字 `MemTotal`, `MemFree`, `MemAvailable`, `CmaTotal`,
  `CmaFree`，单位 kB；字段缺失 → exit(5)）：
  * 校验 `|managed_pages*4 - MemTotal| <= 4096 kB`（页面大小由 `sysconf(_SC_PAGESIZE)`
    取并记录，要求 4096；否则 fail-closed）；
  * `cma_free_kB = CmaFree`；`pcp_kB = pcp_pages*4`；`low_kB = low_pages*4`。
- 解析 `/proc/slabinfo`（单次 open/read/close；文件小）：
  * 查找 `skbuff_head_cache`：要求 `objperslab >= 24`（保证间隔23< objperslab 的
    每 slab≥1 live 论证）、`objsize` 与 320 相近（记录）、`num_objs/active_objs`
    解析成功；`free_skb = num_objs - active_objs`（该值仅计 node partial，是保守下界）。
  * 查找 `dma-kmalloc-512`：要求存在、`objsize==512`、`objperslab>=24`（记录 values）。
  * 任一缺失/解析失败 → exit(5)。
- 读 `/proc/sys/net/core/wmem_max`：`sk_sndbuf_est = 2*min(8<<20, wmem_max)`；
  要求 `sk_sndbuf_est >= 204800`（覆盖 2 小 + 4 大：2×832+4×49472=199552，含余量）；
  失败 exit(5)。
- 预算公式（kB；每报文保守 50 KiB = 16KiB head + 32KiB frag + skb/对齐余量）：
  ```
  margin_kB        = 32 * 1024
  tight_reserve_kB = SPRAY_BURST_MAX * 50     // 2048*50 = 102400 kB = 100 MiB
  reserve_kB       = low_kB + cma_free_kB + pcp_kB + margin_kB + tight_reserve_kB
  avail_kB         = zone_free_pages*4 - reserve_kB
  rawN             = avail_kB / 50
  if rawN < 512:  ABORT-CAPTURE-PREP (打印全部字段)
  N = min(rawN, GL_R6_PRIME_MAX=2048)
  ```
  * 校验 `free_skb >= N + SPRAY_BURST_MAX + 2048`（priming+tight+后台余量；实测
    预暖约 11264，N≤2048、tight=2048 ⇒ RHS≤6144，余量充足）；不足 → exit(5)。
- 打印并 `fflush`（全部在 priming 前）：
  * `[reclaim] capture-prep: shape 256MB ...`（K3-0 已打）
  * `[reclaim] capture-prep: zone=DMA managed=<p> free=<kB> low=<kB> pcp=<kB> CmaFree=<kB> MemTotal=<kB> MemAvailable=<kB>`
  * `[reclaim] capture-prep: wmem_max=<n> sk_sndbuf_est=<n>`
  * `[reclaim] capture-prep: prewarm ok sent=12288 drained=11264; skbuff_head_cache objperslab=<n> free=<n>; dma-kmalloc-512 objperslab=<n>`
  * `[reclaim] capture-prep: tight_reserve=<kB> margin=<kB> rawN=<n> N=<n> free_pool_need=<n> free_pool_ok=1`
  * QEMU-only：`buddy order2/3/4` 与 `pagetypeinfo`（各 migratetype order2..4）摘要
    （读 `/proc/buddyinfo`/`/proc/pagetypeinfo` 在 priming 前；`#ifndef GL_DEVICE_BUILD`）。

#### K3-3 priming burst（48832B，`spray_sockets[0]`）

- 分配 `q=N/SPRAY_SOCKS (≤4); r=N%SPRAY_SOCKS;` socket i 发 `k_i=q+(i<r)` 个
  48832B 报文（iov 指向 `g_xattr_payload`，len=SPRAY_BYTES）；
  `sendmmsg(pair[0], mmsg[k_i], k_i, MSG_DONTWAIT)` 返回必须 == k_i（部分成功/失败：
  打印已发总数并 exit(5)）。
- 机制：每个 priming 报文做 1 次 order-2 head 请求 + 1 次 **order-3 frag 请求**：
  * frag 直接检查 UNMOVABLE `free_area[3]`（不受 free_area[2] backlog 影响），
    消耗/拆分 order-3+ 块；N≤2048 可排空/阶梯化大量 order-3 残留；
  * head order-2 请求同时排空 free_area[2] 及低阶；
  * 目标 slab 此时仍 FULL（A memfd 钉住 S），priming 页不可能命中 S。
- **priming 完成后直到 `close(leak_mem_fd)` 之前**：只做 K2-f 的 close(70+16)、
  Fix C 预采样（cached fd）、close(A)；**不得 printf/fflush/malloc/open /proc**。
  （Fix C 读 cached /proc/slabinfo 发生在 S 尚未释放时，允许。）

### K4：tight spray / 48832 capture / 禁止第二 burst / 守护门

- **预构建 mmsghdr/iov**：在 `g_xattr_payload` 构建后（release window 之前）预填
  R6 tight 用 16 个 mmsghdr/iov（iov_base=g_xattr_payload, len=SPRAY_BYTES）；close(A)
  后紧邻的 tight spray 块不做任何用户态初始化，直接 sendmmsg。
- tight spray（现有循环，`SPRAY_SOCKETS[1]`）：发送最多 `SPRAY_BURST_MAX=2048` 个
  48832B 报文（sendmmsg 批量）；捕获 sent 到 `r6_tight_sent`。
  * QEMU 每 socket 容量：truesize 49472，sk_sndbuf 458752 ⇒ 可接受 10 个/socket
    （检查在分配前：9×49472=445248<458752 允许第10个；之后拒绝），512 sockets 容量
    5120 ≥2048；设备 16MiB 容量更大。循环按 sock 递增，最多用到 205 sockets（QEMU）。
  * 日志：`[reclaim] tight spray: af_unix=%d (48832B order-3 datagrams, ...)`；
    R6 设备 build **不调用** `buddy_order3()`（避免 open /proc/buddyinfo）；QEMU 可调用。
- 捕获证明（48832 双副本）：
  * 未合并 S（free_area[3] 头）：tight 第1报文 head order-2：若 free_area[2] 非空取
    其一块，随后 frag order-3 直接取 S（payload@16064→S）✓；若 free_area[2] 空，head
    拆 free_area[3] 头 S（payload@0→S）✓。⇒ 第1报文命中。
  * 合并 order-4（S 为低半）：frag/head 拆 order-4 返回 S 低半（head 或 frag）✓；
    S 为高半：第1报文 frag 得低半 buddy、S 压回 free_area[3]；第2报文 frag/head 取 S。
  * 合并 order-5..MAX_ORDER(10)：frag 按 UNMOVABLE 最小阶扫描，受 priming 阶梯化 +
    每阶残留上界（≤1/阶 + 最近 fallback pageblock ≤128 个 order-3 块）；最坏拆到
    order-10 全块的 order-3 分片数 ≤2^(10-3)=128，加低阶残留 ≤127 与 fallback
    ≤128（上界较粗，总计 <~512）< tight 2048；QEMU 诊断记录 order2/3/4 与
    pagetypeinfo 实测。
  * 后台 post-close 的 order-3 释放只会成为 decoy（在 S 前）；每个 decoy 消耗 1 个
    tight 报文的 frag 请求；tight 2048 提供余量。
- **第二 `send_burst` 禁用**：R6 下 `burst_sends=0;` 跳过 `for(; burst_sends<
  SPRAY_BURST_MAX; ...) send_burst(...)`，打印
  `[reclaim] second burst: skipped (R6_CAPTURE_PREP)`（一次 printf/fflush，位于 tight
  spray/guard 之后、walk 之前；不新增分配）。
- **tight 发送门**：在进入 GhostLock walk 前（`g_reclaim_ok` 检查附近）增加
  `if (r6_tight_sent != SPRAY_BURST_MAX) { printf("[groom] ABORT-TIGHT-SPRAY: sent=%d
  want=%d\n",...); fflush; exit(6); }`（干净失败，不 walk；`r6_tight_sent` 在
  `g_xattr_armed` 块内赋值，否则为 -1）。guard 判据本身不改。

### 失败路径/设备安全

- 新增 `ABORT-CAPTURE-PREP`（exit 5）：K2-a/b open/kill/waitpid 校验失败、K2-f close
  计数失败、shape 失败、zoneinfo/meminfo/slabinfo/wmem_max 解析/条件失败、rawN<512、
  free_skb 不足、prewarm/priming 计数错误。`ABORT-TIGHT-SPRAY`（exit 6）在 close(A)
  之后、walk 之前。
- exit(5) 时：目标 slab 仍 FULL（至少部分 fd 钉住；未 close A）；未 walk；父进程退出
  → PDEATHSIG 清掉所有 zombie/存活子进程；无 panic/boot_id 变化/marker。
- exit(6) 时：S 已 discard、tight 不完整；未 walk；干净退出（无 panic）。
- 既有窗口内 `for(;;) pause()` 失败路径（open A memfd、pre_count invariant）保留；
  RUNBOOK-R6 分别定义退出码/EOF vs pause（需人工停 capture）。
- 不改：`GL_WAITER_OFF=0x58`、`GL_CARRIER_LEN=0x108`、mcast carrier、`GL_FIXED_*`
  几何/align/burst、`GL_OFF_*`/`GL_TASK_HKIP_INDEX_OFF`、fake page 结构布局、
  HKIP/credential 链、`GL_PREWALK_DELAY_MS`、guard 判据、成功判据。

### RLIMIT / fd 预算

- 启动处现有 `getrlimit(RLIMIT_NOFILE)` 提 soft 到 max；R6 下增加硬断言：
  `need = 4*SPRAY_SOCKS(2048) + SEED_SLABS*36(576) + 86 + 128 = 2838`；若
  `rlim_cur != RLIM_INFINITY && rlim_cur < 3000` → 打印 fatal 并 return 1（不 fork）。
  设备预检另要求 `ulimit -n ≥ 4096`。

---

## 4. QEMU 回归计划（v14；实施后、上真机前）

1. 构建/记录 sha256：
   - R6：`ghostlock-dev-unix-null`（设备）、`ghostlock-scap-null`、
     `ghostlock-scap-null-d200`（QEMU）。
   - 编译矩阵回归（不加 R6 宏，确认 K1/头断言不破）：`ghostlock`、`ghostlock-memfd`、
     `ghostlock-dev-unix-nosym`、`ghostlock-scap-null-neg`、`ghostlock-scap-null-hkipneg`、
     `ghostlock-unixprobeq`、`ghostlock-captureq`、`ghostlock-unixcapture`、
     `ghostlock-scap`、`ksnitch`、`mm_reclaim_probe`、`order3_probe`（不 include ksnitch）。
   - `scripts/verify-offsets.py` 110/110。
2. 新版本 **v14**：`build/initramfs-v14.cpio.gz` / `-d200.cpio.gz`（保留 v12 与外部
   v13 不动；v13 标注为未提交原型、不作证据）；核对内嵌 exploit sha 与构建产物 MATCH；
   `work/tmp/run-v14-qemu.sh`（不覆盖 run-v12/v13）。
3. `run-v14-qemu.sh` 要求：
   - 顺序运行，每次独立超时 ≥1800s（record elapsed；区分 host hang/guest timeout）；
   - 早停：`Kernel panic|BUG: |Unable to handle|MARK_UID0 uid=0|B_PROOF_MARKER stage=0|
     hkip-before-fail|DRAIN-CAPTURE-FAIL|ABORT-NO-ORDER3|ABORT-NO-DISCARD|
     ABORT-CAPTURE-PREP|ABORT-TIGHT-SPRAY|FATAL: `；
   - 统计/日志解析：outcome、elapsed、marker、hit_copy、target half bit15、
     align OK、burst OK、leaker early pin、capture-prep shape/zone/wmem/prewarm/
     prime N/free_pool、guard slabs+total_objects、spray armed、tight spray sent、
     `peeks`/`hit socket`、second burst skipped、`burst_sends=0`、QEMU buddy diag；
   - 运行 r1+d200；**若两次目标均 bit15=0，则再补跑至出现 bit15=1（最多共4次）**。
4. 通过条件（所有已跑 run 均须满足；另外至少一次 bit15=1 通过）：
   - outcome=SUCCESS；`B_PROOF_MARKER stage=1 uid=0 euid=0`；`HKIP-PID0-VERIFY ... PASS`；
     `write2/3 rc=0/0`；无 panic/BUG/Unable to handle；
   - A、B 均 `MM_LEAKED`；`align: OK`；`burst ... OK`；
   - `leaker early pin: 1 of 1 thread(s)`；
   - `capture-prep` 行齐全：zone=DMA、prewarm ok（实测 free_skb ≥ need）、
     prime N（512≤N≤2048）、free_pool_ok=1；
   - `fixed window: released=70 ... drain pushes=16`；
   - guard `mm slabs A -> A-1 ok=1` 且 `total_objects` 降 ≥36；
   - `spray armed=1`；`tight spray: af_unix=2048`；`second burst: skipped`；
   - **capture 延迟硬门：`peeks <= 64` 且 `hit socket <= 4`**（基线 392..1298/27..92）；
   - 若任一不满足 → 停止分析，不上真机。

## 5. 真机 r6 计划（QEMU ACCEPT 后）

- 新建 `handoff/RUNBOOK-R6.md`（不覆盖 RUNBOOK-R5 及 r2–r5 日志）；二进制新 sha；
  日志 `/data/local/tmp/gl-full-r6.log`、`work/logs/dev-v8-full-r6.*`。
- 预检门槛（不符则停止、不启动 gl）：
  * USB adb 在线（serial `HJS5T18A24021273`）、boot_id 记录、无 marker/proof/gl 残留；
    r2–r5 日志保留；`/data/local/tmp/gl` 旧 sha 记录。
  * `ulimit -n`（soft/hard）≥4096。
  * `/proc/sys/net/core/wmem_max` 可读且 `2*min(8MiB,wmem_max) >= 204800`。
  * `/proc/zoneinfo` 可读：唯一 populated zone 名为 DMA，`managed*4` 与 `MemTotal`
    误差≤4096 kB；记录 DMA 的 managed/free/low 与各 CPU pageset count 原始行。
  * `/proc/meminfo`：记录 MemTotal/MemFree/MemAvailable/CmaTotal/CmaFree；要求
    `MemAvailable ≥ 1024MiB`（shape 256 需 ≥512MiB，留余量；实际 ~2.2GiB）。
  * `/proc/slabinfo` 含 `skbuff_head_cache`（320/25/2 或至少 objperslab≥24）与
    `dma-kmalloc-512`（512/32/4）并记录原始行。
  * `setsid`/`tail` 存在；`/data/local/tmp` 可写。
- 启动/捕获/READY 握手/运行期只看主机日志/不轮询设备/仅 USB/panic 即停 同 R5。
- 成功判据：`HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
  `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/ADB 断连；并出现：
  * `align: OK` 与 `burst ... OK`；A/B `MM_LEAKED`；
  * `leaker early pin: 1 of 1 thread(s)`；
  * `capture-prep`（zone=DMA/free/low/pcp/CmaFree；prewarm ok 实测 free_skb；
    prime N≥512；free_pool_ok=1）；
  * `fixed window: released=70 ... drain pushes=16`；
  * guard `ok=1` 且 `total_objects` 降 ≥36；
  * `spray armed=1`；`tight spray: af_unix=2048`；`second burst: skipped`；
  * 记录 `[capture] unix scan: peeks=... hit socket=...`（walk 成功后）与 QEMU 对比；
  * 若 `tight spray: af_unix<2048` 则不进入成功判定（程序自己会 ABORT-TIGHT-SPRAY）。
- 失败判读：`ABORT-CAPTURE-PREP`(exit5)、`ABORT-TIGHT-SPRAY`(exit6)（capture EOF）
  记录具体行并停止；pause 型需人工停 capture；`ABORT-NO-DISCARD`/`ABORT-NO-ORDER3`/
  `DRAIN-CAPTURE-FAIL`/panic 同 R5 纪律。
- 成功即停：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；停 host capture；
  记录证据并更新 `notes/EVIDENCE.md`/`notes/CURRENT-STATE.md`/`handoff/`。
- 每次改动/节点及时 git commit（已建立 R5 基线 `5fb5dc6`）。

## 6. 请审查员重点检查（rev3）

1. 48832B 报文布局/分配语义：`data_len=32768`、frag order-3、双副本偏移 16064、
   head/frag 任一拿到 S 时 fake page 字段/PRV 清零是否都对齐；`capture_unix_drain`
   与 `gl_build_page`/XATTR_PAYLOAD/静态断言改动是否完整；`SPRAY_BURST_MAX=2048`
   与 socket 容量（QEMU 10/socket、设备）是否成立。
2. 捕获证明：未合并/合并 order-4（含 bit15=1）/高阶合并/初始碎片/fallback pageblock/
   free_area[2] backlog 下，tight 2048 + priming 2048 的界是否站得住；有无反例；
   `priming` 用 48832 流排空 order-3 的推导（含 head 与 frag 交错）是否正确。
3. 预算公式：shape256 + reserve(low+CmaFree+PCP+32MiB+tight_reserve) + 50KiB/报文；
   设备实测 CMA 1GiB reserve/CmaFree 0、low 42.7MiB、MemAvailable 2.2GiB；是否安全、
   是否可能误 abort/仍不足；QEMU 是否覆盖 shape/预算代码路径，还缺什么验证。
4. 预暖两阶段/ slabinfo 校验（skbuff 25、dma-kmalloc-512 32、free_skb 下界）与
   max-gap-23 证明；priming 消耗后余量；后台干扰。
5. K2 顺序/计数/fail-closed/occ/RCU settle/RLIMIT/exit code/日志位置（priming 后到
   close(A) 无 printf /proc）与 r5 SLUB 等价性。
6. K1 必需性与 ksnitch 注释/回归；gating 宏与 Makefile 三目标；v14 命名与 v13 处理；
   QEMU 脚本/真机 RUNBOOK 阈值/判据/文档/commit 纪律。
