# R6 rev5.4 实施 diff 摘要（2026-12-18）

基线计划：`work/diag/DEVICE-FIX-PLAN-R6.md`（rev5.4，commit `280ddf6`，两名独立审查员
ACCEPT）。实施 commit：`e96a6dd` + 后续 cgroup/test-hook/docs 修正。

## 代码改动

1. `exploit/include/glstage.h`, `exploit/src/glstage.c`
   - 新增 `gl_build_page_compact()`: 单 4KB 模板，T 在 S+0（state0x18=0, usage0x28=0x100,
     vip_prio0x6c=0, cpu0x11c=0, on_rq0x13c=0, prio0x140=140, normal_prio0x148=90,
     sched_class0x150=PRV=S+0x700），11 对 lock/waiter 在 S+0x160+i*0x80（lock: +0
     wait_lock=0,+8 rb_root=0,+0x10 rb_leftmost=W0,+0x18 owner=(i==10?S:0)；W0=lock+0x20
     0x60B，+0x38 lock=lock，其余0），0x700..0x9ff 全0；payload offset 0 与
     `3776+i*4096`（i=0..7）各复制 0xA00 模板（**不**按通用4096倍数复制，避免
     offset4096 落在 S+320 破坏 page0）。
   - R6 编译下排除旧 `gl_build_page()` 符号（`#ifndef GL_R6_CAPTURE_PREP`）。

2. `exploit/tools/ksnitch.c`
   - `model_ok` 发布结果前调用 `drop_pile()` join 1024 个 waiter 线程（K1），leader
     仍驻留持有 mm；防止后续 A kill 在固定窗口内一次性倾倒1024个order-2栈。

3. `exploit/tools/ghostlock.c`（全部新代码以 `#ifdef GL_R6_CAPTURE_PREP` 门控）
   - 缓存 fd `/proc/slabinfo`（`r6_slab_read`, 64KiB 缓冲；解析 mm_struct /
     skbuff_head_cache / dma-kmalloc-4k / dma-kmalloc-8k；`F4k=(8*ns-nobj)/7`）与
     `/proc/zoneinfo`（`r6_zone_read`, 唯一 populated zone DMA、watermark/hh/cma/
     protection、每 CPU pageset count/high/batch；protection 元组解析在 `)`/NUL 停止）。
   - `r6_early_init`: 在 ksnitch fork/目标 slab 分配前记录 hh0/A/floor，要求 batch>8、
     CPU2 high 存在、A≥A_FLOOR；预触静态 `r6_peek_buf`/`r6_drain_payload` 等；prime
     cached slabinfo。
   - 父进程监控：A/B ksnitch wait 循环每 50ms 读缓存 zoneinfo 校验 A≥floor & hh==hh0；
     失败清理子进程后 exit(5)。
   - 固定窗口（R6 分支整体替换旧 fixed window/seed release/blanket/tight spray/second
     burst；`burst_sends=0`；旧 release/spray 全部在 `#else` 不编译）：
     step0 pin CPU2 + sched_getcpu、RLIMIT_MEMLOCK≥64KiB、mlock cap(36544)+drain(3776)、
     VmLck≥36864B、r6_cap ≤1KiB warm send/recv；
     step1 O_PATH+memfd 交替 guard（A + 70 refs pre0..34/post0..34 +16 ballast s13..28，
     每次 fstat st_dev/st_ino 相等，否则 abort）；step2 A memfd + kill A + waitpid +
     2×drop_active_mm；step3 kill 86 tasks、occ stop/join、usleep1s；step3b CPU2
     mm_struct cpu_partial reset（s0..12,29..31 逐个 kill+读 slabinfo active_objs，
     检测 drop≥8 且 (num_slabs,num_objs) 不变，≤16 次，否则 abort）；
     step4a K3 precheck（F4k==0、wmem_max 可读、memcg root、CPU2 batch>8/high、slab
     几何）；step4b dma4k leading pad（round_up(max(256,initial+64),8)，容量
     `(pad+120)*4608<sndbuf`）+8组(8 dummy+seed+7 dummy)（每组校验 F4k==0）+ 一次性
     skbuff 预暖（target/N/keep/discard 精确公式，1:7 keep:discard 路由，MSG_DONTWAIT
     逐条 recv，`freed==discard_count`，skbuff free≥target，A0≥A0_req，
     skbuff free≥max(0,F_after-2C_des+2048)+8192）；
     step4c/d/e anon 2*C_des scratch touch 全部页+madvise 奇数页 DONTNEED+post A 校验；
     step5 动态 D=clamp(ceil((maxmsgs+4096)/per_cap),16,128)，per_cap=floor((sndbuf-1)/
     5120)-8，rawD>128 abort；step6 Phase1 批量32 drain（3776B 单条 send 必须==3776、
     轮转 D socket、F4k>0 停、A≥floor+512、hh==hh0、skbuff free≥512、sent≤M_bound）；
     step7 K2-f1 close 70 ref memfds（不 printf/malloc）；step8 Phase2a 单条确认
     （(0,0)继续/(1,8)conf_pages+=8并继续/(1,1)确认；skbuff Δ=0；A记账与实时
     A≥floor+256；≤4096轮；非预期Δ ABORT-DRAIN-AMBIG）；step9 K2-f2 close 16 ballast
     memfds；step10 final confirmation；step11 recv R=8 seed（slab 计数不变、skbuff
     free≥64、dma4k free≥2、F4k>0）；step12 最终 baseline（pcp0≤pageset.high-2、
     hh==hh0、A≥floor+256、skbuff free≥64、dma4k free≥2、F4k>0）；
     step13/14 无 syscall 间隔 close(A memfd)→send(cap,36544)（返回必须==36544）；
     step15 post-send 精确 verify（mm slabs-1/objs-36/active降、skbuff Δ0、dma4k Δ0、
     pcp1==pcp0+1、hh不变、F4k>0）→ 失败 ABORT-CAPTURE-VERIFY exit6 不 walk；成功
     `g_reclaim_ok=1` 并打印 r6-prep/prewarm/drain/params/post。
   - `capture_r6_stream_peek`: 独立 `r6_peek_buf`，setsockopt SO_PEEK_OFF=0，单次
     recv(36544,MSG_PEEK|MSG_DONTWAIT)，扫描 buf+3776+0x150 的 sched_class，
     canonical/≠sent/2MB aligned 才设 g_cap_slide；失败 valid=0 走 SLIDE-CHAIN park。
   - `gl_park_safe` scrub R6 用 base+0x700。
   - R6 编译门：新常量/静态断言、旧 SPRAY 断言与旧 capture 函数/gl_build_page 排除；
     device build 不含 QEMU test hooks（`#ifndef GL_DEVICE_BUILD`）。
   - QEMU-only 测试 hooks（env `GL_R6_TEST`，仅 QEMU 目标）：
     STEP3B（s=0 memfd 钉住验证 retry）、PCPHIGH（prebaseline pause 20s 供 GDB）、
     H/ISO/FALLBACK（preclose pause 20s 供 GDB）、STEAL_DMA、STEAL_SKB、
     ORDER3（确认前注入一个 order-3 空闲块，验证 (1,8) 识别）、AMBIG（确认中额外
     注入 9 条 drain 消息，验证 Δ 歧义 ABORT-DRAIN-AMBIG）。

4. `exploit/Makefile`
   - `ghostlock-dev-unix-null` / `ghostlock-scap-null` / `ghostlock-scap-null-d200`
     加 `-DGL_R6_CAPTURE_PREP=1`；其余历史目标保持编译（ghostlock-unixprobeq 已验证）。

5. `scripts/qemu-init.c`, `scripts/run-v14-qemu.sh`, `scripts/run-v14-forced.sh`,
   `scripts/r6-forced-gdb.py`, `scripts/check-v14-log.py`, `scripts/r6-device-precheck.py`
   - qemu-init: glmatch=1（rlimit 8192/1MiB、wmem/rmem_max=8388608、
     min_free_kbytes=9078、extra_free_kbytes=27852、迭代 watermark_scale_factor 至
     low∈10668±128）、glshape=1（OOM-1000 helper 消耗至 free_p≈117k 后 pause，parent
     pipe ready + 存活监控）、glstress=1（fork/exit+anon churn 噪声 helper）、
     gltest=<mode> 透传 env。
   - run-v14-qemu.sh: v14 基本回归 runner，早停关键字含 ABORT/panic/glshape/glstress，
     QEMU_DEBUG=1 时开 gdbstub :1247，GL_EXTRA_CMDLINE 追加内核参数。
   - run-v14-forced.sh + r6-forced-gdb.py: 强制测试编排；GDB 可改 pageblock 位图
     （H=HIGHATOMIC/ISO=ISOLATE）、CPU2 pageset.count（PCPHIGH）、打印 free_area
     U/M/R/H/C/I 空位与 G1、并支持 FRAGFALLBACK 强制 order-3 alloc 返回 NULL。
   - verify-offsets.py: 增补 compact template 字段，121/121 通过。

## 已知注意事项

- 设备当前（非 fresh-boot）free_p=99695 页、A0_req=82016 页；exploit 的 setup
  (burn/align/ballast/seeds) + prewarm 还会消耗 buddy 页，因此真机 run 前必须
  fresh-boot/空闲并预检真实可用 free_p 余量；不足会安全 abort，不硬跑。
- 计划 §10 残余风险决策门（设备 proactive/HARMONY 路径 QEMU 不可复现）必须显式签署
  或先重建 AQ QEMU 后再上真机。

## 增补：真机 memhold 塑形（rev3，两名独立审查员 ACCEPT）

- 文档：`work/diag/DEVICE-FIX-PLAN-R6-ADDENDUM-MEMHOLD.md` rev3（commit `bd8fecb`）；
  源码/二进制：`work/tmp/memhold.c` / `work/tmp/memhold`（sha256
  `e2a28d82151008e27b7b1fe785bd7d0909d267a27893e79c870a4a065eefa6ec`）。
- 真机 fresh boot 清后台后 free_p 会漂移到 ~320-358k（过高导致 prewarm 队列容量 abort，
  过低导致 A0 abort）；RUNBOOK §0.1-0.5/§2.5 以 quiescence 门 [320000,390000] +
  memhold target=160000（唯一 populated DMA 解析、target/held cap/FAIL 行）把
  free_p 塑到 ~158-160k，预检脚本硬门校验 streamtest sndbuf、memhold sha/pid alive/
  oom_score_adj=-1000/VmRSS>=4*held-4096/held/target/free/cma/hh、slabinfo 几何估算
  A0_est/skbuff_est，并在启动 gl 前最后一次只读复核。
- 设备实测预检 PASS：`MEMHOLD pid=8269 free=159941 target=160000 held=177393 zone=DMA`，
  oom_adj=-1000，VmRSS710112kB；`work/tmp/r6-precheck-device-now.out`。
- 残余：设备 zram swap（SwapTotal2867196k/SwapFree~2.05G）、/proc/swaps EACCES；
  memhold 无 root 父监控；LMK 由继承 oom_score_adj=-1000 保护；均记入残余签署。
