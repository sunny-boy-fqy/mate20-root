# 真机 v8 R4 方案（rev3，按两名审查员 REQUIRED CHANGES 修订；待复核）

日期：2026-12-17
前置：r4 真机 clean failure（`ABORT-NO-DISCARD`，guard=0；证据
`notes/EVIDENCE.md` §九·三十四 §7、`work/logs/dev-v8-full-r4.log`）。分两阶段：
阶段一只跑无害设备探针；阶段二（最终 diff + 参数锁定）需再次审查后才上真机。

> rev2 变更：
> 1) 探针修复：`meminfo_kb()` 解析 `MemFree:` 冒号 bug；shaping 内存安全上限
>    （mb 1..256、要求 `MemFree/2` 与 `MemAvailable/2` 覆盖、失败即跳过、reshape≤3 次）；
>    `sched_setaffinity` 失败即退出；`alarm(165)` + 子进程 `PDEATHSIG`，设备侧
>    `timeout 180` 运行并检查残留；模拟 burst 改为 **73 次连续 fork**（pre35+A+post36+B）
>    并给出 PASS/FAIL 判定与 `dtotal-forked` 下限；reap 后对比 baseline；报告 end 状态。
> 2) Stage-2：B 也放在同一连续 align burst 内（post[35] 之后、defer go），用 **pipe 阻塞门**
>    替代自旋等待（避免 A 的 ~159s ksnitch 期间 B 在 CPU 上自旋）；B 的 go 在 A leak +
>    网格检查 + pin A 之后释放；B leak 后也做 order-3 网格检查。
> 3) Stage-2：align 增加**第二连续 batch 验证**；pre/A/post/B 连续 73 次 fork 后立刻用
>    slabinfo 校验本次 burst 新增 slab 必须全部 order-3（`d_o0==0`），否则
>    `ABORT-NO-ORDER3` fail-closed（不等数分钟 ksnitch）。
> 4) Stage-2：align dummy 保持存活（纳入数组/PDEATHSIG，不在 pre/A/post 前 kill）；明确
>    新顺序下失败清理（不再 goto `fail_before_leak`）；A leak 后先 pin A 再放 B；几何证明
>    措辞修正 + 残余交错/污染由 guard fail-closed 记录。
> 5) rev3：探针与 Stage-2 判据统一为“累计观察到 ≥2 个新鲜 order-3 slab、期间无 order-0，
>    再做一批验证 batch（d_o0==0）”；探针 adaptive 每批前检查 MemFree/MemAvailable 并按
>    MemFree 限制 dummy 总数，raw/unix batch 参数限制 1..512，slabinfo 读失败即停；
>    Stage-2 的 gate pipe 在 align/pre 之前**预创建**（burst 内不做 pipe()），A/B 阻塞读取
>    前先把 affinity 放宽到全 CPU，非 gate 子进程定向关闭已知 gate fd（不做 3..1023 全扫）；
>    align 阶段同样检查 MemFree/MemAvailable/fork 失败；明确 A/B pid 跟踪与清理、S_align
>    被 pre 孩子填充后 kill 会产生一次额外 freeze push（16 push 有余量，QEMU 验证）；
>    探针 sim-73 只证明 slab 阶数、不证明目标可清空（由 QEMU/设备 guard 证明）。

## 0. r4 结论（回顾）

- Fix A/B/C/D 已在真机生效：`spray armed=1`、`tight spray: af_unix=4096`、
  `fixed window: released=70 ... drain pushes=16`、close 前 guard 采样。
- B（11/11）与 A（18/18，`mm mod 32768=0`，slot 0）ksnitch 皆成功；但
  `guard: mm slabs 361 -> 361 ok=0`、`total_objects 2884 -> 2884`、`objects 2709 -> 2709`；
  blanket release 后 `after spray: total=2384 slabs=236`（Δ=-500 objs/-125 slabs；
  36x+4(125-x)=500 ⇒ x=0：全为 order-0，无 order-3 被丢弃）。
- 判读：目标 order-3 slab 在 close 时未被清空/丢弃（若已 frozen-empty 在 CPU2 链，seeds 的
  132+ 次 push 必会 drain 并丢弃它）。最可能：pre/A/post 分配复用了含外部存活对象的 partial
  slab（B ksnitch ~71s 期间 CPU2 后台 mm_struct 分配/释放污染 c->page/partial 链），且运行中
  新 slab 大量回退 order-0（45 order-3 + 316 order-0；seeds 的 132 个新 slab 全 order-0）。
- 需要同时保证：(i) 目标 slab 是**新鲜 order-3**（36 objects 全为本次窗口对象）；
  (ii) close 前目标被 drain 到 node partial 且 unfrozen；(iii) A/B 的 mm 都在 order-3 网格上。

## 1. 阶段一（无害设备探针，先跑）

`exploit/tools/order3_probe.c`（rev4，sha256 `6a9482e5e022d14c312c73cd2ec558dbf106319df3ee3cdb88c97bd6883c9545`；Makefile 目标 `build/order3_probe`）：
- 只读 `/proc/slabinfo`、`/proc/meminfo`；uID2000；pin CPU2（失败即退出）；`alarm(165)`；
  fork 子进程全部 `PR_SET_PDEATHSIG=SIGKILL` 并在每段后 kill+waitpid；无文件写。
- 修复/安全：
  * `meminfo_kb()` 正确跳过 `:`（`MemFree:   xxx kB`）。
  * `touch_munmap(mb)`：`mb` 必须 1..256；要求 `mb*1024 <= MemFree/2` 且
    `mb <= MemAvailable/2048`（即 MemAvailable ≥ 2×mb）；否则拒绝并打印原因；
    mmap/失败返回 -1，调用方跳过该轮；adaptive 最多 3 次 reshape。
  * 设备侧执行：
    ```bash
    adb -s HJS5T18A24021273 push exploit/build/order3_probe /data/local/tmp/order3_probe
    adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/order3_probe; sha256sum /data/local/tmp/order3_probe; command -v timeout'
    # 若无 timeout（toybox 无该 applet），改用 host timeout + 运行后 ps/kill 残留检查：
    adb -s HJS5T18A24021273 shell 'timeout 180 /data/local/tmp/order3_probe raw'
    adb -s HJS5T18A24021273 shell 'timeout 180 /data/local/tmp/order3_probe full'
    adb -s HJS5T18A24021273 shell 'ps -A | grep order3_probe | grep -v grep || echo NO_RESIDUE'
    ```
    运行前后记录 boot_id/MemFree/slabinfo。
- 测试输出（`o3=(num_objs-4*num_slabs)/32`，`o0=num_slabs-o3`，`free_node=total-active`）：
  1. `raw`：fork 40 → dslabs/dtotal/d_o3/d_o0/dtotal-forked。
  2. `shape MB` / full 的 64/128MB：MemFree 前后 + 再 fork 40 的阶分布。
  3. `unix`：AF_UNIX 48832B 报文 send/recv 循环（打印协商 sndbuf/rcvbuf、轮数/发送数）；
     再 fork 40。
  4. `align MB`：初始 shape 后 32 dummy/批（≤960，且每批前要求 MemFree≥100MB、
     MemAvailable≥512MB，dummy 存活数受 `(MemFree-100MB)/256kB` 限制；fork/读失败即停）；
     每批打印 delta、累计 `acc_o3/acc_o0` 与 MemFree；判据与 Stage-2 一致：**累计
     ≥2 个新鲜 order-3 slab 且无 order-0**（batch 内 `ds>0` 时要求 `d_o3==ds, d_o0==0`；
     `ds==0` 的排空 batch 允许），出现 order-0/累计回退则 reshape（≤3 次）并重置累计；
     达标后再跑一批 32 验证 batch 要求 `d_o0==0`（`aligned_ok`）；**随后模拟完整 73 次
     连续 fork burst**（pre35+A+post36+B），`sim-73 verdict` 要求 aligned_ok 且
     `dslabs>0 && d_o3==dslabs && d_o0==0`；reap 后与 baseline 对比。注：sim-73 只证明
     新 slab 阶数，不证明目标 slab 可被清空/丢弃（后者由 exploit 的 QEMU/设备 guard 证明）。
     `raw`/`unix`/`shape` 的 batch 参数均校验 1..512。
- 探针会改变 mm_struct cache 组成：结束时记录 boot_id/MemFree/slabinfo；r5 前依赖 Stage-2
  的 align 归一化（不假设探针“无影响”）。

## 2. 阶段二（探针结果确认参数后实施最终 diff，再审查+QEMU）

只改 `exploit/tools/ghostlock.c`（不改变 36/896/32KB 几何、`GL_WAITER_OFF=0x58`、walk/cred 链）。

### 2.1 顺序（fixed geometry）

1. `cache_info`/几何检查；fork burn 720（现有，可保持 unpinned）；父进程 pin CPU2，
   `g_pin_child_cpu=2`（必须在 shaping/align 前）。
2. **shaping + align（新增 `order3_align_before_pre()`）**：
   - 设备 build：先 buddy shaping（实际方式/大小由探针锁定；候选：touch+munmap N MB，
     带 MemFree 安全阈值；或 AF_UNIX 48832B send/recv 循环）；QEMU build 禁用内存 shaping。
   - 在 CPU2 上 fork dummy 子进程批次（32/批，static 数组保存、pin CPU2、PDEATHSIG、
     **保持存活到运行结束，不在 pre/A/post 前 kill**；上限由探针定，例如 ≤1024）。
   - 每批前检查内存与进程预算：MemFree ≥ 100MB、MemAvailable ≥ 512MB，dummy 存活数
     < `(MemFree-100MB)/256kB`、总数 ≤ 上限（探针锁定，≤960）；fork 失败/内存不足 →
     `ABORT-NO-ORDER3` fail-closed。
   - 每批后读 mm_struct slab 计数：设备用缓存 fd `mm_slabinfo_read()`（无 open/malloc），
     QEMU 用 `slab_sysfs("slabs")`/`slab_sysfs("total_objects")` 计算 o3/o0。
     判据（与探针一致）：
       * 读数失败或 `o3/o0<0` 或 delta 为负 → `ABORT-NO-ORDER3` fail-closed；
       * 累计达到 `acc_o3 >= 2 && acc_o0 == 0`（期间 batch 内 `ds>0` 时要求
         `d_o3==ds, d_o0==0`，`ds==0` 的排空 batch 允许）→ 再跑一批 32 的验证 batch，
         要求 `d_o0==0` → align 成功；
       * 出现 `d_o0>0` → 重置累计、重新 shaping 后继续（≤3 次）；dummy 总数或因内存/fork
         失败中止 → `ABORT-NO-ORDER3` fail-closed；
     align 成功后**不再**做任何可能分配/释放 mm_struct 的操作。
3. **连续 fork burst（无 sleep/读文件）**：`pre[0..34]` → A（ksnitch 子进程，defer go，
   **pipe 阻塞门**）→ `post[0..35]`（现有早 fork）→ **B**（live child，
   `start_ksnitch_child(sh2,..., live_child=1, defer_go=1)`，同样 pipe 阻塞门；
   位于 post[35] 之后，保证不在目标 slab 内）。
   - **gate pipe 必须在 align/pre burst 之前预创建**（避免 burst 内 pipe() 引入文件分配/
     抢占）：在 pin CPU2 之后、align 之前 `pipe(gate_a)`、`pipe(gate_b)`，fd 存入全局
     `g_gate_fd[0..3]`（read/write），使 fork_sleeper 子进程能定向关闭它们。
     `start_ksnitch_child(..., defer_go, int gate_rd)` 不再建 pipe：child 若 `gate_rd>=0`：
     先 `sched_setaffinity` 放宽到全部 CPU（减少与 CPU2 父进程 fork 的竞争），再
     `child_close_inherited_fds_except(gate_rd)`（关闭除 gate_rd 外 3..1023 的继承 fd），
     循环 `read(gate_rd, &c, 1)`（EINTR 重试）；读到 1 字节后 close(gate_rd) 进入 ksnitch；
     读到 EOF/其他 `_exit(2)`。parent 在 A/B fork 返回后立刻 close 对应 read end；释放 go：
     `write(gate_wr,"x",1); close(gate_wr)`，并把全局槽置 -1。非 gate 子进程
     （pre/post/align/burn/ballast/seeds 等 fork_sleeper 子进程）在 child 开头遍历
     `g_gate_fd[]` 定向关闭已知 gate fd（不做 3..1023 全扫），避免继承 gate 端。
     非 defer 调用点行为不变（defer_go=0, gate_rd=-1）。
4. **burst 后 slabinfo 校验**：读 mm_struct 计数并与 burst 前基线比较；要求
   `dslabs>0 && d_o3==dslabs && d_o0==0`，否则打印 `[groom] ABORT-NO-ORDER3` 并
   fail-closed（此时尚未开始 ksnitch，省时且不进入 release/walk）。
   记录 `[groom] burst: slabs A->B o3=.. o0=..` 供判定表。
5. 释放 **A 的 go**（pipe），按现有 wait 循环等 A leak；A leak 后：
   - order-3 网格检查：`off=mm & 0x7fff; slot=off/896`；`off%896!=0 || slot>=36` →
     打印原因并 fail-closed（注：32KB 对齐的 order-0 slot 0..3 仅凭地址不可区分，由 Fix C
     `total_objects` 降幅 ≥36 兜底，fail-closed）；
   - `pin_threads(A, CPU2)`（原 "leaker early pin"，移到此处，先于 B ksnitch，避免 A 的
     1025 线程在 B 计时期间跨 CPU 运行/产生新 borrow）。
6. 释放 **B 的 go**（pipe），等 B leak；B leak 后做同样的 order-3 网格检查。
7. 保持现有 hold 20s（可在 B leak 后）→ ballast 1152 → seeds 576 → Fix D release
   （kill A + 2×drop_active_mm → kill pre/post → 16 次 ballast push）→ Fix C close 前
   slabinfo 采样（要求 slabs 降 + total_objects 降 ≥36）→ close(memfd) → tight spray →
   guard → walk/cred 链。
- align dummy 子进程：全程存活（不 kill，不额外制造 partial/freeze push）；保存在独立数组
  `g_align`/`g_align_n`；如失败退出，父进程 exit 触发其 PDEATHSIG 清理（并尽量显式 kill/reap）。
- 几何证明措辞修正：`pre_count=35` + 新鲜 order-3 保证目标 slab 成员仅来自窗口，前提是
  从 pre[0] 起没有含外部存活对象的 partial slab 被取用；align 排空 CPU2 partial 链与 node
  partial，期间若后台在 72 次 fork 的毫秒级窗口内插入（或 p=0 早 drain 情况），由 Fix C
  guard fail-closed 捕获并记录残余风险。B 位于 post[35] 之后，不属 A slab。

### 2.2 失败/清理路径

- 新顺序中 A/B/pre/post/align 已创建后，任何失败不得跳回 `fail_before_leak`（该标签只
  处理 burn/held/boundary/sockets）。实现专门清理（明确 pid/fd 跟踪）：
  * A 的 pid 在 `leak = held[held_count++]` 之前位于 `held[held_count]`；burst 校验失败或
    A ksnitch 失败时都要显式 `kill(SIGKILL)+waitpid` 该 pid（若已赋值给 leak 则用 leak.pid），
    并清空该槽；
  * B 用函数级 `struct proc_ref b_proc` 跟踪：失败时 kill+waitpid b_proc.pid，若未放 go 也
    同样 kill（不依赖 pipe EOF，因为 post 等子进程可能继承写端）；
  * kill+waitpid 已 fork 的 pre/post 项（`r->pid>0`）；close 两个 gate 的读/写端（parent 持有
    的 fd）并把 `g_gate_fd[]` 置 -1；close `shared`/`sh2` 的 shm 与 `g_gl_sh2=NULL`；
    close mem_fd；free payload；close_all_sockets()；
  * align/burn/ballast/paused 子进程由 PDEATHSIG 随父进程退出清理（失败路径不 park，统一返回
    1/exit）；
  * 打印明确 `[groom] ABORT-...` 原因并返回 1，不进 release/walk。
- 额外说明：若 align 结束时的当前 slab（S_align）被 pre[0..f-1] 填满，kill 它们会令 S_align
  产生一次额外 full→partial freeze push；这不影响目标 slab 的 13 prefill + 16 drain 算术
  （目标插入后仍 ≥16 次有效 push、阈值 13 有 ≥2 次余量），由 QEMU 回归验证。

### 2.3 进程/内存预算

- burn 720 + align≤cap（探针定，≤960）+ ballast 1152 + seeds 576 + pre/post/A/B ≈
  2.6k~3.6k tasks（另 A/B 各 ~1025 线程 ksnitch 阶段）；需在探针后锁定 align 上限，
  设备先记录 `cat /proc/sys/kernel/pid_max` 与 RLIMIT_NPROC/NOFILE，并在 QEMU 2GB 回归确认
  任务/内存预算正常；`MAX_HELD_PROCESSES` 不涉及 align（独立数组），失败路径仍受控。

## 3. 验证与审查流程

1. 复核本 rev3 方案与 rev4 探针 → ACCEPT 后跑设备探针（`raw` + `full`，device-side timeout +
   残留检查）。
2. 根据探针结果锁定 shaping 参数、align 批大小/上限、第二批验证等，提交最终 Stage-2
   diff 给两名审查员复核；构建 `ghostlock-dev-unix-null`、`ghostlock-scap-null`、
   `ghostlock-scap-null-d200` + 编译矩阵（`ghostlock`、`ghostlock-memfd`）；
   `scripts/verify-offsets.py`；重建 v12 initramfs 并校验内嵌 sha；QEMU v12 回归顺序跑
   r1 + d200（新日志名，不覆盖 v10/v11）。
3. QEMU 通过后写 `handoff/RUNBOOK-R5.md`（新 sha、新日志名 `gl-full-r5.log` /
   `dev-v8-full-r5.*`、判定表含 `ABORT-NO-ORDER3`、`tight spray af_unix=N`、`fixed window`、
   `guard ok=1` 且 total_objects 降 ≥36），按线上协议跑真机 r5。
4. 成功判据不变：`HKIP-PID0-VERIFY ... PASS` + `write2/3 rc=0/0` +
   `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/断连。

### 2.4 最终 diff 需明确的补充（rev4）

- **gate 释放错误处理**：`write(gate_wr, "x", 1)` 必须返回 1（EINTR 重试）；返回 <=0 时
  关闭 gate、显式 kill/reap 对应 child 并按失败清理（`ABORT-...`），不得进入
  `GL_KS_WAIT_MS`（1h）等待循环。
- `pipe()` 预创建失败（`gate_a`/`gate_b` 任一失败）→ 在 align 之前 fail-closed 退出；
  `g_gate_fd[0..3]` 初始为 -1；fork_sleeper 子进程只关闭 `fd >= 3` 的有效 gate fd。
- align 累计判据（`acc_o3>=2 && acc_o0==0` + validation batch `d_o0==0`）与探针逐条一致；
  validation batch 的 32 个 dummy 计入 align 上限与 `(MemFree-100MB)/256kB` 检查；
  `fork_batch` 部分失败（made != want）→ fail-closed。
- **burst 前只做无 mm_struct 分配的准备**：`shared`/`sh2` mmap、pre/post/seeds 数组
  calloc、payload malloc（不 build）、gate pipe 预创建放在 align 之前；73 次 burst 内只允许
  parent `fork()`，随后紧接缓存 fd 的 slabinfo 读取（无 open/malloc）。
  `gl_build_page()` 依赖 A leak 的 `target_page`，仍在 A leak + 网格检查之后执行；
  `setup_sockets()`（约 2048 fds）保持在 seeds 之后、release 之前（避免被 pre/post/A/B 继承
  大 fdtable）；此时目标 slab 已满，安全。
- 设备/运行前记录 `cat /proc/sys/kernel/pid_max` 与 RLIMIT_NPROC/NOFILE；
  QEMU 2GB 回归确认 align dummy 上限与任务数预算。

## 4. 请审查员复核的问题

1. rev4 探针（meminfo 修复、按 room 的内存/总数上限、validation/sim 完整 fork 校验、alarm+PDEATHSIG+设备侧 timeout、
   73-burst 模拟与判定、reap 后对比）是否已安全且足以锁定 Stage-2 参数？
2. Stage-2 的 pipe 阻塞门（child 关闭继承 fd 时保留 gate read fd）实现是否安全、
   defer/non-defer 调用点是否无副作用？B 置于 post[35] 之后、A leak+pin 后再放 B 是否保持
   原 live-child 语义（硬化、cred 目标、PDEATHSIG）？
3. burst 后 slabinfo 校验（d_slabs>0 & d_o3==d_slabs & d_o0==0）与 align 第二连续 batch
   验证是否足以在 ksnitch 前 fail-closed？残余风险（毫秒级后台 partial 插入、32KB 对齐
   order-0）记录是否充分？
4. align dummy 全程存活、burn 保留、失败清理与进程预算是否可接受？
