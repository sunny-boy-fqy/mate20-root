# R4 Stage-2 实施 diff 摘要（供最终复核；QEMU/真机前）

日期：2026-12-17
对应方案：`work/diag/DEVICE-FIX-PLAN-R4.md` rev3/rev4（两审查员已 ACCEPT 探针与设计）。
探针结果：`work/logs/order3-probe-full.log` / `notes/EVIDENCE.md` §九·三十四 §8。

## 1. 改动文件与构建

- `exploit/tools/ghostlock.c`（唯一行为改动；探针为新增工具）
- `exploit/tools/order3_probe.c`（新增，无害诊断；sha256
  `6a9482e5e022d14c312c73cd2ec558dbf106319df3ee3cdb88c97bd6883c9545`；本次不改）
- `exploit/Makefile`：新增 `$(OUT)/order3_probe` 目标（其余目标 flags 未变）
- 新构建 sha256（已 `make` 全部成功，`scripts/verify-offsets.py` 110/110）：
  * `ghostlock-dev-unix-null` `0b8cd289620b5b8f3fd33185c3c6aa15ab3b65bbf51fcf954514754a0e703743`
  * `ghostlock-scap-null` `081f44d3efb324a32519df12eb7265af8c0a503c58fbb0a61fee757c5a4f9a76`
  * `ghostlock-scap-null-d200` `234e6259ad54eb411d0fdd776ede58ce6ca2ce9186724bd768d9ba5799cf2daf`
  * 编译矩阵另通过：`ghostlock` `dfcae2ab…`、`ghostlock-memfd` `5b6a1449…`

## 2. 参数（由探针锁定）

- buddy shaping：`GL_SHAPE_MB=128`（设备 build 才执行 `touch+munmap`；要求
  `MemFree >= 2*128MB` 且 `MemAvailable >= 2*128MB`，否则打印 refused 继续尝试 align）。
- align dummy：`GL_ALIGN_BATCH=32`、`GL_ALIGN_MAX_DUMMIES=768`（含 validation batch）。
- 判据：累计 `acc_o3 >= 2 && acc_o0 == 0`（batch 内 `ds>0` 时要求 `d_o3==ds` 且
  `d_o0==0`；`ds==0` 排空 batch 允许；任何负 delta 或读数失败 → `ABORT-NO-ORDER3`）；
  order-0 回退 → 重置累计 + 重新 shape（≤3 次）→ 仍不行 `ABORT-NO-ORDER3`。
- validation batch 32：两次 slabinfo 读取成功、fork 恰好 32、`d_o0==0` 且 `d_slabs>=0`；
  计入 768 上限。
- 内存/进程预算（设备）：每批前 `align_mem_can_fork()`：MemFree>100MB、MemAvailable>512MB、
  `room=(min(MemFree-100MB, MemAvailable-512MB))/256kB` 且 `room - alive >= 32`；否则
  `ABORT-NO-ORDER3`。QEMU 不做内存阈值检查（仍受 768 cap 约束）。
- 探针 note：`sim-73` 额外 73 个 dummy 不计入 768（仅探针）；Stage-2 无 sim-73。

## 3. 代码结构（`exploit/tools/ghostlock.c`）

### 3.1 辅助函数（约 1537-1925 行）
- `child_close_inherited_fds_except(keep_fd)`；`g_gate_fd[4]`（初值 -1）+
  `child_close_gate_fds()`；`fork_sleeper()` 子进程在非 `g_child_sweep` 时调用
  `child_close_gate_fds()`（只关 `fd>=3` 的有效 gate fd，不做 3..1023 全扫）。
- `start_align_dummy()` 用 `fork_sleeper()`（pin CPU2 + PDEATHSIG + pause），pid 存入
  `g_align_pids[]`（`g_align_cap=GL_ALIGN_MAX_DUMMIES`，calloc 在 align 前）。
- `proc_mem_kb()`（正确跳过 `MemFree:` 的 `:`）、`align_stat_read()`（设备
  `mm_slabinfo_read()` 缓存 fd；QEMU `slab_sysfs("slabs")`+`"total_objects"`，反解
  `o3=(total-4*slabs)/32, o0=slabs-o3`；读数失败/不可整除返回 -1）。
- `order3_shape_mem(mb)`（仅设备 build；touch+munmap；带 MemFree/MemAvailable 阈值）。
- `align_mem_can_fork()`、`order3_align_before_pre(&base)`（按 §2 判据）。
- `order3_burst_check(&base,&out)`：读 slabinfo 并打印
  `[groom] burst: slabs A -> B (d_o3=.. d_o0=..) OK|BAD`，要求
  `ds>0 && d_o3==ds && d_o0==0`。
- `gate_release(fd)`：EINTR 重试 write 1 字节，close，要求返回 1。

### 3.2 ksnitch 子进程 gate（`start_ksnitch_child`，约 2480-2650 行）
- 签名 `(shared, range_start, range_end, process, live_child, int gate_rd)`；
  `gate_rd >= 0`：child 先 `ks_child_widen_cpus()` 再
  `child_close_inherited_fds_except(gate_rd)`，EINTR-safe `read(gate_rd, 1 byte)`，
  读到 `'x'` 才继续 ksnitch；EOF/其他 `_exit(2)`。
  `gate_rd < 0`：保持旧行为（关闭继承 fd、widen affinity、`shared->go` 自旋）。
- parent 仅在 `gate_rd < 0` 时 `shared->go=1`；gate 模式由调用者写 pipe 释放。
- 现有调用：非 fixed / gdb 路径传 `-1`；fixed R4 路径传预创建的 gate read fd。

### 3.3 main 中 fixed 几何新顺序
- 早期 live-child B 块仅对 `gdb_mode`（或非 fixed）执行（`if (gdb_mode || !FIXED)`）；
  fixed 非 gdb 跳过。
- 在 pre fork 循环之前（arrays/payload 已分配后，约 3630-3663 行）：
  * 仅 `!gdb_mode`：`g_gl_mm_b=0/g_gl_pid_b=-1`；`sh2` mmap；`g_align_pids` calloc；
    `pipe(&g_gate_fd[0])`（A）与 `pipe(&g_gate_fd[2])`（B）；任一步失败 → `fail_after_burst`；
    调 `order3_align_before_pre(&align_base)`，失败 → `fail_after_burst`。
- pre[0..34] fork（原有循环，紧接 align；align 返回后无其他 mm 分配）。
- 新 fixed burst 块（约 3693-3775 行，`!gdb_mode`）：
  1) `start_ksnitch_child(shared,...,&held[held_count],0,g_gate_fd[0])` fork A；
     parent 关 A read end；失败 → fail_after_burst。
  2) fork `post[0..35]`（`start_sleeper_nofd` / `start_sleeper` 按 GL_NO_SHRINK），
     `post_forked=1`；失败 → fail_after_burst。
  3) `start_ksnitch_child(sh2,...,&b_proc,1,g_gate_fd[2])` fork B；打印
     `[gl] live child: start rc=0 pid=N (burst, gated)`；parent 关 B read end。
  4) `order3_burst_check(&align_base,&burst_st)`；bad → 打印 `ABORT-NO-ORDER3:
     pre/A/post/B burst allocated order-0 slab(s)...` → fail_after_burst（此时尚未 ksnitch）。
  5) 释放 A gate（`gate_release`，失败 → fail_after_burst），等 `shared->state==1 && mm`；
     失败打印 `KernelSnitch A failed ... (fixed-geom outer retry disabled)` → fail_after_burst。
  6) A mm order-3 网格检查：`off=mm & 0x7fff; slot=off/896; off%896!=0 || slot>=36`
     → `ABORT-NO-ORDER3: A mm ...` → fail_after_burst。
  7) `fixed_burst_done=1`。
- 原 `if (gdb_mode) {...} else { ksnitch loop }` 改为
  `if (fixed_burst_done) {} else if (gdb_mode) {...} else { ... }`；原循环内删除 R3
  的 defer_go/早 post 逻辑，非 fixed A 调用 `start_ksnitch_child(...,-1)`。
- A leak 之后：原 `leak=held[held_count++]`、存活检查、hold 20s、`pin_threads(A)` 保持不变。
- 在 `pin_threads(A)` 之后、`wait_for_gdb_mm` 之前（约 3922-3975 行），若
  `fixed_burst_done`：
  * 释放 B gate（失败 → fail_after_burst）；等 `sh2->state==1 && mm`；失败打印
    `ABORT: live child B leak failed` → fail_after_burst；
  * 成功则填 `g_gl_mm_b`/`g_gl_pid_b=b_proc.pid` 并打印 `[gl] live child mm=... pid=...`；
  * B mm order-3 网格检查（同 A）。
- 之后流程不变：`post` 打印（post_forked 已 1 跳过重复 fork）→ ballast → seeds →
  Fix D release → Fix C guard → tight spray → walk/cred。
- 新增 `fail_after_burst:` label（约 6712 行）：关闭 gate fd（g_gate_fd/ gate_a_wr/
  gate_b_wr）；kill+waitpid `b_proc`、`leak`、`held[held_count]`（A 未赋值前）；关闭对应
  mem_fd；kill+close pre/post/seeds；munmap `sh2`（置 g_gl_sh2=NULL）/`shared`；
  free payload/seeds/post/pre/held；close_all_sockets()；return 1（进程退出时 PDEATHSIG
  清理 align/burn/ballast 等 paused 子进程）。`ABORT-NO-ORDER3`/A/B 失败不再回
  `fail_before_leak`。

## 4. 与方案/审查意见的对应
- align 判据、validation cap、内存阈值与探针一致。
- gate pipe 在 align/pre 前预创建；burst 内只 fork（+随后紧接着的缓存 fd slabinfo 读取）；
  `pipe()`/alloc mmap 均在 burst 前；`gl_build_page`/`setup_sockets` 位置不变（在 A leak
  之后，此时目标 slab 已满）。`setup_sockets` 仍在 seeds 之后，避免早期子进程继承 2048 fds。
- gate write 返回值检查；写失败不等待直接 fail_after_burst。
- A/B 网格检查；A leak 后先 pin A 再放 B；B 与 A 同 burst（post[35] 之后）。
- S_align 可能被 pre[0..f-1] 填充，kill 时多一次 freeze push；16 drain push 余量 ≥2，
  待 QEMU/设备 guard 验证。
- 残余风险（记录）：毫秒级 burst 内后台在 CPU2 插入 partial 页、32KB 对齐 order-0
  slot0..3 地址歧义，均由 Fix C guard（`total_objects` 降 ≥36）fail-closed 兜底。

## 5. 待做验证
1. 本 diff 经两审查员 ACCEPT；
2. 重建 v12 initramfs 并核对内嵌 sha；`work/tmp/run-v12-qemu.sh` 顺序跑 scap-null (r1)
   与 d200（新日志名 `scap-null-v12-*.log` / `v12-qemu-stats.txt`，不覆盖 v10/v11）；
   期望：align OK（QEMU 走 sysfs 小规模）、`burst: ... OK`、`spray armed=1`、
   `tight spray af_unix=4096`、`fixed window ...`、guard ok=1 + total drop 36、完整成功链。
3. QEMU 通过后写 RUNBOOK-R5（新 sha `dca02a6e…`、`gl-full-r5.log`、判定表加入
   `align`/`burst`/`ABORT-NO-ORDER3`），上真机 r5。
