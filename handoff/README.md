# Handoff：HMA-AL00 真机 GhostLock（当前状态 2026-12-29）

> 本文件是给接手者的入口。先读本文件，再按需读 `handoff/PROGRESS.md`（R1 过程记录）、
> `handoff/FILES-AND-REVIEW.md`（文件与审查状态）、`handoff/RUNBOOK-SHIZUKU-ROUTE-A.md`
> （当前 Shizuku 路线手册）与 `handoff/RUNBOOK-R9.md`（uid0 证明链手册）。
> 项目根：`/home/fangqiyu/projects/mate20-root`。

## 0. 一句话现状（2026-12-31）

- **A3 计划（S12）定稿 + 计划级双审 ACCEPT（2026-12-30/31，未实现、未 QEMU、未真机）**：
  原 `FIX-DESIGN-A3-BB.md` 的 `A3 = BLOCKED` 只对已否决的 D2/D4 成立，已加 superseding 注记；
  现行计划 `work/diag/shizuku/PLAN-A3-FAKECRED.md`（984 行 / sha256 `b1c38fc2…`）：`value=S+0x9C7` 原地写
  B 真实 cred 的 `cap_effective`，13 对 pair / 13 次 walk（A1/A2 11 笔全留 + `CRED_EFF` + `PERM_W1B`），
  窗口严格 `S..S+63`（36 个 domain，A2 为 39 个），`CapEff` 低 12 位确定 `0x9C7`、保持 shell 域，
  39 位满 caps 不可达；两名独立审查员（机制/安全就绪）三轮：首轮双 REJECT → 返修 → 复审/pin/终稿双 ACCEPT。
  **下一步**：计划 §6 Phase 0 离线门 → Phase 1 实现 → Phase 2 QEMU → Phase 3 对实际 diff/产物/QEMU 日志双审 →
  Phase 4 真机单次运行。证据 `notes/EVIDENCE.md` §九·四十。
- **A2（伪装 SELinux permissive）真机首次成功 + sink-lock 复验（2026-12-29，一次合并运行）**：
  Route A 全链 + A2 两笔写（`[route-a-perm] … W1=0 W2=0`）；`ls -ld /data/system/dropbox` 由拒绝变
  `rc=0`、审计 `permissive=1`；`getenforce` 仍 Enforcing、域仍 `u:r:shell:s0`、DAC 仍生效。
  **sink-lock 复验是部分的**：11 次写全完成、park 后 >20 分钟无 panic，但该 boot 内核从未发起
  suspend ⇒ 12-26 的 freezer 触发路径未在真机重放。手册 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`、
  证据 `notes/EVIDENCE.md` §九·三十九。
- **Shizuku Route A 真机成功一次（2026-12-26）**：uid 2000 → cred 原地清零（uid/gid/sgid/euid/egid/fsuid=0，
  fsgid=2000）+ `task->pid=0` 绕 HKIP → B `clone(CLONE_VM)` 子进程 exec 真实 `libshizuku.so`；
  `B_PROOF_MARKER`、`shizuku_server` pid 18560（属主 root）、`getenforce=Enforcing`。
  执行记录 `handoff/RUNBOOK-SHIZUKU-ROUTE-A.md` §9；证据 `notes/EVIDENCE.md` §九·三十七。
- **成功后 ~15 分钟 kernel panic 已定位并修复（2026-12-27）**：suspend freezer 的
  `freeze_task → fake_signal_wake_up` 无条件置 `TIF_SIGPENDING` 唤醒 O 的 `FUTEX_LOCK_PI(inner)`，
  cleanup `remove_waiter` 沿 W 残留 `pi_blocked_on`（W 栈已被 EL0 异常帧覆盖）走 PI chain walk 而
  panic；修复为 sink-lock（`work/diag/shizuku/src/glstage.c`，`REPORT-ROUTE-A.md` §8）。
  QEMU 预演 `work/diag/shizuku/logs/routeA-qemu-r4.log` **RESULT: PASS**（9×`sink-lock=-1 e=35`）。
  **2026-12-29 已真机复验**（与 A2 合并运行）：11 次 sink-lock 写全部完成、park 后 >20 分钟无 panic；
  但该 boot 内核**从未发起 suspend**（`suspend_stats` 全 0）⇒ 12-26 的 freezer 触发路径**未在真机重放**，
  仍待验证。手册 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §8、证据 `notes/EVIDENCE.md` §九·三十九。
- **R9 / R8 真机 uid0 证明链成功（2026-12-19）**（历史）。

### 历史现状（2026-12-19，R8/R9 uid0 证明链；已被 Route A 的成功取代，仅作背景）

- **真机 R8 全链成功（一次）**：`RUNBOOK-R8.md` 流程（fresh boot → precheck PASS →
  capture → READY → `setsid ./gl`）在 HMA-AL00 上完整跑通 uid 2000 → uid 0：
  `r6-post guard=ok` → `WRITE-LANDED` → `slide=0x147fa00000 2MB_aligned=1` →
  `HKIP-PID0-VERIFY PASS` → `write2/3 rc=0/0` → `B_PROOF_MARKER stage=1 uid=0 euid=0`、
  子进程 `Uid: 0 0`、`CapEff=0000007fffffffff`；无 panic、boot_id 未回退。
  设备二进制 `b88910f0…`；证据 `notes/EVIDENCE.md` §九·三十五、`work/diag/R8-GATE-SUMMARY.md`、
  `work/logs/dev-v8-full-r8.{raw,log}`。**一次成功不构成成功率结论**；残余 R8-R1..R8-R8
  （`work/diag/DEVICE-FIX-PLAN-R8.md` §3/§8.4）仍按概率性记录。
- 历史：r1–r7 均失败（r1 panic；r2–r4 clean failure；r5–r7 首轮 PI walk kernel panic），
  逐轮记录见 `notes/EVIDENCE.md` §九·三十三/三十四 与 `notes/DEVICE.md` §十。
- **当前产物**：`exploit/build/ghostlock-dev-unix-null`（sha256
  `b88910f0b38ea17271c29dc804e7286d2dbe4403fb80be976f0b26be539cc938`）；
  预检 `scripts/r6-device-precheck.py`（`EXPECTED_GL_SHA` 已锁 R8）；静态几何
  `scripts/check-device-waiter-geometry.py` PASS；`scripts/verify-offsets.py` 121/121。
- **下一步**：见 `notes/CURRENT-STATE.md` §五（残余收敛 / 可选重复统计 / 防御性交付）；
  任何新修复仍须两名独立审查 ACCEPT 后再上真机；真机执行严格执行 RUNBOOK-R8 的
  预检与成功即停纪律，写操作须先获用户许可。

### 历史现状（2026-12-17，r1 panic 后；已被 R8 成功取代，仅作背景）

- 真机 r1（首次 full 尝试）在 2026-12-17 17:44:36 启动，约 94s 后设备 **kernel panic**
  （`kernel_panic,fatal_exception` / `AP_S_PANIC`），无成功标记；设备侧日志因 f2fs 未落盘全零
  （6289B），当时主机没有实时捕获。设备重启后一切正常（USB adb 在线）。
- 两名新审查员（reviewer-capture / reviewer-kernel）独立复核后的结论：
  - 最可能 panic 点：**第一次 PI walk**（probe write 的 `sched_setattr`）。
  - **首要根因候选：回收 miss / 目标页不是我们那页**——设备 `/proc/slabinfo` 可读，但
    `/sys/kernel/slab/*` 被 SELinux 拒；旧 discard guard 只读 sysfs ⇒ 设备上恒 -1、FAIL-OPEN
    （QEMU 是有效的 72→71）。
  - 次级：mcast 栈几何/结构差异。静态几何已逐帧复核自洽（Image-hma 与设备 uname 一致）：
    D_c=0x248、D_W=0x1f0、off=0x58。`E-0x1d0` 是 HLK-AL00 参考，不是 HMA。
- 修复方案 `work/diag/DEVICE-FIX-PLAN-R2.md` 已由两审查员复核（**条件性 ACCEPT**，条件已并入并实施）：
  1. **捕获**：`scripts/device-capture.py`（`adb exec-out "tail -n +1 -f"`，raw+时间戳，非阻塞 select，
     4h 上限，EOF/中断 fsync）；启动前清空日志 + READY 握手（READY 为第 1 行）；启动用
     `cd /data/local/tmp || exit 1; setsid ./gl ... </dev/null >>log 2>&1 &`（host 后台）。
     无害自检：209 行 **BYTE_IDENTICAL**；延迟中位 **29.4ms** / max **37.4ms**；setsid 形态
     adb shell **0.031s** 返回。**未运行 exploit**。
  2. **guard**（`exploit/tools/ghostlock.c`）：`GL_DEVICE_BUILD` 下 `slab_sysfs()` 改读
     `/proc/slabinfo`（缓存 fd，单次读解析；slabs←num_slabs、total_objects←num_objs、
     objects←active_objs；不映射 object_size）；guard 设备 fail-closed（pre<=0/post<=0/post>=pre
     ⇒ `g_reclaim_ok=0` → `ABORT-NO-DISCARD` exit(3)，放在 hwfd/pid 门之前）；设备跳过
     tight-spray 与第二次 burst 之间的纯诊断 report；QEMU sysfs 路径不变。
  3. **pre-walk 200ms 诊断延迟**（`exploit/src/glstage.c`，仅设备目标）；新增 QEMU 回归目标
     `ghostlock-scap-null-d200`。
  4. 文档/注释更正（V9、geom.h、GEOMETRY-DEVICE、ghostlock.c、EVIDENCE、CURRENT-STATE、
     DEVICE-RUN-PLAN-A）。
- 已重建的新二进制（**设备上还是旧二进制 e30ab…**）：
  - 18:32 构建（reviewer-kernel 复核 / QEMU r1、d200 证据所用）：
    dev `516d8fbcf87238e77c50674d3d527cbe7e17e31a45b22803f154e77a67175081`、
    scap-null `03d67a3ad00f3eac6faa33a5786d69dc2c0d6296db715c4576e3c674f148514d`、
    d200 `3b7cfbca4518274361780cad207e4ee48e9fd2c2efe28c5161ad9d12eedab077`。
  - 18:53 构建（仅注释更正后重建）：
    - `exploit/build/ghostlock-dev-unix-null` = `a8c7e28e…`
    - `exploit/build/ghostlock-scap-null` = `1425e74d…`
    - `exploit/build/ghostlock-scap-null-d200` = `f37678cd…`
    与 18:32 构建的 `.text`/`.rodata` 完全相同（仅 DWARF 行号差异）。
- QEMU 回归：`scap-null-v10-r1.log` SUCCESS（601s）、`scap-null-v10-d200.log` SUCCESS（349s）。
- **最终复核：两位审查员均 ACCEPT。** r2 随后执行（clean failure），r3–r7 迭代，
  **r8 成功**。

## 1. 设备状态快照（2026-12-17 18:45；历史，已被 R8 成功取代）

- 传输：**USB adb**，serial `HJS5T18A24021273`（`adb devices` 显示 device，transport usb:1-4）。
  不用无线 ADB（之前多次掉线）。不要一次跑多个 QEMU（会 OOM）。
- boot_id `d7a9ef4d-786d-48da-809a-8da1e8a2613a`；uptime 3572s（r1 panic 后 17:46:22 的新 boot）。
- `/data/local/tmp/gl` 仍是**旧**二进制 `e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`；
  **尚未 push 新二进制**。
- `/data/local/tmp/full-v8-r1.log`：6289 字节全零（r1 遗留，可留作证据；r2 用新文件名）。
- 无 `.gl-boot-once`（`/data/local/tmp` 与 `/tmp`）、无 `proof-uid0.txt`、无 `gl` 进程。
- shell：`uid=2000 gid=2000`，SELinux Enforcing；Android 10 build `HMA-AL00 10.1.0.163(C00E160R1P8)`；
  内核 `4.14.116 #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024 aarch64`。
- `/proc/slabinfo` 可读：`mm_struct 396 396 896 36 8 : tunables 0 0 0 : slabdata 11 11 0`；
  `/sys/kernel/slab/mm_struct/*`、`/proc/buddyinfo`、`/proc/kpageflags` 被拒；`/proc/zoneinfo` 可读。
- 最近一次 boot reason：`persist.sys.boot.reason.history =
  kernel_panic,fatal_exception,1797500786`（=17:46:26），`shutdown,userrequested,1797495730`（=16:22:10）。
- 无 `/dev/tty` 串口；内核 printk 不可读（dmesg EPERM、logcat kernel 空、pstore 拒绝、无 last_kmsg）。

## 2. 目标/时间线（DSH 状态）

- Goal id：`goal-54750852-11cd-4ebc-8da6-584745c95328`（active，maxGoalRounds=60）。
- 当前选中的 Timeline tree（DSH）：`tree-1367c1d765517bfb`「HMA-AL00 真机 v8 捕获与修复」。
  - done：review-plan、live-capture、review-fix。
  - active：code-fix、evidence-docs。
  - pending：review-diff（待 QEMU/diff 复核）；blocked：device-run-r2、diagnose、device-verify。
- 旧 tree `tree-365887d1e4aa944d` 已 done（r1 单次尝试，panic）。
- Claude Code 没有 DSH 的 timeline/goal 工具；以本 handoff + 文档为准。

## 3. 接管后请先做（2026-12-17 版本；历史）

1. **d200 已 SUCCESS**（`work/logs/v10-qemu-stats.txt`：r1 SUCCESS 601s，d200 SUCCESS 349s；
   均 guard ok=1、hit_copy=frag、marker stage=1、无 panic）。无需重跑。
2. **最终复核**：reviewer-kernel 已 ACCEPT；等 reviewer-capture 的最终回复（若已返回且为 ACCEPT，
   即可进入 r2）。两位审查员对修复方案是条件性 ACCEPT，条件已实施；reviewer-kernel 已复核实际
   diff。
3. **r2 真机**：严格按 `handoff/RUNBOOK-R2.md`。核心：
   - push 当前设备二进制 `a8c7e2…` 并核对设备 sha（或 18:32 的 `516d8f…`，功能相同）；
   - 启动前清空 `/data/local/tmp/gl-full-r2.log`、启动 host capture、READY 握手；
   - 以 `cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r2.log 2>&1 &` 启动（host 后台）；
   - 启动后到结束前**不发任何 adb shell/ps/cat**（降低 mm_struct 噪声）；
   - 结束按 `RUNBOOK-R2.md` 判定；panic 后记录 boot_id/uptime/boot reason 并**停止**，先分析再改。
4. 根据 r2 主机日志按 `DEVICE-FIX-PLAN-R2.md` §5 判定表分析；每次改代码后再审查、再跑。

## 4. 关键文件（2026-12-17 版本；当前以 `notes/INDEX.md` 与 `RUNBOOK-R8.md` 为准）

- 计划/审查：当前 `work/diag/DEVICE-FIX-PLAN-R8.md`（方案）+ `work/diag/R8-GATE-SUMMARY.md`（门禁/结果）；历史 `DEVICE-PLAN-V9.md`、`DEVICE-FIX-PLAN-R2..R7.md`、
  `work/diag/DEVICE-RUN-PLAN-A.md`（历史 + §0.12.2 r1 记录）、`work/diag/GEOMETRY-DEVICE-2026-12-14.md`、
  `work/diag/E-CARRIER-CANDIDATES.md`。
- 交接：`handoff/PROGRESS.md`、`handoff/RUNBOOK-R2.md`、`handoff/FILES-AND-REVIEW.md`。
- 证据：`notes/EVIDENCE.md`（新增 §九·三十三）、`notes/CURRENT-STATE.md`（顶部 + §七）、
  `work/logs/dev-v8-full-r1.log`（r1 header，无捕获内容）、`work/logs/dev-v8-carrier-r1.log`、
  `work/tmp/devpull/full-v8-r1.devicefile`（6289 零字节）、QEMU `work/logs/scap-null-v10-*.log`。
- 工具：`scripts/device-capture.py`、`work/tmp/replace-cpio.py`、`work/tmp/run-v10-d200.sh`、
  `work/tmp/run-v10-qemu.sh`、`scripts/verify-offsets.py`、`exploit/Makefile`。
- 源：`exploit/tools/ghostlock.c`、`exploit/src/glstage.c`、`exploit/tools/ksnitch.c`、
  `exploit/include/geom.h`、内核源码 `build/Code_Opensource/kernel/`、设备 `work/ota/Image-hma(.kallsyms)`。

## 5. 纪律/约束（不要忘）

- 任何新计划/修复方案先要独立审查，然后才能执行修复/上真机（用户老规矩）。
- 不 remount、不 root、不刷机、不改系统分区；设备写仅限 `/data/local/tmp`（gl、运行日志/pid）
  与既定的临时标记清理。
- 每次 panic 后**停止**，记录 boot_id/uptime/boot reason/主机日志，先分析再改代码；不要盲目重试。
- 成功判据（R8 版见 `RUNBOOK-R8.md` §3）：主机日志出现 `waiter-armed … guard=ok`、
  `sched_setattr(...)=0 … waiter_guard=… guard=ok`、`HKIP-PID0-VERIFY ... PASS`、
  `write2/3 rc=0/0`、`B_PROOF_MARKER stage=1 uid=0 euid=0`，且无 panic/重启/ADB 断连。
  成功即停：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot。
- 缺失 marker 但前两项存在只能记“gate 未验证”，不判成功。
- 运行期间不要轮询设备 `/proc`/不额外开 shell；只让 host capture 读主机文件。
- 不要用无线 ADB；用 USB serial `HJS5T18A24021273`。
