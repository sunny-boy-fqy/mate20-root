# Handoff：HMA-AL00 真机 GhostLock v8（2026-12-17，交接给 Claude Code）

> 本文件是给接手者（Claude Code）的入口。先读本文件，再按需读 `handoff/PROGRESS.md`、
> `handoff/RUNBOOK-R2.md`、`handoff/FILES-AND-REVIEW.md`。
> 项目根：`/home/fangqiyu/projects/mate20-root`。

## 0. 一句话现状

- 真机 r1（唯一一次 full 尝试）在 2026-12-17 17:44:36 启动，约 94s 后设备 **kernel panic**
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
  - **当前磁盘上的构建（18:53，仅注释更正后重建）**：
    - `exploit/build/ghostlock-dev-unix-null` = `a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850`
    - `exploit/build/ghostlock-scap-null` = `1425e74d412de188302e1d48eb922f258b6591c4777d9f187c8b82b94e31c71e`
    - `exploit/build/ghostlock-scap-null-d200` = `f37678cd0f6154d85bf0f9e76281fbbab019b3b2f72a176848efb9bd5f7961b2`
    - 与 18:32 构建的 `.text`/`.rodata` 完全相同（仅 DWARF 行号差异）。
  - `ghostlock-scap-null-hkipneg` = `12f459fd6f6837f367a009d8c39a442f0742493004548f4df6ef890e276c1e9a`；
    `ghostlock-scap-null-neg` = `a16b1ba03960e5493bb651cf0eca74ca726ee85e9bf6289f53b1a55f1b356dd8`。
- QEMU 回归：
  - `work/logs/scap-null-v10-r1.log`：**SUCCESS**（601s；guard `mm slabs 71 -> 70 ok=1`；
    `hit_copy=frag`；`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
    `B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4`、`CLEANUP(bootid-restore)`；无 panic）。
  - `work/logs/scap-null-v10-d200.log`：**SUCCESS**（349s；guard `mm slabs 72 -> 71 ok=1`；
    `hit_copy=frag`；`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
    `B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4`、`CLEANUP(bootid-restore)`；无 panic）。
  - `work/logs/v10-qemu-stats.txt` 已有 r1 与 d200 两行。
- **最终复核：两位审查员均 ACCEPT，可进入 r2。** reviewer-kernel（18:49，ACCEPT）的两个前置项
  （runbook 先建 0 字节日志文件、d200 SUCCESS）已处理；reviewer-capture（18:57，ACCEPT，无阻塞项）
  的非阻塞文档/脚本细化已全部应用（READY 轮询循环、`setsid` 预检、重连说明、旧句修正）。
- **捕获自检 2**（ts 模式改为 `"w"` 后）：65 行（READY+4 paced+60 burst）BYTE_IDENTICAL；raw 首行
  为 READY；ts 首行为 `# capture start`；设备临时文件已删。
- **r2 真机尚未执行**。下一步顺序：等 reviewer-capture 最终复核 → push 当前设备二进制
  `a8c7e2…`（或 18:32 的 `516d8f…`，.text/.rodata 相同）到 `/data/local/tmp/gl` → 按
  `handoff/RUNBOOK-R2.md` 跑 r2 → 按判定表分析。**在设备上运行任何完整链之前，仍遵守“先审查
  再执行”的规矩。**

## 1. 设备当前状态（2026-12-17 18:45）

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

## 3. 接管后请先做（按顺序）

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

## 4. 关键文件

- 计划/审查：`work/diag/DEVICE-PLAN-V9.md`（已归档/被取代）、`work/diag/DEVICE-FIX-PLAN-R2.md`（当前修复方案与判定表）、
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
- 成功判据：主机日志出现 `HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`、
  `B_PROOF_MARKER stage=1 uid=0 euid=0`，且无 panic/重启/ADB 断连。成功即停：不 kill B/父、
  不 reboot、不清 boot-once、不重跑同 boot。
- 缺失 marker 但前两项存在只能记“gate 未验证”，不判成功。
- 运行期间不要轮询设备 `/proc`/不额外开 shell；只让 host capture 读主机文件。
- 不要用无线 ADB；用 USB serial `HJS5T18A24021273`。
