# 文件、变更与审查状态

> **历史记录（2026-12-17）**：本文件描述 r1 panic 后的状态与 R2 修复；r2–r7 已执行（r2–r4 clean failure、r5–r7 首轮 walk panic），**r8 于 2026-12-19 全链成功**。当前状态见 `handoff/README.md` §0、`handoff/RUNBOOK-R8.md`、`notes/EVIDENCE.md` §九·三十五。

## 1. 今天（2026-12-17）新增/修改（与本轮直接相关）

| 文件 | 变更 |
|---|---|
| `exploit/tools/ghostlock.c` | 设备 `/proc/slabinfo` 回退（`mm_slabinfo_read/field`、缓存 fd、单读解析）；`slab_sysfs`/`report_mm_cache` 设备/ QEMU 分支；保存 `g_last_mm_total`/`g_last_mm_objects` 及 pre 值；guard 设备 fail-closed；`ABORT-NO-DISCARD` 移到 `if (g_gl_mm_b && hwfd >= 0)` 前；设备跳过 tight-spray 后 6 个纯诊断 report；更新注释 |
| `exploit/src/glstage.c` | `gl_write_common` 在 `carrier landed` 后、`sched_nice` 前加 `GL_PREWALK_DELAY_MS` 延迟（`if (verbose)` + fflush + usleep） |
| `exploit/Makefile` | `ghostlock-dev-unix-null` 加 `-DGL_PREWALK_DELAY_MS=200`；新增 `ghostlock-scap-null-d200` 目标 |
| `scripts/device-capture.py` | 新增：host 实时捕获（adb exec-out tail；raw+时间戳；select 非阻塞；4h 上限；EOF/中断 fsync） |
| `exploit/include/geom.h` | 更正：E-0x1d0 是 HLK-AL00 参考，不是 HMA；HMA 静态 E-0x1f0；不要据此改 `GL_WAITER_OFF` |
| `work/diag/GEOMETRY-DEVICE-2026-12-14.md` | 同上更正 |
| `work/diag/DEVICE-PLAN-V9.md` | 标记被修复方案取代；更正 P1/P2/P3/§1 事实（启动阻塞原因、slabinfo 可读/guard FAIL-OPEN、两目标 flags、E-0x1d0 等） |
| `work/diag/DEVICE-FIX-PLAN-R2.md` | 新增：本轮 r2 修复方案（A 捕获/启动、B /proc 回退+fail-closed、C pre-walk 200ms、D 文档更正）、r2 判定表、审查问题 |
| `work/diag/DEVICE-RUN-PLAN-A.md` | 追加 §0.12.2（r1 panic、日志丢失、修复方案）；标注旧“slabinfo 不可读/guard 不可观测”段落过时 |
| `notes/EVIDENCE.md` | 追加 §九·三十三（r1、判读、审查、修复实施、sha、QEMU 结果） |
| `notes/CURRENT-STATE.md` | 顶部改为 2026-12-17 最新状态（旧警告标为历史）；§4.5 更正 slabinfo；追加 §七 本轮进展 |
| `handoff/*` | 本次交接文件 |

> 工作树里还有更早轮次留下的修改（`exploit/include/carriers.h`、`glstage.h`、`stamp.c`、
> `ksnitch.c`、`scripts/status.sh`、`notes/EVIDENCE.md` 前文等）以及未跟踪的大文件
> （`.toolchain/`、`exploit/tools/mcarr_probe.c`、`update_full_base.zip`、`work/ota/Image-hma*`、
> `work/tmp/`、`外援/*-answer.md`）。**审查本轮变更时以本表 + `git diff` 的对应 hunk 为准**，
> 不要把旧轮次改动误算作今天引入。`work/tmp/` 是本轮/前轮的工具与临时产物（含 `run-v10-qemu.sh`、
> `run-v10-d200.sh`、`replace-cpio.py`、`devpull/`）。

## 2. 新构建二进制（18:32 构建；18:53 注释更正后重建）

- 18:32（reviewer-kernel 复核 / QEMU r1、d200 证据所用）：
  `ghostlock-dev-unix-null` = `516d8fbcf87238e77c50674d3d527cbe7e17e31a45b22803f154e77a67175081`；
  `ghostlock-scap-null` = `03d67a3ad00f3eac6faa33a5786d69dc2c0d6296db715c4576e3c674f148514d`；
  `ghostlock-scap-null-d200` = `3b7cfbca4518274361780cad207e4ee48e9fd2c2efe28c5161ad9d12eedab077`。
- **18:53 当前磁盘（reviewer-kernel 建议的 4 处旧注释修正后重建；“尚未 push”到设备）**：
  `ghostlock-dev-unix-null` = `a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850`；
  `ghostlock-scap-null` = `1425e74d412de188302e1d48eb922f258b6591c4777d9f187c8b82b94e31c71e`；
  `ghostlock-scap-null-d200` = `f37678cd0f6154d85bf0f9e76281fbbab019b3b2f72a176848efb9bd5f7961b2`。
  与 18:32 构建的 `.text`/`.rodata` 完全相同（仅 DWARF 行号差异；`objcopy --only-section` 比对）。
- `ghostlock-scap-null-hkipneg` = `12f459fd6f6837f367a009d8c39a442f0742493004548f4df6ef890e276c1e9a`；
  `ghostlock-scap-null-neg` = `a16b1ba03960e5493bb651cf0eca74ca726ee85e9bf6289f53b1a55f1b356dd8`（未变）。
- initramfs：`build/initramfs-v10.cpio.gz`（新 scap-null）、`build/initramfs-v10-d200.cpio.gz`
  （由 `build/initramfs-v9.cpio.gz` 用 `work/tmp/replace-cpio.py` 替换 `exploit` 条目）。

## 3. 测试/证据

- 无害捕获自检：`work/logs/selftest-capture.raw`、`selftest-capture.ts`、`selftest-send.txt`、
  `selftest-device.raw`（209 行 BYTE_IDENTICAL；延迟中位 29.4ms/max 37.4ms；设备临时文件已删除）。
- 自检 2（脚本 ts 模式改为 `"w"` 后）：`work/logs/selftest2-*.raw`、`selftest2-capture.ts`
  （65 行 BYTE_IDENTICAL；raw 首行 READY；ts 首行 `# capture start`；设备临时文件已删）。
- QEMU：
  - `work/logs/scap-null-v10-r1.log`：SUCCESS（601s，guard 71→70 ok=1，hit_copy=frag，marker stage=1）。
  - `work/logs/scap-null-v10-d200.log`：**SUCCESS**（349s，guard 72→71 ok=1，hit_copy=frag，
    marker stage=1，完整成功链，无 panic）；`work/logs/v10-qemu-stats.txt` 已有 r1/d200 两行。
  - `work/logs/v10-qemu-stats.txt`：目前只有 r1 行。
- r1 证据：`work/logs/dev-v8-full-r1.log`（header，含已知不准确处）、
  `work/tmp/devpull/full-v8-r1.devicefile`（6289 字节全零）、`work/logs/dev-v8-carrier-r1.log`。
- 旧 QEMU 参考：`work/logs/scap-null-v9-r1..r3.log`、`scap-null-v8-r1..r10.log` 等。

## 4. 审查状态

- 旧队友 `review-kernel`、`review-impl`：inactive（上下文到上限）。
- 新审查员 `reviewer-capture`、`reviewer-kernel`（本轮由 lead 拉起）：
  - 对 `DEVICE-PLAN-V9.md`：均 **REQUIRED CHANGES**，主要点：
    * 启动 `&& ... &` 的异步子壳持 pty（M1）；捕获需 `exec-out`（无 pty、原始字节）、非阻塞、
      空闲不退出、READY 握手、启动前清空日志、运行期不发设备命令、自检用独立文件/POSIX 循环、
      验收线 max≤100ms（R1）；
    * 设备 `/proc/slabinfo` 回退 + 设备 fail-closed；保存 pre 的 total/objects；不要把 `objsize`
      映射为 `object_size`；明确回退只用于设备 build；设备跳过/减少 tight-spray 后的 `/proc` 读；
      `guard=0` 语义不是“未丢弃”的证明（R2/RC-B1/B2）；
    * 判定表补全：无 `carrier landed` 分支、guard 必须真实数值、成功链全序列、af_unix N、
      pre/post total_objects（RC-D1）；
    * 文档更正（P1.2 归因；r1 命令证据矛盾；旧 DEVICE-RUN-PLAN 过时段落；slabinfo 注释；
      E-0x1d0 归属）（R3/RC-D1）；
    * 捕获脚本 idle 语义/超时 ≥3h/“USB 丢失≠panic”/“carrier landed 后无 sched_setattr 是疑似”
      （R4）。
  - 对 `DEVICE-FIX-PLAN-R2.md`：均 **条件性 ACCEPT**（“修完这些即可按 r2 协议执行”/“改完并记录
    新 sha/QEMU 回归后，我 ACCEPT 进入 r2”）。上面列出的修改已并入方案/实施。
  - **最终复核**：reviewer-kernel **ACCEPT**（18:49；对已实施代码/构建/QEMU r1；2 个前置项：
    runbook 先建 0 字节日志文件 —— 已修；d200 SUCCESS —— 已过）。它还建议的 4 处旧注释、
    runbook 措辞/日志创建、capture 脚本 ts 模式（`"w"`）已一并修正（仅注释/工具，不改代码语义）。
    18:57 reviewer-capture 最终复核：**ACCEPT**（无阻塞项；非阻塞的 READY 轮询、setsid 预检、
    重连说明、旧句同步已应用）。**两位审查员均 ACCEPT，r2 就绪。**
- 关键审查文件：`work/diag/DEVICE-FIX-PLAN-R2.md`（方案+条件）、`work/diag/DEVICE-PLAN-V9.md`（旧计划）、
  `work/diag/DEVICE-RUN-PLAN-A.md`（历史）。

## 5. DSH 状态（若还需参考）

- Goal `goal-54750852-11cd-4ebc-8da6-584745c95328`（active，max rounds 60）。
- 新 tree `tree-1367c1d765517bfb`：
  - done：`review-plan`、`live-capture`、`review-fix`；
  - active：`code-fix`、`evidence-docs`；
  - pending：`review-diff`；blocked：`device-run-r2`、`diagnose`、`device-verify`。
- 旧 tree `tree-365887d1e4aa944d`：`device-full-chain` done（r1 panic）。
- Claude Code 无这些工具；以 handoff 文件为准。

## 6. 关键约束（再列一次）

- 先审查再执行（新计划/修复方案 → 独立审查 → 实施 → 真机）；不 remount/root/刷机；
  设备写仅限 `/data/local/tmp`；成功即停（不 kill B/父、不 reboot、不清 boot-once）；
  panic 后记录并停止，先分析再改；不盲目重试；运行期不发设备命令。
- 成功判据：主机日志 `HKIP-PID0-VERIFY ... PASS` + `write2/3 rc=0/0` +
  `B_PROOF_MARKER stage=1 uid=0 euid=0`，无 panic/重启/断连。marker 缺失但前两项存在 = gate 未验证，
  不判成功。

## 7. 2026-12-27：Shizuku Route A sink-lock 修复（新增文件与审查状态）

- 新增/修改（源码，已入库）：
  - `work/diag/shizuku/src/glstage.c`：`struct gl_wait_slot` 加 `walk_done`；新增
    `gl_waiter_park()`（carrier 后等 `walk_done`，`cmp_done && o_started` 时调一次
    `FUTEX_LOCK_PI(g_target[k])` 清 `W->pi_blocked_on`）；`gl_park_waiter()` 置 `walk_done`；
    `gl_owner()` 全屏蔽信号（纵深防御，注释已纠正）。
  - 重建脚本（新增）：`work/diag/shizuku/rebuild-qemu.sh`、`rebuild-device.sh`；
    `build-initramfs.sh` 改为从跟踪源码重建全部输入（`dummy.apk` 改为入库的 22 B 占位文件）。
- 二进制（生成物、不入库，见 `build/`）：12-27 记录 QEMU `da7332ea…`、设备 `cb503baf…`（1,353,192 B）；2026-12-29 重编后磁盘上为 QEMU `8ed7f4f7…`、设备 `1508b52f…`，A2 变体 `ghostlock-*-routeA-perm`（设备 `9430baa9…`）。
- QEMU 回归：`work/diag/shizuku/logs/routeA-qemu-r4.log` → `check-routeA-log.py` **RESULT: PASS**
  （9× `[gl] W sink-lock(target)=-1 e=35`，0 panic/0 ABORT/0 PAIR-REUSE）。
- **审查状态（2026-12-27 当时）**：sink-lock 是 4 行语义的新修复，本次仅经离线源码追踪 + QEMU 预演；
  尚未获两名独立审查 ACCEPT，也**尚未推真机**（2026-12-27 adb 无设备）。真机复验前按 §6
  「先审查再执行」与 `handoff/RUNBOOK-SHIZUKU-ROUTE-A.md` §0.2 重新取得授权/审查。
  Route A 12-26 的那次真机执行是在用户明确豁免审查与授权下完成的（RUNBOOK §9）。
- **2026-12-29 更新**：sink-lock 修复已获**两名独立审查 ACCEPT**（各两轮 + 最终确认），并与 A2 合并在
  一次真机运行中执行（`handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §8、`notes/EVIDENCE.md` §九·三十九）。
  **注意**：该 boot 内核从未发起 suspend ⇒ 12-26 的 freezer 触发路径**未在真机重放**，仍待验证。

## 8. 2026-12-30/31：A3 计划（S12）文档与计划级审查状态

- 新增/更新（**仅文档，未改任何代码**）：
  - `work/diag/shizuku/PLAN-A3-FAKECRED.md`（S12 v4，984 行 / sha256 `b1c38fc2…`）：A3 唯一现行计划
    （13 对 pair / 13 次 walk、PRV 0x700→0x7E0 条件宏迁移、`PERM_W1B` 清 `maps[0]`、窗口严格 `S..S+63`、
    `CapEff` 低 12 位 `0x9C7`、Phase 0–4 门与真机手册增量）。
  - `work/diag/shizuku/FIX-DESIGN-A3-BB.md`：加 superseding 注记（`BLOCKED` 只对 D2/D4 成立，现行 = S12 非阻塞）。
  - 历史输入一并入库：`FIX-DESIGN-A3-B1.md`、`PLAN-A3-REVIEW.md`、`REVIEW-A3-{PLAN-A,PLAN-B,FINAL-A,FINAL-A2,FINAL-A3,FINAL-B,FINAL-B2,FINAL-B3}.md`。
- **审查状态**：计划级双人独立审查（机制 `ReviewerS12Mech` / 安全就绪 `ReviewerS12Safe`）三轮：
  首轮双 REJECT（QEMU `ctx` 假 FAIL、Phase 1 门 2 矛盾、`GL_PERM_SHELL_TYPE` 未定义等）→ 返修 →
  复审、pin 确认、终稿（`b1c38fc2…`）均**双 ACCEPT**，见计划 §13。
  **计划级 ACCEPT 不替代 Phase 3**：实现后须对实际 diff + 4 个产物 sha256 + QEMU `RESULT: PASS` 日志重新双审。
- 二进制/QEMU/真机：**无**（本轮只读核查 + 文档）。证据 `notes/EVIDENCE.md` §九·四十。
