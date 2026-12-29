# PROGRESS：2026-12-17 真机 r1 → panic；审查；r2 修复方案与实施

> **历史记录（2026-12-17）**：本文件描述 r1 panic 后的状态与 R2 修复；r2–r7 已执行（r2–r4 clean failure、r5–r7 首轮 walk panic），**r8 于 2026-12-19 全链成功**。当前状态见 `handoff/README.md` §0、`handoff/RUNBOOK-R8.md`、`notes/EVIDENCE.md` §九·三十五。

详细时间线与本轮产出（供 Claude Code 接管时快速对齐）。权威证据见
`notes/EVIDENCE.md` §九·三十三 与 `notes/CURRENT-STATE.md` §七。

## 1. 时间线（2026-12-17，CST）

- 16:22:10 用户请求重启设备（`shutdown,userrequested,1797495730`）；新 boot_id `af6a1f7a-…`。
- 17:43:58 USB adb 上线（serial `HJS5T18A24021273`）：shell uid=2000、SELinux Enforcing；
  `/data/local/tmp/gl` sha `e30ab…`（`ghostlock-dev-unix-null`）；无 marker/proof/gl 进程。
- 17:44:36 启动唯一一次 full：
  `cd /data/local/tmp && rm -f full-v8-r1.log full-v8-r1.pid && nohup ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >/data/local/tmp/full-v8-r1.log 2>&1 & sleep 0.3; echo "PIDFILE=$(cat ... 2>/dev/null)"; ps -A | grep " gl" | grep -v grep`
  （无 `setsid`；`&` 把 `cd && rm && nohup ./gl` 整串放异步子壳）。0.3s 后主 pid 10503 +
  ~780 个 gl 子进程。
- 17:45:55.98 设备日志最后一次 checkpoint：size 6289（之后 panic 时内容全零）。
- 17:46:10 启动
  adb shell 返回（阻塞 94s）；17:46:15 adb 无设备；17:46:22 新内核启动（17:47:01 uptime 38.9s）；
  17:46:26 boot reason 记为 `kernel_panic,fatal_exception,1797500786`；17:46:56 USB 重新出现；
  新 boot_id `d7a9ef4d-786d-48da-809a-8da1e8a2613a`；`sys.resettype=abnormal:AP_S_PANIC`。
- 17:49 拉取设备日志（6289 字节全零）到 `work/tmp/devpull/full-v8-r1.devicefile`；
  确认重启后无 marker/proof/gl 进程；设备正常。
- 17:53-18:06 两名新审查员（reviewer-capture / reviewer-kernel）审查 `DEVICE-PLAN-V9.md`，
  给出 REQUIRED CHANGES。
- 18:10 一次无害的 tail 延迟测试因我自己脚本的阻塞 `readline()` 挂起（只有 8 行却等 12 行），
  被取消；已清理临时文件；设备未重启（boot_id 未变），期间**没有运行 exploit**。
- 18:21-18:22 用修正的脚本重做无害测试：
  * `adb exec-out "tail -n +1 -f"`：209 行（READY+8 paced+200 burst）host raw 与设备文件
    `cmp` BYTE_IDENTICAL；paced 延迟中位 **21.7ms** / max **23.4ms**。
  * `setsid` 启动形态：adb shell **0.031s** 返回；6s 后 detached 进程仍写日志。
- 18:29-18:31 两审查员复核修复方案 `DEVICE-FIX-PLAN-R2.md`：条件性 ACCEPT，列出小修
  （RC-A1/B1/B2/D1、R1-R4）；已并入方案。
- 18:32 实施并重建：
  * `ghostlock.c`：/proc/slabinfo 回退 + device fail-closed guard + 保存 pre total/objects +
    设备跳过 tight-spray 后纯诊断 report + abort 移到 hwfd 门前；
  * `glstage.c`：pre-walk 200ms（设备目标）；
  * `Makefile`：设备目标加 `-DGL_PREWALK_DELAY_MS=200`，新增 `ghostlock-scap-null-d200`；
  * 新 sha 见下；`verify-offsets.py` 通过（rebuilt-kernel layout matches）。
- 18:33 用 `scripts/device-capture.py` 做最终无害自检（独立文件）：
  READY+8 paced+200 burst = 209 行；**BYTE_IDENTICAL**；延迟中位 **29.4ms** / max **37.4ms**；
  SIGTERM 收尾正常（interrupted=True, rc=-15, 1800 bytes/209 lines）；临时设备文件已删除。
- 18:32-18:52 QEMU 回归（`work/tmp/run-v10-qemu.sh`）：
  * `scap-null-v10-r1` **SUCCESS**（601s；guard `mm slabs 71 -> 70 ok=1`；`hit_copy=frag`；
    `HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、`B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4`、
    `CLEANUP(bootid-restore)`；无 panic）。日志 `work/logs/scap-null-v10-r1.log`。
  * 原脚本的 r2 被取消（r1 已覆盖 guard 变更）；改为只跑 **d200**（`work/tmp/run-v10-d200.sh`）→
    **SUCCESS**（349s；guard 72→71 ok=1；hit_copy=frag；marker stage=1）。`work/logs/v10-qemu-stats.txt`
    现有 r1 与 d200 两行。
- 18:40-18:46 文档/证据更新 + 本 handoff（初版）。
- 18:49 reviewer-kernel 最终复核：**ACCEPT**（已实施代码 / 构建 / QEMU r1）；2 个前置项：
  runbook 在启动 tail 前必须建 0 字节日志文件；d200 必须 SUCCESS。已按它的非阻塞建议修正
  ghostlock.c 的 4 处旧注释、runbook 的日志创建步骤、capture 脚本 ts 模式（`"w"` 与 raw `"wb"` 一致）。
- 18:53 QEMU `d200` **SUCCESS**（349s；guard `mm slabs 72 -> 71 ok=1`；hit_copy=frag；
  marker stage=1；HKIP-PASS/write2/3/CLEANUP；无 panic）。
- 18:56 注释更正后重建：dev `a8c7e28e…`、scap-null `1425e74d…`、d200 `f37678cd…`；
  与 18:32 构建的 `.text`/`.rodata` 完全相同（仅 DWARF 行号差异）。
- 18:57 reviewer-capture 最终复核：**ACCEPT**（无阻塞项；可进入 r2）。其非阻塞建议已应用：
  READY 改为轮询循环 + `head -1` 校验、runbook 补 `command -v setsid`、重连说明改为新输出文件 +
  偏移合并、DEVICE-FIX-PLAN 的旧句（guard=0 语义/启动建空文件）已同步。
- 18:56-18:58 捕获自检 2（ts 模式 `"w"`）：65 行 BYTE_IDENTICAL；raw 首行 READY；ts 首行
  `# capture start`；设备临时文件已删；设备未重启。
- **最终状态：两位审查员 ACCEPT，QEMU r1/d200 SUCCESS，自检通过；r2 就绪（下一轮执行）。**

## 2. r1 的证据与判读

- 设备日志：`/data/local/tmp/full-v8-r1.log` created 17:44:36.18、size 6289、
  mtime 17:45:55.98；panic 后全零（f2fs 只恢复 checkpoint；数据页未落盘）。
  已 pull 到 `work/tmp/devpull/full-v8-r1.devicefile`。
- 重启原因：`persist.sys.boot.reason.history = kernel_panic,fatal_exception,1797500786`
  （=17:46:26）；`sys.boot.reason`/`last` = `kernel_panic,fatal_exception`；
  `sys.resettype = abnormal:AP_S_PANIC`；`ro.boot.bootreason = abnormal`。
- 无成功标记：无 `.gl-boot-once`（两处）、无 `proof-uid0.txt`、无 `B_PROOF_MARKER` 证据
  （host 无捕获）；容器日志 `work/logs/dev-v8-full-r1.log` 只有 header，**header 有误**
  （漏 `nohup`；写了不存在的 "Host capture below"）。
- 审阅结论：
  * 最可能 panic 点 = 第一次 PI walk（probe write 的 `sched_setattr`）；carrier/futex 路径已由
    carrier-only 证明，ksnitch/ballast 早期已过（6289B ≈ `DIAG after target emptied (tight)`）。
  * 首要根因候选 = **回收 miss / 目标页不是我们那页**：设备 `/proc/slabinfo` 可读
    （`mm_struct 396 396 896 36 8 : slabdata 11 11 0`），但 sysfs 被拒；旧 guard 在设备上
    FAIL-OPEN。真机后台分配/CPU2(A55)/负载可能破坏 v8 fixed-geometry 假设。
  * 次级 = mcast 运行时几何/结构；静态逐帧复核自洽（D_c=0x248、D_W=0x1f0、off=0x58）。
  * QEMU g4 曾出现 guard ok 8/8 但仍 4/8 首写 panic ⇒ guard=1 也不证明目标页归属。
  * 需记录 `tight spray: af_unix=N`（旧设备日志 512；N=0/很小则归属未证实）。
  * `E-0x1d0` 是 HLK-AL00 参考，不是 HMA；HMA 静态 E-0x1f0；不要据此改 `GL_WAITER_OFF`。

## 3. 本轮代码/工具变更

- `exploit/tools/ghostlock.c`
  * globals：`g_last_mm_total`、`g_last_mm_objects`、`g_mm_total_pre_spray`、`g_mm_objects_pre_spray`。
  * `GL_DEVICE_BUILD` 下新增 `struct mm_slabinfo` / `mm_slabinfo_read()` / `mm_slabinfo_field()`：
    缓存 fd 读 `/proc/slabinfo`，解析 `mm_struct` 行（active_objs/num_objs/objsize/objperslab/
    pagesperslab/active_slabs/num_slabs）；`slab_sysfs()` 在设备下走它；`report_mm_cache()` 设备下
    单次读并保存 total/objects；QEMU 下仍读 sysfs（行为不变）。
  * guard 设备分支：`mm_slabinfo_read` 后 `pre>0 && post>0 ? post<pre : 0`（fail-closed）；
    打印 `discard guard: mm slabs A -> B ok=?` 与 `total_objects/objects`。QEMU 分支保持原逻辑。
  * guard 的 `ABORT-NO-DISCARD` 检查移到 probe 的 `if (g_gl_mm_b && hwfd >= 0)` 之前
    （guard=0 不依赖第二道门就 exit(3)）。
  * 设备 build 跳过 tight-spray 与第二次 burst 之间的纯诊断 report：`DIAG after seed drain`、
    `after drain`、`target slab emptied first`、`after blanket release`、`after wave release
    (pre-spray)`、`after shrink`；保留 guard post、`DIAG after target emptied (tight)`、
    `after spray`、`late slab count`。
  * 更新旧注释（/proc/slabinfo 在设备可读；sysfs 被拒；num_objs 是 cache-wide）。
- `exploit/src/glstage.c`
  * `gl_write_common`：在 `carrier landed …; triggering walk` 打印之后、`sched_nice()` 之前，
    `#ifdef GL_PREWALK_DELAY_MS` 下 `if (verbose) { fflush; usleep(200ms); }`（自然位于
    `g_carrier_only` 的 `return 1` 之后）。
- `exploit/Makefile`
  * `ghostlock-dev-unix-null` 加 `-DGL_PREWALK_DELAY_MS=200`。
  * 新增 `ghostlock-scap-null-d200`（= scap-null + `-DGL_PREWALK_DELAY_MS=200`）。
- `scripts/device-capture.py`（新）：见 RUNBOOK-R2。
- `exploit/include/geom.h`、`work/diag/GEOMETRY-DEVICE-2026-12-14.md`：E-0x1d0 归属更正。
- 文档：`work/diag/DEVICE-PLAN-V9.md`（更正+归档）、`work/diag/DEVICE-FIX-PLAN-R2.md`（新增）、
  `work/diag/DEVICE-RUN-PLAN-A.md` §0.12.2、`notes/EVIDENCE.md` §九·三十三、
  `notes/CURRENT-STATE.md` 顶部 + §七。
- 未改：`exploit/tools/ksnitch.c`（本轮未动）、offsets、`GL_WAITER_OFF`/`GL_CARRIER_LEN`。

## 4. 新二进制 sha

| binary | 18:32 构建（QEMU 证据） | 18:53 重建（当前磁盘；仅注释改动） |
|---|---|---|
| `ghostlock-dev-unix-null` | `516d8fbcf87238e77c50674d3d527cbe7e17e31a45b22803f154e77a67175081` | `a8c7e28ecdcff0afefed33f65e6d2da438b53510b7b1e0eb7a1ba9417d1af850` |
| `ghostlock-scap-null` | `03d67a3ad00f3eac6faa33a5786d69dc2c0d6296db715c4576e3c674f148514d` | `1425e74d412de188302e1d48eb922f258b6591c4777d9f187c8b82b94e31c71e` |
| `ghostlock-scap-null-d200` | `3b7cfbca4518274361780cad207e4ee48e9fd2c2efe28c5161ad9d12eedab077` | `f37678cd0f6154d85bf0f9e76281fbbab019b3b2f72a176848efb9bd5f7961b2` |
| `ghostlock-scap-null-hkipneg` | `12f459fd6f6837f367a009d8c39a442f0742493004548f4df6ef890e276c1e9a` | 同左 |
| `ghostlock-scap-null-neg` | `a16b1ba03960e5493bb651cf0eca74ca726ee85e9bf6289f53b1a55f1b356dd8` | 同左 |

两套构建的 `.text`/`.rodata` 完全相同（仅 DWARF 行号因注释改动而不同）。
设备 `/data/local/tmp/gl` 当前仍是旧 `e30ab…`；r2 前需 push 当前 `a8c7e2…`（或 18:32 的 `516d8f…`，功能相同）。

## 5. 自检与回归结果

- 无害捕获自检（`scripts/device-capture.py` + 独立 `/data/local/tmp/gl-capture-selftest.log`）：
  209 行（READY + 8 paced + 200 burst）BYTE_IDENTICAL；延迟中位 29.4ms / max 37.4ms；
  SIGTERM 收尾正常；设备文件已删；未运行 exploit；设备未重启。
- QEMU `scap-null-v10-r1`：SUCCESS，601s，guard 71→70 ok=1，hit_copy=frag，完整成功链。
- QEMU `d200`：**SUCCESS**（349s，guard 72→71 ok=1，hit_copy=frag，完整成功链，无 panic）。
- `scripts/verify-offsets.py`：rebuilt-kernel layout matches build/layouts.json；设备 offsets
  差异为已知项（未改）。

## 6. 未完成/开放问题

1. d200 QEMU 回归已 **SUCCESS**（349s，guard 72→71 ok=1，marker stage=1）。
2. 最终复核：**两位审查员均 ACCEPT**（reviewer-kernel 18:49；reviewer-capture 18:57）；其前置项
   与非阻塞细化均已处理。
3. r2 真机尚未执行（本轮按要求停在这里）；新设备二进制（a8c7e2…）未 push。下一轮按
   `handoff/RUNBOOK-R2.md` 执行：push → 预检 → 空日志 → capture → READY → setsid 启动 →
   只读 host 日志 → 结束判定/记录。
4. r1 主机日志缺失（无法直接知道 panic 最后一行）；r2 才可判定是 reclaim 还是几何。
5. guard=1 仍不充分；`af_unix=N` 需记录；可能仍有页被抢/背景噪声。
6. 设备 runtime D_W=0x1f0 仍未被动态证明（静态自洽；若 r2 guard=1 且 walk 处 panic，
   下一步需考虑更安全的运行时校准/诊断，不要盲改 `GL_WAITER_OFF`）。
7. 设备稳定性：r1 panic 后由 boot reason 确认；USB adb 之前有掉线史，重连/重枚举要等并记录。
8. 成功后不 kill B/父、不 reboot、不清 boot-once；失败（clean failure）后可清理残留 gl 进程，
   但不清 marker（除非确认新 boot + 已获批准的下一次运行）。

---

## 2026-12-29：Route A + A2 合并真机运行（成功）

- 门：两名独立审查 ACCEPT（各两轮 + 最终确认）；QEMU `work/diag/shizuku/logs/routeA-perm-qemu-r2.log`
  → `check-routeA-perm-log.py` PASS；真机 `work/tmp/routea-perm-precheck-final.out` PASS。
- 结果：Route A 全链成功 + A2 `[route-a-perm] … W1=0 W2=0`；A2 生效证据 `dropbox … permissive=1`；
  walk/sink-lock 各 11、禁止项 0、设备无 panic。证据 `notes/EVIDENCE.md` §九·三十九、
  手册 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §8。
- 收尾：只读取证 → `adb reboot`（A2 后 `permissive_map.node` 指向 S 页，只能重启复位；
  不 kill exploit 进程、不 close/recv 喷洒 socket）。
