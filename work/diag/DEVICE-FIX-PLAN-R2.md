# 真机 v8 r2 修复方案（待两名审查队友复核）

日期：2026-12-17
前置：两位审查员（reviewer-capture / reviewer-kernel）对 `work/diag/DEVICE-PLAN-V9.md`
给出 **REQUIRED CHANGES**。本文件是逐项修复方案，**复核 ACCEPT 后才实施/真机运行**。

## 0. 问题结论（依据 r1 与审查）

- r1（17:44:36 启动）设备约 17:46:10 kernel panic（`kernel_panic,fatal_exception` /
  `AP_S_PANIC`，boot_id `af6a1f7a…`→`d7a9ef4d…`），无成功标记。设备日志 6289B 全零
  （f2fs 未落盘），主机未实时捕获，启动 `adb shell` 阻塞 94s。
- r1 panic 点最可能是**第一次 PI walk**（probe write 的 `sched_setattr`）。静态几何已由
  两名审查员独立复核：D_c=0x248、D_W=0x1f0 → `off=0x58`，与 `glstage.c` 断言一致。
- **首要根因候选：回收 miss / 目标页不是我们的页**。设备 `/proc/slabinfo` 可读，
  但 `/sys/kernel/slab/mm_struct/*` 被 SELinux 拒绝；`GL_FIXED_GEOM` 下 `cache_slabs()` 恒 -1，
  `report_mm_cache()`/guard 走 `slab_sysfs()`（sysfs）⇒ `slabs` 恒 -1 ⇒ **discard guard
  在设备上 FAIL-OPEN**（QEMU 是有效的 72→71）。真机背景负载/CPU2(A55) 可能破坏 v8
  fixed-geometry 的精确假设，未丢弃时 walk 会 panic。
- 次级候选：运行时几何/结构差异（静态自洽、概率较低）；HKIP/SELinux/f2fs 不参与首写。
- 设备日志 `tight spray: af_unix=N` 可能小于 QEMU 的 4096（旧设备日志见 512），N 偏低会降低
  reclaim 命中率；N=0/很小 ⇒ 即使 guard=1，“目标页归属”也未被证实（r2 判定表已含）。
- P3 事实修正（V9 的错漏）：
  * QEMU `ghostlock-scap-null` **同样** `GL_NO_KALLSYMS=1`，两者都用 `GL_LINK_*`；
    QEMU 常量来自 `build/System.map`，设备来自 `Image-hma.kallsyms`。
  * QEMU 目标**显式** `GL_TASK_HKIP_INDEX_OFF=0x6F0`、`GL_DEVICE_CLEANUP=1`；设备为
    `0x5f8`；设备另显式 `GL_OFF_MM_TOTAL_VM=0xC8`/`REAL_CRED=0x7a8`/`CRED=0x7b0`/
    `MM_OWNER=0x328`，QEMU 用默认 `0xB8/0x8a0/0x8a8/0x318`。
  * `ghostlock-dev-unix-null` **没有** `GL_XATTR_DIR`（默认 `/tmp/xattrspray`），且
    `GL_FORCE_UNIX_SPRAY=1`，xattr 关闭。
  * `GL_KS_WAIT_MS`：设备 3600000ms（1h）；QEMU 默认 1500000ms（1500s）。
  * 设备 `/proc/slabinfo` 可读（`mm_struct 396 396 896 36 8 … : slabdata 11 11 0`）；
    `/proc/buddyinfo`、`/proc/kpageflags`、`/sys/kernel/slab/*` 被拒；`/proc/zoneinfo` 可读。
  * 设备运行上下文：真 HHEE/HKIP（QEMU hhee=0）、设备 #1 clang 内核 vs QEMU #13 gcc 重建、
    8 核 big.LITTLE（`GL_GROOM_CPU=2` 为小核）、后台 Android 进程持续分配/释放 mm_struct、
    LMKD/OOM、f2fs、5.7GB vs 2GB。
- 文档事实更正：`E-0x1d0` 是 **HLK-AL00 参考值**，不是 HMA；HMA 静态值 E-0x1f0，
  不据此改 `GL_WAITER_OFF`。r1 实际启动命令含 `nohup`（无 `setsid`），`&` 作用于
  `cd && rm && nohup ./gl` 整串；gl 的 `setvbuf(stdout,_IONBF)` 使其输出逐次 write；
  主机 `.raw` 当时未启用。

## 1. 修复 A（必做）：日志捕获与启动

### A1 启动命令（修正异步子壳阻塞）
```sh
# 先确认: adb -s SERIAL shell 'command -v setsid'
adb -s HJS5T18A24021273 shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r2.log 2>&1 &'
```
- `&` 只作用于 `setsid ./gl`；`cd` 用 `|| exit 1`；不把 `&&` 链整体放后台。
- host 侧作为后台任务执行，不等待返回；设备写仅 `/data/local/tmp`。
- 预演（无害）：`setsid sh -c 'echo start; sleep 8; echo still-here' </dev/null >>/data/local/tmp/gl-capture-selftest.log 2>&1 &`，
  确认 adb shell <2s 返回、8s 后两行都在、shell 退出后进程仍活。

### A2 捕获脚本（低延迟、原始字节、可超时）
- 新增 `scripts/device-capture.py`（host）：
  - `adb -s SERIAL exec-out "tail -n +1 -f /data/local/tmp/gl-full-r2.log"`；
  - 用 `select`/带超时的非阻塞读，**禁止无超时阻塞 `readline()`**（本轮测试挂起的原因）；
  - 逐块/逐行写 `work/logs/dev-v8-full-r2.raw`（原始字节）与
    `work/logs/dev-v8-full-r2.log`（带 host 时间戳），每行 flush；记录 adb 退出码、
    stderr、开始/结束时间；
  - 作为受管后台作业运行，**不设 harness 90s 超时**；捕获的存活与 exploit 解耦。
- **启动顺序（RC-A1）**：先用一条 adb 命令 `rm -f /data/local/tmp/gl-full-r2.log; : > /data/local/tmp/gl-full-r2.log`
  （删旧并建 0 字节空文件；tail 必须能打开已存在文件）；再启动 host capture；再追加
  `[host] CAPTURE-READY <ts>`，该行必须是新文件第 1 行；host 5s 内轮询看到它才启动 gl（gl 用 `>>`
  追加）；否则不启动。
- 启动前完成全部元数据采集（sha、boot_id、uptime、boot reason、marker、残留进程、
  meminfo、/proc/slabinfo）。**启动后到捕获结束前不发任何 adb shell/ps/cat/stat**
  （避免额外 mm_struct 噪声影响 fixed-geometry 窗口）。
- 脚本语义（R4）：`select` 的每次读超时只表示 idle，**不退出**；仅 adb EOF/退出才结束（或总上限到点）；
  记录静默时长；READY/EOF 时 fsync；总上限设 ≥3h（B/A 两个 ksnitch 子进程各可等 1h，加 groom/喷溅/收尾）。
- 自检（独立文件 `/data/local/tmp/gl-capture-selftest.log` + 独立 capture）：
  * 无害 writer 用 POSIX 循环写 8 行（1Hz）+ 一次 200 行 burst，保存 writer pid；
  * 记录到达延迟（验收线：**max <100ms 且 < GL_PREWALK_DELAY_MS/2 = 100ms**；只有最后一次、需复核的备选才改直连）；
  * host raw 与设备文件用 `adb -s SERIAL exec-out cat`（带 timeout）逐字节/行数比对；
  * 另测 writer 被 `kill -9` 时 host 已收到既有行；清理探针文件与进程；
  * 全程使用与 r2 完全相同的命令串。
- 选型说明：保留“gl 写设备文件 + host tail”而非“gl 直接 exec-out”，因为
  (a) adb/host 断连只死 tail，gl 继续写文件（可重连 tail 续读）；(b) gl 的 1 个长驻
  tail 是可控噪声；末行丢失风险由修复 C 的 pre-walk 延迟兜底。若自检延迟不达标改用直连。

### A2.1 已做的无害实测（2026-12-17 18:21-18:22，未运行 exploit）
- `adb -s SERIAL exec-out "tail -n +1 -f <log>"` 管道：host 逐行落 raw+时间戳；
  8 条 paced 行 + READY + 200 行 burst，共 209 行；host raw 与设备文件 `cmp` **BYTE_IDENTICAL**；
  paced 行从 host 发起 `adb shell echo` 到 host 收到行的延迟：中位 **21.7ms**、最大 **23.4ms**
  （包含 adb shell 启动往返），200 行 burst 一次到达。toybox `tail -f` 满足 <100ms 目标。
- 启动形态实测：`adb shell 'cd /data/local/tmp || exit 1; setsid sh -c "echo start; sleep 6; echo still-here" </dev/null >>/data/local/tmp/gl-setsid-test.log 2>&1 & echo STARTED'`
  host 端 `adb shell` **0.031s 返回**；6s 后设备文件含 `start`/`still-here`，无残留进程。
  说明 A1 命令形态可用；预演清理了临时文件。

### A3 结束条件/收尾
- 成功：host raw 出现成功判据后停止 capture（只 kill host tail），不 kill B/父、
  不 reboot、不清 boot-once、不重跑同 boot。
- clean failure（`ABORT-NO-DISCARD` / `REFUSE` / leak abort / `carrier FAILED` /
  gl 退出/park）：设备在线时记录并停，不自动重试。
- panic：capture 流结束 + USB 设备消失；等待重新枚举，记录 boot_id/uptime/boot reason。
- capture 流单独死亡但设备在线：不是 panic；记录后可在确认设备状态后按已收偏移重连 tail，
  不得据此判设备状态。
- 超时：host capture 不设短超时；另设整体上限（≥2×GL_KS_WAIT_MS=2h）与静默记录；
  ksnitch 子进程等待上限 1h/进程。

## 2. 修复 B（必做）：/proc/slabinfo 回退 + 设备 guard fail-closed

- `exploit/tools/ghostlock.c` 的 `slab_sysfs(const char *field)`（约 874-887）：
  sysfs `/sys/kernel/slab/mm_struct/<field>` open/read 失败时，回退解析 `/proc/slabinfo`
  的 `mm_struct` 行：
  `mm_struct <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables ... : slabdata <active_slabs> <num_slabs> <sharedavail>`
  - 映射：`slabs`←`num_slabs`；`total_objects`←`num_objs`；`objects`←`active_objs`；
    `objs_per_slab`←`objperslab`；`pages_per_slab`←`pagesperslab`；
    `partial`/`objects_partial`/`cpu_slabs` 保持 -1。
  - **不映射 `object_size`**（RC-B2）：`/proc/slabinfo` 的 `objsize` 是 `s->size`（896），sysfs
    `object_size` 是 `s->object_size`（864），语义不同；当前无调用者，不要混用。
  - 本内核 `get_slabinfo()` 中 `active_slabs==num_slabs==Σ node_nr_slabs`，与 sysfs
    `slabs`（SO_ALL）同源（`build/Code_Opensource/kernel/mm/slub.c:5562-5572,6330-6347`）。
  - 不改 `cache_slabs()` 与 `GL_FIXED_GEOM` 几何；只在既有 `slab_sysfs` 调用点发生新读：
    `report_mm_cache("DIAG before fixed release window")`（pre）、tight spray 后 guard 的
    `post = slab_sysfs("slabs")`、late slab count；**不在 release→spray 临界窗口新增读取**。
- guard 块（约 4692-4708）：
  - 采样点不变：pre=`g_last_mm_slabs`（来自 before release window 的 report），post=spray 后。
  - 设备 build（`GL_DEVICE_BUILD`）**fail-closed**：`pre<=0 || post<=0 || post>=pre` ⇒
    `g_reclaim_ok=0`；QEMU 行为不变（sysfs 优先；读不到时保留原 fail-open 以免回归差异）。
    **语义**：`guard=0` = 本次采样未观察到 slab 数下降（可能未丢弃，也可能后台分配造成假失败），
    安全中止；`guard=1` 也不证明目标页属于我们（需结合 `total_objects`/`af_unix=N`）。
  - 打印真实的 pre/post 与 total_objects/objects，供 r2 判定。**为此需在 report_mm_cache 额外保存
  `g_last_mm_total`/`g_last_mm_objects`**（现在只存了 `g_last_mm_slabs`）；否则不能声称打印 pre 的 total/objects
  （RC-B1）。
  - `g_reclaim_ok=0` 时走既有 `[groom] ABORT-NO-DISCARD … exit(3)`（约 5056），不进 walk。
  （非必须加固：把 `if (!g_reclaim_ok)` 的 abort 提到 `if (g_gl_mm_b && hwfd >= 0)` 之外，
  使 fail-closed 不依赖后面的 slide 检查第二道门。）
- 验证：
  - 重建设备目标 `ghostlock-dev-unix-null`（新 sha 记录）与 QEMU `ghostlock-scap-null`；
  - QEMU 正向回归（`scap-null-v9` 形式，至少 1-2 次）：guard 仍 72→71 ok=1、全链成功、
    无 panic；负向目标照旧可编译；`python3 scripts/verify-offsets.py` 110/110；
  - 解析器用设备实测 `/proc/slabinfo` 样例行（`mm_struct 396 396 896 36 8 … slabdata 11 11 0`
    ⇒ slabs=11, total_objects=396）做单元自检；
  - 记录新二进制 sha；r1 的 `e30ab…` 作废，r2 用新 sha。
- 局限（如实写入判据）：guard 只能看 mm cache slab 数，不能证明目标页被我们的 spray 拿走
  （QEMU g4：guard ok 8/8 仍首写 panic 4/8）。guard=0 = 本次采样未观察到 slab 下降（可能未丢弃，
  也可能后台分配假失败）；guard=1 + 首写 panic ⇒ 仍需区分 geometry / 页被抢。

## 3. 修复 C（建议，待复核）：pre-walk 诊断延迟

- `exploit/src/glstage.c` `gl_write_common`：在 `carrier landed …; triggering walk` 打印
  （+fflush）之后、`sched_nice()` 之前，加
  `#ifdef GL_PREWALK_DELAY_MS usleep(GL_PREWALK_DELAY_MS*1000); #endif`（放在 `g_carrier_only`
  的 `return 1` 之后）。
- 设备目标加 `-DGL_PREWALK_DELAY_MS=200`；另加 QEMU 回归目标
  `ghostlock-scap-null-d200`（同 scap-null + `-DGL_PREWALK_DELAY_MS=200`）跑 1-2 次正向，
  确认延迟不改变 gl_write 链/时序。总开销约 200ms×~7≈1.4s。
- 安全性：waiter 线程在用户态自旋、无新 syscall；main 睡眠不改 waiter/futex 状态。
- 若复核认为不需要，可不加；捕获改用直连流时同样可选。

## 4. 修复 D（必做）：文档/注释更正

- 更新 `work/diag/DEVICE-PLAN-V9.md` 的 P3/P2/§1 事实（按 §0 逐条修正），并注明已被本文件取代；
  P1.2 归因改为：`&& ... &` 把整串放异步子壳，子壳持 pty/pipe 等待 gl；setsid 不关闭子壳 fd。
  r1 命令证据存在矛盾（host header 省略 nohup；实际 launch transcript 含 nohup、无 setsid）——
  在 EVIDENCE 中如实记录，不改旧日志；旧 DEVICE-RUN-PLAN-A 中“设备读不到 slabinfo/guard 不可观测”
  的段落标注已过时（/proc/slabinfo 可读，回退后可 fail-closed）；`ghostlock.c:891` 的
  “num_objs is a per-slab figure” 注释改为 cache-wide；
- `exploit/include/geom.h`、`work/diag/GEOMETRY-DEVICE-2026-12-14.md`：明确 E-0x1d0 是
  HLK-AL00 参考，不是 HMA；不要据此改 `GL_WAITER_OFF`；
- `ghostlock.c` 中“/proc/slabinfo 0600、sysfs 全拒”等旧注释改为“/proc 可读、sysfs 被拒”；
- 记录 r1 结果与 r2 协议到 `notes/EVIDENCE.md`、`notes/CURRENT-STATE.md`、
  `work/diag/DEVICE-RUN-PLAN-A.md` §0.12.2。

## 5. r2 执行协议（修复 ACCEPT 后）

1. 实施修复 B/C + 构建 + QEMU 回归 + verify-offsets；得到新设备 sha。
2. 设备预检（启动前）：sha、boot_id、uptime、boot reason、marker、残留 gl、meminfo、
   /proc/slabinfo mm_struct 行；确认无 marker（有则停止，不擅自清）。
3. 运行 A2 自检（独立文件；带超时；字节比对；延迟记录）；清理。
4. 启动 capture（`gl-full-r2.log`）→ READY 握手 → 以 A1 命令启动 gl；记录 host 时间；
   捕获期间不发任何设备命令。
5. 结束按 A3 判定；记录 boot_id/uptime/boot reason/主机日志；不自动重试。
6. r2 后第一步按判定表（RC-D1 补全）：
   - host raw 第 1 行应为 `[host] CAPTURE-READY`，第 2 行起为 `[gl] syms: disabled…`；
   - 先看是否过 `spray done`；未过则看最后 `[ks]/[reclaim]/[groom]` 行与 guard/af_unix/ksnitch；
   - **guard 必须为真实数值**（`[groom] discard guard: mm slabs A -> B ok=?`，非 -1/非 UNAVAILABLE）；
     若仍 UNAVAILABLE，视为 B 未生效的 build 故障，停止分析，不用该 run 判几何；
   - 若 `ok=0`：应见 `[groom] ABORT-NO-DISCARD` 且没有 `[gl] carrier landed`/walk；优先修 reclaim；
   - 若 `ok=1`：记录 `tight spray: af_unix=N`；N=0/很小则“目标页归属”仍未被证实，按非充分处理；
     检查 pre/post `total_objects` 是否同步下降≥36（一个 slab），只掉 slabs 不掉 total 时可疑；
     注：`g_last_mm_objects` 需额外一次设备 /proc 读（见 B）。
   - 看 `[gl] W/O LOCK_PI`、`CMP_REQUEUE_PI=-1 errno=35`、`W WAIT_REQUEUE_PI=-1 e=110`；
   - **若有 CMP/WAIT 但无 `carrier landed`**：不能直接判几何；先核对 host 时间戳与捕获延迟，
     用直连 exec-out 或更长 pre-walk 延迟复测；**不要改 `GL_WAITER_OFF`**；
   - 若出现 `[gl] carrier landed on tid N; triggering walk` 但无 `sched_setattr(...)=0`：
     walk 内 panic；guard=1 只表示有 slab 被丢弃（仍可能页被抢），guard=0 先按 reclaim/观测问题分析
     （可能是后台假失败），不改几何；
   - 若 `sched_setattr=0` 后：继续看完整链 `[probe] write rc=0` → `[capture] … DRAIN-CAPTURE-OK` /
     `[probe] vsize(after)=… WRITE-LANDED` → `[gl] SLIDE-CHAIN …` → `write1` →
     `HKIP-PID0-VERIFY … PASS` → `write2/3 rc=0/0` → `B_PROOF_MARKER stage=1 uid=0 euid=0`；
     只看 `write rc` 不够；`sched_setattr` 非 0 是 `write FAILED`，不是 panic；
   - `ABORT-NO-DISCARD`/`REFUSE`/leak abort 是 clean failure；capture 单独断开不等于 panic。

## 6. 请两名审查员复核

1. A 的捕获/启动/自检/收尾是否已解决 M1–M7 与 RC1（尾行风险由 C 的 200ms 延迟兜底，
   是否接受“设备文件+tail+延迟”而非直连 exec-out）？
2. B 的回退与 fail-closed 是否正确、是否影响 QEMU 回归与 v8 临界窗口？
3. C 的 pre-walk 延迟是否安全、取值是否合适？
4. D 的事实更正是否准确、有无仍误导的地方？
5. 结论：ACCEPT / REQUIRED CHANGES（逐条）。

## 7. 实施与验证状态（2026-12-17 更新）

- **审查**：reviewer-capture 对 V9 给出 REQUIRED CHANGES（M1–M8、R1–R4）；reviewer-kernel
  给出 RC1–RC5；两者对本文修复方案复核后给出**条件性 ACCEPT**（“改完并记录新 sha/QEMU 回归
  后进入 r2”/“修完即可按 r2 协议执行”）。上述条件（RC-A1/B1/B2/D1、R1–R4）已并入本文件并实施；
  **对已实施 diff + QEMU 结果的最终复核尚待完成**。
- **已实施**：
  * `scripts/device-capture.py`（A）；
  * `ghostlock.c` 的 `/proc/slabinfo` 回退、`g_last_mm_total/objects` 保存、设备 fail-closed guard、
    abort 提前、设备跳过 tight-spray 后纯诊断 report（B）；
  * `glstage.c` 的 `GL_PREWALK_DELAY_MS=200`、设备目标与 QEMU `-d200` 目标（C）；
  * 本文档/`DEVICE-PLAN-V9.md`/`geom.h`/`GEOMETRY-DEVICE`/`ghostlock.c`/EVIDENCE/CURRENT-STATE/
    DEVICE-RUN-PLAN-A 的更正（D）。
- **新二进制 sha**（18:32）：
  `ghostlock-dev-unix-null` `516d8fbcf87238e77c50674d3d527cbe7e17e31a45b22803f154e77a67175081`；
  `ghostlock-scap-null` `03d67a3ad00f3eac6faa33a5786d69dc2c0d6296db715c4576e3c674f148514d`；
  `ghostlock-scap-null-d200` `3b7cfbca4518274361780cad207e4ee48e9fd2c2efe28c5161ad9d12eedab077`。
- **自检**（A2.1 后续）：`scripts/device-capture.py` 对独立设备文件实测 209 行 BYTE_IDENTICAL、
  延迟中位 29.4ms/max 37.4ms、SIGTERM 收尾正常；临时设备文件已删；未运行 exploit。
- **QEMU 回归**：`work/logs/scap-null-v10-r1.log` SUCCESS（601s，guard 71→70 ok=1，
  hit_copy=frag，marker stage=1，含 HKIP-PASS/write2/3/CLEANUP，无 panic）。
  `scap-null-v10-d200`：**SUCCESS**（349s，guard 72→71 ok=1，hit_copy=frag，marker stage=1，
  HKIP-PASS/write2/3/CLEANUP，无 panic）。
  * 注释更正后重建（18:53）：dev `a8c7e28e…`、scap-null `1425e74d…`、d200 `f37678cd…`；
    与 18:32 构建 `.text`/`.rodata` 相同（仅 DWARF 行号差异）。
  `scap-null` 第二轮未跑（r1 已覆盖 guard 变更，可按需补）。
- **设备状态**：仍为旧二进制 `e30ab…`；r2 前需 push 当前 `a8c7e28e…`（或 18:32 的 `516d8f…`，
  功能相同）并按 `handoff/RUNBOOK-R2.md` 执行。
- **最终复核**：reviewer-kernel **ACCEPT**（2 前置项：runbook 建空文件已修、d200 已 SUCCESS）；
  reviewer-capture 复核中。
