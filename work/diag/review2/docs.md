# 文档 ↔ 代码 ↔ 日志 三方一致性核对（T6，只读）

- 核对时间：2026-12-14 19:00 前后
- 核对者：docs（只读；未运行 QEMU、未连设备、未编译、未执行 scripts/）
- 核对对象：README.md、notes/*.md（13 份）、work/diag/*.md、git 工作区与最近 commit
- 证据口径：`work/logs/` 只做 `grep -n` / `grep -c` / `wc -l`，未整文件 cat
- 格式：`编号 | 严重度 | 断言(文件:行) | 证据核查结果 | 结论 | 修法`
- 结论三态：**成立** / **不成立** / **无法验证**

---

## 0. 一句话总结

三类问题都在，且第一类（文档数字互相打架）最严重：

1. **同一事实有 4 套数字口径**（成功率 4/7、5/7、5/9、2/7）散落在 8 份文档里，无一处标注统计区间；
2. **真机"4 次 panic"没有任何日志支持**——4 次里 1 次日志缺失、1 次设备未连接、3 次都在 `WAIT_REQUEUE_PI` 处停止且无 panic 字样；
3. **最新一次实验（S2 段，11 次运行，最后一次 19:03）完全没有任何文档记录**，而所有文档的最新时间戳都停在 18:40；
4. REVIEW-FIXES-A 的"已修"声明**代码上基本都成立**，但**声称的行号几乎全部漂移**，且 2 条是"半修"（H10、dead-macro）、1 条措辞不准（H11）；
5. 存在**"文档说交付的二进制 sha256"与实际磁盘上的二进制完全不同**（同一二进制 3 个 sha，全都不符现状）。

---

## 1. 关键数字交叉核对（优先级最高）

### D01 | 高 | 成功率"4/7 vs 5/7 vs 5/9"

- **断言 A**：`notes/CURRENT-STATE.md:48`
  「真机：配置下回收+零符号写 | ✅ QEMU 上用同一份源码与参数 **4/7 命中** | `gl-unixprobeq-r24..r30.log`」
- **断言 B**：`notes/CURRENT-STATE.md:89`、`notes/EVIDENCE.md:1028`、`notes/EVIDENCE.md:1058`
  「QEMU 上 **5/7 命中**：`gl-unixprobeq-r24/r26/r27/r29/r32.log`」
- **断言 C**：`work/diag/DEVICE-RUN-PLAN-A.md:40`
  「r24–r32 **5 命中 / 4 panic = 5/9**（旧计划误写 5/7）」
- **断言 D**：`notes/OPEN-PROBLEMS.md:700`「实测 4/7」、`work/diag/GUARD-DISCARD.md:5`「约 5/7」、
  `work/diag/FINDING-capture.md:67`「QEMU 4/7 命中」、`work/diag/progress-B.md:62/83/126`「5/7 / 那 2/7」
- **证据核查**：
  ```
  grep -c RECLAIM_HOLD work/logs/gl-unixprobeq-r{24,25,26,27,28,29,30,31,32}.log
  r24:1 r25:0 r26:1 r27:1 r28:0 r29:1 r30:0 r31:0 r32:1
  ⇒ r24–r30 区间：命中 4 / 共 7 = 4/7（成立）
  ⇒ r24–r32 区间：命中 5 / 共 9 = 5/9（成立）
  ⇒ "5/7" 在任何区间上都不成立（7 次里命中的最多是 r24–r30 的 4 次）
  ```
  未命中的 4 次（r25/r28/r30/r31）全部以 panic 结束：
  `work/logs/gl-unixprobeq-r25.log`（末行 `bootfail: func: process_panic_event`）、r28、r30、r31 同。
- **结论**：**不成立**（"5/7"这一写法在 3 份主文档里各出现一次，均为无口径的错值；4/7 与 5/9 都对但没人标区间）
- **修法**：全部统一成一句「r24–r30 = 4/7 命中；r24–r32 = 5/9 命中（5 命中 + 4 panic）」，并删掉其它 6 处 5/7/2/7 写法。

### D02 | 高 | 真机"4 次尝试全部 panic 重启"

- **断言**：`notes/CURRENT-STATE.md:49`
  「**真机：回收+零符号写** | ❌ **4 次尝试全部 panic 重启** | `dev-devprobe-r1..r5.log`」
- **证据核查**：
  ```
  ls work/logs/dev-devprobe*   ⇒ 只有 r2,r3,r4,r5（r1 不存在）
  work/logs/dev-devprobe-r2.log = 32 字节，内容仅 "adb: no devices/emulators found"
  grep -ci "panic" dev-devprobe-r{3,4,5}.log ⇒ 0 / 0 / 0
  grep -c "write stage" / "WRITE-LANDED" ⇒ 0 / 0（三份都没有）
  三份日志末行均为： [gl] W WAIT_REQUEUE_PI=-1 e=110
  ```
- **结论**：**不成立**。"4 次 panic"里的 4 次中：1 次日志不在磁盘上、1 次设备根本没连上、3 次都停在 futex 等待处、没有一次进入写阶段，也没有任何 panic 记录。
- **修法**：改成「真机 3 次运行（r3–r5）均停在 `WAIT_REQUEUE_PI`，未进入写阶段，无 panic 证据；r1 日志缺失、r2 设备未连接」。

### D03 | 中 | `mm_slabs 42→41`

- **断言**：`notes/CURRENT-STATE.md:38`「目标 slab 可被丢弃（独立探针，无 shrink）✅ `42→41`」、
  `notes/EVIDENCE.md:241/363`
- **证据核查**：`work/logs/groom2-r5.log:1000` `[g2] after filling 40 slabs slabs=42 total=1512` →
  `:1010` `[g2] after emptying the target slabs=41 total=1476` ✔ 数值与 `1512→1476` 完全一致
- **结论**：**成立**
- **修法**：无

### D04 | 中 | `scapq-r3` 三方一致

- **断言**：`work/diag/progress-A.md:31,38-44`「capture / _text / random_table 三方都 = 0x11a4a00000」
- **证据核查**：`work/logs/scapq-r3.log`
  ```
  :1151 [capture] xattr best index=127 changed=10
  :1162 [capture] FT.sched_class @payload+0x1530 = 0xffffff91adfcdca0 (sent 0xffffffd96d079800)
  :1163 [capture] kallsyms rt_sched_class=0xffffff91adfcdca0  MATCH (slide capture OK)
  :1165 [capture] leaked-link_rt=0x11a4a00000 (2MB aligned: 1)
  :1207 [gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
  ```
  文档引用的 5 行除 `:34` 的 `0xffffffd96d079800 -> ...` 被实际日志写成一行 `(sent ...)` 外，全部存在。
  第三项（random_table 减链接时值 = 0x11a4a00000）**日志里没有直接行**，是文档自己算的（`progress-A.md:41-42`）——属推算，非实测行。
- **结论**：**成立**（前两项有原文行；第三项是推算，文档已注明来源，可接受）
- **修法**：把第三项明确标成「推算，非日志原文」。

### D05 | 高 | `notes/` 份数与自检报警

- **断言**：`README.md:21`「`notes/`（共 **10 份**，见 `notes/INDEX.md`）」、`README.md:44`「只保留 **10 份**主文档」、
  `notes/INDEX.md:20`「从 74 份压到 **9 份**」
- **证据核查**：`ls notes/*.md | wc -l` = **13**；`notes/INDEX.md:1` 已被 commit `ffecc8d` 改成「13 份：以 `ls` 为准」✔
- **结论**：**不成立**（README 两处 + INDEX:20 仍写 9/10；且 `scripts/check-docs.sh:32` 阈值是 `> 12` 即报警，现在 13 份，自检本身会 WARN）
- **修法**：README:21/44 改成 13 份并指向 INDEX；INDEX:20 改成「压到 9 份，现为 13 份」；顺手把 `check-docs.sh:32` 阈值改为 13 或在文档里写明"允许 13"。

### D06 | 中 | `205184 个符号`、`29 次 MM_LEAKED`

- **断言**：`notes/CURRENT-STATE.md:44`「205184 个符号」、`:45/:86`「日志里共 29 次 `MM_LEAKED=`（不稳定，约 2/3）」
- **证据核查**：`wc -l work/ota/Image-hma.kallsyms` = **205184** ✔；
  `grep -h MM_LEAKED work/logs/dev-*.log | wc -l` = **29** ✔（16 份日志有，3 份为 0）
- **结论**：**部分成立** —— 205184 成立；29 次成立；但「约 2/3」无法从证据推出（16/19 份日志至少 1 次 ≈ 84%，而"单次尝试成功率"日志里没有尝试计数，算不出来）
- **修法**：「约 2/3」要么给出推导（哪 2/3），要么删掉只留"16/19 份运行至少泄漏 1 次"。

### D07 | 中 | `110/110 项偏移回归`

- **断言**：`notes/CURRENT-STATE.md:31`「110 项结构体偏移回归 ✅ | `scripts/verify-offsets.py`」（状态表里当"设备"项列出）
- **证据核查**：解析 `scripts/verify-offsets.py` 得到
  `EXPECT 58 + SIZES 5 + SYMBOLS 45 + SYMBOL_PREFIXES 2 = 110` ✔ 数字成立。
  但同文件 `:18` `VMLINUX = build/kout-arm64/vmlinux`、`:193-200` 已自行声明
  「it parses OUR rebuilt kernel … Never quote this result as device values」。
- **结论**：**部分成立**（110 这个数对；但它是**重建内核/QEMU 布局**的回归，不是设备）
- **修法**：状态表该行加注「QEMU 重建布局，非设备值；设备差 task -0xF8 / mm -0x10，见 REFERENCE-TABLE §6.0」。

---

## 2. REVIEW-FIXES-A.md 逐条"已修"核对

> 总览：**修的内容基本都在代码里**，问题集中在 (a) 行号大面积漂移、(b) 2 条只修一半、(c) 1 条措辞夸大将"编译掉调用"说成"编译掉函数"。

### D08 | 高 | H1：设备目标是否真带 `GL_S2_INTEGRATION`

- **断言**：`work/diag/REVIEW-FIXES-A.md:15`「四个设备目标全部加入 `-DGL_S2_INTEGRATION=1`（`ghostlock-dev`/`-dsym`/`-dev-nosym`/`-dev-unix-nosym`）」
- **证据核查**：`exploit/Makefile`
  - `:205` dev-unix-nosym ✔ 有 `-DGL_S2_INTEGRATION=1 -DGL_CARRIER_MCAST=1`
  - `:215` dev-nosym ✔
  - `:246` dsym ✔
  - `:254` dev ✔（但带的是 `-DGL_CHAIN_ORACLE=1 -DGL_SYSFS_ONLY=1`，**无** `GL_CHAIN_CRED`）
- **结论**：**成立**（4/4 都有）
- **补充（文档未提，重要）**：真机历史上真跑过的那个二进制是 `ghostlock-devprobe`（`Makefile:119-120`），它**没有** `GL_S2_INTEGRATION` / `GL_CARRIER_MCAST` / `GL_HKIP_*` / `GL_DEVICE_CLEANUP`，也**没有** `GL_CHAIN_CRED`；`strings` 里 `hkip pid0`=0、`HKIP-BYPASS-UNAVAILABLE`=0、`S2-`=0、`MCAST`=0（已核）。
  ⇒ 真机日志（dev-devprobe-r3..r5）**不能用来证明当前"设备目标"的任何行为**。所有拿 dev-devprobe 当"设备目标已演练"的表述都要加这条限定。
- **修法**：REVIEW-FIXES-A 的 H1 行补一句「真机历史二进制是 `ghostlock-devprobe`，不含 S2/HKIP，其日志不代表设备目标」。

### D09 | 中 | H2：第二段 burst 用 `g_xattr_payload`

- **断言**：`work/diag/REVIEW-FIXES-A.md:16`「`exploit/tools/ghostlock.c:4217-4221`」
- **证据核查**：实际在 `exploit/tools/ghostlock.c:4246-4248`
  ```c
  int burst_sends = 0;
  const unsigned char *burst_payload = g_xattr_payload ? g_xattr_payload
                                                       : aligned_payload;
  ```
  `:4217-4221` 是空行 + 「Deliberately NO diagnostics here」注释，与 H2 无关。
- **结论**：**成立（修复内容对，行号错）**
- **修法**：行号改为 `:4246-4248`。

### D10 | 中 | H4：`GL_SLOTS 8→16`

- **断言**：`:18`「`exploit/src/glstage.c:36`」
- **证据核查**：`exploit/src/glstage.c:36` `#define GL_SLOTS 16` ✔；
  实际最大槽位 `locks[GL_PAIR_COUNT - 1]`（`ghostlock.c:2296`），`GL_PAIR_COUNT=10`（`glstage.h:62`）⇒ 需要 10 ≤ 16 ✔ 余量成立
- **结论**：**成立**
- **修法**：无

### D11 | 中 | H6：ksnitch 按 MemTotal 扩窗

- **断言**：`:20`「`exploit/tools/ksnitch.c:354-355`（KS_LINEAR_MAX）、meminfo 解析块」
- **证据核查**：`ksnitch.c:355` `#define KS_LINEAR_MAX 0x400000000ull /* 16 GiB cap */` ✔；
  `:696-721` 读 `/proc/meminfo` `MemTotal`、与 range 取大、夹到 `KS_LINEAR_MAX`、按 slab 对齐 ✔
- **结论**：**成立**
- **修法**：无

### D12 | 中 | H10：`PR_SET_PDEATHSIG` + 按 RLIMIT 扫 fd

- **断言**：`:22`「S2 子进程加 `PR_SET_PDEATHSIG=SIGKILL`；exec 前关闭除 0/1/2 与交接 socketpair 外的全部 fd（**按 RLIMIT 上限扫，不再固定 1023**）| `:291-315`」
- **证据核查**：
  - `ghostlock.c:321` `prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);` ✔（S2 子进程）
  - `:327-336` `getrlimit(RLIMIT_NOFILE)` → `maxfd` → 循环 close ✔（S2 子进程）
  - **但** `:1229-1233` `child_close_inherited_fds()` **仍是** `for (int fd = 3; fd < 1024; fd++) close(fd);` 硬编码 1024；
    该函数被 groom 子进程 `:1294`、ksnitch 子进程 `:1780` 使用 —— 这两条路径**没改**
- **结论**：**部分修了**（"不再固定 1023"只对 S2 子进程成立；groom/ksnitch 子进程仍是固定 1024，与声明的通用措辞不符）
- **修法**：把 `child_close_inherited_fds()` 也改成按 RLIMIT 扫（复用 S2 的那段），或把声明限定为"仅 S2 子进程"。

### D13 | 中 | H11：`GL_CHAIN_CRED` 下编译掉 `gl_escalate`

- **断言**：`:23`「`exploit/tools/ghostlock.c:4876`」
- **证据核查**：实际 `:4903-4910`
  ```c
  int esc = -1;
  #if !defined(GL_CHAIN_CRED) && !defined(GL_CHAIN_ORACLE)
      if (wok == 0)
          esc = gl_escalate(...);
  #endif
  ```
  ⇒ 编译掉的是**调用**，不是函数：`exploit/src/glstage.c:525` 仍定义 `gl_escalate`，且
  `nm exploit/build/ghostlock-dev-unix-nosym | grep -c gl_escalate` = 1、`strings … | grep -c ashmem` = 13
  ⇒ 设备二进制里仍带着 ashmem/core_pattern 那套代码。
- **结论**：**部分成立**（行为达到目的：不再多 fork 一个故意 SIGSEGV 的 helper；但"编译掉 `gl_escalate()` 函数"这一措辞不成立）
- **修法**：改写成「编译掉 `gl_escalate()` 的**调用**；函数本身仍链入二进制（含 /dev/ashmem 路径）」。

### D14 | 高 | C2 修复带来的设备侧后果（文档未记录）

- **断言**：`REVIEW-FIXES-A.md:9`「重定向写之前先要求…`new_kmalloc16k_slabs>0`；否则不做任何盲写并 fail-closed」
- **证据核查**：`ghostlock.c:449-458` 确实先判 `g_s2_newslabs <= 0` → `S2-GUARD-FAIL` → `return -1` ✔ 修复存在。
  **但** `newslabs` 只在 `g_s2_slabs_pre >= 0` 时才算（`:581-584`），而 `g_s2_slabs_pre` 来自
  `kmalloc16k_slabs()`（`:245-248`，读 `/sys/kernel/slab/kmalloc-16k/slabs`）。
  设备上 `/sys/kernel/slab/*` 对整个 shell 域被拒（`notes/CURRENT-STATE.md:162` 记「全被拒」）⇒ 设备上 `newslabs ≡ -1`
  ⇒ **S2 在设备上恒定 fail-closed（不是"安全地不写"，而是"永远不可能可用"）**。
  而且 QEMU 演练目标也没拿到计数：`work/logs/s2v-r12.log:1163`
  「`[s2] prewarmed 64/64 pipes before the groom (kmalloc-16k slabs=-1)`」。
- **结论**：**不成立（这条门禁在设备上必然失败，文档把"fail-closed"写成了优点，没写"设备上恒不可用"）**
- **修法**：在 REVIEW-FIXES-A C2 行与 DEVICE-RUN-PLAN-A 的 G2 行补一句：C2 的判据依赖 `/sys/kernel/slab`，设备不可读 ⇒ S2 后端在设备上恒不可用，需换判据（例如用管道读回自证），否则整条设备链在 C2 之后就不可能通过。

### D15 | 中 | C1/C3/C5/C7 的行号全部漂移

| 条目 | 声明行号 | 实际行号（已核） | 修复是否成立 |
|---|---|---|---|
| C1 prewarm 定义 / 调用 / 释放后仅 resize | `:242` / `:2346` / `:486-500` | `:272`（`s2_prewarm_pipes`）/ `:2376`（调用）/ `:572-578`（仅 `F_SETPIPE_SZ`） | ✔ 成立 |
| C3 `gl_park_safe` 定义 | `:2260` | `:2290`（`static void gl_park_safe`） | ✔ 成立 |
| C3 失败路径 | `:4489`（S2 fail）/`:4710`/`:4837`/`:4845` | `:4512-4520`（S2 fail 实为 `for(;;) pause()`，**没用** `gl_park_safe`）/`:4740`/`:4867`/`:4875` | ✔ 成立（实现略异） |
| C5 boot-once 标记 | `:4570-4590` | `:4596-4623`（`O_CREAT|O_EXCL` + REFUSE + pause） | ✔ 成立 |
| C5/H3 proof 后 park | `:1720-1740` | `:1760-1767`（`for(;;) pause();` 在 `#ifdef GL_CHAIN_CRED` 内） | ✔ 成立 |
| C7 `sched_setattr` 返回检查 | `glstage.c:446-460` | `glstage.c:451-461` | ✔ 成立 |
| C7 `g_carrier_rc` | `:165`/`:239` | `glstage.c:165` 定义 / `:247` 记录 / `:454-455` 打印 | ✔ 成立（`:239` 不准） |
| Medium mcast 预创建 | `:193-212`/`:378` | `glstage.c:193` 与 `:209`（两个 `#ifdef` 分支各一份）/`:378`（`gl_write` 首行调用） | ✔ 成立 |

- **结论**：**修复全部成立，但 8 条里 7 条行号不可用**
- **修法**：REVIEW-FIXES-A 的"证据"列统一改成"符号名 + 当前行号"，并注明"行号以本次核对为准"；否则下轮审查又得重新定位。

### D16 | 中 | "死宏已在 Makefile 注记为无效果"

- **断言**：`REVIEW-FIXES-A.md:28`「`GL_HKIP_ONE_WRITE`/`GL_CAPTURE_MODE` 目前仍无使用，保留但**已在 Makefile 注记为无效果**」
- **证据核查**：
  - 代码里确实 0 使用：`grep -c GL_CAPTURE_MODE exploit/tools/ghostlock.c exploit/src/glstage.c` = 0 / 0；`GL_HKIP_ONE_WRITE` 同样 0 ✔
  - `GL_TASK_PID_OFF` 已从 Makefile 移除：`grep -c GL_TASK_PID_OFF exploit/Makefile` = **0** ✔
  - **但** `grep -ni "no effect|unused|无效果" exploit/Makefile` 只命中 `:12` 的 `-Wno-unused-parameter`；**没有任何死宏注记** ✘
  - 且 `GL_CAPTURE_MODE=1` 被写进 9 个目标（`:112,171,180,184,187,197,215,223,226`）——一个死宏被 9 处当作有效开关传递
- **结论**：**部分成立**（"移除 `GL_TASK_PID_OFF`"成立；"已在 Makefile 注记为无效果"**不成立**）
- **修法**：要么真的加注释，要么改声明为"未注记"；并考虑从 9 个目标里删掉 `-DGL_CAPTURE_MODE`。

### D17 | 高 | "以下目标全部重新编译通过"

- **断言**：`REVIEW-FIXES-A.md:33-35`「以下目标全部重新编译通过（无 error/undefined）：… 8 个目标」
- **证据核查**（不编译，只比 mtime）：
  ```
  exploit/build/ghostlock           12-14 07:48
  exploit/build/ghostlock-dev       12-14 18:38
  exploit/build/ghostlock-dev-nosym 12-14 18:38
  exploit/build/ghostlock-dsym      12-14 18:38
  exploit/build/ghostlock-dev-unix-nosym 12-14 18:39
  exploit/tools/ghostlock.c         12-14 18:55   ← 比所有二进制都新 16 分钟
  ```
- **结论**：**无法验证 / 部分不成立**（这份"构建证据"只对 18:38–18:39 那版源码成立；`ghostlock.c` 在 18:55 又被改过，其后的源码**没有**对应的构建证据；`ghostlock` 目标（README 复现用的那个）二进制是 07:48 的旧物）
- **修法**：构建证据写上"构建时刻 + 源码 SHA"；或在文档里明确"18:38 那版"。

---

## 3. git 状态与 commit 声称

### D18 | 中 | 55 项未提交

- **断言**（任务背景）：55 项未提交
- **证据核查**：`git status --short | wc -l` = **55** ✔
  - 已修改 15：`exploit/{Makefile,include/carriers.h,include/glstage.h,src/glstage.c,src/stamp.c,tools/ghostlock.c,tools/ksnitch.c}`、
    `work/diag/pipe/exploit/*`（6 项）、`work/diag/progress-A.md`、`work/diag/progress-B.md`
  - 未跟踪 40：`work/diag/*.md`（6 份新审查/计划）、`work/diag/mcarr-r{1..6}*`、`work/diag/review/`、`work/diag/stackcalc/`、
    `work/ota/Image-hma{,.kallsyms}`、`update_full_base.zip`、`.toolchain/`、`外援/*-answer.md`
- **结论**：**成立**
- **附带问题**：`update_full_base.zip`（4.9 GB）与 `work/ota/Image-hma`（未跟踪）都没进 `.gitignore`，会污染 `git status`。

### D19 | 高 | commit 声称的修复 vs 工作区现状

- **断言 1**：`ffecc8d`「修 H9(方向符号) + H12(设备脚本安全门)」
- **证据核查**：
  - **H12 ✔ 成立**：`scripts/device-run.sh:83-93` 现在要求 `--push` **且** `--i-have-permission` 双门，否则只 dry-run；
    注释 `:12-16` 写明"以前 --push 直接在真机执行"；`:81` 参数已改成两个独立 argv（`$RANGE_START $RANGE_END`）✔
  - **H9 部分成立**：`scripts/measure-carriers.py:158-176` 已按 "E−D、更浅 = D 更小" 重写，判据
    `reach = mcast_hi <= waiter_depth-0x58 and waiter_depth <= mcast_lo` ✔。
    **但同一文件命名/注释仍自相矛盾**：
    ```
    :144  mcast_hi = mcast_lo - 0x108   # shallowest byte (closer to E)
    :200  #define CAR_MCAST_PAYLOAD_LO  {mcast_lo}   /* shallowest byte reached */
    :201  #define CAR_MCAST_PAYLOAD_HI  {mcast_hi}   /* deepest byte reached */
    :164  print(f"... E-{mcast_lo} (deepest) .. E-{mcast_hi} (shallowest)")
    ```
    `:144` 说 `mcast_hi` 是 shallowest，`:201` 说它是 deepest，`:200` 说 `mcast_lo` 是 shallowest 而 `:164` 说它是 deepest。
    ⇒ **H9 那类"方向符号反了"的错误在命名层仍未清除**，只修了判据公式。
- **结论 1**：**部分成立**（H12 成立；H9 判据修了、命名/注释仍反）
- **修法**：`measure-carriers.py` 把 `_LO/_HI` 改成 `_SHALLOW/_DEEP`（或 `_NEAR_E/_FAR_E`），一次性消除方向歧义。

- **断言 2**：`3a1087a`「交付 `build/ghostlock-dev-unix-nosym`（sha256 cba65be8...）」、`progress-A.md:206`、`EVIDENCE.md:1344` 同；
  `work/diag/DEVICE-RUN-PLAN-A.md:4` 又写 `sha256 7c24c86c...`
- **证据核查**：
  ```
  sha256sum exploit/build/ghostlock-dev-unix-nosym
  = 540bcb7452cfe6d4d6b8780be8228e47eed43042e024d5d1313249bbaf8dd62b
  ```
  ⇒ 文档里出现过的 3 个 sha（`cba65be8…`、`7c24c86c…`、磁盘现状 `540bcb74…`）**两两不同**，
  且 `strings | grep -cE '^/proc/kallsyms|^/syms.txt'` = **0** ✔（这一条属性三处一致）
- **结论**：**不成立**（"交付物 sha256"无法追溯：同一二进制 3 个 sha，没有一个等于磁盘现状）
- **修法**：sha 只在 `DEVICE-RUN-PLAN-A.md` 一处维护，且注明"构建时刻 + 生成它的 make 目标"；其它文档改为引用该处。

- **断言 3**：`5b22f31`「修 H7/H8 + 四条 Low」（verify-offsets 不再宣称 device、gen-target 默认拒绝覆盖设备头、run-qemu 补 hhee、qemu-init 不灌 config.gz、kallsyms-extract 删空转、status.sh 更新）
- **证据核查**：`verify-offsets.py:193-200` 已改成
  「NOTE: this script parses build/kout-arm64/vmlinux … Never quote this result as device values」✔；
  `gen-target.py:65` `if "hma" in HEADER.name and "--allow-overwrite-device" not in sys.argv:` ✔
- **结论**：**成立**
- **修法**：无

---

## 4. 最新实验状态缺失（最严重的"文档落后于日志"）

### D20 | 高 | S2 段 11 次运行（含 19:03 的 r13）没有任何文档记录

- **断言**：`REVIEW-FIXES-A.md:40`「C1/C2/C3 修复后的 S2 端到端验证：… 需在 QEMU 上重跑（`s2v-r12+`），确认 `S2-VERIFY-OK`」（= 待办）
- **证据核查**：`work/logs/s2v-r*.log` 共 **11 份**，最大为 `s2v-r13.log`（**19:03**，晚于所有文档，REVIEW-FIXES-A 最后改于 18:40）：
  ```
  r4,r5,r6,r8,r10 : S2-VERIFY-FAIL（+ S2 unavailable）
  r11             : 无 [s2] 行，停在 InitWatchdog
  r12 (.1163)     : [s2] prewarmed 64/64 pipes before the groom (kmalloc-16k slabs=-1)
                    → 之后无 S2 段输出，停在 InitWatchdog（超时被杀）
  r13 (.1154)     : [s2] prewarmed 64/64 pipes ... slabs=-1
        (.1105/1114) [reclaim] ... armed=0 / spray armed=1
        (.1258) [reclaim] spray armed=1  → 再起一轮
        (.1259) [reclaim] drain wave: base=129 objs=994 objper=36 slabs=24  → 结束
  grep -c "VERDICT" s2v-r12.log s2v-r13.log = 0 / 0
  ```
  ⇒ 修复后（r10 之后）**仍有 4 次（r11–r13）没有产出 `S2-VERIFY-OK`**，其中 r12/r13 连 `S2-PIPES-ARMED` / `S2-GUARD-FAIL` 都没打印（说明卡在 prewarm 之后、finish 之前）。
- **结论**：**不成立（文档说"待办/将重跑"，实际已经跑了 4 次且都没通过，文档完全没记）**
- **修法**：在 `CURRENT-STATE.md` 或 `progress-A.md` 追加一行「S2 门禁：r1–r13 共 11 次，0 次 `S2-VERIFY-OK`；r12/r13 卡在 prewarm 之后无输出；C1/C2 修复未能打开 S2」——这是当前真正的阻塞点，比"真机未验收"更近。

### D21 | 中 | "真机写阶段 0/4" 的口径与 D02 冲突

- **断言**：`work/diag/DEVICE-RUN-PLAN-A.md:15` G4「真机写阶段 **0/4**」、`progress-A.md:245`「真机写阶段 0/4」
- **证据核查**：与 D02 同一批日志。有日志的只有 r3/r4/r5 **三次**，且三次都**没进写阶段**（`grep -c "write stage"` = 0/0/0），r1 缺失、r2 未连接。
- **结论**：**不成立**（分母 4 没有 4 份日志支撑；"写阶段失败"实际是"压根没到写阶段"）
- **修法**：改为「真机写阶段 0/3（r3–r5 均在 `WAIT_REQUEUE_PI` 停止，未进入写阶段）」。

### D22 | 低 | `progress-A.md:85`「成功轮签名是 46 -> 45」

- **断言**：`work/diag/progress-A.md:85`「实测的成功轮（scapq-r3 / unixprobeq-r24..32）签名是 46 -> 45」
- **证据核查**：
  ```
  grep -l "46 -> 45" work/logs/*.log
  ⇒ dmz-r2.log, s2v-r3.log, s2v-r5.log, s2v-r8.log, s2v-r10.log
  grep -c "discard guard" work/logs/gl-unixprobeq-r{24,26,27,29,32}.log ⇒ 全部 0
  grep -n "discard guard" work/logs/scapq-r3.log ⇒ 无输出
  ```
  ⇒ 「46 -> 45」只出现在 **dmz/s2v** 日志里（而这些正是**失败**的 S2 轮），
  被点名的那 6 份"成功轮"日志里根本没有 `discard guard` 行（那些目标的 guard 输出格式不同或未启用）。
- **结论**：**不成立**（把失败轮的签名当成了成功轮签名）
- **修法**：改成「s2v/dmz 轮的 discard guard 签名是 `46 -> 45`；unixprobeq/scapq 轮不走这条 guard 输出」，或直接删掉这句。

---

## 5. 其它过期/自相矛盾

### D23 | 中 | README 的"复现"教的是已废弃链路

- **断言**：`README.md:73-76`
  ```
  # 3. 端到端（每次约 13 分钟；单次成功率 1/2~1/3，重试必须在 boot 级别）
  bash scripts/run-exploit.sh exploit/build/ghostlock gl-rN 960 0xffffffc000000000,0xffffffc080000000
  grep "uid 2000 -> uid 0" work/logs/gl-rN.log
  ```
- **证据核查**：
  - `exploit/build/ghostlock` 二进制 mtime = **12-14 07:48**（旧物）
  - `grep -c "uid 2000 -> uid 0" work/logs/gl-r2.log` = 1 ✔，但在 **`gl-cred-r35.log` = 0**
  - 该串来自 fops/core_pattern 链（`ghostlock.c:4913` `RESULT: uid 2000 -> uid 0 via GhostLock + core_pattern`），
    需要 `gl_escalate` + `/dev/ashmem` —— 即 `GL_CHAIN_CRED` **未定义**的旧路径
  - `1/2~1/3` 出自 `notes/END-TO-END.md:146`，那是 **4 次 gl-r1..r4** 的统计（`END-TO-END.md:137-146`），
    而现状链路是 cred 链：`gl-cred-r35..r40` 六次全有 `PROOF: MARK_UID0`（已逐份 `grep -c` = 1/1/1/1/1/1）
- **结论**：**不成立**（README 的"复现"跑的是旧链；`1/2~1/3` 是旧链数字，与当前 cred 链的 6/6 完全不同）
- **修法**：README §三 改为
  `bash scripts/run-exploit.sh exploit/build/ghostlock-cred gl-cred-rN 960 …` +
  `grep "PROOF: MARK_UID0"`，并把 `1/2~1/3` 标注为"旧 fops 链（gl-r1..r4）的历史数字，勿当作现状"。

### D24 | 中 | `CURRENT-STATE.md` 证据路径错误

- **断言**：`notes/CURRENT-STATE.md:33`「`-EDEADLK` 回滚 + 悬空 `pi_blocked_on` ✅ | `work/logs/proof-edeadlk.log`」
- **证据核查**：`work/logs/proof-edeadlk.log` **不存在**；实际文件是 `work/baseline/proof-edeadlk.log`。
  `notes/EVIDENCE.md:43` 与 `:225` 写对了（`work/baseline/…`）⇒ CURRENT-STATE 抄错。
- **结论**：**不成立**
- **修法**：改为 `work/baseline/proof-edeadlk.log`。

### D25 | 中 | `mm->owner` 偏移：`0x318` vs `0x328` 的两套说法

- **断言 A**：`notes/REFERENCE-TABLE.md:688`「`mm->owner` | 0x318 | **0x328**」、`:709`
  「用 `mm+0x318` 取 `owner` 打到的是 `ioctx_table`（NULL）⇒ boot_id 恒随机」
- **断言 B**：`notes/DELIVERY.md:29/56`、`notes/DEVICE.md:65-66`、`notes/EVIDENCE.md:555/746`、`notes/OFFSETS-NEEDED.md:50` 全部写「`mm+0x318` = `mm->owner`」
- **证据核查**：代码 `ghostlock.c:91-92` 默认 `GL_OFF_MM_OWNER 0x318`；设备目标 `:205/:215` 传 **`0x328`**（已核）。
  而 `notes/OPEN-PROBLEMS.md:329` 又说「目标 `mm+0x328` 是**已知堆地址**」，把它当 `exe_file` 的写目标。
  ⇒ `0x328` 在同一份文档集里既是 `owner`、又被称为 `exe_file` 的相邻目标。
- **结论**：**自相矛盾**（REFERENCE-TABLE 的"设备真值 0x328"与 5 份文档的"0x318"并存，且 0x328 的语义有两种说法）
- **修法**：在 REFERENCE-TABLE §6.0 用一行锁定「设备 `mm->owner = 0x328`（重建 = 0x318），`exe_file` 另址」，然后把 DELIVERY/DEVICE/EVIDENCE/OFFSETS-NEEDED 的 0x318 全改成 0x328 + 加"设备值"标注。

### D26 | 低 | `GL_LINK_SYSCTL_BOOTID` 传了但代码不用

- **断言**：`exploit/Makefile:205/215/246` 给设备目标传 `-DGL_LINK_SYSCTL_BOOTID=0xffffff800ba01174`
- **证据核查**：`grep -n GL_LINK_SYSCTL_BOOTID exploit/tools/ghostlock.c` 只有 `:108-109` 的
  `#ifndef … #define … 0ull`，**没有任何读取点**（链上实际用的是 `g_gl_random_table + GL_BOOTID_SLOT`，`:2296`、`:4628`）
- **结论**：**不成立**（又一个"传了但没人用"的宏，与 D16 同类；且 `0xffffff800ba01174` 这个数没有人验证过取值）
- **修法**：删掉该 `-D`，或把它真正接到 `g_gl_random_table` 的初始化上。

### D27 | 低 | `CURRENT-STATE.md:20` 的"已跑通"表述范围过大

- **断言**：`notes/CURRENT-STATE.md:20`「**未验证环境**：**真机 —— 已可连接并跑通了侧信道、groom、order-3 报文；写阶段仍会 panic（见 §四）**」
- **证据核查**：`dev-devprobe-r5.log:50` `[ks] MM_LEAKED=…`、`:126` `[reclaim] tight spray: af_unix=4096 (order-3 datagrams)` ✔
  ⇒ 侧信道与 order-3 报文**成立**；"groom"从 `:3-4,:99,:111,:114` 也有 ✔；但「写阶段仍会 panic」见 D02，**无证据**。
- **结论**：**部分成立**（前三项成立，"写阶段 panic"不成立）
- **修法**：删掉"写阶段仍会 panic"，改为"写阶段从未在真机执行到（r3–r5 均停在 `WAIT_REQUEUE_PI`）"。

---

## 6. 汇总表（按严重度）

| 编号 | 严重度 | 一句话 | 结论 |
|---|---|---|---|
| D01 | **高** | 成功率 4/7、5/7、5/9、2/7 四种写法，无一处标区间；"5/7"在任何区间都不成立 | 不成立 |
| D02 | **高** | 真机"4 次 panic"：r1 缺失、r2 未连接、r3–r5 无 panic 且未进写阶段 | 不成立 |
| D20 | **高** | S2 已跑 11 次（最新 19:03），0 次 OK，全部无文档记录 | 不成立 |
| D14 | **高** | C2 门禁依赖 `/sys/kernel/slab`，设备不可读 ⇒ S2 在设备上恒不可用 | 不成立 |
| D17 | **高** | "8 目标全部重新编译通过"只对 18:38 那版源码成立（.c 已于 18:55 变新） | 部分不成立 |
| D19 | **高** | 同一二进制 3 个 sha（cba65be8 / 7c24c86c / 磁盘 540bcb74），无一相符 | 不成立 |
| D05 | **高** | notes 实为 13 份，README:21/44 与 INDEX:20 仍写 10/9 | 不成立 |
| D23 | 中 | README 的"复现"跑旧 fops 链，`1/2~1/3` 是旧链数字 | 不成立 |
| D21 | 中 | "真机写阶段 0/4"分母无日志支撑（只 3 份） | 不成立 |
| D22 | 低 | "成功轮签名 46 -> 45" 实际只出现在失败的 s2v/dmz 轮 | 不成立 |
| D12 | 中 | H10 只修了 S2 子进程；`child_close_inherited_fds()` 仍硬编码 1024 | 半修 |
| D13 | 中 | H11 编译掉的是**调用**，`gl_escalate`+ashmem 仍在设备二进制里 | 措辞不准 |
| D16 | 中 | "死宏已在 Makefile 注记"—— 无任何注记；`GL_CAPTURE_MODE` 还被 9 个目标传递 | 半修 |
| D19-2 | 中 | H9 判据修了，但 `_LO/_HI` 命名与注释仍自相矛盾 | 半修 |
| D15 | 中 | C1/C3/C5/C7 修复全成立，8 条里 7 条行号漂移 | 成立但行号废 |
| D08 | 中 | H1 成立；但真机历史二进制是 devprobe（无 S2/HKIP），其日志不能代表设备目标 | 成立（需加限定） |
| D09 | 中 | H2 修复在 `:4246-4248`，声明 `:4217-4221` 是空行 | 成立（行号错） |
| D07 | 中 | 110/110 数字对，但那是重建内核布局，非设备 | 部分成立 |
| D06 | 中 | 205184 与 29 次成立；"约 2/3"无法从证据推出 | 部分成立 |
| D25 | 中 | `mm->owner` 在 6 份文档写 0x318、REFERENCE-TABLE 说设备 0x328，且 0x328 又被当 exe_file | 自相矛盾 |
| D24 | 中 | `proof-edeadlk.log` 实际在 `work/baseline/` | 不成立 |
| D18 | 中 | 55 项未提交 ✔；`update_full_base.zip`/`Image-hma` 未 gitignore | 成立 |
| D27 | 低 | "写阶段仍会 panic"无证据 | 部分成立 |
| D26 | 低 | `GL_LINK_SYSCTL_BOOTID` 传了但无人读 | 不成立 |
| D03 | — | `42→41`、`1512→1476` | **成立** |
| D04 | — | scapq-r3 三方一致（第三项是推算） | **成立** |

---

## 7. 建议的修复顺序（按"避免下次审查重复劳动"）

1. **先修 D01 + D02**（两处最容易被外部引用的错数字），一次改 8 份文档；
2. **补 D20**（S2 11 次失败的真实状态）——这是当前唯一"真正的阻塞点"，比"真机未验收"更靠前；
3. **D19 的 sha 单点化**，否则任何"交付了什么"的争议都无法裁决；
4. **D15 + D09 的行号统一改成符号名**，否则每轮审查都要重新定位；
5. D05/D24/D26/D27 这类低风险清理可批量做。

---

## 8. 复核用的命令（可复现，全部只读）

```bash
cd /home/fangqiyu/projects/mate20-root

# D01 成功率
grep -c RECLAIM_HOLD work/logs/gl-unixprobeq-r{24,25,26,27,28,29,30,31,32}.log
tail -1 work/logs/gl-unixprobeq-r{25,28,30,31}.log      # 全部 bootfail/panic

# D02 真机 panic
ls work/logs/dev-devprobe*; cat work/logs/dev-devprobe-r2.log
grep -ci panic work/logs/dev-devprobe-r{3,4,5}.log; tail -1 work/logs/dev-devprobe-r{3,4,5}.log

# D05 文档数
ls notes/*.md | wc -l

# D06
wc -l work/ota/Image-hma.kallsyms; grep -h MM_LEAKED work/logs/dev-*.log | wc -l

# D07 110
python3 -c "…(EXPECT 58 + SIZES 5 + SYMBOLS 45 + PREFIX 2)"   # 见正文

# D15/D08/D13 代码定位
grep -n "GL_S2_INTEGRATION" exploit/Makefile
grep -n "gl_park_safe\|s2_prewarm_pipes\|GL_SLOTS" exploit/tools/ghostlock.c exploit/src/glstage.c
nm exploit/build/ghostlock-dev-unix-nosym | grep gl_escalate

# D17/D19 二进制
ls -la --time-style=+%H:%M exploit/build/ghostlock* exploit/tools/ghostlock.c
sha256sum exploit/build/ghostlock-dev-unix-nosym

# D20 S2
grep -l "S2-VERIFY-OK" work/logs/s2v-*.log | wc -l    # 0
grep -n "\[s2\]\|VERDICT" work/logs/s2v-r12.log work/logs/s2v-r13.log

# D23 README 复现
grep -c "uid 2000 -> uid 0" work/logs/gl-r2.log work/logs/gl-cred-r35.log
for r in 35 36 37 38 39 40; do grep -c "PROOF: MARK_UID0" work/logs/gl-cred-r$r.log; done
```

---

## 9. 明确"无法验证"的项（不猜）

| 项 | 为什么无法验证 |
|---|---|
| 8 个目标是否真的构建 0 error | 只读、未编译；只能用 mtime 反推（D17） |
| `GL_WAITER_OFF=0x98`（mcast 载体）是否真能在设备命中 | 无任何 QEMU 日志含 mcast 载体的 walked 记录；`work/logs` 里 `mcast` 只命中 `sp1.log` 1 处，非该载体 |
| 真机 `hkip_check_uid_root` 的 pid=0 路径 | 设备从未跑到；QEMU 全日志 `hhee_enable=false`（`run-exploit.sh:31`），软件回退 ≠ 真机 |
| `dev-devprobe-r1.log` | **不在磁盘上**（`ls` 无此文件） |
| C5 的 `init_cred+0x10` 精确落点 | REVIEW-FIXES-A:39 自己列为"需 GDB 复核"，QEMU 未跑 ⇒ 仍未知 |
