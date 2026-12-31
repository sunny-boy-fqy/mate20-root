# HMA-AL00 内存态 root（GhostLock / CVE-2026-43499 移植）

> **最新状态（唯一权威）**：见 [notes/CURRENT-STATE.md](notes/CURRENT-STATE.md)。
> **2026-12-31（最新）**：**A3 计划（S12，页内 value 原地改真实 cred 的 `cap_effective`）定稿并通过计划级独立双审
> （双 ACCEPT）**；此前「A3 = BLOCKED」标记已纠正（只对已否决的 D2/D4 成立）。计划
> `work/diag/shizuku/PLAN-A3-FAKECRED.md`、证据 `notes/EVIDENCE.md` §九·四十。**未改代码 / 未构建 / 未 QEMU / 未真机**。
> **2026-12-29**：**A2（伪装 SELinux permissive）真机首次成功**，并在同一次运行里完成
> sink-lock 修复的首次真机复验（**部分**：该 boot 内核从未 suspend ⇒ freezer 触发路径未重放）；
> 收尾重启如期 panic（B 的 `task->pid=0` ⇒ `kernel/exit.c:785`，与 A2 无关，设备自动重启恢复）。
> 手册 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`、实现说明
> `work/diag/shizuku/PLAN-A2-PERMISSIVE.md`、证据 `notes/EVIDENCE.md` §九·三十九。
> 历史：2026-12-26 Shizuku Route A（uid 0 + shell 域）真机成功（`handoff/RUNBOOK-SHIZUKU-ROUTE-A.md` §9）；
> 其成功后 ~15 分钟 kernel panic 已定位并修复（`notes/EVIDENCE.md` §九·三十七）；
> 2026-12-28 临时 root 能否等价刷 boot root 的结论见
> [work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md](work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md)。
> 当前真机手册：`handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`（Route A + A2）/
> `handoff/RUNBOOK-SHIZUKU-ROUTE-A.md`（Route A）/ `handoff/RUNBOOK-R9.md`（uid0 证明链）。
> 本 README 只保留路径表、查证规则与复现入口，不复制状态正文，避免每轮过期。

一句话：把 CVE-2026-43499（`rt_mutex_start_proxy_lock()` 失败路径清错
`pi_blocked_on` 的归属）移植到华为 4.14.116 arm64 内核，已在本机 QEMU 上
跑通 uid 2000 → uid 0（零符号源），并已于 2026-12-19 在自有 HMA-AL00 真机上
完成全链实测（R8 首次成功、R9 同 boot 安全重试链成功）。

---

## 一、先看这一节：路径总表（唯一权威）

| 用途 | 唯一路径 | 说明 |
|---|---|---|
| **内核源码（完整、唯一）** | `build/Code_Opensource/kernel/` | 4.14.116、kirin980。**所有源码查证只认这里** |
| 源码包（校验、重建用） | `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` | 已移出仓库、外置留存；其 `Code_Opensource/kernel/` 与上面逐字节一致；sha256/位置见 `REFS.md` |
| 内核构建产物 | `build/kout-arm64/`、`build/System.map`、`build/symbols.json`、`build/layouts.json`、`build/stack-geometry.json` | 由上面那份源码编出 |
| 设备配置（真机 `/proc/config.gz`） | `recon/kernel_config.txt` | 与我们的构建不同（CFI 等），见 `notes/DEVICE.md` |
| exploit | `exploit/src/`、`exploit/tools/`、`exploit/include/`、`exploit/Makefile` | 构建产物在 `exploit/build/`（不入库，重建见 §三） |
| 运行日志 | `work/logs/`、`work/diag/` | 大件，不入库；关键证据保留（如 `work/diag/shizuku/logs/routeA-qemu-r4.log`），旧日志归档（见 `work/CLEANUP-2026-12-26.md`） |
| 参考实现 | `refs/` | 上游 clone，不入库；2026-12-26 移出仓库、外置留存；出处/commit 见 `REFS.md` |
| 交叉工具链 | `toolchain/` | 不入库；路径见 §三 |
| 文档 | `notes/`（10 主文档 + 2 份附录 + INDEX，见 `notes/INDEX.md`） | |
| 真机交接 | `handoff/`（当前 `RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`（Route A + A2）、`RUNBOOK-SHIZUKU-ROUTE-A.md`（Route A）与 `RUNBOOK-R9.md`；逐轮 RUNBOOK、PROGRESS、FILES-AND-REVIEW） | |
| **A2（伪装 permissive）实现与门** | `work/diag/shizuku/`：`src/glstage.c`、`tools/ghostlock.c`、`include/glstage.h` 的 `GL_CHAIN_ROUTE_A_PERMISSIVE` 段；`rebuild-{device,qemu}-perm.sh`、`build-initramfs-perm.sh`、`run-routeA-perm-qemu.sh`、`check-routeA-perm-log.py`；`PLAN-A2-PERMISSIVE.md`；`logs/routeA-perm-qemu-r2.log` | `exploit/` 未改动；`build/`、`initramfs/` 为 gitignore 生成物 |
| **A3（部分 caps）计划** | `work/diag/shizuku/PLAN-A3-FAKECRED.md`（S12 v4，计划级双审 ACCEPT）；历史输入 `FIX-DESIGN-A3-{B1,BB}.md`、`PLAN-A3-REVIEW.md`、`REVIEW-A3-*.md` | 仅文档；`GL_CHAIN_ROUTE_A_S12` 实现与派生脚本见计划 §5（**未执行**） |
| 清理记录 | `work/CLEANUP-2026-12-26.md` | 去重/untrack/隔离/外置清单与理由 |
| 早期探索脚本 | `work/explore/` | 2026-12-26 从 `work/` 根归档；非当前主链，无文档引用 |
| 外置留存（固件包 / `refs/` / `LIO-AL00-Proot/`） | `/home/fangqiyu/projects/mate20-root-external/` | 仓库外同盘目录（本机无独立外置盘）；清单/sha256 见 `REFS.md` 与清理记录 |

`build/`、`refs/`、`toolchain/` 都在 `.gitignore` 里 —— **它们不在 git 里，但在磁盘上**
（移出仓库/待重建的路径在 `REFS.md` 显式标注）。
这正是过去误判"源码不在本地"的根源。

---

## 二、查证规则（硬规则；违反过一次，不要再犯）

1. **源码只有一个位置**：`build/Code_Opensource/kernel/`。
   2026-12-11 之前仓库里还有个 `huawei-src/Code_Opensource/kernel/`，那只是
   17 个文件的手摘子集（`mm/slub.c`、几个头、`kernel/signal.c` 等），
   **已删除**，避免再被当成全部源码。
2. **不许用 `-maxdepth` 找源码。** `lib/rbtree.c` 在第 6 层
   （`build/Code_Opensource/kernel/lib/rbtree.c`），`-maxdepth 4` 必然漏。
   用 `grep -rn --include=*.c --include=*.h <符号> build/Code_Opensource/kernel/`
   或 `glob` 工具。
3. **说"源码里没有 X"之前，必须贴出执行的命令和 0 命中结果。**
   没有命中的 grep 不算证据；搜不到只说明搜法不对。
4. **引用源码一律写 `文件:行`**，并在文首注明源码根是
   `build/Code_Opensource/kernel/`。
5. **向外部提问前，先在本地树里查一遍**，并在提问文件里写明查过的路径与命令
   （`外援/QUESTION-FORMAT.md` 规则 9）。
6. **文档不再只增不删。** `notes/` 只保留 10 份主文档 + 2 份带日期的附录
   （`2026-12-18-R5-review.md` 独立审查、`ROUND-NOTES-2026-12-12b.md` 过程记录）；
   逐轮操作记录在 `handoff/`（RUNBOOK-R2..R8 + PROGRESS + FILES-AND-REVIEW）。
   历史稿从 git 取：`git log --diff-filter=D --name-only -- notes/`。
7. **真机操作纪律（用户明确要求，2026-12-11；R2 起经审查修订）**
   - 只读命令随时可用：`id`、`getprop`、`cat`、`ls`、`head`、`zcat`、`dumpsys` 这类。
     不写 `sysfs`/`proc`、不 `mknod`、不 `kill`、不 `reboot`。
   - **在真机上执行 exploit（含 push 到 `/data/local/tmp`、清理残留进程）必须先取得用户明确许可**，
     并按当前 `handoff/RUNBOOK-R*.md` 执行；设备写仅限 `/data/local/tmp`。
   - 新计划/修复必须先经独立审查再执行（用户老规矩，见 `handoff/README.md` §5）。
   - 运行期间不轮询设备；等待时不要自己 `sleep`：起后台 job 等；本轮起的 job 结束前收齐或 kill。

8. **每次改完文档跑一遍自检**：`bash scripts/check-docs.sh`。
   它会检查完整源码树是否在位、INDEX 与 `notes/*.md` 是否一致、文档链接与
   README/RUNBOOK-R9/REFS 的路径是否可解析、是否又出现 `huawei-src` 或
   `find -maxdepth` 这类浅层搜索、以及 git 内是否混入白名单外的大文件/ELF；
   不通过就不许提交。

---

## 三、复现与重建

```bash
# 0. 文档/源码树/仓库卫生自检（改文档后必跑）
bash scripts/check-docs.sh

# 1. 偏移回归 121 项：字段偏移 + sizeof + 必需符号（必须 121/121）
python3 scripts/verify-offsets.py

# 2. 启动到用户态（约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 3. QEMU v14 R9 门（判据见 scripts/check-v14-log.py）
#    基础回归（R8 配方，initramfs 默认 build/initramfs-v14-d200.cpio.gz）
TIMEOUT=1200 bash scripts/run-v14-qemu.sh gl-v14-rN 1200
python3 scripts/check-v14-log.py work/logs/gl-v14-rN.log
#    R9 六门（initramfs 在 work/tmp/r9/；示例：retry；其余 --expect-r9-* 见脚本）
TIMEOUT=1200 bash scripts/run-v14-qemu.sh v14-r9-retry 1200 1536 work/tmp/r9/r9-retry.cpio.gz
python3 scripts/check-v14-log.py work/logs/v14-r9-retry.log --expect-r9-retry

# 旧的 xattr/core_pattern 链（gl-r2/r35..r40，host 成功日志曾 6/6）仍可复现，
# 判据为 "uid 2000 -> uid 0"；单次成功率 1/2~1/3，重试必须在 boot 级别：
bash scripts/run-exploit.sh exploit/build/ghostlock gl-rN 960 \
     0xffffffc000000000,0xffffffc080000000
grep "uid 2000 -> uid 0" work/logs/gl-rN.log

# 需要 GDB 观测时加 QEMU_DEBUG=1（gdbstub 在 tcp::1247）

# 真机：只按 handoff/RUNBOOK-R9.md（uid0 证明链）或 handoff/RUNBOOK-SHIZUKU-ROUTE-A.md
# （Shizuku Route A）执行（预检 -> push -> 塑形 -> capture -> READY -> 启动）；
# 真机写操作须先获用户明确许可。
```

**改内核后必须重跑三件套**（这些数字是编译器产物）：
`verify-offsets.py` → `measure-carriers.py --write` → `gen-target.py`。

**干净 clone 后重建被移出的产物**（`exploit/build/`、`work/diag/**/build/` 与
`work/tmp` 的临时 initramfs 不入库；工具链要求 `toolchain/aarch64--glibc--stable-2020.02-2/`）：

```bash
# exploit 目标（示例：R9 真机二进制 + QEMU scap-null）
make -C exploit build/ghostlock-dev-unix-null build/ghostlock-scap-null
# 单文件探针（在 work/diag 或 work/tmp）：用同一交叉编译器静态编译
#   toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc -O2 -static
# QEMU initramfs（把指定 exploit 打进 cpio）
fakeroot -- bash scripts/mk-initramfs.sh exploit/build/ghostlock-scap-null
# 设备端 helper（memhold/r6fill/streamtest/waiterprecheck）保留入库（RUNBOOK 固定 sha）；
# 若需重建：同一交叉编译器 -O2 -static 编译 work/tmp/<name>.c
```

---

**A2（Route A + `permissive_map` 伪造）QEMU 门**（判据 `check-routeA-perm-log.py`）：

```bash
bash work/diag/shizuku/rebuild-qemu-perm.sh     # -DGL_CHAIN_ROUTE_A_PERMISSIVE=1 -DGL_LINK_POLICYDB=0xffffff800a94d5c8
bash work/diag/shizuku/build-initramfs-perm.sh
bash work/diag/shizuku/run-routeA-perm-qemu.sh routeA-perm-qemu-rN 2400
python3 work/diag/shizuku/check-routeA-perm-log.py work/diag/shizuku/logs/routeA-perm-qemu-rN.log
# 真机：只按 handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md（需授权 + 两名独立审查 ACCEPT）
```

---

## 四、文档地图

见 `notes/INDEX.md`。核心四份：`CURRENT-STATE.md`（状态）、`EVIDENCE.md`（实测证据，
最新 §九·三十六）、`DELIVERY.md`（现已交付什么）、`OPEN-PROBLEMS.md`（未解/残余）。
真机逐轮记录在 `handoff/`（当前 `RUNBOOK-R9.md`）。整理记录见
`work/CLEANUP-2026-12-26.md`。

---

## 五、边界

自有设备；只做漏洞成因分析、检测与加固建议（`notes/SECURITY-IMPACT.md`）。
不涉及刷写、分区修改、固件/二进制分发、bootloader 解锁、持久化载荷。
