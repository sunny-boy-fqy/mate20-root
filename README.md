# HMA-AL00 内存态 root（GhostLock / CVE-2026-43499 移植）

> **★ 最新状态（2026-12-19 13:14）：真机全链成功。** R8（waiter-stack 覆盖修复 +
> core_ctl exact-singleton CPU 选择）在 HMA-AL00 真机上首次完整跑通 uid 2000 → uid 0：
> `r6-post guard=ok` → `WRITE-LANDED` → `HKIP-PID0-VERIFY PASS` → `write2/3 rc=0/0` →
> `B_PROOF_MARKER stage=1 uid=0 euid=0`，子进程 `Uid: 0 0`、`CapEff=0000007fffffffff`，
> 设备未 panic、boot_id 未变。设备二进制 sha `b88910f0…`；证据 `notes/EVIDENCE.md`
> §九·三十五，日志 `work/logs/dev-v8-full-r8.{raw,log}`。这是**一次**成功（非统计结论），
> 残余 R8-R1..R8-R8 仍按概率性记录（`work/diag/DEVICE-FIX-PLAN-R8.md` §3/§8.4）。
>
> **历史进度（2026-12-14 ~ 12-18，均已被 12-19 的成功取代，仅作背景）**：
> 12-14 硬警告（S2/HKIP 无可行后端）→ 12-16 S2-free 的 `task+0x5F8` 清零路径在 QEMU 10/10 跑通
> → 12-17 真机 r1/r2/r3/r4/r5 依次修复捕获/guard/groom/order-3 后，在首次 PI walk 处
> kernel panic → 12-18 R6/R7 定位为 waiter 栈帧被覆盖（`do_notify_resume 0x160 + __schedule 0xd0`）
> → 12-19 R8 修复并在真机通过。

一句话：把 CVE-2026-43499（`rt_mutex_start_proxy_lock()` 失败路径清错
`pi_blocked_on` 的归属）移植到华为 4.14.116 arm64 内核，已在本机 QEMU 上
跑通 uid 2000 → uid 0（零符号源），并已于 2026-12-19 在自有 HMA-AL00 真机上
完成一次全链实测。

---

## 一、先看这一节：路径总表（唯一权威）

| 用途 | 唯一路径 | 说明 |
|---|---|---|
| **内核源码（完整、唯一）** | `build/Code_Opensource/kernel/` | 74472 个文件 / 1.2 GB，4.14.116、kirin980。**所有源码查证只认这里** |
| 源码包（校验、重建用） | `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` | 592 MB；其 `Code_Opensource/kernel/` 与上面逐字节一致 |
| 内核构建产物 | `build/kout-arm64/`、`build/System.map`、`build/symbols.json`、`build/layouts.json`、`build/stack-geometry.json` | 由上面那份源码编出 |
| 设备配置（真机 `/proc/config.gz`） | `recon/kernel_config.txt` | 与我们的构建不同（CFI 等），见 `notes/DEVICE.md` |
| exploit | `exploit/src/`、`exploit/tools/`、`exploit/include/`、`exploit/Makefile` | |
| 运行日志 | `work/logs/`、`work/diag/` | 大件，不入库 |
| 参考实现 | `refs/` | 上游 clone，不入库 |
| 交叉工具链 | `toolchain/` | 不入库 |
| 文档 | `notes/`（主文档 10 份 + 2 份附录，见 `notes/INDEX.md`） |
| 真机交接 | `handoff/`（逐轮 RUNBOOK、PROGRESS、FILES-AND-REVIEW） | |

`build/`、`refs/`、`toolchain/` 都在 `.gitignore` 里 —— **它们不在 git 里，但在磁盘上**。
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
   它会检查完整源码树是否在位、文档链接是否可解析、是否又出现
   `huawei-src` 或 `find -maxdepth` 这类浅层搜索的用法；不通过就不许提交。

---

## 三、复现

```bash
# 0. 文档/源码树自检（改文档后必跑）
bash scripts/check-docs.sh

# 1. 偏移回归 121 项：字段偏移 + sizeof + 必需符号（必须 121/121）
python3 scripts/verify-offsets.py

# 2. 启动到用户态（约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 3. 端到端：当前主目标为 v14（R8 配方，判据见 scripts/check-v14-log.py）
TIMEOUT=1200 bash scripts/run-exploit.sh exploit/build/ghostlock-scap-null gl-v14-rN 1200 \
     0xffffffc000000000,0xffffffc080000000
python3 scripts/check-v14-log.py work/logs/gl-v14-rN.log

# 旧的 xattr/core_pattern 链（gl-r2/r35..r40，host 成功日志曾 6/6）仍可复现，
# 判据为 "uid 2000 -> uid 0"；单次成功率 1/2~1/3，重试必须在 boot 级别：
bash scripts/run-exploit.sh exploit/build/ghostlock gl-rN 960 \
     0xffffffc000000000,0xffffffc080000000
grep "uid 2000 -> uid 0" work/logs/gl-rN.log

# 需要 GDB 观测时加 QEMU_DEBUG=1（gdbstub 在 tcp::1247）

# 真机：只按 handoff/RUNBOOK-R8.md 执行（预检 -> push -> 塑形 -> capture -> READY -> 启动）；
# 真机写操作须先获用户明确许可。
```

**改内核后必须重跑三件套**（这些数字是编译器产物）：
`verify-offsets.py` → `measure-carriers.py --write` → `gen-target.py`。

---

## 四、文档地图

见 `notes/INDEX.md`。核心四份：`CURRENT-STATE.md`（状态）、`EVIDENCE.md`（实测证据，
最新 §九·三十五）、`DELIVERY.md`（现已交付什么）、`OPEN-PROBLEMS.md`（未解/残余）。
真机逐轮记录在 `handoff/`（当前 `RUNBOOK-R8.md`）。

---

## 五、边界

自有设备；只做漏洞成因分析、检测与加固建议（`notes/SECURITY-IMPACT.md`）。
不涉及刷写、分区修改、固件/二进制分发、bootloader 解锁、持久化载荷。
