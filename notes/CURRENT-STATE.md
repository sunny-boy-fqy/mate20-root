# 当前状态（唯一权威）

> **★ 2026-12-31 A3 计划（S12）定稿并通过计划级独立双审（ACCEPT）；「A3 = BLOCKED」标记已纠正（2026-12-30）**：
> `work/diag/shizuku/FIX-DESIGN-A3-BB.md` 的 `A3 状态 = BLOCKED` 只对该文件当时已否决的 **D2**（S 页伪造 cred；
> 需 slide、且 `gl_write` 附带写毁 `P+8`）与 **D4**（`init_cred`）成立；**S12**（`value = S+0x9C7` 页内指针原地写
> B 的真实 cred 的 `cap_effective`）同时绕开两者 ⇒ **A3 非阻塞**。现行计划
> `work/diag/shizuku/PLAN-A3-FAKECRED.md`（984 行 / 101204 B / sha256 `b1c38fc2…`）：13 对 pair / 13 次 walk
> （A1/A2 的 11 笔全保留 + `CRED_EFF`(pair 11) + `PERM_W1B`(pair 12) 清 `maps[0]` 污染），窗口由 A2 实际 39 个
> domain 收窄为 **36 个**（严格 `S..S+63`）、`ebitmap_write` 越界 3 组/36 B → **2 组/24 B**；`CapEff` 低 12 位确定
> 为 `0x9C7`（`CAP_CHOWN`/`CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`/`CAP_SETGID`/`CAP_SETUID`/`CAP_SETPCAP`/
> `CAP_NET_BROADCAST`），保持 shell 域；39 位满 caps 构造上不可达；**计划级**双人（机制/安全就绪）独立审查
> 三轮（首轮双 REJECT → 返修 → 复审/pin 确认/终稿均双 ACCEPT，见计划 §13）。**状态：计划就绪，未改代码、
> 未构建、未 QEMU、未真机**；下一步按计划 §6 Phase 0 离线门 → Phase 1 代码 → Phase 2 QEMU → Phase 3 双审
> 实际 diff/产物/QEMU 日志 → Phase 4 真机单次运行。证据 `notes/EVIDENCE.md` §九·四十。
>
> **★ 2026-12-29 A2（伪装 SELinux permissive）真机首次成功 + sink-lock 修复首次真机复验（部分：freezer 触发路径未重放）**：
> 一次合并运行（fresh boot `a7cf6208-0a54-4259-97af-2382fc95a501`）内，Route A 全链成功
> （`B_PROOF_MARKER stage=1 uid=0 euid=0`、`shizuku_server` pid 17953 **root** / `u:r:shell:s0`、
> binder 已交给 Shizuku app），并**首次实施 A2**：S 页伪造 `ebitmap_node`（`startbit=1098`、
> `maps[1]=~0`）+ 2 笔 `gl_write`（pair 7/8）使 `policydb.permissive_map` 指向它，
> `[route-a-perm] … W1=0 W2=0`（`pdb=0xffffff9ade9be4f8`）。**A2 生效证据**：`ls -ld /data/system/dropbox`
> 由拒绝变为 `rc=0`，审计记录 `avc: denied { getattr } … dropbox_data_file:s0 tclass=dir `**`permissive=1`**；
> `getenforce` 仍 `Enforcing`、域仍 `u:r:shell:s0`、DAC 阴性对照仍被拒（`settings_secure.xml` rc=1）。
> walk/sink-lock 各 11、禁止项 0。设备二进制
> `9430baa9021af644da2dbc27ae724f0e033c93709719dbcfc0c447e661002aa2`；
> 12-27 pin 的 `cb503baf…` 本轮未能逐字节复现（`-g` 的 DWARF 嵌入构建目录与行号，跨目录/跨源码不可比；本次为**源码同一性**复验）。
> 证据 `notes/EVIDENCE.md` §九·三十九；手册 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`；
> 实现说明 `work/diag/shizuku/PLAN-A2-PERMISSIVE.md`。
> **残余**：shell type 值未在仓库内证实（宽窗口 1137..1225 覆盖）；A2 后窗口内**禁止读
> `/sys/fs/selinux/policy`**（越界写 36 B）；`permissive_map.node` 指向 S 页 ⇒ 收尾只能重启；
> 天花板不变（DAC 仍生效、`CAP_*` 需 A3、无内核模块/持久化）。
> **sink-lock 复验边界**：本 boot 内核从未发起 suspend（`suspend_stats` 全 0）⇒ 12-26 的 freezer
> 触发路径未在真机重放；覆盖的是「11 次写全完成 + park 后 >29 分钟无自发 panic」。
> **收尾**：`adb reboot` 后关机阶段如期 panic（`kernel_panic,attempted_to_oomd_the_idle_task!`）——
> 机制是 B 的 `task->pid=0`（Route A HKIP-PID0）⇒ `do_exit()` 命中 `kernel/exit.c:785`，**与 A2 无关**；
> 设备经 RDR 自动重启恢复（新 `boot_id 24c5e1ea-…`，A2 已失效，探针重新被拒）。
>
> **★ 2026-12-28 探究结论（临时 root 能否等价刷 boot root）**：不能完全等价（内核模块/内核改写/
> 持久化不可得），但新发现 **A2 伪装 permissive**：设备 `selinux_enforcing` 是编译期常量 1，SELinux
> 放行只由 `avd->flags & 1` 决定；`security_compute_av` 从可写 `.bss` 的 `policydb.permissive_map`
> （偏移 +0x1c8 node / +0x1d0 highbit）读位图 → 用空闲 pair 7/8 两笔 `gl_write` 伪造 `ebitmap_node`
> 于 S 页即可让 shell type 1162 的 AVC 判定全部放行（`getenforce` 仍 Enforcing）。此为
> **反汇编/源码级离线论证，未实现、未 QEMU/真机验证**；QEMU 无 policy 只能验写链。另有 A3 fake cred
> （S 页 168B cred + 2–3 笔写 task->cred/real_cred，需扩 pair 并重排模板）。详见
> `work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md`、`notes/EVIDENCE.md` §九·三十八。
>
> **★ 历史状态（2026-12-26 Shizuku Route A 真机成功；2026-12-27 已定位并修复成功 ~15 分钟后的 kernel panic）**:
> 2026-12-26 18:47:59 真机 Route A（`gl` uid 2000 → cred 原地清零、pid=0 绕 HKIP、B
> CLONE_VM 子进程 exec 真实 `libshizuku.so`）全链成功（`handoff/RUNBOOK-SHIZUKU-ROUTE-A.md`
> §9：`B_PROOF_MARKER`、`shizuku_server` pid 18560 root、`getenforce=Enforcing`）。
> **约 15 分钟后（uptime 1754.09 s）设备 kernel panic**：根因是 suspend freezer 的
> `freeze_task → fake_signal_wake_up` 无条件置 `TIF_SIGPENDING` 唤醒阻塞在
> `FUTEX_LOCK_PI(g_inner)` 的 O 线程（`glown`），`remove_waiter(inner)` 沿 W（`glwait`）
> 残留的 `pi_blocked_on`（指向 W 内核栈上已被 EL0 异常帧覆盖的伪造 waiter）走 PI chain walk
> 访问非法地址（`rt_mutex_adjust_prio_chain+0x1e4`）。**修复 = sink-lock**：main 的
> `sched_setattr` walk 完成后，W 调一次 `FUTEX_LOCK_PI(g_target)`（与 O 的死锁环，-EDEADLK）
> 让内核在 W 自己上下文把 `W->pi_blocked_on` 清 NULL；`gl_owner` 另全屏蔽信号作纵深防御。
> QEMU 预演 `work/diag/shizuku/logs/routeA-qemu-r4.log` → `RESULT: PASS`（9/9 sink-lock
> `-1 e=35`，0 panic）。**2026-12-29 已与 A2 合并真机复验**（walk/sink-lock 各 11、park 后
> >20 分钟无自发 panic）；但该 boot 内核从未发起 suspend（`suspend_stats` 全 0）⇒
> **freezer 触发路径未在真机重放**，仍待验证。证据 `notes/EVIDENCE.md` §九·三十九。
> 证据 `notes/EVIDENCE.md` §九·三十七；报告 `work/diag/shizuku/REPORT-ROUTE-A.md` §8。
>
> **★ 最新状态（2026-12-19 20:49 真机 R9 全链成功，同 boot 安全重试 supervisor）**：
> R9（`c77b8ce2…`，commit `59dcb11`，审查 A5/B5 ACCEPT）在清理陈旧
> `.gl-boot-once` + fresh boot（`9b455c0f…`）后首次 attempt 1 全链成功：
> `[r9] supervisor pid=7586 … saved_nice=0` → `attempt 1/3 pid=7587 pgid_ok=1` →
> `B_PROOF_MARKER stage=1 uid=0 euid=0`、子进程 `Uid: 0 0`、
> `CapEff=0000007fffffffff`；无 panic/ABORT/REFUSE；成功即停。日志
> `work/logs/dev-v9-full-r9b.{log,raw}`；证据 `notes/EVIDENCE.md` §九·三十六；
> 教训 `notes/LESSONS.md`。同日首次 R9 run 因旧 marker REFUSE（无 panic）。
>
> **历史状态（2026-12-19 13:14 真机 R8 全链成功）**：R8（waiter-stack 覆盖修复 +
> core_ctl exact-singleton CPU 选择）在 HMA-AL00 真机上**首次完整跑通
> uid 2000 → uid 0**：`waiter-armed … guard=ok` → `sched_setattr=0 …
> waiter_guard=…guard=ok` → `walk completed`（不再 panic）→
> `HKIP-PID0-VERIFY PASS` → `write2/3 rc=0/0` →
> **`B_PROOF_MARKER stage=1 uid=0 euid=0`**、子进程 `Uid: 0 0`、
> `CapEff=0000007fffffffff`；设备未 panic（`sys.boot.reason=reboot,adb`），
> 未 kill B/父/memhold/r6fill、未 reboot、未清 boot-once、未重跑同 boot。
> 设备二进制 sha `b88910f0…`；host 日志 `work/logs/dev-v8-full-r8.{raw,log}`、
> 设备日志 `work/logs/dev-v8-full-r8.devicefile`；预检 `work/tmp/r8-precheck-final.out`
> RESULT=PASS；RUNBOOK `handoff/RUNBOOK-R8.md`。证据见 `notes/EVIDENCE.md`
> §九·三十五。残余 R8-R1..R8 仍按概率性记录（本次成功不消除）。
>
> **历史状态（2026-12-17 21:22 真机 r5 → guard ok=1 后首次 PI walk kernel panic）**：
> R4（align/burst/Fix A-D）在真机完全生效：`shape 128MB: MemFree 41->163MB`、`align OK
> dummies=128`、`burst d_o3=+2 d_o0=+0 OK`；A/B ksnitch 均成功（17/17、21/21，order-3 网格）；
> `spray armed=1`、`tight spray af_unix=4096`、`fixed window released=70/drain 16`；
> **`discard guard: mm slabs 266->265 ok=1`、`total_objects 3144->3108 (-36)`**；
> `carrier landed` 后 200ms 延迟后触发首次 PI walk → 设备 kernel panic
> （`kernel_panic,fatal_exception` / `AP_S_PANIC`，新 boot_id `16e7715d…`；无 marker/proof）。
> 已按纪律停在分析阶段：需区分页归属 miss vs 设备内核 walk 结构差异。证据见
> `notes/EVIDENCE.md` §九·三十四 §11。
>
> **历史（2026-12-17 R4 已实施、QEMU v12 通过、r5 前）**：
> R4 探针（`order3_probe`）已验证：128MB touch+munmap 后，32-dummy/批 align 在 128-160
> 个 dummy 内可确保连续分配新鲜 order-3 slab（无 order-0），73-fork burst 模拟 PASS；据此
> 实施 Stage-2（见 `work/diag/R4-DIFF-SUMMARY.md`，两审查员 ACCEPT）：burn→shaping→
> adaptive align→连续 pre[35]/A/post[36]/B 73-fork burst→burst order-3 校验→A gated ksnitch
> →pin A→B gated ksnitch→release/guard（Fix A-D 保持）。新设备二进制 sha
> `dca02a6e593083002c86cb47764ef7cf2b349569643598e587848305fcc3588c`；QEMU v12
> r1(87s)/d200(375s) 均 SUCCESS（align OK/burst +2 order-3、armed=1、af_unix=4096、
> guard 75→74 ok=1、完整成功链）。下一步按 `handoff/RUNBOOK-R5.md` 跑真机 r5。
> 证据见 `notes/EVIDENCE.md` §九·三十四 §8-§9。
>
> **历史（2026-12-17 r3/r4 clean failures；R4 方案）**：
> r3 真机 ksnitch 失败（A 猜入 order-0 回退 slab）；用户授权重启设备后 r4 运行 R3 二进制：
> Fix A-D 均生效（`spray armed=1`、`tight spray af_unix=4096`、`fixed window released=70/drain 16`、
> close 前 guard 采样），live child B（11/11，order-3）与 leaker A（18/18，slot 0）knsitch 成功，
> 但 guard `mm slabs 361->361 ok=0`、`total_objects 2884->2884`；blanket release 丢弃 125 slabs
> 全为 order-0、无 order-3 ⇒ 目标 slab 在 release 后仍有存活对象（高度怀疑 pre/A/post 分配到
> 被后台漂移污染的 partial slab：B ksnitch 窗口 ~71s，CPU2 上后台 mm_struct 分配/释放使
> c->page/partial 链含外部对象；且真机新 slab 大量回退 order-0：运行中 45 order-3 + 316
> order-0）。下一步见 `work/diag/DEVICE-FIX-PLAN-R4.md`：无害设备探针验证 order-3 shaping +
> partial 排空；exploit 改为 burn/shape/align 后立即分配 pre/A/post、把 B 的 ksnitch 移到
> 之后，并自适应确认新鲜 order-3 slab（fail-closed）。证据见 `notes/EVIDENCE.md` §九·三十四。
>
> **历史（2026-12-17 R3 已实施、QEMU v11 通过、r3 真机前）**：
> r2 真机 clean failure（`ABORT-NO-DISCARD`, guard=0）的根因已定位并修复：A) 设备 build
> `GL_FORCE_UNIX_SPRAY` 下 spray arming 错误依赖 `/tmp/xattrspray`（armed=0 整块跳过）；
> B) A fork 后 ~23s 才 fork post，目标 slab 暴露给 CPU2 后台分配。R3 修复（Fix A/B/C/D，
> 见 `work/diag/DEVICE-FIX-PLAN-R3.md` rev3，两审查员 ACCEPT）：FORCE_UNIX 下 prepare/arm
> 直接成功；defer ksnitch `go` 并在 A 后立即 fork post；设备 guard 在 close 前用缓存
> /proc/slabinfo fd 采样并要求 slabs 降 + total_objects 降 ≥36；release 重排把部分释放后的
> 暴露压到 <1s。新设备二进制 sha `998226ff7fb09ad9d6d2486619814a77f115164c8d04b86226486d6046f3e5b5`；
> QEMU v11 `r1`(92s)/`d200`(329s) 均 SUCCESS（armed=1、af_unix=4096、guard 72→71 ok=1、
> total_objects -36、完整成功链）。下一步按 `handoff/RUNBOOK-R3.md` 跑真机 r3。
> 证据见 `notes/EVIDENCE.md` §九·三十四。
>
> **历史状态（2026-12-17 19:05 r2）**：真机 v8 r2（修复后首次带捕获+guard，设备 build
> `a8c7e28e…`）执行结果为 **clean failure：`[groom] ABORT-NO-DISCARD`（guard=0）**，
> 无 panic、boot_id 未变（`d7a9ef4d…`）、无成功标记；主机捕获 raw 7516B 与设备日志
> BYTE_IDENTICAL（`work/logs/dev-v8-full-r2.raw`）。日志显示两处问题：
> (A) `spray armed=0`（设备 build `GL_FORCE_UNIX_SPRAY=1` 但未定义 `GL_XATTR_DIR`，
> `/tmp/xattrspray` 无法创建 ⇒ AF_UNIX tight spray 整块被跳过；QEMU 为 armed=1/af_unix=4096）；
> (B) leaker A 之后有 ksnitch + 20s hold（~23s），期间目标 slab 空闲 slot 暴露给 CPU2 后台
> mm_struct 分配，目标 slab 可能被外部对象占用而无法清空。修复方案见
> `work/diag/DEVICE-FIX-PLAN-R3.md`（A：FORCE_UNIX 下 prepare/arm 直接成功；
> B：defer ksnitch `go`，A fork 后立即 fork post[0..35] 再释放 go），待独立审查后实施并跑 r3。
> 证据见 `notes/EVIDENCE.md` §九·三十四。
>
> **历史状态（2026-12-17 r1）**：真机 v8 r1 已在 HMA-AL00 上执行（USB ADB，17:44:36 启动），
> 约 94s 后 kernel panic（`kernel_panic,fatal_exception` / `AP_S_PANIC`，boot_id
> `af6a1f7a…`→`d7a9ef4d…`）。设备侧日志因 f2fs 未落盘全零（6289B），主机未捕获；
> 无成功标记。两审查员复核后认为最可能 panic 点为**第一次 PI walk**；首要根因候选为
> **回收 miss / 目标页不是我们那页**（设备 `/proc/slabinfo` 可读但 `/sys/kernel/slab/*` 被拒，
> 旧 guard 在设备上 FAIL-OPEN），几何（mcast D_c=0x248/D_W=0x1f0/off=0x58）经独立复核静态自洽、
> 为次级。修复方案见 `work/diag/DEVICE-FIX-PLAN-R2.md`：主机实时捕获（adb exec-out tail，
> 实测中位 29.4ms/max 37.4ms，字节一致）、启动前清空日志+READY、`setsid` 启动形态（0.031s 返回）、
> `/proc/slabinfo` guard 回退+fail-closed、pre-walk 200ms 诊断延迟。旧版 §4.5 中
> “/proc/slabinfo 被拒、不可观测”已过时（可读，guard 可修复）；§4.6 的“需要可读内核指针”
> 也已被 slide capture 机制取代（见 §4.4）。
>
> **历史警告（2026-12-14，已被上述进展取代）**：S2 不可行（KMALLOC_MAX_CACHE_SIZE=8192，
> pipe bufs 走 order-2/3/4 页分配；uid 2000 受 pipe-max-size 限制）。设备链已切换到
> S2-free 的 `task+0x5F8` 置零路径（`GL_HKIP_PID_ZERO_COLLAT` + v8 AF_UNIX head/frag 双副本），
> QEMU 10/10 跑通；真机 r1 因上述 panic 尚未通过。

> 事实与证据见 [EVIDENCE.md](EVIDENCE.md)；未解问题见 [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md)；
> 参考实现的移植差异见 [PORTING.md](PORTING.md)；源码位置与查证规则见
> [../README.md](../README.md) 第一、二节。

---

## 一、这是什么

对 **CVE-2026-43499（GhostLock）** 的移植与复现。成因：`rt_mutex_start_proxy_lock()`
失败路径里的 `remove_waiter()` 清的是 `current->pi_blocked_on`，而真正排队的
任务保留了一个指向已摘除 waiter 的悬空指针（`kernel/locking/rtmutex.c:1847`）。

| 项 | 值 |
|---|---|
| 设备 | HUAWEI HMA-AL00（Mate 20），Kirin 980，HarmonyOS 4.0.0，Linux 4.14.116 |
| 设备归属 | 自有设备 |
| 已验证环境 | 本机 QEMU（TCG，`-cpu cortex-a76 -smp 8 -m 2048`） |
| **真机环境** | **已验证一次**：2026-12-19 R8 在 HMA-AL00 上完整跑通 uid 2000 → uid 0（7 次 walk 全部成功、无 panic）；残余 R8-R1..R8 仍为概率性记录 |
| 内核源码 | `build/Code_Opensource/kernel/`（唯一权威，见 README §一） |
| 产出重心 | 防御性结论（[SECURITY-IMPACT.md](SECURITY-IMPACT.md)）；复现用于验证这些结论 |

---

## 二、进度总览

| 环节 | 状态 | 证据 |
|---|---|---|
| 原厂内核在 QEMU 跑到用户态 | ✅ | `work/baseline/qemu-boot-ok.log` |
| 偏移回归 121 项（字段偏移 + `sizeof` + 必需符号；重建内核 121/121；设备偏移见 REFERENCE-TABLE §6.0） | ✅ | `scripts/verify-offsets.py` |
| 漏洞位置（`rtmutex.c:1847`） | ✅ | EVIDENCE §二 |
| `-EDEADLK` 回滚 + 悬空 `pi_blocked_on` | ✅ | `work/logs/proof-edeadlk.log` |
| 1288 字节内核栈覆盖，`rt_waiter` 在 payload `0x380` | ✅ guest 内实测 | EVIDENCE §九 |
| KernelSnitch 泄漏 `mm_struct`（uid 2000） | ✅ | EVIDENCE §3.4 |
| 指针写语义（只能写指针/NULL，唯一 `BUG_ON`） | ✅ 源码级定案 | EVIDENCE §四 |
| CFI-free 读 oracle（`random_table[5].data` → boot_id） | ✅ | EVIDENCE §3.7 |
| 目标 slab 可被丢弃（独立探针，无 `shrink`） | ✅ `42→41` | `work/logs/groom2-r5.log` |
| 端到端 uid 2000 → uid 0（旧链，用 `shrink`） | ✅ 单次 1/2~1/3 | [END-TO-END.md](END-TO-END.md)、`work/logs/gl-r2.log` |
| 无 `shrink` 全链：groom → 指针写 → 内核读 | ✅ `gl-ns-r22.log` | EVIDENCE §九·三补 |
| 无 `shrink` 完整提权：五笔写 → 活子进程 uid 0 + 全 capability | ✅ `gl-cred-r25.log`、`gl-cred-r35.log` | EVIDENCE §九·八补 |
| **uid 0 的进程写出 proof 文件** | ✅ `[proof] wrote path#0 (uid=0)`、`PROOF: MARK_UID0 uid=0` | EVIDENCE §九·十四补、`gl-cred-r35.log` |
| 完整流水线里无特权丢弃目标 slab | ✅ 无 `shrink`、无 root-only 写；`post` 修正后不再依赖槽位 | `work/logs/gl-ns-r20.log`、`gl-cred-r17.log` |
| 真机：内核与符号 | ✅ 与设备同源（banner 逐字节相同），205184 个符号 | `work/ota/NOTES.md` |
| 真机：侧信道拿 `mm` | ✅ 日志里共 29 次 `MM_LEAKED=`（不稳定，约 2/3） | `work/logs/dev-*.log` |
| 真机：无特权 groom | ✅ burn/pad/prefill/冻结/放空全部执行 | `dev-devprobe-r5.log` |
| 真机：order-3 分配 | ✅ 32448 字节 AF_UNIX 报文，4096 条 | 同上 |
| 真机：配置下回收+零符号写 | ✅ QEMU 上用同一份源码与参数 **4/7 命中** | `gl-unixprobeq-r24..r30.log` |
| **真机：回收+零符号写** | ✅ **R8 真机通过**（`r6-post guard=ok`、`WRITE-LANDED`、slide `0x147fa00000`） | `work/logs/dev-v8-full-r8.{raw,log}` |
| **真机：uid 0 + proof** | ✅ **`B_PROOF_MARKER stage=1 uid=0 euid=0`、`Uid: 0 0`、`CapEff=0000007fffffffff`**（2026-12-19） | EVIDENCE §九·三十五 |

---

## 三、链路

```
① KernelSnitch            → mm_struct 的内核地址（uid 2000）
② 让 mm 所在 order-3 slab 被丢弃，再用可控内容重占这 32 KiB
                           ⇒ "地址已知 ∩ 内容可控"的内核对象
③ rb_erase 指针写         → *(TARGET) = VALUE（VALUE 须是可读内核指针）
④ 打数据指针（CFI 无关）  → boot_id oracle / cred
⑤ 取得 uid 0
```

第 ② 步之所以必要：`rt_mutex_adjust_prio_chain()` 会在
`rt_mutex_dequeue()` **之前无条件**调用 `rt_mutex_top_waiter(lock)`
（`kernel/locking/rtmutex.c:678` vs `:681`），而 `tree_entry` 在
`struct rt_mutex_waiter` 偏移 0。所以 `lock->waiters.rb_leftmost` 必须
非空，且其 `+0x38` 等于 `lock` —— 这一对关系必须落在**我们控制内容**的页里。

---

## 四、历史困境记录（2026-12-13；**已被 2026-12-13 零符号链路与 2026-12-19 真机 R8 解决**，仅作背景）

### 4.1 一句话

**QEMU 上已经能稳定拿到 uid 0；真机上卡在"拿不到一个内核地址"。**
不是某个 bug 没修，而是本设备的权限模型 + 本设备内核的代码路径，把已知的
所有地址来源都堵死了。

> **后续（2026-12-13 晚 ~ 12-19）**：地址问题由零符号链路解决（`sched_class`
> 写入 fake task → `MSG_PEEK` / AF_UNIX drain 读回 → slide = 泄漏值 − `rt_sched_class`
> 链接时值，见 4.4-bis）；HKIP 由 `task+0x5F8` 清零解决（4.4-ter）；目标页归属由
> v8 groom + 48832B/3776B order-3 AF_UNIX 报文解决（4.4-quater、R4/R6/R7）；
> 真机首轮 walk panic 由 R8 waiter-stack 覆盖修复 + core_ctl exact-singleton CPU
> 选择解决。2026-12-19 13:14 真机全链成功（文首最新状态、EVIDENCE §九·三十五）。

### 4.2 已经确定能用的（真机侧，均有日志）

| 能力 | 证据 |
|---|---|
| 与设备同源的内核 + 205184 个符号 | `work/ota/Image-hma{,.kallsyms}`，banner 与设备 `/proc/version` 逐字节相同 |
| 侧信道泄漏 `mm_struct` 地址 | `work/logs/dev-*.log` 里 29 行 `MM_LEAKED=` |
| 无特权 groom（不读 slabinfo/sysfs/kallsyms） | `dev-devprobe-r5.log` 全流程执行 |
| order-3 分配（32448 字节 AF_UNIX 报文，最多 4096 条） | 同上 |
| 真机配置下"丢弃 + 报文回收 + 零符号写" | QEMU 上 `r24–r32` 为 **5/9**、`r24–r30` 为 **4/7**（按 `RECLAIM_HOLD` 统计；只写"5/7"是错的）：`gl-unixprobeq-r24/r26/r27/r29/r32.log` |
| 页内容可读回（内核写了什么） | `gl-probeq-r18/r19.log`（xattr + `getxattr` 差分） |
| QEMU 完整提权 | `gl-cred-r35..r40.log` 六次 `PROOF: MARK_UID0 uid=0` |

### 4.3 困境一：真机上拿不到任何内核地址（本轮调查确认）

`CONFIG_RANDOMIZE_BASE=y` 已编进内核（`work/dev/device-info/config.txt`），
所以必须知道 slide。而候选来源逐个实测都被拒：

| 来源 | 结果 | 依据 |
|---|---|---|
| `/proc/kallsyms` | ❌ 被拒 | `notes/DEVICE.md` |
| `perf_event_open`（op7p / Fire 7 的主路线） | ❌ `perf_event_paranoid=3`，两种模式都 EACCES | `work/dev/perf_probe.c` 实测 |
| tracefs `sys_enter_*` tracepoint | ❌ 两个 tracing 路径都没有事件目录 | 实测 |
| `/proc/sys/kernel/kptr_restrict` | ❌ 无读权限 | 实测 |
| `dmesg` | ❌ `CONFIG_SECURITY_DMESG_RESTRICT=y` + 无读权限 | `config.txt` |
| `/proc/cmdline`、`/proc/device-tree`、`/sys/fs/pstore` | ❌ 全被拒 | `notes/DEVICE.md` |
| OTA 的 boot.img 命令行（看有无 `nokaslr`） | ❌ 已查：命令行里**没有 `nokaslr`**，结合 `/chosen/kaslr-seed` ⇒ KASLR 确实生效 | `notes/DEVICE.md` 附录附记 |
| direct map 基址（物理映射别名路线的前提） | ❌ 实测：direct map 虚拟基址**每次启动随机**（delta 0…253 GiB），而取它的入口（`/dev/kmsg` 的 `"memory :"`、`/proc/kcore`、`/dev/mem`）在本设备全部不可用 | `notes/REFERENCE-TABLE.md` §0.2 |
| 预编译符号档案（LSPrivilege 路线） | ⚠️ 有同源符号表，但不知道 slide，链接时地址用不了 | — |
| 猜 slide（IonStack 路线） | ⚠️ 猜错即内核 panic 重启，候选空间不可承受 | — |

**其他项目（op7p、Fire 7 的 ghostlock-414-arm64）能成，是因为它们的设备
允许 perf 或允许读 kallsyms**；这两个前提在本设备都不成立。详见
`notes/DEVICE.md` 附录「slide / 内核地址来源的调查」。

### 4.4-bis ★ 零符号链路已跑通（2026-12-13，QEMU 验收达成）

`ghostlock-scapq-nosym` 在 `GL_NO_KALLSYMS` 下（无 `/syms.txt`、无 `/proc/kallsyms`）
完整跑通：捕获 `sched_class` 得 slide `0x1c95e00000`（2 MB 对齐）→ 六个符号地址
全部 = System.map 链接时值 + slide（lead 独立复核 6/6）→
`PROOF: MARK_UID0 uid=0 euid=0` + `wrote path#0` + `child status: Uid: 0 0`。
证据 `work/logs/scapq-nosym-r2.log`、`notes/EVIDENCE.md` 九·二十六补。

**剩余未完成**：真机 uid 0。设备侧读回介质已解决（AF_UNIX 全队列 drain，
`scap-drain-r3` 的 `DRAIN-CAPTURE-OK`）；真正的缺口是 **HKIP 认证环节**：
`task+0x5F8` 的字节级清零在设备上没有可行后端（S2 需要 4 MiB pipe，uid 2000
做不到；`VMEMMAP_START` 因 memstart 随机为负而不可解引用）；因此设备二进制
在**不定义** `GL_S2_ALLOW_BLIND_REDIRECT` 的构建里（= 5 个设备目标）编译期 fail-closed
（QEMU 演练目标才定义该宏），设备二进制因此不含 S2 之后的任何链写。

### 4.4-ter ★ S2-free 叶子清零 HKIP 绕过在 QEMU 跑通（2026-12-16）

新方案 v6（经 review-kernel / review-impl 独立审查，最终版 ACCEPT；此前 v1–v5
曾因问题被 REJECT；仅 QEMU 阶段）用
`gl_write_zero8()` 的 `rb_erase` 附带写一次清零 `task+0x5F8`（pid+tgid）：
`parent=target-8`、`rb_left=rb_right=NULL` → `__rb_change_child` 写
`parent->rb_right=NULL`；不再需要 pipe/S2。HKIP 分支
`GL_HKIP_PID_ZERO_COLLAT` 用 boot_id oracle 做 BEFORE（pid 小端）/AFTER
（`00000000`）硬门；proof 前用 `open("/proc/self/stat")` 触发 HKIP 检查后再
打印 MARK。

证据：正向 `work/logs/scap-null-r7.log`（`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
`hkip-gate`、`MARK_UID0 uid=0`、`[proof] wrote path#0`、child status Uid/CapEff、
无 panic/UID root escalation）；真 HKIP 负向 `work/logs/scap-null-hkipneg-r1.log`
（跳过清零写，`UID root escalation!`、无 gate/MARK/proof、无 panic）。
详见 `notes/EVIDENCE.md` 九·三十一补。

**仍未做**：真机执行与设备侧验收（mcast 载体几何/SELinux kernel SID 下 proof 通道/
boot-once 清理/`discard guard` 不可观测等，见 EVIDENCE 九·三十一补末节）。
`exploit/build/ghostlock-dev-unix-null` 仅编译，未上真机。

### 4.4-quater ★ Groom 目标页确定性丢弃 + AF_UNIX head/frag 双副本（2026-12-16）

groom v8（`review-kernel`/`review-impl` 多轮审查，v8 两审 ACCEPT）解决 QEMU 链的
回收瓶颈：

- fixed-geom `pre_count=35`（无 boundary/pad），删除 slot（对象下标）在
  pad/freeze/窗口中的使用；释放窗口为分配顺序 `pre[0..34] + post[0..34]`
  超集，`post[35]` 与 live child B 保留；
- A-last + `/proc/A/mem`：A 存活时释放 pre/post（CPU2 冻结目标），16 次
  ballast drain（ballast=1152/32 slabs，drain=16），再 kill A/wait/drop，
  最后 CPU2 `close(A memfd)` 作为目标 slab 的最后一次 `mmdrop`；
  close 后立即 `sendmmsg`，无 printf/sysfs/其他分配；
- ksnitch：geometry/MemTotal 首次 setuid 前缓存；失败 attempt 清理 pile 与
  arena/数组；`-1` 只作内部瞬态、`-2/-3` 为终态；fixed 等待 1500s；
  live child B 失败即清理并 abort；
- AF_UNIX 32448B 报文实际是 head 16KiB + frag 16KiB 两块 order-2；payload 在
  offset0 与 16064 各构造一份 fake page；capture 对 head/frag 双候选各自比较
  sent，恰好一个通过才采用（否则 fail-closed），并记录 `hit_copy`。

证据：

- g4 中间基线（修复目标丢弃、尚未双副本/重试修复）10 次：
  `work/logs/scap-null-g4-r1..r10.log`，全链成功 4/10，groom 到达 8/10，
  guard ok 8/8，guard-ok 首写 panic 4/8，leak abort 2/10。
- v8 正向 10 次：`work/logs/scap-null-v8-r1..r10.log`，**10/10 全链成功**；
  guard ok 10/10、leak abort 0/10、首写 panic 0/10；`hit_copy=frag` 5 次
  （r1/r2/r3/r5/r10），`head` 5 次（r4/r6/r7/r8/r9）；r5 实测 attempt1 失败→
  attempt2 成功；10 份日志均含 `DRAIN-CAPTURE-OK`、`HKIP-PID0-VERIFY PASS`、
  `write2/3 rc=0/0`、`hkip-gate fd>=0 getuid=0`、`MARK_UID0 uid=0`、
  `[proof] wrote path#0`、`CLEANUP(bootid-restore)`，无 panic/escalation/
  `hkip bit`/`[s2]`。
- 负向回归：`work/logs/scap-null-v8-hkipneg-r1.log`（NEG-SKIP、escalation ×3、
  MARK/gate 0、无 panic）；`work/logs/scap-null-v8-neg-r1.log`（capture→
  `HKIP-PID0-VERIFY: FAIL (BEFORE readback mismatch...)` →
  `CLEANUP(hkip-before-fail)`，无 gate/MARK/panic）。

残余（不计入已完成）：frag order-2 失败退化为 4×order0 的情形双副本不覆盖；
目标页 discard 后的物理 buddy 合并/被其它分配偷走仍可能使 guard-ok 后首写
panic（v8 本次 0/10）。真机仍未执行，设备阶段门禁见 EVIDENCE 九·三十二。

### 4.4-quinquies 真机 v8 准备与 ADB offline 阻断（2026-12-16 晚）

真机前新增 shared `B_PROOF_MARKER`（B 在 HKIP gate 后写 uid/euid/gate 结果，
父进程 shell-SID 打印；gate 中 HKIP 杀 B 时 stage=0）与设备目标
`GL_KS_WAIT_MS=3600000`；QEMU marker 回归正向 3/3（stage=1 uid=0）、
hkipneg stage=0、neg 无 marker，均无 panic。

真机只读预检通过（HMA-AL00 Android 10 / 4.14.116，uid/gid=2000，slabinfo/
meminfo 可读，peer `/proc/<pid>/mem` open OK，`/dev/hwlog_exception` open OK，
无 boot-once 标记）；但在首次设备写入前 adb 转为 offline（ping 100% 丢包，
reconnect/kill-server 无效），**尚未执行任何设备写**（未 push/未清标记/未跑
carrier 或 full）。须待用户唤醒/重连无线 ADB 后按 EVIDENCE 九·三十二补与
DEVICE-RUN-PLAN-A §0.12 执行。

### 4.4 困境二（**已被推翻**）：我们以为"没有路径把内核指针写进可控页"

> 2026-12-13 由独立子代理 `strategist` 推翻。以下是**错的**旧结论与**新的正确机制**。

**旧结论（错）**：`rt_mutex_adjust_prio_chain()` 的 `[6]` 不取锁、`rb_leftmost` 不是
task 指针、实测 `owner(+0x18)` 恒为 0 ⇒ 没有路径写 task 指针 ⇒ 拿不到泄漏。

**错在哪**：我们只走过 **ownerless 路径**——`exploit/src/glstage.c:142` 把 fake lock 的
`owner` 置 0，于是链在 `[9] !rt_mutex_owner(lock)` 处就 `return 0`，永远到不了
`[10]/[11]`。实测"`owner` 恒为 0"只是这条路径的必然结果。

**正确机制（参考实现的做法）**：把 `lock->owner` 设成**页内的 fake task**，
链就会进入 `[10] task = owner` → `[11]`，其中 `rt_mutex_adjust_prio()` →
`rt_mutex_setprio(p, pi_task)` 在 `kernel/sched/core.c:4783/4790/4796` 执行
`p->sched_class = &rt_sched_class / &fair_sched_class / &dl_sched_class` ——
**内核自己把静态符号地址写进我们页里的 fake task（`FT+0x150`）**。
`MSG_PEEK` 读回该字段即得一个真实的 text 指针 ⇒ **减链接时地址即得 slide，全程不需要任何可读接口**。

依据：

- `refs/ghostlock-hlk-al00/`（同 4.14.116，自述"零 slide 利用链"）：
  `docs/EXPLOIT.md §7`、`exploit/ghost1.c:100–119`；
- `strategist` 在本机离线构建内核上以模块直接调用 `rt_mutex_setprio` 验证两种形态
  都写回 `&rt_sched_class` 且无 oops：`work/logs/capmod-r3.log`；
  两次启动的泄漏值减 System.map ⇒ slide `0x17e9400000` / `0x15ff000000`（均 2 MB 对齐）；
- 设备常量已备：`rt_sched_class = 0xffffff800a35b430`（`work/ota/Image-hma.kallsyms`）；
  **设备** task_struct 偏移（`Image-hma` 反汇编实测）：`prio 0x140 / normal_prio 0x148 /
  sched_class 0x150 / pi_lock 0x87c / pi_waiters 0x888 / pi_top_task 0x898 /
  pi_blocked_on 0x8a0 / real_cred 0x7a8 / cred 0x7b0 / pid 0x5f8`
  （注意：重建内核是 0x974/0x980/0x990/0x998/0x8a0/0x8a8/0x6f0 —— 不要混用）。

⇒ **"拿不到 slide"不再是阻塞**；剩下的是把 capture 在真机配置下跑通（进行中）。

### 4.5 已经排除、别再重复的路线（省时间用）

- 用链接时地址直接写：真机 panic 并重启（`dev-full-r1`）；
- 靠 `/sys/kernel/slab/*`、`/proc/buddyinfo` 观测丢弃：被拒（`/proc/kpageflags` 也拒）。
  **2026-12-17 更正：`/proc/slabinfo` 在设备上可读**（`mm_struct 396 396 896 36 8 …:
  slabdata 11 11 0`，cache-wide num_objs/num_slabs 与 sysfs 同源）；旧 guard 走 sysfs 因此
  在设备上 FAIL-OPEN，修复方案改为读 `/proc/slabinfo` 并 fail-closed（DEVICE-FIX-PLAN-R2 §2）。
- xattr 桩（`mount`/`setxattr`/memfd `fsetxattr`）：真机 SELinux 全部 EACCES；
- 报文 spray 的"命中率"问题：曾经以为是它，实际是 groom 的槽位推断错
  （`CONFIG_SLAB_FREELIST_RANDOM=y`，见 `notes/EVIDENCE.md` 九·二十补），已修；
- 调 drain 的 push 次数/种子分组（r34–r37）：都是"先放空再推"的顺序错误，
  改成"邻域 ±35 释放 + 冻结时仍在链上"的配方后才稳定（`r24–r32` 5/9；`r24–r30` 4/7）。

### 4.6 解除条件（任一，具体可检验）

1. **一个 uid 2000 可读的内核指针**：任意 `/proc`、`/sys` 文件或驱动 `ioctl`
   返回结构里带一个内核地址即可。有了它 slide 直接算出，后续都是已有能力：
   五笔指针写 → 置 HKIP 位 → `cred = init_cred` → uid 0 → 写 proof。
2. **一个 uid 2000 可读的 slab/页分配状态接口**：能把 5/9 的回收命中率推近 1，
   但**不解决 slide**，仍需第 1 条。
3. **确认本设备启动时不带 KASLR**（例如 `/proc/cmdline` 里有 `nokaslr`）：
   那么链接时地址可直接用，也能走通。

### 4.7 上下文（接手前先看这些）

- 设备：`192.168.1.4:5555`，HMA-AL00，HarmonyOS 4.0.0，内核 `4.14.116`，
  `uid=2000(shell)`、`CapEff=0`、SELinux Enforcing。adb 连接**不稳定**，会掉线。
- 产物：`work/ota/`（内核与符号表）、`work/dev/`（探针与设备信息）、
  `exploit/`（构建：`make -C exploit build/ghostlock-cred` 等）、
  `scripts/`（`run-exploit.sh` 跑 QEMU，`device-run.sh` 跑真机，`check-docs.sh` 自检）。
- 真机纪律：**写操作必须先经用户同意**；只读探测可以直接做；
  一次只跑一个 QEMU（并发会 OOM）。
- 每轮结论都记在 `notes/EVIDENCE.md`（按「补」递增）与 `notes/DEVICE.md`，
  动手前先读这两份的最后一节。

## 五、下一步（2026-12-19 更新）

真机目标已达成（一次成功）。后续可做的工作按优先级：

1. **残余风险收敛**（R8-R1..R8，见 `work/diag/DEVICE-FIX-PLAN-R8.md` §3/§8.4）：
   FIQ/EL1 IRQ/`prev==next` 无计数路径、capture 物理归属、memhold/zram 漂移、
   core_ctl 依赖 readback；任何新修复仍须两名独立审查 ACCEPT 后再上真机。
2. **重复性统计（可选）**：当前只有 1 次真机成功，不构成成功率结论；若要统计，
   每次 fresh boot、成功即停，按 RUNBOOK-R8 全流程执行。
3. **防御性交付**（`notes/SECURITY-IMPACT.md`）：补丁建议、检测特征、加固项。
4. 已关闭的旧问题（4.6 的解除条件、S2/HKIP 后端等）不再需要处理；QEMU 侧旧链
   （`ghostlock`、`ghostlock-cred`）不再维护。

## 六、阅读顺序

1. [../README.md](../README.md) —— 路径总表 + 查证规则（先读，避免重复踩坑）
2. [DELIVERY.md](DELIVERY.md) —— 已交付什么（对外）
3. [EVIDENCE.md](EVIDENCE.md) —— 所有实测结论与证据路径（最新 §九·三十五）
4. [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md) —— 未解问题与验证方案
5. [END-TO-END.md](END-TO-END.md) —— 已跑通的链路与它的三条前提
6. [DEVICE.md](DEVICE.md) —— 真机差在哪
7. [SECURITY-IMPACT.md](SECURITY-IMPACT.md) —— 防御性产出
8. [REFERENCE-TABLE.md](REFERENCE-TABLE.md) —— 常量表
9. [PORTING.md](PORTING.md) —— 参考实现哪些能抄

## 七、2026-12-17 真机 r1 与修复进展（历史）

- **r1 真机全链尝试（唯一一次）**：17:44:36 启动 `ghostlock-dev-unix-null`（设备 sha `e30ab…`）；
  ~94s 后 kernel panic（`kernel_panic,fatal_exception` / `AP_S_PANIC`，boot_id
  `af6a1f7a…`→`d7a9ef4d…`），无成功标记。设备日志因 f2fs 未落盘全零（6289B），主机未捕获；
  启动 adb shell 因 `&& ... &` 异步子壳阻塞 94s。
- **审查**：两名新审查员（reviewer-capture / reviewer-kernel）审阅 `DEVICE-PLAN-V9.md` 并给出
  REQUIRED CHANGES；最可能 panic 点为首次 PI walk，首要根因候选为**回收 miss / 目标页不是
  我们那页**（设备 `/proc/slabinfo` 可读但 sysfs 被拒，旧 guard FAIL-OPEN）；mcast 几何
  D_c=0x248/D_W=0x1f0/off=0x58 经独立逐帧复核自洽、为次级。`E-0x1d0` 是 HLK 参考。
- **修复方案/实施**（`work/diag/DEVICE-FIX-PLAN-R2.md`）：
  * `scripts/device-capture.py`：`adb exec-out "tail -n +1 -f"` 实时捕获（raw+时间戳，非阻塞，
    4h 上限，EOF/中断 fsync）；启动前清空日志+READY；启动用 `setsid` 形态（0.031s 返回）。
  * 无害自检：209 行 BYTE_IDENTICAL；延迟中位 29.4ms/max 37.4ms；未运行 exploit。
  * `ghostlock.c`：设备 `/proc/slabinfo` 回退（缓存 fd 单读、slabs/total_objects/objects）、
    guard fail-closed（失败/未降 ⇒ ABORT-NO-DISCARD，置于 hwfd 门前）、设备跳过 tight-spray 后
    纯诊断 report；`report_mm_cache` 存 pre 的 total/objects。
  * `glstage.c`：pre-walk 200ms 诊断延迟（设备 `GL_PREWALK_DELAY_MS=200`）；QEMU 新增
    `ghostlock-scap-null-d200` 回归目标。
  * 文档：V9 事实更正、`geom.h`/`GEOMETRY-DEVICE` 的 E-0x1d0 归属、ghostlock.c 旧注释。
- **新二进制 sha**（2026-12-17 18:32）：
  `ghostlock-dev-unix-null` `516d8fbcf87238e77c50674d3d527cbe7e17e31a45b22803f154e77a67175081`；
  `ghostlock-scap-null` `03d67a3ad00f3eac6faa33a5786d69dc2c0d6296db715c4576e3c674f148514d`；
  `ghostlock-scap-null-d200` `3b7cfbca4518274361780cad207e4ee48e9fd2c2efe28c5161ad9d12eedab077`。
- **QEMU 回归**：`work/logs/scap-null-v10-r1.log` SUCCESS（601s，guard 71→70 ok=1，hit_copy=frag，
  marker stage=1）；d200 **SUCCESS**（349s，guard 72→71 ok=1，hit_copy=frag，marker stage=1）。
- 注释更正后重建（18:53）：dev `a8c7e28e…`（.text/.rodata 与 18:32 `516d8f…` 相同）。
- **仍待**：reviewer-capture 最终复核；把新设备二进制 push 到
  `/data/local/tmp/gl` 后执行 r2（带捕获+guard）并按判定表分析。设备当前仍为旧二进制
  `e30ab…`（USB adb 在线，boot_id `d7a9ef4d…`，无 marker/proof）。
- reviewer-kernel 最终复核：**ACCEPT**；两个前置项（runbook 建空文件、d200）已解决。

## 八、2026-12-18 R6（rev5.4）实施/验证状态（历史）

- **方案**：`work/diag/DEVICE-FIX-PLAN-R6.md` rev5.4（commit `280ddf6`）两名独立审查员
  ACCEPT；`work/diag/DEVICE-FIX-PLAN-R6-ADDENDUM-MEMHOLD.md` rev3（memhold 塑形）
  两名独立审查员 ACCEPT（条件：RUNBOOK 前置项/scale160000 QEMU 回归实际完成）。
- **代码**（commit `e96a6dd`/`8c039b5`/`bd8fecb` + 后续测试）：
  * `glstage.c`: compact fake page (gl_build_page_compact)；
  * `ksnitch.c`: model_ok 前 drop_pile K1；
  * `ghostlock.c`: R6 缓存 slabinfo/zoneinfo、early hh0/A monitor、O_PATH+memfd guards、
    K2 70 refs+16 ballast、step3b reset、pad/seed groups、one-shot skbuff prewarm、
    scratch、D drain sockets、Phase1/2a/final confirm、seed R8、baseline、close→send、
    post exact verify、capture_r6_stream_peek、gl_park scrub0x700；QEMU-only
    test hooks (STEP3B/PCPHIGH/H/ISO/FALLBACK/STEAL_DMA/STEAL_SKB/ORDER3/AMBIG)；
  * Makefile 3 device targets 加 `-DGL_R6_CAPTURE_PREP=1`；device build 不含 hooks；
  * qemu-init: glmatch/glshape[=<target>]/glstress(延迟65s)/glnoise/gltest env；runner 脚本。
- **QEMU v14 最终回归/强制门禁（全部完成，0 panic/walk；详见 `work/diag/R6-QEMU-GATE-SUMMARY.md`）**：
  * 最终 initrd basic：`v14-final-d200` SUCCESS 94s（pcp180→181）、`v14-final-r1`
    SUCCESS 98s（pcp172→173），check-v14-log PASS；叠加早前随机 seed `v14-r4-d200`
    （130s）/`v14-r1-scap-null`（260s）SUCCESS。`verify-offsets.py` 121/121。
  * 强制：H/ISO/FALLBACK/STEAL_DMA/STEAL_SKB/AMBIG 均按预期 fail-closed（pcp/slabinfo/mm
    检查解释），PCPHIGH 在 final baseline abort；STEP3B 与 ORDER3（修正版，两阶段
    `conf_pages=9` 走 (1,8) 路径）SUCCESS；全部 0 panic、no walk-on-stale。
  * 规模/背景：`v14-scale-d200`（glshape=160000）SUCCESS 125s（D=22，N=89819，
    drain_msgs=62082）；`v14-lowmem`（glshape=90000）fail-closed
    `post-prewarm A0=42179 < A0_req=60259`；`v14-glnoise`（dma4k churn）SUCCESS 102s。
  * 背景压力 5 次（glstress 延迟 65s 避开 Ksnitch 计时；首版无延迟造成 Ksnitch
    confirmed=104 计时污染，invalid 日志保留）：4 次 SUCCESS（pcp Δ+1、slab Δ0、
    guard=ok、check PASS），1 次 stress-4 在 final baseline 因背景噪声
    `pcp0=188 > high-2=184` fail-closed exit5（未 close/send/walk）；5 次均 0 panic。
  * 最终哈希：device `c1809246…`（.text `e3825732…` 不变，无 QEMU hooks）；
    scap-null `11f8c2e5…`；scap-null-d200 `384b9646…`；initramfs-v14 `7dae027a…`；
    initramfs-v14-d200 `6ba31169…`。
- **真机预检（boot_id `fd170350-3380-47eb-8486-1919bf8da357`）**：
  * fresh boot 后 `am kill-all` 清理后台（用户已授权重启/清后台方向），free_p 由
    开机低值/502k 平台回落并稳定在 ~320-358k，cma≤8192，hh0=0。
  * memhold target160000 已验证：`MEMHOLD pid=8269 free=159941 target=160000
    held=177393 zone=DMA`、oom_score_adj=-1000、VmRSS710112kB；预检脚本
    `scripts/r6-device-precheck.py` RESULT=PASS（`work/tmp/r6-precheck-device-now.out`）。
    随后后台漂移导致 free_p 降至~130k，真机 run 前将按 RUNBOOK 重新塑形/预检。
  * 设备 O_PATH 非 self、streamtest（sndbuf16777216/send36544/peek36544）均 PASS；
    临时测试二进制已删；`/data/local/tmp/gl` 预检时曾为 ec2b…，真机启动前必须按
    RUNBOOK §0.4 push 并核对 `c1809246…`（.text 与 ec2b 逐字节相同）。
- **残余风险签署（2026-12-18）**：用户已在 AskUserQuestion 明确选择 **“接受残余，
  跑一次真机 r6（推荐）”**（接受 device proactive/HARMONY、background
  S-identity/alias/PCP-mask、memhold zram/swap/父无法运行期监控可能导致
  walk-on-stale panic 的残余；成功即停，ABORT/panic 停止分析不自动重试）。
- **真机 r6 执行（2026-12-18，boot_id `db5a8fa9-09e0-42a0-9fba-0c24396dc626`）**：
  * 用户指示下用 `work/tmp/r6fill`（sha `864af886…`）把高 free_p 塑到 prehold
    `R6FILL pid=6862 free=369999 target=370000 held=82949`；随后 memhold
    `MEMHOLD pid=6891 free=159998 target=160000 held=209774 zone=DMA`；
    `scripts/r6-device-precheck.py` **RESULT=PASS**（`work/tmp/r6-precheck-final.out`）。
  * capture READY 后启动最终 `gl c1809246…`；host 日志显示完整 R6 门通过：
    `r6-post guard=ok`（mm 83/2988/2766→82/2952/2765、skbuff/dma4k Δ0、pcp340→341、
    hh0、free23424→23424、F4k26）。
  * 进入 GhostLock stage 后首轮 carrier walk：
    `carrier landed on tid 15168; triggering walk` 后无 `sched_setattr`/无
    `[probe] write rc=0`/无 capture/slide/marker，host capture 立即 EOF，设备重启；
    新 boot_id `8288b274-ea4c-4d32-9725-d2ac5c68ad2f`，
    `sys.boot.reason=kernel_panic,fatal_exception`，`sys.resettype=abnormal:AP_S_PANIC`，
    `persist.sys.boot.reason.history` 首项 `kernel_panic,fatal_exception,1797588257`；
    无 marker/proof 残留，设备日志 3204B 全零；host raw/log 保留
    `work/logs/dev-v8-full-r6.{raw,log}`，详见 EVIDENCE。
- **下一步（停止重试，先分析）**：真机 r6 在 r6-post guard=ok 后首轮 walk panic
  （walk-on-stale 残余/设备 capture 差异待定）；按约束不自动重试、不改代码，先结合
  `notes/2026-12-18-R5-review.md`（独立 R5 审查发现，附录）做根因分析；任何新
  修复/计划须经两名独立审查员 ACCEPT 后才能再上真机。
- **真机 R7 执行与 panic（2026-12-18，启动前 boot_id `2ed90273-a709-4c65-9afa-a1e700f91ff0`）**：
  * 预检 PASS（`work/tmp/r7-precheck-final.out`）：gl `488646c9…`/r6fill `864af886…`/
    dgram SO_PEEK_OFF streamtest PASS；r6fill+memhold 塑形 free159442 cma0 hh0。
  * host 日志 `work/logs/dev-v8-full-r7.log`（11956B，sha `85c1ae15…`）：
    Ksnitch base `0xffffffd940000000`，S=`0xffffffda5fa70000`，`r6-post guard=ok`
    （mm 82/2952/2730→81/2916/2729、skbuff Δ(0,0)、dma4k Δ(2,9)、f4k Δ1、
    tpl_groups=1 tpl_msgs=9、pcp336→336、hh0→0、A=23444、free23450→23450）。
  * 进入首轮 walk：`carrier landed on tid 15750; triggering walk` 后 host capture
    `+213.926s` EOF，无 sched_setattr/readback/capture/marker；**再次 walk 立即 panic**。
  * 重启后取证：新 boot_id `e0704b29-34ae-469c-9a36-086036a6902d`，uptime35.98s，
    `sys.boot.reason=kernel_panic,fatal_exception`，`sys.resettype=abnormal:AP_S_PANIC`，
    history `kernel_panic,fatal_exception,1797594202`；无 marker/proof，无 gl/memhold/r6fill；
    `/data/local/tmp/gl` sha 仍 `488646c9…`；设备 log 6420B 非全零 pull 至
    `work/tmp/devpull/full-v8-r7.devicefile`。
  * 下一步：停止重试；先分析 R6/R7 共同首轮 walk panic 根因（S 页物理归属残余 vs 设备
    运行时/几何差异），任何新修复需两名独立审查 ACCEPT，再上真机。

## 九、2026-12-19 R8（waiter-stack 覆盖修复 + core_ctl exact-singleton CPU 选择）真机全链成功

- **方案**：`work/diag/DEVICE-FIX-PLAN-R8.md`（rev5，两名独立审查员 ACCEPT）；
  实现 commits `0349977`（waiter-stack 修复主体：per-slot state、separate waiter/park CPU、
  nice-20 + policy-only sched_setattr、global pair-reuse fail-closed、pre-CMP abort/CMP
  handshake、QEMU-only abort/RT 测试、静态几何 checker、设备 precheck helper/gates）、
  `5db3a7d`（rev5 plan）、`b676770`（core_ctl exact-singleton CPU 选择：zero-init
  `cpu_set_t`、probe W affinity readback、设备上选 waiter 5 / park 4）、`3424438`
  （zero-init cached host `cpu_set_t`）、`c7517f3`（checker 检查 Image-hma 两处
  `core_ctl_spread_affinity` 调用点 `0x81e3600`/`0x81e3640`）。
- **门禁**（`work/diag/R8-GATE-SUMMARY.md`）：R8 实现代码审查 ACCEPT（无 blocking）；
  R8 就绪性审查 REJECT（流程/证据项）→ 补齐 `R8-GATE-SUMMARY.md`/RUNBOOK/precheck/日志；
  `verify-offsets.py` 121/121；`check-device-waiter-geometry.py` PASS；QEMU rev5 非-AQ basic
  （`v14-r8-final-basic.log`）与 HM4（`v14-r8-final-hm4.log`）SUCCESS / check-v14 PASS；
  pre-rev5 stress+noise SUCCESS（rev5 重跑在 Ksnitch 阶段超时未完成）、pre-CARRIER abort
  与 RT preempt 负向按预期；设备 `waiterprecheck` 实测 `sleep_policy=0->3->0`、
  `running_policy=0->3->0`；设备预检 `work/tmp/r8-precheck-final.out` **RESULT: PASS**
  （`waiter_cpu=5 park_cpu=4` exact、`cma=26 hh=0`、gl sha `b88910f0…`）。
- **真机执行**（RUNBOOK-R8，USB serial `HJS5T18A24021273`，fresh boot boot_id
  `4f05f298-d1c9-4926-9a4e-255776d8dd10`）：r6fill 370000（pid 7020）→ memhold 160000
  （pid 7041）→ host capture READY → `setsid ./gl` 启动 →
  `MM_LEAKED=0xffffffef74fb2a00` → `S=0xffffffef74fb0000 slot=12/36` → `r6-post guard=ok
  tpl_groups=1 tpl_msgs=9` → `[probe] write rc=0` → `r6 stream: mode=dgram_tpl msgs=9
  valid=1 slide=0x147fa00000 2MB_aligned=1` → `WRITE-LANDED` → `HKIP-PID0-VERIFY PASS` →
  `write2/3 rc=0/0` → **`B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4 gate_errno=0`** →
  子进程 `Uid: 0 0 4294967279 0`、`CapEff: 0000007fffffffff` →
  `CLEANUP(bootid-restore) rc=0`（+298.7s）。七次 walk 全部 `waiter-armed … guard=ok` /
  `sched_setattr=0 … waiter_guard=… guard=ok` / `walk completed`，无 panic/ABORT/guard=fail。
- **设备状态**：`sys.boot.reason=reboot,adb`、boot_id 未回退；成功即停（未 kill
  B/父/memhold/r6fill、未 reboot、未清 boot-once、未重跑同 boot）。
- **证据**：EVIDENCE §九·三十五；host `work/logs/dev-v8-full-r8.{raw,log}`（raw sha
  `6727da4f…`、log sha `ddd81f5c…`）、设备日志 `work/logs/dev-v8-full-r8.devicefile`
  （12892B，sha `c5d4f2b6…`）；RUNBOOK `handoff/RUNBOOK-R8.md`（§5 执行记录）。
- **残余**：R8-R1..R8-R8 仍按概率性记录（本次一次成功不消除）。

