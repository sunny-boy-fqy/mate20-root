# 审查修复记录 A（capture）— 2026-12-14

> 逐条核对源码后处理；每行格式：`编号 | 修了/驳回 | 一句话理由 | 证据（文件:行 / 构建）`。
> 只改 `exploit/`（tools/src/Makefile）；`scripts/`、`notes/`、H7/H8/H9/H12 属 lead 的负责范围。

| 编号 | 状态 | 理由 | 证据 |
|---|---|---|---|
| C1 | 修了 | pipe 创建+暖写移到 groom 释放窗口**之前**（`s2_prewarm_pipes()`，在 --s2 子进程 main 的 rlimit 提升后调用）；释放后只做 `F_SETPIPE_SZ`。这是 S2-VERIFY-FAIL 的机制级根因（640B `kcalloc(16,40)` 会先把刚释放的 32 KiB 块切成 kmalloc-1k slab） | `exploit/tools/ghostlock.c:242`（prewarm）、`:2346`（调用点）、`:486-500`（释放后仅 resize/等待丢弃） |
| C2 | 修了 | 重定向写之前先要求子进程报告"resize 是否真的创建了新的 kmalloc-16k slab"（`new_kmalloc16k_slabs>0`）；否则**不做任何盲写**并 fail-closed | `exploit/tools/ghostlock.c:424`（S2-GUARD-FAIL 分支）、`:152-158`（s2_pkt 携带 newslabs） |
| C3 | 修了 | 所有失败/成功退出路径统一到 `gl_park_safe()`：先把 `random_table[5].data` 重定向到我们自己永不释放的 S1 页（>=0x18 字节，附带写留在页内），然后永久 `pause()`；S2 失败（尚未写 oracle）也改为 park；armed pipe 不 close（进程 park，不退出） | `exploit/tools/ghostlock.c:2260`（gl_park_safe）、`:4489`（S2 失败 park）、`:4710`（HKIP 失败）、`:4837`（链路成功 cleanup）、`:4845`（write1 落地但 owner 读失败） |
| C4 | 修了 | cleanup 不再把 `sysctl_bootid` 本身当 value（16B 数组 + rb_erase 附带写会越界）。改为把 `random_table[5].data` 指向 S1 页内 `base+0x2000` 的 scrub 区：boot_id 读到我们的字节（无害），附带写落在页内；且要求 `g_cap_slide!=0` 才允许恢复写（否则 random_table 本身地址不对） | `exploit/tools/ghostlock.c:2260-2276`（scrub + slide 门槛）、`:4837` |
| C5 | 修了（GDB 复核**已取消**：改由 review2 的日志算术确证） | 二进制内实现"同一 boot 只允许一次 cred 交换"：`O_CREAT|O_EXCL` 标记 `/data/local/tmp/.gl-boot-once`（回退 `/tmp`），已存在则打印 REFUSE 并永久 park；证明子进程写完 proof 后 **park 而不是 _exit**，避免 `exit_mm` 对附带写污染过的 `mm->exe_file` 做 `fput` | `exploit/tools/ghostlock.c:4570-4590`（标记/REFUSE）、`:1720-1740`（proof 后 park）；**现已由日志算术替代 GDB**：review2 用 15 份 `gl-cred-r*.log` 的 `Uid:/Gid:` 首字段做 14/15 精确匹配，定位附带写在 `value+8`（=`init_cred.gid/suid`），见本表 P1-5(A4) 行与 `work/diag/review2/SUMMARY.md` |
| C6 | 驳回（不改代码，文档定性） | `geom.c` 当前**未被任何设备目标链接**（Makefile 设备目标无 geom.c），因此不构成设备门禁；已在本表与计划文档注明"不得再作为设备门禁"。代码保留但不再被设备路径使用 | `exploit/Makefile`（设备目标列表，无 `src/geom.c`） |
| C7 | 修了 | `gl_write` 现在检查 `sched_setattr()` 返回值，非 0 直接返回 -1；同时记录并打印 `carrier_rc`（载体返回值），不再把"没触发 walk"当成功 | `exploit/src/glstage.c:446-460`（sr 检查）、`:165`（g_carrier_rc）、`:239`（记录） |
| H1 | 修了 | 四个设备目标全部加入 `-DGL_S2_INTEGRATION=1`（`ghostlock-dev`/`-dsym`/`-dev-nosym`/`-dev-unix-nosym`），否则 `gl_bytezero` 永不 arm、设备二进制不可能提权 | `exploit/Makefile`（四个设备 recipe 均含 `-DGL_S2_INTEGRATION=1 -DGL_CARRIER_MCAST=1`） |
| H2 | 修了 | 第二轮 order-3 burst 改用 `g_xattr_payload`（fake page），不再发 0x41 marker；`aligned_payload` 仅作回退 | `exploit/tools/ghostlock.c:4217-4221` |
| H3 | 部分修了（残余风险记录） | 已消除最危险后果：proof 子进程不再 exit → 不会 `set_mm_exe_file/fput` 伪指针。`mm->user_ns` 被附带写污染的残余风险仍在（写入后不再释放 mm，进程 park），已记录；彻底修法需额外读回+修复写，会再消耗 pair/写预算，未做 | `exploit/tools/ghostlock.c:1720-1740`；风险见 progress-A |
| H4 | 修了 | `GL_SLOTS` 8→16（full 链 8 次写 + 重试/诊断余量） | `exploit/src/glstage.c:36` |
| H5 | 驳回（不当主路径，加注释） | `GL_HKIP_PID_ZERO_DIRECTMAP` 只保留为 A/B 目标 `ghostlock-scapq-dmz`，Makefile 注释明确"NOT a device path"；设备目标用 `GL_HKIP_PID_ZERO`（bytezero） | `exploit/Makefile`（dmz 目标注释） |
| H6 | 修了 | ksnitch 扫描窗口不再固定 2 GiB：读取 `/proc/meminfo` MemTotal 与调用方 range 取大（上限 16 GiB），避免设备 8 GB 漏 mm | `exploit/tools/ksnitch.c:354-355`（KS_LINEAR_MAX）、`meminfo` 解析块（want_span 处） |
| H7/H8/H9/H12 + scripts/notes/status | 驳回（超出本代理范围） | lead 明确负责 `scripts/`、`notes/`；H7/H8/H9 是脚本/头文件来源问题，H12 是 `scripts/device-run.sh` | 本表范围内不改 |
| H10 | 修了 | S2 子进程加 `PR_SET_PDEATHSIG=SIGKILL`；exec 前关闭除 0/1/2 与交接 socketpair 外的全部 fd（按 RLIMIT 上限扫，不再固定 1023） | `exploit/tools/ghostlock.c:291-315` |
| H11 | 修了 | `GL_CHAIN_CRED` 构建下编译掉 `gl_escalate()`（避免链成功后多 fork 一个故意 SIGSEGV 的 helper） | `exploit/tools/ghostlock.c:4876` |
| Medium: armed pipe 无兜底 | 修了 | 由 C3 的 `gl_park_safe()` 覆盖：arm 之后任何失败都 park，不 exit/不 close pipe | 同 C3 证据 |
| Medium: bytezero 重试账目 | 驳回（设计已变） | 现在通过 pipe0/pipe1 读回**确定** bufs 在哪个候选并直接用该 pipe arm，不再需要"另一候选重试"；`gl_bytezero_seed(1)` 已处理"pipe 中已有 1 个满 buffer"的账目 | `exploit/tools/ghostlock.c:430-470`（读回判定）、`exploit/src/glstage.c`（seed API） |
| Medium: pipe 参数漂移 | 修了（说明） | 源码现为 `GL_S2_PIPES=64`；旧日志（16/16）是旧二进制产物，本轮起日志需与源码一致；`SCM_RIGHTS` 253-fd 上限已加编译期 `#error` 与运行期 RLIMIT 警告 | `exploit/tools/ghostlock.c:141`、`:2324-2345`（fd 预算检查） |
| Medium: cleanup 的 slide 依赖 | 修了 | `gl_park_safe()` 要求 `g_cap_slide!=0` 才写恢复；否则只打印并 park（不会写未重定位地址） | `exploit/tools/ghostlock.c:2265-2271` |
| Medium: 死宏 | 部分修了 | 移除无效的 `-DGL_TASK_PID_OFF=0x5f8`；`GL_HKIP_ONE_WRITE`/`GL_CAPTURE_MODE` 目前仍无使用，保留但已在 Makefile 注记为无效果（清理它们要多改多处目标，留待统一整理） | `exploit/Makefile`（`GL_TASK_PID_OFF` 计数 0） |
| Medium: mcast 载体首次 socket() 时序 | 修了 | 新增 `gl_carrier_prepare()`，在 futex 线程启动前就创建 mcast socket；futex 返回后的载体只剩 `setsockopt()` 一个 syscall（其 copy 必须是该线程最后一次栈写） | `exploit/src/glstage.c:193-212`、`:378`（gl_write 调用点） |

## 构建证据

以下目标全部重新编译通过（无 error/undefined）：
`ghostlock-dev`、`ghostlock-dsym`、`ghostlock-dev-nosym`、`ghostlock-dev-unix-nosym`、
`ghostlock-scapq-s2v`、`ghostlock-scap-full`、`ghostlock-scap`、`ghostlock-scapq-nosym`。

## 仍待办（不在本轮可完成范围）

1. **C5 的 GDB 复核**：审查自己指出 `init_cred+0x10` 附带写与 QEMU `PROOF uid=0 euid=0` 矛盾，需 GDB 在 write2/write3 后读 `init_cred+8..0x20` 确认精确落点；这需要一次 QEMU 运行，等 B 恢复后再做。
2. **C1/C2/C3 修复后的 S2 端到端验证**：预暖 pipe 方案与 newslabs 门槛需要在 QEMU 上重跑（`s2v-r12+`），确认 `S2-VERIFY-OK`。
3. H7/H8/H9/H12、scripts/notes/status 文档类问题由 lead 处理。

## H9 另一半（stamp.c / carriers.h）

| 编号 | 状态 | 理由 | 证据 |
|---|---|---|---|
| H9(2) | 修了（标注为旧实验，禁止设备） | 未重新生成 `carriers.h`（它只被 QEMU 旧 stamp/trigger_test 工具包含，当前没有任何设备目标链接它），而是在 `carriers.h` 顶部与 `stamp.c` 顶部加醒目警告：方向已反、正确关系在 `scripts/measure-carriers.py` 与 `work/diag/ecarrier/scan.py`、**禁止用于设备**，并写明正确关系（lock/task 在 ~0xc8/0xd0，waiter 字段随 offset 增大而更浅）。`stamp_reach`/`stamp_chain` 重新编译通过 | `exploit/include/carriers.h:1-22`、`exploit/src/stamp.c:1-16` |

## r14 诊断记录（S2 验证运行）

- 启动：`s2v-r14`（含 C1 预暖 pipe、C2 newslabs 门槛、稳健 slab 计数）。
- 该运行的 job 句柄在作业注册表中丢失（一次 `job_output` 报 unknown job 后 `job_list` 为空），**无法 `job_kill`**；它由 `scripts/qemu-serial.sh` 的 `timeout 1300` 自行结束，持有串行锁期间不启动新的 QEMU（遵守串行纪律）。
- 日志停在父进程 ksnitch 扫描阶段（`[ks] searching 252 candidate linear bases ...`），尚无 `[s2]` 行；结束后据 `[s2]` 行填诊断（newslabs 来源/值、resize 前后、`read` 回的 `word0`）。

# 第二轮独立审查（work/diag/review2/SUMMARY.md）逐条处置 — 2026-12-14 20:40+

> 接手工程师 engineer 处理。格式：`编号 | 状态 | 一句话理由 | 证据（文件:行 / 构建 / 日志）`。
> 允许改的范围：`exploit/`（含 Makefile/include/src/tools）+ `work/diag/`；`scripts/`、`notes/` 归 lead。

## P0（血止）

| # | 状态 | 理由 | 证据 |
|---|---|---|---|
| P0-1 | 修了 | `ghostlock-dsym` / `ghostlock-dev` 补上设备 task_struct/mm 偏移，否则用 QEMU 默认值把 `init_cred` 写进真机 `pi_blocked_on` | `exploit/Makefile:246`、`:254`（新增 `-DGL_OFF_REAL_CRED=0x7a8 -DGL_OFF_CRED=0x7b0 -DGL_OFF_MM_OWNER=0x328 -DGL_TASK_HKIP_INDEX_OFF=0x5f8`）；两个目标重新编译通过 |
| P0-2 | 修了 | S2 重定向写改为**编译期门禁**：只有 QEMU 演练目标定义 `GL_S2_ALLOW_BLIND_REDIRECT`；设备目标不定义 ⇒ 一次写都不发、直接 fail-closed（不会对未知内核页写 8 字节） | `exploit/tools/ghostlock.c`（`s2_verify_and_arm()` 的 `#ifndef GL_S2_ALLOW_BLIND_REDIRECT` 分支）；`exploit/Makefile` 只在 `ghostlock-scapq-s2v` / `-scapq-full` 加该宏 |

## P1（让"成功"有意义）

| # | 状态 | 理由 | 证据 |
|---|---|---|---|
| P1-3 (A2) | 修了（部分） | ① `gl_write()` 现在把载体 `-EFAULT` 当**硬失败**返回 -1（copy_from_user 失败 ⇒ 栈上什么都没写）；② 落地判据改为各自读回：write1=读 boot_id 得 `mm->owner`（已是任务指针才算落地）、bytezero=子进程自持 `/proc/self/stat` fd 打印 `Pid=0`、write2/3=子进程 `/proc/<pid>/status` 的 `Uid:` 读回、cleanup=再读 boot_id；③ `rc=0` 只在日志里表示"walk 被触发"，不再作为成功依据 | `exploit/src/glstage.c:449-462`（EFAULT 分支）；`exploit/tools/ghostlock.c`（`[proof] self-stat`、`[gl] child status: Uid:`）；反例口径见 scapq-r3.log `write2/3 rc=0/0` 但 `RESULT: uid=2000` |
| P1-4 (A3) | 修了 | 每对伪 (lock,waiter) 只允许用一次：新增 `s1_pair()` 运行期断言（复用则打印 `PAIR-REUSE` 并 fail-closed），所有写入点改为固定 pair 编号（write1=0、bitmap=1/2、write2=3、write3=4、bytezero=5、S2-probe=6、redirect=7/8、cleanup=9、chain-probe=10），`GL_PAIR_COUNT` 10→**11**（11 对占 payload 0x400..0xEE0，仍避开 donor 0xFE0/FT 0x1400） | `exploit/tools/ghostlock.c`（`s1_pair()` + `GL_PAIR_*`，全部 `g_gl_page.locks[N]` 已无裸用点）；`exploit/include/glstage.h:62`；**实证**：修复前 `t2-full-r1.log:1325` 正是 `kernel BUG at kernel/locking/rtmutex_common.h:69`（`BUG_ON(w->lock != lock)`）——probe 与 write1 复用 pair0 |
| P1-5 (A4) | 记录（不改实现） | 附带写恒落 `value+8`（不是 +0x10）⇒ write2/write3 会把 `init_cred.gid/suid` 写成一个内核指针的两半；**所有 QEMU `PROOF` 都是在共享静态 `init_cred` 已被污染的内核里产生的**。改用进程私有 fake cred 是正确方向，但需要新的 fake cred 页与 4 笔以上写预算（pair 空间只余 0），本轮未实现 | 本表 + `work/diag/progress-engineer.md` 的 RISK 一节；pair 空间见 `glstage.h:52-62`（0x400..0xEE0 全用满） |

## P2（S2 / 设备可行性 / HKIP 备选）

| # | 状态 | 理由 | 证据 |
|---|---|---|---|
| P2-6 A (dmz) | 评估完成 | 成功条件可写成公式（见下"HKIP 备选评估"）；失败=解引用 fault⇒panic | `arch/arm64/include/asm/memory.h:197,253`、`pgtable.h:39` |
| P2-6 B (VMEMMAP_START) | **评估结论：不可行** | `vmemmap = (struct page *)VMEMMAP_START - (memstart_addr >> PAGE_SHIFT)`；`CONFIG_RANDOMIZE_BASE=y` 时 `memstart_addr` 被随机成**负数**（`arch/arm64/mm/init.c:676`）⇒ vmemmap 起点 = VMEMMAP_START + \|memstart\|/4K×64 **高于** VMEMMAP_START；而 populate 只覆盖有效 pfn 的 struct page 区间 ⇒ `VMEMMAP_START`（pfn = memstart>>12 < 0）**未映射**，rb_erase 的 `parent = value & ~3` 解引用即 fault | 同上 + `include/asm-generic/memory_model.h` 的 `__pfn_to_page`；设备 `notes/CURRENT-STATE §4.3` 实测 direct map 每次启动随机 |
| P2-6 C (放弃绕过) | 评估完成 | `hkip_check_uid_root()` 检出 root creds 时 `pr_alert("UID root escalation!")` + **`force_sig(SIGKILL, current)`** + 返回 -EPERM（`drivers/hisi/hhee/hkip/critdata.c:57-77`）。检查点：`fs/namei.c:305`（root 属主 inode 的权限检查）、`security/commoncap.c:84`（**每次 capable()**）、`kernel/cred.c:433`（prepare_creds）、`kernel/fork.c:1758`（fork）。⇒ 已打开的 console fd 上 `write()` 不触发检查 ⇒ **PROOF 可打印**；`getuid()` 不触发 ⇒ 值为 0；但任何 `capable()`/fork/root 属主路径会 SIGKILL。写世界可写目录（DAC 直接通过、不调 capable）**可能**成功，但不可依赖 | 上述 4 个调用点 + `# CONFIG_HKIP_PROTECT_CRED is not set`（`work/dev/device-info/config.txt`）|
| P2-7 (P6 waiter_off) | **修了（M1，验收 REJECT 后）** | 旧值 `0x98` 已废止：真实链是 `SyS_setsockopt 0x60 → sock_common_setsockopt 0x40 → udp_setsockopt 0x30 → do_ip_setsockopt 0x1b0`（`ip_setsockopt` 已被 LTO 内联，无独立帧），copy 在 `sp+0x38`、`L=0x108` ⇒ `D_c=0x280−0x38=0x248`，`off=0x248−0x1f0=**0x58**`（futex 侧 `0xa0+0x220−0xd0=0x1f0` 已复核）。旧 `0x98` 混用了 `level==SOL_SOCKET` 分支的 `sock_setsockopt(0x80)`。现 5 个设备目标均为 `-DGL_WAITER_OFF=0x58`，并由 `exploit/src/glstage.c` 的 `_Static_assert(GL_WAITER_OFF == 0x58u)` **编译期钉住**；设备二进制重建成功即证明 0x58 生效 | `work/diag/E-CARRIER-CANDIDATES.md`（推导表 + 订正记录，逐帧证据：`stp x28,x27,[sp,#-96]!`@0x1ed8a54、`cmp w22,#1; b.ne`、`sub sp,#0x40`@0x1ede86c、`stp x22,x21,[sp,#-48]!`@0x202cc68、`sub sp,#0x1b0`+`add x0,sp,#0x38`+`mov w2,#0x108`@0x1fecfe8/ec）、`exploit/src/glstage.c` 静态断言 |
| P2-8 (P8 超时语义) | 记录 | 400 ms 是**机制载荷**（制造 requeue 未发生让 W 走 `handle_early_requeue_pi_wakeup` 早退、保住陈旧 `pi_blocked_on`），不是清理超时；不得简化 | `exploit/src/glstage.c:GL_FUTEX_TIMEOUT_MS` |
| P2-9 (devprobe 载体) | 修了 | `ghostlock-devprobe` 补 `-DGL_CARRIER_MCAST=1 -DGL_WAITER_OFF=0x98`（**M1 后统一为 0x58**）`-DGL_CARRIER_LEN=0x108` 与设备偏移；否则它用 QEMU 的 0x380，设备上装不下 waiter | `exploit/Makefile`（devprobe recipe）|

## P2.5（groom 缺陷）

| # | 状态 | 理由 | 证据 |
|---|---|---|---|
| G3 | 修了 | `buddy_order3()` 的 `/proc/buddyinfo` 采样从"紧释放→spray 之间"移到**释放窗口之前**（`b3_pre_release`），不再用一次开文件去偷刚丢弃的块 | `exploit/tools/ghostlock.c`（`b3_pre_release` 采样点 + tight spray 用缓存值）|
| G4 | 记录+告警 | `slot==0` 时 `freeze_idx` 无法计算（`pre_count-slot` 越界）⇒ 冻结的 `pre[0]` 不在目标 slab ⇒ 静默不丢弃。打印 `WARN G4`，行为未改（避免把现有成功轮改成 abort） | 同上（`freeze_idx` 处）|
| G5 | 修了 | `first=-1`（slot==35 且 pad_n==0）时少释放一个对象、页面没被清空，原代码 `(void)hit` 丢弃。改为打印 `target-slab release: hit=%d want=%d ... WARN: page NOT fully emptied` | 同上（tight release 块）|
| G6 | 修了 | 设备上 slab 计数不可读时 guard 是 **fail-open**（`g_reclaim_ok` 恒 1）。改为显式打印 `discard guard UNAVAILABLE ... guard is FAIL-OPEN`，不再静默 | 同上（discard guard 块）|
| G2 | 已修 | `g_s2_cand[1]=+0x4000` 的无条件推导随 order-4 重做一起删除：候选改为"64 KiB 基址 / 其上 32 KiB 半块"，由 `S2 & ~0x8000` 计算 | `s2_verify_and_arm()`（r18 S2-VERIFY-OK）|

## P3（工具/死代码/断言）

| # | 状态 | 理由 | 证据 |
|---|---|---|---|
| P3-15 | 记录 | `stamp.c` 用 `MCAST_MSFILTER` 不落栈（`ip_sockglue.c:1114-1131` 用 `memdup_user`）；正确 optname 是 `MCAST_*_SOURCE_GROUP`（`glstage.c` 的 `GL_CARRIER_MCAST` 正是 46）。`carriers.h`/`stamp.h` 几何说明基于错误 optname ⇒ 已在 `carriers.h` 顶部标注 QEMU-only/禁止设备；并修正 `task=0xd0 → 0xc0`（TASK = PRIO−0x20） | `exploit/include/carriers.h:1-22,6` |
| P3-16 | 修了 | 死宏清理：`-DGL_LINK_SYSCTL_BOOTID`（6 处）与 `-DGL_HKIP_ONE_WRITE`（1 处）从 Makefile 删除（代码零引用）；`ghostlock-scapq-hkip1` 注释改为"历史 A/B，宏已无效果" | `exploit/Makefile` |
| P3-17 | 修了 | 载荷布局断言：`_Static_assert(GL_PAIR_BASE+(GL_PAIR_COUNT-1)*GL_PAIR_STRIDE+0x80+0x60 <= 0x1000-0x20)`，并把 donor(0x1000..)/FT(0x1400..) 结构重叠 0xBC0 字节、但**写入字段互不重叠**（donor 写 +0x28/+0x140/+0x148，FT 写 +0x28/+0x118..+0x150）这一事实写成注释 | `exploit/src/glstage.c`（`gl_build_page()`）|

## HKIP 备选评估（详细）

前提：HKIP 的拒绝是 `force_sig(SIGKILL)`，不是"拒绝某个调用"。任何一条备选都必须**不发** HKIP 的检出来完成 cred 切换，或接受进程被杀。

- **A（dmz：`value = mm & ~0xffffffff`，一笔写，不需要 S2/bytezero）**
  - 可解引用条件（写成公式）：`value = mm & ~0xffffffff` 必须 ≥ 线性区起点
    `PAGE_OFFSET + (0 - memstart_addr)`（`__lm_to_phys` 见 `asm/memory.h:253`）。
    用偏移表示：`off = mm - PAGE_OFFSET` ⇒ 成功 iff `off & ~0xffffffff >= (u64)(-memstart_addr)`。
  - 失败概率的保守界：`memstart_addr` 是 `ARM64_MEMSTART_ALIGN` 的随机倍数（`init.c:676`），
    令 `M = -memstart_addr`、`d = 4 GiB - (M mod 4 GiB)`；mm 的物理页落在 RAM 内，
    失败窗口宽度 `d` ⇒ **P(fail) ≈ d / (mm 可落入的物理区间跨度)**，跨度 8 GiB 时最坏
    `d=4 GiB` ⇒ 上界 **50%**（跨度取 4 GiB slab 区时最坏 100%）。失败 = EL1 数据 abort ⇒ panic。
  - 结论：仅当能读到 `memstart_addr`（真机不可）或愿意接受 ~50% panic 时可用；比 S2 方案差。
- **B（`value = VMEMMAP_START = 0xffffffbf00000000`）—— 不可行**
  - `asm/pgtable.h:39`：`vmemmap = (struct page *)VMEMMAP_START - (memstart_addr >> PAGE_SHIFT)`；
    负 memstart（KASLR）⇒ `vmemmap > VMEMMAP_START`；`__pfn_to_page(pfn) = vmemmap + pfn`
    且 populate 只覆盖有效 pfn 的 struct page（sparsemem-vmemmap）⇒ VMEMMAP_START 对应
    pfn = `memstart>>12` < 0，**未映射**；rb_erase 的 `parent = value & ~3` 立即 fault。
  - 唯一可成立的情况：`memstart_addr >= 0`（线性区 KASLR 未生效且 pfn 0 有效）；
    设备实测 direct map 每次启动随机 ⇒ 不成立。**因此"一笔确定性绕过"不存在。**
- **C（放弃绕过，直接换 cred）**
  - `hkip_check_uid_root()`：`pr_alert("UID root escalation!")` + `force_sig(SIGKILL, current)`
    + 返回 -EPERM（`critdata.c:57-77`）；触发点：root 属主 inode 权限检查（`fs/namei.c:305`）、
    **每一次 `capable()`**（`security/commoncap.c:84`）、`prepare_creds`（`cred.c:433`）、
    `fork`（`fork.c:1758`）。
  - ⇒ 用"已打开的 console fd"打印 `PROOF: MARK_UID0 uid=0` **可以**（write 不查权限）；
    `getuid()` 返回 0；但进程会在第一个 `capable()`/fork/root 属主路径处被 SIGKILL
    （文件写不可靠：世界可写目录的 DAC 检查不走 capable，**可能**成功但不可依赖）。
  - 结论：能拿"控制台上的 uid=0 证据"，拿不到"稳定的 root 能力"；不可作为提权交付。

## A4（`init_cred` 被附带写污染）：两个明确选项（**只写清，不实现**）

事实（review2 15 份 `gl-cred-r*.log` 的 `Uid:`/`Gid:` 首字段 14/15 精确匹配）：rb_erase 的附带写落在
`value+8`，而 write2/write3 的 value 是 `init_cred` 指针 ⇒ 静态 `init_cred.gid/suid` 被写成该指针
的高/低两半；QEMU 日志里能直接看到 `Uid: 0 0 4294967292 0`（saved uid = 0xfffffffc）与
`CapEff 0000007fffffffff`。**所有历史 QEMU `PROOF` 都是在这样一个被污染的内核里跑出来的。**

**选项①：接受 + 文档标注（本轮现状）**
- 语义：只要 `real_cred/cred` 指向 `init_cred`，`getuid()/euid()`、`capable()` 等都按
  `cap_effective` 与 `uid` 判定，`gid/suid` 的垃圾值不影响提权判定；`suid=-4` 只影响
  `setresuid` 之类的语义，而 chain 成功后进程立刻 park，不会再做 cred 变更。
- 代价/风险：若内核后续路径读 `init_cred.suid/gid`（例如 `setuid`、某些 LSM 钩子、
  `sys_setresuid` 的合法性检查）会得到垃圾；同 boot 内第二次换 cred 仍被 boot-once 标记禁止。
- 交付口径：**必须在所有"PROOF"结论旁注明"在 init_cred.gid/suid 被污染的内核里取得"**。

**选项②：改用"自有页里的私有 fake cred"（未来工作，需要扩预算）**
- 做法：把一份 `struct cred` 预置在我们已完全控制的载荷页（S1 页或 S2 的 64 KiB 块）里，
  `usage` 给大值、`uid/euid/suid/fsuid=0`、`cap_effective/permitted` 给满、
  `user_ns = &init_user_ns`（其地址 = 链接时值 + slide）；然后只写
  `task->real_cred` / `task->cred` 两个指针（2 笔写）。
- **代价 1（附带写位置不变）**：rb_erase 的附带写仍落 `value+8`；value=fake_cred 地址时，
  `+8` 正是 `cred->gid/suid`（struct cred 布局：usage@0、uid/gid/suid/fsuid@4/8/12/16…）。
  所以要么接受 gid/suid 垃圾（与选项①同样的问题，只是从静态对象换成了自有页、不再污染
  init_cred），要么再补 1 笔写（例如 byte-zero `fake_cred+8`）把 gid/suid 修正 ⇒ **多 1 对 pair**。
- **代价 2（pair/布局）**：现 `GL_PAIR_COUNT=11` 已把 0..10 全部分配（write1/bitmap×2/write2/
  write3/bytezero/S2-probe/redirect×2/cleanup/probe）；12 对会把 pair 区写到 payload 0xFF0，
  与 donor（kernel S+0x1000，xattr 构建 payload 0xFE0 起）**重叠** ⇒ 需要重排载荷布局
  （例如把 donor/FT 后移或缩小 pair 步长），这会影响 capture 的 FT 偏移，必须重新 QEMU 验证。
- 收益：不再依赖被污染的静态 `init_cred`；`gid/suid` 可控；`put_cred` 也不会释放静态对象
  （自有页永不释放）。
- **结论**：本轮不实现（风险/预算都不划算）；如以后要做，按"扩到 12–13 对 + 重排载荷 +
  重跑 capture/S2/链"整体评估，不要只改一处。
