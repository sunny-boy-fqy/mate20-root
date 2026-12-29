# RUNBOOK：Route A + A2（伪装 SELinux permissive）真机执行

> 日期：2026-12-29（rev2，采纳独立审查 B 的 B1/B2/B3 与 N1–N4）。
> 目标：在**一次**真机运行里同时完成——
> (1) 复验 2026-12-27 的 sink-lock 修复；
> (2) 首次实施 A2：用 2 笔 `gl_write` 伪造 `policydb.permissive_map`，使 SELinux 判定层对窗口内的
> 源 type 放行（`getenforce` 仍显示 Enforcing）。
> 依据：`work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md` §3；实现与核实见
> `work/diag/shizuku/PLAN-A2-PERMISSIVE.md`。**A2 未在任何真机执行过。**
> QEMU 只能验证两笔写不 panic（`ss_initialized=0` ⇒ `security_compute_av` 走 `goto allow`，
> 根本不读 `permissive_map`）；SELinux 效果只能在真机验证。

---

## 0. 授权与前置门（未满足任一不得动手）

1. **用户明确授权**真机写操作：清 marker/日志、`adb reboot`、push、塑形、启动 gl、验收探针。
2. **两名独立审查 ACCEPT**（项目纪律；12-26 的豁免只覆盖那一次）。
3. QEMU 门：`work/diag/shizuku/logs/routeA-perm-qemu-r2.log` →
   `python3 work/diag/shizuku/check-routeA-perm-log.py <log>` **RESULT: PASS**
   （含 `[route-a-perm] W1 begin …`、`W2 begin …`、`… W1=0 W2=0`；walk/sink-lock/sched_setattr/
   waiter-armed 各 11）。
4. 设备：USB adb 在线（`HJS5T18A24021273`），Android 10 / SDK 29，user build，SELinux Enforcing，shell uid=2000。
5. 一次 run 一次 fresh boot；同一时间只跑一个真机 run（**不要同时跑 QEMU**）。
6. 设备写仅限 `/data/local/tmp`；不 remount / 不刷机 / 不改系统分区。
7. 失败/panic 后**不自动重跑**，且**不再发任何 adb 命令**（只做 host 侧取证）；重跑须重新授权 + 清 marker + fresh boot。

---

## 1. 交付物与校验

| 项 | 值 |
|---|---|
| 设备二进制 | `work/diag/shizuku/build/ghostlock-dev-routeA-perm` |
| sha256 | `9430baa9021af644da2dbc27ae724f0e033c93709719dbcfc0c447e661002aa2`（1,359,136 B；`bash rebuild-device-perm.sh` 产出） |
| QEMU 预演 | `logs/routeA-perm-qemu-r2.log` + `check-routeA-perm-log.py` |
| 构建脚本 | `rebuild-device-perm.sh` / `rebuild-qemu-perm.sh` / `build-initramfs-perm.sh` / `run-routeA-perm-qemu.sh`（**不改动**已 pin 的原脚本） |
| helper | 沿用 `RUNBOOK-SHIZUKU-ROUTE-A.md` §1 的 sha（`waiterprecheck` `383b4c46…`、`streamtest` `4acf4f0b…`、`memhold` `e2a28d82…`、`r6fill` `864af886…`、`opathtest` `555a7ec3…`） |

> **sha 基线说明（N4）**：12-27 pin 的 `da7332ea…`/`cb503baf…` **本轮未能逐字节复现**——同一份
> git HEAD 原始源码在**两个不同构建目录**重编即得两套 sha（设备 `1895f82f…`/`8c2edfd5…`、QEMU
> `4b8fd16b…`/`dc6486df…`；工具链 `Buildroot 2020.02-00011-g7ea8a52 gcc 8.4.0`）。构建用 `-g`，
> DWARF 嵌入构建目录 `comp_dir` 与行号 ⇒ **不同目录/不同源码的产物天然不可逐字节比较**。
> `build/ghostlock-{qemu,dev}-routeA` 已被重编覆盖为 `8ed7f4f7…`/`1508b52f…`（gitignore 生成物）。
> ⇒ **本次 sink-lock 复验是“源码同一性”验证，不是 12-27 二进制同一性验证。**
> A2 改动对未加宏构建是**语义 no-op**（逐节比对仅 `.debug_info/.debug_line/.debug_str` 不同，
> `.text/.rodata/.data` 逐字节一致；`.bss` 为 NOBITS）。2026-12-29 用**含 begin 标记的当前树**重测：
> pristine(HEAD) `dc6486df…`/`8c2edfd5…` vs current `cc221f02…`/`c9993fa1…`（QEMU/设备）
> ⇒ differing=3、**non-debug=NONE**。
> 注：该比对在**两个不同构建目录**进行，`.debug_*` 差异同时包含行号位移与 `comp_dir` 路径差异；
> **判据是“非调试节逐字节一致”**，不是整文件 sha。

> `scripts/r6-device-precheck.py` 的 `EXPECTED_GL_SHA` 锁的是旧值：不要改 tracked 脚本，
> 用 `work/tmp/r6-device-precheck-routea-perm.py`（已把常量改成 §1 的 sha）。

---

## 2. A2 的精确语义（实现口径）

- 伪造节点 `S+0x800`（64B）：`next=0`、`startbit=1098`、`maps[1]=0xFFFFFFFFFFFFFFFF`、`maps[0]=0`、`maps[2..5]=0`。
- **确定性放行 type 1162..1225**（`maps[1]`；1162 为报告反推值，仓库内不可证）。`maps[0]` 会被 W1 的附带写**强制覆盖**成
  `&policydb.permissive_map.node` ⇒ 其放行集合由地址位型决定：bit39..63 恒为 1（⇒ 1137..1161），
  bit0..20 由地址决定，**bit21..31 随 KASLR slide 每次开机不同**。
- init(773)/kernel(786) 低于 `startbit` ⇒ **仍 Enforcing**。
- W1 `gl_write(pair7, task, policydb+0x1c8, S+0x800)`；W2 `gl_write(pair8, task, policydb+0x1d0, S+0x880)`
  ⇒ `highbit = low32(S+0x880)`（须 ≥ 1225；不足时打印 `WARN highbit low32=…`）。
  `protectable`(`+0x1d4`) 被写成非 0（取值依赖 S，设备典型 `0xc0`）：**策略 reload 在 A2 后可达**，见 §6.2。
- 顺序必须 W1→W2（中间态 `highbit=0` ⇒ `ebitmap_get_bit` 提前返回 0）。
- 位置：Route A **成功分支内**、`gl_park_safe("bootid-restore")` **之前**（之后永久 `pause()`）。
- **walk 顺序（panic 归因用）**：1–8 = Route A 链（probe/write1/pid oracle/pid zero8/cred oracle/3×zero8），
  **9 = W1**，**10 = W2**，**11 = bootid-restore 清理**。
- **与原报告的设计差异（N2）**：报告 §3.1/§3.6 用 `startbit=1142`（`maps[0]` bit20 技巧）+ W2 value `S+0x400`；
  本实现用 `startbit=1098` + `maps[1]=~0` + W2 value `S+0x880`——因为 `maps[0]` 必被附带写覆盖且 bit≥21 随 slide 变。

---

## 3. 与 `RUNBOOK-SHIZUKU-ROUTE-A.md` 的**五处**偏离（其余步骤完全沿用其 §4.0–§4.6）

1. push 的 gl 换成 §1 的 `ghostlock-dev-routeA-perm`（sha 核对）。
2. 最终 precheck 用 `work/tmp/r6-device-precheck-routea-perm.py`。
3. 日志/capture 文件名带 `-perm` 后缀（不覆盖 12-26 证据）。
4. **启动后允许（且必须）发只读 adb 探针** —— 这是对原手册 §4.6「之后到结果判定前不发任何 adb 命令」的
   **显式例外**。前置条件：① host 日志已出现 `[route-a-perm] … W1=0 W2=0` 且已 flush；
   ② 期间 host 日志**无** `Kernel panic`/`BUG:`/`ABORT-*`；③ 只发 §4 表中的**只读**命令。
   **一旦出现 panic/异常，立即停止发 adb**（只做 host 侧取证）。
5. **收尾用 `adb reboot`** —— 这是对原手册 §4.6「成功即停，**不要** reboot」的**有意覆盖**：
   A2 之后 `permissive_map.node` 指向 S 页，必须靠重启复位（§6.1）；重启前先完成 §4 取证与 §5 归因记录。

---

## 4. 执行与验收

### 4.1 启动前 before 探针（同一 boot；**只跑这一个**）

```bash
S=HJS5T18A24021273
timeout 10 adb -s $S shell 'ls -l /data/system/packages.list >/dev/null 2>&1; echo "before packages.list rc=$?"'
timeout 15 adb -s $S shell 'logcat -b events -d | grep "avc: denied" | grep scontext=u:r:shell:s0 | tail -3'
```

期望 `rc=1` + `avc: denied { getattr } … tcontext=u:object_r:packages_list_file:s0 tclass=file permissive=0`。
此后该三元组 `(shell, packages_list_file, file)` **进入 AVC 缓存**（命中缓存时用缓存的 `avd->flags`，
不再重算）——它就是 §4.3 的缓存对照。

> **禁止在 A2 窗口内读 `/sys/fs/selinux/policy`（B2）**：被放行后会走
> `sel_read_policy → security_read_policy → policydb_write → ebitmap_write(&policydb.permissive_map)`，
> **遍历伪造 node 链表**（S 页已释放时即 UAF 读；未释放时见下述越界写/读后果）。
> 因此 before/after 探针一律用**文件/目录**三元组，不碰 selinuxfs。
> **且不得为确认存在性而 `stat`/`ls` 探针 2 的路径**（`/data/system/dropbox`）——那会污染它的三元组，使 after 失去新鲜性。
> **若仍发生 policy 读（我们或设备上其它进程）——真实后果（按 `policydb.h:377-386` 更正）**：
> `put_entry` **没有边界检查**（有检查的是 `next_entry`），恒返回 0 ⇒ **不会返回 `-EINVAL`**，`services.c:3611-3612`
> 的早退也不触发（无 vmalloc 泄漏）。实际后果：`ebitmap_write`（`policydb_hkip.c:3461` 调用；设备编译
> `ss/policydb_hkip.o`，`security/selinux/Makefile:14`）序列化伪造 map 比空 map **多 36 B**：头 12 B +
> 按**绝对** `rounddown(bit,64)` 分组的 **3 组 × 12 B**（node `startbit=1098`、`maps[0]`=pdb+0x1c8 指针、
> `maps[1]=~0` 的正位落在 **1088 / 1152 / 1216**；空 map 只有 12 B 头）。而 `security_read_policy`
> （`services.c:3590`）只按 `policydb.len` 分配 `vmalloc_user`（`:3598-3600`）⇒ **越界写 36 B**
> （`fp->len` 同时下溢 36）；返回的 `*len` 膨胀 36 B ⇒ `plm->len` 抬高 ⇒ `simple_read_from_buffer`
> （`selinuxfs.c:416`）**向用户态越界读 36 B**，`sel_mmap_policy_fault` 的 `roundup(plm->len, PAGE_SIZE)`
> （`:432`）边界同样被抬高。36 B 绝大多数落在页尾 slack 内（约 99.1%），**约 0.9%（36/4096）概率跨入
> vmalloc guard page ⇒ 内核 fault/oops/panic**。触发面不止操作者：窗口内任一源 type
> 命中进程（含报告给出的 `su`/`untrusted_app`）打开 `/sys/fs/selinux/policy`（`S_IRUGO`）即可——
> **A2 自己把这条路径变成可达**。⇒ 记录为“环境被破坏”，按 §6.1 走重启；**不得**把读的成功/失败解释成缓存语义。

### 4.2 启动（沿用原手册 §4.4–§4.6）

capture + `CAPTURE-READY` → `setsid ./gl …`（env 传 `GL_STARTER_APK/BIN`）→ 之后只看 host 日志，
直到出现 `[route-a-perm] … W1=0 W2=0`。

### 4.3 after 探针（全部只读；前提见 §3.4）

| # | 命令（`adb -s $S shell …`） | 期望 |
|---|---|---|
| 1 | host 日志 `grep -a "route-a-perm"` | `W1 begin target=… value=…`、`W2 begin target=… value=…`、`pdb=… node=… value=… startbit=1098 maps1=0xffffffffffffffff W1=0 W2=0`；无 `WARN highbit` |
| 2 | `ls -ld /data/system/dropbox` | **成功**（此前 `avc: denied { getattr } … dropbox_data_file:s0 tclass=dir`）——**新鲜三元组，A2 生效的主证据** |
| 3 | `ls -l /data/system/packages.list` | **仍 rc=1**（§4.1 已缓存）——缓存对照，**不涉及 policy 读** |
| 4 | `head -c 1 /data/system/users/0/settings_secure.xml` | **仍 rc=1**（DAC 0600 system 拦住 open/read；SELinux 侧该文件 `getattr` 本就 granted ⇒ 这是**纯 DAC** 对照）——A2 不绕过 DAC |
| 5 | `getenforce` | `Enforcing`（伪装） |
| 6 | `cat /proc/self/attr/current` | `u:r:shell:s0`（域未变） |
| 7 | `cat /sys/fs/selinux/avc/cache_stats` | 与 before 对比（misses/allocations/reclaims） |
| 8 | `logcat -b events -d | grep -i avc | tail -20` | shell 源的新拒绝应消失或变 granted；记录原文 |
| 9 | host 日志全门 | Route A 门齐全（`HKIP-PID0-VERIFY PASS`、`[route-a]` 三笔 zero8、`B_PROOF_MARKER`、`[shizuku]` starter、`CLEANUP(bootid-restore)`），walk/sink-lock 各 11，无 `ABORT-*`/`PAIR-REUSE`/`CHAIN-FAIL`/panic |
| 10 | 只读取证 | `gl-shizuku.log` 的 `shizuku_server pid`；`ps`/`/proc/<pid>/status`；uptime/boot_id/`persist.sys.boot.reason.history` 未变 ⇒ 运行期无 panic |

判据以**系统调用返回值**为准，不以“有无 avc 日志”为准。

---

## 5. 失败模式映射与 panic 归因（B3）

**panic/异常时：立即停止一切 adb 命令**，只做 host 侧取证，并在**任何清理/reboot 之前**记录：

| 记录项 | 含义 |
|---|---|
| `walk completed` 计数 | **8** ⇒ 崩在 W1；**9** ⇒ 崩在 W2；**10** ⇒ 崩在 bootid-restore 清理；**11** ⇒ 11 次写全完成 |
| 是否出现 `[route-a-perm] W1 begin` / `W2 begin` | 定位崩在哪一笔（begin 行在 walk 之前打印并 flush，即使 host 丢最后一行也能定位） |
| 是否出现 `[route-a-perm] … W1=0 W2=0` | 两笔写都已返回 |
| 是否出现 `CLEANUP(bootid-restore)` | 清理写已返回 |
| host 日志最后一条**完整**行 | 区分 walk 中/后（`waiter-armed` / `sched_setattr` / `carrier landed` / `W sink-lock`） |

| 现象 | 含义 / 处理 |
|---|---|
| `[route-a-perm] unusable slide … -> parking` | slide 未捕获或非 2MB 对齐；park，不重试 |
| `W1/W2 != 0` / `write failed -> parking` | 走 `gl_park_safe`；查对应 `waiter-armed`/`sched_setattr`；不重试 |
| 探针 2 仍被拒 | ① 窗口未覆盖 shell（换 `GL_PERM_STARTBIT`/`GL_PERM_MAPS1` 重编，良性失败）；② 该三元组此前已被缓存（换新鲜三元组） |
| 探针 3 变成功 | 说明缓存被冲刷（`avc_reclaim_node`）或语义与预期不符 → 记录并重新分析（**不会**遍历 policydb） |
| `WARN highbit low32=…` | 捕获的 S 页 low32 过小 ⇒ permissive 效果不完整；记录，判为未达标（`highbit` 实测值 = `[route-a-perm]` 行 `value=` 的低 32 位） |
| `/sys/fs/selinux/load` 被 uid 0 写入（策略 reload） | **A2 后可达**（DAC 0600 root 过；SELinux `SECURITY__LOAD_POLICY` 被 A2 放行；`kshield_chk_sel_write_load()` 默认直通（**定义不在本树，待证**））⇒ `memcpy(oldpolicydb,&policydb)`/`memcpy(&policydb,newpolicydb)`/`policydb_destroy(oldpolicydb)`（`services.c:2199/2204/2214`）**静默抹掉伪造**、A2 失效并泄漏 S 页节点；`try_free` 因 `protectable` 非 0 不 kfree 故**不崩**（若 `protectable==0` 则会对 S 页指针 kfree → 崩）⇒ 记录，判为环境被破坏，重启 |
| 窗口内发生 policy 读（我们或他人） | **36 B 越界写 + `fp->len` 下溢 36 + `plm->len` 膨胀 36 B 的越界读**（`ebitmap_write` 3 组：1088/1152/1216）；约 0.9%（36/4096）跨 vmalloc guard page ⇒ 内核 fault。**不会**返回 `-EINVAL`、**不会**走 `services.c:3611-3612` 早退（`put_entry` 无边界检查、恒 0）。⇒ 记录为环境被破坏，按 §6.1 重启；不得判为“缓存被冲刷” |
| `getenforce` 变 Permissive | 不应发生（编译期常量）；若出现立即停并取证 |
| 有人/某进程读 `/sys/fs/selinux/policy` | 违反 §4.1 禁令；会遍历伪造 node（S 页已释放则 UAF）→ 记录并按 §6.1 处理 |
| `Kernel panic` / 设备重启 | 立即停；按上表归因；记 boot_id/uptime/boot.reason/resettype/history；**不自动重试** |
| 成功后 kill 进程 / 关机阶段 panic | **预期内的悬垂指针后果**（§6.1），不算 A2 失败；记录后重启 |
| `[gl] REFUSE: a credential swap was already attempted in this boot` | 旧 `.gl-boot-once` 未清 → 清 marker + fresh boot（需授权） |

---

## 6. 红线（必须写进执行记录）

1. **成功后 `policydb.permissive_map.node` 指向 S 页**（exploit 进程 socket 队列里的 skb 数据页）。
   进程被 kill / socket 关闭 / datagram 被取走 ⇒ 页释放 ⇒ node 悬垂。**危害面不止“窗口内 shell 判定”**：
   任何**被放行**的 `/sys/fs/selinux/policy` 读都会经
   `security_read_policy → policydb_write → ebitmap_write(&policydb.permissive_map)`
   **遍历 node 链表**（B2）⇒ 页释放后即 UAF 读。⇒ **窗口内禁止读 policy；唯一安全收尾是重启**
   （重启本身不遍历 policydb，但**不得**据此推断“其它路径也不遍历”）。
   若关机流程先杀进程再做事，可能在关机阶段 panic —— **已知且可接受**，须预先写明。
   **本轮已定位其机制（与 A2 的悬垂 node 无关）**：关机 teardown 会杀 B（victim），而 Route A 的
   HKIP-PID0 把 B 的 `task->pid` 清零 ⇒ `do_exit()` 命中 `kernel/exit.c:784-785` 的
   `if (unlikely(!tsk->pid)) panic("Attempted to kill the idle task!")` ⇒ **收尾重启必然 panic**，
   设备经 RDR 自动重启恢复（§8 实测）。这也解释了「成功即停、不 kill exploit 进程」这条纪律：
   kill B 会立刻走同一条 panic 路径。
2. **`protectable`(`policydb+0x1d4`) 被 W2 写成非 0，取值依赖 S**（设备典型 `0xc0`，来自 `PAGE_OFFSET=0xffffffc000000000`；
   若 S 落在 `0xffff8000_xxxxxxxx` 则为 0）。**策略 reload 在 A2 之后是可达的**（uid 0 写 `/sys/fs/selinux/load`：
   `selinuxfs.c:1805` 节点 0600 root、`selinuxfs.c:482` 的 `SECURITY__LOAD_POLICY` 被 A2 自己放行、
   `kshield_chk_sel_write_load()`（**定义不在本树**，仅 `selinuxfs.c:495` 调用点 ⇒ “默认 `!current->inspected`
   直通”是**待证假设**；结论方向保守，只多一条禁令））⇒ reload 成功后
   `memcpy(oldpolicydb,&policydb,…)`（`services.c:2199`）→ `memcpy(&policydb,newpolicydb,…)`（`services.c:2204`）
   **静默覆盖伪造（A2 失效）**并泄漏 S 页节点；`policydb_destroy(oldpolicydb)`（`services.c:2214`）→
   `policydb_hkip.c:774` 的 `policydb_destroy` → `ebitmap_destroy(&p->permissive_map)`（`policydb_hkip.c:854`；
   设备编译 `ss/policydb_hkip.o`，`security/selinux/Makefile:14`）→ `try_free(e->protectable, n)`（`selinux_harden.h:35`，另一变体 `:47`）
   因 `protectable` 非 0 而**不 kfree、不崩**（若为 0 则会对 S 页指针 kfree → 崩）。
   ⇒ 窗口内**禁止写 `/sys/fs/selinux/load`**；重启即清。
3. **整机级安全降级（N1）**：确定性窗口 1162..1225 **包含 `su`(1169) 与 `untrusted_app`(1191)**
   （`zygote`=1227 恰在窗口外）⇒ **本次运行期间所有 untrusted app 失去 SELinux 强制**；
   （注：1162/1169/1191/1227 均为报告反推值，仓库内不可证；实际覆盖以真机 `avc: granted` 与探针返回值为准）
   另有 `maps[0]` 带来的 1137..1161（bit39..63 恒 1）与随 slide 变化的低位集合。
   效果持续到重启；`getenforce` 仍显示 Enforcing。窗口内不要做与本项目无关的操作。
4. **天花板**：A2 只放行 SELinux 判定层。DAC 仍生效（uid 0 但 `CapEff=0`）；`CAP_*`/mount/ptrace 仍需 A3；
   无内核模块/持久化。

---

## 7. 残余风险

| 编号 | 残余 | 缓解 / 状态 |
|---|---|---|
| A2-R1 | 合并运行：sink-lock 与 A2 同一次执行 | walk 计数 8/9/10/11 + `W1/W2 begin` 标记归因（§5）；A2 在成功链末尾 |
| A2-R2 | 设备 `.bss` **首次写入**（本项目此前只写 `.data`/task_struct/slab） | 源码确认 `policydb` 无 `__wr`、不在 prmem RO 池；`pahole` 独立证实 `permissive_map` 偏移 0x1C8；QEMU 验证写链 |
| A2-R3 | 已加载策略若已含 permissive type，会被整体覆盖 | 本地三份设备 CIL `typepermissive`=0；仅语义影响 |
| A2-R4 | 已缓存的 AVC 拒绝不因 A2 失效 | 探针 2 用新鲜三元组取证、探针 3 作缓存对照；flush（`avc_cache_threshold`→0）需额外 pair + 布局迁移，本轮不做 |
| A2-R5 | 成功后 node 悬垂（含 policy 读遍历路径） | §6.1；窗口内禁读 policy；收尾只用重启 |
| A2-R6 | 窗口与真实 shell type 不交叠 ⇒ A2 无效果 | 宽窗口 1137..1225 覆盖**报告值 1162**（`REPORT-TEMP-ROOT-EQUIVALENCE.md` §2 称来源为“设备 precompiled sepolicy 解析”，但仓库内无法复核；`notes/EVIDENCE.md` §九·三十八 的口径为地址位型反推）；失败为良性 |
| A2-R7 | 天花板（DAC/CapEff/域不变） | 探针 4/5/6 为对照 |
| A2-R8 | sink-lock 复验是**源码同一性**而非 12-27 二进制同一性（N4） | §1 说明；本轮二进制 `9430baa9…` |
| A2-R9 | host capture 可能丢最后一行 | `W1/W2 begin` 行在 walk 前 flush；按 §5 表归因 |
| A2-R10 | 策略 reload（`/sys/fs/selinux/load`）在 A2 后可达 ⇒ A2 静默失效 + 节点泄漏 | §6.2；窗口内禁止写 load；`protectable` 非 0 时不崩 |
| A2-R11 | policy 读被放行后序列化伪造 ebitmap ⇒ **36 B 越界写 + 36 B 越界读**（3 组 1088/1152/1216），约 0.9% 跨 vmalloc guard page ⇒ 内核 fault（`put_entry` 无边界检查，**不会** `-EINVAL`） | §4.1 禁令；探针不碰 selinuxfs policy 节点；窗口内禁止任何进程读 policy |
| A2-R12 | **本 boot 内核从未发起 suspend**（`suspend_stats` 全 0）⇒ sink-lock 针对的 freezer 触发路径（`freeze_task → fake_signal_wake_up` 唤醒 O）**未在真机重放** | 观察窗口只覆盖「无自发 panic」；shell 无权写 `/sys/power/state`（`system:system 0660`），`dumpsys suspend_control` 被厂商拦 ⇒ 本轮无法从 shell 侧强制 suspend；直接验证须让设备真正进入 suspend（拔 USB / 灭屏后等待）后再观察 |
| A2-R13 | **收尾重启必然 panic**：关机 teardown 杀 B（victim），而 Route A 的 HKIP-PID0 把 B 的 `task->pid` 清零 ⇒ `do_exit()` 命中 `kernel/exit.c:784-785` `panic("Attempted to kill the idle task!")`（**与 A2 的悬垂 node 无关**） | 本轮实测 `sys.boot.reason=kernel_panic,attempted_to_oomd_the_idle_task!`、`resettype=abnormal:AP_S_PANIC`，pstore 上下文 `[pid:0,cpu4,<B 的 comm>]`、`Kernel Offset: 0x1ad3000000`；设备经 RDR 自动重启恢复（新 boot_id、A2 已失效）。收尾重启前先确认不再需要设备侧证据 |

---

## 8. 执行记录（2026-12-29，合并运行：sink-lock 复验 + A2 首次实施）

- **授权**：用户明确「与 A2 合并、需要独立审查、全部授权，你自行决定」。
- **独立审查**：两名审查员（机制正确性 / 安全与就绪性）各两轮 + 最终确认，**均 ACCEPT**
  （A：写机制自首轮起未变且已验证，B1/B2' 闭合；B：独立复跑 QEMU r2 门 PASS、+36 B 推导与
  全部引用行号核实无误）。本轮采纳的修订：五处偏离显式声明、after 探针作为 §4.6 例外、
  reboot 作为有意覆盖、policy 读禁令与 **+36 B 越界写/读**后果、reload 可达性、
  panic 归因 8/9/10/11、逐笔 `W1/W2 begin` 标记、`WARN highbit` 告警。
- **QEMU 门**：`logs/routeA-perm-qemu-r2.log` → `check-routeA-perm-log.py` **RESULT: PASS**
  （11/11/11/11 + 两条 begin + `W1=0 W2=0` + `CLEANUP` + 0 forbidden）。
- **fresh boot**：清 `.gl-boot-once`/proof/`gl-shizuku.log`/`gl-full-routea-perm.log` → `adb reboot`
  → `boot_id a7cf6208-0a54-4259-97af-2382fc95a501`、`sys.boot.reason=reboot,adb`、
  `sys.resettype=normal:COLDBOOT`、`am kill-all`。
- **push**：gl `9430baa9021af644da2dbc27ae724f0e033c93709719dbcfc0c447e661002aa2`（1,359,136 B）；
  5 个 helper sha 全部匹配。
- **能力预检**：`opathtest same=1 uid=2000`；`streamtest … match=1 queue_ok=1`；
  `waiterprecheck ok=1 affinity_sel main=2 waiter=5 park=4 exact、RLIMIT_NICE 40/40`。
- **塑形**：free_p 稳定在 ~307k（< 390000）⇒ **本轮未用 r6fill**；`am kill-all` 后 free_p 352087
  → `memhold 160000`（`MEMHOLD pid=7955 free=159974 target=160000 held=192359 zone=DMA`，
  `oom_score_adj=-1000`、`VmRSS 769776 kB`）。12-26 的陈旧 `r6fill-r6.log` 重命名为
  `r6fill-r6.log.stale-2026-12-26`（预检的 r6fill 检查为可选分支）。
- **precheck**：`work/tmp/routea-perm-precheck-final.out` **RESULT: PASS**
  （DMA free 158609、cma 33、hh 0、F4k 0、mm_struct 360/36/8、affinity 2/5/4 exact、
  gl sha 一致、无 marker/proof/残留）。
- **before 探针**（只跑一个）：`ls -l /data/system/packages.list` → `rc=1`，审计
  `avc: denied { getattr } … packages_list_file:s0 tclass=file permissive=0`（此后进入缓存）。
- **capture**：`scripts/device-capture.py` → `work/logs/dev-routea-perm-1.{raw,log,capture.out}`，`READY_OK`。
- **启动**：`2026-12-29T20:30:07+08:00`，
  `GL_STARTER_APK=…/base.apk GL_STARTER_BIN=…/lib/arm64/libshizuku.so setsid ./gl 0xffffffc000000000 0xffffffc080000000`，
  `LAUNCHED` / `LAUNCH_RC=0`（运行期最后一条设备命令）。
- **host 关键行**（`+` 为相对启动秒数）：`+78.1 MM_LEAKED=0xffffffef8a8fad80`；
  `+228.9 WRITE-LANDED` / `SLIDE-CHAIN slide=0x1ad3000000`；`+229.7 HKIP-PID0-VERIFY PASS`；
  `+230.6 [route-a] oracle … cred=0xfffffff00c0c3780`；
  `+231.8 [route-a] cred zero8 uid+gid=0 sgid+euid=0 egid+fsuid=0`；
  `+231.8 [shizuku] B: cloned child pid=17952` / `starter reaped status=0 exited=1 code=0 … exec_errno=0`；
  `+231.9 B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4 gate_errno=0`；
  child `Uid: 0 0 2000 0` / `Gid: 0 0 0 2000` / `CapEff=0` / `CapBnd=00000000000000c0`；
  `+231.9 [route-a-perm] W1 begin target=0xffffff9ade9be6c0 value=0xffffffef8a8f8800`；
  `+232.3 [route-a-perm] W2 begin target=0xffffff9ade9be6c8 value=0xffffffef8a8f8880`；
  `+232.7 [route-a-perm] pdb=0xffffff9ade9be4f8 node=0xffffffef8a8f8800 value=0xffffffef8a8f8880 startbit=1098 maps1=0xffffffffffffffff W1=0 W2=0`；
  `+233.1 CLEANUP(bootid-restore): boot_id data -> 0xffffffef8a8f8700 rc=0; parking for ever`。
  计数：walk completed / sink-lock / waiter-armed / sched_setattr 各 **11**；禁止项 **0**；
  无 `WARN highbit`（`highbit` = low32(value) = `0x8a8f8880`）。
- **after 探针**（A2 落地后；全部只读、**未碰 policy 节点**）：
  1. host 三行 `[route-a-perm]` 齐全 ✔
  2. `ls -ld /data/system/dropbox` → `drwx------ 2 system system 122880 … rc=0`；审计
     `avc: denied { getattr } … dropbox_data_file:s0 tclass=dir `**`permissive=1`**（**正证**）
  3. `ls -l /data/system/packages.list` → **rc=0**（缓存节点已被 `avc_reclaim_node` 回收后重算，同为 `permissive=1`）
  4. `head -c 1 /data/system/users/0/settings_secure.xml` → **rc=1**（纯 DAC 阴性对照）
  5. `getenforce=Enforcing`；6. `/proc/self/attr/current=u:r:shell:s0`；`id` 仍 `uid=2000(shell)`
  7. `avc/cache_stats` 已记录；8. logcat：A2 **前** shell 源拒绝全为 `permissive=0`、**后**为 `permissive=1`
- **取证**：`gl-shizuku.log` → `info: shizuku_server pid is 17953` / `info: shizuku_starter exit with 0`
  （非致命 `warn: can't switch cgroup`）；`shizuku_server` pid 17953 **root**、`Uid: 0 0 0 0`、
  `Gid: 0 0 0 0`、`CapEff=0`、`CapBnd=0xc0`、`ctx=u:r:shell:s0`；logcat
  `Shizuku: start_server → child → exec app_process`、
  `Service: send binder to user app moe.shizuku.privileged.api`（×2）；
  `proof-uid0.txt` = `MARK_UID0 uid=0 euid=0 pid=8985`（root:shell，32 B）；`.gl-boot-once` 20:33。
- **sink-lock 观察窗口**：host capture 持续到 `+1935.5s`（`[r9] heartbeat attempt=1 pid=8064` 每 ~60 s 一次）。
  **最终快照 `2026-12-29T21:03:05+08:00`（uptime 2842.97 s，A2 落地后约 29 分钟，已越过 12-26 那次
  panic 的时间窗）**：`getenforce=Enforcing`；`boot_id` 仍为 C4 设计的
  `00000000-0000-0000-6823-66de9affffff`；`persist.sys.boot.reason.history` 首项仍是本次
  `reboot,adb,1798546546`（**无新增 `kernel_panic`**）；`sys.resettype=normal:COLDBOOT`；park 进程
  全部存活（`memhold` 7955 / `gl` 8063 / B 8985 / `shizuku_server` 17953）；host 禁止项计数 **0**。
  线程形态：`gl` 1×S、`glown` 11×S（阻塞在 inner futex）、`glwait` 11×R（纯用户态自旋：`stime=0`、
  `minflt` 恒定 ⇒ 零 syscall、无迟发内核写）。**A2 仍生效**：`ls -ld /data/system/dropbox` rc=0、
  `ls -l /data/system/packages.list` rc=0，审计均 `permissive=1`（含 `/sys/power/suspend_stats/*` 读）。
  **主动灭屏/唤醒**：`input keyevent 224`（WAKEUP）无效果；`input keyevent 26`（POWER）使
  `mGlobalDisplayState=ON`（`mWakefulness` 仍 `Asleep`），约 30 s 后自动回 `OFF`；`input keyevent 223`
  （SLEEP）后保持 `Asleep`/`OFF`。
  **关键限制（sink-lock 复验因此是部分的）**：`/sys/power/suspend_stats` 全程 `success=0 fail=0`
  （`failed_freeze`、`last_failed_step` 均空），而 `mHalAutoSuspendModeEnabled=true`、
  `mHoldingWakeLockSuspendBlocker=false`、`mHoldingDisplaySuspendBlocker=false`、灭屏已持续 >30 分钟
  ⇒ **本 boot 内核从未发起过 suspend**，12-26 那次 panic 的触发条件（suspend freezer）**未在真机重放**。
  shell 无权写 `/sys/power/state`（`system:system 0660`）、`dumpsys suspend_control` 被厂商拦
  ⇒ 本轮无法从 shell 侧强制 suspend（§7 A2-R12）。真机覆盖的是「11 次 sink-lock 写全完成 +
  park 后 >29 分钟无自发 panic」，**不覆盖 freezer 触发路径**。
- **收尾**：`2026-12-29T21:04:55+08:00`（uptime 2952.94 s）`adb reboot` → `rc=0`；`21:05:40` 设备回来
  （`sys.boot_completed=1`，uptime 28.73 s），新 `boot_id 24c5e1ea-d93f-4afc-a0ed-553d0a9f65ab`。
  **关机阶段如期 panic**（§6.1 已预先标注）：`sys.boot.reason=kernel_panic,attempted_to_oomd_the_idle_task!`、
  `sys.resettype=abnormal:AP_S_PANIC`、`persist.sys.boot.reason.history` 新首项
  `kernel_panic,attempted_to_oomd_the_idle_task!,1798549515`。**机制（已定位，与 A2 无关）**：
  pstore `console-ramoops-0`（`/sys/fs/pstore/`，524,276 B）记录
  `[2965.629577s][pid:0,cpu4,<B 的 comm>] PC is at panic+0x70/0x4e4` 与
  `Kernel panic - not syncing: Attempted to kill the idle task!`，`Kernel Offset: 0x1ad3000000`
  与本轮 slide 一致；panic 上下文 pid=0、comm 与 `/proc/8985/comm` 同一串乱码 ⇒ 就是被 Route A
  清零 `task->pid` 的 victim 任务 B；关机 teardown 杀 B ⇒ `do_exit()` 命中
  `kernel/exit.c:784-785` 的 `if (unlikely(!tsk->pid)) panic("Attempted to kill the idle task!")`。
  **重启后状态（正常）**：`getenforce=Enforcing`；`ls -ld /data/system/dropbox` **rc=1**、
  `ls -l /data/system/packages.list` **rc=1**（A2 已随重启失效，审计恢复 `permissive=0`）；
  exploit/memhold/shizuku 进程全部消失；`/data/local/tmp/.gl-boot-once`（1 B，20:33）仍在
  ⇒ 下次运行前必须清 marker。