# A2（伪装 SELinux permissive）实现说明

> 日期：2026-12-29。设备：HMA-AL00 / HarmonyOS 4.0.0 / Linux 4.14.116 / aarch64 / SELinux Enforcing。
> 目标：在 Route A（uid 0 + shell 域，已真机成功）之上，用 2 笔 `gl_write` 伪造
> `policydb.permissive_map`，使 SELinux 判定层对窗口内的**源 type** 放行；`selinux_enforcing`
> 是编译期常量，`getenforce` 仍显示 Enforcing。
> 依据：`work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md` §3（离线反汇编级）；本文件记录
> **本轮新增的实现、核实与门**。真机手册：`handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md`。
> **A2 未在任何真机执行过。**

---

## 1. 已核实事实（本轮，含对原报告的修正）

| 事实 | 依据 |
|---|---|
| permissive 判定：`security_compute_av` / `_user` 读 `policydb.permissive_map` 置 `AVD_FLAGS_PERMISSIVE` | `security/selinux/ss/services.c:1152`、`:1198` |
| 拒绝门：`if (selinux_enforcing && !(avd->flags & AVD_FLAGS_PERMISSIVE)) return -EACCES` | `security/selinux/avc.c:1007`；`SELINUX_DEVELOP` 未开（`recon/kernel_config.txt`） |
| `struct policydb policydb;` 普通 `.bss`（无 `__wr`、不在 prmem RO 池；只有 `ss_initialized __wr`） | `ss/services.c:99`/`:102`；设备 kallsyms `ffffff800b9be4f8 b policydb`，`policy_rwlock` 在 `…6e8` ⇒ size `0x1f0` |
| `permissive_map`：`node@+0x1c8`、`highbit@+0x1d0`、`protectable@+0x1d4`（`CONFIG_HKIP_SELINUX_PROT=y`），其后 `len@+0x1d8` | `ss/policydb.h:241+`、`ss/ebitmap.h` |
| 设备/QEMU 布局一致（size 均 `0x1f0`） | 设备 `policydb …b9be4f8`→`policy_rwlock …b9be6e8`；QEMU `System.map` `policydb ffffff800a94d5c8`→`policy_rwlock …d7b8` |
| `ebitmap_get_bit` **先判 `highbit < bit`** 再走 node，**无指针合法性校验**；node 64B（`next@0, maps[6]@8..55, startbit@56`），`EBITMAP_SIZE=384` | `ss/ebitmap.c:259`、`ss/ebitmap.h` |
| 运行期 `permissive_map` 为空：`ebitmap_init(&p->permissive_map, false)`、`ebitmap_read(..., false)`；本地三份设备 CIL `typepermissive` 命中 0 | `ss/policydb.c:319`、`:2384`；`/tmp/device_sepolicy/*.cil` |
| **本树 rb_erase 无 `max_left` 遍历**：`gl_write`（`rb_left=target, rb_right=0`）走 `else if (!child)`，只写 `*(u64*)target = value`，附带读 `parent(value&~3)+16`、写 `parent+8`；`augment->propagate` 为 no-op | `include/linux/rbtree_augmented.h:163-200`；`kernel/locking/rtmutex.c:317/350` 用 `rb_erase_cached` → `lib/rbtree.c:474` `dummy_callbacks` |
| pair 预算：Route A 实耗 9 对（10/0/6/1/2/3/4/5/9），**7、8 空闲**；`GL_SLOTS=16` ⇒ 11 次 walk 不超限 | `tools/ghostlock.c`（`s1_pair`/`GL_PAIR_*`）、`src/glstage.c:67` |
| 模板空闲区：pairs `0x160..0x6E0`；PRV 值在 `tpl+0x150` 指向 `S+0x700`；`gl_park_safe` 只写 `S+0x708`、读 `S+0x710` ⇒ `S+0x800`、`S+0x880` 空闲；`gl_park_safe` 之后**永久 `pause()`** | `src/glstage.c` `r6_compact_tpl_init`/`r6_compact_page_out`、`tools/ghostlock.c:4643` |

**对原报告（§3）的三处修正/补强**

1. 原报告未提“本树擦除路径不遍历” ⇒ **W2 不会解引用 `policydb.len`**（`+0x1d8`），两笔写对目标邻域都是“只写 8 字节”，不越界（`+0x1d0..+0x1d7` 仍在 policydb 内，不碰 `policy_rwlock`）。
2. 原报告用 `startbit=1142` 让 shell 落在 `maps[0]` 的 bit20（依赖 `&policydb.permissive_map.node` 的地址位型；`maps[0]` 必被附带写覆盖，bit≥21 随 KASLR 变）。**本实现改为把命中位移到 `maps[1]`（模板预置、附带写只读不写）**，不再依赖地址位型。
3. 补上原报告缺失的运维红线：**成功后 `permissive_map.node` 指向 S 页，S 页释放即悬垂 ⇒ 只能重启收尾**；以及 `gl_park_safe` 永久 park ⇒ A2 必须插在其之前。

---

## 2. 实现

### 2.1 代码改动（3 处）

- `include/glstage.h`：新增 `GL_PERM_NODE_OFF`(0x800) / `GL_PERM_VALUE_OFF`(0x880) / `GL_PERM_STARTBIT`(1098) / `GL_PERM_MAPS1`(~0)，均 `#ifndef` 可被 `-D` 覆盖。
- `src/glstage.c` `r6_compact_tpl_init()`：`#ifdef GL_CHAIN_ROUTE_A_PERMISSIVE` 下在 `tpl+0x800` 写 64B 伪造 node：`next=0`、`maps[0]=0`（留给 W1 附带写）、`maps[1]=GL_PERM_MAPS1`、`startbit=GL_PERM_STARTBIT`；4 条 `_Static_assert` 保证不撞 pair 区 / PRV 区 / 模板边界。
- `tools/ghostlock.c`：Route A **成功分支内**、`gl_park_safe("bootid-restore")` **之前**插入 W1/W2：
  - W1 `gl_write(pair7, task, policydb+0x1c8, S+0x800)`；W2 `gl_write(pair8, task, policydb+0x1d0, S+0x880)`；
  - 前置门：`g_cap_slide` 非 0 且 2MB 对齐、`pdb` 为规范内核地址，否则 `gl_park_safe("route-a-perm-slide")`；
  - 日志 `[route-a-perm] pdb=… node=… value=… startbit=… maps1=… W1=%d W2=%d`；任一失败 → `gl_park_safe("route-a-perm-fail")`（park、不清理、不重试）；
  - 未定义 `GL_LINK_POLICYDB` 时 `#error`（强制显式传链接地址）。

### 2.2 语义

- 窗口：`startbit=1098` ⇒ `maps[1]=~0` 确定性放行 type **1162..1225**（含报告给出的 shell=1162）；
  `maps[0]` 被 W1 附带写覆盖成 `&policydb.permissive_map.node`（bit39..63 恒 1、bit0..20 由地址决定）⇒ 额外放行 1137..1161 及若干低位 type。
  **不依赖 shell 的确切 type 值**（落在 1137..1225 即可）；取错值是**良性失败**（无效果、不崩）。
  init(773)/kernel(786) 低于 `startbit` ⇒ **仍 Enforcing**。
- 顺序 W1(node)→W2(highbit)：中间态 `highbit=0` ⇒ `ebitmap_get_bit` 提前返回 0，无人能读到半成品节点。
- W2 顺带把 `protectable`(`+0x1d4`) 写成非 0：仅策略 reload/`policydb_destroy` 用到（`try_free(e->protectable, n)`），本路径不可达。

### 2.3 构建与判据（不改动已 pin sha 的原脚本）

- `rebuild-device-perm.sh`（`-DGL_LINK_POLICYDB=0xffffff800b9be4f8`）、`rebuild-qemu-perm.sh`（`=0xffffff800a94d5c8`），均加 `-DGL_CHAIN_ROUTE_A_PERMISSIVE=1`，产物 `build/ghostlock-{dev,qemu}-routeA-perm`。
- `build-initramfs-perm.sh`、`run-routeA-perm-qemu.sh`（sed 派生，只改二进制/cpio 名）。
- `check-routeA-perm-log.py`：原 Route A 全部门 + `[route-a-perm] … W1=0 W2=0` + walk/sink-lock/sched_setattr/waiter-armed 各 **11** 次（基线 9 + A2 2）。

---

## 3. 门（本轮结果）

| 门 | 结果 |
|---|---|
| 编译（QEMU/设备变体） | 通过（仅既有 warning）；设备 `9430baa9021af644da2dbc27ae724f0e033c93709719dbcfc0c447e661002aa2`（1,359,136 B）、QEMU `510d8f9d1d81cba4873620d326a77929d367b94fa676dd585beec0a7386aa4c4`（1,339,000 B）；含逐笔 `W1/W2 begin` 标记与 `WARN highbit` 告警 |
| QEMU 预演 | `logs/routeA-perm-qemu-r1.log`（无 begin 标记的旧二进制）曾 **RESULT: PASS**；当前二进制（带 begin 标记）复验 `logs/routeA-perm-qemu-r2.log` → **RESULT: PASS**（11/11/11/11 + 两条 `W1/W2 begin` + `W1=0 W2=0` + `CLEANUP(bootid-restore)`，0 panic/ABORT/PAIR-REUSE）；r2 实测行 `[route-a-perm] pdb=0xffffff8c0474d5c8 node=0xfffffff65bf68800 value=0xfffffff65bf68880 startbit=1098 maps1=0xffffffffffffffff W1=0 W2=0`（r1 的对应行为 `pdb=0xffffff927674d5c8 node=0xffffffca9bfa8800 value=0xffffffca9bfa8880 …`，属旧二进制）；walk/sink-lock/sched_setattr/waiter-armed 各 11；0 panic/BUG/ABORT/PAIR-REUSE；Route A 全门（`HKIP-PID0-VERIFY PASS`、三笔 zero8、`B_PROOF_MARKER`、starter、`SERVER: alive`、`CLEANUP(bootid-restore)`）齐全 |
| QEMU 的局限 | **无法验证 SELinux 效果**：`ss_initialized=0` ⇒ `security_compute_av` 走 `goto allow`，根本不读 `permissive_map`。真机是唯一验证场 |
| 未加宏构建回归 | **语义 no-op**（实测）：git HEAD 原始源码 vs 当前树的重编产物逐节比对，仅 `.debug_info/.debug_line/.debug_str` 不同；`.text`/`.rodata`/`.data` 逐字节一致（`.bss` 为 NOBITS） |
| 已 pin sha 复现 | **本轮未复现**：原始源码在**两个不同构建目录**重编得 QEMU `4b8fd16b…`/`dc6486df…`、设备 `1895f82f…`/`8c2edfd5…`（同一源码换目录即换 sha ⇒ `-g` 的 DWARF 嵌入 `comp_dir` 与行号，跨目录/跨源码不可逐字节比较；工具链 `Buildroot 2020.02-00011-g7ea8a52 gcc 8.4.0`）。`build/ghostlock-{qemu,dev}-routeA` 已被重编覆盖为 `8ed7f4f7…` / `1508b52f…`（gitignore 生成物） |
| 独立审查 | 两名审查员（机制正确性 / 安全与就绪性）各两轮 + 最终确认，**均 ACCEPT**（A：写机制自首轮未变且已验证、B1/B2' 闭合；B：独立复跑 r2 门 PASS、+36 B 推导与全部引用行号核实无误） |
| 真机 | **已执行并成功**（2026-12-29 20:30–20:34，fresh boot `a7cf6208-…`）：Route A 全链 + A2 `[route-a-perm] … W1=0 W2=0`；A2 生效证据 `ls -ld /data/system/dropbox` rc=0 且审计 `permissive=1`；walk/sink-lock 各 11、禁止项 0；见 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §8 与 `notes/EVIDENCE.md` §九·三十九 |

---

## 4. 设计决策记录

1. **宽窗口（1098 + `maps[1]=~0`）** 而非“精确 shell”：不依赖 type 值，代价是 1137..1225 整机降级（到重启为止）。
2. **A2 放在成功链末尾**（starter spawn 之后、`gl_park_safe` 之前）：Route A + sink-lock 的行为与已验证运行完全一致，panic 可按日志位置归因。
3. **首次不做拆弹写**（`gl_write_zero8(policydb+0x1d0)` 让 node 不可达）：需第 3 个 pair ⇒ `GL_PAIR_COUNT 11→13` + 模板扩 `0xC00` + PRV/scrub 从 `0x700` 迁走（会动 slide 捕获链），风险高于 A2 本身。收尾用**重启**。
4. **首次不做 AVC 缓存 flush**（`avc_cache_threshold`→0）：同样吃 pair + 布局迁移，且须先验证 `+4..+7` 归属（下一符号 `selinux_nlmsg_perm._rs` 在 `+8`）。验收改用**新鲜三元组**探针。

---

## 5. 残余风险

| 编号 | 残余 | 缓解 / 状态 |
|---|---|---|
| A2-R1 | 合并运行（sink-lock 复验 + A2），panic 归因靠日志位置 | A2 在成功链末尾；保留 host raw 日志与最后完整行 |
| A2-R2 | 设备 `.bss` **首次写入**（本项目此前只写 `.data`/task_struct/slab；R8/R9/RouteA 日志无 `hkip uid/gid bit` 行） | 源码确认 `policydb` 无 `__wr`、不在 prmem RO 池；QEMU 验证写链机械正确 |
| A2-R3 | 已加载策略若已含 permissive type，会被整体覆盖（那些 type 失去 permissive） | 本地三份 CIL `typepermissive`=0；仅语义影响 |
| A2-R4 | 已缓存的 AVC 拒绝不因 A2 失效（缓存命中用缓存 `avd->flags`） | 验收用新鲜三元组；探针 3 保留为缓存实证；flush 列为可选后续 |
| A2-R5 | 成功后 node 悬垂：kill exploit 进程 / socket 关闭 / 关机阶段可能 panic | 收尾只用重启；RUNBOOK §6.1 预先写明“关机阶段 panic 属预期” |
| A2-R6 | 窗口与真实 shell type 不交叠 ⇒ A2 无效果 | 宽窗口 1137..1225 覆盖报告值 1162；失败为良性 |
| A2-R7 | 天花板：DAC 仍生效（uid 0 但 `CapEff=0`）、`CAP_*`/mount/ptrace 需 A3、无内核模块/持久化 | 验收预期写清（阴性对照 `settings_secure.xml` 必须仍被拒） |
| A2-R8 | 策略 reload（`/sys/fs/selinux/load`）在 A2 后**可达** ⇒ `memcpy(&policydb,newpolicydb)` 静默覆盖伪造（A2 失效）+ 节点泄漏；`protectable` 非 0 时不 kfree | RUNBOOK §6.2；窗口内禁止写 `load` |
| A2-R9 | policy 读被放行后序列化伪造 ebitmap ⇒ **36 B 越界写 + 36 B 越界读**（`ebitmap_write` 按绝对 `rounddown(bit,64)` 分 3 组：1088/1152/1216；`put_entry` 无边界检查、`fp->len` 下溢，**不会** `-EINVAL`），约 0.9%（36/4096）跨 vmalloc guard page ⇒ 内核 fault | RUNBOOK §4.1 禁令；探针不碰 selinuxfs policy 节点 |
| A2-R10 | type 值（1162/su=1169/untrusted_app=1191/zygote=1227）为报告反推值，仓库内不可证 | 宽窗口 1137..1225；实际覆盖以真机 `avc: granted`/探针返回值为准 |

> **编号说明**：本表的 `A2-Rn` 与 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §7 的 `A2-Rn` **不是同一套编号**
> （RUNBOOK：R9=host capture / R10=策略 reload / R11=policy 读；本表：R8=策略 reload / R9=policy 读 /
> R10=type 值）。交叉引用请按内容对齐，不要按编号对齐。