# REVIEW-A3-PLAN-B — A3 计划级复审 B（安全与就绪性）

> **审查对象**：`work/diag/shizuku/PLAN-A3-FAKECRED.md`
> **pin**：988 行 / 170,387 B；`sed '976,978d' | sha256sum` = `85ee6e099abf396ff16870f98f6dec8a924c465b8cef0f96898aa3e098d9acdd`
> **审查员**：reviewer B（安全与就绪性），独立上下文，2026-12-30。
> **源码根**：`build/Code_Opensource/kernel/`（注意大小写：`Code_Opensource`，题面写作 `Code_opensource` 是小写，实测不存在）。
> **纪律**：只读。设备探测仅用 `id/getprop/cat/ls/getenforce`；未写设备、未 push、未运行 exploit、未起 QEMU；未修改 `PLAN-A3-FAKECRED.md` 或任何既有文件。

## 0. 结论

**判定：REJECT**（1 项阻断 B-B1 + 1 项就绪性阻断 B-B2 + 11 项非阻断 B-N1..B-N11）。

| 编号 | 级别 | 一句话 | 位置 |
|---|---|---|---|
| **B-B1** | **阻断** | §7.4 第 11 行的窗口读回 helper 以 **adb shell** 身份逐个 type 写 `/sys/fs/selinux/access`（约每类一次 `open`→`write`→`read`→`close`，全量 ≥ 数百次）；该文件是 `simple_transaction` 语义、且**每次 write 都会 `kzalloc(size+1)` 两次**。窗口内 shell 源 type 本身在 `{S..S+63}` 里 ⇒ `getattr/open` 被放行 ⇒ 该循环会在**唯一一次授权运行**里对 paged allocator 施压，且**其结果在失败时表现为判据不成立而非可归因错误**。计划把这条列为“全部只读”却实际是对 selinuxfs 的事务写，且**没有频率/失败/清理的定量约束**（`:753` 只写了“必须在 P11 白名单里”） | 计划 `:753`、`:795`(P11)、`:45`(②)、`:745`(第 3 行)；源码 `selinuxfs.c:760-806`、`fs/libfs.c:748-752` |
| **B-B2** | **阻断（就绪性）** | §12 的 8 个产物、`g0.1/` 整个目录、派生 RUNBOOK、A3 precheck **全部不存在**；而 G0.1/G0.13/G0.14 把“必须入库”写成**判据** ⇒ **Phase 0 按当前仓库状态无法开始** | §12（`:879-888`）、`:622-639`、`:922` |
| B-N1 | 非阻断 | 刷新协议“固定 3 轮”（`:568`）与“64 轮转”（`:542-546`）嵌套关系未定义；`:435` 自己按 3×64 算最坏值 | `:435`、`:542-546`、`:568` |
| B-N2 | 非阻断 | `reclaims ≥ 8192` 缺“`active_nodes > avc_cache_threshold(512)`”启动门；`:564` 只给 `misses` 留余量，未处理 reclaim 的启动条件。计划**0 处**提到 `hash_stats` | `:550-567`、`avc.c:578-579` |
| B-N3 | 非阻断 | `zero8` 守卫只查 `addr`，不查附带读目标 `addr+8` | `src/glstage.c:1255`、`:300` |
| B-N4 | 非阻断 | 缺 `_Static_assert(GL_PERM_SHELL_TYPE > 64)`（`S-64` 下溢保护）；已有 `K-72` 的同类断言 | `:383`、`:263` |
| B-N5 | 非阻断 | 真机父侧 240 s 上界不覆盖 `shizuku_spawn_from_B()` 的阻塞（`[a3-done]` 在它**返回后**才打）⇒ **假 FAIL** 风险 | `:436-446`、`:481-484` |
| B-N6 | 非阻断 | `p1_state` 的“P1 已尝试”未落成显式 bool；靠文字约定，实现易退化为 `p1_rc==0` 单判 | `:521-523`、`:594-595` |
| B-N7 | 非阻断 | §13 台账 I/J 两轮是对 `af823d87…` 做的，**不是本 pin `85ee6e09…`**，与 `:962` 的“评审对象必须 pin 哈希”纪律不一致 | `:962`、`:982`、`:983` |
| B-N8 | 非阻断 | `:687` 的 precheck 残留清单漏 A2 遗留的 `/data/local/tmp/a3-avc.log`（`:710` 的设备侧 logcat 输出） | `:687`、`:710` |
| B-N9 | 非阻断 | `boot_id` 靠 B 自读 `/proc/sys/kernel/random/boot_id`；`/proc` 挂载与 `hidepid` 未核实（窗口内 B 的 fsuid=0 可读，但依赖未验证） | `:485-487` |
| B-N10 | 非阻断 | `root_user`(`__count=1`)/`init_groups`(`usage=2`)/`init_user_ns`(`count=3`) 是**静态哨兵**；正常路径 get/put 严格平衡，但任何一次不对称 `put` 会永久降级它们（`root_user` 阈值恰为 1） | `:280-282`；源码 `user.c:92-99,159-171`、`cred.c:71`、`cred.h:58-62` |
| B-N11 | 非阻断 | `get_group_info` 无 NULL 检查 ⇒ `group_info` 不可填 0；计划 `:282` 已正确说明（记录以确认该字段不可省略） | `cred.h:48-52`、`:282` |

### 0.1 一条**已被我自己推翻**的初判（必须记录，避免误导）

我最初判定“fake cred 的 `user`/`user_ns`/`group_info` 指向静态 `.data` 对象，B 的子进程会经 `prepare_creds`→`exit_creds`→`put_cred_rcu` 把这些对象的引用计数递减到 0，从而 `kmem_cache_free(uid_cachep, &root_user)`”。**该判断经逐条推导后被证伪**，理由如下（源码实测）：

| 对象 | 初值 | 源码 | 回收函数 | 结论 |
|---|---|---|---|---|
| `root_user.__count` | `ATOMIC_INIT(1)` | `kernel/user.c:92-94`（注释“for init task cred”） | `free_uid`→`free_user`→`kmem_cache_free(uid_cachep, up)`（`user.c:132-140,159-171`） | **一次性**：`init_cred` 永不 `put`，计数到 0 时回收，故永不触发 |
| `init_groups.usage` | `ATOMIC_INIT(2)` | `kernel/cred.c:71`（注释“one for init_task, one to ensure it is never freed”） | `put_group_info`→`groups_free`（`cred.h:58-62`） | **永久**：`put_cred_rcu` 对每个子进程只减 1，最小值 1 |
| `init_user_ns.count` | `ATOMIC_INIT(3)` | `kernel/user.c:52`（注释“1 for root user, 1 for init_uts_ns, and 1 for...?”） | `put_user_ns`→`__put_user_ns`（`user_namespace.h:100-104`） | **永久** |

且引用计数是**逐子进程严格平衡**的：`prepare_creds()` 对三字段各 +1（`cred.c:414-416`），`put_cred_rcu()` 各 −1（`cred.c:190-192`），无泄漏也无多减；`copy_creds`（`cred.c:551`）+2 / `exit_creds`（`cred.c:273,279`）−2 亦平衡。

⇒ **静态对象引用计数不是阻断项。** 但它留下两个**真实**的非阻断风险，见 §3.7（B-N10/B-N11）。

---

## 1. pin 复现

```
$ cd work/diag/shizuku
$ wc -l -c PLAN-A3-FAKECRED.md
   988 170387 PLAN-A3-FAKECRED.md
$ sed '976,978d' PLAN-A3-FAKECRED.md | sha256sum
85ee6e099abf396ff16870f98f6dec8a924c465b8cef0f96898aa3e098d9acdd  -
```
与 §13 `:976` **逐字一致**。`:976-978` 实测为「2 行引用块 + 1 个空行」，C–J 台账在 `:979-986`（**在 pin 区段之后**）⇒ 删除方式稳定可复现。**pin 有效。**

---

## 2. §13 台账 I 轮 / J 轮的单点阻断是否闭合

### 2.1 I 轮（复审 A 第四轮）唯一阻断 B1：`p1_state` 取值规则自相矛盾

| 台账项（`:982`） | 正文 | 实测 | 结论 |
|---|---|---|---|
| ⑤ 单一函数式规则 | `:521-523` | `p1_state = (P1 已尝试 && p1_rc == 0) ? "ok" : "unverified"`；并写明「刷新门只决定**是否允许尝试** P1，不参与取值」 | **闭合** |
| 探针 item 3 不再无条件 `ok` | `:594-595` | 「**并按 §5.4 QEMU 跳过块第 ⑤ 条的单一函数式规则记 `p1_state`**」+ 重复公式 | **闭合** |
| T1 触发条件含「或跳过」 | `:759` | 「（**刷新门通过，或按构建期宏 `GL_A3_SKIP_AVC_REFRESH` 整段跳过**）且 P1 `p1_rc=0` / `p1_state=ok`」 | **闭合** |
| 未尝试时 `p1_rc=-1` 而非 `1` | `:571` | 「刷新门未满足时 P1 根本没被尝试，所以此时记 `p1_rc=-1` 而**不是** `p1_rc=1`」 | **闭合** |
| T2 定义（既非 PASS 也非 FAIL） | `:760`、`:763-765` | 「三轮后刷新门仍不满足，或 P1 仍失败 ⇒ 不 spawn、直接 `pause()`」 | **闭合** |

⇒ **I-B1：CLOSED。** `:521` 是唯一取值来源，`:594`/`:759`/`:760` 三处**引用**它而非另立规则。

### 2.2 J 轮（复审 B 第四轮）唯一阻断 B1：父侧 proof 等待是硬 10 s 上界

| 台账项（`:983`） | 正文 | 源码实测（`tools/ghostlock.c`） | 结论 |
|---|---|---|---|
| 退出条件改为 `a3_probe_done` | `:436` | `:9919-9922` 现为 `access()` 三路径；`:9896` 现为 `w<100` | **闭合**（正文已指名这两处必改） |
| 上界 `w<2400`（240 s） | `:437` | — | **闭合** |
| 超时行改写 | `:437` | `:9946-9951` 现为 `10s timeout` | **闭合** |
| `a3_probe_done` 用 `#ifdef` 隔离 | `:439-440` | `memset(sh2,...)` 确在 `:5347`/`:5569` | **闭合** |
| B 侧置位顺序 | `:442-443` | `kernel_proof_stage=1` 在 `:3893`；proof 落盘 `:3922-3938`；`shizuku_spawn_from_B()` `:3947`；`for(;;)pause()` `:3958-3959` | **闭合** |
| 探针块硬时限 60 s / 180 s + `probe_ms` | `:444-446` | — | **闭合**（余量见 B-N5） |

⇒ **J-B1：CLOSED。** `:443` 的“顺序不可颠倒”与源码 `:3893`→`:3922-3938`→`:3947` 的真实顺序一致。

### 2.3 台账自身的 pin 缺陷（B-N7）

§13 行序为 `R1,R1,R2,R3,R4,R2,C,D,E,I,J,F,G,H`（`:970-986`），**I/J 出现在 F/G/H 之前**，且 `:982`/`:983` 明写“对 `af823d87…`” ⇒ I/J **不是对本 pin** 做的。我本次即对 `85ee6e09…` 复算：**两轮结论在正文层面仍成立**（见 2.1/2.2）。建议台账补注。

---
## 3. 安全侧独立复核

### 3.1 fake cred 字段取值与各生命周期路径

#### 3.1.1 布局与取值（实测确认）

设备配置（`recon/kernel_config.txt`，我逐条复跑）：
```
778:  # CONFIG_ARM64_UAO is not set
5550: # CONFIG_HKIP_PROTECT_CRED is not set
6604: # CONFIG_DEBUG_CREDENTIALS is not set
6711: CONFIG_KEYS=y
6722: CONFIG_SECURITY=y
6738: CONFIG_SECURITY_SELINUX_AVC_STATS=y
6740: CONFIG_HKIP_SELINUX_PROT=y
```
⇒ `struct cred` 取 `include/linux/cred.h:122-124`（`atomic_t usage`，**非指针**）与 `:136-169`（`kuid..group_info`、`struct rcu_head rcu`、**无 `task` 反向指针**）。计划 `:96` 的 168 B 与字段偏移表**与源码一致**。

`init_cred` 镜像解码（我独立复跑计划 `:893-905` 的脚本）：
```
usage 4
uid..fsgid [0, 0, 0, 0, 0, 0, 0, 0]
securebits 0
cap_inh 0x0 cap_perm 0x7fffffffff cap_eff 0x7fffffffff cap_bset 0x7fffffffff cap_amb 0x0
```
⇒ 计划 `:272`（全 0 uid/gid）、`:273`（`securebits=0`）、`:274`/`:276`（`cap_inh=0`/`cap_amb=0`）、`:275`（`0x0000007fffffffff`）**全部与设备镜像一致** ⇒ **G0.2 判据成立**。

#### 3.1.2 `security` 指针与 `BUG_ON`
`hooks.c:3838`：`BUG_ON(cred->security && (unsigned long) cred->security < PAGE_SIZE);`
计划取 `S+0x960`（`:279`，`S >= 0xffff000000000000`）⇒ **`BUG_ON` 不触发**。**安全。**
`selinux_cred_free()`（`hooks.c:3830-3848`）在 `BUG_ON` 后 `kfree(tsec)`；若走到，`S+0x960` 是页内非 0 起始地址 ⇒ `kfree()` panic。**但对 B 不可达**（3.1.3）。

#### 3.1.3 `put_cred` / `__put_cred` / `put_cred_rcu` 对 B 的可达性
`kernel/cred.c:234-251`（`!CONFIG_HKIP_PROTECT_CRED` 分支，实测）：
```
240: BUG_ON(atomic_read(&cred->usage) != 0);
246: BUG_ON(cred == current->cred);
247: BUG_ON(cred == current->real_cred);
249: call_rcu(&cred->rcu, put_cred_rcu);
```
`put_cred_rcu()`（`:152-202`）：`security_cred_free` → `key_put`×4 → `put_group_info` → `free_uid` → `put_user_ns` → `kmem_cache_free(cred_jar, cred)`。
**`usage=0x40000000`（`:271`）使 `__put_cred` 对 B 不可达**（1<<30 次递减）。**安全。**

`do_exit()` **不调** `exit_creds()` —— 我独立复跑：
```
$ grep -rn --include=*.c --include=*.h "exit_creds" build/Code_Opensource/kernel
kernel/fork.c:454: exit_creds(tsk);        <- free_task()
kernel/fork.c:2203: exit_creds(p);         <- copy_process 失败路径
kernel/cred.c:257: void exit_creds(struct task_struct *tsk)
include/linux/cred.h:173: extern void exit_creds(struct task_struct *);
```
⇒ 计划 `:636`(G0.11)“本树 `do_exit()` 根本不调用 `exit_creds()`”**成立**（4 处命中全部核对）。且 `kernel/exit.c:784-785` 的 `if (unlikely(!tsk->pid)) panic("Attempted to kill the idle task!");` **早于** `:798` 的 `validate_creds_for_do_exit()`。**对 B 安全。**

#### 3.1.4 `prepare_creds()` 的子进程路径 —— **计数是平衡的**
`kernel/cred.c:414-416`：`get_group_info(new->group_info)` / `get_uid(new->user)` / `get_user_ns(new->user_ns)`（各 +1）。
`put_cred_rcu()` `:190-192`：`put_group_info` / `free_uid` / `put_user_ns`（各 −1）。
⇒ **每个子进程 get 3 次、put 3 次，严格平衡**；`get_group_info`（`cred.h:48-52`）**无 NULL 保护**（计划 `:282` 说明正确），`get_uid`（`sched/user.h:71-73`）无 NULL 保护，二者都要求非 NULL ⇒ 计划指向 `root_user`/`init_groups`/`init_user_ns` **满足前提**。

`root_user` 是静态对象，`get_uid` 会 `atomic_inc` 它；`free_uid`（`user.c:159-171`）在计数归零时 `free_user()` → `kmem_cache_free(uid_cachep, &root_user)`。**是否可能归零见 3.7。**

#### 3.1.5 `commit_creds()`：计划 P9 的理由正确
`kernel/cred.c:601-704`（实测）：`:604` `old = task->real_cred`；`:618` `BUG_ON(task->cred != old)`；`:696` `hkip_update_xid_root(new)`（`!CONFIG_HKIP_PROTECT_CRED` 分支）；`:700-701` 两次 `put_cred(old)`。
⇒ 计划 `:793`(P9) 的改写**正确**：`CRED_FIX` 后 `real_cred == cred` ⇒ `BUG_ON` 不触发；真正危害是 `hkip_update_xid_root()` 写回 HKIP 位 + 对 S 页 fake cred 做 2 次 `put_cred`（`0x40000000` 下无害）。**P9 成立。**

#### 3.1.6 “无代码校验 cred 指针归属”
计划 `:108` 结论成立：`put_cred_rcu()` 的 `kmem_cache_free(cred_jar, cred)` 无任何归属校验 ⇒ 唯一防线是 `usage` 不归零。**正确的威胁模型。**

### 3.2 HKIP 门在 fake cred 下是否仍只靠 pid==0 放行

`drivers/hisi/hhee/hkip/critdata.c:57-78`（实测）：
```
61: if (hkip_get_current_bit(hkip_uid_root_bits, true)) return 0;
69: creds = (struct cred *)current_cred();
70: if (unlikely(hkip_compute_uid_root(creds) || uid_eq(creds->fsuid, GLOBAL_ROOT_UID))) {
72:     pr_alert("UID root escalation!\n");
73:     force_sig(SIGKILL, current);
74:     return -EPERM;
```
`hkip_get_task_bit()`（`include/linux/hisi/hkip.h:55-62`）：`pid = task_pid_nr(task); if (pid != 0) return hkip_get_bit(...); return def_value;`

`hkip_compute_uid_root()`（`critdata.c:44-55`）在 fake cred（uid=euid=suid=0、`cap_inheritable=0`、`cap_permitted=0x7fffffffff`）下**必然 true** ⇒ **唯一通过路径确为 `pid==0`**（`hkip.h:59-61` 的 `def_value=true`）。

**gid 半边**（`critdata.c:94-111`）：fake cred 的 gid=sgid=0 ⇒ 同样只靠 `pid==0`。`critdata.c:91` 的 `in_egroup_p(GLOBAL_ROOT_GID)` 会读 `cred->group_info`，但**只读不增减** ⇒ 安全。

**`hkip_init_task()`**（`critdata.c:133-150`，实测）：
```
140: const struct cred *creds = get_task_cred(task);   <- 会 get_cred（+1）
142: hkip_set_task_bit(hkip_uid_root_bits, task, hkip_compute_uid_root(creds));
144: hkip_set_task_bit(hkip_gid_root_bits, task, hkip_compute_gid_root(creds));
146: put_cred(creds);                                  <- 配对 -1
149: hkip_set_task_bit(hkip_addr_limit_bits, task, hkip_is_kernel_fs());
```
`kernel/fork.c:1996` 置 `p->pid` **早于** `:2018` 的 `hkip_init_task(p)` ⇒ 子进程置的是**真实 pid，不是 0**。`hkip_set_task_bit`（`hkip.h:64-70`）在 pid≠0 时走 `hkip_set_bit` → `hkip_hvc4(HKIP_HVC_ROWM_SET_BIT,...)`，失败即 `BUG()`（`hkip.h:44-46`）。

**风险点（已被 A1 真机覆盖，非阻断）**：`critdata.c:149` 的 `hkip_is_kernel_fs()` = `(addr_limit == KERNEL_DS) && hkip_get_current_bit(...,true)`。B 的 `addr_limit` 是 `USER_DS` ⇒ 整体 false ⇒ 若该位原为 true 则触发一次 HVC。A1/A2 已两次真机通过 ⇒ **经验覆盖**。计划 `:119` 的论证（含 `CONFIG_ARM64_UAO` 未开 ⇒ `uao_thread_switch()` 被编译掉 ⇒ 该位根本不被读）**与源码一致**。

**3.2 判定：成立。** HKIP **确实只靠 `pid==0` 放行**；失败动作是 `force_sig(SIGKILL)` + `-EPERM`，**不是 `BUG()`** ⇒ 无新增 panic 路径。

### 3.3 窗口内降级面：`kernel` 域进 `permissive_map` 的严重度

计划 `:837`(A3-R16) 已拆两层：「数量上比 A2 窄（65 vs ~94）／严重度上更高（`kernel` 是所有内核线程的源 type）」。复核：
- `hooks.c:200-216`：`tsec->osid = tsec->sid = SECINITSID_KERNEL` ⇒ `init_cred` 的 SID 是 1。
- `ss/services.c:1152` / `:1198`：`if (ebitmap_get_bit(&policydb.permissive_map, scontext->type)) avd->flags |= AVD_FLAGS_PERMISSIVE;`
- `permissive_map` 全树 12 个引用点（我复跑 `grep -rn permissive_map`）：`policydb.h:317`、`policydb_hkip.c:337,854,2373,3461`、`policydb.c:319,886,2384,3478`、`services.c:1152,1198`。设备构建 `security/selinux/Makefile:13-17` 在 `CONFIG_HKIP_SELINUX_PROT=y` 下编 `policydb_hkip.o` 而**不编** `policydb.o` ⇒ `policydb.c` 是死代码 ⇒ 计划 `:129`/`:130` 的「只有 6 个引用点」口径**正确**。

**`maps[0]` 污染位型分解的独立复算**（设备实测 `0xffffff9ade9be6c0`，`nodeA.startbit=714`）：
- bits 40..63 恒为 1 ⇒ `714+40..714+63 = 754..777`，**含 `init`=773**。
- bits 0..20 恒定正位 `{6,7,9,10,13,14,15,16,17,19,20}` ⇒ `{720,721,723,724,727,728,729,730,731,733,734}`。
⇒ 与计划 `:839` **逐位一致**。

**判定：未被低估。** `:837`/`:839`/`:201-203` 三处都写明「整机 kernel 域被放行」「`init` 进窗口时降级面大于 A2 产生过的任何结果」「不使用 A2 等效宽度这类标签」。**这是本轮计划里质量最高的一段安全论证。**

### 3.4 AVC 缓存刷新门的定量是否充分 / 是否会烧掉唯一授权运行

#### 3.4.1 门算术复核（成立）
`security/selinux/avc.c`（实测）：
```
41: #define AVC_CACHE_SLOTS          512
42: #define AVC_DEF_CACHE_THRESHOLD  512
43: #define AVC_CACHE_RECLAIM        16
105: return (ssid ^ (tsid<<2) ^ (tclass<<4)) & (AVC_CACHE_SLOTS - 1);
533-565: avc_reclaim_node(): 每次 try 都 atomic_inc_return(&lru_hint)(:542)；删满 16 即 goto out(:554-557)
567-583: avc_alloc_node(): 仅当 atomic_inc_return(&active_nodes) > avc_cache_threshold 才调 reclaim(:578-579)
```
`avc_hash(1,1,5) = (1 ^ 4 ^ 80) & 511 = 85` ⇒ 计划 `:503` 桶号**复算正确**。
`:556-557`「`reclaims ≥ 8192` ⇒ 调用 ≥ 512 次 ⇒ `lru_hint` 推进 ≥ 512 ⇒ 512 桶全被访问」**数学正确**；`:558-559` 自我更正为「只保证访问且至少删 1 个，**不保证删掉那个陈旧节点**」——**诚实且正确**。
`cache_stats` 列号（`:527-530`）：`selinuxfs.c:1451-1467` 实测确认表头 `lookups hits misses allocations reclaims frees`（`:1456-1457`）、每 possible CPU 一行（`:1462-1464`）⇒ 第 4/5/6 列 = `allocations`/`reclaims`/`frees`，第 3 列 = `misses`。**计划列号正确。**

#### 3.4.2 第 11 行读回**不受 AVC 缓存影响**（计划最扎实的一处）
`selinuxfs.c:760-806` 实测：
```
768: length = avc_has_perm(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV, NULL);
770: if (length) goto out;
795: security_compute_av_user(ssid, tsid, tclass, &avd);
797-801: scnprintf("%x %x %x %x %u %x", avd.allowed, 0xffffffff, avd.auditallow, avd.auditdeny, avd.seqno, avd.flags)
```
`security_compute_av_user`（`services.c:1190-1199`）**不走 `avc_lookup`**：只有 `sidtab_search` + `ebitmap_get_bit` + `context_struct_compute_av` ⇒ 第 6 token 即 `avd.flags`，`flags & 1` 直接反映 `permissive_map`。**计划 `:137`/`:753` 成立。**
而 `:768` 的门走 AVC，但 `avc.c:1136` 的 `denied = requested & ~(avd->allowed)` 只要陈旧节点的 `allowed` 仍含 `compute_av` 位（shell 的 `(1162,786,security)` 本就 allowed）⇒ `denied==0` ⇒ 门通过 ⇒ **既不假 FAIL 也不假 PASS**。

#### 3.4.3 真正的定量缺口：`reclaims` 的启动条件（B-N2）
`avc.c:578-579`：reclaim **只在 `active_nodes > avc_cache_threshold`** 时触发 ⇒ 若开机后 `active_nodes ≤ 512`，前 `512 - active_nodes` 次分配**不触发任何 reclaim**，`reclaims` 增量 **0** ⇒ 门 `reclaims ≥ 8192` **按构造不可能成立**。
计划 `:564` 只给 `misses` 留余量（「≥ 8192 + 512」），**没给 `reclaims` 的启动留门**。这不是余量问题：触发第一次 reclaim 必须先把 `active_nodes` 顶过 512，而顶过它的手段就是**分配**，分配又靠 miss ⇒ **循环依赖**，需要显式“预热门”。
计划的 `grep -c hash_stats PLAN-A3-FAKECRED.md` = **0** ⇒ 它从未考虑读 `active_nodes`（`avc.c:234-251` 的 `hash_stats` 打印 `slots_used, AVC_CACHE_SLOTS, max_chain_len`；阈值可从 `selinuxfs.c:1344-1352` 只读获得）。
**不阻断**，因为失败落在 **T2（未验证）**，而 T2 下 `:760` 仍要求第 1 行（6 笔写 + walk 计数）、第 2 行（`a3-status.txt` 的 `CapEff`）、第 11 行（窗口集合）照判 ⇒ **运行仍有可判别产出**，只是主判据（cap 可行使）被浪费。

#### 3.4.4 是否会「烧掉唯一一次授权运行」—— 两条，均非阻断
1. **B-N2**：`reclaims` 启动门缺失 ⇒ `p1_state=unverified`。主判据未获取，但运行仍有产出。
2. **B-N5**：真机父侧 240 s 不覆盖 `shizuku_spawn_from_B()` 阻塞 ⇒ `[a3-done]` 可能永不出现 ⇒ 若把它当硬门（`:481-484` 已这样要求），**完全成功的运行也可能被判失败**（**假 FAIL**，与 J-B1 同类）。

**正面定量结论**：`:444-446` 的 180 s 探针块上界对「64 轮转 × 1024 路径 = 65536 次 syscall」是**充分**的（真机 `stat`/`access` 页缓存命中约 5–20 µs ⇒ 0.3–1.3 s），对 `:435` 的 19.6 万次也只是 1–4 s。⇒ **180 s 这个数字本身没问题**。

### 3.5 收尾/重启路径（B pid=0 ⇒ 关机 panic）
`kernel/exit.c:784-785`（实测）：`if (unlikely(!tsk->pid)) panic("Attempted to kill the idle task!");`，位于 `:798` `validate_creds_for_do_exit()` **之前**，也早于 `exit_signals`。
⇒ 计划 `:836`(A3-R15)、`:813`、`:695-697`、`:792`(P8) 的机制描述**与源码一致**，且与 A2 真机已观察到的 `kernel_panic,attempted_to_oomd_the_idle_task!`（`notes/CURRENT-STATE.md:21-23`）**完全吻合**。
**是否新增风险？**
- panic 在 `do_exit()` 最前面，早于任何 `put_cred`/`exit_creds`/`mm_release` ⇒ fake cred 与 S 页都不被触碰 ⇒ **对 B 无新增内存破坏**。
- 设备经 RDR 自动重启恢复（`CURRENT-STATE.md:23`）⇒ 可恢复。
- **子进程不受此保护**，但如 §3.7 所述其路径是平衡的 ⇒ **不构成 B-B1 那样的阻断**。
**判定：如实记录，不新增风险。**

### 3.6 独立设备只读探测（2026-12-30）
```
$ adb -s HJS5T18A24021273 shell '...'
enforce=1
policyvers=31
process_index=2
file_index=6
kernel_init_ctx=u:r:kernel:s0
self_ctx=u:r:shell:s0
Enforcing
-rw-rw-rw- 1 root root u:object_r:selinuxfs:s0 0 1970-01-01 08:00 /sys/fs/selinux/access
24c5e1ea-d93f-4afc-a0ed-553d0a9f65ab
uid=2000(shell) gid=2000(shell) ... context=u:r:shell:s0
```
⇒ 计划引用的运行期常量（`policyvers=31`、`process/index=2`、`initial_contexts/kernel=u:r:kernel:s0`、`access` 的 `-rw-rw-rw-`）**全部与实测一致**（`:930`、`:639`、`:137`）。
- `file_index=6` 与 `classmap.h:39-64` 的声明序（`security`0/`process`1/`process2`2/`system`3/`capability`4/`filesystem`5/`file`6）一致 ⇒ **capability 类值 = 5**，与计划 `(1,1,5)` 的假设一致。

### 3.7 静态对象引用计数的两个真实残余（**非阻断**，但计划必须记账）

#### B-N10：`root_user` 是**一次性**资源，任何一次额外 `put` 都会永久降级它
`root_user.__count = ATOMIC_INIT(1)`（`user.c:92-94`，注释“for init task cred”）。`init_cred` **永不 `put`**（`init_task` 永不 `do_exit`）⇒ 那个 1 是**预留但不产生实际 put 的引用**。
逐子进程的 get/put 严格平衡（§3.1.4）⇒ 正常路径**不会**归零。**但只要出现一次不对称的 `put`，`free_uid(root_user)` 就会：**
`atomic_dec_and_lock(&root_user.__count, &uidhash_lock)` 到 0 ⇒ `free_user()` ⇒ `uid_hash_remove(&root_user.uidhash_node)`（摘静态链表节点，**污染 `uidhash_table`**）+ `kmem_cache_free(uid_cachep, &root_user)`（把 `.data` 地址塞进 slab）⇒ **延迟 panic 或静默破坏**。
**会被计划 R9/R2 的既有风险放大的画面**：任何导致同一 cred 被多 `put` 一次的内核路径（例如 `commit_creds` 的两次 `put_cred(old)` 若 `old` 不是 fake cred 而是子进程 cred 的边界情形），都会让 `root_user` 少 1。`init_groups`（初值 2）与 `init_user_ns`（初值 3）同理但更宽松。
**建议**：在 §9 残余风险表里补一条「fake cred 的 `user`/`group_info`/`user_ns` 指向静态哨兵对象；三者的回收阈值分别是 1/1/2，正常路径不触发，但任何引用计数不对称都会永久降级静态对象（`root_user` 尤其危险，阈值恰为 1）」。并建议把 `a3-status` 的读回扩展到 `root_user.__count`（当前 pair 预算下不可能 ⇒ 只能记账）。

#### B-N11：`get_group_info` 无 NULL 检查，`group_info` 必须是合法 `struct group_info *`
`cred.h:48-52`：`get_group_info(gi)` = `atomic_inc(&gi->usage)` —— **对 NULL 立即崩**。计划 `:282` 已正确说明「`get_group_info` **无 NULL 保护**」并指向 `init_groups`（`0xffffff800b3d4108`，已核对）。**这一点计划做对了**，无需修改；记录在此以说明该字段**不可省略、不可填 0**。

---
## 4. 阻断项 B-B1（详细）：第 11 行读回的 selinuxfs 写开销

### 4.1 计划怎么写的

- `:45`(§0 第 7 条 ②)：「**窗口读回**——用 `/sys/fs/selinux/access`（**由 adb shell 调，不是 B**）对全部 `domain` 成员 type 逐个查 `avd.flags & 1`」。
- `:753`：helper 对 G0.14 导出的**每个 `domain` 成员 type** 逐个 `open("/sys/fs/selinux/access", O_RDWR) → write(...) → read → close`；并注明「`simple_transaction` 每次 open 只允许一次 write（`fs/libfs.c:748-752`）⇒ 必须 `open(O_RDWR)→write→read→close` **逐次查**」。
- `:795`(P11)：把它写成 P6 的**唯一例外**，理由是其副作用「限于内核临时分配**一页**应答缓冲、`compute_av` 门的一次常规 AVC 检查、`security_context_str_to_sid` 可能新增的 `sidtab` 缓存项」。

### 4.2 源码实测：副作用被低估了一处

`selinuxfs.c:760-806`：
```
773: length = -ENOMEM;
774: scon = kzalloc(size + 1, GFP_KERNEL);
778: length = -ENOMEM;
779: tcon = kzalloc(size + 1, GFP_KERNEL);
787: length = security_context_str_to_sid(scon, &ssid, GFP_KERNEL);
791: length = security_context_str_to_sid(tcon, &tsid, GFP_KERNEL);
795: security_compute_av_user(ssid, tsid, tclass, &avd);
797: length = scnprintf(buf, SIMPLE_TRANSACTION_LIMIT, ...);
803-804: kfree(tcon); kfree(scon);
```
⇒ **每次 write 是两次 `kzalloc`（不是“一页应答缓冲”）+ 两次 `kzalloc` 的 `sidtab_search`/缓存新增**。P11 的表述「限于内核临时分配一页应答缓冲」在**量**上不准确：是**两个** `size+1` 的 kmalloc（`size` 是写入串长，约 40–80 B ⇒ slab-32/64 档），外加 `security_context_str_to_sid` 内部的分配。
这在**单次**调用下完全无害；问题在**规模**（4.3）。

### 4.3 规模：这是本次运行里对 selinuxfs 的唯一写循环

G0.14（`:639`）要求清单**包含**：`kernel`(786)、`init`(773)、`754..777` 内全部 domain type、以及**全部 domain 属性成员**。计划的期望集合写作 `({K} ∪ {S..S+63}) ∩ domain-type-list`。Android/HarmonyOS 的 `domain` 属性成员数量级为**数百**（该策略 `p_types` 量级 > 1000，`domain` 是其主属性）。
⇒ helper 的单次全量读回 = **数百次** `open/write/read/close`（每次 2×kzalloc + 2×sidtab 查询 + 1 次 `security_compute_av_user`）。
⇒ 加上 §7.4 第 11 行在 **T2 终态下仍必须做**（`:760` 明写），这是**每次运行必跑**的路径。

**风险性质**：不是必然 panic，而是「在窗口内、以 shell 身份、对一个严格白名单之外的内核接口做数百次写」——**与计划自己的 P6/P7 纪律和“全部只读”的表述不一致**（`:739` 标题写“after 探针（全部只读）”，而 P11 是写）。

### 4.4 为什么这是阻断级

1. **判据不可归因**：若 helper 因 `-ENOMEM`、`-EINVAL`（`sscanf` 失败）、或某个 domain type 的 `security_context_str_to_sid` 失败而返回错误，`:753` 的规则是「**读回失败或集合等式不成立 ⇒ 判 T3（未达标）**」，而 T3 意味着**整轮 FAIL**。⇒ 一个**与 A3 机制无关**的 helper 侧失败会把「成功拿到满 caps」的运行判成 FAIL，且**不重跑**（P4）。
2. **与“唯一一次授权运行”冲突**：`:753` 及 `:760` 都要求它跑；它跑在**窗口内**（`permissive_map` 已被伪造、`kernel` 域已放行），此时任何 selinuxfs 侧异常都会与 exploit 的正确性混淆。
3. **计划自己对它的合规论证不完整**：P11 只把它列为「P6 的唯一例外」，**没有**规定：①并发度（必须串行）；②失败重试/放弃阈值；③对 `-ENOMEM` 的区分（`-ENOMEM` 是**资源**问题，不应判 T3）；④每次 `open` 后必须 `close`（`:753` 已写，但没有断言 helper 实现细节）。

### 4.5 修法（不改布局、不改 pair 预算）

1. **把“读回失败”与“集合不等”分开**：`-ENOMEM`/`-EINVAL`/`ENOENT` ⇒ 记 **`readback_error`**，按 **T2（未验证）** 处理；只有**成功读回且集合不等**才判 T3。这与计划已经建立的 T1/T2/T3 框架**完全兼容**（`:755-765`）。
2. **给 helper 加定量约束**：单次调用重试 ≤ 3；总调用数上限（例如 ≤ 1024）；**串行**（不并发）；每次 `open` 必配 `close`；把 `errno` 直方图写进 `a3-probe.txt`。
3. **缩小清单**：`:639` ④ 已经说明期望集合是 `({K} ∪ {S..S+63}) ∩ domain-type-list`。真正需要逐个查的是**可能被污染带影响到的 type**：即 `714..777`（`maps[0]`）与 `{K}` 与 `S..S+63`。**不需要全部 domain 成员**。把清单缩到「`K-72..K-72+383` ∪ `S..S+63`」的并集（约 448 个 type 值中实际存在的 domain 成员），既可判别“`maps[0]` 是否清干净”，又大幅削减调用数。这与 `:639` 的期望集合**等价**（集合外没有 domain 成员时，等式自然成立）。
4. **P11 的措辞更正**：把「限于内核临时分配一页应答缓冲」改为准确的「每次 write 两次 `kzalloc`（`size+1`）+ 两次 `security_context_str_to_sid` + 一次 `security_compute_av_user`；不改策略、不写 `permissive_map`、不写 AVC 节点」。

**采纳 (1)+(3) 后本条可降为非阻断**；只做 (4) 则仍是阻断（因为 T3 误判的路径仍在）。

---

## 5. 阻断项 B-B2：就绪性缺口

### 5.1 实测缺失清单（2026-12-30，只读）
```
$ ls work/diag/shizuku/g0.1
ls: cannot access 'work/diag/shizuku/g0.1': No such file or directory

$ ls work/diag/shizuku/tools
ghostlock.c  ksnitch.c          # a3_access_helper.c / a3_errno.c 均不存在

$ ls work/diag/shizuku/*a3*
ls: cannot access 'work/diag/shizuku/*a3*': No such file or directory

$ ls handoff/ | grep -i shizuku
RUNBOOK-SHIZUKU-ROUTE-A-PERM.md
RUNBOOK-SHIZUKU-ROUTE-A.md       # RUNBOOK-...-A3.md 不存在

$ ls work/tmp/ | grep -i precheck | tail -3
routea-perm-precheck-final.out    # 无 A3 版本
r9-precheck-final.out
r8-precheck-final.out
```
⇒ 计划 §12（`:879-888`）列出的 8 个产物**全部不存在**；`g0.1/` 整个目录不存在；A3 版 precheck 不存在。

### 5.2 为什么这是阻断
`和`:922`：G0.1 的判据是「脚本**复跑**得到同一组值」，且「**必须入库**到 `work/diag/shizuku/g0.1/`，不能只留这几行注释」。`:615`/`:645`/`:662` 把两个 helper 的源码与 sha 列为 Phase 1/3 的**必需项**。
⇒ 这些是 **fail-closed 硬门的判据本身**。判据的载体不存在 ⇒ **Phase 0 无法开始**。

**但这不是计划文本的缺陷**（`:37` 已声明「本计划不含实现」），所以修法是**入库产物**，不是改计划。我把它单列为“就绪性阻断”，以免与 B-B1 混淆。

### 5.3 授权前必须闭合的清单
| # | 项 | 当前 | 归属 |
|---|---|---|---|
| 1 | **B-B1 的修法**（读回失败→T2；清单缩到 `K-72..+383` ∪ `S..S+63`） | **未决** | 计划文本 §7.4 第 11 行 / P11 |
| 2 | `g0.1/{extract.*, pinned-values.txt, domain-type-list.txt}` 入库 | **缺** | Phase 0 |
| 3 | `tools/a3_access_helper.c` + `tools/a3_errno.c` + `build-a3-helpers.sh` | **缺** | Phase 1 |
| 4 | `rebuild-{device,qemu}-a3.sh`（删 `-DGL_CHAIN_ROUTE_A_PERMISSIVE=1`；`GL_A3_SKIP_AVC_REFRESH` 仅 QEMU） | **缺** | Phase 1 |
| 5 | `build-initramfs-a3.sh`（`chown 1000:1000` 必须在 `chown -R 0:0 .` **之后**） | **缺** | Phase 1 |
| 6 | `run-routeA-a3-qemu.sh` + `check-routeA-a3-log.py`（nonce 逐字断言、`[a3-done]` 必需正则） | **缺** | Phase 2 |
| 7 | `handoff/RUNBOOK-SHIZUKU-ROUTE-A-A3.md`（含 §7.1 的显式替代表） | **缺** | Phase 3 后 |
| 8 | A3 版 precheck（三条 proof 路径 + 两份状态文件 + 两个 helper + **`a3-avc.log`**） | **缺** | Phase 4 |
| 9 | 两名独立审查 ACCEPT（针对**实际 diff + 4 个产物 sha + QEMU PASS 日志**） | **未做** | Phase 3 |

### 5.4 nonce / boot_id / products sha
- **nonce**：`:485-487`、`:614`、`:687` 已规定生成、投递（QEMU 经 `glargs` 第 3 字段 `scripts/qemu-init.c:92,673,681`；设备经启动命令末位 argv）、B 写两份文件 + 串口、after 探针核对、precheck 纳入残留检查。**这套完整。**
- **`boot_id`（B-N9）**：计划让 B 自读 `/proc/sys/kernel/random/boot_id`（`drivers/char/random.c:2217-2223`，`mode=0444`，`proc_do_uuid`）。B 的 `fsuid=0` + `kernel` 域在窗口内 ⇒ 可读，但 **`/proc` 挂载与 `hidepid` 未核实**。建议改为「父进程在 exploit 启动前读好并预填进 `shared` 页」。
- **products sha**：Phase 1 ③（`:645`）要求**四个**产物 sha（两个 gl + 两个 helper），与 `:687`（push 两个 helper）一致 ⇒ **复核通过**。

### 5.5 残留清理（B-N8）
`:687` 的 precheck 清单列了 `a3-status.txt`/`a3-probe.txt`/两个 helper/三条 proof 路径，**漏了 A2 留下的 `/data/local/tmp/a3-avc.log`**（`:710` 的设备侧 logcat 输出）。若上一轮残留，A3 判读会读到旧内容。**建议补入。**

---

## 6. 假 PASS / 不可满足判据专项

| 判据 | 假 PASS？ | 不可满足？ | 结论 |
|---|---|---|---|
| §7.4 第 11 行集合等式（`:753`） | **否**（`security_compute_av_user` 不走缓存） | **否**（`{K}∪(S..S+63)` 与 `714..777` 结构不相交：`714+384 = 1098 = S-64`） | **数学正确**；但有 **B-B1** 的可归因性问题 |
| `p1_state=ok` 必需正则（QEMU） | 否 | 否（`:759` T1 已含「或跳过」） | **I-B1 已闭合** |
| `[a3-done] spawn=` 必需正则 | 否 | **真机上可能不满足**（spawn 阻塞 > 240 s） | **假 FAIL 风险**（B-N5） |
| `threads=1`（proof） | 否 | 否（写前门在 >1 时裸 `pause()`；该轮作废是设计意图） | 无缺陷 |
| `p1_rc=0` + `p1_errno=0` | 否（`:587-591` 已强制 `errno=0` 前置） | 否 | **E-B4 已闭合** |
| `p2_rollback_rc=0` | 否 | 否（`CAP_CHOWN` 在允许位内） | 无缺陷 |
| `refresh_gate=skipped reason=qemu-variant` | 否 | 否（构建期宏保证） | **H1 已闭合** |
| `child status: CapEff: 0000007fffffffff`（`:616`/`:651`） | 否 | **取决于是否 spawn**；若保留 spawn 则需 B 的 fake cred 被 `prepare_creds` 正确拷贝（168 B + `kmemdup` 24 B tsec）⇒ 计划 `:246` 的主张成立 | 无缺陷（**但需保留 spawn 才成立**） |

**最后一行值得强调**：本轮我一度考虑建议「A3 变体不 spawn 子进程」以规避 §3.7 的静态对象风险；**该建议已在 §0.1 被自己否决**——静态对象引用计数是平衡的，不需要牺牲 spawn。但若后续有任何改动触及 cred 引用计数平衡，**必须同步删除** `:616` 的 `child status: CapEff:` 与 `:651` 的「子进程 status 满 caps」，否则会引入不可满足判据。

---

## 7. 最终判定

**REJECT。**

### 7.1 阻断项
1. **B-B1（安全/可归因性）**：§7.4 第 11 行的 helper 以 adb shell 对 `/sys/fs/selinux/access` 做**数百次**事务写（每次 2×`kzalloc`，`selinuxfs.c:773-804`），而计划把它写成「一页应答缓冲」并归入「全部只读」的 after 探针；`-ENOMEM`/`-EINVAL` 等 **helper 侧失败会被判成 T3（FAIL）**（`:753`），在唯一一次授权运行上把成功运行判失败。修法：①读回**错误**归 T2（未验证），只有**成功读回且集合不等**才判 T3；②把清单从「全部 domain 成员」缩到 `(K-72..K-72+383) ∪ (S..S+63)`（与 `:639` 的期望集合等价）；③补齐定量约束（串行、重试 ≤3、总调用上限、`errno` 直方图）；④更正 P11 的副作用描述。
2. **B-B2（就绪性，阻断 Phase 0）**：8 个产物 + `g0.1/` + 派生 RUNBOOK + A3 precheck 全部不存在。不改计划文本，但入库前 Phase 0 无法开始。

### 7.2 非阻断（建议修入）
- B-N1：`:568`「固定 3 轮」与 `:542`「64 轮转」嵌套关系未定义。
- B-N2：`reclaims ≥ 8192` 缺 `active_nodes > 512` 启动门（计划 0 处提到 `hash_stats`）。
- B-N3：`zero8` 守卫不覆盖 `addr+8`。
- B-N4：缺 `_Static_assert(GL_PERM_SHELL_TYPE > 64)`。
- B-N5：真机 240 s 不覆盖 `shizuku_spawn_from_B()` 阻塞 ⇒ 假 FAIL 风险。
- B-N6：`p1_state` 的“已尝试”未落成显式 bool。
- B-N7：台账 I/J 的 pin 不是本 pin。
- B-N8：`:687` 残留清单漏 `a3-avc.log`。
- B-N9：`boot_id` 依赖 B 读 `/proc`（挂载/`hidepid` 未核实）。
- **B-N10**：`root_user`(`__count=1`)/`init_groups`(`usage=2`)/`init_user_ns`(`count=3`) 是**静态哨兵**；正常路径 get/put 严格平衡（§3.1.4），但**任何一次不对称 `put` 都会永久降级它们**，`root_user` 阈值恰为 1 最危险。建议在 §9 残余风险表显式记账。
- **B-N11**：`get_group_info`（`cred.h:48-52`）**无 NULL 检查**，`group_info` 不可填 0——计划 `:282` 已正确说明，无需修改，仅记录。

### 7.3 已确认成立的强项（修订时**不得削弱**）
1. **第 11 行的 `access` 读回**（`:137`、`:753`、`:639`）**不走 AVC**、**无 +36B 越界**、带正/负对照 —— **A3 最扎实的一处设计**（我按 `services.c:1190-1199` 独立确认）。
2. **`p1_state` 单一函数式规则 + T1/T2/T3 终态**（`:521-523`、`:755-765`）—— I-B1 闭合。
3. **`a3_probe_done` 感知的父侧等待 + 180 s/240 s 双层上界**（`:431-446`）—— J-B1 闭合。
4. **`PERM_W1B` 的 fail-open 后果与 `maps[0]` 位型分解**（`:839`）与我复算的设备实测值**逐位一致**。
5. **“数量更窄、严重度更高”的两层表述**（`:837`、`:84`、`:201-203`）—— 未低估 `kernel` 域降级面。
6. **pair 预算 11/11 且不触碰任何已真机验证的机械结构**（`:28-32`、`:78-85`）。
7. **收尾 panic 的机制如实记录且不新增风险**（`:836`、`kernel/exit.c:784-785`）。
8. **D4（`init_cred`）的否决理由**（`:178-188`）—— 论证正确；且私有 fake cred 确实把 `usage` 风险结构性消除（`:271` 的 `0x40000000`）。
9. **`get_group_info` 无 NULL 保护的识别**（`:282`）—— 与 `cred.h:48-52` 一致，属易漏点，计划做对了。
10. **HKIP 推演**（`:114-119`）—— 与 `critdata.c:44-150` + `hkip.h:32-70` 逐行一致。

---

## 8. 复现命令

```bash
# --- pin
cd work/diag/shizuku
wc -l -c PLAN-A3-FAKECRED.md            # 988 170387
sed '976,978d' PLAN-A3-FAKECRED.md | sha256sum
# 85ee6e099abf396ff16870f98f6dec8a924c465b8cef0f96898aa3e098d9acdd

# --- B-B1：selinuxfs access 的写开销
sed -n '760,806p' build/Code_Opensource/kernel/security/selinux/selinuxfs.c
sed -n '744,760p' build/Code_Opensource/kernel/fs/libfs.c
sed -n '1190,1199p' build/Code_Opensource/kernel/security/selinux/ss/services.c

# --- 静态哨兵（B-N10）
sed -n '92,99p'      build/Code_Opensource/kernel/kernel/user.c
sed -n '70,72p'      build/Code_Opensource/kernel/kernel/cred.c
sed -n '27,53p'      build/Code_Opensource/kernel/kernel/user.c
sed -n '159,171p'    build/Code_Opensource/kernel/kernel/user.c
sed -n '48,62p'      build/Code_Opensource/kernel/include/linux/cred.h

# --- cred 生命周期
grep -rn --include=*.c --include=*.h 'exit_creds' build/Code_Opensource/kernel
sed -n '396,441p;601,704p' build/Code_Opensource/kernel/kernel/cred.c
sed -n '478,560p'           build/Code_Opensource/kernel/kernel/cred.c

# --- HKIP
sed -n '44,150p' build/Code_Opensource/kernel/drivers/hisi/hhee/hkip/critdata.c
sed -n '32,70p'  build/Code_Opensource/kernel/include/linux/hisi/hkip.h

# --- AVC 门算术
grep -n 'AVC_CACHE_SLOTS\|AVC_DEF_CACHE_THRESHOLD\|AVC_CACHE_RECLAIM\|lru_hint\|active_nodes' \
  build/Code_Opensource/kernel/security/selinux/avc.c
sed -n '533,583p'   build/Code_Opensource/kernel/security/selinux/avc.c
sed -n '1418,1470p' build/Code_Opensource/kernel/security/selinux/selinuxfs.c
grep -c 'hash_stats' work/diag/shizuku/PLAN-A3-FAKECRED.md   # 0

# --- 收尾 panic
sed -n '780,800p' build/Code_Opensource/kernel/kernel/exit.c

# --- 设备只读现状（2026-12-30 实测）
adb -s HJS5T18A24021273 shell 'cat /sys/fs/selinux/policyvers; cat /sys/fs/selinux/class/process/index; \
  cat /sys/fs/selinux/initial_contexts/kernel; getenforce; cat /sys/fs/selinux/enforce; \
  cat /proc/sys/kernel/random/boot_id; ls -lZ /sys/fs/selinux/access'
# 31 / 2 / u:r:kernel:s0 / Enforcing / 1 / 24c5e1ea-... / -rw-rw-rw- root root u:object_r:selinuxfs:s0

# --- 就绪性（B-B2）
ls work/diag/shizuku/g0.1 work/diag/shizuku/*a3* handoff/RUNBOOK-SHIZUKU-ROUTE-A-A3.md
ls work/diag/shizuku/tools
```

---

## 9. 审查边界声明

- **未**复算 subtree 级策略许可位（`kernel→kernel` 的 `0x9e02019`）——那是 review A 的范围。本次只用 `classmap.h:39-64` 的声明序 + 设备实测 `process/index=2`、`file_index=6` 确认 `capability` 类的 tclass 值 = **5**，与计划 `(1,1,5)` 一致。
- **未**核对 `ebitmap_read`/`policydb_read` 加载期路径（A3 不改变加载；A2 真机已验证）。
- **未**执行任何 QEMU 或真机 exploit；设备探测全为 `cat`/`ls`/`getenforce`/`id`。
- **未**修改 `PLAN-A3-FAKECRED.md`；本文件是本次唯一写入。
- **已自我推翻**一条初判（静态对象引用计数 ⇒ 见 §0.1），并保留记录以避免下一轮重复劳动。

---

## 10. 与 REVIEW-A3-PLAN-A 的关系

本文件与 A 共用同一 pin，但**独立**完成：A 负责机制与门正确性，B 负责安全与就绪性。合并结论时取**并集**：任一审查员的阻断项即阻断。
本文件的两项阻断（B-B1 第 11 行 helper 的可归因性、B-B2 就绪性缺口）均为 B 侧独立发现；
B-B1 与计划已建立的 T1/T2/T3 框架**兼容**，修法是“把 helper 的错误归到 T2”，不是重新设计。
