# FIX-DESIGN-A3-BB — A3 计划修法设计备忘（B-B1 / B-B2 / 计划层非阻断 / 复审 A 的 B1）

> **⚠️ 2026-12-30 状态更新（supersedes 本文件的 `BLOCKED` 结论）**：本备忘写于旧 pin `85ee6e09…`（D2 设计）。
> 其中的 `A3 状态 = BLOCKED` **只对已否决的 D2（S 页 fake cred）与 D4（`init_cred`）成立**。
> 之后在 `FIX-DESIGN-A3-B1.md` §12 发现并被现行计划采纳的 **S12「页内 value 原地改真实 cred 的 `cap_effective`」**
> （`value = S + X`，`X = 0x9C7`）同时绕开了 slide 依赖与 `P+8` 附带写 ⇒ **A3 不再是 BLOCKED**。
> **现行计划以 `work/diag/shizuku/PLAN-A3-FAKECRED.md`（S12 v4）为准**；本文件仅作为 D2/D4 的否决依据保留。

> **输入**：`work/diag/shizuku/REVIEW-A3-PLAN-B.md`（B 侧审查，pin `85ee6e09…`）与复审 A 报的 B1。
> **对象计划**：`work/diag/shizuku/PLAN-A3-FAKECRED.md`（988 行 / 170,387 B / `85ee6e09…`）。
> **纪律**：只读。本文件是唯一写入；**未修改** `PLAN-A3-FAKECRED.md` 或任何既有文件；未跑 QEMU、未动设备。
> **用法**：§1–§4 的措辞可直接抄进计划对应小节；每处都给了**目标行号**与**必须同步改的联动点**。

---

## 0. 摘要

| 项 | 结论 | 落点 |
|---|---|---|
| **B-B1** | 修法 = 三件套（清单收敛 / 错误归 T2 / 定量约束）+ 4 处联动改写 | 计划 §7.4 第 11 行（`:753`）、P11（`:795`）、§5.5 checker（`:616`）、§7.4 终态表（`:755-765`） |
| **B-B2** | 修法 = 把「产物存在」从 Phase 0 判据里**解耦**，Phase 0 只要求「提取程序 + 输入清单 + 期望值文件」存在并**可复现**；产物归 Phase 1 | 计划 §6 G0.1（`:626`）、G0.14（`:639`）、§12（`:879-888`） |
| 计划层非阻断 | 必须修：**B-N2、B-N5、B-N7、B-N8**；可一并修：B-N1、B-N10 | §5.4（`:542-568`）、§5.3（`:436-446`）、§13（`:962`）、§7.1（`:687`） |
| **复审 A 的 B1** | **我同意**：模板在 `main()`（`ghostlock.c:6445/6448`）用 `target_page`（`:6002`）构建，而 `g_cap_slide` 只在捕获函数里赋值（`:2386`/`:4440`/`:4579`），捕获调用在 **`:9219`/`:9223`/`:9233`/`:9235`**，全部**晚于**构建 ⇒ 构建时 `slide==0`。计划 `:280-282` 的三个绝对指针**按构造写不进去** | 见 §5 |
| 推荐修法 | ~~方案 α~~ → **已撤回（§7.3：附带写落 `value+8`，α 必毁 `P+8`）**。~~D4~~ → **亦已撤回（§7.9.5：D4 = 推翻 A1/A2 已验证路线，且 `init_cred.usage=4` 余量仅 2）**。⇒ 本备忘当时结论 **A3 = BLOCKED**（**仅对 D2/D4 成立；已被 S12 推翻，见顶部注记与 `PLAN-A3-FAKECRED.md` §2/§4**） | 见 §7.3、§7.9.5；S12 见 `PLAN-A3-FAKECRED.md` |
| 「放弃 fake cred、原地改真实 cred 的 caps」 | **本阶段不可行**，不是因为它不好，而是因为**设备上没有 4 字节写原语**（`glstage.c:157-158` fail-closed；`gl_bytezero_init` 唯一调用点 `ghostlock.c:653` 在 `GL_S2_INTEGRATION` 内，设备构建未定义） | 见 §5.5 |

---

## 1. B-B1 修法（`/sys/fs/selinux/access` 写放大 + 错误归因）

### 1.1 问题回顾（3 行）

计划 `:753` 让 helper 对 **G0.14 导出的每个 `domain` 成员 type** 逐个 `open(O_RDWR)→write→read→close`；`selinuxfs.c:773-804` 实测每次 write 是 **两次 `kzalloc(size+1)`**（`:774`、`:779`）加两次 `security_context_str_to_sid`，而 P11（`:795`）把它描述成「临时分配**一页**应答缓冲」。更严重的是 `:753` 规定「**读回失败或集合等式不成立 ⇒ 判 T3（未达标）**」，于是一个与 A3 机制无关的 helper 侧 `-ENOMEM`/`-EINVAL` 会把成功运行判成 FAIL，且 P4 禁止重跑。

### 1.2 修法一：清单收敛到与 G0.14 等价（不查全部 domain 成员）

**替换 `:753` 的「对 G0.14 导出的每个 `domain` 成员 type 逐个执行」为：**

```
清单 = (domain-type-list 中落在 [K-72, K-72+384) ∪ [S, S+63] 的 type) ∪ {kernel}
```

**为什么等价**：G0.14（`:639` ④）已经把期望集合写成 `({K} ∪ {S..S+63}) ∩ domain-type-list`。集合等式 `实测 permissive 域集合 == 期望集合` 只有在**期望集合之外**出现 permissive 域时才失败；而 `permissive_map` 的正位只可能来自 ①`nodeA.maps[1]` 的 `K`（`startbit=K-72`，覆盖 `K-72..K-72+383`）、②`nodeB.maps[1]` 的 `S..S+63`（`startbit=S-64`，覆盖 `S-64..S+319`）、③**`nodeA.maps[0]` 的污染位型**（同样落在 `K-72..K-72+63`）。三者**都在** `[K-72, K-72+384)` 里。⇒ 只需查这个区间内的 domain type + `{kernel}`，就能捕获**全部**可能的意外放行，不必枚举整个 `domain` 属性。

**定量收益**（按 `K=786`、`S=1162`）：
- 原口径：全部 `domain` 成员（该策略 `p_types` 量级 >1000，`domain` 是主属性）⇒ **数百次**事务写。
- 收敛后：`[714,1098)` ∪ `[1162,1225]` 两个区间，落在其中的 domain type 数量级为**数十**（`714..777` 多为非进程标签，计划 `:839` 自己已指出这一点）。
⇒ **调用数下降一个数量级**，且**判别力不变**。

**注意**：`nodeB` 的实际覆盖是 `[S-64, S+319]`，因此 `S-64..S-1` 也应纳入清单（虽然计划期望它们为 0，但“期望为 0”正是需要验证的）。**建议清单区间取并集**：
```
清单区间 = [K-72, K-72+384) ∪ [S-64, S+320)
```
这比 `:639` 的期望集合略宽，但**仍远小于全部 domain 成员**，且能同时验证「`nodeB.maps[0]=0` 是否真为 0」——比原方案多一层判别力。

### 1.3 修法二：错误归因（helper 侧失败一律 T2，绝不 T3）

**替换 `:753` 末句「读回失败或集合等式不成立 ⇒ 判 T3（未达标）」为：**

```
第 11 行的判定分三态，与 §7.4 的 T1/T2/T3 框架一致：
  R-OK    : helper 对所有清单条目都成功读回（open/write/read/close 全部成功，
            且返回串可解析出第 6 个 token）
  R-ERR   : 任一清单条目出现 -ENOMEM / -EINVAL / -EACCES / ENOENT / 短读 /
            解析失败，或 helper 自身启动失败
  R-SET   : helper 全部成功读回，但「flags&1 为 1 的 type 集合」≠ 期望集合

判定规则（互斥，按序）：
  1. R-ERR                        -> 归 T2（未验证），记录 errno 直方图与失败条目名
  2. R-OK 且集合 == 期望           -> 第 11 行达标
  3. R-OK 且集合 != 期望（R-SET）  -> 归 T3（未达标）
```

**理由（为什么这不算放水）**：T3 的语义是「证据确凿地未达标」。`-ENOMEM` 是**资源**现象，`-EINVAL` 是**helper 输入格式**问题，两者都**不携带任何关于 `permissive_map` 的信息**。把无信息事件判成 FAIL，等于让一个与 A3 无关的实现细节否决一次真机运行。而 T2 已经定义了完整的处置（`:760`、`:763-765`）：第 1/2/11 行照判、记录归因、**不重跑**。⇒ 语义更严（不容许“不知道”被记成 PASS），也更准确。

**与 `:760` 的衔接**：T2 的触发行现在是「§5.4 三轮后刷新门仍不满足，或 P1 仍失败」。需**追加**一个触发源：
```
T2 触发条件追加：或 §7.4 第 11 行判为 R-ERR（helper 侧失败）。
```
并在 `:760` 的「第 11 行仍必须做」后面补一句：
```
第 11 行在 T2 下的取值：R-ERR 记 `readback=error`，集合等式**不适用**（不得据此判 FAIL）。
```

### 1.4 修法三：定量约束（可直接抄进 P11 `:795`）

**替换 `:795`(P11) 全文为：**

```
P11（新增，`access` 读回白名单例外）：允许由 **adb shell** 向 `/sys/fs/selinux/access`
写查询串（§7.4 第 11 行）。这是 P6「设备写仅限 /data/local/tmp」的**唯一例外**。

  副作用（按源码更正，复审 B-B1）：每次 write 是**两次** `kzalloc(size+1)`（`selinuxfs.c:774,779`）
  + 两次 `security_context_str_to_sid`（`:787,791`）+ 一次 `security_compute_av_user`（`:795`）；
  它**不**改策略、**不**写 `permissive_map`、**不**读写目标三元组的 AVC 缓存节点。
  （原措辞「临时分配一页应答缓冲」不准确，已更正。）

  定量约束（全部为硬约束）：
   ①**串行**：helper 单线程、逐条 open→write→read→close，不得并发、不得批量 open。
   ②**每条一次**：每次查询固定 1 次 open + 1 次 write + 1 次 read + 1 次 close
     （`simple_transaction` 每次 open 只允许一次 write，`fs/libfs.c:748-752`）。
   ③**总条数上界 = 清单长度**（§7.4 第 11 行定义的两个区间的 domain type 数 + 1）；
     清单在 Phase 0 由 G0.14 的 `domain-type-list.txt` 生成，**编译进 helper 或作为参数文件**，
     不得在运行期枚举。若清单长度 > 512，helper 必须拒绝执行并输出 `readback=error reason=too-many`（归 T2）。
   ④**单条重试 ≤ 1**（即最多 2 次尝试）；整轮总 write 次数上界 = 2 × 清单长度。
   ⑤**每次 open 必配 close**（含错误路径）；helper 退出前必须关闭全部 fd。
   ⑥**失败输出**：`errno` 直方图 + 首个失败条目的 type 名与 errno 写入 `/data/local/tmp/a3-probe.txt`
     并上串口（`[a3-probe] readback_fail type=<name> errno=<n>`）。

  与 P1 的关系：`access` 只算 AV，**不调用 `ebitmap_write`/`policydb_write`** ⇒ 无 +36B 越界写风险；
  它也不读写目标三元组的 AVC 缓存节点。**禁止**把该例外扩展到任何其它 selinuxfs 节点。
```

### 1.5 联动改写点（逐处给行号）

| # | 位置 | 现状 | 必须改成 |
|---|---|---|---|
| L1 | `:753`（§7.4 第 11 行正文） | 「对 G0.14 导出的**每个** `domain` 成员 type 逐个执行」+ 「**读回失败或集合等式不成立 ⇒ 判 T3**」 | §1.2 的收敛清单 + §1.3 的 R-OK/R-ERR/R-SET 三态 |
| L2 | `:795`（P11） | 「限于内核临时分配**一页**应答缓冲」「唯一例外」 | §1.4 全文 |
| L3 | `:760`（T2 触发行） | 「§5.4 三轮后刷新门仍不满足，或 P1 仍失败」 | 追加「或第 11 行判为 R-ERR」+ 第 11 行在 T2 下的取值规则 |
| L4 | `:761`（T3 触发行） | 「任一行读回与期望不符」 | 改为「任一行读回与期望不符，**或第 11 行为 R-SET**」——明确 R-ERR **不**进 T3 |
| L5 | `:745`（§7.4 第 3 行） | 与第 11 行无耦合 | 追加一句「第 3 行的 `p1_state` 与第 11 行的 `readback` 是**两个独立状态**，一个为 T2 不蕴含另一个为 T2」 |
| L6 | `:616`（§5.5 checker） | 未列 `access` 读回的正则 | **追加**三条必需正则：`^\[a3-probe\] readback=ok`、`readback=error`、`readback=set-mismatch`；并在 `:616` 的「必需正则的增删」段注明「三者**只断言出现**，**不**断言为 `ok`——判定由 §7.4 终态表做」 |
| L7 | `:639`（G0.14） | 判据列要求「清单已导出」 | 追加「清单必须同时给出**§7.4 第 11 行用的收敛子集**（两个区间），并记录其长度（供 P11 ③ 的上界使用）」 |
| L8 | `:615`（`build-a3-helpers.sh`） | 只说「源码 `tools/a3_access_helper.c`」 | 追加「helper 必须实现 P11 的六条硬约束（串行/每条一次/总条数上界/重试≤1/必配 close/失败输出）」 |

**L6 的关键**：checker 若把 `readback=ok` 列为必需且**唯一**，则 R-ERR/`set-mismatch` 的运行会被判 Phase 2 FAIL——这会把 §1.3 的三态判定在 QEMU 门里重新压回二态。⇒ **必须只断言「三者之一出现」**。

------

## 2. B-B2 修法（Phase 0 无法开始：把「产物存在」从判据里解耦）

### 2.1 诊断：计划把「门的输入」与「门的输出」混成了同一个判据

计划 `:626`（G0.1 判据）写「脚本**复跑**得到同一组值」，`:922` 写「**必须入库**到 `work/diag/shizuku/g0.1/`，不能只留这几行注释」，`:639`（G0.14）要求 `domain-type-list.txt` 已导出。三者混在一起，导致：**判据要求的结果产物，只能由通过判据的过程产生** ⇒ 循环依赖 ⇒ 无法开始。

正确的区分：

| 类别 | 具体物 | 何时能存在 | 能否作为 fail-closed 判据 |
|---|---|---|---|
| **门的输入** | `g0.1/extract.c`（或 `.py`）源码、`g0.1/inputs.txt`（4 份 CIL 的路径 + **sha256** + 拉取命令）、期望值文件 `g0.1/pinned-values.txt` | **入库即可，无需运行** | **能，且必须** |
| **门的输出** | 编译出的 v31 policy 二进制、`g0.1/domain-type-list.txt`、`K`/`S`/`highbit` 的**运行期复算值** | 只有跑过 extract 才有 | **不能**（作为“必须已存在”的判据）；只能作为**复跑一致性的比对对象** |
| **Phase 1 产物** | `a3-access-helper`、`a3-errno`、`ghostlock-*-a3`、`rebuild-*-a3.sh` … | Phase 1 | **不能**作为 Phase 0 判据 |

⇒ 关键洞察：**`pinned-values.txt` 是“期望值”，不是“产物”**。它可以在 Phase 0 之前由人工/离线一次算出并**冻结入库**，Phase 0 的门只负责验证「用入库的 extract + 入库的 inputs 重新跑，能得到与 `pinned-values.txt` 逐字相同的结果」。这样门既可复现，又不要求产物预先存在。

### 2.2 修法：G0.1 判据改写（替换 `:626` 判据列）

```
G0.1 判据（fail-closed，三条，全部只需「入库」不需「已运行」）：

  P0-a【输入齐备】以下四项**全部存在于仓库**且 `git ls-files` 可见：
        work/diag/shizuku/g0.1/extract.c 或 extract.py   （提取程序，不得依赖 /tmp、不得硬编码输出）
        work/diag/shizuku/g0.1/inputs.txt                （4 份 CIL 的绝对路径模板 + 逐份 sha256 + 拉取命令）
        work/diag/shizuku/g0.1/pinned-values.txt          （期望值：K / S / highbit / SID1 绑定 / policyvers）
        work/diag/shizuku/g0.1/README.md                  （构建与运行步骤，含 libsepol 版本要求 3.9-2）
        ⇒ 缺少任一项，Phase 0 **不过**。

  P0-b【可复现】用 P0-a 的 extract 与 inputs 现场跑一次，输出与 pinned-values.txt **逐字相同**：
        - 每份 CIL 的 sha256 与 inputs.txt 一致（不一致 ⇒ 设备策略可能被换过 ⇒ 不过，且必须重新冻结 pinned-values）
        - K = pinned、S = pinned、highbit = 0、SID1 -> kernel、policyvers = 31
        ⇒ 任一不符，Phase 0 **不过**（fail-closed，无绕过路径；与 §2.3/§2.5/§6.1 一致）。

  P0-c【运行期交叉】现场读设备三个只读值并与 pinned 比对：
        /sys/fs/selinux/policyvers          == 31
        /sys/fs/selinux/initial_contexts/kernel == u:r:kernel:s0
        /sys/fs/selinux/class/process/index == 2
        （2026-12-30 实测：31 / u:r:kernel:s0 / 2，均一致）
```

### 2.3 修法：G0.14 判据改写（替换 `:639` 判据列首句）

```
原：清单已导出、与 G0.1 的 type->名称映射一致、含 init(773)、kernel(786) 与 754..777 内全部 domain type
改：G0.14 的门**只要求 extract 具备导出该清单的能力，且清单可由 P0-b 的同一次运行确定性重建**；
    清单文件本身（domain-type-list.txt）是 **Phase 1 的输入产物**，其存在性由 **Phase 1 门**检查（见 §2.4），
    **不作为 Phase 0 的 fail-closed 判据**。
    Phase 0 只额外要求：extract 的 `--emit-domain-list` 分支存在，且其输出条目数 > 0（现场跑一次即可判定，不要求文件长期入库）。
```

### 2.4 修法：Phase 1 门补一条（替换 `:643-645` 的 ①②③ 之前）

```
Phase 1-⓪【Phase 0 产物的落地】以下必须存在且与 Phase 0 现场复跑结果一致：
  work/diag/shizuku/g0.1/domain-type-list.txt          （G0.14 输出，供 helper 使用）
  work/diag/shizuku/g0.1/readback-sublist.txt          （§1.2 的收敛清单，供 P11 ③ 的条数上界使用）
  ⇒ 缺任一项 Phase 1 不过。**这两项是 Phase 1 的门，不是 Phase 0 的门。**
```

### 2.5 修法：§12 表格加一列（替换 `:879-888` 的表头与末行）

```
| 产物 | 路径（计划） | 产生阶段 | 作为判据的阶段 |
|---|---|---|---|
（原 8 行保留，各补两列）
| `g0.1/{extract.*,inputs.txt,pinned-values.txt,README.md}` | 同上 | **Phase 0 之前（入库）** | **Phase 0（P0-a）** |
| `g0.1/{domain-type-list.txt,readback-sublist.txt}` | 同上 | **Phase 0 现场生成** | **Phase 1（Phase 1-⓪）** |
（其余产物：Phase 1 / Phase 2 / Phase 3 后 / Phase 4，按 §2.2 的类别表填）
```

### 2.6 为什么这样解耦是安全的（不是放水）

- **没有降低可复现性要求**：P0-b 仍然要求「现场复跑逐字一致」，只是把「文件必须事先存在」换成「生成它的程序与输入必须事先存在」。**后者才是真正可复现的东西**——产物文件本身可以从 /tmp 拷进来，程序+输入+冻结期望值则必须是真的。
- **没有放过 fail-closed**：P0-a/P0-b/P0-c 任一不过即停，无绕过路径。
- **消除了循环依赖**：原判据要求「产物已入库」才能开始，而产物只能由 Phase 0 产生。
- **风险转移清楚**：`domain-type-list.txt` 一旦错误，会直接让 Phase 1 的 helper 查错 type ⇒ 由 **Phase 1-⓪** 与其后的 Phase 2/3 承接，而不是让 Phase 0 卡死。

---

## 3. 计划层必修的非阻断（可直接抄进计划）

### 3.1 B-N2（**必修**）：`reclaims ≥ 8192` 缺启动门 —— 替换 `:550-567` 的门定义

```
3. 门（复审 B-B2/B-N2：原门在 active_nodes <= threshold 时按构造不可满足）：

   avc_alloc_node() 只在 `atomic_inc_return(&active_nodes) > avc_cache_threshold` 时才调
   avc_reclaim_node()（avc.c:578-579）。若开机后 active_nodes <= threshold（默认 512，
   avc.c:42/90），则前 `threshold - active_nodes` 次分配**一次 reclaim 也不触发**，
   `reclaims` 增量为 0 ⇒ 门 `reclaims >= 8192` **永远不成立**，与白名单大小无关。

   ⇒ 门拆成两级，缺一不可：

   ③-0【预热门，必须先过】读 /sys/fs/selinux/avc/cache_threshold（只读，selinuxfs.c:1344-1352）
        与 /sys/fs/selinux/avc/hash_stats（只读，avc.c:234-251，末行给出 slots_used 等）。
        若无法可靠得到 active_nodes，则在第一轮白名单循环里**只做分配**，
        直到观察到 `allocations 增量 > threshold + 64`（此时 active_nodes 必然已越过阈值，
        因为每次分配 +1、每次 reclaim -16、且 reclaim 只在越阈值后发生）。
        **预热门本身不设失败判定**，它只是把 `reclaims` 从「恒 0」变成「可能为正」。

   ③-1【主门】本轮 allocations（或 misses）增量 >= 8192 且 reclaims 增量 >= 8192。

   归因：若 ③-1 在三轮后仍不满足，a3-probe.txt 必须同时记录每次轮转的
        (allocations, reclaims, misses) 三元组增量，以便区分
        「misses 推不上去」vs「reclaims 根本没启动」——两者修法完全不同。
```

### 3.2 B-N5（**必修**）：真机父侧 240 s 不覆盖 spawn 阻塞 —— 替换 `:436-437` 的 ② 与 `:481-484`

```
②上界从 w < 100 改为 w < 2400（240 s），**并把等待的退出条件拆成两级**：

   L-1【必达】shared->a3_probe_done == 1（探针块 + 两份文件落盘 + 上串口完成）
       ⇒ 达到后**立即**打印 B_PROOF_MARKER 并继续，**不再等 spawn**。
   L-2【可选】[a3-done] 行（spawn 返回后的收尾标记）
       ⇒ 若 240 s 内未出现，**只记 `spawn=timeout`，不判失败**（见下）。

   ⇒ 父侧的 240 s 只约束 L-1；L-2 由 host 侧 checker 的宽上限兜底。

   必须同时改 [a3-done] 的语义（替换 :481-484）：
   B 在 shizuku_spawn_from_B() **调用之前**打印 `[a3-done] spawn=started`，
   **返回之后**打印 `[a3-done] spawn=<rc>`。
   checker 的必需正则改为 `^\[a3-done\] spawn=`（started 与 <rc> 都匹配），
   **且不得要求 rc 值**——因为 spawn 的成败是「附带产物」（§3），不是 A3 的判据。
```

**理由（为什么这不是放水）**：`:35-36` 与 `:251-252` 已明确「验收不依赖 Shizuku 能否启动」「server 起来算附带产物」。既然 spawn 不是判据，就不能让它的阻塞时长否决整轮运行。

### 3.3 B-N7（**必修**）：台账 pin 与本文不符 —— 替换 `:962` 下方新增一行

```
> **pin 适用范围声明（复审 B-N7）**：本表中 **R1–H 各轮**均针对其各自标注的 pin；
> **I 轮与 J 轮明确针对 `af823d87…`，不是本版 `85ee6e09…`**。
> 对 `85ee6e09…` 的独立复核见 `work/diag/shizuku/REVIEW-A3-PLAN-A.md` 与 `REVIEW-A3-PLAN-B.md`；
> 二者对 I/J 结论的复核结论为「正文层面仍成立」。
> ⇒ 任何后续引用本表作为授权依据时，必须同时引用上述两份 REVIEW 的 pin。
```

### 3.4 B-N8（**必修**）：残留清单漏 `a3-avc.log` —— 替换 `:687` 的括号内清单

```
该 precheck 必须把以下**全部**纳入残留检查（任一存在即拒绝开跑）：
  /data/local/tmp/a3-status.txt
  /data/local/tmp/a3-probe.txt
  /data/local/tmp/a3-avc.log            <-- 复审 B-N8 补：A2 遗留的设备侧 logcat 输出（见 §7.2）
  /data/local/tmp/a3-access-helper
  /data/local/tmp/a3-errno
  /tmp/proof-uid0.txt  /proof-uid0.txt  /data/local/tmp/proof-uid0.txt   （三条，父进程 access() 循环仍测这三条，ghostlock.c:9919-9921）
  /data/local/tmp/gl-shizuku.log
```

### 3.5 B-N1（建议一并修）：轮数嵌套 —— 替换 `:568` 第 4 条

```
4. 轮数与轮转是同一个量，不是两层：白名单**循环轮转**，每轮遍历全部路径一次；
   停止条件 = 门的表达式成立 **或** 轮转次数达到 **64** **或** 墙钟达到 180 s，三者取先到。
   （原「固定 3 轮」的说法删除——它与 :542/:546 的「64 轮转」重复表述了同一个上限。）
```

### 3.6 B-N10（建议一并修）：静态哨兵引用计数 —— 追加到 §9 残余风险表（`:820-840` 末尾）

```
| A3-R19 | fake cred 的 `user`/`group_info`/`user_ns` 指向**静态哨兵对象** `root_user`（`__count=1`，`user.c:92-94`）、`init_groups`（`usage=2`，`cred.c:71`）、`init_user_ns`（`count=3`，`user.c:52`）。正常路径下 `prepare_creds()` 各 +1（`cred.c:414-416`）与 `put_cred_rcu()` 各 -1（`cred.c:190-192`）**严格平衡**，且 `init_cred` 永不 `put` ⇒ 三者都不会归零。**但 `root_user` 的回收阈值恰为 1**（`free_uid` → `free_user` → `kmem_cache_free(uid_cachep,&root_user)`，`user.c:159-171`）⇒ **任何一次不对称的 put 都会永久降级它**（摘静态 `uidhash` 节点 + 把 `.data` 地址塞进 slab，延迟 panic 或静默破坏） | 记账 + 流程纪律：P9 已禁 B 走 `commit_creds`；子进程的 cred 引用计数由内核自身配对，不引入额外 put。**运行期无法读回 `root_user.__count`**（pair 预算 0）⇒ 只能记账，不做断言 |
```

------

## 4. 复审 A 报的 B1：fake cred 三指针需要 slide，而模板在 slide 之前构建

### 4.1 结论：**我同意，且这是结构性的，不是实现疏忽**

### 4.2 我独立核实的证据链（4 条，全部可复跑）

| # | 事实 | 位置 |
|---|---|---|
| 1 | 模板在 `main()` 里用 **`target_page`**（不是 `S+slide`）构建 | `tools/ghostlock.c:6445`（`gl_build_obj_template`）/ `:6448`（`gl_build_page_compact`），入参 `target_page` |
| 2 | `target_page = shared->mm & ~(slab_bytes-1)` —— 是**捕获到的 S 页 VA 本身**，不含 slide 信息 | `:6002` |
| 3 | `g_cap_slide` **只在捕获函数里赋值**：`:2386`（`capture_r6_dgram_peek`）、`:4440`（`capture_unix_drain`）、`:4579`（`capture_xattr_diff`）；三处都有 `(sl & 0x1fffff) == 0` 门槛 | 同上 |
| 4 | 捕获调用在 **`main()` 的 `:9219` / `:9223` / `:9233` / `:9235`**，全部**晚于** `:6445/6448` 的构建 | `:9217-9237` |

⇒ 构建模板时 `g_cap_slide == 0`，计划 `:280-282` 的三个绝对指针（`GL_LINK_ROOT_USER + slide` / `GL_LINK_INIT_USER_NS + slide` / `GL_LINK_INIT_GROUPS + slide`）**按构造写不进去**。且这不是“碰巧为零”：`gl_park_safe`（`:4652-4653`）把 `g_cap_slide != 0` 当作前置条件，正说明**在捕获之前 slide 一定不可用**。

### 4.3 一个必须点明的推论：同一缺陷也打在 `security` 字段上

计划 `:279` 的 `security = S+0x960` —— 这个**是 S 相对地址，构建期可用，没问题**。
但计划 `:280-282` 的三个字段是**绝对内核地址**。⇒ **只有这三个需要 slide**，`security` 不需要。这决定了修法可以只针对三个字段，而不必重排 cred 布局。

### 4.4 为什么不能「先捕获再构建模板」

**看起来**可以：捕获用 `r6_cap_payload` 作为“发送的模板”（`:2356` 的 `sent`、`:2364` 的 `dgram_tpl` 模式），捕获后重建模板再发送即可。
**实际上不行**：
- 捕获靠的是 **`peek` 我们刚发送的那份 payload 在 frag 块里留下的字节**（`:2371-2372`、`:4418-4440`）。捕获发生在 `:9219/9223/9233/9235`，而在那之前 `target_page` **被 `gl_write` 写过**（`:9182` 的 PROBE 写 `mm_b+0xC8 = target_page`、`:9264` 读回校验）。要“重建并重发”，就得先释放并重新分配同一块 order-3 slab —— **那等于重跑整个塑形**，R4/align/burst 的全部已验证几何都要重来。
- ⇒ 这条路会把「不触碰任何已真机验证的机械结构」这条计划最核心的安全性质（`:28-32`）**整条放弃**。

### 4.5 我推荐的修法：**方案 α（三个指针改用 `gl_write` 主写）**

**机制**：`gl_write(l, t, target, value)` 的**主写**就是 `*(target) = value`（`src/glstage.c:1225-1230` → `:763` 的 `put64(w+0x00, pc)` 与主写路径），target 与 value 都是运行期 64 位数。A2 已经用**同一机制**写了 `policydb+0x1c8`/`+0x1d0`（计划 `:299-301`）并**真机成功**。

**改动清单**：

| 项 | 现状 | 改为 |
|---|---|---|
| fake cred 的 `+0x80`/`+0x88`/`+0x90` 模板内容 | 绝对地址（`:280-282`） | **0**（占位，运行期由 CRED_W3/W4/W5 填） |
| 新增写 | — | `CRED_W3 = gl_write(task, G_LINK_ROOT_USER + slide)` 于 `fake+0x80`；`CRED_W4` 于 `+0x88`；`CRED_W5` 于 `+0x90` |
| `GL_PAIR_COUNT` | 11（`glstage.h:73`） | **12** |
| PRV / bootid 槽 | `S+0x700`（`glstage.c:1527`、`ghostlock.c:4646`） | **`S+0x760`**（12 对时 pair 11 的 waiter 覆盖 `0x700..0x760`，故 PRV 必须 ≥ `0x760`） |
| 模板长度 | `0xA00` | **仍是 `0xA00`**（`0x760..0xA00` = 672 B，装得下 nodeA/nodeB/value/cred/tsec：`nodeA 0x800..0x840`、`nodeB 0x840..0x880`、value `0x880..0x898`、cred `0x8A0..0x948`、tsec `0x960..0x978`） |
| 副作用 | — | 三笔附带写落 `fake+0x88`/`+0x90`/`+0x98`；后两者**正好在要写的字段上**，故**顺序必须是 CRED_W5 → CRED_W4 → CRED_W3**（先写高偏移，最后一个附带写落在 `+0x88` = `user_ns`，随后 `CRED_W3` 覆盖它） |

**为什么 α 优于其他方案（安全与就绪视角）**：

| 方案 | 描述 | 代价 | 裁决 |
|---|---|---|---|
| **α（推荐）** | 三指针改用 `gl_write` 主写，11→12 对，PRV→`0x760` | +1 pair；改 2 处代码 + 1 个宏；模板长度不变 | **采纳** |
| β | 模板构建前移/重跑捕获 | 放弃 R4/align/burst 全部已验证几何 | **否决**（违反 `:28-32`） |
| γ | 改把模板移到构建前捕获（即 β 的变体） | 同 β | **否决** |
| δ | 三个对象改用**页内自造副本**（在 S 页另开 `user_struct`/`group_info`/`user_namespace`） | 需再 3 个对象 + 6–9 笔写 + 对 `in_egroup_p` 等路径做新论证；pair 更紧张 | **本轮否决**（留给未来需要脱离静态哨兵时） |
| **ε（原地改真实 cred 的 caps）** | 不伪造 cred，直接改 B 的 slab cred 的 `cap_*` | **设备无 4 字节写原语** | **本轮不可行**，见 §4.6 |

**α 的一个额外好处（值得写进计划）**：三笔新写的 target 是 `fake+0x80/0x88/0x90`，全部在 S 页内，**不新增任何 `.data` 写目标**（计划 `:34`/`:628` 的 G0.3 判据自动继续成立）；而 value 是**运行期绝对地址**，不需要在模板里预先落值 ⇒ **彻底消除“模板必须先有 slide”这个死结**。

**α 的风险点（必须写进计划）**：
1. **pair 预算再次归零**（12/12）。⇒ B-N2 的“预热门”与 §1.4 的读回不能再指望 pair；读回必须走**行为级**（`a3-status.txt` 的 `CapEff`/`attr/current`），这与计划已有的“无 spare pair 时的读回映射”表（`:769-777`）一致。
2. **PRV 迁移会触碰 slide 捕获链**（`:1527`、`:4646`）。⇒ 这是 α **唯一**触碰已验证结构的地方，必须由 Phase 2 QEMU 门 + 双审 + 真机单次重新验证。计划 `:174` 曾以“PRV 被 pair 循环 memset 清掉”否决 D6，α 必须**同时**证明 `0x760` 不被 12 对的 waiter memset 覆盖（12 对占 `0x160..0x760`，**恰好不覆盖 `0x760`**，与 A2 的 11 对占 `0x160..0x6E0` 不覆盖 `0x700` 同构）。

### 4.6 关于「放弃 fake cred、直接原地改真实 cred 的 caps」的独立判断

**用户的直觉是对的**：这条路如果可行，它比 fake cred **全面更优**——
- B 留在 **shell 域** ⇒ **不需要把 `kernel`(786) 放进窗口** ⇒ 直接消掉计划最大的一条降级面（`:837`/`:839`）；
- 不需要伪造 tsec ⇒ 不需要 `sid=1` ⇒ **`(1,1,5)` 那个热 AVC key 问题整条消失**（`:499-567` 的整个刷新协议可以删掉）；
- 不需要碰 `root_user`/`init_groups`/`init_user_ns` ⇒ B-N10 消失；
- 不需要 spawn 的 cred 传播论证 ⇒ 复审 A 的 B1 消失；
- 写笔数更少（只需 `cap_permitted`/`cap_effective`/`cap_bset` 三个 u64，或 `cap_effective` 一个）。

**但本阶段不可行，理由是设备构建里没有可用的 4 字节写原语**：

| 事实 | 位置 |
|---|---|
| `gl_bytezero()` 第一句 `if (!g_bz.ready) return -1;` —— **fail-closed** | `src/glstage.c:157-158` |
| `g_bz.ready = 1` 只在 `gl_bytezero_init()` 里置位 | `src/glstage.c:131` |
| `gl_bytezero_init()` 在 `tools/ghostlock.c` 的**唯一调用点**是 `:653`，位于 `#ifdef GL_S2_INTEGRATION` 块内 | `tools/ghostlock.c:644-655`（块起于 `:5188`/`:9068`/`:9311` 的同一宏） |
| 设备构建脚本**不定义** `-DGL_S2_INTEGRATION` | `rebuild-device-perm.sh`（我逐字核对过整行 `-D` 列表） |

⇒ 设备上 `g_bz.ready` 恒为 0，`gl_bytezero` 恒返回 `-1`。这与计划 `:173`（D5 否决理由）的判断**一致**——**该判断是正确的**。

**而且「原地改」即使有 4 字节写，也会遇到两个 secondary 问题**（这两点计划 `:171` 对 D3 的分析已经踩过）：
1. `cap_effective` 在 `cred+56`，与 `gid/suid` 无关，但 `gl_write` 的 8 字节主写会**连写 `cap_permitted`(48)/`cap_effective`(56)** 或 **`cap_effective`(56)/`cap_bset`(64)** —— 需要 8 字节对齐且相邻字段值可接受；两次 8B 主写即可覆盖 48..71，实际可行。
2. `hkip_check_xid_root()` 在 `prepare_creds()`（`cred.c:433`）与 `copy_process()`（`fork.c:1758`）里被调用，而 `hkip_compute_uid_root()`（`critdata.c:53-54`）读的是 **`cap_inheritable` 与 `cap_permitted`** —— 一旦把 `cap_permitted` 置满，**B 的 pid 若不是 0 就会立刻 `force_sig(SIGKILL)`**。所以「原地改 caps」**仍然需要 pid=0 的绕过**，这一点没有省掉。

**⇒ 我的推荐**：
- **本轮（A3）**：走 **α**，不要在这轮重开 4 字节写原语。理由：`gl_bytezero` 的 bufs 定位在设备上**从未验证**（`PLAN-ROUTE-A-FULLCAPS.md:131` 自己把它列为“Phase 1 最大不确定性”），把它拉进 A3 会把一个**已收敛的写链**重新打开。
- **A4（单独立项）**：若目标是“不带 `kernel` 域降级的满 caps”，值得先花一轮把 `gl_bytezero` 在**设备**上 arm 起来（需解决 `g_s2_bufs` 的确定性来源），届时可以走 ε 并**删掉整套 `sid=1` + 刷新协议 + kernel 窗口**。这是本项目目前**唯一**能同时拿到满 caps 与最小降级面的路线，应作为 A4 的首选候选写进 §10。

---

## 5. 修法汇总表（供 plan owner 逐条勾）

| # | 阻断/非阻断 | 计划行号 | 修法出处 | 是否需改 pair 预算 | 是否触碰已验证结构 |
|---|---|---|---|---|---|
| 1 | B-B1 清单收敛 | `:753` | §1.2 | 否 | 否 |
| 2 | B-B1 错误归因 | `:753`、`:760`、`:761`、`:745` | §1.3 | 否 | 否 |
| 3 | B-B1 定量约束 | `:795`(P11) | §1.4 | 否 | 否 |
| 4 | B-B1 checker 联动 | `:616`、`:639`、`:615` | §1.5 L6/L7/L8 | 否 | 否 |
| 5 | B-B2 Phase 0 解耦 | `:626`、`:639`、`:643-645`、`:879-888` | §2.2–2.5 | 否 | 否 |
| 6 | B-N2 reclaim 启动门 | `:550-567` | §3.1 | 否（运行时无 pair 需求） | 否 |
| 7 | B-N5 spawn 阻塞 | `:436-437`、`:481-484` | §3.2 | 否 | 否 |
| 8 | B-N7 台账 pin | `:962` | §3.3 | 否 | 否 |
| 9 | B-N8 残留清单 | `:687` | §3.4 | 否 | 否 |
| 10 | B-N1 轮数嵌套 | `:568` | §3.5 | 否 | 否 |
| 11 | B-N10 静态哨兵 | §9 末尾 | §3.6 | 否 | 否 |
| **12** | **复审 A 的 B1** | `:280-282`、`:291-317`、`:4.1`、`glstage.h:73` | §4.5 方案 α | **是（11→12）** | **是（PRV `0x700`→`0x760`）** |

**净效果**：第 1–11 项**全部不触碰已验证的机械结构、不改 pair 预算**，可以在 Phase 1 前一次性修入；只有第 12 项（复审 A 的 B1）需要动 pair 预算与 PRV，必须走完整的 Phase 2/3/4。

---

## 6. 建议的落地顺序（**已被 §7 更正，见 §7.8**）

1. **先修第 1–11 项并重新 pin**（纯文本改动，无构建风险）。
2. ~~再修第 12 项（α）~~ → **改为：设计决策 D2 → D4**（见 §7.7 / §7.4），**不动 pair 预算、不动 PRV**。
3. **Phase 0**：按 §2.2 的 P0-a/b/c 三判据执行；`g0.1/` 的**输入四件套**入库即可开始，产物由现场复跑产生。
4. **Phase 1**：Phase 1-⓪ 检查 `domain-type-list.txt` 与 `readback-sublist.txt`；产出 4 个 sha。
5. **Phase 2/3**：QEMU 门 + 两名独立审查（评审范围必须含 `a3_access_helper.c` 的 P11 六条约束实现）。
6. **Phase 4**：真机单次。收尾仍是 `adb reboot`（`:695-697`），关机 panic 预期（`:836`）。

---

## 7. 【追加 · 2026-12-30】几何更正：`gl_write` 的附带写落 `value+8`，不是 `target+8`

> **本节取代 §4.5 的 α 方案表与 §5 汇总表的第 12 行。** “三笔新写用 `gl_write` 主写三个绝对指针”的建议**已撤回**。
> 起因：lead 用源码 + 数值复核指出我（与复审 A）在附带写落点上算错。我逐行复核，**结论：lead 正确**，我的 α 不成立。

### 7.1 几何复核：确认 lead 的判断，并指出一处需要修正的细节

我按 `src/glstage.c:1225-1230` → `:716-718` → `:763-765` 逐段复跑参数映射：
```
gl_write(l, t, target, value)
  -> gl_write_common(l, t, pc=value, rb_right=0, rb_left=target)      [glstage.c:1228]
  -> put64(w+0x00, pc=value)      /* waiter.__rb_parent_color */      [glstage.c:763]
     put64(w+0x08, rb_right=0)    /* waiter.rb_right        */        [glstage.c:764]
     put64(w+0x10, rb_left=target)/* waiter.rb_left         */        [glstage.c:765]
```
`__rb_erase_augmented`（`include/linux/rbtree_augmented.h:162-198`）实测：
```
167: child = node->rb_right = 0
168: tmp   = node->rb_left  = target  (≠0)
175: if (!tmp) -> false
192: else if (!child) -> TRUE                      <-- 走这一支
194:   tmp->__rb_parent_color = pc = node->__rb_parent_color  ==> *(target) = value   【主写】
195:   parent = __rb_parent(pc)                               ==> parent = value & ~3
196:   __rb_change_child(node, tmp, parent, root)             ==> 读 *(parent+16)，写 *(parent+8)
```
`__rb_change_child`（`rbtree_augmented.h:133-144`）实测：`if (parent) { if (parent->rb_left == old) WRITE(parent->rb_left,new); else WRITE(parent->rb_right,new); }` ⇒ `parent` 是内核 .data 或我们自己的页，其 `rb_left`（偏移 +16）内容不可能等于伪造 waiter 地址 `node` ⇒ **恒走 else 分支，写 `parent->rb_right`（偏移 +8）**。

**⇒ 与 lead 一致：附带写落 `value+8`（内容 = `target`），附带读落 `value+16`。**

**一处需要修正的细节（不影响结论，只影响非对齐数值）**：lead 的数值验证直接用了 `value±8/16`，漏了 `__rb_parent()` 的掩码。实测 `rbtree_augmented.h:113`：
```
#define __rb_parent(pc)    ((struct rb_node *)(pc & ~3))
```
⇒ 真实落点是 `((value & ~3) + 8)` 与 `((value & ~3) + 16)`。对 lead 的例子 `value=0xffffffc07fffffff`：
- 按掩码：`parent = 0xffffffc07ffffffc` ⇒ 附带写 `0xffffffc080000004`、附带读 `0xffffffc08000000c`；
- lead 写的 `0xffffffc080000007` / `0xffffffc08000000f` 是**未掩码**值。
两者同页，**结论不变**；但对**非 4 字节对齐**的 value，差别会跨字段。凡出现“value+8”的表述，建议统一写成 `(value & ~3) + 8`。

**另两处引用精度**（非结论问题）：`__rb_change_child` 定义在 `rbtree_augmented.h:133-144`（lead 引 `:139-146`，`:139-146` 是 `__rb_change_child_rcu` 的前半段）。

### 7.2 两条硬约束（沿用 lead 编号，补 (C0) 并补 (C1) 的第二种失败形态）

```
(C0) 主写：*(target) = value；target 与 value 都必须是 canonic 内核地址（value 还要被解引用）。
(C1) value 必须落在【内核已映射】的地址上（PAN：recon/kernel_config.txt:770 CONFIG_ARM64_PAN=y）。
     两种失败形态，后者更糟：
     - value 是用户地址（如 cap 位图 0x7fffffffff）⇒ 内核解引用 user 地址 ⇒ permission fault ⇒ panic；
     - value 是线性映射区内任意物理地址（如 0xffffffc080000000 ≈ phys 2GB）⇒ **不 fault**，
       但读写落在不属于我们的物理页 ⇒ **静默内存破坏**，无法归因。
(C2) (value & ~3) + 8 必须可安全写、(value & ~3) + 16 必须可安全读。
⇒ 合起来：gl_write 只能安全地写【我方可控页内的地址】，或写【+8/+16 已知无害的全局对象】。
```

**关键推论**：`gl_write` **不能**把任意内核指针 P 写进任意 target，除非接受 `P+8` 被改成 target。⇒ 把 `root_user`/`init_user_ns`/`init_groups` 的绝对地址当作 value ⇒ **必然破坏这三个全局结构体的内部字段**。

**归纳成一句可写进计划的话**：`gl_write` 的 value 必须是“我方可控页内的地址”或“+8/+16 已知无害的全局地址”；它**不能承载任意指针或位图**。

### 7.3 撤回 α，并撤回“α 优于 D4”的排序

§4.5 的 α 表写“三笔附带写落 `fake+0x88`/`+0x90`/`+0x98`”——**错在把附带写当成落 target+8**。正确落点：

| 写 | target | value | 附带写实际落点 | 后果 |
|---|---|---|---|---|
| `CRED_W3` | `fake+0x80`（`user`） | `root_user + slide` | **`root_user+8`** | `struct user_struct` 的 `processes`/`sigpending` 一侧被写进内核指针 |
| `CRED_W4` | `fake+0x88`（`user_ns`） | `init_user_ns + slide` | **`init_user_ns+8`** | 落在 `struct user_namespace.uid_map` 内（`user_namespace.h:46-50`）⇒ **破坏全机 uid/gid 映射** |
| `CRED_W5` | `fake+0x90`（`group_info`） | `init_groups + slide` | **`init_groups+8`** | 落在 `groups[]`/`ngroups` ⇒ 改变 `in_egroup_p()` 的**全系统**判定 |

⇒ **α 不成立。** §4.5 的 α/β/γ/δ/ε 排序**作废**（前提“附带写无害”为假）。

**对照计划原有写法为什么安全**（说明结论不是全局否定 `gl_write`）：
- `PERM_W1`：value = `S+0x800` ⇒ 附带写 `S+0x808`（`nodeA.maps[0]`，**自有页**）⇒ 安全，这正是 `:198-200` 与 `PERM_W1B` 存在的原因；
- `PERM_W2`：value = `S+0x880` ⇒ 附带写 `S+0x888`（A2 value 槽，**自有页**）⇒ 安全；
- `CRED_W1/W2`：target = `task+0x7a8/0x7b0`，value = `S+0x8A0` ⇒ 附带写 `S+0x8A8`（**自有页**）⇒ 安全；
- `gl_write_zero8(addr)`：**无主写**，只 `*(addr)=0` + 读 `*(addr+8)`（`glstage.c:1252-1264`）⇒ “清零”安全，“置位”不安全。

### 7.4 回答 Q2：A3 是否仍然可做？——**可做，但必须把 D2 换成 D4**

#### 7.4.1 D2（私有 fake cred）在 C1/C2 下结构性不可行

三个字段需要三条**绝对内核指针**；fake cred 在我们自己的页上，只能靠 `gl_write` 主写注入 ⇒ 每条都破坏 `P+8`。**也不能改成模板内容**（模板构建早于 slide，复审 A 的 B1）。⇒ **两条注入通道同时关闭。**

补充一个我做过并排除的检查——把这三个对象**也伪造在 S 页内**行不行？
- `group_info` 可以（`ngroups=0` + `usage` 取大值）；
- `user_struct` 勉强可以（`__count` 取大值）；
- **`user_namespace` 不行**：`__cap_capable`（`security/commoncap.c:92-116`）为 `if (ns == cred->user_ns) return cap_raised(...)`，否则 `if (ns->level <= cred->user_ns->level) return -EPERM;`。若 `cred->user_ns` 指向伪造对象，则真实 `targ_ns`（`init_user_ns`，`level=0`）≠ 伪造对象 ⇒ 必须让伪造对象 `level < 0` 才能继续；继续后 `ns = ns->parent`（`init_user_ns.parent = NULL`，`user_namespace.h:51`）⇒ **下一轮解引用 `NULL->level` ⇒ panic**。
⇒ **`cred->user_ns` 必须是真实的 `init_user_ns`（绝对指针）** ⇒ D2 无解。

#### 7.4.2 D4（`task->real_cred = task->cred = &init_cred`）在 C1/C2 下安全，且更省

| 写 | target | value | 附带写落点 | 是否安全 |
|---|---|---|---|---|
| `CRED_W1` | `task+0x7a8`（`real_cred`） | `init_cred + slide` | `init_cred+8` = `gid`/`suid`（**原值 0**，镜像实测） | **安全**：已知字段、可 `zero8` 恢复、`init_cred` 全映射 |
| `CRED_W2` | `task+0x7b0`（`cred`） | 同上 | 同上 | 同上 |
| `CRED_FIX` | — | `gl_write_zero8(init_cred + 8)` ⇒ `*(init_cred+8)=0`、读 `+16` | 恢复 `gid`/`suid`=0 | **安全**（`+16` 是 `sgid`/`euid`，只读） |

⇒ **3 笔写、pair 2/3/4 —— 与计划现有 D2 的写序列完全相同**，**不需要 11→12、不需要迁移 PRV**。这撤销了我在 §4.5/§5 的“11→12 + PRV `0x760`”结论（那是为 α 付的代价，D4 不付）。

**D4 的三项好处（对安全审查是净收益）**：
1. **模板零绝对指针** ⇒ 复审 A 的 B1 整条消失；
2. `security` 天然是真 tsec（`sid=1`），`user_ns`/`user`/`group_info` 天然是真对象 ⇒ B-N10/B-N11 从“我们引入的风险”变为“`init_cred` 既有引用，内核已记账”；
3. `init_cred` 的 `cap_perm/eff/bset = 0x7fffffffff`、uid/gid 全 0、`securebits=0`、`cap_amb=0` 已在设备镜像逐字段实测（§3.1.1），**不需要任何运行期写入**。

#### 7.4.3 D4 的代价（有一处比计划 §2.2 当初的估计更严重）

| 计划 `:176-188` 的原理由 | 是否仍成立 | 复核 |
|---|---|---|
| ①写全局共享对象 `init_cred+8` | **成立，但已不可避免** | 任何“写绝对指针”的方案都会碰 `P+8`；`init_cred+8` 是**唯一**“+8 已知且可恢复”的候选（原值 0）⇒ 由“缺点”变为“最小代价” |
| ②`init_cred.usage=4` 共享、`put_cred` 无豁免 | **成立，但路径不可达** | `prepare_creds` 是 `memcpy`+`atomic_set(&new->usage,1)`（`cred.c:397,411`），**不 inc `init_cred.usage`**；子进程 exit 减的是自己那块 slab cred；B 永不 exit（`exit.c:784-785` 先 panic）⇒ 只要 P9 成立就不会归零 |
| ③L16「优先私有 fake cred」 | **成立，但前提消失** | L16 的用意是“别污染共享对象”；D2 已被证明不可实现 ⇒ L16 在此处是**不可满足的偏好**，必须让位于可行性 |

**比 §2.2 估计更严重的一点（新增，必须进 A3-R19）**：`CRED_W1` 到 `CRED_FIX` 之间（计划 `:180` 估 ~0.5 s），`init_cred.gid`/`suid` 是指针垃圾，而 `init_cred` 被 **`init_task` 与所有 `prepare_kernel_cred(NULL)` 消费者**共享 ⇒ 窗口内**全系统**的 `in_egroup_p(GLOBAL_ROOT_GID)`、`gid_eq(cred->gid,…)`、`real_cred->suid` 读都会看到垃圾。
**但不引入新的失败类别**：`:837`/`:839` 已承认“窗口内整机 `kernel` 域被放行”这一更大降级面 ⇒ 归入同一条记账。
**新增一条硬约束**：把 `:316` 的“#8/#9 之后必须 #10”加强为“`CRED_W1`/`CRED_W2`/`CRED_FIX` **连续三次 walk，中间不得插入打印以外的操作**”，并把 `:180` 的 `~0.5 s` 改为“三次连续 walk 的实测值”。

#### 7.4.4 结论

**A3 仍可做，但必须以 D4 实现，D2 作废。** 需要改的不是“布局/预算”，而是**设计决策 D2→D4**，且该改动**简化**计划：
- 删 fake cred（`:264`、`:267-283`）与 fake tsec（`:265`）的模板内容；
- 删 `GL_CRED_OFF`/`GL_TSEC_OFF`/`GL_FAKE_CRED_*`/`GL_FAKE_SID`（`:355-359`）；
- `CRED_W1/W2` 的 value 改 `GL_LINK_INIT_CRED + slide`；`CRED_FIX` 的 addr 改 `init_cred + 8`；
- **pair 预算回到 11、PRV 留 `0x700`**、模板长度不变；
- **复审 A 的 B1 自动消失**；B-N10/B-N11 降级为既有引用记账。

**未改变的部分（风险仍全在）**：`sid=1` ⇒ B 进 `kernel` 域 ⇒ 仍需 `{K} ∪ (S..S+63)` 窗口 ⇒ A3-R16 严重度不变；`(1,1,5)` 热 AVC key 不变 ⇒ §1.4 与 B-N2 仍然必需；收尾 panic 不变。

### 7.5 回答 Q3：B-B1 / B-B2 修法与“D2 还是 D4”**完全无关**——确认有效

| 修法 | 依赖 cred 策略？ | 说明 |
|---|---|---|
| B-B1-① 清单收敛 `[K-72,+384) ∪ [S-64,+320)` | **否** | 只依赖 `permissive_map` 节点几何与 `K`/`S` |
| B-B1-② 错误归 T2 / 集合不等才 T3 | **否** | 纯判定逻辑 |
| B-B1-③ P11 六条定量约束 | **否** | 纯 helper 实现约束 |
| B-B1-④ checker 只断言三种 `readback=` 之一 | **否** | 同上 |
| B-B2 Phase 0 解耦产物 | **否** | 纯 gate 结构（输入 vs 产物） |
| §3.1 B-N2 reclaim 预热门 | **否** | 只与 `avc.c` 阈值语义有关 |
| §3.2 B-N5 spawn 阻塞 + `[a3-done]` 拆分 | **否** | D4 下 spawn 仍可保留 ⇒ 本条维持原样 |
| §3.3 B-N7 台账 pin / §3.4 B-N8 残留清单 / §3.5 B-N1 轮数 | **否** | 纯文本 |
| §3.6 B-N10 静态哨兵 | **部分**：D4 下措辞变为“`init_cred` 既有引用”，但**结论（记账、不设断言）不变** | |

**唯一随 D2→D4 变的表述**：B-B1 修法里引用 `:280-282`/`fake+0x8A0` 的行号，在 D4 下改为 `CRED_W1/W2` 的 value=`init_cred+slide`、`CRED_FIX` 的 addr=`init_cred+8`。**判定逻辑与行号无关，可先行落地。**

⇒ **B-B1/B-B2 现在就能修**（纯文本、无构建风险）；D2→D4 作为独立设计变更走它自己的 Phase 2/3/4。

### 7.6 对 lead 给的三个候选处置的意见

| 候选 | 我的判断 |
|---|---|
| **REJECT 留档** | **不需要**。D4 在 C1/C2 下成立，A3 目标（满 caps + 可行使）仍可达 ⇒ 应**修订**而非废弃 |
| **改为双次运行** | **不推荐**。两次运行不会让 D2 的指针注入变可行，只增加一次真机授权暴露面 |
| **前置 slide 通道作为独立研究项** | **D4 下不再必要**（模板零绝对指针）；但作为 D2/δ 一类“私有对象”路线的前置条件，值得**低优先级**保留——一旦有前置 slide，就能重新考虑“不碰全局对象”的方案 |

**建议的计划状态**：
```
状态：REVISE（不是废弃，也不是维持 REJECT 不动）。
待修：①设计决策 D2 -> D4（§2.1 矩阵、§2.2 否决理由、§4.1 模板、§4.2 写序列、§5.2 断言、§5.3 宏）
      ②B-B1（§7.4 第 11 行 + P11 + checker）③B-B2（§6 G0.1/G0.14 + §12 阶段列）
      ④B-N1/N2/N5/N7/N8 + 新增 A3-R19
新增硬约束（本次几何更正的产品，写进 §1.4 与 §4.2）：
      (C1) gl_write 的 value 必须是内核已映射地址；
      (C2) (value & ~3)+8 必须可安全写、(value & ~3)+16 必须可安全读；
      且 value 为任意内核指针时 P+8 必被改写 —— 只有 S 页内的 value 是自由的。
```

### 7.7 更正 §5 汇总表（替换原第 12 行）

| # | 项 | 计划行号 | 修法 | 改 pair 预算 | 触碰已验证结构 |
|---|---|---|---|---|---|
| **12（原 α，作废）** | ~~用 gl_write 主写三指针~~ | — | **撤回**（违反 C2） | — | — |
| **12′（新）** | **设计决策 D2 → D4** | `:169-170`、`:176-188`、`:264-283`、`:355-359`、`:302-304`、`:180`、`:316` | 指向 `init_cred`；`CRED_W1/W2` value=`GL_LINK_INIT_CRED+slide`；`CRED_FIX`=`zero8(init_cred+8)` | **否（仍 11 对）** | **否（PRV 留 `0x700`）** |

`GL_LINK_INIT_CRED` 已在设备构建脚本中定义（`rebuild-device-perm.sh`: `-DGL_LINK_INIT_CRED=0xffffff800b3d4060`），与 `Image-hma.kallsyms:181995` 一致 ⇒ **无新增链接常量**。

### 7.8 本节对前文的净影响

- §0 摘要“推荐修法 = 方案 α / 11→12 / PRV `0x760`” → **作废**，改为 `D2→D4，仍 11 对，PRV 不变`；
- §4.5 的 α/β/γ/δ/ε 比较表 → **作废**（前提错误）；仅保留“β 不可行”“ε 需 4 字节原语”两条；
- §4.6 对 ε 的判断 → **加强**：现在有 (C1) 这条独立理由——位图型 value（`0x7fffffffff`）是用户地址，PAN 下解引用即 fault，**即使有 4 字节写也不能走 `gl_write` 主写** ⇒ ε 若要重启，必须先解决 4 字节写原语，这比原来更硬；
- §1、§2、§3、§5 第 1–11 行 → **不受影响**，按原样执行。
- **§7.4.2 的 D4 推荐 → 已被 §7.9 撤回。** 以 §7.9.5 的结论为准。

### 7.9 【追加 · 2026-12-30】D4 与「Route A 已真机成功」的兼容性，以及 `init_cred.usage=4` 的真实余量

> lead 指出：设备脚本同时定义 `-DGL_CHAIN_CRED=1` 与 `-DGL_CHAIN_ROUTE_A=1`，而 `ghostlock.c:9813-9816` 的 Route A 分支注释写「init_cred is not touched at all」。**该判断成立**，且我复核后发现它比 lead 说的还要紧——**§7.4.2 的 D4 结论必须撤回**。

#### 7.9.1 先确认 lead 的事实：Route A 是 `#else` 分支，不是增量

实测预处理器结构（`tools/ghostlock.c`）：
```
9389: #ifdef GL_CHAIN_CRED            <- 外层：设备**有**定义，故整体参与编译
9436:   if (mm_b && hwfd>=0 && g_gl_random_table && g_gl_init_cred) {   <- 前置门
9566: #endif
9813:   #ifdef GL_CHAIN_ROUTE_A       <- 内层：设备**也**有定义
9871:   }                             <- Route A：oracle + 3 笔 zero8 原地清零真实 cred
9876:   #else                         <- 写 real_cred/cred = init_cred（**设备不走**）
9886:   #endif
```
⇒ 设备构建走 `9813` 的 Route A 分支，`9876-9885` 的「把 cred 指向 `init_cred`」**从未编译进设备二进制**。lead 的判断正确。

**并且 D4 本来就已存在于代码里**：`#else` 分支（`9876-9880`）就是 D4 的完整实现，`pair 3/4`、`value = g_gl_init_cred`；`g_gl_init_cred = GL_LINK_INIT_CRED + g_cap_slide`（`:9279`）**无条件赋值**（只在 `:9300` 捕获失败时清零，那是 park 路径）⇒ **D4 不需要新写代码，只需要在设备构建里选另一条分支**。这一点确认 §7.4.2 的“3 笔写、pair 2/3/4”估算成立。

#### 7.9.2 但这意味着 D4 = 放弃 A1/A2 的已验证路线，不是 A3 的增量

Route A 的 `[route-a] RESULT` 语义是（`:9872-9873`）「**B cred zeroed, SID kept**」：B 的 `task->cred` **仍指向自己那块 slab cred**，只把 `uid/gid/sgid/euid/egid/fsuid` 在**原地**清零，`fsgid` 保持 2000（`:9855`、`:9859-9861`）。

D4 把 `cred`/`real_cred` 换成 `init_cred`，则：

| A1/A2 已验证的性质 | D4 下 | 影响 |
|---|---|---|
| B 的 cred 是**自己的 slab 对象** | 变成**全局静态 `init_cred`** | `exit_creds`/`put_cred_rcu`/`kmem_cache_free(cred_jar, non-slab)` 从“不可达”变成“**必须靠余量兜住**”（见 7.9.3） |
| B 的 SELinux 源 type = **shell** | 变成 **kernel**（`init_cred.security` 的 tsec 是 `SECINITSID_KERNEL=1`，`hooks.c:210`） | ⇒ 必须把 `kernel`(786) 放进窗口 ⇒ **A2 的 `startbit=1098` 窗口设计整体换掉** |
| 3 笔 `zero8`（无主写、只碰自有 cred） | 2 笔主写 + 1 笔 `zero8`，**主写会附带改写 `init_cred+8`（gid/suid）** | 新增全局污染窗口（§7.4.3） |
| 可重复运行（同一 boot 一次） | 不变（`.gl-boot-once` marker 在 `:9407-9434`） | — |

⇒ **D4 不是“在 A3 上加一层”，而是“把 A1/A2 的 cred 路线整体替换”。** 按项目纪律（`notes/CURRENT-STATE.md` 顶部把 A1/A2 记为已真机成功、Phase 3 需双审实际 diff），这属于**既有路线的推翻重做**，不是 A3 增量。**我必须直说这一点。**

不过要公允：Route A 与 D4 的**写链机械结构完全相同**（同 11 对、同 probe/write1/oracle/pid-zero8/cleanup），差异只在 **cred 的 3 笔写**与 **SELinux 源 type**。所以“重做”的范围是 **cred 语义 + 窗口设计**，不是整条链。这一点应在计划里写清楚，避免评估过度。

#### 7.9.3 `init_cred.usage = 4` 的真实余量：**只有 2**，且 `exit_group` 会烧 2 个

`put_cred`（`include/linux/cred.h:362-374`）是 `if (atomic_dec_and_test(&cred->usage)) __put_cred(cred);` ⇒ **严格减到 0 才回收**。`__put_cred`（`kernel/cred.c:240-249`）先 `BUG_ON(usage != 0)`，再 `BUG_ON(cred == current->cred/real_cred)`，再 `call_rcu(&cred->rcu, put_cred_rcu)`；`put_cred_rcu`（`:184-201`）最后 `kmem_cache_free(cred_jar, cred)` ⇒ **`init_cred` 是 `.data` 非 slab ⇒ `SLAB_PANIC` 类崩溃**。所以余量必须精确算。

**`usage` 的语义修正（关键）**：`init_cred.usage = ATOMIC_INIT(4)`（`cred.c:81`），但 `init_task` **不持有**这 4 个引用中的一部分——它们是历史预留。准确地说：**任何 `put_cred(init_cred)` 都会被 `atomic_dec_and_test` 真实递减**，没有任何豁免。所以我的 §7.4.3 写的「`prepare_creds` 不 inc `init_cred.usage`，子进程 exit 减的是自己那块 slab cred」**是对的**，但**它漏掉了一条真实路径**：`exit_creds()` 递减的是 `tsk->cred` 所指向的对象——**若 B 的 `cred` 已指向 `init_cred`，那就是 `init_cred`**。

逐路径结论（**这是 lead 问题的正面回答**）：

| # | 路径 | 对 `init_cred.usage` 的动作 | 源码 | 结论 |
|---|---|---|---|---|
| 1 | **B 的 `exit_group`/`exit`**（非正常，例如被 `SIGKILL`、或 `main` 返回） | `do_exit()` → `free_task()` → `exit_creds()` → `put_cred(real_cred)` + `put_cred(cred)` = **−2** | `fork.c:454` → `cred.c:269-279` | **−2**（但 B 的 `pid==0` 会先在 `exit.c:784-785` panic，见 #2） |
| 2 | **B 因 `pid==0` 的 `do_exit`** | `panic("Attempted to kill the idle task!")` **早于** `validate_creds_for_do_exit`（`:798`）与任何 `put_cred` | `exit.c:784-785` | **不递减**（panic 先发生）。这是 Route A 与 D4 **共有**的既有行为 |
| 3 | **B 的子进程 `exit_group`** | `exit_creds()` 减的是**子进程自己的 slab cred**（`copy_creds` 经 `prepare_creds` 分配，`cred.c:504/551`），**不是 `init_cred`** | `cred.c:370-441,551` | **0** ✅ |
| 4 | **`execve`（B 或子进程）** | `prepare_exec_creds`→`prepare_creds`（`memcpy` + `atomic_set(&new->usage,1)`，`cred.c:397,411`，**不 inc `init_cred`**）→ `commit_creds(new)`：`old = task->real_cred`（`:604`）= **`init_cred`** ⇒ `put_cred(old)` **×2**（`:700-701`） | `cred.c:601-702` | **B 自己 execve 时 −2；子进程 execve 时 −2**（因为子进程的 `real_cred` 也是 `init_cred` 的拷贝对象？**不是**——见下） |
| 5 | **子进程 execve 的精确账** | 子进程 `real_cred` 是 `copy_creds` 产生的 **slab cred**（`cred.c:551`），其 `put_cred` 减的是**它自己**；但 `commit_creds` 的 `BUG_ON(task->cred != old)`（`:618`）在子进程上成立 ⇒ 安全 | 同上 | **0** ✅ |
| 6 | **B execve（若不禁止）** | `old = init_cred` ⇒ `put_cred(init_cred)` ×2 ⇒ **`4 − 2 = 2`** ⇒ 若再有**第二次** execve 或任何一次 `exit_creds` ⇒ **归零 ⇒ `kmem_cache_free(cred_jar, &init_cred)`** | `cred.c:700-701,246-249,200` | **−2 / 次，致命** |

**⇒ 关键结论：`init_cred.usage = 4` 在 D4 下的真实余量只有 2，而且 `execve` 每次烧 2 个。** 两条 `execve` 或「一次 `execve` + 一次 `exit_creds`」就归零。

**`exit_group` 的特别说明**（lead 点名问的）：
- B 自己 `exit_group` ⇒ 命中 `pid==0` panic（#2）⇒ **不递减**，但**会 panic**（预期行为，与 Route A 同）；
- B 的子进程 `exit_group` ⇒ 只减自己的 slab cred ⇒ **安全**（#3）；
- **但如果 B 在 `pid` 被恢复成非 0 之后 `exit`**（例如 `pid` zero8 被某路径改写回原值）⇒ `do_exit` 正常 → `exit_creds` **−2** ⇒ 触发 #6 的归零风险。这是 D4 独有的、Route A 没有的暴露面。

#### 7.9.4 因此 D4 需要的最小补丁集（若仍要走 D4）

1. **P9 必须从“B 不得走 `commit_creds`”升级为“B 与全部后代都不得 `execve`”**。注意这条**很难守**：`shizuku_spawn_from_B()` 派生的 starter 会 `exec` `app_process`，而**子进程的 exec 是安全的**（#5）；真正致命的是 **B 自己 exec**。⇒ 纪律要精确写成「**B 主线程永不 execve**；子进程的 execve 安全（它 commit 的是自己的 slab cred）」。
2. **`CRED_FIX` 之后必须立即写回 `init_cred.usage`** 是不可能的（会再触发一次附带写）；正确做法是**给 `init_cred.usage` 预留一个只读回读**——但 pair 预算为 0 ⇒ **无法回读** ⇒ 只能靠纪律 + `.gl-boot-once` marker 保证单次。
3. **`hkip_update_xid_root(new)`（`:696`）在 D4 下的新含义**：B 的 `commit_creds` 会把 `hkip_uid_root_bits` 按 `new` 的 cred 重算并 `hvc` 置位；`new` 是 `prepare_creds` 的拷贝（满 caps）⇒ 置位 true ⇒ 无害。但若 `hvc` 失败 ⇒ `BUG()`（`hkip.h:44-46`）。⇒ 又多一条 `BUG` 面。

#### 7.9.5 我的最终建议：**D4 不再作为推荐修法**

| 判据 | D4 | 说明 |
|---|---|---|
| 是否 A3 增量 | **否** | 替换 A1/A2 的 cred 路线与 SELinux 域 |
| 是否引入**新的**致命面 | **是** | `init_cred.usage` 余量仅 2；一次 B 的 execve 即 −2；`kmem_cache_free(&init_cred)` ⇒ SLAB_PANIC |
| 是否解决复审 A 的 B1 | 是 | 模板零绝对指针 |
| 是否仍需要 `kernel` 域窗口 | **是** | `sid=1` ⇒ A3-R16 严重度不变 |
| 是否保留 `(1,1,5)` 热 AVC 问题 | **是** | 刷新门仍必需 |

⇒ **在“Route A 已真机成功”这一既定前提下，我撤回 §7.4 的 D4 推荐。** 理由不是 D4 不可行（它可写），而是：**它用「放弃 A1/A2 已验证路线 + 新增一个余量仅 2 的非 slab 引用计数」去换「模板零指针」**，而后者只是复审 A 的实现层问题。**代价与收益不成比例，且把一次已验证的真机成果重置于风险中。**

**我建议的 A3 最终状态**（取代 §7.6 的 REVISE 建议）：
```
【历史结论，已被 S12 推翻】A3 状态：BLOCKED（不是 REVISE）——该结论只对 D2/D4 成立；
S12（页内 value 原地改真实 cred 的 cap_effective，PLAN-A3-FAKECRED.md）已给出可行通道 ⇒ 现行状态：NOT BLOCKED。
阻塞点（按因果顺序）：
  R1【复审 A 的 B1，未解】D2 需要三条绝对指针进 fake cred；模板早于 slide（gl_build_obj_template 用 target_page），
     且 gl_write 注入必毁 P+8（本文件 §7.2/§7.3）⇒ D2 无实现通道。
  R2【D4 的替代代价，本轮否决】D4 可写但 = 推翻 A1/A2 路线 + init_cred.usage 余量仅 2（§7.9.3）⇒ 不作为 A3 的修法。
  R3【δ 私有对象】user_namespace 无法伪造（commoncap.c:92-116 的 ns->parent=NULL 解引用）⇒ 只剩 user_struct+group_info 可伪造，
     但 user_ns 仍须真指针 ⇒ 仍需要一条绝对指针注入通道 ⇒ 回到 R1。
⇒ 结论：A3 在当前约束下【没有】满足 C1/C2 的 cred 注入通道。
   可行的前进方向只有一条：**先建立“前置 slide 通道”**（在 gl_build_obj_template 之前得知 slide，
   使模板可直接写绝对指针），它是 D2/δ 的共同前置。这应作为**独立研究项**立项，不是 A3 的子任务。
保留并先行落地（与阻塞点无关）：本文件 §1（B-B1）、§2（B-B2）、§3（B-N1/N2/N5/N7/N8/N10）。
```

> **2026-12-30 补记**：上面的「唯一前进方向 = 前置 slide 通道」已被 **S12** 取代——S12 不需要 slide：
> `gl_write` 的 `value` 取自有页 `S+X` 即可满足 (C1)/(C2)，把真实 cred 的 `cap_effective` 原地写成 `S+X`。
> 详见 `PLAN-A3-FAKECRED.md` §2.2/§4/§14。

**为什么把“前置 slide 通道”抬为唯一前进方向**：它是唯一能让模板在构建期携带绝对指针的办法，且**不触碰任何已验证结构**（模板内容变化，写链不变）。而它需要的 slide 其实**已经在本进程里被捕获过**（`:2386`/`:4440`/`:4579`），问题是捕获发生在模板构建**之后**。⇒ 这提示一个具体的、可评估的方向：**把“捕获”与“写链”分成两个进程/两次 launch**（第一次只捕获 slide 并落盘，第二次带着 slide 构建模板并跑写链）——**这正是 lead 提的“双次运行”，但在 D2 下（而非 D4 下）它是有意义的**。我此前在 §7.6 否决“双次运行”是基于“不解决 D2 注入可行性”，**该理由在“前置 slide 通道”这个具体形态下不成立，予以更正**。
---

## 8. 审查边界

- 本备忘**未**修改 `PLAN-A3-FAKECRED.md`（复验：988 行 / 170,387 B / `85ee6e09…` 不变）。
- 本备忘**未**构建、未跑 QEMU、未对设备做任何写操作。
- §4.5 的 α 方案是**设计建议**，其 `_Static_assert` 清单与 QEMU 可验证性需在 Phase 1 落实；我未实现它。
- §4.6 对 ε 的判断基于 `gl_bytezero` 在设备构建中 fail-closed 的四个源码事实（`glstage.c:131,157-158`、`ghostlock.c:653`、`rebuild-device-perm.sh` 无 `-DGL_S2_INTEGRATION`）；若未来有人把该宏加进设备脚本，该判断需重做。
