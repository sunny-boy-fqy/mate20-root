REJECT

# REVIEW-A3-FINAL-B3 — 第 P 轮确认（安全与就绪性）

> **pin（独立复现）**：`wc -l -c` = **1323 行 / 203,987 B**；
> `total=$(wc -l < PLAN-A3-FAKECRED.md); head -n $((total-3)) PLAN-A3-FAKECRED.md | sha256sum`
> = `af3165e8d488dbd2992409cf3f1152cbf3893d856915b2bdaf767774b5dd13dd` —— **与 lead 给的一致**。
> **范围**：只核对第 P 轮返修的闭合性 + 是否引入新矛盾，**不重审机制层**（S12 写链/caps 位型/`X` 落点/HKIP/P9 已在 B2 轮确认）。
> **审查员**：reviewer B（安全与就绪性），2026-12-30。只读；未改任何既有文件；未跑 QEMU；**未发任何 adb 命令**。
> 本轮 pin **在审查期间未被修改**（首尾两次校验一致）。

## 0. 结论

**REJECT** —— 返修清单 6 项里 **4 项闭合、2 项部分闭合**；**部分闭合的两项都留下「已删除的机制仍被当判据」的段**，其中 §7.4 第 3 行会让**正确运行判 T3**。

| lead 返修项 | 判定 | 依据 |
|---|---|---|
| ① pair 12 残留 4 处 → pair 5 | **闭合** | `:1140` 索引集合 `{10,0,6,1,7,8,3,4,11,2,5,9}`，我复算 `sorted=0..11`、`n=12`、`max=11`、`distinct=12` ⇒ `GL_PAIR_COUNT=12` 合法；`:329` 已注明「不再有 pair 12 占 `0x780`」 |
| ② `p1_state`/T1-T2-T3/刷新门/`GL_A3_SKIP_AVC_REFRESH` 整体删除 | **部分闭合** | §5.4 侧已彻底删（`:585-596`、`:614`）；**但 §7.3 表、§7.4 第 1 行、§7.4 第 3 行、§7.4 终态表、§5.5 checker 行仍是旧语义** ⇒ 见 §1 |
| ③ §4.2 顺序约束改为按名字 | **闭合** | `:411-413` 已是 `PROBE → CRED_ORACLE → 3 笔 zero8 → CRED_BSET/CRED_EFF` 的名字引用，并明写「不按行号——避免行号随表格增删而失效」 |
| ④ G0.4 单节点 / G0.9 S12 布局 | **闭合** | `:654` G0.4 断言 `K=786→0`、组数 2、+24B；`:659` G0.9 断言 pair `[0x160,0x760)`、PRV `[0x760,0x780)`、X 区 `[0x787,0x79F)`、**无 nodeA / 无 fake cred** |
| ⑤ 宏名统一 `GL_CHAIN_ROUTE_A_S12` | **闭合** | 7 处；`:630-631` 构建脚本已改；`GL_CHAIN_ROUTE_A_FAKECRED` **0 命中** |
| ⑥ Phase 0「输入 vs 产物」分离 | **部分闭合** | `:644-647` **新增了正确的分离段**（只要求输入；产物归 Phase 1-⓪）——**写得很好**；**但 `:651` G0.1 的行内判据仍把产物 `domain-type-list.txt` 列为「未入库则 Phase 0 不过」** ⇒ 见 §2 |

**token 抽查结果（lead 指定 10 个）**：

| token | 命中 | 判定 |
|---|---|---|
| `pair 12` | 3 | **全部合规**：`:329` 是「不再有 pair 12」的说明；`:1317`/`:1320` 是台账 |
| `p1_state` | 11 | **8 处合规**（`:530`/`:586`/`:591`/`:614` 是「作废」说明；`:1011`/`:1013`/`:1315`/`:1320` 是台账）；**3 处违规**：`:770`、`:785`、`:635` |
| `refresh_gate` | 4 | **合规**（`:586`/`:590` 作废说明；`:635` 是 checker 行——**但同行仍要求 `refresh_gate=skipped`，见 §1.3**；`:1015` 台账） |
| `T2 =` | 1 | `:785` 已划删除线但**同行正文仍按旧语义判**，见 §1.2 |
| `GL_A3_SKIP_AVC_REFRESH` | 7 | **6 处合规**（作废说明 + `:630-631` 的「**不加**该宏」）；`:635` 违规（checker 行仍要求 `refresh_gate=skipped`） |
| `GL_CHAIN_ROUTE_A_FAKECRED` | **0** | **闭合** |
| `nodeA` | 30 | **全部合规**：每条都在「D2 已作废」的历史说明、§14 留档、或 §2.5/§4.3 的作废对照里（我逐条看过，**无一处仍当作现行实现要求**） |
| `{kernel}` | 2 | **合规**（`:1008`、`:1317` 均为台账/审查记录） |
| `0x786` | 1 | **合规**（`:1319` 台账 O 行） |
| `EXPECT_WALKS` | 5 | **合规**（`:189` 是旧 checker 现状描述；`:635` 改为 12；其余台账） |

---

## 1. 阻断：§7.3 / §7.4 未随 §5.4 一起删干净（lead 第 ② 项的部分闭合）

### 1.1 §7.4 第 3 行（`:770`）——**会让正确运行判 T3**

`:770` 原文（**逐字**）：
```
| 3 | cat /data/local/tmp/a3-probe.txt … | nonce 一致；终态 T1（达标）下：p1_rc=0 + p1_errno=0 + **p1_state=ok**；
    **终态 T2（未验证）下改为要求 p1_state=unverified + 三轮 cache_stats 增量已记录**（见本节末「终态定义」，复审 A-nit3）；
    P2 p2_rc=0 且回滚 p2_rollback_rc=0 …。**P1 的成败依赖 §5.4 的缓存刷新循环**（sid=1 的 (1,1,5) 是内核热 key，
    窗口前的 flags=0 缓存节点会让 P1 被 -EACCES 拒；dac_override 不在 kernel 策略允许位里 ⇒ …） |
```
**三处与已删除的机制直接冲突**：

| `:770` 的要求 | 与之冲突的正文 | 冲突性质 |
|---|---|---|
| 核对 **`p1_state=ok`** | `:591` 「**不引入** `p1_state` 字段」；`:614` 「**不记 `p1_state`**（该字段已作废）」 | 要求一个**被明令不引入**的字段 ⇒ 实施者无法产出该行 ⇒ **第 3 行必判不符** |
| 终态 **T2** 分支（`p1_state=unverified` + 三轮 `cache_stats`） | `:785` 「~~T2 = 未验证~~ **S12 已删除该终态**」；`:585-590` 刷新协议整体作废 | 要求一个**已被划掉的终态**与**已作废的 `cache_stats`** |
| 「P1 的成败依赖 §5.4 的**缓存刷新循环**」+「`sid=1` 的 `(1,1,5)` 是内核热 key」 | `:522-529` 已论证 **SID ≠ type、B 的 sid 从来不是 1、热 key 根本不存在**；§5.4 改为「一次只读预热 + 重试一次」 | **直接推翻同一文档已更正的结论**，且「`dac_override` 不在 **kernel** 策略允许位里」是 **D2 的 kernel 域**前提，S12 下 B 在 **shell 域** |

⇒ **后果**：Phase 1 按 `:770` 实现会去记 `p1_state`（违反 `:614`），或按 `:614` 实现则 `:770` 的核对项不存在 ⇒ 无论哪种，**§7.4 第 3 行都无法判为「符合期望」** ⇒ 正确运行落 T3(FAIL) ⇒ 烧掉唯一授权运行。

**修法**（替换 `:770` 的期望列）：
```
nonce 一致；p1_rc=0 且 p1_errno=0（S12 无刷新门、无 p1_state、无 T2 终态）；
P1 前已做一轮只读预热（约 64 条系统路径 stat()，不写 selinuxfs、不读 cache_stats）；
若首轮被 -EACCES 拒则自动重试一次，记录 p1_attempt 与两轮的 p1_rc/p1_errno；
P2 p2_rc=0 且回滚 p2_rollback_rc=0。
（删掉「P1 依赖 §5.4 缓存刷新循环」「sid=1 热 key」「dac_override 不在 kernel 允许位」整段——那是 D2 前提。）
```

### 1.2 §7.4 终态表（`:784-786`）—— T2 行「划掉了但仍在判」

```
:784 | T1 = 达标（PASS） | P1 p1_rc=0 且 p1_errno=0（S12 无刷新门、无跳过宏） | 第 1–11 行全部按上表期望判 |
:785 | ~~T2 = 未验证~~ | S12 已删除该终态（它是为「热 key 导致的非确定性」引入的；S12 下 P1 是确定性的） | — | walk 计数是窗口/cred 的独立证据）；**第 2 行照判**…**第 3 行改为判「p1_state=unverified + 三轮 cache_stats 增量已记录」**，不再要求 p1_rc=0/p1_errno=0… |
:786 | T3 = 未达标（FAIL） | 任一行读回与期望不符… | 按 §8 归因；不重跑 |
```
`:785` 的**行首已划删除线**（正确），但**「各行判据」列里仍保留完整的旧 T2 判据文本**，包括「第 3 行改为判 `p1_state=unverified` + 三轮 `cache_stats`」。⇒ 表格结构上仍定义了一个「未验证终态」，与划删除线的意图矛盾。
**修法**：`:785` 的第三列整段删除，只留「—（该终态已删除）」。

### 1.3 §5.5 checker 行（`:635`）—— 仍要求两份已作废的串口行

`:635` 的「**新增**串口标记行断言」里仍列：
```
[a3-probe] refresh_gate=skipped reason=qemu-variant（QEMU 变体必需，见 §5.4）
[a3-probe] p1_state=ok
```
而 `:590` 明写「**不引入** `GL_A3_SKIP_AVC_REFRESH` 宏、**不引入** `refresh_gate` 串口行」，`:591` 「**不引入** `p1_state` 字段」。
⇒ **checker 会要求两条永不出现的正则** ⇒ Phase 2 按构造 FAIL（与 H1 / A-B2 同类）。
**修法**：`:635` 删掉 `refresh_gate=skipped` 与 `p1_state=ok` 两条必需正则；`[a3-done] spawn=`、`p1_rc`、`p1_errno`、`p2_rc`、`p2_rollback_rc`、`nonce`、`threads=1` 保留。

### 1.4 §7.3 归因表（`:751-762`）—— 6 行仍是 D2，且计数与 `EXPECT_WALKS` 矛盾

```
:752 | 5  | PERM_W1 begin target=<pdb+0x1c8> value=<S+0x800> |
:753 | 6  | PERM_W1B begin addr=<S+0x808>           <-- PERM_W1B 已随 nodeA 作废
:754 | 7  | PERM_W2 begin … |
:755 | 8  | CRED_W1 begin target=<task+0x7a8> value=<S+0x8a0>  <-- fake cred，S12 不存在
:756 | 9  | CRED_W2 begin …                         <-- 同上
:757 | 10 | CRED_FIX begin addr=<S+0x8a8>           <-- 同上
:758 | 11 | CLEANUP(bootid-restore) | 崩在清理写（11 次写全完成）
:760 | —  | 计数…各 **11**；禁止项 0                   <-- :635 已改 12
```
⇒ 与 §4.2 的 12 笔（`PROBE/WRITE1/CRED_ORACLE/HKIP_PID/PERM_W1/PERM_W2/CRED_UID/CRED_SGID/CRED_EGID/CRED_BSET/CRED_EFF/CLEANUP`）**对不上**；`:760` 的「各 11」与 `:635` 的 `EXPECT_WALKS=12` **直接矛盾**。
**这张表是 panic 后不再发 adb 时唯一的取证依据**（`:762` 自己这么写）⇒ 崩在 walk 8 会被误归因为「`CRED_W1`」而实际是 `CRED_UID`。

### 1.5 §7.4 第 1 行（`:762`）—— 「6 条 begin」+ 6 个 D2 名字

```
:762 | 1 | host grep -a route-a-a3 | 6 条 begin + 1 条结果行，
     PERM_W1=PERM_W1B=PERM_W2=CRED_W1=CRED_W2=CRED_FIX=0，无 WARN highbit |
```
S12 是 **12 笔**，其中 `PERM_W1B`/`CRED_W1`/`CRED_W2`/`CRED_FIX` **已不存在** ⇒ 「6 条 begin」与 6 个名字的断言**必失败**。

---
## 2. 部分闭合：`:651` G0.1 行内判据仍把产物当 Phase 0 门槛

lead 第 ⑥ 项**新增了一段完全正确**的分离说明：
```
:644 > Phase 0 只要求**可复现的输入**存在——g0.1/{extract.*, inputs.txt（4 份 CIL 的 sha256）, pinned-values.txt, README}；
:645 > **不要求** domain-type-list.txt、readback-sublist.txt 等**产物**存在（它们是 Phase 0 通过后才生成的，
:646 > 属于 **Phase 1-⓪**）。同理 a3-access-helper / a3-errno 与派生 RUNBOOK 是 **Phase 1** 的产物 …
```
**但 `:651` 的 G0.1 行内判据没跟着改**：
```
:651 … **提取程序与钉死的值必须入库**——work/diag/shizuku/g0.1/{extract.c 或 extract.py, pinned-values.txt, domain-type-list.txt} …
     **未入库则 Phase 0 不过**。
```
⇒ **同一小节里，`:645` 说「不要求 `domain-type-list.txt` 存在」，`:651` 说「没有它就 Phase 0 不过」。** 该文件出现在 G0.1 **自己的**入库清单里，而计划 `:911`（§12）明写它是「**G0.14 的产物**」⇒ 循环依赖仍在。

**修法**：`:651` 末段的 `{extract.c 或 extract.py, pinned-values.txt, domain-type-list.txt}` **删掉 `domain-type-list.txt`**，与 `:644` 的清单完全一致。

---

## 3. lead 额外要求确认的三点

### 3.1 「未采纳删掉 `cap_bset` 那笔」—— **可接受，我确认并撤回原建议**

lead 理由：B1 已用 pair 5 解决；删它会让子进程 exec 后 `pP' = cap_combine(0xc0, 0) = 0xc0` ⇒ caps 回落。

**我判断 lead 正确**：
1. 我原建议的**收益（省 1 对 pair）已被 lead 用 pair 5 零代价拿到**（pair 5 是 `PERM_W1B` 随 `nodeA` 删除后释放的），所以「删 bset」不再有额外收益。
2. 我原建议的**代价是实质损失**：子进程 exec 后 caps 回落 `0xc0` ⇒ 消灭「A3 成果传给 server」这一唯一有实际价值的延伸，而 A3 定位本就含「server 作为附带产物」。
3. **「升 bset 的语义反向」是记账问题，不是安全问题**：`cap_bset` 只影响 exec 时 `pP'`（`commoncap.c:781-785`），**不影响 `capable()`**（`:95` 只读 `cap_effective`）；不会给 B 任何已有权限之外的能力；且一次性、到重启为止。

**唯一补充要求（非阻断）**：`:299` 的子进程行写「exec 后由 `cap_bset` 重算」，技术上对，但**前提**未写：`cap_combine` 只在 `uid_eq(new->euid, root_uid)` 时执行（`commoncap.c:781`）——S12 后 B 与子进程 euid 均为 0 ⇒ 成立；另 `:792` 的 `cap_issubset` 不成立会置 `PER_CLEAR_ON_SETID`（清 personality flags，**无害但应记账**）。建议补一句。

### 3.2 P9 理由已按 S12 重写 —— **确认闭合，且写得准确**

`:832` 现为：「避免 B 在 bset/eff 两笔之间 exec ⇒ 子进程先拿到 bset 高位」，并明确 `put_cred` 作用于**真实 slab cred**、`hkip_compute_uid_root` 读的是 `cap_inheritable`/`cap_permitted`（两者未被动）。
这与我的分析**完全一致**：中间态不会 panic / 内存破坏，唯一实质后果就是「B 若在中间态 exec，子进程先于 B 拿到 bset 高位」。**闭合。**

### 3.3 `X = 0x787` —— **确认闭合，独立验算通过**

```
X = 0x787 = 0b0111_1000_0111 => 低 12 位置位 {0,1,2,7,8,9,10}
  0 CHOWN / 1 DAC_OVERRIDE / 2 DAC_READ_SEARCH / 7 SETUID / 8 SETPCAP / 9 LINUX_IMMUTABLE / 10 NET_BIND_SERVICE
  KILL(5)? False   SETGID(6)? False        <-- 与 :38-39 的声明一致
附带写 (X&~3)+8 = 0x78F；附带读 (X&~3)+16 = 0x797；X 区 [0x787,0x79F)
  vs pair 区 [0x160,0x760) 不重叠；vs PRV [0x760,0x780) 不重叠；X+24=0x79F <= nodeB 0x800 OK
```
⇒ **bit0 置位使 P2 的 `chown` 可满足**（终审 N4 的目的达成），落点全部在自有页空闲区，与 `:659` G0.9 断言、`:329` 区间表自洽。

---

## 4. 返修引入的新矛盾检查

我**未发现**新增的机制矛盾。已核过且**正确**的几处：

| 检查点 | 结果 |
|---|---|
| pair 索引集合 vs `GL_PAIR_COUNT` | `{10,0,6,1,7,8,3,4,11,2,5,9}` = `0..11`、`max=11` ⇒ `COUNT=12` **合法** |
| `:329` X 区间 vs pair 区 | `[0x780,0x7E8]` 与 `[0x160,0x760)`、PRV `[0x760,0x780)`、`nodeB 0x800` **均不重叠** |
| `:654` G0.4 单节点 | `K=786→0`、组数 2、+24B、无负移位 —— 与 `nodeB` 单节点一致（旧 +36B/3 组已随 `nodeA` 删除） |
| `:659` G0.9 布局 | pair `[0x160,0x760)` / PRV `[0x760,0x780)` / X `[0x787,0x79F)` / `nodeB [0x800,0x840)` / value `[0x880,0x898)` ⇒ **互不重叠** |
| `:630-631` 构建脚本 | 删除 `GL_CHAIN_ROUTE_A_PERMISSIVE`、改 `GL_CHAIN_ROUTE_A_S12=1`、`-DGL_A3_CAP_X=0x787`；**均不加** `GL_A3_SKIP_AVC_REFRESH` ⇒ 正确 |
| `:468` 旧宏双保险 | `#if defined(GL_CHAIN_ROUTE_A_PERMISSIVE) && !defined(GL_CHAIN_ROUTE_A_S12)` ⇒ 正确 |
| `GL_CHAIN_ROUTE_A_FAKECRED` | **0 命中** ⇒ 已清干净 |
| `nodeA` 30 处 | **全部**在「D2 已作废」说明、§14 留档、或作废对照中，**无一处仍作现行要求** |

---

## 5. 最终判定

**REJECT。**

**机制层无阻断**（S12 写链、`X=0x787`、pair 预算、P9、G0.4/G0.9、宏名、构建脚本我均确认正确）。

**REJECT 的理由是 6 处「已删除的判据仍在生效」，全部可用删行解决：**

| # | 位置 | 问题 | 后果 |
|---|---|---|---|
| **P1** | `:770` §7.4 第 3 行 | 仍要 `p1_state=ok`、T2 分支、`cache_stats`；并称「P1 依赖 §5.4 缓存刷新循环 / `sid=1` 热 key / `dac_override` 不在 **kernel** 允许位」 | **正确运行判 T3** |
| **P2** | `:785` §7.4 终态表 | T2 行首已划删除线，**但判据列仍留完整旧 T2 文本** | 表格仍定义一个「未验证」终态 |
| **P3** | `:635` §5.5 checker | 仍要求 `refresh_gate=skipped` 与 `p1_state=ok` 两条必需正则 | 两条**永不出现** ⇒ **Phase 2 按构造 FAIL** |
| **P4** | `:751-762` §7.3 归因表 | walk 6/8/9/10 仍是 `PERM_W1B`/`CRED_W1`/`CRED_W2`/`CRED_FIX`；`:760` 计数「各 11」与 `:635` 的 12 矛盾 | **panic 后唯一取证依据错** |
| **P5** | `:762` §7.4 第 1 行 | 仍要「6 条 begin」+ 6 个 D2 名字 | 断言**必失败** |
| **P6** | `:651` G0.1 | 行内判据仍含产物 `domain-type-list.txt`「未入库则 Phase 0 不过」 | 与 `:645` 冲突、**循环依赖** |

**建议 lead 修完后跑一次交叉 grep**：
```
grep -n 'p1_state\|refresh_gate\|PERM_W1B\|CRED_W1\|CRED_W2\|CRED_FIX\|cache_stats\|各 \*\*11\*\*\|6 条 begin\|domain-type-list' PLAN-A3-FAKECRED.md
# 期望：只出现在 §13 台账、§14 历史留档、或明确标注「已作废」的段里；
#      §7.3/§7.4/§5.5/G0.1 四处的现行判据里应当 0 命中（[a3-done] 除外）。
```

### 已确认闭合
1. ① pair 索引 `0..11`、`max=11`、`COUNT=12` 合法（`:1140`）。
2. ③ §4.2 顺序约束按名字引用（`:411-413`）。
3. ④ G0.4 单节点（`K→0`、组数 2、+24B）与 G0.9 S12 布局（`:654`、`:659`）。
4. ⑤ 宏名统一 `GL_CHAIN_ROUTE_A_S12`（7 处），`FAKECRED` 0 命中。
5. **额外确认 A**：不删 `cap_bset` 的取舍**可接受**，我撤回原建议（§3.1）。
6. **额外确认 B**：P9 理由已按 S12 重写，**准确闭合**（§3.2）。
7. **额外确认 C**：`X=0x787` 位型与落点独立验算**通过**（§3.3）。
8. `:644-647` 的「输入 vs 产物」分离段**写得正确**——只是 `:651` 没跟上。

### 审查边界
- 本轮**不重审机制层**（S12 写链 / caps 位型 / HKIP / P9 / `X` 落点已在 B2 轮逐条确认）。
- **未**取得 `(shell,shell,capability)` 真实掩码（仓库仍无策略工件）⇒ P1 判别力仍依赖 G0.18 实测。
- **未**跑 QEMU、未发 adb、未构建、未改任何既有文件；本文件是本次唯一写入。
- 本轮 pin **首尾两次校验一致**（1323 行 / `af3165e8…`）。
