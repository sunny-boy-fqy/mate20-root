REJECT

# REVIEW-A3-FINAL-B2 — 第 O 轮复审（安全与就绪性）

> **pin（收尾时实测）**：`wc -l -c` = **1322 行 / 约 201 KB**；
> `total=$(wc -l < PLAN-A3-FAKECRED.md); head -n $((total-3)) PLAN-A3-FAKECRED.md | sha256sum`
> = `10644371cd06daf0…`（整文件 `sha256sum` 前 16 位）。
>
> **⚠ pin 再次漂移**：lead 指派我审 **1368 行 / 208,323 B / `9b59d786…`**（我**已独立复现一致**）。
> 但**审查期间文件被继续修改**：1368 → **1322 行**，§5.4 的作废清单、§7.4 终态表、`p1_state` 处置均被重写。
> **本报告以 1322 行版本为准**；lead 列的 9 条我**在每个版本上都核对过**，凡修好而后来又变化的，我按最终版判定。
> **审查员**：reviewer B（安全与就绪性），2026-12-30。只读；未改任何既有文件；未跑 QEMU；**未发任何 adb 命令**。

## 0. 结论

**REJECT** —— 0 项实质阻断，但 **4 处「已作废的 D2 判据仍在生效」的残留**，其中 2 处会直接造成**正确运行被判失败**。

**lead 列的 9 条，我逐条核对：6 条闭合、1 条（就绪性）未闭合、1 条（cap_bset 取舍）我撤回原建议、1 条（B1）在 1368 版部分闭合但 1322 版已实质修好、只剩措辞残留。**

| lead 条目 | 判定 | 依据 |
|---|---|---|
| ① B1 `[a3-done]` | **闭合** | `[a3-done]` 8 处语义一致，`:530-534` 明写保留并说明只用于 runner 终止 |
| ② B2 第 11 行 `{kernel}` | **闭合** | `:776` 已改 `(S..S+63) ∩ domain-type-list`；`:717` G0.14 同步作负对照 |
| ③ N3 caps 位名 | **闭合** | `:37-40`、`:293-295`、`:1175-1181` 改为 `{0,1,2,7,8,9,10}`，明写 `KILL(5)`/`SETGID(6)` 不置位 |
| ④ N4 `X=0x787` | **闭合** | 11 处已改；位型与落点我独立验算通过（§2） |
| ⑤ B4 高位 caps | **闭合** | `:37-40`、`:293-295`、`:1180` 改为「随 S 随机、不作判据」 |
| ⑥ P9 理由 | **闭合** | `:832` 已改写为 S12 版（`hkip_compute_uid_root` 读 `cap_inheritable`/`cap_permitted`，未被写；`put_cred` 作用于真 slab） |
| ⑦ B7 `GL_A3_CAP_X_MIN` | **闭合** | `:459-460` 定义 `0x780`；G0.16 断言改 `GL_PERM_PRV_OFF >= 0x760` |
| ⑧ 保留 `cap_bset` 的取舍 | **可接受，我撤回原建议**（§3） | lead 理由成立；仅需补一处记账（N2） |
| ⑨ B8 就绪性 | **未闭合** | `:697` G0.1 仍要求 **产物** `domain-type-list.txt` **入库**，否则「Phase 0 不过」；全文 **0 命中** 「由 Phase 1 产生 / 门的输出」 |

**本轮真正的 REJECT 理由不是上面 9 条，而是我在核对过程中发现的 4 处 D2 残留**（详见 §1）：

| 编号 | 位置 | 问题 | 后果 |
|---|---|---|---|
| **R1** | `:770`（§7.4 第 3 行） | 仍要求 `p1_state=ok`；并写「终态 T2 下改为要求 `p1_state=unverified` + **三轮 `cache_stats` 增量已记录**」 | `:591` 已明写「**不引入** `p1_state` 字段、**不引入** T1/T2/T3」、`:585-588` 已删掉 `cache_stats` 与刷新协议 ⇒ **第 3 行要求一个已被删除的字段与一份已作废的日志** ⇒ **正确运行必判 T3** |
| **R2** | `:762`（§7.4 第 1 行） | 仍要求「**6 条 begin**」+ `PERM_W1B=PERM_W2=CRED_W1=CRED_W2=CRED_FIX=0`（D2 名字） | S12 是 **12 笔**；`PERM_W1B`/`CRED_W1`/`CRED_W2`/`CRED_FIX` **已不存在** ⇒ 断言**必失败** |
| **R3** | `:751-762`（§7.3 归因表） | walk 6 仍是 `PERM_W1B`、walk 8-10 仍是 `CRED_W1/W2/FIX`；`:762` 计数写「各 **11**」 | 与 `:635` 的 `EXPECT_WALKS=12` **直接矛盾**；且这张表是 **panic 后唯一取证依据** ⇒ 归因必错 |
| **R4** | `:697`（G0.1） | Phase 0 判据含**产物** `domain-type-list.txt` | 循环依赖 ⇒ **Phase 0 无法开始**（同 lead 第 ⑨ 条） |

---

## 1. 四处 D2 残留（本轮 REJECT 的实际理由）

### R1 — `:770` 第 3 行要求已删除的 `p1_state`

§5.4 在 1322 版已经**正确**地写明（`:585-596`）：
```
:591 > - **不引入** p1_state 字段、**不引入** T1/T2/T3 三态终态表；
:614    **不记 p1_state**（该字段已作废），只记 p1_rc 与 p1_errno；
```
但 §7.4 第 3 行（`:770`）**没同步**：
```
| 3 | cat /data/local/tmp/a3-probe.txt … | nonce 一致；终态 T1（达标）下：p1_rc=0 + p1_errno=0 + **p1_state=ok**；
    终态 T2（未验证）下改为要求 **p1_state=unverified** + **三轮 cache_stats 增量已记录** |
```
⇒ **同一份文件里，§5.4 说「不引入 `p1_state`」，§7.4 要求核对 `p1_state=ok`。** 且 T2 已被 `:785` 明确划掉（`~~T2 = 未验证~~ S12 已删除该终态`），`cache_stats` 也随刷新协议一起删除。
**修法**：把 `:770` 的「`+ p1_state=ok`」与「T2 分支」整段删掉，只留 `p1_rc=0` + `p1_errno=0`（与 `:784` 的 T1 判据一致）。

### R2/R3 — `:762` 与 `:751-762`：§7.3 表与 §7.4 第 1 行仍是 D2

```
:751 | 1–4 | probe / write1 / HKIP-PID0-VERIFY PASS / pid zero8 |
:752 | 5  | PERM_W1 begin target=<pdb+0x1c8> value=<S+0x800> |
:753 | 6  | PERM_W1B begin addr=<S+0x808>     <-- 已随 nodeA 作废
:754 | 7  | PERM_W2 begin … |
:755 | 8  | CRED_W1 begin target=<task+0x7a8> value=<S+0x8a0>  <-- fake cred，S12 不存在
:756 | 9  | CRED_W2 begin …                  <-- 同上
:757 | 10 | CRED_FIX begin addr=<S+0x8a8>    <-- 同上
:758 | 11 | CLEANUP(bootid-restore) |
:762 | 1  | 6 条 begin + 1 条结果行，PERM_W1=PERM_W1B=PERM_W2=CRED_W1=CRED_W2=CRED_FIX=0 |
      | —  | 计数…各 **11**；禁止项 0            <-- :635 已改 12
```
⇒ 与 §4.2 的 12 笔（`:359-370`：`PROBE/WRITE1/CRED_ORACLE/HKIP_PID/PERM_W1/PERM_W2/CRED_UID/CRED_SGID/CRED_EGID/CRED_BSET/CRED_EFF/CLEANUP`）**完全对不上**。
**修法**：整表按 §4.2 重排为 12 行（去掉 `PERM_W1B` 那行，后续前移；`CRED_W1/W2/FIX` → `CRED_UID/SGID/EGID/BSET/EFF`），`:762` 改为「12 条 begin + 1 条结果行」并用新名字，计数「各 11」→「各 12」。

### R4 — `:697` G0.1 仍把产物当 Phase 0 判据

```
| **G0.1** | … | 判据：… **提取程序与钉死的值必须入库**——
   work/diag/shizuku/g0.1/{extract.c 或 extract.py, pinned-values.txt, domain-type-list.txt} …
   **未入库则 Phase 0 不过** |
```
**`domain-type-list.txt` 是 G0.14 的产物**（计划 §12 自己标为「G0.14 的产物」），**只能由跑过 G0.1/G0.14 产生** ⇒ 把它列进 G0.1 的「入库才过」判据 ⇒ **循环依赖**。
**修法**：
```
G0.1 判据里的入库清单删掉 domain-type-list.txt，只留：
  extract.c/.py、inputs.txt（4 份 CIL 路径 + 逐份 sha256）、pinned-values.txt（冻结期望值）、README.md
并在 G0.1 判据补一句：「Phase 0 只要求输入齐备 + 现场复跑与 pinned-values.txt 逐字一致；
domain-type-list.txt 由 Phase 1-⓪ 检查」。
```
全文 **0 命中**「Phase 1 产生 / 门的输出 / 输入 vs 产物」类表述 ⇒ lead 第 ⑨ 条**未闭合**。

---
## 2. `X = 0x787` 的独立验算（对应 lead 第 ④ 条）

```
X = 0x787 = 0b0111_1000_0111
low12 置位 = {0,1,2,7,8,9,10}
  0 CHOWN / 1 DAC_OVERRIDE / 2 DAC_READ_SEARCH / 7 SETUID / 8 SETPCAP / 9 LINUX_IMMUTABLE / 10 NET_BIND_SERVICE
KILL(5)? False    SETGID(6)? False        <-- 与 :38-39 一致

附带写 (X&~3)+8  = 0x78F
附带读 (X&~3)+16 = 0x797
X 区 [0x787, 0x79F)：vs PRV [0x760,0x780) 不重叠；vs pair 区 [0x160,0x760) 不重叠；X+24=0x79F <= nodeB 0x800 ✓
```
⇒ **`X=0x787` 完全正确**，bit0 置位使 P2 的 `chown` 可满足（终审 N4 的目的达成），落点全部在自有页空闲区。**闭合。**

---

## 3. lead 第 ⑧ 条取舍：**可接受，我撤回 N3 的「删 cap_bset」建议**

lead 理由：B1 已用 pair 5 解决；删 `cap_bset` 会让子进程 exec 后 `pP' = cap_combine(0xc0, 0) = 0xc0` ⇒ caps 回落。

**我判断 lead 正确，原建议在此权衡失当**：
1. 我原建议的收益（省 1 对 pair）**已被 lead 用 pair 5 零代价拿到**（pair 5 是 `PERM_W1B` 随 `nodeA` 删除后释放的）。
2. 我原建议的代价（子进程 exec 后 caps 回落 `0xc0`）**是实质损失**：它消灭「A3 成果传给 server」这一唯一有实际价值的延伸，而 A3 的定位（`:62-63`）本就含「server 作为附带产物」。
3. 「升 `cap_bset` 的语义反向」**是记账问题，不是安全问题**：`cap_bset` 只影响 exec 时 `pP'`，不影响 `capable()`（`commoncap.c:95` 只读 `cap_effective`）；不会给 B 增加任何已有权限之外的权限；且一次性、到重启为止。

**唯一要求（N2，非阻断）**：`:299` 的子进程行写「exec 后由 `cap_bset` 重算」，技术上对，但**前提与副作用未写全**：
```
commoncap.c:781-785  pP' = cap_combine(old->cap_bset, old->cap_inheritable) 仅在 uid_eq(new->euid, root_uid) 时执行
                     ⇒ S12 后 B 与子进程 euid 均为 0 ⇒ 前提成立 ✓
commoncap.c:792      if (!cap_issubset(new->cap_permitted, old->cap_permitted)) bprm->per_clear |= PER_CLEAR_ON_SETID
                     ⇒ 本场景必然置上（bset 远大于 old），会清 personality flags —— 无害，但应记账
```
建议在 §3 或 A3-R19 补一句即可。

---

## 4. 其余非阻断

| 编号 | 位置 | 问题 |
|---|---|---|
| **N2** | `:299` | 上述 `cap_combine` 前提与 `PER_CLEAR_ON_SETID` 副作用未记账 |
| **N4** | `:452` vs `:1319-1320` | 同一断言两种写法：`GL_PERM_PRV_OFF >= 0x160 + GL_PAIR_COUNT*0x80`（12 对时恰为 `0x760`）与 `GL_PERM_PRV_OFF >= 0x760`。**等价，但建议统一成一处**，避免 Phase 1 写出两个版本 |
| **N5** | `:1315` 台账 | §13 台账行序仍是 K/L/M/N/O 堆在文末，且 **O 行自称「已修」但本轮 R1–R4 未闭合** ⇒ 台账与正文不同步（F6 类问题复发） |

---

## 5. 残余风险（未变，供记账）

| 项 | 状态 |
|---|---|
| `(shell,shell,capability)` 的 `dac_override`/`dac_read_search` 位 | **仍需 Phase 0 实测**；G0.18 已立为硬门（**这一条做得好**） |
| 高 32 位 caps 随 `S` 随机 | 已声明「不作判据」，`:829` 读回限定 bit1/bit2 ⇒ **可接受** |
| `cap_bset` 语义反向 | 记账（§3） |
| `ghostlock.c:4654-4656` pair 复用 ⇒ 跳过 boot_id 恢复写 | 仍在；建议 G0.8 加 `len(set(indices))==len(indices) and max(indices) < GL_PAIR_COUNT` 的机械化校验 |
| 收尾 panic（`pid==0`） | 预期，与 A2 同（`kernel/exit.c:784-785`） |
| P1 的「一次有界预热 + 重试一次」新处置（`:592-596`） | **这是本轮很好的改进**：既去掉了 8192-reclaims 的重型门，又保留了对付陈旧节点的轻量手段。我认可 |

---

## 6. 最终判定

**REJECT。**

**实质机制层已无阻断**——S12 的写链、caps 位型、`X` 落点、P9、HKIP、pair 预算我逐条复核均成立。

**REJECT 的理由是 4 处「已作废的 D2 判据仍在生效」，其中 R1/R2 会直接让正确运行判 T3：**
1. **R1** `:770` §7.4 第 3 行仍要求 `p1_state=ok` 与 T2 的 `cache_stats`，而 `:591`/`:614` 已明确「不引入 `p1_state`」「不记 `p1_state`」。
2. **R2** `:762` §7.4 第 1 行仍要求「6 条 begin」与 6 个 D2 名字，而 S12 是 12 笔且其中 4 个名字已不存在。
3. **R3** `:751-762` §7.3 归因表 walk 6/8/9/10 仍是 `PERM_W1B`/`CRED_W1`/`CRED_W2`/`CRED_FIX`，计数写「各 11」与 `:635` 的 12 矛盾——**这张表是 panic 后唯一取证依据**。
4. **R4** `:697` G0.1 把**产物** `domain-type-list.txt` 列为 Phase 0「入库才过」判据 ⇒ 循环依赖（= lead 第 ⑨ 条未闭合）。

**这 4 处都是「同一份文档里两处说法互斥」，不是机制问题**，改动量很小（全部是删/改 §7.3、§7.4 三张表的行，以及 G0.1 的一句话）。**修完即可 ACCEPT**（我预期下一轮无需再动机制层）。

**建议 lead 修完后做一次全文交叉 grep**，把 D2 残留一次清干净：
```
grep -n 'p1_state\|PERM_W1B\|CRED_W1\|CRED_W2\|CRED_FIX\|cache_stats\|各 \*\*11\*\*\|6 条 begin' PLAN-A3-FAKECRED.md
# 期望：只在 §13 台账、§14 历史留档、以及明确标注「已作废」的段落里出现
```

### 已确认闭合（9 条里的 6 条 + 1 条我的建议被正确拒绝）
1. ① `[a3-done]` 保留且 8 处语义一致（`:530-534`、`:553-555`）。
2. ② 第 11 行 `(S..S+63) ∩ domain-type-list` + `kernel`/`init` 负对照（`:776`、`:717`）。
3. ③ caps 位名 `{0,1,2,7,8,9,10}`，明写 `KILL(5)`/`SETGID(6)` 不置位（`:37-40`、`:293-295`、`:1175-1181`）。
4. ④ `X=0x787`：11 处已改，位型与落点独立验算通过（§2）。
5. ⑤ 高位 caps「随 S 随机、不作判据」（`:37-40`、`:293-295`）。
6. ⑥ P9 理由按 S12 重写（`:832`）——**本轮改得最干净的一处**。
7. ⑦ `GL_A3_CAP_X_MIN=0x780` 已定义，G0.16 断言改 `GL_PERM_PRV_OFF >= 0x760`。
8. ⑧ **我撤回「删 cap_bset」建议**，lead 取舍正确（§3）。
9. 附带确认：`:522-529` 对「SID ≠ type、B 的 sid 不是 1」的论证**正确**；`:592-596` 用「一次有界预热 + 重试一次」替代 8192-reclaims 重型门，**是比原设计更好的方案**。

### 审查边界
- **未**取得 `(shell,shell,capability)` 真实掩码（仓库仍无策略工件）⇒ 判别力问题维持「必须 G0.18 实测」。
- **未**跑 QEMU、未发 adb、未构建、未改任何既有文件；本文件是本次唯一写入。
- **计划在本轮审查期间又被修改**（1368 → 1322 行）。lead 列的 9 条我在两个版本上都核对过；**R1–R4 在 1322 版上复现**。若再改需重做。
