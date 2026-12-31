REJECT

# REVIEW-A3-FINAL-B — A3 终审（安全与就绪性）

> **审查对象 pin（收尾时实测）**：`wc -l -c` = **1343 行 / 199,245 B**；
> `total=$(wc -l < PLAN-A3-FAKECRED.md); head -n $((total-3)) PLAN-A3-FAKECRED.md | sha256sum`
> = `be89ffb3cddb761e1eeb10d27d3641197862957c912b90211b805f2d6eb1150f`。
>
> **⚠ pin 漂移（四次，全程实时）**：lead 指派 **1297 行 / 195,070 B / `33df9c98…`**；审读期间文件被连续修改：
> 1297 → 1319（`544b3da7…`）→ 1335（`127a7528…`）→ **1343（`be89ffb3…`）**。
> **我在每一个版本上都重新核对过全部冻结发现**，下文行号统一指向 **1343 行版本**。
> 期间我**撤回**了两条只在中间版本成立的发现：
> ① pair 索引 12 越界（`GL_PAIR_COUNT=12` 但用索引 12 ⇒ `s1_pair` fail-closed ⇒ `cap_effective` 不落 + `g_pair_reuse` 跳过 boot_id 恢复写）—— 现 `:1172` 分配为 `{10,0,6,1,7,8,3,4,11,2,5,9}`、`max=11`，**已修**；
> ② §7.4 第 2 行仍要求 `CapPrm/CapEff/CapBnd=0000007fffffffff` 与 `:kernel:` —— **已修**（现为 `CapEff` bit1/bit2 置位 + 保留 `:shell:`）。
> **若计划再改，本报告需重做。**
> **审查员**：reviewer B（安全与就绪性），2026-12-30。只读；未改任何既有文件；未跑 QEMU；**未发任何 adb 命令**。源码根 `build/Code_Opensource/kernel/`。

## 0. 结论

**REJECT** —— 2 项阻断 + 5 项非阻断。

| 编号 | 级别 | 一句话 | 位置（1343 行版本） |
|---|---|---|---|
| **B1** | **阻断** | **§5.4 同一节内「已作废」与「仍生效」并存到无法实现**：`:519` 宣布「`p1_state` / T1/T2/T3 / 刷新门 / QEMU 跳过宏 / **`[a3-done]`** **全部随之作废**」，而 `:538-542` **仍要求** `[a3-done]` 并明写「**没有这一行** ⇒ 2400 s 超时 ⇒ 完全成功的运行也判 Phase 2 FAIL」；`:580` 仍保留 `p1_state` 取值规则。**同一节内两套互斥规定** | `:519` vs `:538-542`、`:580` |
| **B2** | **阻断** | **§7.4 第 11 行的期望集合仍含 `{kernel}`**（`nodeA` 已随 D2 删除 ⇒ `kernel` 不再进窗口）⇒ 集合等式**不可满足**，而它是「窗口无多余域」的**唯一主判据**。另 `:791` 的 §7.3 归因表仍列 `CRED_W1 … value=<S+0x8a0>`（S12 中不存在该笔） | `:815`、`:791` |
| N1 | 非阻断 | **caps 位名映射错**：`:37`、`:289`、`:1235` 把 bit `{7,8,9,10}` 叫作 `CAP_SETUID/SETGID/KILL/SETPCAP`。实际 `SETGID=6`、`KILL=5` **都不置位**；真正置位的 `CAP_LINUX_IMMUTABLE(9)`、`CAP_NET_BIND_SERVICE(10)` 从未提及 ⇒ `:289` 六项里两项是假的 | `:37`、`:289`、`:1235` |
| N2 | 非阻断 | **「部分 caps」低估 + 非确定性**：`:290` 断言 `CAP_SYS_ADMIN/SYS_PTRACE/…高位`「**仍拒**」。实际 `cap[1]=high32(S+X)` **完全由当次开机的 `S` 决定**，典型含 `SYS_MODULE(16)/SYS_RAWIO(17)/SYS_CHROOT(18)/SYS_PTRACE(19)/SYS_TIME(25)` ⇒ 该断言不成立，且 caps 集合**每次 boot 不同** | `:290`、`:288` |
| N3 | 非阻断 | **`cap_bset` 写入是净负收益**：`capable()` 只读 `cap_effective`（`commoncap.c:95`）⇒ 对「B 自己能做什么」零贡献；其语义本意是**上限**（exec 时 `pP'=cap_combine(bset,inh)`，`:783-784`），**升高**它是语义反向。删除该笔可省 1 对 pair 并消除 §4.2 的中间态 | `:359`、`:42`、`:196` |
| N4 | 非阻断 | **P2 次判据需 `CAP_CHOWN(bit0)`，而 `X=0x786` 的 bit0=0** ⇒ 若 `p2_rc=0` 仍是 T1 组成，则 **T1 永不可达**。`:322` 的 `GL_A3_CAP_X` 默认值需重算（建议 `0x787`） | `:322`、`:653-656`、`:804` |
| N5 | 非阻断 | **就绪性缺口未修**：`g0.1/`、`a3-access-helper`/`a3-errno` 源码、A3 precheck、派生 RUNBOOK **本轮实测全部不存在**；`:677-694`（G0.1）仍把「入库」写成 Phase 0 判据 ⇒ **Phase 0 按当前仓库状态无法开始** | `:677-694` |

---
## 1. 阻断 B1：§5.4 自相矛盾（同一节两套互斥规定）

```
:517> 原因：这两块都是为「sid=1 是内核热 SID、capability AVC key (1,1,5) 可能被陈旧节点拒」而设计的；
:518> **S12 保持 shell 域**（sid = S，与 A1/A2 真机已验证的情形完全相同）⇒ 不存在那个热 key 问题。
:519> **全部随之作废**；判据回到「P1/P2 的 rc/errno + proof 文件 + 串口行」这一 A1/A2 同款形态。
```
但同节下文：
```
:538 - **第三条串口标记 [a3-done]（复审 B-R1）**：…B 必须 write(1, "[a3-done] spawn=<rc>\n")
:542   checker 把它列为必需正则 ^\[a3-done\] spawn=。**没有这一行**…2400 s 超时 ⇒ 完全成功的运行也判 Phase 2 FAIL
:580 > ⑤p1_state 的取值规则：p1_state = (P1 已尝试 && p1_rc == 0) ? "ok" : "unverified"
```
`grep -c 'a3-done'` = **8** ⇒ 该标记在全文中既被「作废」又被 8 处引用。

**为什么阻断**：Phase 1 编码者必须二选一，**任选其一都与另一段矛盾**。选「作废」⇒ 删 `[a3-done]` ⇒ **直接复现 `:542` 自己写过的致命失败模式**。这不是笔误：`:514-519` 是一整块新插入的「简化」说明，但**删除没做全**——`:538-580` 整段仍在原位。

**修法（部分保留，不能整体作废）**：
```
保留：① [a3-done]（runner 终止条件，与 AVC 无关，:542 的论证仍正确）
      ② T1/T2/T3 终态表（S12 下仍需区分「cap_effective 没落」「P1 被拒」「全成功」）
      ③ p1_state（取值规则复用 :580）
删除：④ reclaims≥8192 / 64 轮转 / cache_stats 逐 CPU 求和 / 预热门
      ⑤ GL_A3_SKIP_AVC_REFRESH 与 #if defined(...)&&defined(GL_DEVICE_BUILD) #error
      ⑥ a3_probe_done 感知的 240 s 改造（保留 10 s；:524 的「常数级」论证成立）
并删除或改写 :519 的「全部随之作废」整句。
```

**另须改正 `:518` 的理由（概念错误）**：
```
原：S12 保持 shell 域（sid = S，…）⇒ 不存在那个热 key 问题。
错在：sid 是 SID（sidtab 索引），S=1162 是 type 值。计划自己在 :160 写过「SID ≠ type」——本节又混为一谈。
正确：hooks.c:210 的 tsec->sid = SECINITSID_KERNEL 只作用于 init_cred（cred_init_security 只在启动时调一次）；
      B 的 tsec 来自 prepare_creds→security_prepare_creds→kmemdup(old_tsec,24)（hooks.c:3853-3867）逐代拷贝；
      B 是 gl(uid2000, u:r:shell:s0) 的 fork 子进程（ghostlock.c:3986）⇒ B 的 tsec->sid 是 shell 用户态的 SID。
      ⇒ 只要 B 的 sid != 1，cred_has_capability() 的 avc key (sid,sid,5)（hooks.c:1761）就不是内核热 key
        —— 与「保持 shell 域」无逻辑关系，而是「B 的 sid 不是 1」。（D2 下 sid 才会变 1，那才是热 key。）
```

**一处计划没写的残余风险**：`sid != 1` 只保证**不是热 key**，不保证**未在窗口前被缓存**。B 在更早阶段（spray/groom）可能已触发 `capable()` 并留下 `flags=0` 的 `(B_sid,B_sid,5)` 节点。**建议**：保留轻量手段——P1 失败时重试一次并记 `p1_attempt=2`（成本近零，比整段删更稳）。

---

## 2. 阻断 B2：§7.4 第 11 行期望集合仍含 `{kernel}`

`nodeA`（覆盖 `kernel`=786）已随 D2 删除（`:107`、`:313`、`:1272-1278` 明写「**`kernel` 不再进 `permissive_map`**」）。
但第 11 行（`:815`）的期望集合仍写 `{kernel} ∪ (S..S+63 内的 domain 类型)` ⇒ **集合等式不可满足**（实测集合里不会有 `kernel`）。

**为什么阻断**：第 11 行是「窗口无多余域 / `PERM_W1B` 是否落地」的**唯一主判据**（`:815` 自己声明「不依赖 logcat、不怕丢行、不怕 `dontaudit`」）。它不可满足 ⇒ 正确运行也判 T3。

**修法**：
```
期望集合 = (S .. S+63) ∩ domain-type-list      <-- 去掉 {kernel}
追加负对照：u:r:init:s0 的 flags&1 必须 == 0（证明窗口未越界到 753 附近）
若实测仍出现 kernel 为 permissive ⇒ 说明模板/写序列有错 ⇒ 判 T3（此时它是真信号，不是噪声）
```

**同批需修的第二处**：`:791` 的 §7.3 归因表仍列 `CRED_W1 … target=<task+0x7a8> value=<S+0x8a0>` —— S12 中没有 `CRED_W1`/fake cred。整表（`:786-793`）应按 S12 的 12 笔重排。

---

## 3. 回答第 1 问：S12 是否比 D2 更安全？中间态后果

| 维度 | D2（fake cred） | S12（原地改真实 cred） | 更安全 |
|---|---|---|---|
| 写目标对象 | 自有页上的伪造 cred（非 slab） | **B 的真实 slab cred** | **S12** |
| `usage` 归零 ⇒ `kmem_cache_free(cred_jar, 非 slab)` | 存在（靠 `usage=0x40000000` 撑） | **不存在** | **S12** |
| `get_group_info`/`get_uid` 解引用 | 需三个绝对内核指针（**已判定不可行**） | 天然有效 | **S12** |
| slide 依赖 | **有** | **无**（`value=S+X` 全在自有页） | **S12** |
| 附带写落点 | cred 内相邻字段（需 `zero8` 修复） | **自有页** `S+X+8` | **S12** |
| SELinux 源 type | kernel（整机降级面大） | **shell（与 A2 相同）** | **S12** |
| `ebitmap_write` 越界 | +36 B（3 组） | **+12 B（1 组）** | **S12** |
| 窗口集合 | `{K} ∪ (S..S+63)`（65 type，含 kernel） | **`{S..S+63}`（64 type）** | **S12** |
| 触碰已验证结构 | 不碰 | **碰**：新写 `cred+56/+64`；**PRV 迁 `0x760`** | **D2**（但不可行） |

⇒ **S12 在「内存安全 / 对象合法性 / 生命周期 / 降级面」上明确优于 D2；仅「不触碰已验证结构」劣于 D2（PRV 迁移）。** D2 已不可行 ⇒ 不是选择题。**「S12 比 D2 更安全」成立。**

### 3.2 两笔 caps 写的中间态

中间态：`CRED_BSET` 完成后、`CRED_EFF` 前，cred 处于「bset 已改、eff 仍是 0」。（若采纳 N3 只写 `cap_effective`，**该中间态不存在**。）

| 路径 | 读 `cap_bset`？ | 后果 |
|---|---|---|
| B 的 park 轮询（`ghostlock.c:4070-4131`） | 不读 | **无影响** |
| `capable()`（`commoncap.c:95`） | 只读 `cap_effective` | **无影响** |
| `cap_bprm_set_creds()`（exec，`:783-784`） | **读 `old->cap_bset`** | B 若在中间态 exec ⇒ 子进程 `pP'` 用**新** bset、`pE'=pP'`（`:787,835` 因 euid==0）⇒ **子进程先于 B 拿到 bset 高位** |
| `hkip_check_xid_root()`（`critdata.c:53-54`） | 读 **`cap_inheritable`** 与 **`cap_permitted`** | **两者都不被 S12 写**（`cap_permitted` 在 `+48`，S12 写 `+56`/`+64`）⇒ HKIP 仍只看 `pid==0` ⇒ **不新增 HKIP 风险** |

⇒ **中间态不会 panic、不会内存破坏**；唯一实质后果是「B 若在中间态 exec，子进程先于 B 拿到 bset 高位」。窗口 ≈ 两次 walk 间隔（秒级），P9 已禁 exec ⇒ **可接受**。
**但 P9 的理由须按 S12 重写**：`:848` 的理由是「避免 `hkip_update_xid_root` + 对 **S 页 fake cred** 做 2 次 `put_cred`」——S12 下 `put_cred` 作用于真实 slab cred，**无害**。应改为「避免中间态 exec 把 bset 泄漏给子进程 + 避免 `hkip_update_xid_root` 提前重算 HKIP 位」。

---

## 4. 回答第 2 问：部分 caps 的假 PASS 面

**低估（N2）**：`:290` 断言高位 cap「仍拒」。实测：`S=0xffffff8a8f8000, X=0x786 ⇒ CapEff=0x00ffffff8a8f8786`，bit1 段含 `SYS_MODULE(16)/SYS_RAWIO(17)/SYS_CHROOT(18)/SYS_PTRACE(19)/SYS_TIME(25)` 等 9 项。`cap[1]=high32(S+X)` **完全由当次开机 S 决定** ⇒ 集合**非确定性**，`:290` 不成立。

**高估（N1）**：`:289`/`:1235` 把 `{7,8,9,10}` 叫 `SETUID/SETGID/SETPCAP/KILL`。实际 `7=SETUID,8=SETPCAP,9=LINUX_IMMUTABLE,10=NET_BIND_SERVICE`；`SETGID=6`、`KILL=5` **都不置位**。⇒ `:289` 六项里两项假。

**假 PASS 面**：
| 面 | 机制 | 已防？ |
|---|---|---|
| **P2 不可满足**（N4） | `chown` 需 `bit0`；`X=0x786` 的 bit0=0 | **未防** |
| **`CapEff` 未落但 `CapBnd` 有值** | 若 `CRED_BSET` 落、`CRED_EFF` 未落 | **部分防**（`:803` 已改为查 `CapEff` bit1/bit2，**这一处已修好**） |
| **`dac_override` 判别力** | 见 §5 | **未防** |
| **caps 随 boot 变化但文字写死 cap 名** | `:1291` 只要求 bit1/bit2（**对的**），但 `:289`/`:290` 文字写死 | **部分防** |

---

## 5. 回答第 3 问（**重点**）：shell 域下 P1 还有判别力吗

### 5.1 结论先行

**本仓库内无法给确定「是/否」——策略 ground truth 不在仓库里**：
```
$ ls work/diag/shizuku/g0.1                 -> No such file or directory
$ find work notes recon -name '*.cil' -o -name '*sepolicy*'   -> 0 命中
```

### 5.2 关键推理（不依赖策略内容）

`cred_has_capability()`：`:1761` `avc_has_perm_noaudit(sid, sid, sclass, av, 0, &avd)`；`avc.c:1136` `denied = requested & ~(avd->allowed)`。
⇒ **P1 成功 ⟺ (allowed 含 `dac_override`) 或 (`avd->flags & PERMISSIVE`)**。

| 情形 | P1 | 判别力 |
|---|---|---|
| shell→shell 的 `capability` **本就允许** `dac_override` | **必定成功** | **0（假 PASS）** |
| 不允许 | 成功 ⟺ permissive 生效 | **满（与 D2 相同）** |

⇒ **判别力完全取决于 `(shell, shell, capability)` 的策略位，必须实测。**

### 5.3 计划当前两处是错的（可证明）

`:651` 与 `:804` 仍写「…+ **kernel type 被放行**；B 的源 SID 是 **1**…」——**两处都是 D2 陈述**：B 的源 type 是 **shell**（「kernel type 被放行」前提不存在）；B 的源 SID **不是 1**（§1）。**必须重写。**

### 5.4 结论
1. `:1235` 的「判别力不丢失」在 S12 下是错的——它引用「kernel 域允许位」这个 D2 前提。
2. 判别力是否存在取决于 `(shell,shell,capability)` 掩码，**必须 Phase 0 实测**。
3. **建议升级为 Phase 0 硬门 G0.18（fail-closed）**：
```
从 4 份 CIL 解析 (shell,shell,capability) 与 (shell,shell,capability2) 的 AVTAB_ALLOWED，断言：
  dac_override(1) 位 == 0 且 dac_read_search(2) 位 == 0。
  任一非 0 ⇒ P1 失去判别力 ⇒ 【不进入 Phase 1】，先换一个不在 shell 允许位里的 cap。
```
4. 还需排除「DAC 本来就不拦」：`settings_secure.xml` 是 `0600 system`（`:722` 已引真机证据），A2 实测为纯 DAC 拒绝 ⇒ **已被真机排除**，`:721-722` 可保留。

---

## 6. 回答第 4 问：§5.4 删除刷新循环的理由

**删除动作对，理由错，且删除没做全（B1）。**
| 计划的理由 | 判定 |
|---|---|
| 「保持 shell 域 ⇒ `sid = S`」 | **错**：`sid` 是 SID 不是 type |
| 「⇒ 不存在 `(1,1,5)` 热 key」 | **结论对**（只要 `sid != 1`），但原因是「B 的 sid ≠ 1」，与「保持 shell 域」无逻辑关系 |
| 「`p1_state`/T1-T2-T3/`[a3-done]` 全部作废」 | **错**：三者与刷新门无依赖；删 `[a3-done]` 会复现 `:542` 自述的致命失败 |

**可删**：`reclaims≥8192`、64 轮转、`cache_stats` 逐 CPU 求和、预热门、`GL_A3_SKIP_AVC_REFRESH`、`w<2400` 改造（保留 10 s，`:524` 论证成立）。**必须保留**：`[a3-done]`、T1/T2/T3、`p1_state`。

---

## 7. 回答第 5 问：就绪性

```
$ ls work/diag/shizuku/g0.1                     -> No such file or directory
$ ls work/diag/shizuku/tools/ | grep -ci a3     -> 0
$ ls work/diag/shizuku/*a3*                     -> No such file or directory
$ ls handoff/ | grep -i A3                      -> 0 命中
```

| 项 | 状态 | 能否作 Phase 0 判据 |
|---|---|---|
| `g0.1/{extract.*, inputs.txt, pinned-values.txt, README.md}` | 缺 | **能**（门的**输入**） |
| `g0.1/domain-type-list.txt`、v31 policy | 缺 | **不能**（门的**输出**）⇒ 写成「由 Phase 1 产生」 |
| `a3-access-helper`/`a3-errno`、派生 RUNBOOK、A3 precheck | 缺 | **不能**（Phase 1/3/4） |
| caps 位型离线表（G0.15）、`(shell,shell,capability)` 掩码（G0.18） | 缺 | **能**（纯离线） |

⇒ `:677-694` 的 G0.1 判据须按「输入 vs 产物」重写（可抄措辞见 `FIX-DESIGN-A3-BB.md` §2.2-§2.5）。**当前写法下 Phase 0 无法开始。**

---

## 8. 回答第 6 问：panic / 内存破坏 / 不可逆污染 / 浪费唯一授权运行

| 类别 | 结论 |
|---|---|
| **panic** | **S12 无新增 panic 路径**。写目标是真实 slab cred（Route A 已证）、`policydb` `.bss`（A2 已证）、S 页（已证）；`value=S+X` 满足 (C1)(C2)；收尾仍是 `adb reboot` + 预期 panic（`kernel/exit.c:784-785`） |
| **内存破坏** | **当前 pin 下无确定路径**。但 `ghostlock.c:4654-4656` 的失效模式仍在：任何 pair 复用/越界 ⇒ `g_pair_reuse` ⇒ `gl_park_safe` 跳过 boot_id 恢复写 ⇒ `random_table[5].data` 悬垂、`proc_do_uuid` 在 `uuid[8]==0` 时向 `task+0x5F8` 写 16 字节随机 UUID（`random.c:2145-2146`）。**建议**：G0.8 加机械化校验 `len(set(indices))==len(indices) and max(indices) < GL_PAIR_COUNT` |
| **不可逆污染** | 无新增（≥ A2）。窗口到重启为止 |
| **浪费唯一授权运行** | **两条**：①**B1** 自相矛盾 ⇒ 实现任选其一都可能 Phase 2 按构造 FAIL；②**B2** 第 11 行集合不可满足 ⇒ 正确运行判 T3 |

---

## 9. 最终判定

**REJECT。**

### 阻断项
1. **B1**：§5.4 自相矛盾（`:519` 宣布作废 vs `:538-542`/`:580` 仍生效）。修法见 §1。
2. **B2**：§7.4 第 11 行期望集合仍含 `{kernel}`（`:815`），另 `:791` 归因表仍是 D2。修法见 §2。

### 非阻断
- N1 caps 位名映射（`:37`/`:289`/`:1235`）
- N2 高位 caps 非确定性（`:290`/`:288`）
- N3 `cap_bset` 净负收益（`:359`/`:42`/`:196`）
- N4 P2 需 `CAP_CHOWN(bit0)` 而 `X=0x786` 的 bit0=0（`:322`）
- N5 就绪性（`:677-694`）

### 新增建议门
- **G0.18**：`(shell,shell,capability)` 的 `dac_override`/`dac_read_search` 位必须为 0，否则 P1 无判别力 ⇒ fail-closed。
- **G0.8 补强**：pair 索引集合机械化校验。

### 应保留的强项（修订时不得削弱）
1. **S12 的核心洞察正确**：`value` 只需落在自有页（`S+X`）⇒ 同时满足 (C1)(C2)、消除 slide 依赖与全局破坏。
2. **§14.1-§14.3 对 D2 不可行的判定**与我上一轮独立结论一致。
3. **窗口退回 `{S..S+63}`**（删除 `nodeA`）⇒ kernel 不再进 `permissive_map`，**降级面确实小于 D2**。
4. **`nodeB` 与 A2 逐字节同形**（`:436-441`）⇒ 保留 A2 已验证的窗口机制。
5. **§7.4 第 2 行已改为 `CapEff` bit1/bit2**（`:803`）—— 这是本轮修订做得最好的一处。

### 审查边界
- **未**取得 `(shell,shell,capability)` 真实掩码（仓库无策略工件）⇒ §5 只能给「必须实测」+ G0.18。
- **未**实测 `S` 的 high32 分布（仅用 A2 实测值 + RUNBOOK 例两个样本做形状推断）⇒ N2 是形状推断。
- **未**跑 QEMU、未发 adb、未构建、未改任何既有文件；本文件是本次唯一写入。
- **计划在我审查期间被修改四次**（1297→1319→1335→1343）；本报告针对 `be89ffb3…`。**若再改需重做。**
