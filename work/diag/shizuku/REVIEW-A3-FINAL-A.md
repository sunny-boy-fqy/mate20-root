REJECT

# A3 终审（审查员 A —— 机制与门正确性）

| 项 | 值 |
|---|---|
| 审查对象 | `work/diag/shizuku/PLAN-A3-FAKECRED.md` |
| 结论 | **REJECT**（4 项阻断 + 6 项 nit） |
| 只读纪律 | 未改任何既有文件、未跑 QEMU、未动设备、未开子代理 |

## 1. pin 复现（我自己跑的）

```
$ cd work/diag/shizuku
$ wc -l -c PLAN-A3-FAKECRED.md
   1297 195070 PLAN-A3-FAKECRED.md
$ total=$(wc -l < PLAN-A3-FAKECRED.md); head -n $((total-3)) PLAN-A3-FAKECRED.md | sha256sum
33df9c98114280b36c2815a6132403a68d06b7bf7ae203ab8fcd7d278bf7db85  -
```

**与我开始审查时完全一致。** 但请注意下面的时序问题。

> ⚠️ **审查途中文件被改动（必须记账）**：我在 21:28 复现 pin 时得到 `1297 行 / 195,070 B / 33df9c98…`（与 lead 给的一致），
> 完成审查后再复现，得到 **`1307 行 / 195,992 B / 9705d1bb…`**，mtime = `2026-12-30 21:31:17`。
> 差异是 §14.6 在 `:1190-1201` 新增了 10 行「shell 域对 capability 类 allow mask = 0x0」的实测论证。
> ⇒ **本审查对「pin 为 `33df9c98…` 的那一版」成立**；§3 的 4 项阻断我已在 `9705d1bb…` 版上**逐条重新验证，结论不变**
> （见 §3 每项的 `grep` 证据行号，那些行号在 1307 行版本上仍然命中）。
> **建议：把新增的 10 行一并纳入下一次 pin，并在 §13 台账登记。**

---

## 2. 复核通过、应保留的部分

1. **§14.1 的 (C1)/(C2) 与「附带写落 `(value&~3)+8`」严格正确。** 我逐行对照 `include/linux/rbtree_augmented.h:162-198`：
   `child=node->rb_right=0`、`tmp=node->rb_left=target≠0` ⇒ `:192 else if (!child)`；`:194 tmp->__rb_parent_color = pc = value`（主写）；
   `:195 parent = __rb_parent(pc) = value & ~3`；`:196 __rb_change_child(node,tmp,parent,root)`（`:133-146`）读 `parent->rb_left`（= `(value&~3)+16`），
   不等即写 `parent->rb_right`（= `(value&~3)+8`）。**与计划文字逐字一致**，且 `(value&~3)` 的写法比旧版「value+8」更精确。
2. **S12 的核心洞察成立**：`value = S+X` 落自有页 ⇒ (C2) 天然满足；主写仍精确落 `target`；`cap[0]=low32(S+X)`、`cap[1]=high32(S+X)`。
3. **`low12(S)=0` 的前提成立**（§14.6）：`target_page = shared->mm & ~(slab_bytes-1)`（`tools/ghostlock.c:6002`），
   `slab_bytes = pages_per_slab * PAGE_SIZE`（`:5204`），mm_struct 为 order-3 ⇒ 32 KiB ⇒ 页对齐。实测日志佐证：
   `S=0xffffffca9bfa8000`、`0xfffffff65bf68000`、`0xffffffc55bfb8000` 低 12 位均为 0。
4. **只写 `cap_bset`+`cap_effective` 两笔的理由正确**：`capable()` 读 `cap_effective`（`security/commoncap.c:95`）；
   exec 时 `:783-784` 用 `cap_bset` 重算 permitted、`:787` 置 `effective=true`、`:835` 赋 effective ⇒ bset 是 exec 后的源头。
   `cap_ambient` 不被碰 ⇒ `cap_ambient_invariant_ok`（`include/linux/cred.h:305-310`）恒成立 ⇒ 无需 zero8 修复。**正确。**
5. **两笔 caps 写的附带写 `S+X+8` 被写两次无害**：两次写的 `target` 不同（`CRED_I+64` 与 `CRED_I+56`），
   而 `S+X+8` 只落 S 页空闲区、**没有任何代码读它**；`S+X+16` 只被读。⇒ 重复写无害。**这一条我确认无误。**
6. **附带读不会等于 waiter 地址**：`X ∈ [0x780,0x7E8]` ⇒ `S+X+16 ∈ [0x790,0x7F8]`；12 对的 waiter 地址是 `S+0x180+i*0x80`，
   最大 `S+0x180+11*0x80+0x20 = S+0x720`（`pair 11` 的 waiter），以及 pair 12 的 waiter `S+0x780`
   —— **`0x780` 确实落在 `[0x790,0x7F8]` 之外，但 `X=0x780` 时附带读恰为 `S+0x790`，而 pair 12 的 waiter 起点是 `S+0x780`、跨度 `0x60` 到 `S+0x7E0`**
   ⇒ **`S+0x790` 落在 pair 12 的 waiter 区间 `[0x780,0x7E0)` 内！** 见阻断 B4。
7. **§14.7 的 PRV=0x760 结论正确**（我独立复刻 `src/glstage.c:1554-1567`）：
   `12 对 ⇒ covered [0x160,0x760)`，`0x700`/`0x720` 被 `memset(w,0,0x60)` 清零，`0x760` 安全且 `0x760+0x20=0x780 ≤ 0x800`**。
   **6 处引用点清单齐全**（我 grep 了 `src/ include/ tools/ *.sh *.py`）：`src/glstage.c:1527`（唯一写入点）、`tools/ghostlock.c:4646`（scrub）、
   `src/glstage.c:1538`（`_Static_assert`，**这一处是我上一轮补的，计划已采纳**）、`src/glstage.c:1509`、`include/glstage.h:80`、`:149`。
8. **§14.4 D4 的引用计数分析正确**：`init_cred.usage=4`、`commit_creds` 末尾两次 `put_cred(old)`（`kernel/cred.c:700-701`）⇒ execve 一次 −2。
9. **§14.11「39 位满 caps 不可达」的论证正确**：`cap[1]=high32(S+X)` 必带 `0xffffff…` 形状，`cap[0]` 只有低 12 位可控。
10. **§3 目标表、§14.8 的「S12 安全面优于 D2」结论成立**：无全局对象写、无 fake cred 生命周期、cred 仍是真 slab 对象。

---

## 3. 阻断项

### B1（阻断，机制上必然失败）：`GL_PAIR_COUNT 11→12` 与「使用 pair 索引 12」互相矛盾 —— 索引 12 在 `s1_pair()` 里会被判越界，`gl_write` 被 fail-closed 拒绝，整条 A3 链在 caps 写处中断

**计划自相矛盾的两处**：

| 位置 | 原文 |
|---|---|
| `PLAN-A3-FAKECRED.md:366`、`:418`、`:473` | 「`GL_PAIR_COUNT` **11→12**」 |
| `PLAN-A3-FAKECRED.md:360`、`:471`、`:473`、`:481` | `CRED_EFF` 用 **pair 12**（`GL_PAIR_CRED_EFF`(12)） |
| `PLAN-A3-FAKECRED.md:1170-1172` | 「`GL_PAIR_COUNT` 11→**12**（索引 `0..12` 中 5 空出、最大索引 12）」 |

**源码事实（我逐行核的）**：

```c
/* tools/ghostlock.c:196-205 */
static uint64_t s1_pair(int idx)
{
	if (idx < 0 || idx >= GL_PAIR_COUNT) {        // ← 索引 12 在 COUNT=12 时越界
		printf("[gl] PAIR-REUSE: fake pair index %d out of range " ...);
		g_pair_reuse = 1;
		gl_note_pair_reuse();
		return 0;                                 // ← 返回 0
	}
```

而 `gl_write_common()` 的第一道门（`tools/ghostlock.c:723-734`）在 `fake_lock == 0` 时**直接拒绝**：

```c
if (!g_carrier_only &&
    (gl_pair_reused() || fake_lock == 0 || fake_task == 0)) {
	printf("[gl] ABORT-PAIR-REUSE: refusing gl_write ...");
	return -1;
}
```

⇒ 按计划字面实现：`CRED_EFF` 调 `s1_pair(12)` 返回 0 ⇒ `g_pair_reuse=1` ⇒ `gl_write` 打印 `ABORT-PAIR-REUSE` 并返回 `-1` ⇒
`rc != 0` ⇒ 计划 §5.3 规定「任一 `rc != 0` ⇒ `gl_park_safe(hwfd, "a3-caps")`」⇒ **park**。
而 `check-routeA-perm-log.py:15` 把 `ABORT-` 列为 **FORBIDDEN**，`PAIR-REUSE` 亦然 ⇒ **Phase 2 必然 FAIL**，
且真机上 `gl_park_safe` 会把 boot_id 指到 `S+0x760` 后永久 pause ⇒ **唯一一次授权运行作废，A3 每次都不会成功**。

**算术澄清**：`GL_PAIR_COUNT` 是**元素个数**，合法索引是 `0..GL_PAIR_COUNT-1`。
计划想用 12 个 pair 且最大索引 12 ⇒ **实际需要 13 个元素**（索引 `0..12`），即 `GL_PAIR_COUNT` 必须是 **13**。
这也与 `struct gl_page` 的数组维度（`include/glstage.h:104-105` 的 `locks[GL_PAIR_COUNT]`/`waiters[GL_PAIR_COUNT]`）一致 —— 索引 12 会越界读写结构体。

**但改成 13 会撞布局**：`13` 对 ⇒ pair 区 `[0x160, 0x7E0)`，第 13 对（`i=12`）的 lock 在 `0x760`、waiter 在 `0x780`，
`memset` 覆盖 `[0x780,0x7E0)` ⇒ **PRV 只能放 `0x7E0`**（`[0x7E0,0x800)`，与 nodeB `0x800` 零余量）；
且 `X` 的合法区间被 pair 12/13 的 waiter 挤压到 `[0x7E0,0x7E8]`（只剩 8 字节，`X+16` 就撞 nodeB）。

**建议修法**：把 `CRED_EFF` 从索引 12 改为 **索引 5**（原 `GL_PAIR_BYTEZERO`，计划 §5.3 自己说「保留宏但不再使用」，
即 **pair 5 是空的**）⇒ 12 个 pair 的索引恰为 `{0,1,2,3,4,5,6,7,8,9,10,11}`，`GL_PAIR_COUNT=12` 自洽，
且 PRV 保持 `0x760`、`X` 区间保持 `[0x780,0x7E8]`，**布局完全不用改**。

---

### B2（阻断，假 FAIL）：§6 Phase 2 与 §5.5 的 checker 判据仍写「`EXPECT_WALKS` 仍为 11」，与 §4.2「12 对 / 12 次 walk」矛盾 ⇒ 完全成功的 QEMU 运行被判 FAIL

| 位置 | 原文 |
|---|---|
| `PLAN-A3-FAKECRED.md:671` | 「`EXPECT_WALKS` **仍为 11**」 |
| `PLAN-A3-FAKECRED.md:346` | 「### 4.2 写序列（**12 对 / 12 次 walk**）」 |
| `PLAN-A3-FAKECRED.md:738` | §7.3 计数「各 **11**」 |

`check-routeA-perm-log.py:62-69` 对四个计数（`walk completed`/`sink-lock`/`sched_setattr`/`waiter-armed`）逐个断言
`counts[name] != EXPECT_WALKS` ⇒ FAIL。12 次 walk 的日志在 `EXPECT_WALKS=11` 下**必然 FAIL**。
⇒ **这是典型的假 FAIL**：正确运行被判失败，烧掉唯一授权运行。**必须改为 12。**

---

### B3（阻断，假 FAIL）：§7.4 第 11 行的 `access` 读回集合等式仍写 `{kernel} ∪ (S..S+63)`，但 S12 已声明 `kernel` 不再进 `permissive_map` ⇒ 正确运行下 `kernel` 的 `flags&1 == 0`，集合等式必然不成立 ⇒ 判 T3(FAIL)

| 位置 | 原文 | 矛盾对象 |
|---|---|---|
| `PLAN-A3-FAKECRED.md:71` | 「汇总集合必须**严格等于** `{kernel} ∪ (S..S+63 内的 domain)`」 | — |
| `PLAN-A3-FAKECRED.md:808` | §7.4 第 11 行同上（并明写「**集合外没有任何域为 permissive**」） | — |
| `PLAN-A3-FAKECRED.md:832` | 读回映射表同上 | — |
| `PLAN-A3-FAKECRED.md:241` | 同上 | — |
| **`PLAN-A3-FAKECRED.md:47`** | 「`nodeA` **整块作废**」 | ↑ |
| **`PLAN-A3-FAKECRED.md:1229`** | 「**A2 已验证的 `{S..S+63}`**（`kernel` 不再需要！）」 | ↑ |
| **`PLAN-A3-FAKECRED.md:1261`** | 「**`kernel` 不再进 permissive_map**」 | ↑ |

**机制**：`nodeA` 删除 ⇒ `permissive_map` 只有 `nodeB`（`startbit=S-64`，覆盖 `[S-64, S+320)`）⇒
`ebitmap_get_bit(&permissive_map, 786)` 在 `highbit < 786` 或遍历不命中时返回 0 ⇒ `avd.flags & 1 == 0`。
于是 helper 汇总的集合 = `{S..S+63 内的 domain}`，**不含 `kernel`**，而判据要求**严格等于**含 `kernel` 的集合 ⇒
**集合等式必然不成立 ⇒ 第 11 行判 T3(FAIL)** ⇒ 正确运行被判未达标。

同时 `PLAN-A3-FAKECRED.md:819-820` 的 T2 说明、`:894` 的 A3-R18 也仍在用 `{kernel} ∪ …` 与 `kernel`/`init` 的旧论证。
⇒ **必须把第 11 行的期望集合改为 `(S..S+63) ∩ domain-type-list`**（去掉 `{kernel}`），
并把 G0.14（`:694`）的「清单必须含 `kernel`(786)」与正对照 `u:r:init:s0 → flags&1==0` 重新对齐：
`init`(773) 现在**本来就不在**任何 node 的覆盖区内 ⇒ 它作「负对照」仍然正确，但 `kernel` 必须改成**负对照**（期望 `flags&1==0`）。

---

### B4（阻断，可能 panic 或翻转写入方向）：`X` 的合法下界 `0x780` 使 `value+16 = S+0x790` 落在 **pair 12 的 waiter 区间 `[0x780,0x7E0)`** 内 —— 若该地址恰好等于 pair 12 的 waiter 指针，`__rb_change_child` 会走 `rb_left` 分支，把写入方向从 `+8` 翻到 `+16`，毁掉 `nodeB.maps[1]` 或其它字段

**几何**：

```
X = 0x780  ⇒ value = S+0x780, 附带读 *(value&~3)+16 = *(S+0x790)
pair 12 的 waiter 地址 = S + 0x160 + 12*0x80 + 0x20 = S + 0x780   （若按 B1 修法把 CRED_EFF 改到 pair 5，则 pair 12 不存在，本条自动消失）
pair 11 的 waiter 地址 = S + 0x160 + 11*0x80 + 0x20 = S + 0x720
```

**判断**：`__rb_change_child` 的比较是 `parent->rb_left == old`，其中 `old = node = tmp = target`（**不是** waiter 指针），
所以严格来说**翻转条件是「`*(S+0x790)` 等于 `CRED_I+64` 或 `CRED_I+56`」**，即 cred 地址恰好等于 `S+0x790` —— 概率极低但**非零**。
**更重要的是**：`X=0x780` 时 `value+16` 落在**会被 pair 循环 `memset(w,0,0x60)` 清零的区间**（12 对时 `[0x700,0x760)`，13 对时 `[0x780,0x7E0)`），
§14.6 自己写「`X` 的合法区间 `[0x780, 0x7E8]`（**避开**已被 pair 12 的 waiter memset 覆盖的 `[0x700,0x760)`）」——
**这句话在 12 对下是对的（`0x780 > 0x760`），但在 B1 修成 13 对后就错了**。

**结论**：把 `X` 的下界从 `0x780` 提到 **`0x790`**（使 `value+16 = S+0x7A0` 落在 pair 区右侧、且 `X+16 ≤ 0x800` 仍满足），
并把 §14.6/G0.15 的区间改为 `[0x790, 0x7E8]`；`X=0x786` **不满足新下界**，需改用 `X=0x796`（`0x796 = 0b0111_1001_0110` ⇒ 置位 `{1,2,4,7,8,9,10}`，仍含 `dac_override`/`dac_read_search`）。

---

## 4. 非阻断 nit

| # | 位置 | 问题 | 建议 |
|---|---|---|---|
| N1 | `:688` **G0.8** | 仍写「pair 集合 `{10,0,6,1,7,5,8,2,3,4,9}`、`GL_PAIR_COUNT` 仍 11」 | 改为新的 12 元素集合，并注明 5 空出 |
| N2 | `:689` **G0.9** | 仍列 `nodeA [0x800,0x840)`、`nodeB [0x840,0x880)`、`fake cred [0x8A0,0x948)`、`fake tsec [0x960,0x978)` —— **全部是 D2 时期的布局**，与 §4.1（nodeB 在 `0x800`、无 fake cred）冲突 | 按 §4.1 重写 |
| N3 | `:684` **G0.4** | 仍要求「断言 `K→1`」、`nodeA [714,1098)` 与 3 组 +36B | `nodeA` 已删 ⇒ `K→1` 不成立；组数从 3 降到 2（`[1152,1216)`）⇒ +36B 变 +12B |
| N4 | `:877` **A3-R1** | 仍要求 G0.1 钉 `K`/`S` 并交叉验证 SID1→kernel | S12 只需 `S` 与 `highbit`；`K` 可保留为记录但不再是判据 |
| N5 | `:802-803`（§7.4 行 2） | 仍要求「`/proc/self/attr/current` **含 `:kernel:`**（不再是 `u:r:shell:s0`）」 | S12 **保持 shell 域** ⇒ 必须改为「含 `:shell:`」 |
| N6 | `:828`、`:858`、`:861`、`:894`、`:906` | 仍以 `CRED_W1/CRED_W2/CRED_FIX/PERM_W1B` 与 `CapEff=0000007fffffffff` 为判据 | 全部换成 12 笔新名字 + 「`CapEff` bit1/bit2 置位」 |

---

## 5. 一致性扫描（D2 残留，逐处点名）

用 `grep -n 'nodeA|PERM_W1B|CRED_W1|CRED_W2|CRED_FIX|fake cred|fake tsec|0000007fffffffff|11 对|仍为 11'` 扫全文，**以下行仍与 §14 冲突**：

| 行 | 残留内容 | 性质 |
|---|---|---|
| `:9` | 目标行「`/proc/<pid>/status` 显示 `0000007fffffffff`」 | **已是不可满足判据**（§14.6 自认不可达）⇒ 阻断相关，见 §3 B3 同类 |
| `:77` | 「D2 写链核心机制成立…11 对预算…双节点升序链」 | 历史台账句，可保留但需标注已作废 |
| `:176` | §1.4「11 对占 `0x160..0x6E0`」 | **现状描述**应为 12 对占 `[0x160,0x760)` |
| `:186` | §1.4「`EXPECT_WALKS = 11`」 | 描述现役 A2，可保留 |
| `:241` | `{kernel} ∪ …` | 见 B3 |
| `:271-279` | §2.5 整节 Option1/Option2 对照表（`nodeA`/`PERM_W1B`） | 计划已标「S12 下作废」，但**未删除**，且 `:279` 仍写「Option 1 只有在 `highbit==0` 成立时才可接受」 | 作废节应折叠或加醒目 header |
| `:380-403` | **§4.3 整节仍是 nodeA+nodeB 双节点窗口算术**（`:383` 初始化 nodeA、`:390` `K→1`、`:396` 零重叠、`:402` 3 组 +36B） | **与 §4.1「只剩 nodeB」直接冲突** | **这是最严重的一致性残留**，必须整节重写为单节点 |
| `:671` | `EXPECT_WALKS 仍为 11` | 见 B2 |
| `:688-689` | G0.8/G0.9 | 见 N1/N2 |
| `:705-706` | Phase 2 判据「`PERM_W1B`/`CRED_FIX` 的 zero8、`CapEff=0000007fffffffff`、子进程满 caps」 | 见 N6 |
| `:746` | §7.1「cred oracle 与 3 笔 cred zero8 被移除（改由 fake cred 提供 uid/gid）」 | **与 §5.3「保留 Route A 的 cred 段，不要删」直接冲突** |
| `:798` | §7.4 行 1「`PERM_W1=PERM_W1B=PERM_W2=CRED_W1=CRED_W2=CRED_FIX=0`」 | 见 N6 |
| `:802-803` | `:kernel:` | 见 N5 |
| `:921` | §11「本设计用 11 对完成 A3」 | 应为 12 对 |

---

## 6. 我执行的命令与关键证据

```
cd work/diag/shizuku
wc -l -c PLAN-A3-FAKECRED.md                                  # 1297 195070
total=$(wc -l < PLAN-A3-FAKECRED.md); head -n $((total-3)) PLAN-A3-FAKECRED.md | sha256sum
                                                              # 33df9c98…7db85  ✓
grep -n 'define GL_PAIR_COUNT' include/glstage.h               # :73 仍 11（待改 12）
sed -n '196,217p' tools/ghostlock.c                           # s1_pair 越界 ⇒ return 0
sed -n '723,734p' tools/ghostlock.c                           # fake_lock==0 ⇒ ABORT-PAIR-REUSE, return -1
sed -n '98,106p' include/glstage.h                            # locks[GL_PAIR_COUNT] 维度 ⇒ idx 12 越界
sed -n '162,198p' build/Code_Opensource/kernel/include/linux/rbtree_augmented.h   # :192-196 分支与 (value&~3)+8/+16
sed -n '1554,1568p' src/glstage.c                             # pair 循环 memset(w,0,0x60)
sed -n '5995,6006p;5200,5218p' tools/ghostlock.c              # slab_bytes / target_page 对齐
grep -aho 'S=0x[0-9a-f]*' logs/*.log                           # 低 12 位全 0
python3 复刻 pair 覆盖区间                                          # N=12 covered [0x160,0x760)
```

**设备侧**：本轮未对设备发起任何命令（全部结论来自源码与既有日志），不涉授权与只读纪律问题。

---

## 7. 结论

S12 的**核心机制是成立的**：`(C1)/(C2)` 推导精确、页内 `value` 技巧正确、只写两笔 caps 的理由充分、
PRV `0x760` 与 6 处引用点齐全、D4 否决理由与「满 caps 不可达」结论正确——这些都应保留。

但本版有 **4 项阻断**：

1. **B1**：`GL_PAIR_COUNT=12` 与使用索引 12 自相矛盾 ⇒ `s1_pair(12)` 越界 ⇒ `ABORT-PAIR-REUSE` ⇒ 必然 park（`:366/:360/:1170`）；
2. **B2**：checker `EXPECT_WALKS` 仍 11 vs 12 次 walk ⇒ 假 FAIL（`:671`）；
3. **B3**：第 11 行期望集合仍含 `{kernel}` vs `kernel` 已退出窗口 ⇒ 集合等式必然不成立 ⇒ 判 T3（`:71/:808/:832` vs `:47/:1229/:1261`）；
4. **B4**：`X` 下界 `0x780` 使 `value+16` 进入 pair waiter 区间，且翻转条件非严格为 0（`:1198`、§14.6）。

另有 §4.3 整节（`:380-403`）仍写 nodeA+nodeB 双节点窗口，与 §4.1「只剩 nodeB」直接冲突。

**判定：REJECT。** 上述 4 项修复后需再次终审；§2 列出的 10 条底座不得改动。