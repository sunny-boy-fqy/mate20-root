REJECT

# A3 计划独立审查（审查员 A —— 机制与门正确性）

| 项 | 值 |
|---|---|
| 审查对象 | `work/diag/shizuku/PLAN-A3-FAKECRED.md` |
| 审查角色 | 审查员 A（机制与门正确性）；只读审查，未修改任何既有文件 |
| 审查时间 | 2026-12-30 |
| 结论 | **REJECT**（1 项新阻断 + 3 项 nit；I/J 两轮单点阻断已确认闭合） |

> 说明：本轮**不采信 §13 台账的结论**，所有机制点均由本轮独立对源码/设备符号复核。
> 唯一权威状态见 `notes/CURRENT-STATE.md`。

---

## 1. pin 复现（我自己跑的）

```
$ cd work/diag/shizuku
$ wc -l -c PLAN-A3-FAKECRED.md
   988 170387 PLAN-A3-FAKECRED.md
$ sed '976,978d' PLAN-A3-FAKECRED.md | sha256sum
85ee6e099abf396ff16870f98f6dec8a924c465b8cef0f96898aa3e098d9acdd  -
```

**与 §13:976 记录的 pin 完全一致**（988 行 / 170,387 B / `85ee6e09…acdd`）。pin 门通过。

---

## 2. 台账 I / J 两个单点阻断：确认**已按台账描述落进正文**

### 2.1 I 轮 B1（`p1_state` 取值规则自相矛盾）—— 已闭合

| 台账要求 | 正文落点 | 判定 |
|---|---|---|
| 收敛成单一函数式规则 `p1_state = (P1 已尝试 && p1_rc==0) ? \"ok\" : \"unverified\"` | §5.4 第 521 行（QEMU 跳过块第 ⑤ 条）；§5.4 探针 item 3 第 595 行 | ✅ 两处字面一致，且明确「刷新门只决定是否允许尝试 P1，不参与取值」 |
| QEMU 按构建期宏跳过时视为「允许尝试」 | 第 522-523 行 | ✅ |
| T1 触发条件补「或按构建期宏整段跳过」 | §7.4 终态表第 759 行 | ✅ 原文：`（刷新门通过，或按构建期宏 GL_A3_SKIP_AVC_REFRESH 整段跳过）且 P1 p1_rc=0 / p1_state=ok` |
| 门未满足时 `p1_rc=-1` 而非 `1` | 第 571-572 行 | ✅ |

结论：I 轮「QEMU 变体下 `p1_state=ok` 永不匹配 ⇒ 完全成功的 QEMU 运行判 FAIL」这条不可满足路径**已消除**。

### 2.2 J 轮 B1（探针块位置 vs `kernel_proof_stage=1` 与父侧 10 s 上界）—— 已闭合（正文层）

| 台账要求 | 正文落点 | 判定 |
|---|---|---|
| 父侧退出条件改为 `shared->a3_probe_done == 1` | §5.3 第 436 行 | ✅ |
| 上界 `w < 100` → `w < 2400`（240 s）+ 超时行改写 | 第 437 行 | ✅ |
| `a3_probe_done` 与 `a3_threads` 一样 `#ifdef` 隔离 | 第 439-440 行 | ✅ |
| B 在 proof + 两份文件落盘上串口之后、`shizuku_spawn_from_B()` 之前 RELEASE 置位 | 第 441-443 行 | ✅ 且写明顺序不可颠倒的理由 |
| 探针块硬时限（单轮 60 s / 整块 180 s）使 240 s 可证充分 | 第 444-446 行 | ✅ |
| §5.4 插入点段落补「这要求父侧等待改成 `a3_probe_done` 感知」 | 第 464-467 行 | ✅ |

源码侧锚点我独立核对过：`kernel_proof_stage=1` 唯一发布点 `tools/ghostlock.c:3893`；父侧等待循环
`tools/ghostlock.c:9896-9924`（`w < 100`，`:9923` 是 `usleep(100000)`）；10 s 超时行 `:9946-9951`；
`access()` 三路径 `:9919-9921`；`shizuku_spawn_from_B()` 调用点 `:3947`；终结 `for(;;) pause();` `:3958-3959`。
台账的行号全部命中。**J 轮阻断在正文层闭合。**

---

## 3. 复核通过、**应保留**的设计底座（本轮独立验证）

以下每一条我都自己验过，与台账无关；它们是这套设计里最值钱的部分，任何返修都不应动。

1. **写原语的几何是精确的**（`rbtree_augmented.h` 逐分支推导）。
   `gl_write`（`src/glstage.c:1225-1230` → `:716`）传入 `pc=value, rb_right=0, rb_left=target` ⇒
   `__rb_erase_augmented()`（`include/linux/rbtree_augmented.h:162-198`）走 `else if (!child)` 分支：
   `tmp->__rb_parent_color = pc = value` ⇒ **主写 `*(target)=value`**；随后 `__rb_change_child(node,tmp,parent,root)`
   读 `parent->rb_left`（`value+16`），不等即写 `parent->rb_right`（`value+8`）= `target` ⇒ **附带写 `*(value+8)=target`**。
   `rebalance=NULL`（该分支硬编码），**不触发 `__rb_erase_color`**。
   `gl_write_zero8`（`:1252-1264`）传 `pc=addr-8, rb_left=rb_right=0` ⇒ `if (!tmp)` 分支 ⇒ 只写 `*(addr)=0`、只读 `*(addr+8)`；
   因 `addr` 4 字节对齐 ⇒ `pc` bit0=0 ⇒ `rebalance=NULL`。**计划 §1.4:145-147 的描述逐字正确。**
2. **S 页布局自洽且不重叠**（我按 `include/glstage.h:75-96` 与 `src/glstage.c:1517-1568` 重算）：
   pair 区 `[0x160,0x6E0)`（第 11 对 lock=0x660、waiter=0x680、memset 到 0x6E0）；PRV `0x700`；
   nodeA `[0x800,0x840)`；nodeB `[0x840,0x880)`；value 槽 `[0x880,0x898)`（附带读写 0x888/0x890）；
   fake cred `[0x8A0,0x948)`；fake tsec `[0x960,0x978)`；模板尾 `0xA00`；`skb_shared_info` `0xEC0`。
   **两两不重叠、全部 < 0xA00 < 0xEC0**；§5.2:376-386 的 `_Static_assert` 清单逐条算术成立
   （含 `NODE2_OFF == NODE_OFF+64`、`VALUE_OFF+0x18 <= CRED_OFF`（0x898≤0x8A0）、`CRED_OFF+168 <= TSEC_OFF`（0x948≤0x960））。
3. **`struct cred` 字段偏移与计划表完全一致**（`include/linux/cred.h`：usage@0 uid@4 … security@120 user@128 user_ns@136 group_info@144 rcu@152，共 168 B），
   且设备 `CONFIG_HKIP_PROTECT_CRED` 未开（`recon/kernel_config.txt:5550`）⇒ `usage` 为 `atomic_t`、无 `task` 反向指针、`rcu` 为 `struct rcu_head`。
4. **ebitmap 升序双节点链对 `ss/ebitmap.c` 成立**（`:259-274`）：`highbit < bit` 早退 ⇒ 0；`while (n && n->startbit <= bit)`；
   命中窗口 `startbit+EBITMAP_SIZE > bit` 即 `return`，**永不 fall through 到 `next`** ⇒ 计划「零重叠是主不变量」的结论正确。
   `EBITMAP_NODE_SIZE=64`（`ss/ebitmap.h:27`，64BIT）、`UNIT_NUMS=6`、`EBITMAP_SIZE=384`（`:32-35`）、
   `struct ebitmap_node{next@0; maps[6]@8..55; startbit@56}`（`:40-44`）。K=786 ⇒ nodeA startbit 714、index 1、ofs 8；
   S=1162 ⇒ nodeB startbit 1098、index 1、ofs 0；`[714,1098)` 与 `[1098,1482)` **恰好零重叠**。
   `ebitmap_write` 分组（`ss/ebitmap.c:484-557`）：正位 `{786} ∪ [1162,1225]` ⇒ 绝对组 `768/1152/1216` ⇒ 3 组 ⇒
   `12 + 3×12 = 48 B`，相对 12 B 头 **+36 B**（与 A2 实测一致）；单调递增 ⇒ `:539` 的 `1 << (bit-last_startbit)` 无负移位。
5. **pair 预算 11/11 且每个恰好一次**：§4.2 用的 pair 集合 `{10,0,6,1,7,5,8,2,3,4,9}`，与 `tools/ghostlock.c:179-189` 的宏值逐一对应；
   设备构建（`rebuild-device-perm.sh`）定义 `GL_HKIP_PID_ZERO_COLLAT` ⇒ 旧链只消费 pair 10/0/6/1/2/3/4/5/7/8/9（`GL_PAIR_S2_PROBE` 只用于 `GL_S2_VERIFY_ONLY`，
   `:9340` 在 `#ifdef GL_S2_VERIFY_ONLY` 内，设备/`QEMU` 两个脚本都**不定义**该宏 ⇒ pair 6 可安全改作 oracle/不变）；
   删掉的 cred oracle（pair 2）+ 3 笔 zero8（pair 3/4/5）正好腾出 4 对给 A3 的 3 笔 + A2' 的 1 笔 ⇒ **布局、`0xA00`、PRV `S+0x700`、scrub 均不动**。这个结论成立，应保留。
6. **`maps[0]` 污染与 `PERM_W1B` 的几何正确**：`PERM_W1`（value=`S+0x800`）附带写落 `*(S+0x808)`=`pdb+0x1c8`
  （因 `*(S+0x810)`=`nodeA.maps[1]`=1<<8 ≠ waiter 指针）；`PERM_W1B` 用 `zero8(S+0x808)` 清回 0，其附带读正是 `*(S+0x810)`=1<<8。
   0x808/0x8A8 均 8 对齐、4 对齐满足 `gl_write_zero8` 规范（`src/glstage.c:1255`）。
7. **HKIP 门语义正确**：`__cap_capable` 第一句 `hkip_check_uid_root()`（`security/commoncap.c:83-86`），`CONFIG_HKIP_PROTECT_CRED` 未开 ⇒ 生效；
   `pid==0 ⇒ def_value=true`（`include/linux/hisi/hkip.h:55-62`）；`hkip_compute_uid_root` 对满 caps 必然 true（`critdata.c:44-56`）⇒ 唯一通过路径就是 pid==0，与设计一致；
   `prepare_creds`（`kernel/cred.c:433`）与 `copy_process`（`kernel/fork.c:1758`）都调 `hkip_check_xid_root()`（`critdata.c:120-124`），两者 current 都是 B ⇒ 一并放行。
8. **cred 生命周期结论正确**：`commit_creds` 的 `old = task->real_cred`（`kernel/cred.c:604`）与 `BUG_ON(task->cred != old)`（`:618`）在 `CRED_FIX` 后不会触发；
   `hkip_update_xid_root(new)`（`:696`）与两次 `put_cred(old)`（`:700-701`）确实是真正的危害 ⇒ P9 纪律正确。
   `prepare_creds` 的 `memcpy(new, old, sizeof(struct cred))`（`:397`）确实把满 caps 原样带给子进程。
9. **QEMU / 设备变体分支闭合**：`#if defined(GL_A3_SKIP_AVC_REFRESH) && defined(GL_DEVICE_BUILD) #error`（§5.4:517）与两个派生脚本的宏集合自洽；
   QEMU 侧 `ss_initialized=0` ⇒ `security_compute_av` 在 `ss/services.c:1141-1142` 直接 `goto allow`，刷新确无判别力，整段跳过是正确取舍。
10. **链接地址静态值全部核对无误**（`work/ota/Image-hma.kallsyms`）：`:181931 init_user_ns=0xffffff800b3d2510`、`:181932 root_user=0xffffff800b3d26c8`、
    `:181996 init_groups=0xffffff800b3d4108`（对照 `:181995 init_cred=0xffffff800b3d4060`、`:198315 policydb=0xffffff800b9be4f8`）；
    三者在 ROWM 区 `[0xffffff800b3a0000,0xffffff800b3a2000)`（`:180840-180874`）与 RO 区 `[0xffffff800a340000,0xffffff800a344000)` 之外。**G0.13 的静态结论成立。**

---

## 4. 阻断项（BLOCKING）

### B1（新，本轮首次发现）：fake cred 的三个**绝对内核指针**需要 `slide`，但模板在 `slide` 已知**之前**就已经构建并发进内核；计划既没有把它写进模板的通道，也没有 pair 余量在事后补写

**计划自相矛盾的两处**：

- `PLAN-A3-FAKECRED.md:280-282`（§4.1 fake cred 字段表）要求：
  `+0x80 user = GL_LINK_ROOT_USER + slide`、`+0x88 user_ns = GL_LINK_INIT_USER_NS + slide`、`+0x90 group_info = GL_LINK_INIT_GROUPS + slide`。
- 但同文件 `:31`（§0 结论 3）与 `:79`（§0.2）把「**slide 捕获链**、PRV、scrub」列为**完全不动**；
  `:372-373`（§5.2）要求这些值由 `r6_compact_tpl_init()` 的 A3 模板块**自己**写进模板；
  而 `:419-422`（§5.3）只要求**在 `PERM_W1` 之前**断言 `g_cap_slide` 已捕获且 2 MB 对齐。

**源码事实（我逐条验的）**：

| 事实 | 证据 |
|---|---|
| 模板在 `main()` 里**一次构建**，此时只有 `S`（`target_page`），没有 slide | `tools/ghostlock.c:6445-6454`：`gl_build_obj_template(r6_cap_payload, GL_R6_DRAIN_LEN, target_page, &g_gl_page)` |
| 模板构建函数的契约里**没有 slide** | `include/glstage.h:159-162`、`src/glstage.c:1610-1619`：`gl_build_obj_template(uint8_t *payload, size_t len, uint64_t S, struct gl_page *out)`；`r6_compact_tpl_init(uint8_t tpl[0xA00], uint64_t S)`（`:1517`） |
| `glstage.c` 里**根本不存在**任何 slide / `GL_LINK_*` 用法 | `grep -c 'slide' src/glstage.c` → `1`（且唯一命中是 `:1427` 的一句注释）；`grep -c 'GL_LINK' src/glstage.c` → `0` |
| payload 在**构建之后**才 send，`slide` 在 send **之后**才由 peeking 捕获 | 构建 `:6445` → send `:8116-8119`（`r7_tpl_capture_loop` → `r7_tpl_send_one` `:2216`）→ 捕获 `:9219`（`capture_r6_dgram_peek`，`g_cap_slide` 在 `:2386` 赋值） |
| 其它 `g_cap_slide` 赋值点全部在 send 之后 | `:2191`（`capture_r6_stream_peek`，调用点 `:9223`）、`:4440`（`capture_unix_drain`，调用点 `:9233`）、`:4579`（`capture_xattr_diff`，调用点 `:9209`） |
| 构建后**没有任何**重新构建/重发/patch payload 的路径 | `grep -n 'gl_build_obj_template\|gl_build_page_compact'` → 只有 `:6445`、`:6448`；`r6_cap_payload` 的全部出现点 `:1361/2216/6445/6448/7047/8122/9219/9223`，无二次填充 |
| 设备构建禁用 kallsyms 通道 | `rebuild-device-perm.sh` 带 `-DGL_NO_KALLSYMS=1` |

**后果（为什么是阻断级）**：按 §4.1 字面实现，模板里只能写**链接期地址**（`GL_LINK_ROOT_USER` 等，无 slide）。
设备 `CONFIG_RANDOMIZE_BASE=y`（`recon/kernel_config.txt:783`），实测 slide 非 0 且每次开机变化
（`notes/EVIDENCE.md:1161` `slide=0x1c95e00000`、`:1324` `0x22e800000`、`handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md:263` `0x1ad3000000`）⇒ 那三个指针**指向未映射区域**。
而它们会在**正确运行**上被解引用：

- `prepare_creds()` 无条件 `get_group_info(new->group_info)`（`kernel/cred.c:414`）→ `atomic_inc(&gi->usage)`（`include/linux/cred.h:48-52`，**无 NULL 保护**）；
  同样 `get_uid(new->user)`（`:415`）→ `atomic_inc(&u->__count)`；
- `__cap_capable()` 读 `cred->user_ns->level`（`security/commoncap.c:101`）；
- 触发点：A3 写完之后 B 的第一次能力检查（P1 的 `open()` 走 `acl_permission_check` → `capable(CAP_DAC_OVERRIDE)`）以及 `shizuku_spawn_from_B()` 的 `clone(CLONE_VM|SIGCHLD)`（`tools/ghostlock.c:3677,3804`）→ `copy_process` → `copy_creds` → `prepare_creds`。

设备 `CONFIG_PANIC_ON_OOPS=y`（`recon/kernel_config.txt:6571-6572`）⇒ 这是**一次内核 panic**，不是良性失败；而且它发生在唯一一次授权运行里。

**为什么不能靠「事后补写」绕过（我核过的三条路）**：

1. **没有 pair 余量**：`GL_PAIR_COUNT=11`，§4.2 的 11 笔已经占满（第 420 行的写前门与 §2.5「pair 余量 0」自己承认了这一点）；
2. **扩 pair 会撞 PRV**：第 12 对 lock=`S+0x760`、waiter=`S+0x780`，而 PRV 在 `S+0x700`、pair 循环会 `memset` waiter（`src/glstage.c:1554-1567`）⇒ 触碰已真机验证的 slide 捕获链（这正是 D6 被否决的原因，`:174`）；
3. **不能重发 payload**：`S` 是那**一次** send 的 skb 数据区地址，重发会换页 ⇒ 整个 pair/索引/probe 写全部失效；且 PROBE 写本身要求 `S` 已知（循环依赖）。

**建议修法（任一，但必须在正文写清，不能留给实现者临场决定）**：

- **(a) 把 slide 提前**：在模板构建之前用一条与 `S` 无关的通道拿到 slide（设备侧 `GL_NO_KALLSYMS=1`，需另立泄漏通道），然后 `r6_compact_tpl_init()` 增加 `slide` 形参并在模板里写 `link+slide`；同时 §0.2「slide 捕获链不动」必须改写，并新开 Phase 2 验证。
- **(b) 重排 capture 与模板填充**：先 send 一个**占位**模板、捕获 slide 后再**在同一页上**填 cred 指针——但这需要一次写进 `S`，仍要 pair；除非把它并入现有 `PERM_W1B`/`CRED_FIX` 的附带写（几何上做不到：附带写地址由 `value+8` 唯一决定）。
- **(c) 放弃 `user`/`user_ns`/`group_info` 的绝对指针**：不可行——`user_ns` 必须**等于** `&init_user_ns` 才能让 `__cap_capable` 走 `ns == cred->user_ns` 快路径（`security/commoncap.c:94`）；用页内伪造 `user_namespace` 会落到 `ns->level <= cred->user_ns->level` ⇒ 恒 `-EPERM` ⇒ A3 目标落空（功能 FAIL，但至少不 panic）。

→ 我建议 **(a) + 在 §5.2/§5.3 显式列出 `gl_build_obj_template` 契约变更与全部调用点**，并把「slide 在模板构建时可得」升级为 G0 级硬门（附 `g_cap_slide != 0` 的**构建期**证据链）。

---

## 5. 非阻断 nit（建议改，不单独阻断）

| # | 位置 | 问题 | 建议 |
|---|---|---|---|
| N1 | `PLAN-A3-FAKECRED.md:743`（§7.4 行 1） vs `:425`（§5.3 打印格式） | 验收要求字面 `PERM_W1=PERM_W1B=PERM_W2=CRED_W1=CRED_W2=CRED_FIX=0`，而 §5.3 的打印格式是空格分隔的 `PERM_W1=%d PERM_W1B=%d …` ⇒ 按字面写 checker 会**永远不匹配**（假 FAIL） | 行 1 改成与打印格式逐字一致的正则（或写明「六个 `NAME=0` 各自以空格分隔」） |
| N2 | `:616`（§5.5 checker 增删） | 要求把 6 条 begin 行加进 checker，但没有像 §7.3:743 那样写死**前缀** `\[route-a-a3\]`；A2 用的是 `\[route-a-perm\]`，前缀换了 | 在 §5.5 明确 begin 正则锚定 `\[route-a-a3\]`，并把它与 `:743` 的「锚定完整名字」要求并列 |
| N3 | `:288-289`（§4.1 空闲区核对） | 声称 `root_user`/`init_user_ns`/`init_groups` 在 `0xffffff800b3d2000..0xffffff800b3d4200` 且不在 ROWM/RO 区——静态值正确，但没说明这是**链接期**地址、运行时还需 `+slide`（与 B1 同源，此处只是文字不严谨） | 补一句「以上为链接期地址，运行时一律 `+ g_cap_slide`」 |

---

## 6. 我执行的命令与关键证据摘要

```
# pin
cd work/diag/shizuku && wc -l -c PLAN-A3-FAKECRED.md           # 988 170387
sed '976,978d' PLAN-A3-FAKECRED.md | sha256sum                  # 85ee6e09…acdd  ✓

# 写原语几何
grep -n 'gl_write_common' src/glstage.c ; sed -n '716,780p;1190,1264p' src/glstage.c
sed -n '100,200p' build/Code_Opensource/kernel/include/linux/rbtree_augmented.h

# 模板布局/断言
sed -n '1500,1630p' src/glstage.c ; sed -n '60,150p' include/glstage.h

# ebitmap
sed -n '18,60p;240,290p;480,560p' build/Code_Opensource/kernel/security/selinux/ss/ebitmap.{h,c}

# SELinux 侧
sed -n '1125,1215p' build/Code_Opensource/kernel/security/selinux/ss/services.c
sed -n '755,810p;1440,1510p;1795,1815p' build/Code_Opensource/kernel/security/selinux/selinuxfs.c
sed -n '80,120p' build/Code_Opensource/kernel/security/selinux/ss/sidtab.c
sed -n '500,600p' build/Code_Opensource/kernel/security/selinux/avc.c

# cred / HKIP / fork
sed -n '370,441p;590,710p' build/Code_Opensource/kernel/kernel/cred.c
sed -n '78,120p' build/Code_Opensource/kernel/security/commoncap.c
sed -n '40,80p;115,135p' build/Code_Opensource/kernel/drivers/hisi/hhee/hkip/critdata.c
sed -n '45,70p' build/Code_Opensource/kernel/include/linux/hisi/hkip.h

# 设备配置/符号
grep -n 'HKIP_PROTECT_CRED\|DEBUG_CREDENTIALS\|HKIP_SELINUX_PROT\|PANIC_ON_OOPS\|RANDOMIZE_BASE' recon/kernel_config.txt
grep -n ' root_user$\| init_user_ns$\| init_groups$\| init_cred$\| policydb$' work/ota/Image-hma.kallsyms
grep -n '__start_data_wr\|__end_data_wr\|__start_data_ro_after_init' work/ota/Image-hma.kallsyms

# 关键：slide 时序（B1 的证据）
grep -n 'gl_build_obj_template\|gl_build_page_compact' tools/ghostlock.c      # 仅 6445/6448
grep -n 'g_cap_slide' tools/ghostlock.c                                       # 2191/2386/4440/4579 全在 send 之后
grep -n 'capture_r6_dgram_peek(\|send(r6_cap\[0\]' tools/ghostlock.c           # send 8116-8122 → capture 9219
grep -c 'slide' src/glstage.c            # 1（仅注释）
grep -c 'GL_LINK' src/glstage.c          # 0
```

**设备侧只读探测**：本轮未对设备发起任何命令（结论全部由源码 + `Image-hma`/`kallsyms` + 既有真机日志得出），
因此不涉及授权与只读纪律问题。

---

## 7. 结论

I 轮与 J 轮的两个单点阻断**确认已按台账落进正文**（§2）。
D2 写链的机制核心（写原语几何、S 页布局、pair 预算、ebitmap 升序双节点与 +36 B、`maps[0]` 污染与清零、
HKIP 唯一通过路径、cred 生命周期、exec 保留 caps、QEMU/设备分支闭合、链接地址静态值）**全部复核成立，应保留**（§3）。

但 §4.1 要求把三个 `GL_LINK_* + slide` 的绝对指针写进**模板**，而模板在 slide 已知之前就已构建并发进内核，
且计划冻结了 slide 捕获链、pair 预算为 0、`glstage.c` 里既无 slide 也无 `GL_LINK_*` 通道 ⇒ 按字面实现会在
**正确运行**上解引用链接期地址、触发 `PANIC_ON_OOPS` panic。此为新增阻断（B1）。

**判定：REJECT。**（B1 修入正文后可再送复审；§3 的十条底座不得改动。）

---

## 8. 补充证据：B1 不是「仅设备」问题——QEMU Phase 2 同样被它堵死

这是我在写完 §4 之后补验的一条，它把 B1 的严重度从「真机 panic」提升为「Phase 2 与 Phase 4 双向阻断」。

| 事实 | 证据 |
|---|---|
| QEMU 内核同样开了 KASLR 与 panic-on-oops | `build/kout-arm64/.config:770 CONFIG_RANDOMIZE_BASE=y`、`:6496-6497 CONFIG_PANIC_ON_OOPS=y` |
| QEMU 每次启动 slide 都不同（非 0，且方差大） | `logs/routeA-perm-qemu-r1.log`：`slide=0x126be00000`；`logs/routeA-perm-qemu-r2.log`：`slide=0xbf9e00000` |
| `gl_build_obj_template` 全仓库只有一个定义、一个调用点，签名里都没有 slide | `grep -rn gl_build_obj_template` → `src/glstage.c:1610`、`include/glstage.h:159`、`tools/ghostlock.c:6445` |

含义：按 §4.1 字面实现的 QEMU 变体也会把链接期 `root_user`/`init_user_ns`/`init_groups` 写进 fake cred；
P1 的 `open()`（`security/commoncap.c:101` 读 `cred->user_ns->level`）与 `shizuku_spawn_from_B()` 的
`clone(CLONE_VM|SIGCHLD)`（`tools/ghostlock.c:3677,3804` → `copy_creds` → `prepare_creds` → `get_group_info`/`get_uid`）
都会解引用它们 ⇒ QEMU 里同样是 panic，`check-routeA-a3-log.py` 的 `FORBIDDEN` 表里 `Kernel panic` 会命中 ⇒
**Phase 2 也拿不到 `RESULT: PASS`**。

因此 B1 的修法必须两边同时成立：只靠「设备侧另找 slide 通道」不够——`r6_compact_tpl_init()` 的契约变更
（增加 slide 形参 / 新增 `gl_set_slide()` 之类的注入点）在 QEMU 与设备两个变体里都必须编译并生效，
且 §6 Phase 1 的「非调试节逐字节一致」判据需要相应说明（该判据只比较**未定义** `GL_CHAIN_ROUTE_A_FAKECRED` 的构建，
所以注入点在 A3 宏内被编译掉即可继续成立）。

**建议在正文补一条 G0 门**：`G0.15 — 模板指针 slide 可得性`：
①列出 `r6_compact_tpl_init()` 的新签名与全部调用点；②给出 slide **在模板构建之前**获得的机制与失败时的 fail-closed 行为
（`g_cap_slide == 0` ⇒ 根本不构建/不 send，park before write1）；③在 QEMU 与设备两个变体各验证一次
「模板里的 `user/user_ns/group_info` 等于 `link + 实际 slide`」——最省事的验证方式是 `PERM_W1` 之前把
`g_gl_page.base + GL_CRED_OFF + 0x80/0x88/0x90` 三个值打印出来，与 `SLIDE-CHAIN` 行的算术逐一对照（无需额外 pair）。