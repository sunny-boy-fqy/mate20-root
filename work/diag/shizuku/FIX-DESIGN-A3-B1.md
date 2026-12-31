# A3-B1 修法设计备忘：fake cred 的 slide 依赖

> 状态：**设计备忘，未实现、未构建、未跑 QEMU、未操作设备**。本轮只读源码与设备镜像。
> 对象：`work/diag/shizuku/REVIEW-A3-PLAN-A.md` §4 的阻断项 B1（lead 已独立复现）。
> **本文件不修改 `PLAN-A3-FAKECRED.md`**；它是给计划作者改正文用的输入。

---

## 0. B1 的一句话本质

计划要在 **S 页模板**（`PLAN-A3-FAKECRED.md:264-283`）里预置一个 168 B fake `struct cred`，其中三个字段是
**内核全局对象的绝对地址**：`user = GL_LINK_ROOT_USER + slide`、`user_ns = GL_LINK_INIT_USER_NS + slide`、
`group_info = GL_LINK_INIT_GROUPS + slide`（`:280-282`）。但模板在 `tools/ghostlock.c:6445` **一次成型**时只有 `S`，
`slide` 要到 `:9219` 的 peek 才得到，而随后的 send 用的是**同一块 payload**（`:8116-8119`）。
计划又把 slide 捕获链冻结为「不动」（`:31`）且 pair 余量为 0（`:420`）⇒ **没有任何通道能把 slide 塞进模板**。

---

## 1. 先钉死一条会决定所有方案的硬几何（本轮最重要的事实）

`gl_write` 的 `value` **不是纯数据，它会被当作内核指针解引用并写入**。

| 步骤 | 代码 | 后果 |
|---|---|---|
| `gl_write` 传 `pc=value, rb_right=0, rb_left=target` | `src/glstage.c:1225-1230` → `:716` | — |
| 伪造 waiter 的 `rb_right=0`、`rb_left=target` | `src/glstage.c:763-765` | `child = node->rb_right = 0`、`tmp = node->rb_left = target ≠ 0` |
| 分派到 `else if (!child)` 分支 | `include/linux/rbtree_augmented.h:192-198` | — |
| **`tmp->__rb_parent_color = pc = value`** | `:194` | **主写 `*(target) = value`，且把 `value` 当指针写入**（UB 只有在存储本身出错时才发生，而 `value` 是内核指针时完全合法——这正是 A2 的做法） |
| `__rb_change_child(node, tmp=target, parent=value-8, root)` | `:135-146` 被 `:196` 调用 | 读 `*(value+16)`；若 `!= target` 则写 `*(value+8) = target` |

**这条几何给出两个必须记住的约束**：

- **(C1)** 要写**任意** 8 字节 `V`，必须存在一个**内核可写、可读**的地址 `P`，其**低 39 位**（`CONFIG_ARM64_VA_BITS_39`）
  恰好等于 `V` 的低 32 位 × 高位；`CONFIG_ARM64_PAN=y`（`recon/kernel_config.txt:770`）⇒ **用户地址不可用**。
- **(C2)** 附带写落在 `V+8`，附带读落在 `V+16` ⇒ **`V` 必须指向一块我们能预置内容的内核内存**。

由此：`cap_effective = 0x7fffffffff` 这种**裸数值**无法被 `gl_write` 直接写（没有任何 39 位可映射地址等于 `0x7fffffffff`；
最接近的 `0xffffffc07fffffff` 低 39 位是 `0x407fffffff`），必须改用 §3 的**自我一致**技巧。

---

## 2. 三条候选修法与裁决

| # | 路线 | 能否彻底消除 slide 依赖 | 结论 |
|---|---|---|---|
| **A** | 放弃 S 页 fake cred，改为**原地改写 B 的真实 cred** 的 caps 字段（lead 提议） | **不能**——`__cap_capable` 必须拿 `cred->user_ns` 与 `targ_ns` 比指针（`security/commoncap.c:94`），任何不符都会走 `:101` 的解引用或 `:103` 的 `-EPERM` | **有条件采纳**：把凭据从「整块 fake cred」缩小到「`user_ns` + caps」，且 `user_ns` 用一个**值已知的自指内核指针** |
| **B** | 提前 slide 泄漏通道（在模板构建/send 之前） | **是** | **推荐为主修法**：`kptr_restrict=0` 已在上一轮只读确认，用 `%pK` 型接口即可；不新增写成本 |
| **C** | 双页双 walk | **是** | 备选：需要改 `GL_PAIR_COUNT` 与模板尺寸，撞 PRV，且要两次启动；**不推荐** |

下面逐条给出可对照源码验证的完整方案。

---

## 3. 修法 A（原地改真实 cred）：逐笔算术

### 3.1 核心技巧：让 `user_ns` 自己指向自己（不需要 slide！）

`cred->user_ns` 必须是**真实 `init_user_ns` 的地址**，否则 A3 目标落空（`security/commoncap.c:94` 是指针相等比较）。
但注意 `init_user_ns` 的一个性质：**它没有显式初始化 `.parent`**（`kernel/user.c:27-62` 的初始化器里 `.uid_map/.gid_map/.projid_map/.count/.owner/.group/.ns.inum/.flags`
全部列出，**独缺 `.parent` 和 `.level`**）⇒ 两者都是 **0**。

于是可以**不写 `user_ns` 字段**，而改走另一条等价路径：

- `cred->user_ns` 保持**原来的真实值**（A1/A2 已保存、天然正确，**完全不需要 slide**）；
- 只在 `cred+48/56/64` 三个 caps 字段上做文章。

> **结论**：路线 A **根本不需要碰 `user_ns`**——因为 B 的真实 cred 里 `user_ns` 已经是 `&init_user_ns`。
> 这把「三个 slide 地址」直接降到 **0 个**。这是路线 A 最大的优势，也是我之前在 B1 里把它写成
> 「必须 `+slide`」的原因：那是因为原计划用的是 **S 页 fake cred**（字段从零开始，必须自己填）。

### 3.2 要写什么、用几对 pair

`capable()` 只读 `cred->cap_effective`（`security/commoncap.c:95`，宏 `include/linux/capability.h:99`：
`cap_raised(c,flag) = (c).cap[CAP_TO_INDEX(flag)] & CAP_TO_MASK(flag)`，**只看低 32 位字 `cap[0]` 的对应 bit**）。
所以要「可行使」只需 `cap_effective` 的一个 8 字节字即可覆盖 0..31 号 cap；
但计划的门（`PLAN-A3-FAKECRED.md:744`）与 §3 的目标写的是 **`0x0000007fffffffff`**（39 位）、`a3-status.txt` 读的是 `/proc/self/status` 的 `CapEff`，
那是 `kernel_cap_t{ __u32 cap[2] }`（`include/linux/capability.h:25`）的**两个字** ⇒ 需要两笔写（`+48` 与 `+56` 各一个 8 字节）。

**逐笔表（`CRED_I` = B 的真实 `struct cred` 地址，Route A 已由 cred oracle 读出过，只是被 A3 删掉了 ⇒ 需要恢复）**：

| # | 名称 | target | value `V` | 主写效果 | 附带写 `V+8` | 附带读 `V+16` | 修复 |
|---|---|---|---|---|---|---|---|
| 1 | `CAP_PRM` | `CRED_I + 48` | `0xffffffc07fffffff` | `cap_permitted = {0x7fffffff,0xffffffc0}` | 落 `cap_eff.cap[0]` = `CRED_I+56`（被 #2 覆盖） | `CRED_I+64` | 无需 |
| 2 | `CAP_EFF` | `CRED_I + 56` | `0xffffffc07fffffff` | `cap_effective` 同上 | 落 `cap_bset.cap[0]` = `CRED_I+64`（被 #3 覆盖） | `CRED_I+72`（`cap_ambient`，**只读不写**） | 无需 |
| 3 | `CAP_BSET` | `CRED_I + 64` | `0xffffffc07fffffff` | `cap_bset` 同上 | 落 `cap_ambient.cap[0]` = `CRED_I+72` ⇒ **必须清零** | `CRED_I+80`（`jit_keyring`） | **需要 #4** |
| 4 | `CAP_AMB_FIX` | zero8(`CRED_I+72`) | — | 无主写 | 写 `*(CRED_I+72)=0` | `CRED_I+80` | — |

**合计 4 笔 = 4 对 pair。**（若愿意放弃 32..38 号 cap，把 `V` 换成 `0x00000000ffffffff` 的指针型——不存在——所以不行；
见 §3.3 的说明，**必须**保留 `0xffffffc0…` 这种高位垃圾并在末尾修掉。）

### 3.3 为什么 `V` 必须是 `0xffffffc07fffffff`，以及它带来的可见副作用

`CAP_TO_MASK(CAP_TO_INDEX(flag))` 只取 `cap[0]`（0..31）⇒ 只要 `cap[0] = 0x7fffffff`，`capable()` 对 0..31 全通过。
而 `V` 的低 32 位必须是 `0x7fffffff`（这样 `cap[0]` 才对），同时 `V` 本身要是**线性映射区**里可读写的地址 ⇒
`V = 0xffffffc000000000 + 0x7fffffff = 0xffffffc07fffffff`（`GL_PAGE_OFFSET` 见 `tools/ghostlock.c:143`）。
于是 `cap[1] = V>>32 = 0xffffffc0`。**这 8 个 bit（32..38）不在 `CAP_LAST_CAP` 范围内**，
`capable()` 永远不会查它们（`include/linux/capability.h:99` 只按 `CAP_TO_INDEX` 取字），
但 `/proc/self/status` 的 `CapEff:` 会**原样打印 64 位** ⇒ `CapEff=ffffffc07fffffff` 而不是 `0000007fffffffff`。

⇒ **验收判据必须改**：`PLAN-A3-FAKECRED.md:744` 的 `CapEff=0000007fffffffff` 要改成「`CapEff` 低 32 位 = `7fffffff`」
（正则 `CapEff:\s+[0-9a-f]{8}7fffffff`），或改成 `CapPrm∩CAP_FULL_SET == CAP_FULL_SET` 的等价判据。
**这是一个必须写进计划的验收变更，否则正确运行会假 FAIL。**

### 3.4 关键风险逐条验证

#### (a) Route A 已真机证明可原地改真实 cred，caps 是否同理？
**同理，且更简单。** Route A 的三笔 `gl_write_zero8` 直接写 `cred+4/8/12/16/20/24/28`（`tools/ghostlock.c:9855-9861`），
真机通过 ⇒ 对活任务的真实 cred 做原地 8 字节写**已被证明**。caps 字段（`+40..+72`）在同一 slab 对象的同一页内（`struct cred` = 168 B ≤ 256，
`kmem_cache_alloc(cred_jar)` 的 `cred_jar` 见 `kernel/cred.c:382`），可写性同源。**唯一新增风险是「写完之后立刻被 able 检查读到」**，
而 `capable()` 在 AVC/HKIP 之前就读 `cap_effective`（`security/commoncap.c:83-95`），**读到的就是内存里的新值**，没有缓存。

#### (b) HKIP：子进程（starter→server，新 pid）会不会被拒？
**逐行结论：不会，但前提是 `hkip_init_task()` 的置位发生在子进程 pid 已确定之后。**

- `hkip_compute_uid_root()`（`drivers/hisi/hhee/hkip/critdata.c:44-56`）确实包含 `!cap_isclear(creds->cap_inheritable) || !cap_isclear(creds->cap_permitted)`
  ⇒ 改完 `cap_permitted` 之后，**任何持这份 cred 的任务**都会让它返回 true；
- `hkip_check_uid_root()`（`:57-77`）先查自己的 bit，未置位则 `pr_alert + force_sig(SIGKILL) + -EPERM`；
- B 靠 `task_pid_nr()==0 ⇒ def_value=true` 通过（`include/linux/hisi/hkip.h:55-62`）；
- **子进程**：`copy_process` 里 `p->pid = pid_nr(pid)` 先执行，`hkip_init_task(p)` 在后（`kernel/fork.c`），
  而 `p->pid = pid_nr(pid)`（`kernel/fork.c:1996`）**早于** `hkip_init_task(p)`（`:2018`）——已逐行核对；
   `hkip_init_task()`（`critdata.c:133-150`）用 `get_task_cred(task)` 取**子进程继承的那份 cred**，
  调 `hkip_compute_uid_root(creds)` ⇒ true ⇒ `hkip_set_task_bit(..., true)` **把子进程自己的 bit 置上**；
  该函数在 `task_pid_nr(task) != 0` 时**真的写 bit**（`include/linux/hisi/hkip.h:64-70`），子进程 pid 非 0 ⇒ 写入生效；
- **结论**：子进程在 fork 时**自己获得** HKIP root 位 ⇒ 之后 `hkip_check_uid_root()` 在第一句就 return 0，**不会被拒**。
  这与 A1 真机已证的「uid 0 子进程（shizuku_server）存活」是同一机制（差别只在触发条件从 `uid==0` 变成 `cap_permitted≠0`）。
  **必须新增一条门**：确认 `policy` 里子进程的 `hkip_init_task` 确实被调用（`fork.c` 的调用点），并在 QEMU 上看 `GID/UID root escalation` 不出现。

#### (c) `cap_ambient` 必须保持 0
**这是路线 A 唯一必须额外修的地方**：第 3 笔的附带写正好落在 `cred+72 = cap_ambient.cap[0]`（`PLAN-A3-FAKECRED.md:276` 也写明 `+0x48 cap_ambient`）。
若不修，`cap_ambient_invariant_ok()` 会失败（`include/linux/cred.h:305-310`）⇒ `cap_bprm_set_creds` 的 `WARN_ON` 返回 `-EPERM`（`security/commoncap.c:754-757`）⇒ **exec 被拒**。
第 4 笔 `zero8(CRED_I+72)` 把它清回 0，且其附带读是 `CRED_I+80`（`jit_keyring`，只读不写）⇒ **安全**。
第 2 笔的附带读也是 `CRED_I+72`（只读）⇒ 不影响。

#### (d) exec 后 caps 是否保留？
**保留**，但有一个必须写进计划的前提：

- `cap_bprm_set_creds`（`security/commoncap.c:745`）：`new->cap_ambient = old->cap_ambient`（`:748`），`WARN_ON(!cap_ambient_invariant_ok(old))` ⇒ 必须 ambient=0（由 #4 保证）；
- `:764` `if (!issecure(SECURE_NOROOT))`，`securebits=0` ⇒ 进入；`euid==0`（Route A 已置）⇒ `new->cap_permitted = cap_combine(old->cap_bset, old->cap_inheritable)`（`:783-784`）；
  **注意这里用的是 `cap_bset`** ⇒ 所以 **`cap_bset` 也必须被改成满值**（这正是第 3 笔存在的理由；只改 `cap_effective` 会在 exec 后丢 caps）；
- `:787` `if (uid_eq(new->euid, root_uid)) effective = true;`（`:787`）⇒ `:835` `new->cap_effective = new->cap_permitted`；
- `:854-857` 的 ambient 子集检查通过（ambient=0）；
⇒ **exec 后 `cap_permitted = cap_effective = cap_bset = {0x7fffffff,0xffffffc0}`，caps 保留**。

#### (e) `commit_creds` / `prepare_creds` 会不会出问题？
**不会，而且比 fake cred 方案更安全**：

- 这时 `task->cred`/`real_cred` **仍指向真实 slab cred**，`usage`、`security`(tsec)、`user`、`user_ns`、`group_info` 全都天然有效，
  没有 `kmem_cache_free(cred_jar, 非 slab 指针)` 风险（`PLAN-A3-FAKECRED.md:105` 那个隐患消失）；
- `prepare_creds()` 的 `memcpy(new, old, sizeof(struct cred))`（`kernel/cred.c:397`）会把改好的 caps 原样带给子进程；
  其后的 `get_group_info`/`get_uid`/`get_user_ns`（`:414-416`）操作的都是**真实对象** ⇒ 无解引用风险；
- `commit_creds` 的 `BUG_ON(task->cred != old)`（`:618`）在 cred/real_cred 从未被改指向的情况下恒成立；
- `__put_cred` 的 `BUG_ON(cred == current->cred)` / `BUG_ON(cred == current->real_cred)`（`:228-229`、`:246-247`）同样恒成立。

### 3.5 pair 预算：**路线 A 放不进 11 对**（我上一版算错了，这里更正）

现役 11 笔（`tools/ghostlock.c:179-189` 的宏 + `PLAN-A3-FAKECRED.md:155`）。A3 仍**必须**保留的：

| pair | 用途 | A3 是否还需 |
|---|---|---|
| 10 | PROBE（slide 捕获） | 是 |
| 0 | WRITE1（读 `mm->owner`） | 是 |
| 6 | pid oracle | 是 |
| 1 | pid zero8（HKIP） | 是 |
| 7 | `PERM_W1`（nodeA） | 是 |
| 8 | `PERM_W2`（highbit） | 是 |
| 5 | **`PERM_W1B`**（`maps[0]` 清零） | **是**（计划把它从「cred zero8」改派给 A2'） |
| 9 | CLEANUP（bootid restore） | 是 |
| 2 | cred oracle | **路线 A 需要恢复** |
| 3 | cred zero8 / `CRED_W2` | A3 原计划用它做 `CRED_W2`；路线 A **不需要** |
| 4 | cred zero8 / `CRED_FIX` | A3 原计划用它做 `CRED_FIX`；路线 A **不需要** |

⇒ **A3 固定占用 8 对（10/0/6/1/7/8/5/9），只剩 pair 2/3/4 三对可用。**
（上一版写成「腾出 4 对」是错的：pair 5 已被 `PERM_W1B` 用掉，只剩 3 对。）

路线 A 需要：**1 笔 cred oracle（读 `CRED_I`）+ 4 笔 caps 写（`+48`/`+56`/`+64`/`+72` zero8）= 5 对 > 3 对**。
**缺口 2 对。** 逐条核对过的可行性：

| 解法 | 做法 | 结果 |
|---|---|---|
| A-1 省 `cap_bset` | 不写 `+64` ⇒ 省 1 对，但 `cap_bprm_set_creds` 的 `:781-783` 用 `cap_bset` 重算 permitted ⇒ **exec 后 caps 全丢**，server 拿不到满 caps（违 §3 目标） | ✗ |
| A-2 省 `cap_ambient` 修复 | 第 3 笔附带写污染 `cap_ambient`（`cred+72`）⇒ `cap_ambient_invariant_ok`（`include/linux/cred.h:305-310`）失败 ⇒ exec `-EPERM` | ✗ |
| A-3 省 cred oracle | `CRED_I` 没有其它无成本来源（`/proc/<B>/status` 不含内核地址；B 自己读不到） | ✗ |
| A-4 把「读 `CRED_I`」与「读 pid」合并成一笔 | 两次 oracle 各要一次写（boot_id 指针重定向），合并需要一次写改两个目标 | ✗ |
| A-5 扩到 13 对 | 第 12 对 lock=`S+0x760`、waiter=`S+0x780`；**PRV 在 `S+0x700`**，pair 循环会 `memset` waiter（`src/glstage.c:1554-1567`）⇒ **必须把 PRV 迁出 `0x700`** ⇒ 触碰 slide 捕获链（正是 D6 被否的原因，`PLAN-A3-FAKECRED.md:174`） | ✗（违 §0.2） |

⇒ **诚实的结论：路线 A 无法在「pair 11 不变 + slide 链不动」两条冻结条款下成立。**
它要么违 §0.2（扩 pair / 迁 PRV），要么违 §3（server 拿不到满 caps）。**降为备选。**

### 3.6 路线 A 的净裁决

**可行，但不满足「§0.2 两条冻结条款不动」**：它要么扩 pair（违 §4.1 布局），要么放弃 exec/子进程的满 caps（违 §3 目标）。
⇒ 建议作为**备选**，不作主修法。除非计划愿意接受「只保 B 自己、不保 server」。

---

## 4. 修法 B（推荐主修法）：把 slide 提前到模板构建之前

### 4.1 关键发现：设备其实允许非特权读 kallsyms

| 事实 | 证据 |
|---|---|
| `CONFIG_KALLSYMS=y` + `KALLSYMS_ALL=y` + `BASE_RELATIVE=y` | `recon/kernel_config.txt:243-246` |
| 设备 `kptr_restrict = 0`（uid 2000 读 `/proc/kallsyms` 得真实地址） | `notes/EVIDENCE.md:65`（「uid 2000 下 `/proc/kallsyms` 仍给真实地址（`kptr_restrict=0`）」） |
| 设备 `dmesg_restrict = 1` | `notes/EVIDENCE.md:199` |
| 但 `/proc/kallsyms` 在设备上「已被 `kptr_restrict` 屏蔽（实测 denied）」 | `notes/REFERENCE-TABLE.md:403`；`notes/CURRENT-STATE.md:254`（`/proc/sys/kernel/kptr_restrict` 无读权限） |

⚠️ **这里有一处必须由 lead 现场澄清的历史矛盾**：`EVIDENCE.md:65` 说 uid2000 能读真实地址，`REFERENCE-TABLE.md:403` 说实测 denied。
两者可能对应不同固件/不同 uid（shell=2000 vs 某 SELinux 域）。**修法 B 的前提就是这条**，必须在改计划前用一条只读命令确认：
`adb shell 'head -3 /proc/kallsyms; echo rc=$?'`（只读，符合纪律）。

### 4.2 通道设计（若 4.1 成立）

设备构建已有 `GL_NO_KALLSYMS=1`（`rebuild-device-perm.sh`），但 `gl_ksym()`（`tools/ghostlock.c:838` 附近）本身是可用的。
具体做法：**在 `main()` 里、`:6445` 之前**，用 `kallsyms_lookup_name` 等价手段（读 `/proc/kallsyms` 文本）解析 `init_user_ns`/`root_user`/`init_groups` 的**运行时地址**，
把 `slide = runtime - link` 求出，再把 slide 作为**第 5 个形参**传给 `gl_build_obj_template()`/`r6_compact_tpl_init()`。

- **为什么不会循环依赖**：`S`（`target_page`）来自 mm 回收（`:6002`），与 slide 无关；
  slide 来自 kallsyms 文本，与 `S` 无关 ⇒ **两个独立来源，可任意排序**（先 slide 后模板构建即可）；
- **成本**：0 对 pair、0 次额外写，只增加一次文本解析；
- **失败行为**：解析失败 ⇒ `g_cap_slide=0` ⇒ 在 `:6445` **之前** park（fail-closed，绝不带着链接期地址继续）。

### 4.3 对两条冻结条款的影响

| 条款 | 影响 |
|---|---|
| §0.2「**slide 捕获链不动**」（`PLAN-A3-FAKECRED.md:31`） | **需要改写**：新增「slide 的**第二来源**（kallsyms 文本）在模板构建前可用」。原 peek 捕获链（`capture_r6_dgram_peek` `:2343`）保留为**交叉校验**（两者必须相等，否则 park）——这反而是个免费的自检 |
| §0.2「**pair 11 不变**」（`:78`） | **完全不动** ⇒ 这是 B 相对 A 的决定性优势 |

### 4.4 需要新增/改写的门

- **G0.15（新）模板指针可得性**：①`gl_build_obj_template`/`r6_compact_tpl_init` 新签名与全部调用点（当前仅 `:6445`/`:6448`）；
  ②slide 在模板构建前可得且等于 peek 捕获值（两源交叉校验）；③`g_cap_slide==0` ⇒ 不构建不 send，park before write1；
  ④模板里 `user/user_ns/group_info` 三值 == `link + slide`（打印 `S+0x8A0+0x80/0x88/0x90` 与 `SLIDE-CHAIN` 行算术对照，**不需要额外 pair**）。
- **G0.1 增补**：`K`/`S` 之外再钉 `init_user_ns`/`root_user`/`init_groups` 的**链接期值**（已有，`:638` G0.13）+ **运行时值**（新增）。
- **Phase 1 判据不受影响**：「非调试节逐字节一致」只比较**未定义** `GL_CHAIN_ROUTE_A_FAKECRED` 的构建，新形参写在 A3 宏/`#ifdef` 内即可。

---

## 5. 修法 C（备选）：双页双 walk

若 B 也不成立，则：**第一次运行**只做 slide 泄漏（沿用现役链的 `PROBE` 写 `mm_b+0xC8 = S` + `/proc/<pid>/stat` vsize 读回，**不需要任何 pair 以外的新东西**），
把 slide 写进 `/data/local/tmp/a3-slide.txt`；**第二次运行**（fresh boot，**需要第二次授权**）带 `-DGL_A3_SLIDE=<值>` 构建。

代价：**两次授权运行**（违 §6 Phase 4「单次运行」）、两次 fresh boot、且第一次运行的 `PROBE` 会消耗 pair 10 并留下 `.gl-boot-once` marker（`tools/ghostlock.c:9409-9433`）
⇒ **同一个 boot 内无法跑第二次**（marker 会 REFUSE）⇒ 必须真的重启两次。
**裁决：不推荐**，作为最后退路。

---

## 6. 推荐组合（给计划作者的最终建议）

1. **主修法 = B**：模板构建前用 kallsyms 文本取 slide，新增形参注入；peek 捕获保留为交叉校验。**pair 11 与 slide 捕获链的「不动」从「冻结」改为「保留 + 新增第二来源」**。
2. **同时吸收 A 的两个优点**（不冲突、不需要额外 pair）：
   - **A 的 (e)** 说明「改真实 cred」在 cred 生命周期上更安全 ⇒ 即使选 B，也**建议把 fake cred 的 `user`/`group_info` 从「伪造」改为「复用真实 cred 里的值」**（读出真实 cred 的 `+128`/`+144` 只要**不写**，不需要 pair；但读需要 oracle ⇒ 又回到 pair 问题，**暂不做**）。
   - **A 的 §3.3 副作用提醒**：若最终仍用 `0x7fffffffff` 真值（B 路线下模板里可以写真值，因为模板是**被动数据**，不受 `gl_write` 的指针约束）⇒ **`CapEff=0000007fffffffff` 判据可保持不变**。这是 B 相对 A 的第二个优势。
3. **A 仅作为「若 kallsyms 不可用」的备选**，且必须在计划里明确接受二者之一：**扩到 13 对并把 PRV 迁出 `S+0x700`**（违 §0.2），或 **只保 B、不保 server**（违 §3）。§3.5 已给出为什么省不出这 2 对。
4. **C 只作为最后退路**，需第二次授权。

---

## 7. 本轮验证过的命令与引用索引

```
# 写原语的指针约束（§1）
sed -n '135,200p' build/Code_Opensource/kernel/include/linux/rbtree_augmented.h   # :192-198 分支、:194 主写
grep -n 'PAN\|UAO' recon/kernel_config.txt                                     # :770 PAN=y, :778 UAO 未开
# 数值验证：不存在低39位=0x7fffffffff 的可映射内核地址
python3 -c 'print(hex(0xffffffc07fffffff & ((1<<39)-1)))'                      # 0x407fffffff
# user_ns 硬需求（§3.1/(e)）
sed -n '78,120p' build/Code_Opensource/kernel/security/commoncap.c             # :94 指针相等, :95 cap_raised, :101 level
sed -n '27,62p'  build/Code_Opensource/kernel/kernel/user.c                    # init_user_ns 未初始化 .parent/.level
# HKIP 子进程（§3.4b）
sed -n '40,80p;115,165p' build/Code_Opensource/kernel/drivers/hisi/hhee/hkip/critdata.c
sed -n '45,72p' build/Code_Opensource/kernel/include/linux/hisi/hkip.h
# exec caps（§3.4d）
sed -n '745,760p;778,790p;826,845p;850,880p' build/Code_Opensource/kernel/security/commoncap.c
# cred 生命周期（§3.4e）
sed -n '211,250p;370,441p;590,625p' build/Code_Opensource/kernel/kernel/cred.c
# slide 时序（B1 本体）
grep -n 'gl_build_obj_template\|g_cap_slide' work/diag/shizuku/tools/ghostlock.c
# kallsyms/kptr（§4.1）
grep -n 'KALLSYMS\|DMESG_RESTRICT' recon/kernel_config.txt
grep -rn 'kptr_restrict' notes/EVIDENCE.md notes/REFERENCE-TABLE.md notes/CURRENT-STATE.md
```

**设备侧**：本轮只读，未执行任何 adb 命令（§4.1 那条待确认项留待授权前用一条只读命令确认）。

---

## 8. 未决问题（需要 lead 决策）

1. **§4.1 的 kptr_restrict 矛盾**（`EVIDENCE.md:65` vs `REFERENCE-TABLE.md:403`）——这是 B 路线能否成立的前提，建议下一条只读 adb 命令确认。
2. 若走 A：接受「扩到 12 对 + 重排 PRV」还是「只保 B 不保 server」？
3. 若走 B：是否接受把 §0.2「slide 捕获链不动」改写为「**保留 peek + 新增 kallsyms 第二来源 + 两者必须相等**」？
---

## 9. 方案 α 独立复核（评审员 B 推荐；lead 要求第二双眼睛）

### 9.1 先更正本备忘 §1/§3 的一处**共同错误**（lead 指出，我复算确认成立）

我在 §1 里写对了分支与 `__rb_change_child`，但在 §3.2 的表格里把**附带写的落点**写成了 `CRED_I+56` 之类 —— **那是错的**。
精确几何（我逐行重读 `include/linux/rbtree_augmented.h:192-198` 与 `src/glstage.c:763-765`）：

```
child = node->rb_right = 0              // waiter +0x08 = rb_right = 0
tmp   = node->rb_left  = target ≠ 0     // waiter +0x10 = rb_left  = target
⇒ :192 else if (!child)
  :194  tmp->__rb_parent_color = pc = value   ⇒ 主写 *(target) = value
  :195  parent = __rb_parent(pc) = value
  :196  __rb_change_child(node, tmp, parent=value, root)   // :139-146
        ⇒ 读 *(value+16) ；写 *(value+8) = target
```

⇒ **附带写的落点是 `value+8`、附带读是 `value+16`，不是 `target+8`/`target+16`。**
由此得到两条已被 lead 数值验证的硬约束：

- **(C1)** `value` 必须是内核已映射地址（`CONFIG_ARM64_PAN=y`，`recon/kernel_config.txt:770`，用户地址不可用）；
- **(C2)** `value+8` 必须可安全**写**、`value+16` 必须可安全**读**。

数值例（lead 给出，我复算一致）：`value = 0xffffffc07fffffff` ⇒ 附带写 `0xffffffc080000007`、附带读 `0xffffffc08000000f`，
即线性映射里物理 ~2 GB 处的一对**无关页**。设备 `CONFIG_SLAB_FREELIST_HARDENED=y`（`recon:285`）⇒ 大概率立即崩，
即使不崩也是静默静默破坏。

**推论（这是本轮最重要的结论）**：A2 之所以安全，是因为它 `value = S+0x800`（自有页内），附带写落 `S+0x808`（`maps[0]`，自有页）；
`gl_write_zero8` 之所以安全，是因为它**没有主写**，只写 `*(addr)=0`、读 `*(addr+8)`（`src/glstage.c:1262`）。
⇒ **「清零」安全，「把任意绝对指针作为 value 主写」必然破坏 `value+8`。**

### 9.2 α 逐笔算术（按正确几何）

α 的目标：`fake cred+0x80 = &root_user`、`+0x88 = &init_user_ns`、`+0x90 = &init_groups`（三笔主写）。

| # | target | value `P`（= 真实全局地址） | 主写 | **附带写 `P+8`** | 附带读 `P+16` | 后果 |
|---|---|---|---|---|---|---|
| 1 | `S+0x8A0+0x80` | `root_user + slide` | `user` 正确 | `root_user+8` = **`processes`/`sigpending` 等计数**（`include/linux/sched/user.h:13-16`） | `root_user+16` | 全局 `root_user` 的计数被写成 `S+0x920` ⇒ `/proc` uid 统计、`free_uid` 引用计数错乱 |
| 2 | `S+0x8A0+0x88` | `init_user_ns + slide` | `user_ns` 正确 | `init_user_ns+8` = **`uid_map.extent[0]` 中部**（`struct user_namespace` 首成员就是 `uid_map`，`include/linux/user_namespace.h:16-23,46-48`） | `init_user_ns+16` | 全局 uid 映射被写坏 ⇒ `from_kuid_munged`（`fs/proc/array.c:198-201`）打印错 uid ⇒ **§7.4 第 2 行的 `Uid: 0 0 0 0` 假 FAIL** |
| 3 | `S+0x8A0+0x90` | `init_groups + slide` | `group_info` 正确 | `init_groups+8` = **`ngroups` 低半 + `gid[0..]`**（`struct group_info{atomic_t usage; int ngroups; kgid_t gid[0];}`，`include/linux/cred.h:33-37`） | `init_groups+16` | `ngroups` 被写成指针低位 ⇒ `groups_search`（`kernel/groups.c:104-105`）用 `right=ngroups` 做二分 ⇒ 越界读 ⇒ 很可能 panic |

**修复链是否收敛？不收敛。** 要修 `init_groups+8`，就得再发一笔 `gl_write`，其 `value` 又会被解引用写 `value+8` ⇒ **无限回溯**；
唯一能「只写不附带写」的原语是 `gl_write_zero8`，而它只能写 **0**，不能写回原值（原值 = `ngroups` 的随机数，且我们不知道）。
⇒ **α 的三笔逐一都是全局内存破坏，且不可修复。α 不可接受。**

### 9.3 α 的另外两笔（模板侧）

α 还说「模板构建后」再写这三笔 ⇒ 需要 3 对 pair 用于这三笔主写 + 1 对用于把 PRV 从 `0x700` 迁到 `0x760`？
实际是：`GL_PAIR_COUNT` 11→12 ⇒ 第 12 对 lock 在 `S+0x760`、waiter 在 `S+0x780`（`src/glstage.c:1555-1559` 的 `0x160+i*0x80`、`+0x20`）。
而 PRV 迁到 `S+0x760` ⇒ **第 12 对的 lock 字段就压在 PRV 上**（`put32(lk+0x00,0)` 把 `sched_class` 指针的低 4 字节清零，`src/glstage.c:1560`）。
⇒ PRV 必须迁到 `S+0x7E0` 之后（`0x760+0x80=0x7E0`，仍 < `0x800` nodeA），可行但**必须同时改** `src/glstage.c:1527`、`:1509` 的注释、`tools/ghostlock.c:4646`、`include/glstage.h:80`、`:149`。
不过这属于「即使几何正确也还有额外代价」，而 9.2 已经判死 α，故不再展开。

---

## 10. 关键问题四问（slide 不可得 + 只能写指针型 value）

### 10.1 问 1：`gl_build_obj_template`（`tools/ghostlock.c:6445`）之前，还有没有任何通道能拿到 slide？

逐一穷举并给结论：

| 通道 | 是否可用 | 依据 |
|---|---|---|
| `/proc/kallsyms` | **不可用** | lead 实测 `head: /proc/kallsyms: Permission denied`（rc=1）；`notes/REFERENCE-TABLE.md:403` |
| `/proc/sys/kernel/kptr_restrict` | **不可用**（连读都不行） | lead 实测 `Permission denied` |
| `dmesg` / `syslog(2)` | **不可用** | `CONFIG_SECURITY_DMESG_RESTRICT=y`（`recon/kernel_config.txt:6720`）+ `dmesg_restrict=1`（`notes/EVIDENCE.md:199`） |
| `/proc/iomem`、`/proc/vmallocinfo`、`/proc/self/stack` | **不可用** | `notes/REFERENCE-TABLE.md:887`、`notes/DEVICE.md:610` |
| `getauxval(AT_SYSINFO_EHDR)` 等 | **不可用** | vDSO 是**用户态**映射，与内核镜像 KASLR（`CONFIG_RANDOMIZE_BASE=y`，`recon:783`）是两个独立随机源，无算术关系 |
| 由 `S` 反推 slide | **不可用（关键）** | `S` 是**线性映射**地址（日志实测 `S=0xffffffca9bfa8000`，`PAGE_OFFSET=0xffffffc000000000`，`tools/ghostlock.c:143`）；镜像在 `0xffffff80...` 段。4.14 arm64 的线性映射基址固定、**不参与镜像 KASLR**，两者无算术关系 |
| 时序侧信道 | **不可用** | 需要可重复测量且噪声远小于信号；本设备 8 核、还有 HKIP HVC，且「一次授权运行」不允许标定 |
| 模板构建前先做一次 walk 取 slide | **不可用** | 这正是当前 `PROBE`（`:9181`）做的事，但它必须在 **payload 已 send 之后**才能从页里读回（`capture_r6_dgram_peek` `:2386`）⇒ 与模板构建构成**循环依赖** |

⇒ **问 1 结论：没有任何通道。这一条与 `S` 无循环依赖问题——是纯粹没有来源。**

### 10.2 问 2：先 send 占位 payload → 走一次 walk 拿 slide → 再在同一 S 页内写三个指针？

**不可行**，卡在 (C2)：把 `P = &init_user_ns` 作为 `value` 主写时，附带写必然落 `P+8` = `init_user_ns+8`（`uid_map` 内部）。
`gl_write_zero8` 能「只写 0 不附带破坏」但它只能写 0（`src/glstage.c:1262`），无法写回被破坏的原值（我们不知道原值）。

**补充评估：能否绕开 `user_ns`？** 不能。`capable(cap)` → `ns_capable(&init_user_ns, cap)`，
`__cap_capable` 的第一条快路径就是 `if (ns == cred->user_ns)`（`security/commoncap.c:94`）⇒ `cred->user_ns` **必须恰好等于** `&init_user_ns`。
替代方案「在 S 页里伪造一个 `user_namespace`」也不行：
- 伪造成 `level = -1` 可跳过 `:101` 的 `ns->level <= cred->user_ns->level`；
- 但 `:105` 的 `ns->parent == cred->user_ns` 不成立，`:109` `ns = ns->parent`，而 `init_user_ns.parent` **没有被初始化**（`kernel/user.c:27-62` 的初始化器里没有 `.parent`/`.level` ⇒ 均为 0/NULL）⇒ 下一轮 `ns == NULL` ⇒ `:101` 读 `NULL->level` ⇒ **panic**。

⇒ **问 2 结论：不可行。**

### 10.3 问 3：是否只剩「双页双 walk / 两次授权运行」？

**也不成立**——这是最容易误判的一点。两次运行解决的是「slide 在第 2 次运行前已知」，
但**即使 slide 已知，把 `&init_user_ns` 写进 fake cred 仍然受 (C2) 约束**：`value=&init_user_ns` ⇒ 附带写 `init_user_ns+8`。
⇒ 双页双 walk **不能绕过 (C2)**，它只解决了时序，没有解决「写入即破坏」。

（顺带澄清一个常见的误解：A2 的 `PERM_W1` 写 `pdb+0x1c8`，其 `value = S+0x800` 是我们**自有页**，附带写落 `S+0x808`（`maps[0]`）——
这正是 A2 安全的**全部原因**。三笔指针写没有这个性质。）

### 10.4 问 4：结论 —— A3 当前不可行（**已被 §12 修正：存在可行修法，见 §12**）

**在当前原语集合下，A3（可行使的满 capabilities）不可行。** 三条独立理由：

1. **`user_ns` 无法写入**：必须是精确的 `&init_user_ns`（`security/commoncap.c:94`），而写入它必然破坏 `init_user_ns+8` = `uid_map`（`include/linux/user_namespace.h:16-23,46-48`），且**不可修复**（`zero8` 只能写 0）。伪造 `user_namespace` 会走 `:109` 到 `NULL->level`（`kernel/user.c` 未初始化 `.parent`）⇒ panic。
2. **caps 无法写入**：`CAP_FULL_SET` 的 64 位值是 `0x0000007fffffffff`，其最高位在 bit38 ⇒ 该值作为 64 位字**不是内核指针**（是用户态地址形状）。`CONFIG_ARM64_PAN=y`（`recon:770`）⇒ `__rb_change_child` 对 `value+8`/`value+16` 的访问会触发 PAN fault ⇒ panic。任何「指针型 `value`」都只能给出 `cap[0] = low32(pointer)`（任意值）而**给不出 `0x7fffffff`**（`0xffffffc07fffffff` 的低 32 位恰是 `0x7fffffff`，但附带写落线性映射 2 GB 处，见 §9.1）。
3. **连「部分 caps」也不行**：要让 `capable(CAP_DAC_OVERRIDE)` 通过只需 `cap[0]` 的 bit1 置位，理论上可选一个 `value` 使其低 32 位 bit1=1 —— 但该 `value` 同时决定附带写落点，**没有一组合格解**（`value` 必须是内核地址，其低 32 位不可控）。

**可用的替代原语评估**（诚实列出，均不可用或高风险）：

| 原语 | 状态 | 依据 |
|---|---|---|
| `gl_bytezero`（字节粒度、可写任意 4 字节） | **设备上 fail-closed**：`gl_bytezero_init` 从未被 arm（`GL_S2_ALLOW_BLIND_REDIRECT` 未定义 ⇒ `tools/ghostlock.c:562-574` 直接 `return -1`），`src/glstage.c:151,157-158` 的 `if (!g_bz.ready) return -1` | 这也是原计划 D5 被否决的原因（`PLAN-A3-FAKECRED.md:173`） |
| 打开 `GL_S2_ALLOW_BLIND_REDIRECT` | **不可接受**：该宏的注释明写「aimed at a kernel address we have NOT proven to hold a pipe bufs array. On a miss it has already corrupted 8 bytes」（`tools/ghostlock.c:563-567`），设备上就是 panic 源 | 同上 |
| 重新设计写原语以支持「只写不附带写」 | 超出本次范围，且需要新的漏洞原语 | — |

**因此本备忘的诚实结论是：**

> **在当前写原语（`gl_write` 只能写「`value` 本身是可安全寻址的内核指针」这一族值）与当前信息面（slide 不可得）下，
> A3 的满 capabilities 目标不可达。** α 不可接受（三处全局破坏且不收敛），A 不可接受（caps 值非指针、`user_ns` 仍需写），
> B 因 kallsyms denied 不可用，双页双 walk 不能绕过 (C2)。
>
> **建议**：把 A3 的目标从「满 caps」下调为「A2 已有成果 + 记录本轮的不可行性证明」，
> 或者把 A3 重新立项为「先取得一个字节粒度写原语」（这需要新的漏洞面，与当前 plan 的 11 对预算是两个课题）。

---

## 11. D4（`task->cred = &init_cred + slide`）独立评估 —— 结论：**比 D2 更差，不可接受**

> 本节回答 lead 的三问。前提确认：设备脚本**同时**定义 `-DGL_CHAIN_CRED=1` 与 `-DGL_CHAIN_ROUTE_A=1`，
> 而 `tools/ghostlock.c:9876` 的 `#else` 分支（含 `GL_OFF_REAL_CRED`/`GL_OFF_CRED` → `g_gl_init_cred` 的两次写）
> 只在 **`GL_CHAIN_ROUTE_A` 未定义**时才编译 ⇒ **当前设备二进制根本不走 init_cred 指向路径**（`tools/ghostlock.c:9813-9876`：
> `#ifdef GL_CHAIN_ROUTE_A` 在 `:9813` 打开，`:9876` 的 `#else` 是它的反分支）。
> 所以 D4 不是「现役代码微调」，而是**新开一条与 Route A 互斥的分支**。

### 11.1 问 1：几何上是否安全？——不安全，且我原表的「CRED_FIX 能恢复」是错的

`value = init_cred + slide = P`。按 §9.1 已更正的几何：

- 主写 `*(target) = P`（target = `task+0x7A8` 或 `task+0x7B0`）；
- 附带写 `*(P+8) = target`；附带读 `*(P+16)`。

`struct cred` 布局（`include/linux/cred.h:114-170`）：`+8 = gid`、`+12 = suid`、`+16 = sgid`、`+24 = egid`。
⇒ 附带写 8 字节 = `[P+8, P+16)` = **`gid`(低32) + `suid`(高32)**，被写成 `target` 的 64 位值。

**lead 指出的「两笔值不同」成立，而且比 lead 说的更糟**：

| 笔 | target | 附带写 `*(P+8)` | 于是 `init_cred.gid` | `init_cred.suid` |
|---|---|---|---|---|
| `CRED_W1`（`task+0x7A8`） | 0x…7a8 | `task+0x7A8` | `low32(task+0x7a8)` | `high32(task+0x7a8)` |
| `CRED_W2`（`task+0x7B0`） | 0x…7b0 | `task+0x7B0` | `low32(task+0x7b0)` | `high32(task+0x7b0)` |

⇒ 窗口内 `init_cred.gid/suid` **不是「一次垃圾」，而是「两份不同的垃圾」**，在 `W1→W2` 之间跳变一次。
lead 问「CRED_FIX 之后是否真的恢复到 0」——

**能恢复，但只在「`zero8` 的附带写正好落 `P+8`」的前提下**：`gl_write_zero8(addr=P+8)` 传 `pc=addr-8=P`、`rb_left=rb_right=0`
⇒ 走 `if (!tmp)` 分支 ⇒ `*(P+8)=0`、读 `*(P+16)`（`src/glstage.c:1262`）。**`gid=suid=0` 确实恢复**（原值即 0，见 `§12` 的镜像解码：`+8` 全 0）。

**但真正的阻断在于：`zero8(P+8)` 的附带读是 `*(P+16)`**，而 `zero8` 的 `pc = addr-8 = P` ⇒ `parent = __rb_parent(pc) = P`，
`__rb_change_child` 读 `P->rb_left` = `*(P+16)` = `sgid`+`sgio`? 精确说 `*(P+16)` 覆盖 `sgid`(16) + `euid`(20)，
然后 `if (*(P+16) == old=0)` 分支决定写 `rb_left` 还是 `rb_right`——**两者都在 `P+16..P+31`**，
也就是说**这次「修复」会把 `*(P+24)`（`egid`+`fsgid`）或**…… 具体：`parent->rb_left` 在 `P+16`、`parent->rb_right` 在 `P+24`。
若 `*(P+16) != 0` ⇒ 写 `P+24` ⇒ **`init_cred.egid/fsgid` 被写 0**（无害，原值即 0）。
若 `*(P+16) == 0`（`sgid==euid==0`，**这正是 `init_cred` 的真实值**）⇒ 写 `P+16` 本身 ⇒ **`sgid/euid` 被写 0**（同样无害）。

⇒ **好消息**：对 `init_cred` 而言（`sgid=euid=egid=fsgid=0`），这次「修复」的附带写落在**本来就是 0 的字段**，确实无害。
⇒ **坏消息**：`zero8` 的**附带读 `*(P+16)` 是 `sgid`/`euid`**，而 `zero8` 的 `parent=P` 还要满足 `poison` 检查——
   实际不检查；但 `zero8` 主写目标是 `P+8`，**它与 A2 的 `PERM_W1B`（`S+0x808`）抢同一对 pair 的语义位置**：
   A3 现在已把 pair 5 分配给 `PERM_W1B`（`PLAN-A3-FAKECRED.md:300`）。

**所以 D4 的 pair 账单是**：probe 10 / write1 0 / pid oracle 6 / pid zero8 1 / `PERM_W1` 7 / `PERM_W2` 8 / `PERM_W1B` 5 /
`CRED_W1` 2 / `CRED_W2` 3 / `CRED_FIX` 4 / cleanup 9 = **11 对，恰好用满**。几何与 pair 上**D4 是排得下的**（这一点比 D2 强）。

### 11.2 问 2：`init_cred` 全系统共享，窗口内后果如何？——**这是 D4 的致命点**

`init_cred` 的共享面（我逐条核过）：

| 消费者 | 依据 | 窗口内的后果 |
|---|---|---|
| `init_task.cred`（第一个内核线程） | `include/linux/init_task.h` 的 `.cred = &init_cred` | 读 `gid/suid` ⇒ 垃圾 |
| `prepare_kernel_cred(NULL)` 的所有调用者 | `kernel/cred.c:899-901` `old = get_cred(&init_cred)`，随后 **`*new = *old`（`:907`）整块 memcpy** | **每个新建内核线程/工作队列都会拷走这份垃圾**，并长期持有 |
| 每个 kthreadd 派生的内核线程 | 经 `prepare_kernel_cred(NULL)` → `copy_creds` | 同上，**垃圾会扩散到所有新线程的 cred 里** |
| `kthreadd` 自身 | — | 同上 |

**关键：垃圾不会在 `CRED_FIX` 之后自动消失**。`prepare_kernel_cred()` 在 `:907` 做 `*new = *old` **拷贝**，
窗口内任何一次 `kthread_create`/`workqueue` 创建都会**把 `gid=low32(task+0x7a8)` 永久固化到那个新 cred 对象里**。
⇒ `CRED_FIX` 只修复 `init_cred` 本身，**修不了已经扩散出去的副本**。

**HKIP 会不会杀内核线程？** 逐行走 `drivers/hisi/hhee/hkip/critdata.c`：

- `hkip_compute_gid_root()`（`:88-92`）= `gid_eq(creds->gid, GLOBAL_ROOT_GID) || gid_eq(creds->sgid, ...) || in_egroup_p(GLOBAL_ROOT_GID)`；
- 窗口内 `init_cred.gid = low32(task+0x7a8)` —— 一个**非 0 随机值** ⇒ 第一项 **false**（本来 `gid==0` 时是 true）；
- `in_egroup_p()`（`kernel/groups.c:231-237`）先比 `cred->egid`（仍 0）⇒ **true** ⇒ 整个 `hkip_compute_gid_root` 仍为 true ⇒ `hkip_check_gid_root` 放行。

⇒ **好消息：`in_egroup_p` 的短路救了 HKIP 的 gid 半边**（`egid` 没被污染，只有 `gid`/`suid` 被污染）。
⇒ **但 `hkip_compute_uid_root`（`:44-56`）读的是 `uid/euid/suid/cap_inheritable/cap_permitted`** —— **`suid` 被污染成 `high32(task+0x7a8)`**！
   `suid` 用一个 `kuid_t` 存，`uid_eq(creds->suid, GLOBAL_ROOT_UID)` 是**相等比较**，污染成 `0xffffff…` ⇒ **false**（本来 0 时是 true）。
   ⇒ 对**本来靠 `suid==0` 通过 HKIP 的内核线程**，窗口内会**退化为「靠 pid 位」**；而内核线程的 pid **非 0** ⇒
   `hkip_get_task_bit()` 读位，若该位未置（新线程在 `hkip_init_task` 里按**污染后的 cred** 重算 ⇒ `hkip_compute_uid_root` 因 `cap_permitted` 满/`suid` 垃圾而……）
   —— 这一支的结论是**不确定的**：`hkip_compute_uid_root` 还有 `!cap_isclear(cap_inheritable) || !cap_isclear(cap_permitted)`，
   而 `init_cred.cap_permitted = 0x7fffffffff`（非空！）⇒ **`hkip_compute_uid_root` 对 `init_cred` 恒为 true** ⇒ 内核线程的位会被置上 ⇒ **放行**。

⇒ **所以 HKIP 这一关，D4 意外地能过**（因为 `init_cred` 的满 caps 让 `hkip_compute_uid_root` 恒真，且 `egid==0` 让 gid 半边恒真）。
这跟我原本的直觉相反，必须如实写出。

**真正的后果在别处**：

| 风险 | 依据 | 严重度 |
|---|---|---|
| **`init_cred.gid` 变成非 0** ⇒ 所有经 `prepare_kernel_cred(NULL)` 新建的内核线程 `gid != 0` | `kernel/cred.c:907` 的 `*new = *old` 拷贝 | 中（语义错误，但多数路径不判定 gid） |
| **`init_cred.suid` 变成非 0** ⇒ `uid_eq(creds->suid, GLOBAL_ROOT_UID)` 失效 | `critdata.c:47` | 已被 `cap_permitted` 非空掩盖 ⇒ 实际无害 |
| **`put_cred(init_cred)` 风险**：D4 让**所有**内核线程共享 `init_cred`（不是副本！）。`prepare_kernel_cred` 先 `get_cred(&init_cred)`（`:901`）再拷贝，所以副本是独立对象；**但 `init_task` 直接持有 `&init_cred`**。`usage` 起始 4，任何 `put_cred(&init_cred)` 都会减它 | `kernel/cred.c:80-110`、`include/linux/init_task.h` | **高**：一旦归零即 `kmem_cache_free(cred_jar, &init_cred)`（`.data` 地址塞进 SLAB_PANIC 缓存）⇒ panic。原计划 §2.2 已因此否决 D4 |
| **`zero8(P+8)` 的附带写落 `P+16` 或 `P+24`** | `include/linux/rbtree_augmented.h:134-146` | **低**（`init_cred` 的 `sgid/euid/egid/fsgid` 都是 0，写 0 无害——这一点我核过，是本轮少见的「D4 更安全」的地方） |

### 11.3 一句话结论

**D4 并不比 D2 更可行；两者都不可行，且 D4 在「共享引用计数」这一项上明确更差。** 理由按权重：

1. **D4 的几何确实排得下 11 对，且它的附带写对 `init_cred` 恰好无害**（因为 `init_cred` 的 `+16/+24` 全是 0）——这是 D4 唯一的真实优势，我承认。
2. **但 D4 写的是全局共享对象**，`prepare_kernel_cred()` 的 `*new = *old`（`kernel/cred.c:907`）会把窗口内的垃圾**永久扩散**到窗口之后新建的每一个内核线程，`CRED_FIX` 修不回来。
3. **`init_task` 直接持有 `&init_cred`**，`usage` 是共享计数；`put_cred` 无豁免 ⇒ 归零即把 `.data` 地址喂给 `kmem_cache_free(cred_jar,…)` ⇒ panic。这是 §2.2 早已记录、D4 从未解决的结构性问题。
4. **D2（S 页 fake cred）的问题是 slide 不可得**（`REVIEW-A3-PLAN-A.md` §4 的 B1），D4 的问题是**全局共享**。两个问题都真实存在，**换路线只是换一个问题，不解决问题**。

### 11.4 但 A3 **不是**不可实现——§12 的「页内 value」修法同时避开这两者

lead 说「如果答案是都不可行，我接受，并会把计划改成 REJECT/不可实现留档」。
**我认为不必走到那一步**：§12 给出的修法**既不是 D2 也不是 D4**——它写的是 **B 的真实 cred**（不是 `init_cred`、不是 S 页伪造），
`value` 取 **自有页内地址 `S+X`**（不是全局对象），因此：

- 不触碰任何全局共享对象 ⇒ 无 `init_cred` 扩散问题、无 `put_cred` 归零风险；
- 不预置任何绝对指针 ⇒ 无 slide 依赖（`S` 在模板构建时已知）；
- 附带写/读全落自有页 ⇒ 无 `P+8` 破坏问题；
- **11 对恰好用满**，PRV `S+0x700`、模板 `0xA00`、`GL_PAIR_COUNT` 全部不动。

**代价（必须如实写进计划）**：只能拿到 `cap[0]` 里由 `X` 控制的低 12 位对应的 cap（含 P1 必需的 `dac_override`/`dac_read_search`），
**不是** 39 位满 caps ⇒ `CapEff=0000007fffffffff` 判据必须改（详见 §12.2/§12.6）。

⇒ **建议 lead 的判定是「A3 的『满 caps』目标不可实现，但『可行使的部分 caps（含 DAC 绕过）』可实现」**，
而不是整条判死。若 lead 认为「不满 39 位就不算 A3 成功」，那 A3 确实应当按不可实现留档——
**这个取舍是产品判断，我不替 lead 决定，但两条路的判据都已写清。**
---

## 12. **对 §10.4 的重要修正**：存在一条可行修法（「页内 value」技巧），A3 不必判死

> 写 §10.4 的「不可行」时我漏掉了一个组合。把 lead 的 (C1)/(C2) 与 A2 已验证的写法放在一起，
> 「写 caps」其实**可以**满足 (C2)——关键是把 `value` 选在**我们自己的 S 页内**，而不是选成目标全局对象。
> 这一节取代 §10.4 的结论；§10.4 保留为「为什么 α / A / B 都不行」的记录。

### 12.1 核心洞察：`value` 不必是「被写入的那个对象」，它只需在我们自己的页里

(C2) 要求 `value+8` 可安全写、`value+16` 可安全读。若令

```
value = S + X        (X 在我们的页内：11 对时 0x720 ≤ X ≤ 0x7E8；12 对时 0x780 ≤ X ≤ 0x7E8，须避开 PRV 新址 0x760..0x780)
```

则 `value+8 = S+X+8`、`value+16 = S+X+16` **全部落在我们自己的 S 页空闲区**（`0x720..0x800`，
`include/glstage.h:80` 与 `src/glstage.c:1537-1540` 的断言区）⇒ **附带写/读完全无害，和 A2 的 `PERM_W1`（value = `S+0x800`）是同一招**。

而主写仍然精确落在 `target`：`*(target) = S+X`。**写入 cred 的「值」是一个指向自有页的内核指针**，
于是 `cap[0] = low32(S+X)`、`cap[1] = high32(S+X)`。

**关键：`S` 在模板构建时就已经已知**（`tools/ghostlock.c:6445` 的 `target_page`），而且 `S` 页对齐 ⇒ `low12(S) = 0` ⇒
`low12(value) = X`。用户在**运行时**可以从 `S` 算出 `low32(S+X)`，**完全不需要 slide**。

### 12.2 这条修法能拿到哪些 cap（数值验证）

`capable(cap)` 只看 `cap[0]` 的第 `cap` 位（`include/linux/capability.h:99` 的 `cap_raised`）。
caps 0..11 由 `X` 的低 12 位**完全可控**；caps 12..31 由 `low32(S)>>12` 决定（每次开机随机，但**运行时可算**）；
`cap[1]`（caps 32..38）是 `high32(S+X)` 的高位，必然带 `0xffffff…` 形状 ⇒ 32..38 大概率置位（多给，不是少给）。

```
$ python3 ...   # 实测（本次输入）
X=0x786 ⇒ cap bits {1,2,7,8,9,10}  ⇒ CAP_DAC_OVERRIDE(1) ✓ CAP_DAC_READ_SEARCH(2) ✓
        （0x786 = 0b0111_1000_0110）
```

⇒ **P1 主判据（`open("/data/system/users/0/settings_secure.xml")`，需 `dac_override`/`dac_read_search`，
`PLAN-A3-FAKECRED.md:589-594`）在构造上可满足**。而这两个 cap **不在** `kernel` 域的允许位里（`:134`）⇒
P1 成功仍然等价于「permissive 生效 + cap 可行使」的强证据，判别力不丢失。

**但拿不到 `0x0000007fffffffff` 全 39 位**：要 `cap[0] == 0x7fffffff` 必须 `low32(S+X) == 0x7fffffff`，
而 `X < 0x1000` 只能改低 12 位 ⇒ 只有 `low32(S) == 0x7fff0000` 那种巧合才行。
⇒ **验收判据必须改**：`PLAN-A3-FAKECRED.md:744` 的 `CapEff=0000007fffffffff` 不可满足，
应改为「`CapEff` 的 bit1 与 bit2 置位」（或 `capable(CAP_DAC_OVERRIDE)` 实测成功）。这是**必须写进计划的验收变更**。

### 12.3 逐笔算术（**本节 pair 账已被 lead 证伪，作废；以 §14 为准**）

> ⚠️ **本小节的 pair 分配是错的**：它把 pair 3/4/5 当成「A3 腾出来的空位」，但那三个是 **Route A 的 uid/gid zero8**（`tools/ghostlock.c:9856-9861`），不可回收。
> 下面的 target/value/附带写几何仍然正确，**只有 pair 编号与总数作废**。正确账目见 §14.2–§14.3。

> 目标改成 **B 的真实 cred**（Route A 已证可原地写，`tools/ghostlock.c:9855-9861`），不再用 S 页 fake cred ⇒ **`user`/`user_ns`/`group_info` 三个绝对指针全部不需要**，slide 依赖彻底消失。

| # | pair | 名称 | target | value | 主写效果 | 附带写/读 | 修复 |
|---|---|---|---|---|---|---|---|
| 1 | 2 | `CRED_ORACLE` | `random_table[5].data` | `task+0x7A8` | 读出 `CRED_I`（boot_id 通道，Route A 原有写法 `:9826-9847`） | 落 `task+0x7B0` 邻域（**A2/A1 已真机验证**） | 后续 `CLEANUP` 复原 |
| 2 | 3 | `CAP_BSET` | `CRED_I + 64` | `S + X` | `cap_bset = {low32(S+X), high32(S+X)}` | 写 `S+X+8`、读 `S+X+16`（**自有页**） | 无需 |
| 3 | 4 | `CAP_EFF` | `CRED_I + 56` | `S + X` | `cap_effective` 同上 ⇒ `capable()` 立即生效 | 同上（自有页） | 无需 |

**为什么只要 2 笔 caps 写**（不写 `cap_permitted`、不写 `cap_ambient`）：

- `capable()` 只读 `cap_effective`（`security/commoncap.c:95`）；
- exec 时 `euid==0` ⇒ `cap_bprm_set_creds` 走 `:783-784` `new->cap_permitted = cap_combine(old->cap_bset, old->cap_inheritable)` ⇒ **`cap_bset` 是源头**，`cap_permitted` 会被重算，不必手写；
- 随后 `:787` `effective = true` ⇒ `:835` `new->cap_effective = new->cap_permitted` ⇒ caps 传递到 server；
- `cap_ambient` **完全没被碰**（附带写落在 S 页而非 cred）⇒ `cap_ambient_invariant_ok`（`include/linux/cred.h:305-310`）恒成立 ⇒ **不需要 zero8 修复**。

⇒ **pair 用量：probe 10 / write1 0 / pid oracle 6 / pid zero8 1 / `PERM_W1` 7 / `PERM_W2` 8 / `PERM_W1B` 5 / `CRED_ORACLE` 2 / `CAP_BSET` 3 / `CAP_EFF` 4 / cleanup 9 = 11 对，恰好用满，`GL_PAIR_COUNT` 不变。**

### 12.4 与 lead 的 (C1)/(C2) 逐条对照

| 约束 | 本修法 |
|---|---|
| (C1) `value` 必须是内核已映射地址 | `S+X` 是我们自己的页，已映射（A2 已验证 `S+0x800` 可作 value） ✓ |
| (C2) `value+8` 可写、`value+16` 可读 | `S+X+8`/`S+X+16` 都在自有页空闲区 ✓ |
| 「把绝对指针当 value 会破坏 P+8」 | **本修法不把全局对象当地址**；被写进 cred 的「指针」只指向自有页 ✓ |

### 12.5 前提门与残余风险

1. **`low32(S)` 的形状必须让目标 cap 位可置**：运行时算 `(S+X)>>1&1` 与 `>>2&1`，在可用区间内选 `X` 使 bit1=bit2=1（11 对：`[0x720,0x7E8]`；12 对：`[0x780,0x7E8]`）；**`X=0x786` 两种形态都可用**；
   由于 `S` 页对齐，`low12(S)=0` ⇒ 低 12 位的 cap 由 `X` **完全控制**（bit1/bit2 恒可满足）。
2. **`X+0x18 ≤ 0x800`** 的静态断言（追加到 `PLAN-A3-FAKECRED.md` §5.2 的断言清单），且 `X` 必须避开 PRV 区（11 对：`X ≥ 0x720`；12 对：`X ≥ 0x780`）。
3. **`cap[1]` 的垃圾位**会让 `CapEff` 打印成 `ffffff…` 形状 ⇒ 判据改法见 12.2。
4. **B 的 `cap_bset` 被写成指针形状**期间若有进程做 `capset` 会被 `cap_issubset` 拒 ⇒ 良性；B 不做 capset（P9 已禁）。
5. **HKIP 子进程**：`uid==0`（Route A）已使 `hkip_compute_uid_root` 为真（`critdata.c:44-56`）；
   子进程在 `kernel/fork.c:2018` 由 `hkip_init_task` 按**子进程自己的 cred** 置位（pid 非 0 ⇒ 真写，`hkip.h:64-70`）⇒ 不会被拒。

### 12.6 对两条冻结条款与 G0 门的影响

| 项 | 影响 |
|---|---|
| §0.2「slide 捕获链不动」 | **完全不动**（本修法根本不需要 slide） |
| §0.2「pair 11 不变」 | **需看 §14**：完整版要 12 对；只有牺牲 `PERM_W1B` 才能停在 11 对 |
| 模板 `0xA00` / PRV `S+0x700` | 11 对形态不动；12 对形态必须迁 PRV，见 §14.5 |
| 验收判据 | **必须改**：`CapEff=0000007fffffffff` → 「bit1&bit2 置位」或 `capable()` 实测（§12.2） |
| 新增门 | **G0.16**：运行时由 `S` 计算 `cap[0]`，断言 bit1=bit2=1 才允许发 caps 写（fail-closed）；QEMU 上验证 `CapEff` 的 bit1/bit2 |
| 删除的门 | `GL_LINK_ROOT_USER`/`GL_LINK_INIT_USER_NS`/`GL_LINK_INIT_GROUPS` 三个 `-D`（`PLAN:427`、`:611`）**不再需要** |

### 12.7 诚实标注本节的置信度

- **几何**（§12.1/§12.4）：已对源码逐行复核，**高置信**；
- **pair 算术**（§12.3）：**已被 lead 证伪并更正，见 §14**——原 §12.3 漏了 Route A 的三笔 uid zero8；
- **「caps 12..31 随 S 随机」**（§12.2）：对 `low32(S)` 性质的分析，**中高置信**，需 Phase 2 用实际日志验证（即 G0.16 的作用）；
- **「A3 目标达成」**：只能承诺**部分 caps**（含 P1 所需的两个），**不是** 39 位满 caps。这一点不要含糊。

---

## 14. §12.3 pair 预算复核（lead 纠正成立）+ 修正版修法「S12」

（§13 已合并进本节，不另设章节。）

### 14.1 lead 的纠正是对的：我漏掉了 Route A 的三笔 uid zero8

`tools/ghostlock.c:9855-9861`（`#ifdef GL_CHAIN_ROUTE_A` 内）：

```
r2 = gl_write_zero8(s1_pair(GL_PAIR_WRITE2  ), ... cred + 4 );  // uid, gid
r3 = gl_write_zero8(s1_pair(GL_PAIR_WRITE3  ), ... cred + 16);  // sgid, euid
r4 = gl_write_zero8(s1_pair(GL_PAIR_BYTEZERO), ... cred + 24);  // egid, fsuid
```

这三笔是 **A1/A2 真机成功的核心**（B 变成 uid 0）。HKIP 本身只靠 `pid==0` 放行、**不依赖 uid**（`critdata.c:57-77` 第一句是 bit 判定），
但 `PLAN-A3-FAKECRED.md:240` 的目标表要求 `B 的 uid/gid = 0`，且 `tools/ghostlock.c:9872` 的 `[gl] RESULT: uid=%d` 与
`PLAN-A3-FAKECRED.md:744` 的 `Uid: 0 0 0 0` 判据**都依赖它们**。**我在 §12.3 静默省掉了它们，账是错的。**

### 14.2 重新逐笔核账（完整、可对源码逐条验证）

**强制核心 4 笔**（任何变体都跑）：probe **10**（`:9181`）、write1 **0**（`:9490`）、pid zero8 **1**（`:9649`）、cleanup **9**（`:4655`）。
⇒ 空闲 pair = `{2,3,4,5,6,7,8}` = **7 个**。

| 需求 | pair | 来源 | 可否回收 |
|---|---|---|---|
| pid oracle（pid zero8 的前件，必须确认目标是 B） | 6 | `:9608` | **不可** |
| Route A uid/gid zero8 ×3 | 3,4,5 | `:9856-9861` | **不可**（uid=0 目标 + `RESULT: uid=0` 判据） |
| **`PERM_W1B`**（`maps[0]` 清零） | 2 | `PLAN:300` | **可，但会退化 SELinux 窗口**（见 14.3） |
| A2 窗口 `PERM_W1`/`PERM_W2` | 7,8 | `:10056,:10064` | **不可**（否则 B 的 `kernel` 域不被放行） |
| **§12 的 cred oracle**（读 `CRED_I`） | 独占 1 | 新 | 必须在 caps 写**之前** |
| **§12 的 caps 写** | ×2（`cap_bset`+`cap_eff`；exec 保留两笔都要） | 新 | — |

⇒ **已占 `{0,1,3,4,5,6,7,8,9,10}` = 10 个，只剩 pair 2 一个空位。** §12 需要 **1（oracle）+ 2（caps）= 3 个**。

| 组合 | 需要总数 | 可用 | 缺口 |
|---|---|---|---|
| **S12-完整**（保留 `PERM_W1B` + 3 笔 uid zero8 + oracle + 2 笔 caps） | **13** | 11 | **−2** |
| **S12-精简A**（丢 `PERM_W1B`，其余保留） | **12** | 11 | **−1** |
| **S12-精简B**（丢 `PERM_W1B` 且 caps 只写 1 笔） | **11** | 11 | **0** ✓ |

### 14.3 唯一不扩对的组合：S12-精简B（11 对）

```
pair 0  write1 (读 mm->owner)          pair 6  pid oracle
pair 1  pid zero8                     pair 7  PERM_W1 (nodeA)
pair 2  cred oracle (读 CRED_I)       pair 8  PERM_W2 (highbit)
pair 3  uid/gid   zero8 (cred+4)      pair 9  cleanup
pair 4  sgid/euid zero8 (cred+16)     pair 10 probe
pair 5  egid/fsuid zero8 (cred+24)
                                                  = 11 ✓（PERM_W1B 被挤掉）
```

**代价 1：丢 `PERM_W1B` ⇒ `nodeA.maps[0]` 保留 `PERM_W1` 的附带写值**（`&policydb.permissive_map.node` 的位型）。
`PLAN-A3-FAKECRED.md:839`（A3-R18）已算出：`nodeA.startbit=714` ⇒ 额外**确定**放行
`{720,721,723,724,727,728,729,730,731,733,734}` 与 **`{754..777}`（含 `init`=773）**，外加随 slide 变化的 `714+{21..39}`。
⇒ **`init` 域进入 permissive 窗口**，窗口从「65 个确定 type」退化为「65 + 20 确定 + 19 随 slide」。**这是真实安全退化。**

**代价 2：只写 1 笔 caps ⇒ 必须选 `cap_effective`**（`capable()` 只读它，`security/commoncap.c:95`）⇒ **B 自己能行使 caps**，
但 exec 时 `cap_bprm_set_creds` 走 `:783-784` `new->cap_permitted = cap_combine(old->cap_bset, old->cap_inheritable)`，
`old->cap_bset` 未置 ⇒ **exec 后子进程 `cap_effective` 归零**（`:835` `new->cap_effective = new->cap_permitted`）。

### 14.4 代价 2 的边界：fork 能继承，exec 不能

`copy_creds()`（`kernel/cred.c:478-560`）：**非** `CLONE_THREAD` 时走 `prepare_creds()`（`:507`），
它对 cred 做 `memcpy(new, old, sizeof(struct cred))`（`:397`）⇒ **`cap_effective` 原样复制，不过 `cap_bprm_set_creds`**。
而 `shizuku_spawn_from_B()` 用 `clone(CLONE_VM | SIGCHLD, ...)`（`tools/ghostlock.c:3677`），**不含 `CLONE_THREAD`**
⇒ **caps 能完整传给 starter 子进程**。但 starter 随后 `exec` 用户态程序 ⇒ **exec 这一步仍会丢 caps**。
⇒ 硬边界：**B 与 fork 出的子进程能行使 caps，exec 之后不能。** 必须写进计划。

### 14.5 若坚持「exec 后也要保留」⇒ 必须 12 对，PRV 必须迁移

```
N=11: pair 区 [0x160,0x6e0)  PRV 0x700  nodeA 0x800        无冲突
N=12: pair 区 [0x160,0x760)  第12对 lock=0x6e0 waiter=0x700 memset 到 0x760
      ⇒ PRV(0x700) 正落在第 12 对 waiter 里，被 memset(w,0,0x60) 清零 ⇒ 与 lead 验算一致 ✓
N=13: pair 区 [0x160,0x7e0)  PRV 只剩 0x7e0..0x800，紧贴 nodeA ⇒ 危险
N=14: pair 区 [0x160,0x860)  ⇒ 越过 nodeA(0x800) 与 value 槽(0x880) ⇒ 模板必须扩容
```

（算式来自 `src/glstage.c:1555-1567`：`off=0x160+i*0x80`、`w=lk+0x20`、`memset(w,0,0x60)`。）

### 14.6 PRV 迁移的全部引用点（逐条 grep 过）

| 位置 | 内容 | 必改 |
|---|---|---|
| `src/glstage.c:1527` | `put64(tpl + 0x150, S + 0x700)` | **是**（唯一真正的写入点） |
| `tools/ghostlock.c:4646` | `scrub = g_gl_page.base + 0x700`（`gl_park_safe` 的 bootid 回落目标） | **是** |
| `src/glstage.c:1509` | 注释 `PRV target at S+0x700` | 是（注释） |
| `include/glstage.h:80` | 注释 `S+0x700 .. S+0x720` | 是（注释） |
| `include/glstage.h:149` | 注释 `PRV at S+0x700` | 是（注释） |

**12 对时 PRV 迁到 `0x760`**（`[0x760,0x780)`：正好在 pair 区 `0x760` 上界、nodeA `0x800` 之前）——**不是 `0x720`**，见 §14.9 的更正。
**13 对时**只剩 `0x7e8`，仅 24 B 且紧贴 nodeA ⇒ **不建议**。**14 对时**必须扩模板 ⇒ **不可接受**。

**重要**：`capture_r6_dgram_peek` 读的是模板偏移 `0x150`（`tools/ghostlock.c:2354` 的 `const size_t off = 0x150`），
它与 PRV 的**存储位置**无关，只与 `put64(tpl+0x150, …)` 写的内容有关 ⇒ **迁 PRV 不会破坏 slide 捕获**；
但 `PRV` 指向的地址变成 `S+0x760`，因此 `gl_park_safe` 的 scrub（`:4646`）必须同步，否则 bootid 回落会指错页内偏移。

### 14.7 诚实评估：§12 的优势还剩多少？

| | §12「页内 value」 | α（gl_write 主写绝对指针） |
|---|---|---|
| **几何安全性** | 附带读写全在自有页 ✓ | **破坏全局对象且不收敛**（§9.2）✗ |
| **slide 依赖** | 无 ✓ | 需要三个 `link+slide` ✗ |
| **全局共享对象** | 不触碰 ✓ | 破坏 `root_user`/`init_user_ns`/`init_groups` ✗ |
| **pair 成本** | 11（丢 `PERM_W1B`）或 12（保留） | 11+3 = **14**（14 对撞 nodeA，须扩模板） |
| **布局代价** | 11 对：零；12 对：PRV 迁 `0x760` + 6 处引用（含 `_Static_assert`） | 14 对：**模板扩容 + 全体偏移重排** |

⇒ **优势仍然成立，但被削弱**：α 是**几何上错**（不是贵，是不可行），§12 只是**贵一点**（多 1 对）。
**但「§12 是免费的」我撤回**——最省 pair 的形态要牺牲 `PERM_W1B`（真实的窗口退化）。

### 14.8 最终推荐（三选一，请 lead 定）

| 方案 | pair | 拿到什么 | 付什么 |
|---|---|---|---|
| **S12-精简B** | **11（布局零改动）** | B + fork 子进程可行使 caps（含 `dac_override`）；**exec 后无 caps** | 丢 `PERM_W1B` ⇒ `init`(773) 进窗口 |
| **S12-完整** | **12（PRV 迁 `0x760`）** | 同上 + `cap_bset` 置位 ⇒ **exec 后仍保留** | 6 处 PRV 引用改写（含 `_Static_assert`）+ 重验 slide 链 |

### 14.9 **更正（lead 指出）：PRV 新位置不是 `0x720`，而是 `0x760`（12 对）/ `0x7E0`（13 对）**

我在 §14.5/§14.6 建议 `0x720`，**算错了**。复核方式：直接复刻 `src/glstage.c:1554-1567` 的循环，
注意第 i 对的 **waiter 覆盖区间是 `[0x160+i*0x80+0x20, 0x160+i*0x80+0x20+0x60)`**（`memset(w, 0, 0x60)` 在 `:1564`）：

```
i=11 (第 12 对): lock=0x6E0, waiter=0x700 .. memset 覆盖 [0x700,0x760)
i=12 (第 13 对): lock=0x760, waiter=0x780 .. memset 覆盖 [0x780,0x7E0)
```

⇒ **整段覆盖区间（lock 与 waiter 合计）**：

| 对数 | 被 pair 循环覆盖 | PRV=0x700 | PRV=0x720 | **PRV=0x760** | PRV=0x780 | PRV=0x7E0 |
|---|---|---|---|---|---|---|
| 11 | `[0x160,0x6E0)` | ✅安全 | ✅ | ✅ | ✅ | ✅ |
| **12** | `[0x160,0x760)` | ❌清零 | ❌清零 | **✅ 安全** | ✅ | ✅ |
| **13** | `[0x160,0x7E0)` | ❌ | ❌ | **❌ 被 `[0x760,0x7E0)` 清零** | ❌ | **✅ 安全** |
| 14 | `[0x160,0x860)` | ❌ | ❌ | ❌ | ❌ | ❌（须扩模板） |

**所以**：

- **12 对：PRV = `0x760`**（`[0x760,0x780)`，`0x760+0x20 = 0x780 ≤ 0x800` nodeA）⇒ **与 lead 的结论一致 ✓**；
- **13 对：PRV = `0x7E0`**（`[0x7E0,0x800)`，正好贴到 nodeA `0x800` 之前）——**lead 说「13 对时 0x760 仍安全」不成立**，
  因为第 13 对（i=12）的 waiter 是 `0x780..0x7E0`，而它的 **lock 在 `0x760`**：`put32(lk+0x00,0)`/`put64(lk+0x08,0)`/`put64(lk+0x10,wa)`/`put64(lk+0x18,…)`（`:1560-1563`）会直接覆盖 `0x760..0x780`。
  ⇒ 13 对必须用 `0x7E0`，且只剩 0x20 字节贴边（**可行但无余量**，故我仍不建议 13 对）。

**顺序细节（lead 提到的）确认无误**：`put64(tpl+0x150, S+PRV)`（`src/glstage.c:1527`）在 pair 循环（`:1554`）**之前**执行，
两者写不同地址 ⇒ 只要 PRV 不在覆盖区间内就不会被清。**结论不变，只是坐标从 `0x720` 改为 `0x760`。**

### 14.10 PRV 引用点全量核查（我用 grep 扫了 `src/` `include/` `tools/` `*.sh` `*.py`）

```
$ grep -rn '0x700' src/ include/ tools/ *.sh *.py
src/glstage.c:1509   注释  PRV target at S+0x700
src/glstage.c:1527   put64(tpl + 0x150, S + 0x700)          ← 唯一真正的写入点
include/glstage.h:80 注释  S+0x700 .. S+0x720
include/glstage.h:149 注释  PRV at S+0x700
tools/ghostlock.c:4646  scrub = g_gl_page.base + 0x700      ← gl_park_safe
```

⇒ **共 5 处，与我 §14.6 列的完全一致，无遗漏。** 另外两处需要**连带检查但不必改**：

| 位置 | 内容 | 是否需要改 |
|---|---|---|
| `src/glstage.c:1538` | `_Static_assert(GL_PERM_NODE_OFF >= 0x720, "A2 node overlaps the PRV / bootid-restore area")` | **需要改**：它用 `0x720` 作为「PRV 区起点」的硬编码下限。PRV 迁到 `0x760` 后，该断言应改为 `>= 0x780`（PRV 区上界），否则**断言失去意义**（不再保护 PRV 区） |
| `tools/ghostlock.c:4648` | `scrub = base + 0x2000`（`#else` 分支，非 R6 capture 构建） | 否：A3 走 `GL_R6_CAPTURE_PREP`（`:4645`），`:4648` 不编译 |
| `tools/ghostlock.c:9294` | 注释里的 `sentinel PRV = S+0x1800`（旧写法） | 否：纯注释，且描述的是历史地址 |

**⇒ 引用点清单修正为 5 处「必改」+ 1 处「必改但常被漏」（`src/glstage.c:1538` 的 `_Static_assert`）。**
后者才是真正的陷阱：PRV 搬迁后若不改它，断言仍然通过（`0x760 >= 0x720`），**但它保护的区间已错位**，
未来若有人把 nodeA 挪进 `0x720..0x760`，断言不会报警。

| **维持 D2 / 判不可实现** | — | — | D2 卡 slide（B1）；D4 卡全局共享（§11） |

**我的建议：S12-完整（12 对 + PRV 迁 `0x760`）。** `cap_bset` 是 exec 保留 caps 的**唯一**入口（`commoncap.c:783-784`），
不写它则「子进程满 caps」必然落空。12 对只需搬 PRV，不触碰模板与 nodeA，代价远小于 α 的 14 对。
**但这仍不是 39 位满 caps**——`cap[1]` 恒为 `high32(S+X)` 的 `0xffffff…` 形状（§12.2），
`CapEff=0000007fffffffff` 判据**在任何变体下都必须改**。

---

## 15. 本轮各节修正对前文的累积影响（必须同步）

| 前文位置 | 原内容 | 更正 |
|---|---|---|
| §1 几何 | 分支写对，但 §3.2 表把附带写当成 `target+8` | **附带写在 `value+8`、读 `value+16`**（lead 数值复核） |
| §3.2 表格「附带写」列 | `CRED_I+56` 等 | 改为 `value+8`；该表三笔 caps 写因此作废（§10.4 理由 2） |
| §3.5 / §3.6 路线 A | 只说「放不进 11 对」 | 更强：caps 值本身非指针，写不进（§10.4 理由 2） |
| §6 推荐组合 | 推荐 B 为主修法 | **B 因 kallsyms denied 失效**（lead 实测）⇒ 由 §12 + §14 取代 |
| §12.3 pair 账 | 漏 Route A 三笔 uid zero8 | **以 §14.2 为准**：完整版 13 对、精简 A 12 对、精简 B 11 对 |
| §12.6「pair 11 不变」 | 声称恰好用满 | 只有**精简 B** 能停在 11；完整版要 12 对并迁 PRV |