# 审核结论：**REJECT（不予通过）**

[PLAN-A3-FAKECRED.md](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md) 的 **D2 写链核心机制**（S 页私有 fake cred、布局与 pair 预算、附带写几何、双节点升序 ebitmap 链、写窗口顺序、HKIP 与 exec caps 推演）经我逐条对照**设备镜像反汇编、设备策略与当前源码复核，基本成立**。但计划**不能按现状进入实现或真机**：存在 **6 项阻断级缺陷**，其中既有“真机上必然失败的 Phase 0/2 门”和“宏叠加导致的清理失效”，也有会导致 `CAP_DAC_OVERRIDE` 行使被旧 AVC 缓存拦截、以及 `W1b` 验收**同时存在假 PASS 与真空假 FAIL** 的机制问题。

因此，[PLAN-A3-FAKECRED.md §0 第 8 条](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L44-L49) 和 §13 中“两名审查员均已 ACCEPT / 无假 PASS、无不可满足判据”的结论**不能采信**，不能作为真机授权门（L14）的依据。

纪律与范围说明：
- 全程**未开子代理**，未修改仓库或 `exploit/` 任何文件（结束时 `git status --short` 仍只有原有的未跟踪计划文件），实验脚本与拉取文件均放在 `/tmp`。
- 真机只执行了**只读探测**（当前 `boot_id=24c5e1ea-…` 与 A2 收尾重启后一致，非窗口状态；未写任何 selinuxfs 节点、未做任何内核写、未启动 QEMU）。曾按 G0.1 的等价只读命令尝试 `cat /sys/fs/selinux/policy`，在 `sel_open_policy` 的 `avc_has_perm(READ_POLICY)` 权限检查处即被拒绝（发生在 `security_read_policy` 之前，未触发任何策略序列化，见 [selinuxfs.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/selinuxfs.c#L349-L369)）。

---

## 一、复核通过、应当保留的设计底座

以下结论经**设备 `Image-hma` 反汇编**确认（不是只看重建版 vmlinux）：

1. **cred 布局与任务偏移正确**
   - 设备 `prepare_creds`（`0xffffff80081bf8c8`）：`memcpy` 长度 `0xa8`（168B）、`usage=1`、`group_info` 读 `[+144]`、`user` 读 `[+128]`。
   - 设备 `commit_creds`（`0xffffff80081bfd6c`）：`real_cred` 偏移 `1960=0x7A8`、`cred` 偏移 `1968=0x7B0`，有 `task->cred != task->real_cred` 的 `BUG_ON` 分支。
   - 设备 `hkip_check_uid_root`（`0xffffff80093ebd3c`）：读 `task->pid` `[+1528]`（`0x5F8`），为 0 直接放行；读 `cred` `[+1968]`（`0x7B0`）。`task_pid_nr` 在本树就是 `tsk->pid`（[sched.h](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sched.h#L1698-L1701)）。
   - G0.2 解码脚本我原样重跑通过；`root_user`/`init_user_ns`/`init_groups`/`policydb`/`random_table` 地址与 `work/ota/Image-hma.kallsyms` 完全一致。

2. **写原语与 11 对预算几何正确**
   - 新序列使用的 pair 集合 `{10,0,6,1,7,5,8,2,3,4,9}` 恰为 `0..10` 各一次，不改 `GL_PAIR_COUNT`。
   - `gl_write` / `gl_write_zero8` 附带读写落点、`S+0x808` 与 `S+0x8A8` 的 `zero8` 修复几何、附带读值不等于 waiter 地址、不触发 `__rb_erase_color` 均核对无误（[glstage.c](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/src/glstage.c#L1232-L1264)）。

3. **ebitmap 链、模板区间与 W1→W1b→W2 顺序正确**
   - 按 C 源码逐行实现模型跑通：`K=786`、`S=1162` 下 `[0,4096)` 内正位恰好为 `{786} ∪ {1162..1225}`（65 个），两节点区间 `[714,1098)`、`[1098,1482)` 零重叠，序列化组 `[768,1152,1216]`、比空 map 多 `+36B`。
   - 模板区间互不重叠且 `< 0xA00 < 0xEC0`。
   - **先 W1、再 W1b 清 `maps[0]`、最后 W2 抬 `highbit`** 是正确的：在已验证 `highbit==0` 前提下，污染过的 `maps[0]` 在可见前就被清零，中间态 `highbit=0` 使 `ebitmap_get_bit` 对任何 `bit ≥ 1` 返回 0（设备 `ebitmap_get_bit` `0xffffff800881bf18` 已确认）。

4. **子进程 cred 生命周期与 B 自身安全前提成立**
   - `shizuku_spawn_from_B` 的 `clone` flags 不含 `CLONE_THREAD`（[ghostlock.c](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L3802-L3805)），子进程走 `prepare_creds` 分配**新的 slab cred** 并 `kmemdup` 24B tsec（[cred.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/kernel/cred.c#L478-L504)、[hooks.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/hooks.c#L3853-L3867)），子进程 `commit_creds` 释放的是自有 slab cred，不会释放 S 页 fake cred。
   - B 在窗口内只做原子读与 `usleep`，`do_exit` 在 `tsk->pid==0` 处先 panic（[exit.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/kernel/exit.c#L784-L785)），`exit_creds` 本树在 `__put_task_struct`（[fork.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/kernel/fork.c#L439-L459)）。

---

## 二、阻断级问题（F1–F6，必须修改并重新审查）

### F1（机制/主目标风险）：`sid=1` 是内核热 SID，缓存 key **绝非**“必然 miss”；`探针 P1`（`CAP_DAC_OVERRIDE`）可被窗口前的 AVC 缓存节点拒绝

计划 [§1.3](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L126) 断言：

> `cred_has_capability()` … 伪造 SID ⇒ 缓存 key 必然 miss ⇒ 无需任何前置缓存状态

这是**事实错误**。`sid=1` 是 `SECINITSID_KERNEL`（内核初始 SID），是所有使用 `init_cred` 的内核线程的 SID，也是设备上被查询得最多的 SID 之一（`cred_sid` 读 `security->sid`，见 [hooks.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/hooks.c#L221-L227)；`cred_has_capability` 用 `(sid, sid, CAPABILITY*)` 作 key，见 [hooks.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/hooks.c#L1734-L1768)）。

**设备反汇编证据（`selinux_capable` 本体 `0xffffff800880afac`）**：
- `init_user_ns` 下 `sclass = 5`（`SECCLASS_CAPABILITY`），权限位 `w21 = 1 << cap`（`0x880b024` 处 `csel`、`0x880b044` 处 `lsl`）。
- 先调内联缓存查找 `0xffffff8008809038`（512 桶哈希 `(ssid ^ tsid<<2 ^ tclass<<4) & 0x1ff`）。**命中缓存时直接拷贝缓存节点的 `avd` 并 `tst w21, allowed`**（`0x880b054–0x880b070`）；只有 `allowed` 不含该位才在 `0x880b164` 调 `avc_denied`（`0xffffff8008809a44`），传入的是**缓存的 `avd.flags`**。若该节点是在窗口开启前生成的，`flags` 无 `AVD_FLAGS_PERMISSIVE(1)`，`avc_denied` 返回 `-EACCES`。
- `security_capable` 用 `call_int_hook`：commoncap 返回 0 后**仍会继续执行并采纳后续 SELinux 钩子的非零返回**（[security.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/security.c#L210-L222)、[commoncap.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/commoncap.c#L83-L95)）。所以 `cap_effective` 满位并不能救回被 SELinux 缓存拒绝的 `capable()`。

**策略 ground truth（从 4 份 CIL 重建 v31 二进制策略并直接解析 `te_avtab` 验证）**：`kernel → kernel` 的 `capability` 策略允许位掩码为 **`0x9e02019`**，仅含 9 个 cap：

- 已允许：`chown(0)`、`fowner(3)`、`fsetid(4)`、`net_raw(13)`、`sys_admin(21)`、`sys_boot(22)`、`sys_nice(23)`、`sys_resource(24)`、`mknod(27)`。
- **不在策略允许中**：`dac_override(1)`、`dac_read_search(2)`、`sys_ptrace(19)`、`setuid(7)`、`setgid(6)`、`kill(5)` 等 23 个。

由此推出确定结论：
- `探针 P2`（`chown`）因 `CAP_CHOWN` 在策略允许位内，缓存命中也可能过；而 **`探针 P1` 恰恰依赖 `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`（都不在策略允许位内）**。
- `(ssid=1, tsid=1, tclass=5)` 从开机起就被内核线程反复查询，**窗口开启前几乎必然已在缓存且 `flags=0`**。若它尚未被回收重算，`探针 P1` 就会返回 `-EACCES`；反之若恰好刚被回收并在窗口内重算，又会过。即 **`探针 P1` 的成败取决于窗口落地后的缓存回收时序，是非确定性的**。
- **现有缓解对该失效无效**：
  - [§8 失败表](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L598) 建议“改用新鲜三元组”——对文件三元组有效，但 `capable(CAP_DAC_OVERRIDE)` 的 AVC key 固定是 `(1,1,5)`，换任何文件路径都不会改变这个 key！
  - 建议“写 `/sys/fs/selinux/avc/cache_threshold=0` 清缓存”（[§1.3 line 128](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L128)、[A3-R12](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L623)、[§10.6](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L640)）有三处错：
    1. 写该文件**只赋值全局变量**（[selinuxfs.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/selinuxfs.c#L1384)），**本身一个节点也不释放**；回收只发生在后续 `avc_alloc_node()` 内（[avc.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/avc.c#L567-L580)）。
    2. 文件模式是 `0644 root:root`（[selinuxfs.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/selinuxfs.c#L1496-L1497)），**adb shell（uid 2000）因 DAC 根本写不了**，必须由 B（uid/fsuid 0）写；而 B 写它还要求 `file:write` 与 `security:setsecparam` 两条 AVC 不撞上 `flags=0` 的旧缓存。
    3. 由 B 写 `/sys/fs/selinux/avc/cache_threshold` 违反当前 [P6“设备写仅限 `/data/local/tmp`”](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L581)，也与 §7.4“after 探针全部只读”冲突。
- QEMU **完全无法暴露此问题**（`ss_initialized=0` 直接 `goto allow`，不走 `permissive_map` 也不产生该 AVC 语义）。真机第一次跑就可能在此踩雷且归因困难。

**建议修法（零额外 pair、无需写 `cache_threshold`）**：
- 默认 `avc_cache_threshold = AVC_DEF_CACHE_THRESHOLD = 512`、`AVC_CACHE_SLOTS = 512`（[avc.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/avc.c#L41-L44)），稳态下新 miss 插入就会触发 `avc_reclaim_node`。
- 在 B 完成 `cred+8` 修复之后、`kernel_proof_stage=1` 发布之前，插入一段**有界、只读的缓存刷新循环**：用 `stat()`/`access()` 访问一组预先离线选定、覆盖大量不同 label（不同 `tsid`）的安全系统路径（明确列入 RUNBOOK 白名单以符合 P7，**严禁包含 `/sys/fs/selinux/policy`**，不读其他应用私有数据内容），驱动 `avc_alloc_node`/`avc_reclaim_node` 淘汰预窗口节点；然后执行 `探针 P1` 并检查真实返回值，未达标按有界轮次重试刷新，超限则记录明确失败（不 spawn 或按既定失败策略 park）。
- 由于 `dac_override` 不在 `kernel` 策略允许位里，`探针 P1` 一旦成功，本身就是 `flags=PERMISSIVE` 生效且 `cap_effective` 可行使的强证据。同步删除/改正 §1.3 line 126、line 128、§8、A3-R12、§10.6 的错误表述。

---

### F2（Phase 0 阻断）：G0.1 拉策略命令在真机必败，`highbit==0` 验证方式不成立；G0.12 关键字写错

1. **`adb shell cat /sys/fs/selinux/policy` 在本机 Enforcing 下不可读（已实测）**
   - 真机只读实测返回 47 字节文本：`cat: /sys/fs/selinux/policy: Permission denied`。`adb exec-out` 在远端失败时 host 侧仍返回 `rc=0`，若只看退出码或只看文件非空都会误判；必须校验二进制 magic `0xf97cff8c`。
   - 窗口开启后该读法又被计划自己的 **P1 红线禁止**（触发伪造 map 的 `ebitmap_write` 越界写）。所以这条命令**在窗口外被拒、在窗口内禁用，任何安全阶段都走不通**。
2. **命令与判据内容不匹配，且工具缺失**
   - 即使拿到二进制 policy，[G0.1](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L442) 和 [§12](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L694-L699) 给的 `seinfo -t kernel -t shell` 只查类型信息，**不会 dump `permissive_map.highbit`**，无法证明 `highbit==0`。
   - 当前 host 上**没有安装 `seinfo`/`checkpolicy`，Python `setools` 模块也不存在**；可用的离线库是 `/usr/lib/x86_64-linux-gnu/libsepol.so.2`（3.9-2）。
3. **precompiled 文件版本陷阱（已实测）**
   - `/vendor/etc/selinux/precompiled_sepolicy` 是 shell 可读普通文件，但它头部 `policyvers = 30`、`plat_sepolicy_vers.txt = 29.0`；而**当前运行内核加载的策略 `/sys/fs/selinux/policyvers` 实测为 `31`**（本内核 `POLICYDB_VERSION_INFINIBAND = 31`，见 [security.h](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/include/security.h#L43-L47)）。
   - 即设备运行策略是开机由 CIL 编译出的 **v31**，不是那份 v30 precompiled。直接把 v30 文件当“已加载 policy”解析是错误来源（本例 v30/v31 的 `K/S` 恰好相同，但这是碰巧一致，必须显式核验而不是混用）。
4. **`highbit==0` 不能用 logcat 基线证明**
   - [§7.2](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L521-L524) 用 `logcat` 里有没有 `permissive=1` 判断策略是否本来就有 permissive type：**没有日志不等于没有 permissive type**（允许流量和 `dontaudit` 覆盖的拒绝都不产生 `permissive=1` 行，见 F5）。这只能作为辅助线索，不能叫交叉验证。

**我在本轮离线已把 G0.1 的关键结果直接算出来并交叉验证（无需读 `/sys/fs/selinux/policy`）**：

- 以 shell 身份从设备拉取 4 份 shell 可读普通文件 CIL（普通文件读取**不走** `security_read_policy`，窗口外安全，也不受 P1 的 `ebitmap_write` 风险影响）：
  `plat_sepolicy.cil`、`mapping/29.0.cil`、`plat_pub_versioned.cil`、`vendor_sepolicy.cil`。四份 `typepermissive` 命中数**全为 0**，编译产物的 `permissive_map` 头为 `(64, 0, 0)`（`last_bit=0` → 运行时 `highbit=0`）。
- 用 host 自带 `libsepol.so.2` 按 `P, M(29.0.cil), V(plat_pub_versioned.cil), Vd(vendor_sepolicy.cil)`、`multiple_decls=1, mls=1, attrs_expand_generated=1` 编译 **v30**，所得 `type`/`class`/`role` 的**全部名称→数值映射与设备 precompiled v30 100% 一致**，文件字节数也完全相同（`1,036,820`）。
- 同一组 CIL 与参数编译为设备运行的 **v31**：
  - **`K (kernel) = 786`、`S (shell) = 1162`**（`init=773`、`su=1169`、`untrusted_app=1191`、`unlabeled=483`，与 v30 一致），且在所有能成功构建的 CIL 顺序变体下 `K/S` 均不变。
  - 内核实时接口 `/sys/fs/selinux/initial_contexts/kernel` 读取结果为 **`u:r:kernel:s0`**。该接口内部调 `security_sid_to_context(..., force=0)` → **`sidtab_search`**（与 `security_compute_av` 查 `ssid` 完全同一入口，[services.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/ss/services.c#L1318-L1322)），直接证明**运行内核中 SID 1 在 `sidtab_search` 下绑定到 `kernel` type（786）**。
  - `K-72..K-72+63`（`714..777`）与 `S..S+63`（`1162..1225`）的 type→名称映射也已在本地算出且各值无重名冲突。

因此：
- **G0.1 可直接改写为上述“拉 4 份 CIL + host `libsepol` 编译 v31 提取 `p_types` 与 `permissive_map` 头 + 读 `initial_contexts/kernel` 钉 SID1 绑定”的可复现离线脚本**，不依赖 `seinfo` 和 `/sys/fs/selinux/policy`。
- **建议直接删除 §6.1 带状回退**（[§6.1](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L480-L486)）。它在 `K/S` 未钉死时仍用 `K-8`、`S-64` 描述窗口（自相矛盾），且把整机降级面扩到约 192 个 type、把禁碰的 policy 读越界从 `+36B` 放大到 `+60B`——既然真值已可离线精确获得，保留这个降级更宽的回退只有负收益，离线不过就应 fail-closed 停在 Phase 0。

**G0.12 也有硬错误**（[PLAN line 453](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L453)）：
- CIL 的关键字是 **`typetransition`**，不是 `type_transition`（我在设备 CIL 全文统计 `(type_transition` 命中 **0**）。若照字面去 grep `type_transition`，会得到“0 条转移规则”的假结论。
- 用属性展开精确计算所有源集合包含 `kernel` 的 `typetransition` 规则，共 **12 条**，其中 `process` 类有两条：
  - `(typetransition kernel init_exec process init)` → 迁到 `init`（type `773`，**在窗口外、Enforcing**）。
  - `(typetransition domain crash_dump_exec process crash_dump)` → `kernel ∈ domain`，同样适用于 `kernel`，迁到 `crash_dump`（**窗口外、Enforcing**）。
- 文件/目录类非 process 转移的 target 均为 `system_data_file`（迁到 `logcat_data_file`），不涉及 `/data/local/tmp` 的 `shell_data_file`，所以 `a3-status.txt` 默认标签不受这几条改写。
- 对当前 Shizuku 路径：starter `libshizuku.so`（`apk_data_file`）和 `app_process`（`zygote_exec`）不在上述两条 process 转移的目标内，exec 后 `new_tsec->sid` 仍为 `1`（kernel 域、在窗口内）——这是好消息。但 G0.12 的离线枚举方法必须改为解析 `typetransition` 并做属性展开（或直接查二进制 avtab 的 `AVTAB_TRANSITION`），不能靠 grep 错关键字。

---

### F3（实现/清理安全阻断）：派生构建脚本未去掉 `GL_CHAIN_ROUTE_A_PERMISSIVE`，旧 A2 块会二次消费 pair 7/8 并使 `boot_id` 恢复被跳过

- [§5.5](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L428) 规定 `rebuild-device-a3.sh` 和 `rebuild-qemu-a3.sh` 从 `rebuild-*-perm.sh` 派生并“**加** `-DGL_CHAIN_ROUTE_A_FAKECRED=1`”，**没有写删除 `-DGL_CHAIN_ROUTE_A_PERMISSIVE=1`**，全文也没有 `#undef` 或屏蔽旧代码的要求。
- 原 `rebuild-*-perm.sh` 确实带着 `-DGL_CHAIN_ROUTE_A_PERMISSIVE=1`（[rebuild-device-perm.sh](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/rebuild-device-perm.sh#L30-L32)）。若两个宏同时定义：
  1. A3 自己的 `A2'-W1`（pair 7）与 `A2'-W2`（pair 8）已经消费了 pair 7/8。
  2. 执行到 `state=2`、子进程 status 之后，旧的 `#ifdef GL_CHAIN_ROUTE_A_PERMISSIVE` 块（[ghostlock.c:10021-10082](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L10021-L10082)）**还会再跑一遍**，对 pair 7/8 再次调 `s1_pair`。
  3. `s1_pair` 检测到重用会打印 `PAIR-REUSE`、置 `g_pair_reuse=1` 并返回 `0`（[ghostlock.c](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L206-L213)）；`gl_write_common` 见到 `g_pair_reuse`/`fake_lock==0` 会打印 `ABORT-PAIR-REUSE` 并返回 `-1`（[glstage.c](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/src/glstage.c#L724-L734)）。
  4. 旧块随后调 `gl_park_safe("route-a-perm-fail")`，而 `gl_park_safe` 在 `g_pair_reuse != 0` 时**跳过 pair-9 恢复写（`cl=0`）**（[ghostlock.c:4652-4660](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L4652-L4660)），然后永久 `pause()`。
- 后果不只是 QEMU checker 报错：`random_table[5].data` 停留在 pid oracle 写入的 `task+0x5F8`，**不再指向 S+0x700**，全局 `boot_id` sysctl 持续读到 B 的 pid 内存；若 `proc_do_uuid` 的再生条件命中（计划自己在 H2 注释中分析过该风险），还会向 `task+0x5F8` 写随机字节。这是可预见的内核污染路径，而 A3 真机判据不用 checker 判 PASS，更依赖宿主机人工看日志。
- 模板侧同样含糊：`nodeA` 初始化与现有 4 条 `_Static_assert` 目前都在 `#ifdef GL_CHAIN_ROUTE_A_PERMISSIVE` 里（[glstage.c:1529-1552](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/src/glstage.c#L1529-L1552)）。若脚本删掉旧宏，旧断言和 `nodeA` 初始化都会消失，而 §5.2 新断言没补 `GL_PERM_NODE_OFF`/`GL_PERM_VALUE_OFF` 的完整范围检查；若保留旧宏，`ghostlock.c` 又双跑。

**修法**：
- 构建脚本明确**移除 `-DGL_CHAIN_ROUTE_A_PERMISSIVE=1`**；同时双保险地在 `glstage.c` 和 `ghostlock.c` 旧 A2 块上改为 `#if defined(GL_CHAIN_ROUTE_A_PERMISSIVE) && !defined(GL_CHAIN_ROUTE_A_FAKECRED)`。
- A3 的模板块在 `#ifdef GL_CHAIN_ROUTE_A_FAKECRED` 下**完全自包含**：独立初始化 `nodeA`（含 `next=S+0x840`）、`nodeB`、value 槽、fake cred、fake tsec，并写齐自己的全套边界 `_Static_assert`（含 `GL_PERM_NODE_OFF`、`GL_PERM_NODE2_OFF`、`GL_PERM_VALUE_OFF`、`GL_CRED_OFF`、`GL_TSEC_OFF` 对 pair 区末端 `0x6E0`、PRV 末端 `0x720` 和模板尾 `0xA00` 的约束；`startbit` 宏表达式用 `(GL_PERM_KERNEL_TYPE - 72)`、`(GL_PERM_SHELL_TYPE - 64)` 而非字面数）。
- 在 A3 分支补齐 `#ifndef GL_LINK_POLICYDB #error`（原 `#error` 也在旧宏块内）。

---

### F4（Phase 2 阻断）：QEMU 验收按现文客观不可能 PASS

计划声称 Phase 2 有可满足的 `check-routeA-a3-log.py` PASS 判据（[Phase 2](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L462-L469)、[§5.5](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L431-L432)），但按现文实现会**必败**：

1. **QEMU 里 P1 目标文件不存在（必 `ENOENT`）**
   - 现有 initramfs 只有 `/proc /sys /dev /tmp /data/local/tmp` 和几个根文件（[build-initramfs-perm.sh:35](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/build-initramfs-perm.sh#L35)、`45-60`，实际 `initramfs/` 已核对），**没有 `/data/system/users/0/settings_secure.xml`**。
   - §5.5 规定 `build-initramfs-a3.sh`“**只改二进制/CPIO 名**”，于是 `探针 P1` `open()` 必返回 `-1`/`ENOENT`，而 Phase 2 硬门要求 `P1 rc=0`。
   - 修法：在 `build-initramfs-a3.sh` 的 `fakeroot` 打包段创建 `data/system/users/0/settings_secure.xml`，并设 **`chown 1000:1000` + `chmod 0600`**（模拟真机 system uid、0600、非属主需 `CAP_DAC_OVERRIDE` 才能打开的 DAC 语义，避免 uid 0 属主直接免 cap 读取）。

2. **checker 在 host 串口日志里找 guest 内部文件的内容，但没有任何环节把这些内容打到串口**
   - §5.4 只要求把 `a3-status.txt` 和 `a3-probe.txt` 写进 **guest 的 `/data/local/tmp`**（[PLAN lines 412-422](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L412-L422)），没有要求把内容 `write(1, ...)` 输出到控制台。
   - `run-routeA-a3-qemu.sh` 按 §5.5“只改 `INITRD=`”，沿用看到 `SERVER: alive` 后 **sleep 3s 就 kill QEMU** 的逻辑（[run-routeA-perm-qemu.sh:29-34](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/run-routeA-perm-qemu.sh#L29-L34)）；`qemu-init` 也不会代为 `cat` 这些文件（[qemu-init.c](file:///home/fangqiyu/projects/mate20-root/scripts/qemu-init.c#L734-L753)）。
   - host checker 只 `open(sys.argv[1])` 读串口日志（[check-routeA-perm-log.py:23](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/check-routeA-perm-log.py#L23)），guest 内文件内容永远进不了 host 日志。
   - 修法：B 在 `kernel_proof_stage=1` 之前，把两份结果**同时格式化打印到 stdout 并 `fflush(NULL)`**（例如带固定前缀 `[a3-status] ...`、`[a3-probe] ...` 的结构化行），checker 只对这些串口标记行做精确正则断言。

3. **正则格式与 `rc` 约定未定义/写错**
   - `/proc/<pid>/status` 原始行是 `CapEff:\t0000007fffffffff`（现有代码原样打印 raw line，[ghostlock.c:10002-10008](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L10002-L10008)），而 §5.5 要求新增 `CapEff=0000007fffffffff`（等号形式），照字面写正则会永不命中。应明确写成 `child status: CapEff:\s+0000007fffffffff`（或 `a3-status` 自定义格式单独一行）。
   - §5.4 说 `open()` 探针失败记 `rc=1`（A2 阴性对照），但 `open(2)` 失败返回 **`-1`**。必须统一显式定义 `p1_rc = (fd >= 0) ? 0 : 1`、`p1_errno = errno`（成功时 `close(fd)`），并在计划里写死字段格式。

---

### F5（验收可信度阻断）：第 11 行 `W1b` 唯一判据同时存在假 PASS 与不可满足路径，且“记为 A2 等效宽度”标签掩盖真实降级面

这是原审查 B 在 R1–R4 反复拉锯、最后给出 ACCEPT 的点（[PLAN line 556](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L556)、[§13 R4](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L729)）。独立核查后，**R4 的“no false-PASS / no unsatisfiable criterion”结论不成立**。

1. **假 PASS 根源：`permissive=1` 日志会被 `dontaudit` 抑制，且策略已允许的访问根本不打日志**
   - 即使 `permissive_map` 放行，`avc_denied` 也只更新缓存副本的 `allowed`，**不更新当前栈上 `avd->allowed`**（[avc.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/avc.c#L1007-L1012)、`avc_update_node` 先 `avc_node_populate` 拷贝 `orig->ae.avd` 再改新节点，见 [avc.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/avc.c#L883-L896)）。
   - 随后的 `avc_audit_required` 仍用本地旧 `avd->allowed` 算 `denied = requested & ~avd->allowed`，且 `if (denied) audited = denied & avd->auditdeny`（[avc.h](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/include/avc.h#L76-L100)）。`avd->auditdeny` 被 `dontaudit` 清零（`AVTAB_AUDITDENY` 在 [services.c](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/ss/services.c#L669-L713) 中累加清除），所以**被 `dontaudit` 覆盖的权限即使在 permissive 下被放行，也不产生任何审计日志**。
   - 若访问本来就是策略允许的，`denied==0`，走 `audited = requested & avd->auditallow`（通常为 0），同样**无日志**；且 `permissive=...` 字段只在 `sad.denied != 0` 时才打印（[avc.c:752-755](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/avc.c#L752-L755)）。
   - 结论：当 `W1b` 失败、`init`（773）等意外进入窗口时，它们的**正常允许流量和 `dontaudit` 拒绝流量都不会产生 `permissive=1` 行**。判据①（“没有出现窗口外的 `permissive=1`”）就会**在真空里满足（假 PASS）**。判据②只要求 `kernel`/`shell` 有日志，B 自己随便就能满足②。

2. **判据③在正确运行下可能客观不满足（假“未验证”）**
   - 判据③要求 `K-72..K-72+63`（`714..777`）里“至少有一个对应域产生 avc 行”。
   - 我们导出的精确 type 映射显示，`714..777` **绝大多数是非进程域的 `*_hwservice` 服务标签**（`714..765` 几乎全是 `hal_*_hwservice`/`hidl_*_hwservice` 等，它们不会作为进程的 `scontext` 出现）；该带内真正的进程域只有 `hwservicemanager`(766)、`idmap`(768)、`incident`(770)、`init`(773)、`inputflinger`(776) 等少数几个，且 `dontaudit` 多、拒绝率低。
   - 当 `W1b` **正确落地**（`maps[0]=0`）时，这些域维持 Enforcing + `dontaudit`，整个采集期一条 AVC 都不打完全可能 → 判据③判“未验证”。这直接违背 R4 宣称的“正确运行可满足”。

3. **采集与运维细节也未闭环**
   - §7.2 里“设备侧 `-f` 采集”整行在代码块里**以 `#` 注释掉**（[PLAN line 517](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L515-L520)），而 A3-R18 又把“已同时开设备侧 `-f`”当成丢行防线写进残余风险（[line 629](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L629)）——按现文执行时设备侧备份根本不会启动。
   - `logcat -b events -g` 的 dropped 计数是环形缓冲维度的统计，不能等价定位“窗口期间 USB 丢行”；若塑形 232s 期间已有历史 dropped，“非 0 判未验证”会导致整轮恒未验证。

4. **“A2 等效宽度”这一记账标签本身是错误且误导性的**
   - [§0 line 43](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L42-L43)、G0.1、§7.4 第 11 行多处写：`W1b` 未落地时“窗口记为 **A2 等效宽度**”。
   - 但 A2 的节点在 `startbit=1098`，从不放行 `kernel`(786) 或 `init`(773)（A2 RUNBOOK 明确写过 init/kernel 仍 Enforcing）。A3 的 `W1b` 失败窗口却是 **`{kernel(786)} ∪ {S..S+63} ∪ (714 + maps[0] 位型)`**，按确定性位型**确定包含 `init`(773)**（A3-R18 自己也承认其降级面大于 A2 产生过的任何结果，[line 629](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L629)）。
   - 把“比 A2 多出 kernel + init 的窗口”记成“A2 等效宽度”，会让事故后的安全记账严重低估整机降级面。

**推荐替代方案（已用设备反汇编与二进制策略双重验证，0 额外 pair，精确全量读回 `permissive_map` 对域的判定）**：

用 **`/sys/fs/selinux/access`（selinuxfs 事务查询接口）**，由 **adb shell** 调用，彻底取代基于 logcat 的第 11 行：

- **文件存在且 DAC 开放**：设备实测 `ls -l /sys/fs/selinux/access` 为 `-rw-rw-rw-`（源码 `S_IRUGO|S_IWUGO`，[selinuxfs.c:1808](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/selinuxfs.c#L1808)）。
- **adb shell 的接口门禁是策略显式允许，与 AVC 缓存 `flags` 无关（确定性）**：
  - `sel_write_access` 门是 `avc_has_perm(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV)`（[selinuxfs.c:768-770](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/selinuxfs.c#L768-L770)；设备 `0xffffff80088187b0` 反汇编确认参数 `tsid=2, tclass=1, perm=1`）。
  - 真机 `/sys/fs/selinux/initial_contexts/security` 实测为 **`u:object_r:kernel:s0`**，即 SID 2 的 `type` 也是 `kernel`(786)。
  - 二进制策略 `te_avtab` 实测 `(source=shell 1162, target=kernel 786, class=security)` 的 `AVTAB_ALLOWED = 0x9`，包含 `compute_av` 对应位。因此 `shell` 对该接口的 `compute_av` 请求在策略 `allowed` 里已满足，**即使命中 `flags=0` 的旧缓存节点，`denied=0` 也直接通过**。反观 B 自己的 `current_sid()=1`（`kernel` 域）并没有这条策略 allow，所以**应当由 adb shell 查，而不是由 B 查**。
- **绕过 AVC 缓存、直接返回 `permissive_map` 计算出的 `flags`**：
  - `sel_write_access` 在转换两个 context 为 SID 后**直接调用 `security_compute_av_user`**（不经过 `avc_lookup`；设备反汇编在 `0xffffff80088188d0` 直接 `bl 0xffffff8008821a00`）。
  - `security_compute_av_user` 在 [services.c:1190-1199](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/ss/services.c#L1190-L1199) 查 `scontext->type` 并设置 `avd->flags |= AVD_FLAGS_PERMISSIVE`（设备 `0xffffff8008821a00` 反汇编已逐指令核对读取 `scontext->type` 与 `policydb+0x1d0/+0x1c8`）。
  - 返回串格式为设备实测字符串 `"%x %x %x %x %u %x"`（源码对应 `allowed, 0xffffffff, auditallow, auditdeny, seqno, flags`，[selinuxfs.c:797-801](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/security/selinux/selinuxfs.c#L795-L801)；`avd.flags` 在 offset 16，设备反汇编把 `[sp,#24]` 即 `flags` 作为第 6 个可变参压栈）。所以**第 6 个空格分隔的十六进制 token 就是 `flags`，`flags & 1` 即该 `scontext` 的 type 是否在 `permissive_map` 中**。
- **不触碰被禁的 `policydb_write` 序列化路径**：该接口只算 AV，不调用 `ebitmap_write`/`policydb_write`，**不存在 P1 的 `+36B` 越界写风险**。查询的 `scontext` 计算也不读写目标三元组的 AVC 缓存节点。
- **执行方式**：
  - `simple_transaction` 每次 open 只允许一次 write（[libfs.c:748-752](file:///home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/fs/libfs.c#L748-L752)），故按 `open(O_RDWR) → write("scon tcon tclass") → read → close` 逐次查询。
  - 建议 Phase 1 附带编译一个极小的静态 helper 推到 `/data/local/tmp`（或由现有交叉工具链生成），在 after 探针阶段由 **adb shell** 运行：
    - `tcontext` 用固定的合法上下文 `u:r:shell:s0`；`tclass` 用运行时 `cat /sys/fs/selinux/class/process/index` 的值（设备实测为 `2`，即 policy class value，`security_compute_av_user` 内部不做 `unmap_class` 而是直接作 `class_val_to_struct` 索引）。
    - 对所有 `domain` 属性成员 type（离线由编译后策略/属性表导出清单）查询 `u:r:<type_name>:s0`。这些上下文因策略中存在 `(roletype r domain)`（两份 CIL 均已核实）而合法；对非 domain 类型如需也查，可在 Phase 0 为其配有效 role（`object_r` 等）。
    - helper 汇总所有 `flags & 1` 为 1 的 type 名称集合，host 断言该集合**严格等于 `{kernel} ∪ (S..S+63 内的 domain 类型)`**，无任何集合外域为 permissive。这等价于直接读回 `permissive_map` 对全部进程源类型的判定，**同时证明 `W1b` 已清掉 `maps[0]` 污染、窗口无多余域**，既不依赖 logcat、也不怕丢行或 `dontaudit`。
- **合规声明**：向 `/sys/fs/selinux/access` `write()` 查询串属于对 selinuxfs 事务接口的写调用，副作用限于内核临时分配一页应答缓冲、`compute_av` 门的一次常规 AVC 检查，以及 `security_context_str_to_sid` 对新上下文可能新增的 `sidtab` 缓存项（不修改策略与 `permissive_map`）。若采用此方案，必须在计划 P6 与真机授权清单中**显式列为白名单例外**（与窗口内禁读 `/sys/fs/selinux/policy` 明确区分开）。

logcat 全程采集可以保留作辅助观测（不删历史证据），但**不再作为 `W1b` 的唯一判据**。同时删除全文的“A2 等效宽度”措辞；若 `W1b` 读回失败，直接按 helper 实测到的真实 permissive 域集合记录。

---

### F6（流程门阻断）：审查状态、正文与 Phase 3 门禁互相矛盾，现有 ACCEPT 记录无效

- [§0 line 44-49](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L44-L49) 声称两名审查员已 ACCEPT；[§13 表头下 line 721](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L721) 却仍写着“**待填。计划定稿后送两名独立审查员**”。
- 正文 [§0 line 42](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L42-L43) 仍写着第 11 行窗口内 `scontext` “只能是 `kernel`/`shell`”，与 R3/R4 修入 §7.4 的 `{K} ∪ {S..S+63}`（65 type）直接冲突——证明 §13 台账对应的文本版本与当前正文并未完全同步。
- 审查台账自相矛盾：[§13 R2 A 行](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L730) 写“§5.5 把全部 Shizuku/server 依赖正则降级为可选”，而 [§5.5 正文](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L432) 写的是 **QEMU checker 保持它们为必需**（这一点 §5.5 正文本身是对的，台账写错了）。
- 阶段顺序矛盾：§0 line 38 与 [Phase 3](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L471-L474) 把“两名独立审查”放在 **Phase 1 实现 + Phase 2 QEMU 之后**，用于放行 Phase 4 真机；而 §13 记录的是**计划文本阶段**的审查。计划审查 ACCEPT 不能替代对实现 diff 和 QEMU 证据的 Phase 3 审查。

**修法**：修订后 pin 计划文件 `sha256`；清理台账与正文冲突；明确 §13 只是“计划离线评审记录”，真机前 Phase 3 必须针对**实际代码 diff + 构建产物 sha + QEMU PASS 日志**重新取得两名独立审查 ACCEPT。

---

## 三、中优先级实施与运维缺陷（建议在 Phase 1 前一并修入）

1. **M1：`gl_proof_signal` 现有 proof 路径循环会把文件写到根目录 `/`，违反 P6 且弄丢预期路径的 proof 文件**
   - 真机只读实测：`/tmp` **不存在**，`/` 为 `drwxr-xr-x root root`（`0755 root:root`），`/data/local/tmp` 为 `drwxrwx--x shell:shell`，且 Dec 29 遗留的 `/data/local/tmp/proof-uid0.txt`（`root:shell` 32B）仍在。
   - B 在 A3 后 `fsuid=0`（`/` 属主可写）+ 源 type `kernel` 在 permissive 窗口。现有 `paths[] = {"/tmp/...", "/proof-uid0.txt", "/data/local/tmp/proof-uid0.txt"}` 依次尝试 `O_CREAT`（[ghostlock.c:3844-3845, 3922-3937](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L3922-L3937)）：
     - 第 1 个 `/tmp/...` 因目录不存在失败；
     - 第 2 个 **`/proof-uid0.txt` 会在根文件系统直接创建成功并 `break`**，根本走不到 `/data/local/tmp/proof-uid0.txt`！
   - 结果：违反 P6“设备写仅限 `/data/local/tmp`”；预检清掉旧 `/data/local/tmp/proof-uid0.txt` 后该路径反而为空，任何按 A2 路径去 `cat` 的步骤假 FAIL；同时根目录残留一个不受现有清理清单管理的文件。
   - 修法：在 `GL_CHAIN_ROUTE_A_FAKECRED` 下将 proof 路径**限定为仅 `/data/local/tmp/proof-uid0.txt`**，保留 parent 端对应路径读取一致性。

2. **M2：A3 新增状态文件可跨重启残留，无本轮唯一性绑定（重跑时有假 PASS 面）**
   - `a3-status.txt`、`a3-probe.txt` 都在持久 `/data/local/tmp`，继承的 precheck 脚本不认识这两个新文件。若重跑或上一轮写过合格内容而本轮 B 未写到，host `cat` 会读到陈旧文件。
   - 修法：把这两个文件和 proof 文件纳入授权后的 pre-run 清理与 precheck 残留检查；同时在启动前由 host 生成一次性 `nonce` 传入 B，B 把 `nonce` 和当前 `boot_id`（host 侧可校验当前启动值）写进 `a3-status.txt`/`a3-probe.txt` 与串口输出行，after 探针必须核对 `nonce` 匹配。文件 `open` 显式用 `0644` 并 `fchmod`（当前 shell `Umask=0000`，显式设定可避免依赖环境）。

3. **M3：写编号存在两套互相冲突的体系，极易改错变量映射**
   - §4.2 定义 `A3-W1 = real_cred`、`A3-W2 = cred`、`A3-W3 = zero8 cred+8`（[line 288-290](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L288-L290)）；
   - §5.3/§7.3/§7.4 行 1 又用 `W3 = real_cred`、`W4 = cred`、`W5 = cred+8 zero8`（[line 535-537](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L535-L537)）；
   - 但 §7.4“读回映射”表 [line 564-566](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L564-L566) 又退回 `A3-W1/W2/W3` 表示这三笔，§8 [line 596](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L596) 又用 `W3/W4`。
   - 修法：全局只保留一套名字，推荐 `PERM_W1`、`PERM_W1B`、`PERM_W2`、`CRED_W1`（`real_cred`）、`CRED_W2`（`cred`）、`CRED_FIX`（`cred+8`），固定映射到 walk `5..10`；结果行、成功门 `if (...)`、CHAIN-FAIL 打印与 checker 正则全部统一引用这组名。

4. **M4：写前门参数断言不完整（部分 fail-open）**
   - `hb < max(K,S+63)+1` 目前只 `WARN` 并继续执行 cred 替换与 spawn（沿用 [ghostlock.c:10044-10048](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L10044-L10048) 风格），而 §7.4 行 1 到事后才查“无 `WARN highbit`”。应在 **A2'-W1 之前**把 `hb == 0 || hb < max(K,S+63)+1` 设为硬 park 门。
   - W2 会同时写 `protectable`（`pdb+0x1d4` = `value` 的第 4 字节，即 `(S >> 32) & 0xff`）。计划依赖 `protectable != 0` 防止 `try_free` `kfree(S+0x800)`（A3-R13），但没有前置断言。在写前门加 `(((S >> 32) & 0xff) != 0)` 硬检查，零成本消掉一个隐含假设（实测 S 的该字节为 `0xef`；RUNBOOK 写的典型值 `0xc0` 只是旧例子，以运行时断言为准）。
   - `pdb` 规范内核地址检查、`S` 页对齐（直接断言 `(S & 0xfff) == 0`，比仅 4 字节对齐更贴合页布局假设）一并放入前置门。

5. **M5：`struct shared_result` 新字段与 harden 握手的并发发布顺序**
   - 若在 `struct shared_result` 中无条件新增 `threads` 字段，会改变结构体大小/后续字段偏移（`mmap` 后的 `memset(sh2, 0, sizeof(*sh2))` 立即数也会变，见 [ghostlock.c:5342-5348](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L5342-L5348)），导致 **Phase 1 ②“未加 FAKECRED 宏构建非调试节逐字节一致”失败**。新字段和 harden 写 `threads` 的代码都应包在 `#ifdef GL_CHAIN_ROUTE_A_FAKECRED` 内。
   - B 侧必须**先写 `shared->a3_threads`，再做 `__atomic_store_n(&shared->harden_status, ok ? 1 : -1, __ATOMIC_RELEASE)`**（现有发布点在 [ghostlock.c:4098-4104](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/tools/ghostlock.c#L4098-L4104)）；父进程在 ACQUIRE 读到 `harden_status` 之后再读 `a3_threads`。若把 `threads` 写在 `harden_status` 发布之后，父进程可能读到 0 而误 park。写前门位置建议明确在父进程 harden 握手完成之后、**write1 之前**（此时若失败用与周围一致的永久 `pause()` 即可，无需提前消耗 pair 9；在 A2'-W1 前同样满足要求）。

6. **M6：派生 RUNBOOK 的继承声明会带入冲突命令**
   - [§7 line 492](file:///home/fangqiyu/projects/mate20-root/work/diag/shizuku/PLAN-A3-FAKECRED.md#L492) 写“沿用 `RUNBOOK-A2 §0–§6` … 差异如下”，但 `RUNBOOK-A2` 内部 §3 又引用 `RUNBOOK-ROUTE-A §4.0–§4.6`，且 A2 写有“**只跑一个** before 探针”（A2 §4.1）、“after 只发 §4 表中的只读命令”（A2 §3.4），与 A3 §7.2 新增多条 before 命令、后台 `logcat` 采集、§7.4 新探针表存在字面冲突。
   - 派生 `RUNBOOK-SHIZUKU-ROUTE-A-A3.md` 时应把“**完全替代 A2 的 §4.1、§4.3 探针表与 after 纪律条款，其余按清单逐项引用**”写成显式替代表，避免执行者同时面对两套互相排斥的禁令。

---

## 四、建议的修订与复审顺序

按低风险、先把真值离线钉死的原则，建议依次执行：

1. **先改 Phase 0（纯离线 + 只读）**：用上述已验证的 CIL + `libsepol` 方法固化 `K=786`、`S=1162`、`highbit=0`、SID 1→`kernel` 绑定、两段 type→名称表与 `typetransition` 枚举；删除 §6.1 回退；同步 G0.2–G0.13 与代码锚点。
2. **补齐 F1 缓存刷新与 F5 直接窗口读回**：明确 B 的只读 miss 刷新循环（替代无效的“新鲜文件三元组”和“写 threshold=0 即清缓存”），并把 `/sys/fs/selinux/access`（adb shell 调用的 domain 集合读回）作为 `W1b` 与窗口集合的主判据；在 P6 与授权清单里显式声明其例外边界。同时修正 F1 相关全部错误论述和“A2 等效宽度”标签。
3. **修正 F3 宏隔离与自包含模板**：脚本去旧宏 + 源码 `#if defined(...) && !defined(...)` 双保险 + A3 完整模板断言与 `GL_LINK_POLICYDB` `#error`。
4. **修正 F4 QEMU 可验证闭环**：initramfs 预置 `1000:1000 0600` 的 `settings_secure.xml`；B 把探针与状态行同步打到串口并定义唯一标记与 `rc/errno` 格式；checker 正则按真实格式写。全 run 在 QEMU 跑通 PASS（仍注意：QEMU 只能验写链、`cap_effective` 和文件/caps 行为，不能验 `permissive_map`）。
5. **清理 M1–M6**：proof 路径限定、nonce 与残留清理、写编号统一、`highbit`/`protectable` 前置硬门、`shared_result` 字段 `#ifdef` 与 release/acquire 顺序、派生 RUNBOOK 替代表。
6. **重新走审查并 pin 哈希**：以修订后的计划文件 `sha256` 重新取得计划级审查结论（修复 §13“待填”与正文冲突）；Phase 1/2 完成后，Phase 3 针对**实际 diff、二进制 sha、QEMU checker 输出**再做两名独立审查 ACCEPT，之后才具备申请真机单次运行授权的条件。

本轮产生的临时核验文件（拉取的 CIL、重建的 v30/v31 policy、类型映射与解析脚本）都在 `/tmp` 下，没有写入仓库；如果需要把 G0.1 的可复现离线脚本和钉死的 type 映射正式落到 `work/diag/shizuku/`（实验目录纪律内），可以在你确认后再整理入库。
