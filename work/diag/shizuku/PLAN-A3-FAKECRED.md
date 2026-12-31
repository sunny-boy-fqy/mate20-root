# A3 详细计划（S12）：页内 value 原地改真实 cred 的 `cap_effective`

> **状态：计划，未执行。** 本文件只做只读核查与文档修订：**未改任何代码、未构建、未跑 QEMU、未做任何真机操作**。
> 日期：2026-12-30。设备：HMA-AL00 / HarmonyOS 4.0.0 / Linux 4.14.116 / aarch64 / SELinux Enforcing。
> 基线：A1（uid 0 + `u:r:shell:s0`，`handoff/RUNBOOK-SHIZUKU-ROUTE-A.md` §9）与 A2（伪装
> `policydb.permissive_map`，2026-12-29 真机成功，`handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §8）
> 均已真机成功；A2 的天花板是 **DAC 仍生效（uid 0 但 `CapEff=0`）**。
> **A3 是否 blocked：否。** `work/diag/shizuku/FIX-DESIGN-A3-BB.md` 的 `A3 状态 = BLOCKED`
> 只对已否决的 **D2（S 页 fake cred）** 与 **D4（`init_cred`）** 成立；本文件采用的 **S12**
> （`value = S + X` 页内指针原地写 B 真实 cred 的 `cap_effective`）同时消除了「模板早于 slide」
> 与「`gl_write` 附带写毁 `P+8`」两个阻塞点（推导见 §2、§4、§14）。
> 目标：A2 之上拿到**可行使的部分 capabilities**：`/proc/self/status` 的 `CapEff` **确定置位**
> `CAP_CHOWN(0)`/`CAP_DAC_OVERRIDE(1)`/`CAP_DAC_READ_SEARCH(2)`/`CAP_SETGID(6)`/`CAP_SETUID(7)`/`CAP_SETPCAP(8)`，
> 且能真正通过 `capable()` 门控的操作（P1 打开 `settings_secure.xml`、P2 `chown`）。
> 源码根：`build/Code_Opensource/kernel/`（本文所有 `file:line` 相对该根；`work/...`、`tools/...` 相对仓库根）。

---

## 0. 结论（先看这一节）

1. **推荐设计记作 S12**：不伪造 cred，**原地改 B 的真实 `struct cred`** 的 `cap_effective`（`cred+56`）一笔；
   `value` 取**自有页内地址** `S + X`（`X = 0x9C7`）⇒ 主写把 `S+X` 写进 `cap_effective`；`gl_write` 的附带写/读
   落在 `(S+X)&~3 + 8 / +16 = S+0x9CC / S+0x9D4`，全部在自有页空闲区 ⇒ 既不需要 `slide`，也不破坏任何全局对象。
2. **S12 给到的 caps**：`cap[0] = low32(S) + X`，`S` 页对齐 ⇒ **低 12 位 = `X = 0x9C7` 确定**：
   置位 `{0,1,2,6,7,8,11}` = `CAP_CHOWN`、`CAP_DAC_OVERRIDE`、`CAP_DAC_READ_SEARCH`、`CAP_SETGID`、`CAP_SETUID`、
   `CAP_SETPCAP`、`CAP_NET_BROADCAST`；`S` 在线性映射（39-bit VA ⇒ `PAGE_OFFSET=0xffffffc000000000`，
  `arch/arm64/include/asm/memory.h:69-70`）⇒ `cap[1] = high32(S+X) = 0xffffffXX`（`XX∈0xc0..0xff`）⇒
  仅 **bit 38..63 恒置位**（含 `CAP_PERF_EVENT=38` 与 bit39..63），**bit 32..37 随 S**；
   `cap[0]` bit 12..31 来自 `low32(S)>>12` ⇒ **每次 boot 随机**，不作验收判据（§3、§4.3）。
   **39 位满 caps（`0x7fffffffff`）在构造上不可达**（§14.2），A3 的定位是「可行使的**部分** capabilities（含 DAC 绕过）」。
3. **保持 shell 域、不换 cred**：S12 不写 `task->cred`/`real_cred` ⇒ B 的 SELinux 源 type 仍是 `shell`（1162），
   `tsec->sid` 不变；窗口仍是 A2 已验证的 `nodeB`（`startbit = S-64 = 1098`，`maps[1] = ~0` 覆盖 `S..S+63`）
   ⇒ **`kernel`(786) 不在窗口内**，窗口内无任何全局指针写。
4. **pair 11→13，模板布局只动 PRV**：原有 11 笔（A1/A2 真机已验证）一笔不减；新增两笔：
   `CRED_EFF`（pair 11，写 `cap_effective`）与 `PERM_W1B`（pair 12，`zero8(S+0x808)` 清掉 `PERM_W1` 的附带写对
   `nodeB.maps[0]` 的污染）。`GL_PAIR_COUNT = 13` ⇒ pair 区 `[0x160,0x7E0)`，PRV/bootid 槽 `S+0x700 → S+0x7E0`；
   `nodeB` 仍在 `0x800`（与 A2 逐字节同形）、`value` 槽仍在 `0x880`、模板仍 `0xA00`。
   **不写 `cap_bset`**（原因见 §2.3：exec 后子进程 caps 本来就不确定；把有限的一对 pair 让给 `PERM_W1B` 收益更大）。
5. **窗口严格等于 `(S..S+63)`**：`PERM_W1` 把 `nodeB.maps[0]` 写成 `pdb+0x1c8` 的地址位型（含 3 个额外 domain
   type：`servicemanager(1157)`/`sgdisk(1159)`/`shared_relro(1161)`）；`PERM_W1B` 用 `zero8` 把它清回 0
   ⇒ 最终正位只有 `maps[1]` 一段（`1162..1225`）⇒ `ebitmap_write` **2 组 / +24 B**（A2 实测是 3 组 / +36 B）；
   窗口内 `domain` 成员 36 个（同一 v31 策略下 A2 的窗口含上面 3 个共 39 个）⇒ **比 A2 更窄**。
6. **写序列 13 笔 / 13 次 walk**（§4.2）：`PROBE`(10) → `WRITE1`(0) → `HKIP_ORACLE`(6) → `HKIP_PID_ZERO`(1) →
   `CRED_ORACLE`(2) → `CRED_UID`(3) → `CRED_SGID`(4) → `CRED_EGID`(5) → `PERM_W1`(7) → `PERM_W1B`(12) →
   `PERM_W2`(8) → `CRED_EFF`(11) → `state=2`（唤醒 B 做探针）→ … → `CLEANUP`(9，在 `gl_park_safe` 内)。
   **所有 A3 写（窗口 + caps）都在 `state=2` 之前完成**；`CLEANUP` 最后。
7. **验收不依赖 Shizuku**：主证据是 B（`gl_proof_signal`）自己写出的 `a3-status.txt` / `a3-probe.txt` + 串口
   `[a3-status]`/`[a3-probe]` 标记行 + 能力探针 P1/P2；starter/server 只算附带产物。**P1 的判别力是确定的**：
   - policy 实测 `shell → capability` 允许掩码 = `0x0`（G0.18 离线复跑）；
   - A3 之前 shell 的 `cap_effective = 0` ⇒ 常规 `capable()` 在 `security_capable` 的 `call_int_hook` 里被
     commoncap 的 `-EPERM` 短路，**不会走到 SELinux 的 capability 钩子**（`security/security.c:210-222,277-281`）；
     `security_vm_enough_memory_mm` 同样在 `cap_vm_enough_memory()` 返回 0 时 break（`security/security.c:322-327`），
     `has_cap_mac_admin()` 先被 `cap_capable()` 拒（`hooks.c:3181-3186`）⇒ 这两条路径也到不了 SELinux。
     唯一例外：`selinux_file_ioctl()` 对 `KDSKBENT`/`KDSKSENT` 直接调 `cred_has_capability()`（`hooks.c:3561-3564`）——
     若窗口前恰好有 shell 进程发出该 ioctl，会留下 `(shell_sid,shell_sid,capability)` 旧节点。即使存在这种节点，
     它只会让 P1 返回 `-EACCES`（**假 FAIL**），不会假 PASS。
   - ⇒ 正常路径下窗口内第一次 `capable()` 必是 cache miss → `security_compute_av` 读到伪造 `permissive_map`
     置 `AVD_FLAGS_PERMISSIVE` → 放行。
   - 之前 D2 时代设计的「AVC 刷新循环 / `p1_state` / T1-T2-T3 / 刷新门」**S12 一律不引入**。
8. **门**：Phase 0 离线门（G0.1–G0.18，fail-closed）→ Phase 1 代码与产物 → Phase 2 QEMU 门（13 walk、
   `RESULT: PASS`）→ **Phase 3 两名独立审查 ACCEPT**（机制正确性 / 安全与就绪性；范围含实际 diff、两个 helper
   源码与产物 sha256、QEMU PASS 日志）→ Phase 4 真机**单次**运行。
9. **本文件 §13 只记录计划级审查**；计划级 ACCEPT 不替代 Phase 3 对实现与 QEMU 证据的审查（L14）。

### 0.1 相对 A2 的净变化

| 项 | A2（已真机） | A3（本计划，S12） |
|---|---|---|
| pair / walk | 11 / 11 | **13 / 13**（新增 pair 11 `CRED_EFF`、pair 12 `PERM_W1B`） |
| 模板 pair 区 / PRV | `[0x160,0x6E0)`（11 对）/ PRV `S+0x700` | **`[0x160,0x7E0)`**（13 对）/ **PRV `S+0x7E0`**（6 处引用必改，§4.1） |
| 模板内容 | `nodeB`@0x800 `maps[1]=~0`；value 槽@0x880 | **不变**（`nodeB`/value 槽位置与内容都与 A2 逐字节同形）；新增 X 槽 `S+0x9C7` 只用其地址值 |
| 写目标 | task_struct / `.data`(`random_table`) / `.bss`(`policydb`) / S 页 | **+ B 的真实 cred**（`cred+56`，Route A 已写 `cred+4..31` 同一对象） |
| B 的 cred | 原 slab cred，uid/gid 等 6 字段清零 | 同一真实 cred，**+ `cap_effective = S+0x9C7`** |
| B 的 SELinux 源 type / SID | shell / shell 的 sid | **不变** |
| 放行窗口（最终） | `S..S+63` ∪ `maps[0]` 位型污染（含 `servicemanager`/`sgdisk`/`shared_relro`；39 个 domain） | **严格 `S..S+63`**（36 个 domain；`kernel`/`init`/上述 3 个均不放行） |
| `ebitmap_write` 越界面 | 3 组 / +36 B（A2 实测） | **2 组 / +24 B** |
| B 的 `CapEff` | `0` | 低 12 位 `0x9C7` 确定；高 32 位 `0xffffffXX`（线性映射 `XX∈0xc0..0xff`：bit38..63 恒置位、bit32..37 随机）；bit12..31 随机 |
| B 收尾 | 重启（关机阶段 panic，预期） | **不变**（`task->pid=0` ⇒ `kernel/exit.c:784-785`，与 A2 同） |

---

## 1. 已核实事实（源码 + 设备镜像 + A1/A2 真机证据）

### 1.1 `struct cred` 与 capability 语义

| 事实 | 依据 |
|---|---|
| `struct cred` = **168 B**：`usage@0 uid@4 gid@8 suid@12 sgid@16 euid@20 egid@24 fsuid@28 fsgid@32 securebits@36 cap_inh@40 cap_perm@48 cap_eff@56 cap_bset@64 cap_amb@72 jit_keyring@80 session_keyring@88 process_keyring@96 thread_keyring@104 request_key_auth@112 security@120 user@128 user_ns@136 group_info@144 rcu@152` | `include/linux/cred.h:114-170`；`scripts/verify-offsets.py`（cred 行）；设备镜像 `init_cred` 解码（§12 G0.2） |
| 设备 `CONFIG_HKIP_PROTECT_CRED` **未开**、`CONFIG_DEBUG_CREDENTIALS` **未开** ⇒ `usage` 为 `atomic_t`、无 `magic/subscribers`、无 `task` 反向指针 | `recon/kernel_config.txt:5550`、`:6604`；`include/linux/cred.h:116-135` |
| `capable()` 的 commoncap 判定**只读 `cred->cap_effective`**：`__cap_capable()` 在 `user_ns` 相等时 `cap_raised(cred->cap_effective, cap) ? 0 : -EPERM` | `security/commoncap.c:83-95`；`include/linux/capability.h:99`（`cap_raised`） |
| exec 时（`cap_bprm_set_creds`）：`euid==0` ⇒ `new->cap_permitted = cap_combine(old->cap_bset, old->cap_inheritable)`，`effective=true` ⇒ `new->cap_effective = new->cap_permitted`；随后会做一次 `cap_issubset(new->cap_permitted, old->cap_permitted)` 检查，不成立则可能走「降权交集」分支（`new->cap_permitted = cap_intersect(new->cap_permitted, old->cap_permitted)`） | `security/commoncap.c:745-877`（`:764-787`、`:801-815`、`:834-835`） |
| **S12 不写 `cap_bset`/`cap_permitted`** ⇒ 子进程 exec 后能否保留 caps **不确定**（取决于 `ptracer_capable`/`bprm->unsafe` 等路径），且 A2 真机实测 `shizuku_server` 的 `CapEff=0`/`CapBnd=0xc0` ⇒ **子进程/ server 的 caps 不作为 A3 验收判据**（§2.3） | `notes/EVIDENCE.md:2821-2825`；`security/commoncap.c:801-815` |
| `cap_ambient` 不动（保持 0）⇒ `cap_ambient_invariant_ok()` 恒成立，不需要修复写 | `include/linux/cred.h:305-310`；`security/commoncap.c:753-755` |
| `struct cred` 是 B 的**真实 slab 对象**（不是伪造页对象）⇒ 无「`kmem_cache_free(非 slab)`」「伪造引用计数」类生命周期问题 | `kernel/cred.c:370-441,601-702`；Route A 真机（A2）已原地写同一对象 |

### 1.2 HKIP 门（设备生效，`CONFIG_HHEE=y`）

| 事实 | 依据 |
|---|---|
| `__cap_capable()` 第一句调 `hkip_check_uid_root()`；`hkip_get_current_bit(bits, true)` 在 **`task_pid_nr(current)==0` 时返回 `def_value=true`** ⇒ 放行 | `security/commoncap.c:83-86`；`include/linux/hisi/hkip.h:55-62` |
| `acl_permission_check()` 对 root 属主 inode 也调 `hkip_check_uid_root()`/`hkip_check_gid_root()`（`fs/namei.c:305,309`）；B 的 pid 已被 Route A 清零 ⇒ 放行 | `fs/namei.c:303-310` |
| `prepare_creds()`（`kernel/cred.c:433`）与 `copy_process()`（`kernel/fork.c:1758`）调 `hkip_check_xid_root()`；`hkip_compute_uid_root()` 含 `uid==0||euid==0||suid==0||cap_inheritable≠0||cap_permitted≠0`；子进程由 `hkip_init_task()` 按自己的 cred 置位（`fork.c:2017-2019`）+ HVC | `drivers/hisi/hhee/hkip/critdata.c:44-78,120-150`；`kernel/fork.c:1996,2017-2019` |
| B 单线程、pid=0；子进程（fork/exec starter）在 A1/A2 真机均存活（uid 0 子进程 `shizuku_server`）⇒ 该路径设备已验证 | `notes/EVIDENCE.md:2821-2825` |
| 落盘结论：S12 **不改变** HKIP 相关字段（`pid`、`uid/gid/suid/sgid/euid/egid/fsuid` 清零沿用 Route A；`cap_effective` 不在 `hkip_compute_uid_root` 的读取集合内；`cap_inheritable/cap_permitted` 保持 0）⇒ HKIP 行为与 A2 完全相同 | 同上 |

### 1.3 SELinux 侧

| 事实 | 依据 |
|---|---|
| `permissive_map`：`node@+0x1c8`、`highbit@+0x1d0`（u32）、`protectable@+0x1d4`；`policydb` 在可写 `.bss`（设备链接 `0xffffff800b9be4f8`），不在 ROWM/RO 区；A2 真机已写成功 | `ss/policydb.h:317`；`recon`/`work/ota/Image-hma.kallsyms:198315`；`notes/EVIDENCE.md:2803-2808` |
| `ebitmap_get_bit()`：`if (e->highbit < bit) return 0;` 再 `while (n && n->startbit <= bit) { if (n->startbit+384 > bit) return node_get_bit(n,bit); n=n->next; }` ⇒ 单节点 `startbit=1098, maps[1]=~0` 只放行 `1162..1225`，`bit=786`（kernel）直接返回 0 | `security/selinux/ss/ebitmap.c:259-274`；`ebitmap.h:27-56,101-116` |
| `security_compute_av()`（与 `_user`）：先按 `scontext->type` 查 `ebitmap_get_bit(&policydb.permissive_map, type)`，命中则 `avd->flags |= AVD_FLAGS_PERMISSIVE`；`ss_initialized=0` 时直接 `goto allow`（QEMU 无 policy ⇒ 验证不到 SELinux 效果） | `security/selinux/ss/services.c:1128-1215` |
| `cred_has_capability()`：`sclass = initns ? SECCLASS_CAPABILITY : SECCLASS_CAP_USERNS`，`avc_has_perm_noaudit(sid, sid, sclass, av, 0, &avd)`；`sid = cred->security->sid`（cred_sid）。`capable()` 走 `init_user_ns` ⇒ class=5（`capability`） | `security/selinux/hooks.c:221-227,1734-1768,2249-2253`；`ss/classmap.h:58` |
| **陈旧 capability AVC 节点：正常路径下不存在（S12 关键简化）**：`security_capable` 用 `call_int_hook`，遇第一个非 0 返回即 break（`security/security.c:210-222,277-281`）。A3 之前 shell 的 `cap_effective=0` ⇒ commoncap 返回 `-EPERM` 即短路 ⇒ 常规 `capable()` 不会调用 SELinux capability 钩子；`security_vm_enough_memory_mm` 在 `cap_vm_enough_memory()` 返回 0 时也 break（`security.c:322-327`）；`has_cap_mac_admin()` 先被 `cap_capable()` 拒（`hooks.c:3181-3186`）。**唯一直接调用点** `selinux_file_ioctl` 的 `KDSKBENT`/`KDSKSENT`（`hooks.c:3561-3564`）若被 shell 在窗口前触发才会建旧节点 —— 这种节点只会导致 P1 假 FAIL（EACCES），不会假 PASS。正常流程下窗口内第一次 `capable()` 必 miss → `security_compute_av` 置 `AVD_FLAGS_PERMISSIVE` → 放行 | `security/security.c:210-222,322-327,277-281`；`security/commoncap.c:83-95,1280-1287`；`security/selinux/hooks.c:3181-3186,3561-3564` |
| policy 实测（重建 v31，`typepermissive` 全 0）：`shell → capability` 类 allow 掩码 = **`0x0`** ⇒ P1/P2 的成功只能来自 permissive 窗口 + `cap_effective`，判别力成立 | G0.18；`/tmp/policy_v31_rebuilt.bin` 本轮复核（不依赖它，Phase 0 由入库脚本复跑） |
| 窗口读回接口 `/sys/fs/selinux/access`：`sel_write_access` 先 `avc_has_perm(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV)`（adb shell 的 `(shell, kernel, security)` allow 含 `compute_av` ⇒ 不受 stale 影响），再 `security_compute_av_user()`（**不走 AVC 缓存**、直接读 `permissive_map`）；返回 `%x %x %x %x %u %x` 第 6 token = `avd.flags`。文件模式 `S_IRUGO|S_IWUGO` | `security/selinux/selinuxfs.c:760-805,1808`；`services.c:1187-1215` |
| 设备策略事实（本轮用 `/tmp` 的 4 份 CIL 重建 v31 复核）：`K=786`、`S=1162`（`shell`）、`init=773`、`su=1169`、`untrusted_app=1191`、`highbit=0`；`domain` 成员 412 个；`[1098,1482)` 内 domain 成员 86 个；`[1162,1225]` 内 domain 成员 36 个；`[1098,1161]` 内 domain 成员恰为 `{1157 servicemanager, 1159 sgdisk, 1161 shared_relro}`（`maps[0]` 污染若不清掉就会放行这 3 个） | §12 G0.1/G0.14 的入库脚本必须复跑出同一组值 |

### 1.4 写原语与硬约束（`gl_write` / `gl_write_zero8`）

```
gl_write(l, t, target, value)            [src/glstage.c:1225-1230]
  -> gl_write_common(l, t, pc=value, rb_right=0, rb_left=target)   [src/glstage.c:716]
__rb_erase_augmented()                   [include/linux/rbtree_augmented.h:163-198]
  child = rb_right = 0 ; tmp = rb_left = target != 0
  else if (!child)  (:189-198)
    tmp->__rb_parent_color = pc = value        ==> *(target) = value        [主写]
    parent = __rb_parent(pc) = value & ~3      [rbtree_augmented.h:113]
    __rb_change_child(node, tmp, parent, root) [rbtree_augmented.h:134-144]
      if (parent->rb_left == old)  写 parent+16 = target
      else                         写 parent+8  = target                    [附带写]
      读 parent->rb_left = *(parent+16)                                    [附带读]
    rebalance = NULL（该分支硬编码，不触发 __rb_erase_color）
```

| 编号 | 约束 | 违反后果 |
|---|---|---|
| **(C1)** | `value` 必须是内核已映射地址（`CONFIG_ARM64_PAN=y`，`recon/kernel_config.txt:770`） | 用户地址 ⇒ fault/panic |
| **(C2)** | `(value & ~3) + 8` 可安全写、`(value & ~3) + 16` 可安全读 | 写坏全局对象内部字段 |

**S12 满足 (C1)(C2) 的方式**：`value = S + X`（自有页内）⇒ 附带读写落在 `(S+X)&~3` 的 +8/+16（仍在本页空闲区）。
`gl_write_zero8(l, t, addr)`（`src/glstage.c:1252-1264`）：`pc = addr - 8`, `rb_left = rb_right = 0` ⇒ 走 `if (!tmp)`
分支：写 `*(addr)=0`；读 `*(addr+8)`（`__rb_change_child` 的 `parent->rb_left` 比较）与 `*(addr)`（`rb_next()` 的 `parent->rb_right` 比较，见 `src/glstage.c:1230-1250` 注释）；`pc` bit0=0（`addr` 4 字节对齐）⇒ `rebalance=NULL`。对 5 个 zero8 目标（`task+0x5F8`、`cred+4/+16/+24`、`S+0x808`），这两处读到的值都不是 waiter 指针 ⇒ 必走写 `addr=0` 分支（§4.2 注）。
arm64 允许对 normal memory 做非 8 对齐的 8 字节访问（`SCTLR_EL1.A=0`；`src/glstage.c:1240-1250` 注释），
`cred+4` 的 A2 真机写已验证这一点。

### 1.5 模板与 task_struct 偏移

| 项 | 值 | 依据 |
|---|---|---|
| 模板长度 / 页面 | `0xA00`；`skb_shared_info` 从 `0xEC0` 起 | `include/glstage.h:75-97`；`src/glstage.c:1610-1619` |
| pair i | lock@`S+0x160+i*0x80`（0x20B），waiter@`lock+0x20`（`memset(w,0,0x60)`） | `src/glstage.c:1554-1567` |
| 旧 11 对 / 新 13 对 | 旧：`[0x160,0x6E0)`（11 对：i=10 的 waiter 到 0x6E0）；新：`[0x160,0x7E0)`（13 对：i=12 的 waiter `0x780..0x7E0`） | 同上；`_Static_assert`（`:1535-1542`） |
| `nodeB`（A2 原样） | `S+0x800`，64 B：`next@0=0`、`maps[0]@8`（被 W1 附带写覆盖为 `pdb+0x1c8`，随后 W1B 清零）、`maps[1]@16=~0`、`maps[2..5]@24..55=0`、`startbit@56=1098` | `src/glstage.c:1545-1551`；`include/glstage.h:85-95` |
| value 槽 | `S+0x880`（`PERM_W2` 的 value；附带读 `0x890`、写 `0x888`） | 同上 |
| PRV（`sched_class` sentinel 与 bootid scrub 共用） | 旧 `S+0x700`；**新 `S+0x7E0`**（0x20 B，`0x7E0+0x20 = 0x800 = nodeB`，恰好贴合） | `src/glstage.c:1527`；`tools/ghostlock.c:4646` |
| X 槽（S12 新增） | `X=0x9C7`；`value = S+0x9C7`；附带基址 `(S+0x9C7)&~3 = S+0x9C4`；附带写 `S+0x9CC`、附带读 `S+0x9D4`；占用 `[0x9C4,0x9DC)` ⊂ 空闲尾 `[0x898,0xA00)` | 本文 §4.1；须由 `_Static_assert` 固化 |
| 设备 task_struct 偏移 | `pid/tgid@0x5F8`、`real_cred@0x7A8`、`cred@0x7B0`、**`comm@0x7B8`**、`mm->owner@0x328`、`mm->total_vm@0xC8` | `scripts/verify-offsets.py:200-208`；`notes/REFERENCE-TABLE.md:684-704`；`include/linux/sched.h:1228-1243` |
| 设备 cred 偏移 | `cap_effective@+0x38 (56)`、`cap_bset@+0x40 (64)`、`cap_ambient@+0x48 (72)`、`security@+0x78 (120)`…完整表见 §1.1 | `include/linux/cred.h:114-170`；`scripts/verify-offsets.py:46-62` |

### 1.6 现役 A1/A2 设备链（已真机验证的 11 笔，S12 全部保留）

设备构建（`rebuild-device-perm.sh`）定义 `GL_HKIP_PID_ZERO_COLLAT=1`、`GL_CHAIN_ROUTE_A=1`、
`GL_CHAIN_ROUTE_A_PERMISSIVE=1`、`GL_DEVICE_CLEANUP=1`。实际 11 笔 walk 及 pair：

| # | pair | 名称 | 代码位置 | 作用 | 结果回读 |
|---|---|---|---|---|---|
| 1 | 10 | PROBE | `tools/ghostlock.c:9181` | `*(mm_b+0xC8)=S`（`total_vm`），验证写原语 | `[probe] … WRITE-LANDED` |
| 2 | 0 | WRITE1 | `:9490` | `*(random_table+0x148)=mm_b+0x328`（`mm->owner`） | 读 `boot_id` 得 `task` |
| 3 | 6 | HKIP_ORACLE | `:9608-9609`（`ol=s1_pair(GL_PAIR_ORACLE)`） | `*(random_table+0x148)=task+0x5F8` | 读 `boot_id` 前缀 == B 的 pid |
| 4 | 1 | HKIP_PID_ZERO | `:9609,9649`（`zl=s1_pair(GL_PAIR_HKIP_UID)`；`gl_write_zero8`） | `zero8(task+0x5F8)`（pid,tgid=0） | `boot_id` 读回 `00000000…` → `HKIP-PID0-VERIFY: … PASS` |
| 5 | 2 | CRED_ORACLE | `:9820-9826`（`ol=s1_pair(GL_PAIR_HKIP_GID)`；`task+GL_OFF_CRED`） | `*(random_table+0x148)=task+0x7B0`（`task->cred`） | 读 `boot_id` 得 `cred`；附带写落 `task+0x7B8 = comm`（已验证无害） |
| 6 | 3 | CRED_UID | `:9856` | `zero8(cred+4)`（uid,gid=0） | `[route-a] cred zero8 …` + 子进程 status |
| 7 | 4 | CRED_SGID | `:9858` | `zero8(cred+16)`（sgid,euid=0） | 同上 |
| 8 | 5 | CRED_EGID | `:9860` | `zero8(cred+24)`（egid,fsuid=0；fsgid 留 2000） | 同上 |
| — | — | `state=2` | `:9888` | 唤醒 B 写 proof、spawn starter | `B_PROOF_MARKER stage=1 …` |
| 9 | 7 | PERM_W1 | `:10056` | `*(pdb+0x1c8)=S+0x800`（发布 nodeB） | 附带写 `S+0x808 = pdb+0x1c8`（**maps[0] 污染源**） |
| 10 | 8 | PERM_W2 | `:10064` | `*(pdb+0x1d0)=S+0x880`（`highbit=low32`；8B 写同时把 `protectable`@+0x1d4 写成 `high32(S+0x880)`≠0 ⇒ 不 kfree） | `[route-a-perm] … W1=0 W2=0` |
| 11 | 9 | CLEANUP | `:4655`（`gl_park_safe`） | `*(random_table+0x148)=S+0x700`（A2 旧值；**S12 改为 `S+0x7E0`**，见 §4.2） | `CLEANUP(bootid-restore): … rc=0` |

A2 真机：`work/logs/dev-routea-perm-1.{raw,log}` → `notes/EVIDENCE.md:2790-2830`；QEMU 门
`work/diag/shizuku/logs/routeA-perm-qemu-r2.log` → `check-routeA-perm-log.py` `RESULT: PASS`。

---

## 2. 设计决策

### 2.1 候选方案矩阵

| 方案 | 做法 | 裁决 | 理由（一句话） |
|---|---|---|---|
| **S12（采纳）** | 原地改 B 真实 cred 的 `cap_effective`，`value=S+X` 页内指针 | **采纳** | 无 slide 依赖、无全局对象写、无伪造对象生命周期；窗口与 A2 同源且更窄 |
| ~~D2~~ | S 页伪造 168 B `struct cred` + 伪造 tsec，改 `task->cred`/`real_cred` | **否决** | 三个绝对指针（`user`/`user_ns`/`group_info`）需要 slide，而模板在 slide 之前一次成型、无第二来源；`gl_write` 写任意指针必毁 `P+8`（§14.1-§14.3） |
| D4 | `task->cred = &init_cred + slide` | **否决** | `init_cred.usage=4` 且 `commit_creds` 两次 `put_cred`；`prepare_kernel_cred` 的 `*new=*old` 会把窗口垃圾永久固化；写全局共享对象 + 推翻 A1/A2 路线（§14.4） |
| D1 | 伪造 tsec 写 `sid=1162` | 否决 | 1162 是 **type** 不是 **SID**；未知 SID 会重映射到 `unlabeled`（§1.3） |
| D3 | fake cred 的 `security` 指向 B 真实 tsec | 否决 | 6 笔写 + 13 对（重排 PRV）+ 破坏性读 `cred+120`；S12 不需要 |
| D5 | 4 字节写后端 `gl_bytezero` 改 caps | 否决 | 设备构建 fail-closed（`src/glstage.c:151,157-158`；`GL_S2_INTEGRATION` 未定义） |
| D6 | 14 对 + 模板 `0xC00` | 否决 | 需扩模板/迁移多块布局，无收益；S12 用 13 对 0xA00 完成 |

### 2.2 为什么 S12 的核心洞察成立

`gl_write` 的 `value` 不是「必须被写的对象」，它只需要 **内核已映射**（C1）且 **`(value&~3)+8/+16` 安全**
（C2）。取 `value = S + X`（自有页内）：
- 主写精确落 `target`：`*(target) = S+X`；
- 附带读写都在 `S+X` 附近的自己页空闲区；
- 当 `target = cred+56`（`cap_effective`）时，写入的 8 字节就是 `cap[0]=low32(S+X)`、`cap[1]=high32(S+X)`；
- `S` 页对齐（下面 §1.5 已核：`S = target_page` 来自 order-3 slab 基址，页对齐）⇒ `low12(cap[0]) = low12(X)` 完全可控；
- **不需要 slide**：`value` 只依赖 `S`，而 `S` 在模板构建时就已知。

### 2.3 pair 预算：为什么 13 对、删什么、留什么

A1/A2 的 11 笔全部**不可回收**：`PROBE`/`WRITE1` 提供 `task`；`HKIP_ORACLE`+`HKIP_PID_ZERO` 是 HKIP 放行与
`task` 指针核验；`CRED_ORACLE`+3 笔 `zero8` 是 uid/euid/fsuid 清零（HKIP 与 DAC 前提）；`PERM_W1`/`PERM_W2`
是 A2 窗口；`CLEANUP` 恢复 `boot_id`（否则 `random_table[5].data` 长期指向 B 的 pid/cred 内存）。
⇒ 新功能只能**加 pair**：13 对 = 11 + 1（`CRED_EFF`）+ 1（`PERM_W1B`）。

**不写 `cap_bset`（`cred+64`）**：
1. `capable()` 只读 `cap_effective` ⇒ `cap_bset` 对「B 自己能做什么」零贡献；
2. 即使写了 `cap_bset`，子进程 exec 后 `cap_bprm_set_creds` 还要过 `cap_issubset(new->cap_permitted,
   old->cap_permitted)` 的降权检查（`old->cap_permitted=0`，除非同时写 `cap_permitted` 第 3 笔）⇒ 只写
   `cap_bset` 不能保证子进程拿到 caps；A2 真机实测 `shizuku_server CapEff=0`，本计划不承诺 server caps；
3. pair 预算只够再加 1 笔（13 对时 `0x7E0..0x800` 给 PRV；若 14 对 pair 区到 `0x860` 会撞 `nodeB@0x800`，
   需要搬迁 nodeB/value → 不值得）。⇒ 这 1 笔给 **`PERM_W1B`**（清 `maps[0]`），它换来的是**窗口严格收窄 + 越界面
   减半 + 验收集合确定**，价值高于不确定的子进程 caps。

### 2.4 为什么必须加 `PERM_W1B`

`PERM_W1`（`value=S+0x800`）的附带写会把 `*(S+0x808) = target = pdb+0x1c8` 写进 `nodeB.maps[0]`
（这正是 A2 真机已发生的事：`notes/EVIDENCE.md:2803`、`RUNBOOK-SHIZUKU-ROUTE-A-PERM.md:60-62` 记录
`maps[0]` 被覆盖为 `&policydb.permissive_map.node` 的位型）。其位型（`0xffffff800b9be6c0` + slide）：
- 低 21 位恒定 `0x1be6c0` → bit `{6,7,9,10,13,14,15,16,17,19,20}`；
- bit 21..39 随 slide（2 MiB 对齐）变化；
- bit 40..63 恒为 1。
以 `nodeB.startbit=1098` 计，它会把 `1098+bit` 的 type 标成 permissive：确定性命中 11 个低位 type + **1138..1161 全部**；
实测 `domain` 成员中有 3 个：**`servicemanager`(1157)、`sgdisk`(1159)、`shared_relro`(1161)**（§1.3）。
A2 真机确实带着这个污染跑了 29 分钟；但 S12 只需多 1 对 pair 就能用 `zero8(S+0x808)` 把 `maps[0]` 清回 0
（`gl_write_zero8` 的附带读是 `*(S+0x810)=maps[1]=~0`，与 old 不等 ⇒ 写 `S+0x808=0`；`pc=S+0x800` 的 bit0=0 ⇒
`rebalance=NULL`，无额外访问）。⇒ S12 的最终窗口 = **精确 `{1162..1225}`**，比 A2 实际窗口更窄，
且 `ebitmap_write` 从 3 组 36 B 降到 2 组 24 B。

---

## 3. 目标状态与语义（A3 到底给了什么）

| 项 | A2 后（已真机） | A3 后（S12） |
|---|---|---|
| B 的 uid/gid | uid=0 gid=0 suid=2000 sgid=0 euid=0 egid=0 fsuid=0 fsgid=2000 | **不变**（Route A 3 笔 zero8） |
| B 的 `CapInh` / `CapPrm` / `CapBnd` | 0 / 0 / 0xc0 | **不变**（S12 不碰这些字段） |
| B 的 `CapEff` | `0000000000000000` | **`0xffffff…` 形态**：`cap[0]=low32(S)+0x9C7`、`cap[1]=high32(S)+0`；低 12 位 = **`0x9C7` 每次确定** |
| 确定置位的 cap（低 12 位） | — | `{0,1,2,6,7,8,11}` = `CAP_CHOWN`、`CAP_DAC_OVERRIDE`、`CAP_DAC_READ_SEARCH`、`CAP_SETGID`、`CAP_SETUID`、`CAP_SETPCAP`、`CAP_NET_BROADCAST` |
| `capable(CAP_CHOWN)` / `CAP_DAC_OVERRIDE` / `CAP_DAC_READ_SEARCH` / `CAP_SETUID` … | commoncap 拒（cap_eff=0） | **通过**（commoncap 通过 + SELinux 窗口 permissive） |
| `capable(CAP_KILL=5)` / `CAP_LINUX_IMMUTABLE=9` / `CAP_NET_BIND_SERVICE=10` | 拒 | **不置位**（`X` 的这些位为 0；不要写入判据） |
| cap bit 12..31 + bit 32..37（本内核 `CAP_LAST_CAP=38`；含 `CAP_SYS_ADMIN=21`、`CAP_SYS_PTRACE=19`、`CAP_MKNOD=27`、`CAP_MAC_ADMIN=33` …） | 拒 | **每次 boot 随机**（`cap[0]` 的 bit 12..31 来自 `low32(S)>>12`；`cap[1]=0xffffffXX` 的 `XX∈0xc0..0xff` ⇒ bit32..37 随 S）⇒ 既不作为成功证据、也不作为失败证据 |
| cap bit 38..63（`CAP_PERF_EVENT=38`；bit 39..63 本内核未定义 CAP 名，`cap_valid()` 为假） | 拒 | **恒置位**（线性映射 `S` ⇒ `high32(S+X)=0xffffffXX`，`XX∈0xc0..0xff` ⇒ bit38..63 全 1）⇒ 不作为判据 |
| SELinux 源 type / SID | `shell` / shell 的 sid | **不变**（`tsec` 未被写） |
| `getenforce` | `Enforcing`（伪装） | `Enforcing`（伪装，不变） |
| DAC | 仍生效（P1 `rc=1 EACCES`） | **可绕过**（P1 `rc=0`） |
| SELinux 放行窗口（最终） | `S..S+63` + `maps[0]` 位型（39 个 domain，含 `servicemanager`/`sgdisk`/`shared_relro`） | **严格 `S..S+63`** = 36 个 domain（`kernel=786`、`init=773`、上述 3 个均不放行） |
| 子进程（starter/server） | fork 继承 cred；exec 后 A2 实测 `CapEff=0`/`CapBnd=0xc0` | **不保证**继承 caps（不写 `cap_bset`）；server 只算附带产物，不作判据 |
| 内核模块 / 改内核文本 / kexec / 持久化 | 不可 | **仍不可**（`CONFIG_MODULE_SIG_FORCE=y`、`XOM`、无 kexec/devmem） |
| 生命周期 | 到重启（收尾 panic 预期） | **不变** |

**明确不承诺**：
- `CapEff == 0x0000007fffffffff`（39 位满 caps）——构造上不可达（§14.2）；
- 高 12..37 位（随机）以及 38..63 位（恒置位）的具体集合——只作辅助自检，不作判据；
- 子进程 exec 后保留 DAC caps；
- 任何「重启后仍生效」的性质。

---

## 4. S 页模板与写序列

### 4.1 模板布局（S12，13 对）

```
S + 0x000           fake task_struct（A1 原样）
S + 0x150           PRV 指针（= S + 0x7E0）                <-- 从 0x700 迁到 0x7E0
S + 0x160 .. 0x7E0  pair 0..12（13 对；lock@+0x00, waiter@+0x20, memset 0x60）
S + 0x7E0 .. 0x800  PRV / bootid scrub 区（0x20 B）        <-- S12 新区
S + 0x800 .. 0x840  nodeB（64 B，与 A2 逐字节同形）：next=0, maps[0]=0(W1 后=pdb+0x1c8, W1B 清 0),
                    maps[1]=~0, maps[2..5]=0, startbit=1098
S + 0x840 .. 0x880  空闲（64 B）
S + 0x880 .. 0x898  value 槽（PERM_W2 的 value=S+0x880；附带读 0x890 / 写 0x888，与 A2 相同）
S + 0x898 .. 0xA00  空闲（360 B）
  └ S + 0x9C4 .. 0x9DC  X 槽的实际占用：value = S+0x9C7；附带写 S+0x9CC、附带读 S+0x9D4
S + 0xA00           模板尾（skb_shared_info 在 S+0xEC0）
```

**X 的取值**：`GL_A3_CAP_X = 0x9C7`。
- 二进制 `0x9C7 = 0b1001_1100_0111` ⇒ 低 12 位 `{0,1,2,6,7,8,11}`；
- 附带地址：`(0x9C7 & ~3) = 0x9C4`；写 `0x9CC`、读 `0x9D4`；最大触达 `0x9C4+16+8 = 0x9DC < 0xA00`；
- 与 pair 区 `[0x160,0x7E0)`、PRV `[0x7E0,0x800)`、nodeB `[0x800,0x840)`、value 槽 `[0x880,0x898)` 全部不重叠。
- `S` 页对齐（`low12(S)=0`）⇒ `low12(cap[0]) = 0x9C7`（无进位）。

**必改的 6 处 PRV 引用（0x700 → 0x7E0）**：

| # | 位置 | 现在 | 改为 |
|---|---|---|---|
| 1 | `src/glstage.c:1527` | `put64(tpl + 0x150, S + 0x700)` | `put64(tpl + 0x150, S + GL_PERM_PRV_OFF)`（S12 默认 0x7E0 / 非 S12 默认 0x700） |
| 2 | `tools/ghostlock.c:4646` | `g_gl_page.base + 0x700` | `g_gl_page.base + GL_PERM_PRV_OFF` |
| 3 | `src/glstage.c:1537` | `_Static_assert(GL_PERM_NODE_OFF >= 0x720, ...)` | 删除/改写为 `GL_PERM_PRV_OFF >= 0x160 + GL_PAIR_COUNT*0x80` 与 `GL_PERM_PRV_OFF + 0x20 <= GL_PERM_NODE_OFF` |
| 4 | `src/glstage.c:1509` 注释 | `PRV target at S+0x700` | `S+0x7E0` |
| 5 | `include/glstage.h:80` 注释 | `S+0x700 .. S+0x720` | `S+0x7E0 .. S+0x800` |
| 6 | `include/glstage.h:149` 注释 | `PRV at S+0x700` | `S+0x7E0` |

### 4.2 写序列（**13 对 / 13 次 walk**）

> 附带列给出 `gl_write` 的 `(value & ~3) + 8`（写）与 `(value & ~3) + 16`（读）。`zero8` 的附带读是 `addr+8`。

| # | pair | 名称 | 主写 `*(target) = value` | 附带写 | 附带读 | 目的 / 读回 |
|---|---|---|---|---|---|---|
| 1 | 10 | `PROBE` | `*(mm_b+0xC8) = S` | `S+0x08` | `S+0x10` | 既有写原语/probe 验证（A1/A2 原样） |
| 2 | 0 | `WRITE1` | `*(random_table+0x148) = mm_b+0x328` | `mm_b+0x330` | `mm_b+0x338` | 读 `mm->owner` ⇒ B 的 `task`（原样） |
| 3 | 6 | `HKIP_ORACLE` | `*(random_table+0x148) = task+0x5F8` | `task+0x600` | `task+0x608` | 读 `boot_id`，校验 pid 前缀 == B 的 pid（原样） |
| 4 | 1 | `HKIP_PID_ZERO` | `zero8(task+0x5F8)`（写 0） | — | `task+0x600` | `pid/tgid=0` ⇒ HKIP 放行；`HKIP-PID0-VERIFY PASS`（原样） |
| 5 | 2 | `CRED_ORACLE` | `*(random_table+0x148) = task+0x7B0` | **`task+0x7B8`（comm）** | `task+0x7C0` | 读 `task->cred` ⇒ `CRED_I`（**与原代码一致：`task+GL_OFF_CRED=0x7B0`；若误写 `task+0x7A8`，附带写会落 `task+0x7B0=task->cred` 把它改成 `random_table+0x148` ⇒ 事故**） |
| 6 | 3 | `CRED_UID` | `zero8(CRED_I+4)`（写 0） | — | `CRED_I+12` | `uid,gid=0`（原样） |
| 7 | 4 | `CRED_SGID` | `zero8(CRED_I+16)` | — | `CRED_I+24` | `sgid,euid=0`（原样） |
| 8 | 5 | `CRED_EGID` | `zero8(CRED_I+24)` | — | `CRED_I+32` | `egid,fsuid=0`（fsgid 留 2000；原样） |
| 9 | 7 | `PERM_W1` | `*(pdb+0x1C8) = S+0x800` | `S+0x808`（= `pdb+0x1c8`，**污染 maps[0]**） | `S+0x810`（`maps[1]=~0`） | 发布 `nodeB` |
| 10 | 12 | `PERM_W1B` | `zero8(S+0x808)`（写 0） | — | `S+0x810`（`~0`） | **清 `maps[0]`**（S12 新增；`pc=S+0x800`，`rebalance=NULL`） |
| 11 | 8 | `PERM_W2` | `*(pdb+0x1D0) = S+0x880` | `S+0x888` | `S+0x890` | `highbit=low32(S+0x880)`；8B 写把 `protectable`@+0x1d4 写非 0（原样） |
| 12 | 11 | `CRED_EFF` | `*(CRED_I+56) = S+0x9C7` | **`S+0x9CC`** | **`S+0x9D4`** | **`cap_effective` = S+X**（S12 新增；附带读写全在自有页空闲区） |
| 13 | 9 | `CLEANUP` | `*(random_table+0x148) = S+0x7E0`（`gl_park_safe` 内） | `S+0x7E8` | `S+0x7F0` | 恢复 bootid（PRV 新址） |

- pair 集合 `{10,0,6,1,2,3,4,5,7,12,8,11,9}` = `0..12` 各一次，**`max=12 < GL_PAIR_COUNT=13`**；
  `s1_pair()` 的门是 `idx >= GL_PAIR_COUNT`（`tools/ghostlock.c:198`）⇒ 合法索引 `0..12`。
- **`CRED_ORACLE` 必须用 `task+0x7B0`（`task->cred`）而不是 `task+0x7A8`（`task->real_cred`）**：`gl_write` 的附带写
  落 `(value&~3)+8`；`value=task+0x7B0` 时落 `task+0x7B8`（`comm`，A1/A2 已真机验证无害）；
  `value=task+0x7A8` 时落 `task+0x7B0` = `task->cred`，会用 `random_table+0x148` 覆盖 cred 指针 ⇒ **禁止**。
- 两笔 `zero8`（`HKIP_PID_ZERO`、`CRED_*`）的附带读都是「目标地址 + 8」，均落在真实 cred/task 对象内（A1/A2 已验证）。
- **写顺序约束（按名字）**：`PROBE` → `WRITE1` → `HKIP_ORACLE` → `HKIP_PID_ZERO` → `CRED_ORACLE` →
  `CRED_UID` → `CRED_SGID` → `CRED_EGID` → `PERM_W1` → `PERM_W1B` → `PERM_W2` → `CRED_EFF` → `state=2`；
  `CLEANUP` 最后（在 `gl_park_safe` 内）。其中：
  - `HKIP_ORACLE` 必须早于 `HKIP_PID_ZERO`（先核验 task 指针再清零）；
  - `CRED_ORACLE` 必须早于所有 cred 写；
  - `PERM_W1` → `PERM_W1B` → `PERM_W2` 固定顺序（`highbit` 最后写；写 `highbit` 之前该 map 对读者不可见）；
  - 所有 perm 写与 `CRED_EFF` 必须早于 `state=2`（B 醒来第一件事就是 P1/P2 探针）；
  - `CRED_EFF` 必须晚于 3 笔 cred zero8（先确认 cred 已清零；且 `cap_effective` 写完后不再对它做别的写）；
  - `CLEANUP` 必须在 `state=2` 之后、`gl_park_safe()` 的最后（恢复 bootid 并永久 park）。
- **失败路径**：任何一步 `rc != 0` ⇒ `gl_park_safe(hwfd, "a3-<step>")`（永久 park，不重试）。

### 4.3 窗口算术（S12：单节点 + W1B 清 maps[0]；以 S=1162 为例）

```
nodeA：无（S12 保持 shell 域，不需要覆盖 kernel(786)）
nodeB：startbit = S-64 = 1098；maps[0]=0（W1 后短暂为 pdb+0x1c8，W1B 清零）；maps[1]=~0；maps[2..5]=0；next=0
highbit = low32(S+0x880)（要求 ≥ 1098+128 = 1226，否则 fail-closed）
```

| 查询 type | `ebitmap_get_bit` 计算 | 结果 |
|---|---|---|
| `S=1162` | `highbit≥1162`；`1098≤1162`；`1098+384>1162`；`index=(1162-1098)/64=1`、`ofs=0` | `maps[1]&1` = **1** |
| `S+63=1225` | 同上；`ofs=63` | **1** |
| `S-1=1161`（maps[0]） | `index=0` | 最终 **0**（W1B 清；**若 W1B 未落地**则按位型可能为 1 ⇒ 由 G0.17 负对照 `servicemanager` 读回捕获） |
| `kernel=786` | `1098 > 786` ⇒ while 条件不成立 | **0**（A2 从未放行 kernel；S12 同样不放行） |
| `init=773` | 同上 | **0** |
| 其它任意 type | `next=0` / maps 为 0 | **0** |

- **最终正位集合**：`{1162..1225}`（64 个 type）。
- **`ebitmap_write` 分组**（`ss/ebitmap.c:484-557`）：绝对 `rounddown(bit,64)` = `1152`（1162..1215）与 `1216`
  （1216..1225）⇒ **2 组** ⇒ 序列化 12 + 2×12 = **36 B**，相对空 map 的 12 B 头 **+24 B**；单调递增 ⇒ 无负移位。
  （A2 实测是 3 组 / +36 B，因为 A2 没清 `maps[0]`。）
- **中间态不可见**：`PERM_W1` 之后、`PERM_W2` 之前 `highbit` 仍为 0 ⇒ `ebitmap_get_bit()` 对所有 `bit ≥ 1`
  第一行就返回 0（`ss/ebitmap.c:263-264`）⇒ `maps[0]` 的污染窗口从不可被读者观察到。
- **高 12 位可控性**：`cap[0] = low32(S+X)`；`low12(S)=0` ⇒ 低 12 位 = `0x9C7`；`cap[1] = high32(S+X)`。
  若 `low32(S)` 在 `S` 上发生跨 4 GiB 进位（`low32(S) + 0x9C7 ≥ 2^32`）⇒ `cap[1]` 会 +1、但低 12 位不变
  （`S` 是 32 KiB 对齐且 `X=0x9C7 < 0x1000`，只有 `low12(S)=0` 被用到；`low32(S)` 的具体值不作判据）。

---

## 5. 代码改动清单（Phase 1；**本轮不执行**）

> 纪律：`exploit/` 基线不动；已 pin 的 `rebuild-{device,qemu}-perm.sh`、`build-initramfs-perm.sh`、
> `run-routeA-perm-qemu.sh`、`check-routeA-perm-log.py` **不修改**，一律派生新文件（与 A2 做法一致）。

### 5.1 `work/diag/shizuku/include/glstage.h`

- **全部布局增量用 `#ifdef GL_CHAIN_ROUTE_A_S12` 门控**（保证未加宏的构建与当前树非调试节逐字节一致，
  Phase 1 门 2 才可执行）：
  ```c
  #ifndef GL_PERM_SHELL_TYPE
  #define GL_PERM_SHELL_TYPE 1162u   /* 仅 S12 断言使用；默认值避免未传 -D 编译失败 */
  #endif
  #ifdef GL_CHAIN_ROUTE_A_S12
  #ifndef GL_PAIR_COUNT
  #define GL_PAIR_COUNT 13
  #endif
  #ifndef GL_PERM_PRV_OFF
  #define GL_PERM_PRV_OFF 0x7E0u
  #endif
  #ifndef GL_A3_CAP_X
  #define GL_A3_CAP_X 0x9C7u
  #endif
  #ifndef GL_A3_CAP_X_MIN
  #define GL_A3_CAP_X_MIN 0x898u
  #endif
  #else
  #ifndef GL_PAIR_COUNT
  #define GL_PAIR_COUNT 11
  #endif
  #ifndef GL_PERM_PRV_OFF
  #define GL_PERM_PRV_OFF 0x700u
  #endif
  #endif
  ```
  ⇒ 非 S12 构建：`GL_PAIR_COUNT=11`、`GL_PERM_PRV_OFF=0x700`、不定义 `GL_A3_CAP_X*`；
  S12 构建：`13` / `0x7E0` / `0x9C7` / `0x898`（`GL_PAIR_COUNT`/`GL_PERM_PRV_OFF`/`GL_A3_CAP_X`/`GL_A3_CAP_X_MIN`
  均有 `#ifndef`，均可 `-D` 覆盖；`GL_PERM_SHELL_TYPE` 同样）。
- 保留（两种构建共用）：`GL_PERM_NODE_OFF`(0x800)、`GL_PERM_VALUE_OFF`(0x880)、`GL_PERM_STARTBIT`(1098)、`GL_PERM_MAPS1`(~0)。
- 删除 D2 遗留宏（若存在则 fail-closed，说明误用了旧版计划）：`GL_CRED_OFF`、`GL_TSEC_OFF`、`GL_PERM_NODE2_OFF`、
  `GL_PERM_KERNEL_TYPE`、`GL_PERM_NODEA_*`、`GL_FAKE_*`。
- 修正过期注释：`include/glstage.h:80`（PRV 区）、`:149`（PRV 位置）以及 `:113` 关于「0x400..0xEE0 / donor 0x1000 / FT 0x1400」的旧描述。

### 5.2 `work/diag/shizuku/src/glstage.c` — `r6_compact_tpl_init()`

- `:1527`：`put64(tpl + 0x150, S + GL_PERM_PRV_OFF)`（S12 构建 0x7E0；非 S12 构建 `GL_PERM_PRV_OFF=0x700`
  ⇒ 与当前树逐字节一致）。
- **模板块的宏条件必须覆盖 S12**：把 `src/glstage.c:1529` 的 `#ifdef GL_CHAIN_ROUTE_A_PERMISSIVE` 改为
  `#if defined(GL_CHAIN_ROUTE_A_PERMISSIVE) || defined(GL_CHAIN_ROUTE_A_S12)`（非 S12 的 A2 构建预处理结果不变）。
  块内 `nodeB@0x800` 的初始化与 A2 逐字节一致（`next=0, maps[0]=0, maps[1]=GL_PERM_MAPS1, startbit=GL_PERM_STARTBIT`）。
  ⚠️ **不能**改成 `defined(PERMISSIVE) && !defined(S12)`：S12 构建不定义 `PERMISSIVE`，那样 `nodeB` 根本不会被
  初始化。模板初始化是 `memset+put` 幂等操作，两个宏同时定义也没有「双跑」问题。
- **S12 的 `_Static_assert` 清单**：**只在 `#ifdef GL_CHAIN_ROUTE_A_S12` 下生效**（`#else` 原样保留
  `:1535-1542` 的旧 4 条，保证 A2/PERMISSIVE 构建编译通过且不变）。共 7 组：
  1. `GL_PERM_PRV_OFF >= 0x160 + GL_PAIR_COUNT * 0x80`（13 对 ⇒ ≥ 0x7E0）；
  2. `GL_PERM_PRV_OFF + 0x20 <= GL_PERM_NODE_OFF`（0x800 ≤ 0x800）；
  3. `GL_PERM_NODE_OFF >= 0x160 + GL_PAIR_COUNT * 0x80`（0x800 ≥ 0x7E0）；
  4. `GL_PERM_NODE_OFF + 64 <= GL_PERM_VALUE_OFF`（0x840 ≤ 0x880）；
  5. `GL_PERM_VALUE_OFF + 0x18 <= 0xA00`（0x898 ≤ 0xA00）；
  6. `GL_A3_CAP_X >= GL_A3_CAP_X_MIN`（0x9C7 ≥ 0x898）且 `(GL_A3_CAP_X & ~3u) >= GL_PERM_VALUE_OFF + 0x18`
     （0x9C4 ≥ 0x898）且 `GL_A3_CAP_X + 24 <= 0xA00`（0x9DF ≤ 0xA00）；
  7. `(GL_PERM_SHELL_TYPE - GL_PERM_STARTBIT) == 64 && GL_PERM_STARTBIT > 0`
     （保证 `S..S+63` 恰落在 `maps[1]`）。
- `#ifndef GL_LINK_POLICYDB #error` 放**在需要 policydb 的模板块/写块 guard 内部**
  （`#if defined(GL_CHAIN_ROUTE_A_PERMISSIVE) || defined(GL_CHAIN_ROUTE_A_S12)` 内）；S12 写块内同样要一份 ⇒
  不影响不带这两个宏的既有构建，同时保证 S12 构建缺 `GL_LINK_POLICYDB` 时编译失败。
- **写链块的双保险**（只针对 `tools/ghostlock.c`，不针对模板初始化）：旧 A2 写块
  （`tools/ghostlock.c:10021` 起，W1/W2）条件改为 `#if defined(GL_CHAIN_ROUTE_A_PERMISSIVE) && !defined(GL_CHAIN_ROUTE_A_S12)`；
  另设独立的 `#ifdef GL_CHAIN_ROUTE_A_S12` 写块（§5.3 第 6 条，放在 `state=2` 之前）。两个宏同时定义时只有 S12
  写块参与编译 ⇒ 不会让 pair 7/8 被二次消费（防 `PAIR-REUSE`）。
- 不改：`tpl[0xA00]`、`memset(tpl,0,0xA00)`、pair 循环形态（只随 `GL_PAIR_COUNT` 变）、`r6_compact_page_out`、
  `gl_build_obj_template`/`gl_build_page_compact` 的长度与复制范围。

### 5.3 `work/diag/shizuku/tools/ghostlock.c` — 父侧（`gl`）

1. **pair 宏**（`:176-194` 附近）：保留现有宏与编号（`GL_PAIR_PROBE=10`、`GL_PAIR_WRITE1=0`、`GL_PAIR_ORACLE=6`、
   `GL_PAIR_HKIP_UID=1`、`GL_PAIR_HKIP_GID=2`、`GL_PAIR_WRITE2=3`、`GL_PAIR_WRITE3=4`、`GL_PAIR_BYTEZERO=5`、
   `GL_PAIR_REDIRECT0=7`、`GL_PAIR_REDIRECT1=8`、`GL_PAIR_CLEANUP=9`）；**新增**：
   `#define GL_PAIR_CRED_EFF 11`、`#define GL_PAIR_PERM_W1B 12`。
2. **写编号统一（S12 的 13 个名字）**：`PROBE`(10)、`WRITE1`(0)、`HKIP_ORACLE`(6)、`HKIP_PID_ZERO`(1)、
   `CRED_ORACLE`(2)、`CRED_UID`(3)、`CRED_SGID`(4)、`CRED_EGID`(5)、`PERM_W1`(7)、`PERM_W1B`(12)、
   `PERM_W2`(8)、`CRED_EFF`(11)、`CLEANUP`(9)。**不得出现 D2 旧名 `CRED_W1`/`CRED_W2`/`CRED_FIX`**；
  `PERM_W1B` 是 S12 新名。
3. **保留 Route A 的 cred 段**（`:9819-9871`）：`CRED_ORACLE`（pair 2，`task+GL_OFF_CRED=0x7B0`）+ 3 笔 zero8
   （pair 3/4/5，`cred+4/+16/+24`）。**不得**改成 `task+0x7A8`（附带写会毁 `task->cred`，§4.2）。
4. **新增 `CRED_EFF`（pair 11）**：在 3 笔 zero8 之后、`state=2` 之前，**整段代码（含变量声明与打印）包在
   `#ifdef GL_CHAIN_ROUTE_A_S12` 内**（非 S12 构建逐字节不变）：
   - 变量作用域：现有 Route A 的 `cred` 是 `:9818` 块内局部变量；S12 实现**必须把 `cred` 的声明提升到该块外**
     （或在该作用域定义 `CRED_I = cred`）再引用下列伪代码里的 `CRED_I`，否则照抄无法编译；
   - 打印 `[route-a-a3] CRED_EFF begin target=%#llx value=%#llx`（`target = cred + 56`, `value = S + GL_A3_CAP_X`）并 flush；
   - `rc = gl_write(s1_pair(GL_PAIR_CRED_EFF), g_gl_page.task, CRED_I + 56, S + GL_A3_CAP_X, hwfd, 1);`
   - 打印 `[route-a-a3] CRED_EFF rc=%d`；`rc != 0` ⇒ `gl_park_safe(hwfd, "a3-cred-eff")`。
5. **补写序列 begin/结果行**（panic 后只能靠串口归因；**包在 `#ifdef GL_CHAIN_ROUTE_A_S12` 内**）：为
   `HKIP_ORACLE`、`HKIP_PID_ZERO`、`CRED_UID`、`CRED_SGID`、`CRED_EGID` 增加
   `[route-a-a3] <NAME> begin addr|target=...` 与 `[route-a-a3] <NAME> rc=%d`
   行（`HKIP_PID_ZERO` 的 PASS 仍保留现有 `HKIP-PID0-VERIFY` 行）。
6. **S12 窗口块放在 `state=2` 之前**：在 `state=2`（`:9888`）之前新增 `#ifdef GL_CHAIN_ROUTE_A_S12` 块实现
   `PERM_W1` → `PERM_W1B` → `PERM_W2` 三笔（旧 A2 写块 `:10021-10081` 保留给 A2 独立构建，条件改为
   `#if defined(GL_CHAIN_ROUTE_A_PERMISSIVE) && !defined(GL_CHAIN_ROUTE_A_S12)`；两处都加
   `#ifndef GL_LINK_POLICYDB #error` 守卫）：
   - `PERM_W1`（pair 7）：`gl_write(..., pdb+0x1c8, S+0x800, ...)`；
   - `PERM_W1B`（pair 12）：打印 begin；`gl_write_zero8(s1_pair(GL_PAIR_PERM_W1B), g_gl_page.task, S+0x808, hwfd, 1)`；打印 rc；
   - `PERM_W2`（pair 8）：`gl_write(..., pdb+0x1d0, S+0x880, ...)`；
   - 每笔 begin/rc 行用 `[route-a-a3] PERM_W1|PERM_W1B|PERM_W2 ...`；任一 rc≠0 ⇒ `gl_park_safe("a3-perm")`。
   - 保留 `hb` 检查（`highbit = low32(S+GL_PERM_VALUE_OFF)`）：**改为 fail-closed**——`hb < GL_PERM_STARTBIT + 128`
     （< 1226）或 `(((S + GL_PERM_VALUE_OFF) >> 32) & 0xff) == 0` ⇒ 在 `PERM_W1` 之前 park（不再只打印 WARN）。
   - 旧 A2 写块不在 `state=2` 之后保留第二份（S12 构建下它整体被 `!defined(GL_CHAIN_ROUTE_A_S12)` 编译掉）。
7. **写前门（全部在 `write1` 之前；新增代码全部包在 `#ifdef GL_CHAIN_ROUTE_A_S12` 内）**：
   - `Threads: 1`：B 在 harden 握手里读 `/proc/self/status` 的 `Threads:` 并写入 `sh2->a3_threads`
     （`#ifdef GL_CHAIN_ROUTE_A_S12` 字段；先写 `a3_threads`，再 RELEASE 写 `harden_status`）；父侧在 ACQUIRE
     读到 `harden_status==1` 后检查 `a3_threads == 1`，否则 `for(;;) pause();`（**不要**用 `gl_park_safe`，避免消耗 pair 9）。
   - `g_cap_slide` 已捕获且 2 MiB 对齐（`!(g_cap_slide & 0x1fffff)`）；`S` 非 0、规范、**页对齐**（`(S & 0xfff)==0`）。
   - `GL_A3_CAP_X` 运行时校验：`>= 0x898`、`(X & ~3u) >= 0x898`、`X + 24 <= 0xA00`；不满足即 park。
   - `CRED_ORACLE` 后的读数校验沿用现有代码：`cred >= 0xffff000000000000 && (cred & 7)==0 && cred != task && cred != mm_b`。
8. **`gl_park_safe()` 的 scrub**：`:4646` 改为 `g_gl_page.base + GL_PERM_PRV_OFF`（0x7E0）；
   其 `gl_write(..., random_table+0x148, S+0x7E0)` 的附带读写落 `S+0x7E8/S+0x7F0` ⊂ `[0x7E0,0x800)`。
9. **`shared_result` 新字段（只包在 `#ifdef GL_CHAIN_ROUTE_A_S12` 内）**：
   `volatile int a3_threads; volatile uint64_t a3_nonce; char a3_boot_id[48];`
   （未加宏的构建结构体与代码逐字节不变，满足 L12 的「非调试节一致」判据）。
10. **nonce / boot_id（包在 `#ifdef GL_CHAIN_ROUTE_A_S12` 内）**：父进程在**任一写之前**读取真实
    `/proc/sys/kernel/random/boot_id` 存 `sh2->a3_boot_id`，生成一次性 `a3_nonce`（`/dev/urandom` 8 B），
    存 `sh2->a3_nonce`，并打印 `[a3] nonce=%016llx boot_id=%s`。
11. **`state=2` 位置不变（`:9888`）**，但它之前现在多了 caps/perms 写；之后顺序保持：等 proof（10 s 上界）→
    读 proof 文件 → 读 child status → `gl_park_safe("bootid-restore")`（含 CLEANUP 写）。
    **注意**：`gl_proof_signal` 内的探针有自己的一次性守卫；父侧 10 s 等待上界不变。
12. **不改**：`s1_pair()` / `g_pair_used[]` 逻辑、前四笔、`shizuku_spawn_from_B()`、child status 读取、
    HKIP-PID0-VERIFY 逻辑、`gl_park_safe` 的永久 `pause()`。

### 5.4 `work/diag/shizuku/tools/ghostlock.c` — B 的 `gl_proof_signal()` 扩展（A3 探针）

**插入点**：`gl_proof_signal(int sig)`（定义 `:3842`）内，HKIP gate 的 `open("/proc/self/stat")` **之后**、
`__atomic_store_n(&g_gl_sh2->kernel_proof_stage, 1, ...)`（`:3884-3895`）**之前**。
⇒ 父侧看到 `B_PROOF_MARKER stage=1` 即蕴含探针已执行完毕。
**一次性守卫**：`static int a3_probed; if (!a3_probed) { a3_probed = 1; a3_run_probes(); }`
（`gl_proof_signal` 末尾在 `GL_CHAIN_CRED` 下 `for(;;) pause();`（`:3953-3959`）本身也不会返回；守卫是双保险）。

**输出约定（文件 + 串口双写）**：
- 文件：`/data/local/tmp/a3-status.txt`、`/data/local/tmp/a3-probe.txt`（`open(..., O_CREAT|O_TRUNC, 0644)` + `fchmod(fd,0644)`；
  **不依赖 Umask**；路径**只限** `/data/local/tmp/...`——不得用多路径回退）。
- **proof 路径也收紧**：在 `GL_CHAIN_ROUTE_A_S12` 下，`gl_proof_signal()` 的 `paths[]`（`:3844-3845`）只保留
  `/data/local/tmp/proof-uid0.txt`（删掉 `/tmp/proof-uid0.txt`、`/proof-uid0.txt` 两个回退）。理由：A3 的 B 带
  `CAP_DAC_OVERRIDE`，若根文件系统某路径可写，回退可能先在别处创建成功并 `break`，使
  `/data/local/tmp/proof-uid0.txt` 永远为空（A2 时靠运气未命中）。父侧 `access()` 三路径检查（`:9919-9921`）可保留不变。
- 串口：每行 `[a3-status] <key>=<value>` / `[a3-probe] <key>=<value>`，逐行 `write(1,...)` + `fflush(NULL)`。
- **nonce/boot_id**：两份文件与串口行都写 `nonce=<16hex>`、`boot_id=<uuid>`（取自 `sh2->a3_nonce`、`sh2->a3_boot_id`；
  **不要读 `/proc/sys/kernel/random/boot_id`**——窗口内它已被 `WRITE1` 重定向到 `mm->owner`/`task->cred`/`task->0x5F8`）。
- **`[a3-done]`**：`shizuku_spawn_from_B()`（`:3947`）返回之后、park 之前打印 `[a3-done] spawn=returned` + flush；
  **没有这一行，QEMU runner 等不到终止标记 ⇒ 成功运行也会超时判 FAIL**。

**探针顺序与定义（全部在 B 内、同一个 `a3_run_probes()` 中）**：

1. **status 快照**：读 `/proc/self/status` 的 `Uid:`、`Gid:`、`CapInh:`、`CapPrm:`、`CapEff:`、`CapBnd:`、
   `CapAmb:`、`Threads:` 原始行；读 `/proc/self/attr/current`；写 `a3-status.txt` 并逐行上串口：
   `[a3-status] nonce=...`、`[a3-status] boot_id=...`、`[a3-status] Uid=...`、`[a3-status] Gid=...`、
   `[a3-status] CapInh=...`、`[a3-status] CapPrm=...`、`[a3-status] CapEff=...`、`[a3-status] CapBnd=...`、
   `[a3-status] CapAmb=...`、`[a3-status] Threads=...`、`[a3-status] ctx=...`。
   **值格式**：`Uid`/`Gid` 把 `/proc/self/status` 原字段的 4 个十进制数**按单空格重格式化**（原字段是 tab 分隔；
   如 `Uid=0 0 2000 0`）；`Cap*` 用 16 位
   十六进制原样（如 `CapEff=ffffffef8a8f89c7`）；`Threads` 十进制；`ctx` 去掉换行与尾部 NUL
   （`/proc/self/attr/current` 的 read 长度含 NUL）。**QEMU 未加载策略（`ss_initialized=0`）时 B 的 `sid=1`，
   该值是 `kernel`**（`security_sid_to_context_core` 在 `!ss_initialized` 时返回 `initial_sid_to_string[1]`，
   `ss/services.c:1297-1311`；`cred_init_security` 给初始 cred 置 `sid=1`，`hooks.c:200-216`）；真机才是 `u:r:shell:s0`。
2. **P1（主判据，DAC 绕过）**：
   ```
   errno = 0;
   fd = open("/data/system/users/0/settings_secure.xml", O_RDONLY);
   p1_rc = (fd >= 0) ? 0 : 1;
   p1_errno = (fd >= 0) ? 0 : errno;
   if (fd >= 0) close(fd);
   ```
   （**先 `errno = 0`**；成功时 `errno` 记 0；失败记实际 errno。期望 `p1_rc=0, p1_errno=0`。
   A2 裸 shell 的阴性对照是 `rc=1, errno=EACCES`。**不做重试、不设 `p1_state`、不预读/预热 selinuxfs**：
   §0.7/§1.3 已证明正常路径下 capability 的 AVC 节点在窗口前不会建立（`security_vm_enough_memory_mm` 也会在
   `cap_vm_enough_memory` 返回 0 时 break，`security.c:322-327`；唯一例外 `KDSKBENT/KDSKSENT` ioctl 只会致假 FAIL）
   ⇒ 一次判定是确定的。）
3. **P2（次判据，可逆 `chown`）**：
   在 `/data/local/tmp/a3-chown-probe`（`O_CREAT|O_RDWR`, 0600）上 `chown(path, 1000, 1000)` →
   `p2_rc=(rc==0?0:1)`、`p2_errno`；随后 `chown(path, 0, 0)` → `p2_rollback_rc=(rc==0?0:1)`、`p2_rollback_errno`；
   最后 `unlink(path)`。期望 `p2_rc=0` 且 `p2_rollback_rc=0`。需要 `CAP_CHOWN`（X bit0）。
4. **P3（默认不做）**：`mount("none","/data/local/tmp/a3-mnt","tmpfs",0,NULL)` + `umount`，需 `CAP_SYS_ADMIN`（随机位）
   ⇒ **不执行**（改挂载命名空间状态）。
5. 写 `a3-probe.txt` 与串口行：`[a3-probe] nonce=...`、`[a3-probe] p1_rc=...`、`[a3-probe] p1_errno=...`、
   `[a3-probe] p2_rc=...`、`[a3-probe] p2_errno=...`、`[a3-probe] p2_rollback_rc=...`、
   `[a3-probe] p2_rollback_errno=...`、`[a3-probe] probe_ms=...`。
   **全部落盘 + 上串口之后**才继续发布 `kernel_proof_stage=1`。
6. proof 文件追加 `threads=%d`（二次记录；写前门在 harden 握手，见 §5.3）。
7. **P9 纪律（B 禁止 `commit_creds` 路径）**：B 自身不调用 `setuid`/`setgid`/`setgroups`/`capset`/`setprocattr`/
   `exec`/`keyctl`/`request_key`/`prctl(PR_SET_SECUREBITS)`；探针只用 `open`/`chown`/`unlink`/读 proc。
   原因（S12 版）：这些路径会走 `commit_creds`（`kernel/cred.c:601-702`）——虽然 S12 的 cred 是真实 slab
   对象（无 D2 的 `kmem_cache_free(非slab)` 风险），但 `commit_creds` 会触发 `hkip_update_xid_root(new)`
   与引用计数流转，且 `setprocattr` 会分配新 cred 拷贝并 `kmem_cache_free` 旧对象，徒增窗口期风险；不需要。

### 5.5 门与构建脚本（派生，不改已 pin 文件）

| 新文件 | 派生自 | 差异（必须逐条落实） |
|---|---|---|
| `rebuild-device-a3.sh` | `rebuild-device-perm.sh` | **删除** `-DGL_CHAIN_ROUTE_A_PERMISSIVE=1`，改为 `-DGL_CHAIN_ROUTE_A_S12=1`；**加** `-DGL_PERM_SHELL_TYPE=1162 -DGL_A3_CAP_X=0x9c7 -DGL_LINK_POLICYDB=0xffffff800b9be4f8`；`-o build/ghostlock-dev-routeA-a3`。**保留**既有 `-DGL_LINK_INIT_CRED=0xffffff800b3d4060` 等链接常量：`ghostlock.c:9279` 仍用它给 `g_gl_init_cred` 赋值、`:9436` 仍以 `g_gl_init_cred != 0` 为进入链的前置门（S12 写链不读它的值，但删宏会落到 QEMU 默认地址、留下错误符号值）。S12 写链**不引用** `GL_LINK_ROOT_USER`/`INIT_USER_NS`/`INIT_GROUPS`。 |
| `rebuild-qemu-a3.sh` | `rebuild-qemu-perm.sh` | 同上：删 `PERMISSIVE`、加 `S12=1`、`-DGL_A3_CAP_X=0x9c7`、`-DGL_PERM_SHELL_TYPE=1162`；QEMU 的 `policydb` 取 `build/System.map`（0xffffff800a94d5c8）；`-o build/ghostlock-qemu-routeA-a3`。 |
| `build-initramfs-a3.sh` | `build-initramfs-perm.sh` | 改二进制/CPIO 名；**在 fakeroot 段 `chown -R 0:0 .` 之后**预置 `data/system/users/0/settings_secure.xml`（内容任意）、`chown 1000:1000`、`chmod 0600`（否则 QEMU 的 P1 必 `ENOENT`；属主必须是 1000 而不是 0，否则 uid 0 直接靠 owner 读、探针失去判别力）。 |
| `run-routeA-a3-qemu.sh` | `run-routeA-perm-qemu.sh` | 改 `INITRD=`；**终止条件 = `[a3-done]` 与 `SERVER: alive after HKIP checks` 两者都出现后再 sleep 3 s**（不能以 `[a3-probe]` 或 `[a3-done]` 单独为标记，前者早于 server 正则、后者也早于 starter 派生的 server）；**失败早停仅在 `[a3-probe]` 行里 `p1_rc!=0` 或 `p2_rc!=0` 时**触发（不能在出现 `[a3-probe]` 行时早停——成功路径也会打印它）。 |
| `build-a3-helpers.sh`（新增） | 无 | 交叉编译两个静态工具（与 `rebuild-device-perm.sh` 同一 `aarch64-linux-gcc -O2 -static`，输出到 `build/`）：①`a3-access-helper`（源码 `tools/a3_access_helper.c`，§7.4 第 11 行读回）；②`a3-errno`（源码 `tools/a3_errno.c`，§7.4 第 6 行阴性对照）。**Phase 1③ 记录 sha256；Phase 3 审查范围必须包含它们**。 |
| `check-routeA-a3-log.py` | `check-routeA-perm-log.py` | `EXPECT_WALKS = 13`；四个计数断言全部 == 13；保留 A2 的必需正则（`HKIP-PID0-VERIFY PASS`、`route-a oracle cred`、`route-a zero8 ok`、starter/server 行等）**但删除 3 条 `[route-a-perm]` 正则**（`W1/W2 begin`、`pdb=… W1=0 W2=0`；S12 由 `[route-a-a3] PERM_W1/PERM_W1B/PERM_W2` 行替代——原样保留会令正确运行假 FAIL）；**追加** S12 的 begin/rc 断言（见下）；**删/改**对 `[a3-probe]` 的旧 D2 语义；child status 的 `CapEff` 用位检查。 |

`check-routeA-a3-log.py` 的必需正则（QEMU 日志）：
- 13 笔各自 ≥1 条开始/结果证据：`\[probe\] write rc=0`、`\[gl\] write1 .* rc=0`、
  `\[route-a-a3\] (HKIP_ORACLE|HKIP_PID_ZERO|CRED_UID|CRED_SGID|CRED_EGID|PERM_W1|PERM_W1B|PERM_W2|CRED_EFF) begin`、
  `\[route-a-a3\] (上述 9 个名字) rc=0`、`\[gl\] HKIP-PID0-VERIFY: .* PASS`、`\[route-a\] oracle task->cred rc=0`、
  `\[route-a\] cred zero8 uid\+gid=0 sgid\+euid=0 egid\+fsuid=0`、`CLEANUP\(bootid-restore\)`；
- `\[a3\] nonce=[0-9a-f]{16}`、`\[a3-status\] nonce=<同值>`、`\[a3-status\] Uid=0\s+0\s+2000\s+0`、
  `\[a3-status\] Gid=0\s+0\s+0\s+2000`、`\[a3-status\] CapEff=[0-9a-f]{8,16}`、`\[a3-status\] CapAmb=0{16}`、
  `\[a3-status\] ctx=\S*`、`\[a3-status\] Threads=1`；
  **注意 QEMU 不得要求 `ctx=u:r:shell:s0`**：QEMU 未加载策略（`ss_initialized=0`）⇒ B 的 sid=1 ⇒
  `security_sid_to_context_core` 返回 `initial_sid_to_string[1]="kernel"`（`ss/services.c:1297-1311`）⇒ QEMU 里
  `/proc/self/attr/current` 只会是 `kernel`（或读失败）。`ctx=u:r:shell:s0` 只在真机 §7.4 第 2 行断言；
- `\[a3-probe\] p1_rc=0`、`\[a3-probe\] p1_errno=0`、`\[a3-probe\] p2_rc=0`、`\[a3-probe\] p2_rollback_rc=0`；
- `\[a3-done\] spawn=`；
- **数值位检查**：解析 `[a3-status] CapEff`（或 child status 的 `CapEff:`）：`(cap & 0x6) == 0x6`（bit1+bit2），
  且 `(cap & 0xffff000000000000) == 0xffff000000000000`（高 32 位形态，可作辅助自检但不是必须）；
- 禁止项：沿用 A2 的 `FORBIDDEN` 列表 + `PAIR-REUSE`/`ABORT-`/`CHAIN-FAIL`/`REFUSE`。
- **QEMU 不要求**：selinuxfs 相关（QEMU 无 policy、无 `/sys/fs/selinux`）、`ctx=u:r:shell:s0`（QEMU 下应为
  `kernel`/空，见上）、server 正则对 Phase 4 不适用（QEMU 仍要求 server 行以验证 starter 链）。

---

## 6. 门（Phase 0–4）

### Phase 0 — 离线门（全部只读；任一不过 ⇒ **fail-closed，不进入 Phase 1**）

> **输入 vs 产物**：Phase 0 只要求**可复现的输入**入库：
> `work/diag/shizuku/g0.1/{extract.c 或 extract.py, inputs.txt(4 份 CIL 的 sha256，来源与拉取命令), pinned-values.txt, README}`。
> **不要求** `domain-type-list.txt`、`a3-readback-sublist.txt` 等**产物**预先存在（它们由 Phase 1-⓪ 运行 G0.1 的
> 程序生成）；`a3-access-helper`/`a3-errno`/派生 RUNBOOK 也是 Phase 1 产物，**不得**写进 Phase 0 判据。

| 门 | 内容 | 判据 |
|---|---|---|
| **G0.1** | 从 4 份 shell 可读 CIL（`/system/etc/selinux/plat_sepolicy.cil`、`/system/etc/selinux/mapping/29.0.cil`、`/system/etc/selinux/plat_pub_versioned.cil`、`/vendor/etc/selinux/vendor_sepolicy.cil`）用 host `libsepol.so.2` 编译成 **v31**（运行内核实测 `policyvers=31`；`multiple_decls=1, mls=1, attrs_expand_generated=1`），解析 `p_types`/`permissive_map` 头（`highbit`）与 `initial_contexts/kernel`（`u:r:kernel:s0`）。**不得**读 `/sys/fs/selinux/policy`（Enforcing 下 `Permission denied`，见 `PLAN-A3-REVIEW.md`）。 | 输出：`K=786`、`S=1162`、`highbit=0`、SID1→`kernel`；`domain` 成员 412；`[1098,1482)` 内 domain 86 个；`[1162,1225]` 内 domain 36 个；`[1098,1161]` 内 domain = `{1157,1159,1161}`。全部由入库的 extract 程序在目标机器上复跑确认；`initial_contexts/kernel` 现场只读复核。 |
| **G0.2** | 复核 `struct cred` 整数布局（设备镜像解码 `init_cred@0xffffff800b3d4060` 文件偏移 `0x3354060`）：`usage=4`、uid..fsgid=0、`securebits=0`、`cap_inh=0`、`cap_perm=cap_eff=cap_bset=0x7fffffffff`、`cap_amb=0`；并断言 §1.1 的字段偏移（`cap_eff@56`、`cap_bset@64`）与 `pahole -C cred build/kout-arm64/vmlinux` 一致 | 脚本 `G0.2 PASS`（§12 的 20 行脚本原样入库复跑） |
| **G0.3** | 写目标可写性：`task_struct`(heap)、S 页(heap)、`policydb`(.bss)、`random_table`(.data)、`cred`(slab 对象) 全部在 ROWM/RO 区之外 | 地址逐个对 `work/ota/Image-hma.kallsyms` 与分区边界核对 |
| **G0.4** | 窗口模型（S12 单节点 + W1B）：按 `ebitmap_get_bit` 逐行等价实现跑完 `PERM_W1 → PERM_W1B → PERM_W2` 三态，再跑 `ebitmap_write` 分组计数 | 最终态：`{1162..1225}` 全 1；`kernel=786`、`init=773`、`[1098,1161]`、`[1226,4095]` 全 0；分组 `{1152,1216}` = 2 组、36 B（+24 B）；无负移位。**中间态**（W1 后 W1B 前）`maps[0]=pdb+0x1c8` 且 `highbit=0` ⇒ 所有 `bit≥1` 查得 0（不可见）。 |
| **G0.5** | `struct task_security_struct` = 24 B、`sid@+4` | `pahole`/源码一致 |
| **G0.6** | B 单线程结构性事实 + 写前门：fork 子进程（非 CLONE_VM）⇒ 单线程；`mm->owner` = 该线程（`kernel/fork.c:873-881`）；`ksnitch_main()` 返回前 `drop_pile()` 回收所有 pile 线程（`tools/ksnitch.c:277-306`，调用点 `:267,542,574,596,693,702,714,775,987,994`）；harden 握手发布 `Threads:`，父侧在 `write1` 前断言 `threads==1` | 四条成立 + 写前断言通过（§5.3） |
| **G0.7** | HKIP 门复核：`pid==0 ⇒ def_value=true`（`include/linux/hisi/hkip.h:55-62`）；子进程 `hkip_init_task`（`kernel/fork.c:2017-2019`）；A1/A2 真机已证 uid0 子进程存活 | 结论与 §1.2 一致 |
| **G0.8** | pair 预算审计：13 笔用到的 pair 集合 = `{10,0,6,1,2,3,4,5,7,12,8,11,9}` = `0..12` 各一次；`GL_PAIR_COUNT=13`；`s1_pair()` 合法索引 `0..12`；断言 `g_pair_reuse==0` 的失效模式（pair 复用会跳过 pair 9 的 bootid 恢复） | 机械核对通过；每笔的附带读/写地址与 §4.2 表一致 |
| **G0.9** | 模板布局/空闲区审计（§4.1）+ §5.2 的 S12 断言（7 组）编译通过 | `pair [0x160,0x7E0)` / `PRV [0x7E0,0x800)` / `nodeB [0x800,0x840)` / `X 占用 [0x9C4,0x9DC)` / `value 槽 [0x880,0x898)` 互不重叠且全部 ≤ 0xA00；无 `nodeA`/fake cred/fake tsec。 |
| **G0.10** | exec caps 语义复核（`security/commoncap.c:745-877`）：S12 不写 `cap_bset/cap_permitted` ⇒ 子进程 exec 后 caps 不确定；A2 实测 `shizuku_server CapEff=0` | 结论与 §3「明确不承诺」一致 |
| **G0.11** | 生命周期：S12 改的是 B 的**真实 slab cred**（非伪造页对象）；B 永不 exit（pid=0 ⇒ `kernel/exit.c:784-785` 先 panic）、永不 `commit_creds`；子进程 fork 走 `prepare_creds` 拷贝（`kernel/cred.c:370-441`）；无 `kmem_cache_free(非slab)` 面 | 结论成立；若未来改链让 B 走 `commit_creds`/exit 则本门失败 |
| **G0.12** | 源 type 不变性：S12 不写 `tsec`/`cred` 指针 ⇒ B 的 `sid`/type 保持 shell（`tsec` 由父进程 `kmemdup`，`hooks.c:3853-3867`）；`/proc/self/attr/current` 期望 `u:r:shell:s0`。抽查 `typetransition`（注意 CIL 关键字是 **`typetransition`** 不是 `type_transition`）：shell 的 exec 目标若离开 shell，必须在 `S..S+63` 内或等于 shell（A2 实测 server 仍 shell） | 解析 v31 策略 + A2 真机证据一致 |
| **G0.13** | ~~D2 的三个链接常量~~（`root_user`/`init_user_ns`/`init_groups`）——**S12 下作废**（不再被写、不再进模板）。替代：**`CRED_ORACLE` 的附带写目标必须是 `task+0x7B8`（comm），禁止 `task+0x7B0`（cred）**；§4.2 表与 §5.3 代码注释必须显式写出 | 代码 diff 审查项 |
| **G0.14** | **读回清单**（§7.4 第 11 行输入）：从 G0.1 的 v31 策略导出 `a3-readback-sublist.txt`：`[1098,1482)` 内全部 `domain` 成员（86 个：type 值 + 名称 + 合法 context `u:r:<name>:s0`）；另加负对照 `kernel(786)`、`init(773)`。`servicemanager(1157)`、`sgdisk(1159)`、`shared_relro(1161)` 已在 86 个 domain 之内，标注为负对照、**不重复计数**（**helper 实现必须先去重为 88 条并打印实际条数**；校验按 88 个唯一 type）。**该清单的构造性完备性**：`nodeB` 覆盖区间只有 `[1098,1482)`，其外任何 type 的 `ebitmap_get_bit` 必为 0 ⇒ 只查这 86 + `kernel`/`init` 即覆盖全部可能被放行的 domain。同时确认 `cat /sys/fs/selinux/class/process/index`（运行期值 2）与 helper 的 tclass 参数 | 清单长度 ≤ 512（**88 个唯一 type**：86 domain + kernel/init）；每个 context 可由 `security_context_str_to_sid` 解析（离线策略校验）；期望集合 = `[1162,1225]` 内 36 个 domain（G0.1 固化） |
| **G0.15** | `X` 位型与区间：`X=0x9C7`；打印 `X` 与 `cap[0]` 低 12 位的 cap 名列表，断言 bit0/1/2 置位；断言 `(X&~3) >= 0x898`、`X+24 <= 0xA00`、`[0x9C4,0x9DC)` 不撞 `pair/PRV/nodeB/value 槽` | 与 §4.1 表一致 |
| **G0.16** | PRV 迁移 6 处引用 grep 证据（§4.1 表逐行）：`src/glstage.c`（1527/1509/1537）、`tools/ghostlock.c`（4646）、`include/glstage.h`（80/149）；并断言 `GL_PERM_PRV_OFF >= 0x160+GL_PAIR_COUNT*0x80`、`GL_PERM_PRV_OFF+0x20<=GL_PERM_NODE_OFF` | 6 处全部改为宏引用；grep 无残留硬编码 `0x700`（历史注释除外） |
| **G0.17** | `maps[0]` 污染与清除的离线/运行双证：①离线算出 `pdb+0x1c8` 位型在 `nodeB` 下命中的 domain 恰为 `{1157,1159,1161}`（说明若 W1B 失败会多放行这 3 个）；②运行期读回（§7.4 第 11 行）必须实测这 3 个 `flags&1==0` | 两处一致；否则判 W1B 未落地 |
| **G0.18** | **P1/P2 判别力硬门**：从 v31 策略解析 `(shell, shell, capability)` 的 `allowed` 掩码，断言 `dac_override(bit1)`、`dac_read_search(bit2)`、`chown(bit0)` 均为 0；并断言 §0.7 的「窗口前无 capability AVC 节点」推理成立的条件（`security_capable` 的 `call_int_hook` 遇 commoncap `-EPERM` 即 break；shell 的 `CapEff=0`） | 掩码 = `0x0`（本轮用 `/tmp/policy_v31_rebuilt.bin` 复核；Phase 0 用入库程序复跑）；否则 P1 无判别力 ⇒ fail-closed |

### Phase 1 — 实现门

编译 QEMU 与设备两个变体（`rebuild-{qemu,device}-a3.sh`）：
1. 无新 warning（沿用既有 warning 基线）；
2. **未加 `GL_CHAIN_ROUTE_A_S12` 的构建与当前树逐节比对：非调试节逐字节一致**（L12；所有布局/代码增量都在
   `#ifdef GL_CHAIN_ROUTE_A_S12` 内：非 S12 构建仍 `GL_PAIR_COUNT=11`、`GL_PERM_PRV_OFF=0x700`、旧 4 条断言保留；
   `shared_result` 新字段与探针代码也都在 `#ifdef` 内）；
3. 记录**四个**产物 sha256：`ghostlock-dev-routeA-a3`、`ghostlock-qemu-routeA-a3`、`a3-access-helper`、`a3-errno`；
4. **Phase 1-⓪**：运行 G0.1 的 extract 程序生成 `g0.1/domain-type-list.txt`、`g0.1/a3-readback-sublist.txt`、
   `g0.1/expected-permissive.txt`（36 个）；保存其 sha256。

### Phase 2 — QEMU 门（`run-routeA-a3-qemu.sh` + `check-routeA-a3-log.py`）

**QEMU 能验**：写链机械正确性（13 次 walk / sink-lock / waiter-armed / sched_setattr 全为 13，0 禁止项）、
13 笔的 begin/rc 行、`CRED_ORACLE` 读回 `cred`、`HKIP-PID0-VERIFY PASS`、B 的 proof（`uid=0 euid=0 threads=1`）、
`a3-status.txt` 的 `CapEff` bit1/bit2、P1 `rc=0`（initramfs 预置的 1000:1000 0600 文件）、P2 `chown` + 回滚 `rc=0`、
child status `Uid/Gid`、`[a3-done]`、无 panic/ABORT/PAIR-REUSE。
**QEMU 不能验**：SELinux 策略效果（`ss_initialized=0` ⇒ `security_compute_av` `goto allow`，不读 `permissive_map`；
因此 B 的 `ctx` 是 `kernel` 而非 `u:r:shell:s0`，checker 不得断言后者）、HKIP 的硬件 RO/HVC 保护（无 HHEE 时
`hkip_hvc_dispatch` 对 `HKIP_HVC_ROWM_SET_BIT` 做软件模拟，`drivers/hisi/hhee/hkip/rodata.c:15-45` ⇒ HKIP 位图/
`hkip_check_uid_root` 逻辑在 QEMU 也可能被走到；A1/A2 QEMU 已通过该路径）。**判据**：`check-routeA-a3-log.py` 输出 `RESULT: PASS`。

### Phase 3 — 独立审查门

**两名独立审查员**（机制正确性 / 安全与就绪性），对**实际代码 diff + 两个 helper 源码 + 四个产物 sha256 +
QEMU `RESULT: PASS` 日志**各至少一轮，**均 ACCEPT** 才允许真机写操作（项目纪律 L14；12-26 的豁免只覆盖那一次）。
审查范围必须包含：
- `work/diag/shizuku/{include/glstage.h,src/glstage.c,tools/ghostlock.c}` 的实际 diff（含 `GL_CHAIN_ROUTE_A_S12` 段）；
- `tools/a3_access_helper.c`、`tools/a3_errno.c` 与产物 sha256（第 11 行与第 6 行判据的唯一实现）；
- 派生脚本与 `check-routeA-a3-log.py` 的 diff；
- QEMU PASS 日志与 Phase 1 的 sha256 记录；
- §7 的 after-probe 判读表（PASS / FAIL 两态，无「未验证」逃逸口）。
**计划级审查（本文件 §13）不能替代本门。**

### Phase 4 — 真机门（单次运行）

见 §7。一次 run 一次 fresh boot；失败/panic 后不自动重跑、不再发任何 adb 命令。

---

## 7. 真机执行手册增量（派生 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-A3.md`，本轮不写）

沿用 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §0-§6 的前置门、纪律与红线，但**写成显式替代表**：
A2 的 §4.1（只跑一个 before 探针）、§4.3（after 探针表）、§3 第 4 条（after 只发 §4 表中的只读命令）
**被本节 §7.2/§7.4 完全替代**；其余条目按清单逐项引用。

### 7.1 相对 RUNBOOK-A2 的偏离

1. push 的 gl 换成 `build/ghostlock-dev-routeA-a3`（sha 核对），并**额外 push**：`/data/local/tmp/a3-access-helper`、
   `/data/local/tmp/a3-errno`（sha 核对；**加入继承自 RUNBOOK-A §4.2 的 `chmod 755` 列表**）。precheck 把
   `a3-status.txt`/`a3-probe.txt`/`a3-access-helper`/`a3-errno`/**`a3-chown-probe`** 与三条 proof 路径
   （`/tmp/proof-uid0.txt`、`/proof-uid0.txt`、`/data/local/tmp/proof-uid0.txt`）全部纳入残留检查。
2. 日志/capture 文件名带 `-a3` 后缀（不覆盖 A2 证据）。
3. **写顺序**：窗口（W1/W1B/W2）与 `CRED_EFF` 都在 `state=2` 之前；`CLEANUP` 仍在最后。
4. Route A 的 cred oracle / 3 笔 zero8 **保留**（与 A2 相同，checker 仍要求它们的行）。
5. after 探针追加 B 写出的 `a3-status.txt` / `a3-probe.txt`（只读 `cat`）**并核对其中 `nonce` / `boot_id` 与 host 侧一致**。
6. 收尾仍是 `adb reboot`；关机阶段 panic（`attempted_to_oomd_the_idle_task!`）仍预期（`task->pid=0` ⇒
   `kernel/exit.c:784-785`）。重启前停掉 §7.2 的 host 侧采集并归档 `work/logs/a3-avc-events.log`；
   **第 11 行的判定必须在重启前完成**。

### 7.2 before 探针与全程采集（同一 boot；**只跑一个** before 探针，不碰 policy 节点）

```bash
S=HJS5T18A24021273
timeout 10 adb -s $S shell 'ls -l /data/system/packages.list >/dev/null 2>&1; echo "before packages.list rc=$?"'
timeout 15 adb -s $S shell 'logcat -b events -d | grep "avc: denied" | grep scontext=u:r:shell:s0 | tail -3'
# 全程连续采集（events 是环形缓冲；host 侧 + 设备侧 belt-and-braces；两条都要真的执行）
( adb -s $S logcat -b events > work/logs/a3-avc-events.log 2>&1 & echo $! > work/tmp/a3-logcat.pid )
adb -s $S shell 'logcat -b events -f /data/local/tmp/a3-avc.log &'
# 丢行检测（窗口结束后）：adb -s $S shell 'logcat -b events -g'
timeout 20 adb -s $S shell 'logcat -b events -d | grep "permissive=1" | grep -o "scontext=[^ ]*" | sort | uniq -c'
```
- **不得**在 before 阶段 `stat`/`ls` A3 的 P1 路径（`/data/system/users/0/settings_secure.xml`）：
  避免在 shell 的 AVC 缓存里提前建立该**目标文件类型**的 file-class 拒绝节点。路径 freshness 论证：
  AVC key 是 `(ssid, tsid, tclass)`（`ssid`=shell 的 sid、`tsid`=目标 inode 的 SID、`tclass`=file/dir），**与路径无关而与
  type 相关**；中间目录的 inode 类型是 `system_data_file`，策略存在 `(allow domain system_data_file_29_0 (dir (search)))`
  （本轮已在 4 份 CIL 中核实）⇒ 窗口前 shell 对其 search 只会缓存 allowed 节点（允许节点不受 permissive 标志影响），
  目标文件的 file-class 节点因 before 不访问而保持缺失 ⇒ 窗口内首次 open 时按窗口规则（permissive）现算。
- `highbit == 0` 由 G0.1 离线给出；logcat 基线只作辅助线索（`dontaudit` 抑制、允许访问不打日志）。

### 7.3 host 日志门（13 个 walk 的归因表；panic 后不再发 adb，此表是唯一取证依据）

> walk 1/2/13 的锚点行是**写后结果行**（`[probe] write rc=0`、`[gl] write1 … rc=0`、`CLEANUP … rc=0`），
> 其余 10 笔有 `begin` 行；panic 归因时以「已出现的最后锚点 + walk 计数」为准。

| walk | 名字 | 锚点行（前缀 `[route-a-a3] ` 或既有结果行） | 崩在此处的含义 |
|---|---|---|---|
| 1 | PROBE | `[probe] write rc=0` | 既有写原语/probe |
| 2 | WRITE1 | `[gl] write1 (read mm->owner) rc=0` | 读 `mm->owner` |
| 3 | HKIP_ORACLE | `[route-a-a3] HKIP_ORACLE begin …` + `HKIP-PID0-COLLAT oracle rc=0` | 校验 `task+0x5F8` 的 pid 前缀 |
| 4 | HKIP_PID_ZERO | `[route-a-a3] HKIP_PID_ZERO begin addr=…` + `HKIP-PID0-VERIFY: … PASS` | 清 pid/tgid |
| 5 | CRED_ORACLE | `[route-a] oracle task->cred rc=0 … cred=0x…` | 读 `task->cred`（附带写落 `comm`，不毁 cred 指针） |
| 6 | CRED_UID | `[route-a-a3] CRED_UID begin addr=<cred+4>` | `uid,gid=0` |
| 7 | CRED_SGID | `[route-a-a3] CRED_SGID begin addr=<cred+16>` | `sgid,euid=0` |
| 8 | CRED_EGID | `[route-a-a3] CRED_EGID begin addr=<cred+24>` | `egid,fsuid=0` |
| 9 | PERM_W1 | `[route-a-a3] PERM_W1 begin target=<pdb+0x1c8> value=<S+0x800>` | 发布 nodeB（maps[0] 被污染，此刻 highbit=0 不可见） |
| 10 | PERM_W1B | `[route-a-a3] PERM_W1B begin addr=<S+0x808>` | 清 `maps[0]` |
| 11 | PERM_W2 | `[route-a-a3] PERM_W2 begin target=<pdb+0x1d0> value=<S+0x880>` | 抬 `highbit`，窗口生效 |
| 12 | CRED_EFF | `[route-a-a3] CRED_EFF begin target=<cred+0x38> value=<S+0x9c7>` | 写 `cap_effective` |
| 13 | CLEANUP | `[gl] CLEANUP(bootid-restore): … rc=0` | 恢复 bootid 并 park（13 笔全完成） |
| — | 计数 | `walk completed` / `sink-lock` / `waiter-armed` / `sched_setattr` 各 **13**；禁止项 **0** | 计数不符即判未达标 |

### 7.4 after 探针（全部只读；前提：host 已出现结果行且无 panic/BUG/ABORT）

| # | 命令 | 期望 |
|---|---|---|
| 1 | host `grep -a` 全部 `[route-a-a3]`/`[route-a]`/`[probe]`/`[gl] write1`/`CLEANUP` 行 | 13 笔 begin + 13 笔 rc（或等价结果行）齐全，每笔 `rc=0`；无 `WARN highbit`；`counts == 13`；禁止项 0；`[a3] nonce=…` 与 `[a3-status]`/`[a3-probe]` 的 nonce 一致 |
| 2 | `cat /data/local/tmp/a3-status.txt` 并核对串口 `[a3-status]` 标记行 | `nonce`/`boot_id` 与 host 侧一致；`Uid=0 0 2000 0`；`Gid=0 0 0 2000`；`Threads=1`；**`CapEff` 的 bit1 与 bit2 置位**（`cap_eff & 0x6 == 0x6`；不要求满值/不要求高位）；`CapAmb=0000000000000000`；`ctx=u:r:shell:s0` |
| 3 | `cat /data/local/tmp/a3-probe.txt` 并核对串口 `[a3-probe]` 标记行 | `nonce` 一致；**P1 `p1_rc=0` 且 `p1_errno=0`**；P2 `p2_rc=0` 且 `p2_rollback_rc=0`（`p2_rollback_errno=0`）；`probe_ms` 已记录。任一不符 ⇒ 判 FAIL（PASS/FAIL 两态，无中间态；不重跑） |
| 4 | `ls -ld /data/system/dropbox` | `rc=0`（辅助观测；logcat 会被 `dontaudit` 抑制，不作判据） |
| 5 | `ls -l /data/system/packages.list` | 辅助对照（不预测） |
| 6 | 用 `a3-errno`（从 adb shell 发起）对 `/data/system/users/0/settings_secure.xml` 做 `open(O_RDONLY)` | **`rc=1` 且 `errno=EACCES`**（shell 无 caps ⇒ 纯 DAC 仍拦）。这是 A3 的阴性对照：证明 P1 的 `rc=0` 来自 B 的 caps，不是全局 DAC 变化。**必须断言 `EACCES`**（否则 `ENOENT` 会被误读成「被拒」） |
| 7 | `getenforce` | `Enforcing`（伪装不变） |
| 8 | `cat /sys/fs/selinux/avc/cache_stats` | 记录（与 before 对比；只记录，不作判据） |
| 9 | `logcat -b events -d \| grep -i avc \| tail -20` | 辅助观测；`scontext` 仍 `u:r:shell:s0`；判据以第 11 行为准 |
| 10 | 只读取证：`gl-shizuku.log`、`ps`、`/proc/<pid>/status`、uptime/`boot_id`/`persist.sys.boot.reason.history` | 无新增 `kernel_panic`；server 起来算附带产物（§3）。**注意**：`CLEANUP` 之后 `/proc/sys/kernel/random/boot_id` 读的是被重定向后的 `S+0x7E0` 内容（scrub 区），**不是原 boot_id**；原 boot_id 的核对以 host 侧日志里的 `[a3] nonce=… boot_id=…` 行（§5.3 第 10 条）与真机 precheck 记录为准 |
| 11 | **窗口读回（窗口集合主判据）**：adb shell 运行 `a3-access-helper`，对 G0.14 的清单（**88 个唯一 type**：86 个 domain 成员 [1098,1482) + `kernel`(786)/`init`(773)；其中 `servicemanager`(1157)/`sgdisk`(1159)/`shared_relro`(1161) 已含在 86 内、标作负对照）逐条 `open("/sys/fs/selinux/access", O_RDWR) → write("u:r:<name>:s0 u:r:shell:s0 <tclass>") → read → close`，解析第 6 token = `avd.flags` | ①集合等式：`flags&1==1` 的 domain 集合 **严格等于** `[1162,1225]` 内的 36 个 domain（G0.1 固化清单）；②负对照 `kernel(786)`、`init(773)`、`servicemanager(1157)`、`sgdisk(1159)`、`shared_relro(1161)` 全部 `flags&1==0`；③helper 侧任一查询失败（`-ENOMEM`/`-EINVAL`/短读/解析失败）⇒ 输出 `result=ERR` + `errno` 直方图 + 首个失败 type 名，整轮**不判 PASS**（归因「未验证」，不重跑）；④集合不等 ⇒ `result=SET-MISMATCH`（判 FAIL） |

**判定规则（PASS / FAIL 两态）**：
- **PASS**：第 1–3、**6、7**、11 行全部符合期望，且无 panic/BUG/ABORT/禁止项（第 4/5/8/9/10 行为辅助记录）。
- **FAIL**：任一行不符、或出现 panic/BUG/ABORT。
- 不设「未验证」为 PASS 的软路径；第 11 行 helper 自身失败时整轮不通过并如实记为 `helper=ERR`（不重跑）。

**读回映射**（每笔写的行为级证据）：

| 写 | 行为级读回 |
|---|---|
| `PROBE`/`WRITE1`/`HKIP_ORACLE`/`HKIP_PID_ZERO` | 既有 A1/A2 回读（`WRITE-LANDED`、`boot_id` 得 `task`、pid 前缀匹配、`HKIP-PID0-VERIFY PASS`） |
| `CRED_ORACLE` | `[route-a] oracle task->cred rc=0 … cred=0x…`（合法内核指针、8 字节对齐） |
| `CRED_UID`/`CRED_SGID`/`CRED_EGID` | `[route-a] cred zero8 uid+gid=0 sgid+euid=0 egid+fsuid=0` + `child status: Uid:\s+0\s+0\s+2000\s+0` / `Gid:\s+0\s+0\s+0\s+2000` |
| `PERM_W1`/`PERM_W1B`/`PERM_W2` | 第 11 行 `access` 读回集合等式 + 5 个负对照；`getenforce=Enforcing` |
| `CRED_EFF` | `a3-status.txt` 的 `CapEff` bit1/bit2 + **P1 `open()` 成功** + P2 `chown` 成功+回滚成功 |
| `CLEANUP` | `[gl] CLEANUP(bootid-restore): … rc=0` |

### 7.5 窗口内红线（继承 A2 全部 + 新增）

| # | 红线 | 依据 |
|---|---|---|
| P1 | **禁止读 `/sys/fs/selinux/policy`**（+24 B 越界写面；约 0.9% 跨 vmalloc guard） | RUNBOOK A2 §4.1/§6.1；`ss/ebitmap.c:484-557`；`ss/policydb.h:377-386` |
| P2 | **禁止写 `/sys/fs/selinux/load`**（reload 会抹掉伪造；`protectable` 非 0 ⇒ 不 kfree 不崩） | RUNBOOK A2 §6 第 2 条 |
| P3 | **禁止 kill exploit 进程 / 关 socket / 取走 datagram**（S 页释放 ⇒ `permissive_map.node` 悬垂）；唯一收尾是重启 | RUNBOOK A2 §6 第 1 条 |
| P4 | 失败/panic 后不自动重试、不再发 adb；重跑须重新授权 + 清 marker + fresh boot | RUNBOOK A2 §0 第 7 条 |
| P5 | 一次 run 一次 fresh boot；不与 QEMU 并行 | RUNBOOK A2 §0 第 5 条 |
| P6 | 设备写仅限 `/data/local/tmp`；不 remount / 不刷机 / 不改系统分区 | RUNBOOK A2 §0 第 6 条 |
| P7 | 窗口内不做与本项目无关的操作 | RUNBOOK A2 §6 第 3 条 |
| P8 | **禁止对 B 发起任何走 `do_exit()` 的动作**（kill/信号/退出）——B 的 `task->pid==0` ⇒ 立即 panic（预期） | `kernel/exit.c:784-785` |
| P9 | **B 不得走 `commit_creds` 路径**（`setuid`/`setgid`/`setgroups`/`capset`/`setprocattr`/`exec`/`keyctl`/`request_key`/`prctl(PR_SET_SECUREBITS)`） | `kernel/cred.c:601-702`；§5.4 |
| P10 | `getenforce` 若变 `Permissive` 立即停并取证（不应发生：`selinux_enforcing` 是编译期常量 1） | RUNBOOK A2 §5 |
| P11 | **`/sys/fs/selinux/access` 写白名单例外**：只允许 adb shell 的 `a3-access-helper` 串行逐条写查询串（每条 1 open+1 write+1 read+1 close；清单 ≤ 512 条；单条重试 ≤1；错误路径必 close；失败输出 errno 直方图 + 首个失败 type 名）。**禁止**把例外扩展到其它 selinuxfs 节点；`access` 只算 AV，不调 `ebitmap_write`，不读写目标三元组的 AVC 缓存 | `selinuxfs.c:760-805,1808`；`services.c:1187-1215` |

---

## 8. 失败模式与归因（S12 名字）

| 现象 | 含义 / 处理 |
|---|---|
| 第 1–13 个 walk 处 panic（按 §7.3 表锚定 `[route-a-a3] <NAME> begin`） | 崩在该笔；查该笔 target/value 与 pair 复用（`PAIR-REUSE`） |
| 任一笔 `rc != 0` ⇒ `gl_park_safe("a3-…")` | park，不重试；按 §7.3 查对应行 |
| `B_PROOF_MARKER` 缺失（10 s 超时） | B 未醒 / HKIP 杀 / 探针阻塞；查 `UID root escalation` / `p1_rc` 行 |
| `a3-status.txt` 的 `CapEff` bit1/bit2 未置位 | `CRED_EFF` 未落地或读的不是自身 status |
| `ctx` 不是 `u:r:shell:s0` | tsec 被意外改写（S12 不应发生） |
| P1 `p1_rc=1`（errno=EACCES） | ①`cap_effective` 未生效（查 `CapEff`）；②窗口未生效（查第 11 行集合等式与 `PERM_W1/1B/2` rc）；③G0.18 掩码非 0（P1 无判别力）；**不重跑** |
| P2 `p2_rc=1` | `CAP_CHOWN`（X bit0）未置位或文件系统拒绝；查 `CapEff` 低 12 位 |
| 第 11 行 `SET-MISMATCH` 且 `servicemanager` 等为 1 | `PERM_W1B` 未落地（maps[0] 污染仍在）⇒ 查 walk 10 的 rc |
| 第 11 行 `helper=ERR` | helper 侧资源/格式错误（与策略无关）；整轮不判 PASS，记录 errno 直方图，不重跑 |
| 子进程 exec 被拒（`avc: denied … scontext=u:r:shell:s0 permissive=0`） | 窗口未生效（查第 11 行）；S12 下子进程仍在 shell 域 |
| `UID root escalation!` / `GID root escalation!` | HKIP 门被触发：`task->pid` 不再是 0 或子进程位未置上 ⇒ 立即停，不重试 |
| `Kernel panic` / 设备重启 | 立即停；按 §7.3 归因；记 `boot_id`/uptime/`sys.boot.reason`/`resettype`/history |
| 成功后 kill 进程 / 关机阶段 panic | 预期（P3/P8）；记录后重启 |
| `REFUSE: a credential swap was already attempted in this boot` | 旧 `.gl-boot-once` 未清（L4）⇒ 清 marker + fresh boot（需授权） |

---

## 9. 残余风险

| 编号 | 残余 | 缓解 / 状态 |
|---|---|---|
| A3-R1 | 设备策略在运行前被换过（`/sys/fs/selinux/load` 窗口内禁写）；或 host 重建的 type 编号与设备实际 loaded policy 有偏差 | G0.1 每次运行前复跑 + `initial_contexts/kernel` 只读复核；离线不过 fail-closed。编号来源为 host `libsepol` 对 4 份 CIL 重建（`PLAN-A3-REVIEW.md` F2 记录 v30 与设备 precompiled 100% 一致、v30/v31 的 K/S 相同）；若编号有偏差，§7.4 第 11 行会 `SET-MISMATCH`（假 FAIL），不会假 PASS |
| A3-R2 | 窗口内 `shell` 域及其后 63 个 type（36 个 domain，含 `system_server`/`untrusted_app`/`su` 等）SELinux 判定被放行；整机降级面**与 A2 相同（且严格更小）** | 窗口只持续到重启；P7；`getenforce` 仍 Enforcing；本计划相对 A2 少了 `servicemanager`/`sgdisk`/`shared_relro` 3 个 |
| A3-R3 | 高 12 位随机/高位恒置：`cap[0]` bit12..31 随机（可能含 `CAP_SYS_PTRACE`/`CAP_SYS_ADMIN`/`CAP_MKNOD`/`CAP_MAC_ADMIN=33` 等）；`cap[1]=high32(S+X)=0xffffffXX`（线性映射 `XX∈0xc0..0xff`）⇒ bit38..63 恒置位（`CAP_PERF_EVENT=38` 等），bit32..37 随 S | 属 S12 的本性（`value` 必须是指针）；验收只认低 12 位的确定位；窗口到重启为止；B 只跑受控探针 |
| A3-R4 | B 的 `cap_effective` 在窗口内可被任意 `capable()` 检查看到（若 B 被外部信号/interrupt 触发的内核路径使用其 cred） | B 单线程、park 循环只做原子读+usleep；`state=2` 前不跑探针；A1/A2 已用同一 cred 写路径 |
| A3-R5 | `CRED_ORACLE` 的附带写落 `task+0x7B8`（`comm[0..7]`） | A1/A2 真机已验证（Route A 同一 `task+GL_OFF_CRED=0x7B0` 写）；只影响进程名 |
| A3-R6 | `cred+56` 写入后 `cred` 被 `get_task_cred` 等 RCU 路径读取（引用计数正常：真实 slab cred，`usage` 未被改） | 无伪造对象生命周期；`crash`/`exit` 路径由 P8/P9 禁止 |
| A3-R7 | 窗口内若有人读 `/sys/fs/selinux/policy`：`ebitmap_write` 越界写 2 组 = 24 B（比 A2 的 36 B 更小） | P1 禁令；`protectable` 非 0 不 kfree |
| A3-R8 | 策略 reload 可达（`protectable` 非 0 ⇒ 不崩但静默失效） | P2 禁令 |
| A3-R9 | 无 spare pair ⇒ 13 笔写无法逐笔 readback（除已有 oracle/probe/行为级） | §7.3 begin 行 + 计数归因 + §7.4 行为级验收（L10：`gl_write` 返回 0 只代表 walk 触发） |
| A3-R10 | 写顺序相对 A2 前移（窗口与 `CRED_EFF` 在 `state=2` 之前） | Phase 2 QEMU 门 + Phase 3 双审 + Phase 4 单次真机；任何 panic 按 §7.3 新序号归因 |
| A3-R11 | P1 路径的 AVC 缓存 freshness：AVC key 是 `(ssid, tsid, tclass)`（按 type）；中间目录类型 `system_data_file` 的 search 在策略中已允许（allowed 节点不受 permissive 标志影响）；目标文件类型在 before 阶段未被访问 ⇒ 节点缺失。若真机仍 EACCES，可能源于 `KDSKBENT/KDSKSENT` 造成的 capability 旧节点或其它同名 type 的旧节点 | §7.2 禁止 before 阶段访问该路径；若仍失败按 §7.4 第 11 行与 logcat 归因（不重跑） |
| A3-R12 | `maps[0]` 污染若 W1B 失败会放行 `servicemanager`/`sgdisk`/`shared_relro` | G0.17 负对照读回 + §7.4 第 11 行集合等式；W1B rc 见 §7.3 walk 10 |
| A3-R13 | `CONFIG_HKIP_SELINUX_PROT=y` 把 `permissive_map` 节点放 RO prmem 池，我们把节点放 S 页 | A2 真机已证可行；`ebitmap_destroy` 因 `protectable≠0` 不 kfree |
| A3-R14 | `hkip_init_task` 对子进程 HVC 置位失败会 `BUG()` | A1/A2 真机已证该路径成功（uid0 子进程存活） |
| A3-R15 | 收尾重启必然 panic（`task->pid==0`） | 与 A2 相同，已预先写明；设备经 RDR 自动恢复 |
| A3-R16 | 子进程 exec 后不保留改后的 DAC caps（不写 `cap_bset`；A2 实测 `CapEff=0`） | 明确不承诺；server 只算附带产物；P1/P2 在 B 内完成 |
| A3-R17 | 设备构建产物 sha 不可跨目录复现（`-g` DWARF `comp_dir`） | L12：只做「同目录非调试节逐字节一致」判据 |
| A3-R18 | `PERM_W1` 的附带写污染 `nodeB.maps[0]` 的中间态 | W1→W1B 之间 `highbit=0` ⇒ `ebitmap_get_bit` 全部早退 0（不可见）；G0.4 建模验证；W1B 后读回验证 |

---

## 10. 明确不做 / 不可行（留档，避免重复投入）

1. **39 位满 caps（`0x0000007fffffffff`）**：S12 的 `value` 必为内核指针（C1/C2），`cap[0]` 只能控制低 12 位 ⇒ 不可达（§14.2）。
2. **`init_cred` 作为 cred（D4）**：`usage=4`、`commit_creds` 两次 `put_cred`、`prepare_kernel_cred` 固化垃圾、推翻 A1/A2 路线 ⇒ 否决。
3. **S 页 fake cred（D2）**：三绝对指针需要 slide；模板早于 slide 且无第二来源；`gl_write` 写指针必毁 `P+8` ⇒ 否决。
4. **伪造 tsec 写 `sid=1162`（D1）**：type ≠ SID ⇒ 否决。
5. **4 字节写后端 `gl_bytezero`（D5）**：设备构建 fail-closed（`src/glstage.c:151,157-158`）。
6. **扩到 14 对 / 模板 `0xC00`（D6）**：无收益，且 pair 区会撞 `nodeB@0x800` / 需搬布局。
7. **写 `cap_bset` / 让 server 继承 caps**：见 §2.3；若未来要 server caps，需另立项（且需同时写 `cap_permitted` 才能穿过 exec 的降权路径）。
8. **读 `/sys/fs/selinux/avc/cache_threshold` 或写它清缓存**：S12 不需要（§0.7 证明 capability 节点不存在）；写它违反 P6。
9. **`setcon` 到其它域（A4）**：S12 保持 shell 域且窗口内 shell 已 permissive；`setprocattr("current")` 会走 `commit_creds`（P9 禁止），无收益。
10. **`setenforce 0` / 换策略 / 加载模块 / 改内核文本 / kexec / 持久化**：配置与签名硬约束（`REPORT-TEMP-ROOT-EQUIVALENCE.md` §6）。

---

## 11. 与既有文档的差异（成功执行后需同步）

- `notes/CURRENT-STATE.md` / `notes/EVIDENCE.md`：新增 A3 条目（S12：原地改真实 cred `cap_effective`；shell 域保持；
  窗口严格 `S..S+63`；`CapEff` 低 12 位 `0x9C7`）。
- `work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md` §4：原 A3 方案（fake cred / 14 对 / `0xC00`）被本文件推翻，
  应加指向本文件的更正注记。
- `work/diag/shizuku/PLAN-ROUTE-A-FULLCAPS.md` §2「满 caps 在 shell 域不能行使」：A3 用部分 caps 验证了
  「permissive 下 capability 类放行 + `cap_effective` 可行使」，该结论需注明适用范围。
- `notes/OPEN-PROBLEMS.md:790-794`：A2 天花板（DAC 仍生效、`CAP_*` 需 A3）在 A3 后更新为「部分 caps 可行使；
  无内核模块/持久化」。
- `work/diag/shizuku/FIX-DESIGN-A3-BB.md`：其 `A3 状态 = BLOCKED` 已在本轮加 superseding 注记（只对 D2/D4 成立）。
- `notes/LESSONS.md`：新增 L17「`gl_write` 的 `value` 会被按 `+(value&~3)` 解引用（附带写/读）」、
  L18「S 页 `value` 技巧：用自有页指针满足 (C1)(C2)，无需 slide」、L19「SID ≠ type；commoncap `-EPERM` 会短路 SELinux capability 钩子」。
- `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §2 的 `maps[0]` 污染描述保持有效（A2 确实如此）；A3 用 W1B 清掉。

---

## 12. 产物与复现命令

| 产物 | 路径（计划） |
|---|---|
| 本计划 | `work/diag/shizuku/PLAN-A3-FAKECRED.md` |
| 实施后的代码 | `work/diag/shizuku/{include/glstage.h,src/glstage.c,tools/ghostlock.c}`（`GL_CHAIN_ROUTE_A_S12` 段） |
| 派生脚本 | `work/diag/shizuku/{rebuild-device-a3.sh,rebuild-qemu-a3.sh,build-initramfs-a3.sh,run-routeA-a3-qemu.sh,check-routeA-a3-log.py,build-a3-helpers.sh}` |
| 第 11 行实现 | `work/diag/shizuku/tools/a3_access_helper.c` → `build/a3-access-helper` |
| 第 6 行阴性对照 | `work/diag/shizuku/tools/a3_errno.c` → `build/a3-errno` |
| G0.1 输入 | `work/diag/shizuku/g0.1/{extract.c|extract.py, inputs.txt, pinned-values.txt, README}` |
| G0.1/G0.14 产物 | `work/diag/shizuku/g0.1/{domain-type-list.txt, a3-readback-sublist.txt, expected-permissive.txt}` |
| 真机手册 | `handoff/RUNBOOK-SHIZUKU-ROUTE-A-A3.md`（派生） |
| QEMU 门日志 | `work/diag/shizuku/logs/routeA-a3-qemu-r1.log` |

G0.2 的镜像解码脚本（本轮已跑通一次）：

```bash
python3 - <<'PY'
import struct
IMG='work/ota/Image-hma'; BASE=0xffffff8008080000
def rd(a,n):
    with open(IMG,'rb') as f: f.seek(a-BASE); return f.read(n)
b=rd(0xffffff800b3d4060,168)          # init_cred（设备链接地址）
u32=lambda o: struct.unpack_from('<I',b,o)[0]
u64=lambda o: struct.unpack_from('<Q',b,o)[0]
assert u32(0)==4 and all(u32(o)==0 for o in range(4,36,4)) and u32(36)==0
assert u64(40)==0 and u64(48)==0x7fffffffff and u64(56)==0x7fffffffff
assert u64(64)==0x7fffffffff and u64(72)==0
print("G0.2 PASS: init_cred integer layout + CAP_FULL_SET confirmed on device image")
PY
```

G0.1 的提取（**窗口外**；不读 `/sys/fs/selinux/policy`）：拉 4 份 shell 可读普通 CIL → host 用
`/usr/lib/x86_64-linux-gnu/libsepol.so.2` 按 `P, M(29.0.cil), V(plat_pub_versioned.cil), Vd(vendor_sepolicy.cil)`、
`multiple_decls=1, mls=1, attrs_expand_generated=1` 编译 v31 → 解析 `p_types`/`permissive_map` 头（`highbit`）→
导出 `domain` 成员与 `[1098,1482)` 子清单。**提取程序必须入库**（`g0.1/extract.{c,py}`），不能只留注释步骤。

G0.4 窗口模型（实现时落 `work/tmp/a3-window-model.py`，或并入 G0.1 的校验）：

```
node=(next=0, maps=[M0, ~0, 0,0,0,0], startbit=1098)
get_bit(e,bit): if e.highbit < bit: return 0
                n=e.node
                while n and n.startbit<=bit:
                    if n.startbit+384 > bit: return (n.maps[(bit-n.startbit)//64] >> ((bit-n.startbit)%64)) & 1
                    n=n.next
                return 0
# 三态：W1 后 M0=pdb+0x1c8（按位型）、W1B 后 M0=0、W2 后 highbit=low32(S+0x880)
assert 最终态: get_bit(S+i)==1 for i in 0..63; 786→0; 773→0; [1098,1161]→0; [1226,4095]→0
assert ebitmap_write 分组 == 2 (1152,1216), 总字节 36 == 12 + 2*12
```

---

## 13. 独立审查记录（计划级；按 F6/L14 纪律）

> **本节只记录「计划文本」的离线评审**，不是 Phase 3 门禁。Phase 1/2 完成后，Phase 3 必须针对
> **实际代码 diff + 构建产物 sha256 + QEMU `RESULT: PASS` 日志**重新取得两名独立审查 ACCEPT，
> 才具备申请真机单次运行授权的条件（L14）。
> 评审对象必须 pin 哈希（本文件末尾给出）。历史轮次（D2 时期，`PLAN-A3-REVIEW.md`、`REVIEW-A3-PLAN-*`、
> `REVIEW-A3-FINAL-*`）的结论保留为演进依据；当前版本是 **S12 v4**（本轮重写，修掉了旧版 S12 的三处
> 实质缺陷：①`CRED_ORACLE` 误用 `task+0x7A8` 会附带毁掉 `task->cred`；②漏掉 `HKIP_ORACLE` 导致 pair 预算与
> 安全核验不守恒；③`PERM_W1` 的 `maps[0]` 污染未清却声称 2 组/+24B）。

| 轮次 | 审查员 | 结论 | 主要意见 | 本文件对应修订 |
|---|---|---|---|---|
| R1–J | 计划级 A/B 多轮（D2 期） | REJECT →（D2 核心机制成立） | 逐步抓出 F1–F6、M1–M6、A-B1..B4、B-B3..B5、I/J 单点；后由 `PLAN-A3-REVIEW.md` 推翻此前 ACCEPT（F1–F6） | 历史留存；D2 已作废（§14） |
| K/L | 计划级 A/B（对 `85ee6e09…`） | REJECT | **B1**：D2 fake cred 的三个绝对指针需要 slide，但模板在 slide 之前构建、无第二来源；`gl_write` 携带写毁 `P+8` | 催生 S12（§2.2、§14.1–14.3） |
| M/N | 终审 A/B（对 `33df9c98…`，S12 初版） | REJECT | B1 pair 索引 12 越界；B2 `EXPECT_WALKS` 未改；B3 第 11 行期望集合残留 `{kernel}`；B4 X 下界；N2/B2 删刷新循环的理由错；N3/B3/N4/B4 位名与随机位；N5 就绪性 | 逐条修入（见旧版台账 O/P/Q 行） |
| O/P/Q | lead 自查（S12 中间版） | 返修记录 | 修 pair 索引/EXPECT_WALKS/期望集合/G0.4/G0.9/宏名等；仍留下 §7.3/§7.4/§5.5/G0.1 的 D2 残留与编辑断裂 | 本 v4 重写彻底清除（不再保留 D2 现行判据） |
| A3/B3 | 计划级 A/B（对 1323 行旧版） | REJECT | §7.4 行 3 仍要 `p1_state=ok`/T2/cache_stats；§5.4 item 6 同；G0.9 残留 fake cred 文本；§7.3/§7.4 行 1/终态表/§5.5/§8/§9 与 D2 冲突；G0.1 仍把产物当 Phase 0 门槛 | **本 v4 全量重写 S12 现行段**；D2 只留 §14 附录；G0.1 输入/产物分离；§7.3 13 行表；§7.4 11 行表重写；§5.5 重写 |
| **S12 v4 自检（本轮）** | lead | 已修 | 新发现的实质缺陷：①CRED_ORACLE 值 `task+0x7A8` → 附带写落 `task+0x7B0=task->cred` ⇒ **必须用 `task+0x7B0`（comm）**；②13 对预算中必须保留 `HKIP_ORACLE`（pair 6），原 S12 把它顶掉是错的；③`PERM_W1` 必污染 `maps[0]`，必须加 `PERM_W1B`（pair 12）清 0，否则窗口多 3 个 domain 且 `ebitmap_write` 是 3 组/+36B；④X 附带地址是 `(X&~3)+8/+16`（0x9CC/0x9D4）不是 `X+8/+16`；⑤`cap_bset` 删除理由与子进程 exec 的降权路径 | 全部写入 §2.3/§2.4/§4.2/§4.3/§5/§6 |
| **v4 第 1 轮独立双审** | 审查员 A（机制，`ReviewerS12Mech`）/ B（安全就绪，`ReviewerS12Safe`）；pin `71a2ff32…`（906 行 / 90808 B） | **双 REJECT** | 阻断：①QEMU checker 要求 `ctx=u:r:shell:s0`（`ss_initialized=0` ⇒ `attr/current=kernel`，假 FAIL）；②Phase 1 门 2 与“无条件改 header 布局”矛盾；③`GL_PERM_SHELL_TYPE` 未定义会令 PERMISSIVE 构建失败；④S12 写块与旧 A2 块共用 pair 7/8 的宏条件歧义；⑤`security_capable` 短路论证过强（`selinux_file_ioctl` 直接调 `cred_has_capability`） | 逐条修入 §0.7/§1.3/§5.1/§5.2/§5.3/§5.5/§6 |
| **v4 第 2 轮复审** | 同上（pin `42f6aba3…`，958 行 / 97707 B） | **双 ACCEPT** | 阻断全闭合；余非阻断 nit：`GL_A3_CAP_X_MIN` 须 `#ifndef`、断言“9 个表达式（7 组）”计数、`CAP_MAC_ADMIN=33` 归行、`CRED_EFF` 段显式 `#ifdef`、Uid/Gid 制表符 vs 空格、G0.9/G0.14 措辞 | 逐条修入（§3/§4.1/§5.1/§5.2/§5.3/§5.4/§5.5/G0.9/G0.14） |
| **v4 pin 确认轮** | 同上（pin `cfc7e49d…`，969 行 / 98489 B） | **双 ACCEPT** | 维持 ACCEPT；指出 §3 `cap[1]` 高 32 位 bit38 的归属需按 39-bit VA 线性映射更正（`PAGE_OFFSET=0xffffffc000000000` ⇒ `XX∈0xc0..0xff` ⇒ bit38..63 恒置位、bit32..37 随 S） | 已更正 §0/§3/§9-R3（事实更正，不涉机制） |

**最终判定（v4）**：**ACCEPT（计划级，两名独立审查员均通过）**。

- **评审 pin**：`cfc7e49dfda75502aa8c5d858a68ca71bd9a6d355e8d9e79072f27c49c7ebd47`（969 行 / 98489 B；
  审查员 A 机制、审查员 B 安全与就绪性，均 ACCEPT）。
- 该 pin 之后的改动**只有**：①§0/§3/§9-R3 按审查意见把 `cap[1]` 高 32 位的线性映射位域改成
  `XX∈0xc0..0xff ⇒ bit38..63 恒置位、bit32..37 随 S`（事实表述更正）；②本节评审记录更新。
  均为非机制性文字，**未改** 13 笔写序列、pair 编号、模板布局、任何验收判据。
- 因此本文件当前全文 sha256 与上述评审 pin 不同是预期的（评审后写入元数据/事实更正必然改变哈希）；
  需要复核时以 `git diff` 核对上述两处即可。
- **本结论的边界**（再次强调）：这只是对**计划文本**的独立审查通过。Phase 1 实现 + Phase 2 QEMU 之后，
  必须按 §6 Phase 3 对**实际 diff + 4 个产物 sha256 + QEMU `RESULT: PASS` 日志**重新取得两名独立审查 ACCEPT，
  才可申请 Phase 4 真机单次运行。

---

## 14. 附录：S12 推导与历史（D2/D4 否决档）

### 14.1 `gl_write` 的 `value` 会被按 `(value & ~3) + 8/+16` 解引用

见 §1.4 的逐行推导。两条硬约束 (C1)/(C2)。推论：**不能**把任意内核指针 `P` 写进 `target`（除非接受 `P+8`
被写成 `target`）；`root_user+8`、`init_user_ns+8`、`init_groups+8` 都不可接受 ⇒ D2 的 fake cred 三指针方案
无解；「把全局指针写进 cred」也不可行。

### 14.2 39 位满 caps 不可达（留档）

`cap_effective` 的唯一可写形态是「满足 (C1)(C2) 的 8 字节 `value`」：
- `value` 必须内核已映射且 `(value&~3)+8/+16` 安全 ⇒ 只能是自有页指针 `S+X` 或 `+8` 已知无害的全局地址
  （后者破坏全局对象，§14.1）；
- `S+X` 形态下 `cap[0]=low32(S)+X` 只有低 12 位可控；`cap[1]=high32(S+X)≠0`。
⇒ `CapEff == 0x0000007fffffffff` 不可构造。A3 的正式定位：**可行使的部分 capabilities（含 DAC 绕过、uid 0、shell 域）**。

### 14.3 为什么 D2 / D4 被否决

- **D2（S 页 fake cred）**：①`user`/`user_ns`/`group_info` 必须是绝对内核指针（slide 未知且模板在 slide 前
  一次成型；`/proc/kallsyms` 对 shell denied、`dmesg_restrict=1`）；②即便有指针通道，`gl_write` 附带写会毁
  `P+8`；③`user_namespace` 不能伪造（`__cap_capable` 的 `ns->parent == NULL` 解引用）。
- **D4（`task->cred = &init_cred + slide`）**：`init_cred.usage=4` 而 `commit_creds` 末尾两次 `put_cred(old)`
  （`kernel/cred.c:700-701`）⇒ 余量仅 2；`prepare_kernel_cred` 的 `*new=*old`（`:907`）会把窗口内 `gid/suid`
  垃圾永久固化；写全局共享对象；且要放弃 A1/A2 已验证的 Route A 路线。
- **S12** 同时避开：不需要任何绝对指针（`value=S+X` 只依赖已知的 `S`）；只写 B 自己的真实 cred（slab 对象，
  不碰全局/不伪造生命周期）；保持 shell 域（不换 SID ⇒ 无需 `kernel` 域窗口）。

### 14.4 历史台账摘要

- `PLAN-A3-REVIEW.md`（C 轮）：确认 D2 写链机制成立，但 F1–F6 阻断 → 推翻更早的 ACCEPT。
- `FIX-DESIGN-A3-B1.md`：发现 D2 的 slide 依赖（复审 A 的 B1），§12 提出「页内 value」技巧；其 §12.3 的 pair
  账已被后续修正（见本文件 §2.3/§4.2）。
- `FIX-DESIGN-A3-BB.md`：D2/D4 均否决后写 `A3 = BLOCKED`；该结论**只对 D2/D4**；本轮已在该文件加 superseding
  注记，指向本文件的 S12。
- 旧 S12 版本（v1–v3）的 `REVIEW-A3-FINAL-{A,A2,A3,B,B2,B3}.md` 记录了编辑断裂与 12 对预算问题；v4 重写清除。

> **本文件是 A3 的唯一现行计划**。存在歧义时以本文件为准；`FIX-DESIGN-A3-*` 与 `REVIEW-A3-*` 均为历史输入。
> 计划级独立审查：两名审查员对 pin `cfc7e49d…` 均 ACCEPT（见 §13）。
