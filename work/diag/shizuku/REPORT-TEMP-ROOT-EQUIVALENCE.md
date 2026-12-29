# 临时 root 能否等价刷 boot root：结论、最高权限与实现方案

> 日期：2026-12-28。设备：HMA-AL00 / HarmonyOS 4.0.0 / Linux 4.14.116 / aarch64 / SELinux Enforcing。
> 方法：设备 `Image-hma` 反汇编、设备 precompiled sepolicy v30 解析、QEMU 同源内核 + 已真机成功的 Route A 日志；adb 当前无设备，**本文件所有"候选"均未在真机执行**。
> 关联：`REPORT-ROUTE-A.md`（已真机成功）、`PLAN-ROUTE-A-FULLCAPS.md`、`handoff/RUNBOOK-SHIZUKU-ROUTE-A.md`、`notes/REFERENCE-TABLE.md`。

---

## 0. 结论

### 0.1「刷 boot 后获得的 root」（Magisk/kernel-level root）包含什么

| 能力 | 本设备能否用内存临时 root 拿到 |
|---|---|
| A. 用户态 uid 0 + 绕过 DAC + 绕过 SELinux 做任意文件/进程/挂载操作 | **可以，但须分两步**：Route A 的 uid 0（已真机成功）不能越过 shell 域的 SELinux；加上 §3 的 **permissive_map 伪造（2 笔 gl_write）** 后，SELinux 判定层全部放行。只是 `selinux_enforcing` 是编译期常量 1，`/sys/fs/selinux/enforce` 仍显示 Enforcing（"伪装 permissive"） |
| B. 持有全 capabilities（含 CAP_SYS_ADMIN/CAP_SYS_PTRACE/CAP_DAC_OVERRIDE） | **部分**：`PLAN-ROUTE-A-FULLCAPS.md` 论证「满 bit 位图可写，但 shell 域 capability allow 为 0、不能行使」——**该结论在加上 §3 的 permissive 后失效**：permissive 下 `avc_has_perm` 放行 capability 类，`cap_capable` 只看 `cap_effective`；但写 `cap_effective`/`cap_bset` 全 1 需要非指针值写入（`gl_write` 的 value 必须是映射内核指针；`gl_write_zero8` 只能写 0），所以满 caps 仍需 4 字节写后端（`gl_bytezero`，设备上 S2 pipe bufs 地址定位从未验证）或**伪造 cred 放在 S 页并用 2 笔 `gl_write` 替换 `task->cred`/`real_cred` 指针**（§4） |
| C. 改 SELinux 策略、`setenforce 0`、load_policy | **不能**：`CONFIG_SECURITY_SELINUX_DEVELOP/DISABLE` 未开 → `selinux_enforcing` 是 `#define` 常量；`ss_initialized __wr`、`selinux_pool` RO（HHEE/hkip_register_ro_mod）；设备 CIL 中**没有任何域**拥有 `security:load_policy/setenforce/setsecparam` allow（`init` 也没有），`kshield_chk_sel_write_load()` 还要求 `is_global_init(current)` |
| D. 加载内核模块（Magisk 式） | **不能**：设备 `CONFIG_MODULE_SIG_FORCE=y`（QEMU 无 MODULE_SIG，QEMU 可加载不等于设备可）、未签名模块 `module_sig_check` 返回 `-ENOKEY`；`sig_enforce` 是 `IS_ENABLED(CONFIG_MODULE_SIG_FORCE)` 的常量且无 sysctl；改内核文本被 `CONFIG_HKIP_XOM_CODE=y` 禁止 |
| E. 改内核代码 / kexec / 物理内存设备 | **不能**：`CONFIG_KEXEC/DEVMEM/PROC_KCORE/KPROBES` 未开；`CONFIG_HKIP_XOM_CODE=y` / CFI_HARDEN / XOM 文本只读 |
| F. USER_NS / 命名空间 | **不能**：`CONFIG_USER_NS/NAMESPACES` 未开 |
| G. 持久化 | **不能**（临时 root 的固有属性）：重启即失；不走刷 boot 也无持久化 |
| H. 替代 `init` 成为 PID 1 / 改 init context | **不能**：`is_global_init` 检查、`kshield`、`selinux` setcurrent 需 `process:dyntransition`（permissive 下 allow 可以，但 `security_bounded_transition` 对多线程进程检查 type bounds，shell→init 会被拒；单线程 B 可用 permissive 切域，见 §3） |

**一句话**：不能获得"和刷 boot 后一样高"的临时 root（缺少内核级控制、模块加载、持久化、策略改写）；**但可以接近到**：uid 0 + 全 capabilities（需假 cred）+ SELinux 域判定全部放行（伪装 permissive via `policydb.permissive_map`），从而获得除内核模块/内核改写/持久化之外的用户态全权，并能在 proc/sysfs/文件/socket/挂载上行使权限。**这是通过本次探究在设备反汇编中确认的新路径（§3），此前报告的"permissive 不可行"只针对 `selinux_enforcing` 变量（确实不可行），遗漏了编译期常量下的 permissive_map 路径**。

### 0.2 最高可得权限分级（从低到高）

| 级 | 权限 | 状态 / 实现位置 |
|---|---|---|
| A1 | `uid=0`、`u:r:shell:s0`、CapBnd 0xc0、exec 后 CapPrm/CapEff=0xc0 | **已真机成功**（`dev-routea-full-1.log`）；sink-lock 修复版已于 2026-12-29 真机复验（`notes/EVIDENCE.md` §九·三十九；freezer 触发路径未重放） |
| A2 | A1 + **伪装 permissive SELinux**（shell 域所有 AVC 判定放行，`getenforce` 仍 Enforcing） | **已于 2026-12-29 真机成功**（`notes/EVIDENCE.md` §九·三十九）：2 笔 `gl_write` 用空闲 pair 7/8，源 type 宽窗口 1137..1225；QEMU 无 policy 无法验证判定，真机是唯一验证场 |
| A3 | A2 + 满 caps（/proc/status 显示 `0x7fffffffff`）并可行使（permissive 下 `security_capable` 放行 capability 类，commoncap 看 `cap_effective`） | **新方案 §4**：S 页伪造 168B cred（含全 caps、uid/gid 0、security 指伪造 tsec 或原 shell tsec）→ 2 笔 `gl_write` 把 `task->cred`/`real_cred` 指向它；需 2 个额外 pair（GL_PAIR_COUNT 11→13 或复用/去掉非必需写） |
| A4 | A3 + `setcon` 到 `init`/`kernel` 域（permissive 下 `setprocattr("current")` 的 `dyntransition` allow；单线程进程可过 `security_bounded_transition`） | 推理可行（§3.4），但域权限并不比 permissive shell 更多；**不需要**，除非要骗过按 context 字符串判定的用户态检查 |

---

## 1. 设备反汇编确认的关键事实（本次新增，附地址）

### 1.1 `avc_denied`（设备 `0xffffff8008809a44`）

```
ffffff8008809a44: tbnz w6,#0, .+0x14          ; flags & AVC_STRICT -> -EACCES
ffffff8008809a48: ldrb w11,[x7,#16]            ; x7=avd, avd->flags (offset 16)
ffffff8008809a4c: tbnz w11,#0, .+0x14          ; flags & AVD_FLAGS_PERMISSIVE(1) -> grant path
ffffff8008809a50: mov w0,#-13; ret             ; selinux_enforcing (常量 1) 且非 permissive -> -EACCES
...
ffffff8008809a80: ... bl avc_update_node(GRANT) ; permissive: 把请求权限加入 AVC 节点
ffffff8008809aa8: mov w0,#0; ret               ; 返回 0
```

结论：`selinux_enforcing` 被编译成常量（`CONFIG_SECURITY_SELINUX_DEVELOP=n`，符号表无 `selinux_enforcing`），**SELinux 是否放行只取决于 `avd->flags & 1`**；而 `avd->flags` 由 `security_compute_av` 按 `policydb.permissive_map` 置位。

### 1.2 `security_compute_av`（设备本体 `0xffffff8008820c48`，kallsyms thunk 在 `0xffffff800a2e4a7c`）

```
... scontext = sidtab_search(&sidtab, ssid) ...
ffffff8008820d28: adrp x12, policydb_page
ffffff8008820d2c: ldr  w8,[x10,#16]           ; scontext->type
ffffff8008820d30: ldr  w12,[x12,#1736]        ; policydb.permissive_map.highbit (policydb+0x1d0)
ffffff8008820d3c: adrp x12, policydb_page
ffffff8008820d40: ldr  x12,[x12,#1728]        ; policydb.permissive_map.node (policydb+0x1c8)
ffffff8008820d48: ldr  w13,[x12,#56]          ; node->startbit
ffffff8008820d54: add  x14,x13,#0x180         ; startbit + 384 (EBITMAP_SIZE)
ffffff8008820d94: lsr  w13,w8,#6              ; (type-startbit)/64
ffffff8008820d9c: ldr  x12,[x12+x13*8+8]     ; node->maps[index]
ffffff8008820da8: tst  x12, 1<<(type-startbit)  ; 命中?
ffffff8008820db0: ldr  w8,[x19,#16]
ffffff8008820db4: orr  w8,w8,#1
ffffff8008820db8: str  w8,[x19,#16]           ; avd->flags |= AVD_FLAGS_PERMISSIVE
```

同一逻辑在 `security_compute_av_user`（thunk `0xffffff8008821a00`，`0xffffff8008821aec-1b58`）中同样存在（供 selinuxfs `access`、libselinux `selinux_check_access` 使用）。

结论：**只需让 `policydb.permissive_map` 的 `node` 指向 S 页上的伪造 `ebitmap_node`、`highbit` 改为大值，就能让指定 type 的所有 AVC 判定返回允许**。`policydb.permissive_map` 头部在 `policydb` 的 `.bss`（设备链接地址 `0xffffff800b9be4f8`，`permissive_map` @ +0x1c8，`highbit` @ +0x1d0，`node` @ +0x1c8；`pahole -C policydb` 已证 496B 布局），**不在** `selinux_pool` RO 池内（`selinux_pool` 里是 policy 的 avtab/symtab/ebitmap 节点本体，`permissive_map` 当前为空所以 node=NULL、highbit=0）。`gl_write` 的目标 `policydb+0x1c8/+0x1d0` 是可写的普通 .bss。

---

## 2. 可直接提取的设备常量 / 当前机型数值

| 符号 | 链接地址（设备，来自 `work/ota/Image-hma.kallsyms`） | QEMU (`System.map`) |
|---|---|---|
| `policydb` | `0xffffff800b9be4f8` | `0xffffff800a94d5c8` |
| `policydb.permissive_map.node` | `policydb + 0x1c8` = `0xffffff800b9be6c0` | `0xffffff800a94d790` |
| `policydb.permissive_map.highbit` | `policydb + 0x1d0` = `0xffffff800b9be6c8` | `0xffffff800a94d798` |
| `avc_cache_threshold` | `0xffffff800b434800`（`.data`，u32，可写） | `0xffffff800a44b218` |
| `ss_initialized` | `0xffffff800b3a0328`（`__wr` 硬件只读，不动） | `0xffffff800a7db728` |
| `selinux_pool` | `0xffffff800b3a0138`（RO 池，不动） | `0xffffff800a7dbaf0` |
| `init_cred` | `0xffffff800b3d4060` | `0xffffff800a4030c0` |
| `root_user` / `init_user_ns` / `init_groups` | `0xffffff800b3d26c8` / `0xffffff800b3d2510` / `0xffffff800b3d4108` | — |

策略 type 值（设备 precompiled sepolicy 解析）：`shell = 1162`（0x48a），`init = 773`（0x305），`kernel = 786`（0x312），`su = 1169`，`untrusted_app = 1191`，`system_file = 484`，`apk_data_file = 532`，`zygote = 1227`。
`struct ebitmap_node { next@0; maps[6]@8..55; startbit@56 }` 64 字节，`EBITMAP_SIZE = 384`；`struct ebitmap { node@0; highbit@8; protectable@12 }` 16 字节（`pahole` 验证）。

---

## 3. 方案 A2：伪装 permissive（2 笔 gl_write，pair 7/8 空闲）

### 3.1 原理

1. 在 S 页（已捕获的 order-3 块第 0 页，内容 = 我们发送的 3776B `r6_cap_payload` 的副本）预置一个伪造 `struct ebitmap_node`，例如放在 `S + 0x800`（模板 `r6_compact_tpl_init` 可写区域 0x800..0x840，在 0xA00 模板内）：
   - `next = 0`（模板默认 0）
   - `startbit = 1142`（=`shell type 1162 - 20`；k=20 是因为 `&policydb.permissive_map.node` 的 bit20 恒为 1，而 KASLR slide 是 2 MB 对齐、不影响低 21 位）
   - `maps[0]` 会在写 `node` 指针时由 rb_erase 附带写自动填入 `&policydb.permissive_map.node`（值 `P = policydb+0x1c8`，bit20=1 → 当 `startbit=1142` 时命中 bit `1142+20=1162 = shell`）
2. 两笔 `gl_write`（都用现成空闲 pair 7、8）：
   - **W1**: `gl_write(pair7, S, target=&policydb.permissive_map.node, value=S+0x800)`
     - 主写：`permissive_map.node = S+0x800`
     - 附带写（`__rb_change_child`，`parent=value&~3=S+0x800`，`parent->rb_left` 读 `S+0x810` = `node.maps[1]` = 0 ≠ old）→ 写 `parent->rb_right`（`S+0x808` = `node.maps[0]`）= `tmp` = target 指针 =`P` → `maps[0] = P`（bit20=1 ✔）
   - **W2**: `gl_write(pair8, S, target=&policydb.permissive_map.highbit, value=S+0x400)`
     - 主写：`highbit`(u32) = `(S+0x400)&0xffffffff` = 实际物理页号（≥ 0x80000，远 > 1162）；`protectable`(byte4) = `(S+0x400)>>32 & 0xff`，对 `0xffffffc0…` 为 0xc0（非 0，见风险）
     - 附带写：`parent=S+0x400` → 写 `S+0x408`（模板中 pair 5 的 waiter rb_right，已消费）为 target 指针，无害
3. 此后 `security_compute_av()`/`security_compute_av_user()` 对 `ssid = shell`（type 1162）设置 `avd.flags |= AVD_FLAGS_PERMISSIVE`；`avc_denied()` 放行并 `avc_update_node(GRANT)`。

### 3.2 已核实的写原语语义（为何附带写正好帮我们填 maps[0]）

`gl_write(fake_lock, fake_task, target, value)` 的 `rb_erase` 分支（`glstage.c` 注释 + `rbtree_augmented.h:192-198`）：
- `waiter.rb_left = target`, `waiter.rb_right = 0`, `waiter.pc = value`
- 走 `else if (!child)`：`tmp = rb_left = target`；`tmp->__rb_parent_color = pc = value` → **`*(u64*)target = value`**
- `parent = value & ~3`；`__rb_change_child(node=waiter, new=target, parent, root)`：读 `parent->rb_left`（`parent+16`）；不等 `old` 则写 `parent->rb_right`（`parent+8`） = `target`
- 因此 W1 的附带写落点 `S+0x800+8 = S+0x808 = node.maps[0]`，值恰为 `&policydb.permissive_map.node`（bit20=1）——**生成 maps[0] 无需第 3 笔写**。
- W1 读 `S+0x810`（node.maps[1]，模板 0）不等于 `old`（waiter 指针），不会走 rb_left 分支。

### 3.3 与 AVC 缓存的关系（必须处理，否则旧拒绝仍生效）

`avc_denied()` 对缓存命中的节点直接看**缓存的** `avd->flags`（旧节点 flags=0），不会重新查 permissive_map；只有 cache miss（`avc_compute_av→security_compute_av`）才读 permissive_map。因此：

- 新请求的 (ssid,tsid,tclass) 首次判定会放行并 `avc_update_node(GRANT)` 写回（同一 miss 流程）；此后同级请求命中该节点也放行。
- **已经缓存的旧拒绝节点**（例如 Route A 期间 `shell → system_file : execute_no_trans` 等）仍会拒绝。清缓存的途径：
  1. `avc_cache_threshold`（`0xffffff800b434800`，`.data` 可写 u32）用 `gl_write_zero8` 置 0：此后每次 `avc_alloc_node()` 都触发 `avc_reclaim_node()` 回收 16 个节点（`avc.c:578`）；在循环执行会触发 miss 的操作（`stat`/`access` 许多不同 label 的文件）后，旧节点被冲刷。**代价 1 个 pair**（zero8 需 4 字节对齐 ✔）。
  2. 若不做 threshold 归零，则可**只依赖新出现的 (ssid,tsid,tclass)**：A2 之后要做的"新操作"（exec 自编程序、`mount`、`open /proc/1/mem`、访问 app 数据）对应的 tclass/tsid 多数此前未被 shell 请求过；但 `shell→system_file execute` 等在 Route A 已发生并被缓存，需注意。
- `avc_ss_reset`/`avc_flush` 无用户入口（`/sys/fs/selinux/enforce` 写需 `SECURITY__SETENFORCE`，未授权；`load` 需 `LOAD_POLICY`），所以 threshold 归零是唯一可行的用户态触发方式。

### 3.4 放行后能做什么（逐项，permissive 语义）

- `execve` 任意 `shell` 域允许/拒绝的文件：`selinux_bprm_set_creds` 的所有检查都是 `avc_has_perm(..., flags=0)`（非 `AVC_STRICT`），permissive 全部放行；`security_transition_sid` 无 shell→别域的 type_transition（CIL：仅 `adbd shell_exec→shell`，无 shell 出发的 process transition 到别的域），故 exec 后**仍是 `u:r:shell:s0`**（`init`/`kernel` 域不能靠 exec 到达）。
- `setprocattr("current")`：`avc_has_perm(DYNTRANSITION)` 放行；`security_bounded_transition` 仅对多线程进程调用，单线程 B 可 `echo u:r:init:s0 > /proc/self/attr/current` 切到 init 域（`init` 域在 permissive 下也没必要，但可用于过用户态按 context 字符串的检查）；`kshield_chk_set_procattr` 仅当 `current->inspected` 为真才生效，而 `inspected` 只由 `ks_dev_ioctl` 对 uid 2000/10000+ 设置（`security/kshield/dev.c:39`），B 此时 uid 0 → 放行。
- `open` 任意文件、`ptrace`/`process_vm_readv` 任意进程、`mount`、`reboot`、`chown`、`setuid`、`settimeofday`、`syslog`、`socket`/`binder` 等：SELinux 层全部放行；**DAC 层**仍受 uid/cap 约束（uid=0 已绕过普通 DAC；`CAP_DAC_OVERRIDE`/`CAP_SYS_ADMIN`/`CAP_SYS_PTRACE` 等需 `cap_effective` 相应位，见 §4）。
- 设备上 `security_compute_av` 的 `AVC_STRICT` 调用点只有 `services.c` 中 `security_get_bools`/`security_get_user_sids`（`security_get_user_sids` 用 `AVC_STRICT` 过滤，非日常路径）——不影响 exec/open 主路径。

### 3.5 风险与注意点（必须写进 runbook 并在 QEMU 只验证写链）

1. **`protectable` 字节被写成 0xc0（非 0）**：`policydb_destroy()`→`ebitmap_destroy(&permissive_map)`→`try_free(true, node)`→`kfree(S+0x800)`；只有 `security_load_policy()`（重新加载策略）时才会触发。本路径不通 load_policy，正常不会触发；但如果系统之后以任何方式 reload policy（无权限，理论上不可能），会 kfree 非 slab 地址 → panic。**这是不可逆的内存毒化**（重启即清）。
2. **旧 AVC 缓存**：见 §3.3，需 threshold=0 或只做新 tclass 的操作。
3. **持久副作用**：`policydb.permissive_map` 被改成指向 S 页后，**所有** shell type 的判定都 permissive（不只是 B）；这是整机安全降级，但 `getenforce` 仍返回 Enforcing（`selinux_enforcing` 常量），`selinux_status` 不变。
4. **`S` 页必须存活**：S 页是已捕获的 skb 数据页（Route A 结束时仍在 socket 队列里且不 close/recv，B 永久 park）——与现有 Route A 的假设一致。
5. **QEMU 无法验证 SELinux 判定**（QEMU 无 policy 加载，`ss_initialized=0`，`security_compute_av` 走 `goto allow` 直接 `avd->allowed=0xffffffff`）。因此 A2 在 QEMU 上**只能验证 2 笔写不 panic、写后 `policydb.permissive_map.node`/`highbit` 值如预期（可用 boot_id oracle 或 ksnitch 回读）**；SELinux 效果只能在真机验证。
6. **证据级别**：`avc_denied`/`security_compute_av` 反汇编已逐指令确认（§1）；QEMU 与设备的 `policydb` 偏移一致（pahole）。未在真机跑过，属"离线/反汇编已证实、QEMU 待验"。

### 3.6 代码改动点（A2 变体，建议新增 `GL_CHAIN_ROUTE_A_PERMISSIVE` 宏，不动已成功构建）

- `work/diag/shizuku/src/glstage.c`：
  - `r6_compact_tpl_init()` 在 `tpl + 0x800`（或其它空闲区）预置伪造 `ebitmap_node`：`next=0`、`startbit=1142`（`put32(tpl+0x800+56, 1142)`）；`maps[0]` 留 0（由 W1 附带写填）。**注意** `tpl[0xA00]` 大小不变，0x800..0x840 现在未被任何 pair（pair 10 锁 0x660..0x680、pair 10 waiter 0x680..0x6E0，PRV 在 0x700）占用，需确认 `0x800` 不撞 `0x700` 区的 `gl_park_safe` scrub（scrub 用 `base+0x700`，不碰 0x800）。
  - `r6_compact_page_out()` 无改动（`out->base=S`）。
- `work/diag/shizuku/tools/ghostlock.c`：
  - 在 Route A 的 cred zero8 三笔之后（pair 7、8 空闲）加入：
    ```c
    uint64_t pdb = GL_LINK_POLICYDB + g_cap_slide; // 新增 GL_LINK_POLICYDB (设备 0xffffff800b9be4f8，QEMU 0xffffff800a94d5c8)
    r5 = gl_write(s1_pair(GL_PAIR_REDIRECT0), g_gl_page.task, pdb + 0x1c8, g_gl_page.base + 0x800, hwfd, 1);
    r6 = gl_write(s1_pair(GL_PAIR_REDIRECT1), g_gl_page.task, pdb + 0x1d0, g_gl_page.base + 0x400, hwfd, 1);
    ```
    （pair 宏目前 `GL_PAIR_REDIRECT0=7, GL_PAIR_REDIRECT1=8`，Route A 构建未消费；`g_gl_page.base = S`。）
  - 可选第 3 笔（pair 11，需 `GL_PAIR_COUNT 11→12` 并把 PRV/scrub 从 `0x700` 移到 `0x780`，因为 pair 11 lock 在 0x6E0、waiter 0x700 会与 PRV 冲突）：
    `gl_write_zero8(pair11, S, GL_LINK_AVC_CACHE_THRESHOLD + g_cap_slide)` 把 `avc_cache_threshold` 置 0；若不改 pair 数，则跳过 threshold，先做未缓存的 tclass 操作。
  - 新增 `-DGL_LINK_POLICYDB=...`（`rebuild-device.sh`/`rebuild-qemu.sh`）、`-DGL_LINK_AVC_CACHE_THRESHOLD=...`。
- 验收（QEMU 可验部分）：日志出现 `[route-a-perm] node=... highbit=... W1/W2 rc=0`；用 `boot_id` oracle（会消耗 pair）或 ksnitch 回读 `policydb+0x1c8` 应为 `S+0x800`、`policydb+0x1d0` 低 32 位 = `(S+0x400)&0xffffffff`；无 panic；Route A 其余不变。
- 真机验收（需授权）：执行 A1（Route A）成功后，在 B 内（或子进程）做此前被 SELinux 拒的操作：如 `open("/system/bin/sh", O_RDONLY)` 后的 exec、读 `/data/data/<pkg>/...`、`process_vm_readv` 读 zygote 内存、`mount -t tmpfs`（需 full caps，见 §4）。`getenforce` 应仍返回 Enforcing（伪装），`cat /proc/self/attr/current` 仍 `u:r:shell:s0`。

---

## 4. 方案 A3：满 capabilities（S 页伪造 `struct cred` + 2 笔指针写）

### 4.1 为什么需要

A2 的 permissive 让 SELinux 层全放行，但 `cap_capable`/`__cap_capable`（commoncap）仍看 `cred->cap_effective`；A1 的 B 是 `CapEff=0`（exec 后最多 `0xc0`，即仅 SETUID/SETGID），做不了 `mount`（CAP_SYS_ADMIN）、`ptrace` 任意进程（CAP_SYS_PTRACE）、`chown` 任意文件（CAP_CHOWN）、`mknod` 等。`PLAN-ROUTE-A-FULLCAPS.md` 想用 `gl_bytezero` 4 字节写 `cap_bset`，但该后端在设备上的 pipe bufs 定位从未验证（S2 在设备构建里被 fail-closed 编译掉）。**替代方案**：在 S 页模板里预置一个完整的 `struct cred`（168 B），用 2 笔 `gl_write` 把 `B` 的 `task->cred` 与 `task->real_cred` 指向它。

### 4.2 伪造 cred 内容（全部用链接时常量 + slide，无需 oracle 读）

`struct cred` 布局（`pahole` 验证，与设备一致）：
`usage0 uid4 gid8 suid12 sgid16 euid20 egid24 fsuid28 fsgid32 securebits36 cap_inh40 cap_perm48 cap_eff56 cap_bset64 cap_amb72 jit_keyring80 pad session_keyring88 process_keyring96 thread_keyring104 request_key_auth112 security120 user128 user_ns136 group_info144 rcu152`

在 S 页（如 `S+0x900`）预置：

| 偏移 | 字段 | 值 | 来源 |
|---|---|---|---|
| 0x00 | usage | 0x100（大值防 `put_cred` 归零释放） | 常量 |
| 0x04..0x23 | uid/gid/suid/sgid/euid/egid/fsuid/fsgid | 全 0 | 常量 |
| 0x24 | securebits | 0 | 常量 |
| 0x28 / 0x30 / 0x38 / 0x40 | cap_inh / cap_perm / cap_eff / cap_bset | `0x0000007fffffffff`（39 位全 1，CAP_LAST_CAP=38） | 常量（`CAP_FULL_SET`） |
| 0x48 | cap_ambient | 0 | 常量 |
| 0x50 | jit_keyring/pad | 0 | 常量 |
| 0x58..0x70 | keyrings | 0 | 常量 |
| 0x78 | security | `S + 0x9B0`（伪造 `task_security_struct`：`osid=sid=1162(shell)`，其余 0） | 常量（S 页内指针） |
| 0x80 | user | `GL_LINK_ROOT_USER + slide`（`0xffffff800b3d26c8`） | 链接常量 |
| 0x88 | user_ns | `GL_LINK_INIT_USER_NS + slide`（`0xffffff800b3d2510`） | 链接常量 |
| 0x90 | group_info | `GL_LINK_INIT_GROUPS + slide`（`0xffffff800b3d4108`） | 链接常量 |
| 0x98 | rcu | 0 | 常量 |

（`root_user`/`init_user_ns`/`init_groups` 是静态对象，设备镜像里可用 kallsyms 地址；QEMU 无 `root_user` 链接常量需补 `-DGL_LINK_ROOT_USER` 等或改为从 `init_cred` 读——QEMU 上可先用 QEMU 的 System.map 值编译。）

### 4.3 写入与生命周期

- W3: `gl_write(pair, S, target = task + 0x7B0, value = S+0x900)` → `B->cred = fake`
- W4: `gl_write(pair, S, target = task + 0x7A8, value = S+0x900)` → `B->real_cred = fake`
  （顺序：先 cred 再 real_cred 或反过来都可；`task` 已知来自 Route A 的 boot_id oracle）
- 附带写：`parent = S+0x900` → 写 `S+0x908`（fake cred 的 gid/suid 字段！）——**这是一个问题**：`__rb_change_child` 写 `parent->rb_right`（`S+0x908`）= `target`（`task+0x7B0` 指针），会污染 fake cred 的偏移 0x08（gid/suid 两个 u32 = 指针低/高 32 位 → gid = 低 32 位（巨大），suid = 高 32 位（0xffffff…）。**需规避**：把 fake cred 的起始地址选在 `S+0x900` 以外的位置使 `value+8` 不落在 cred 关键字段？`value` 是 fake cred 起始地址，`parent=value&~3`，`parent->rb_right` 总在 `value+8`；`parent->rb_left` 在 `value+16`（只读）；所以每笔写 fake cred 指针都会把 cred+8 写成 `target` 指针。**解法**：把 fake cred 放在 `S+0x900`，但让 `cred+8`（gid+suid）事后为 0？不行第二次写又污染。  
  → **换思路**：把 fake cred 放在 `S+0x900` 并把污染字段选成**无关紧要**的字段：`cred->usage` 需要非 0（被写 target 指针低 32 位很大，也非 0 ✔）；`cred->uid`（+4）会被 `parent->rb_right` 的低 32 位覆盖？`parent->rb_right` 是 8 字节写 `value+8..value+15` = `gid`（+8）+ `suid`（+12）。`gid`/`suid` 变脏（非 0）不影响 cap 检查，但 `hkip_compute_gid_root` 看 gid/sgid/egid/fsgid（gid 脏则可能不 0，但 `in_egroup_p(0)` 需 group_info 含 0；脏 gid 不影响 `hkip_check_gid_root`，因为已 pid=0 放行）；`cap_bprm_set_creds` 的 `is_setid` 看 euid/egid；`fsgid` 0。但 `uid=0`（+4）不被写 ✔；`euid=0`（+20）✔；`fsuid=0`（+28）✔。gid/suid 脏对 DAC 影响？uid=0 用户，`fsuid=0`，DAC 用 fsuid/fsgid ✔；`gid` 只在 `in_group_p` 用 group_info；`suid` 在 saved set 相关 setuid 调用时用。可接受？有隐患：`hkip_check_uid_root` 看 suid==0 或 cap_inh/cap_perm 非空（全 1 → true，但 pid=0 直接放行）。**更干净**：把污染字段放在 cred 的末尾 `rcu`（+152，16B）？`parent->rb_right` 固定 +8 无法移。
  → **另一个办法**：fake cred 起始 `S+0x8F8` 使 `value+8 = S+0x900`（cred 起始 0x900 字段）——不行，`parent->rb_right = value+8` 恒等于 `cred+8`。
  → **接受 cred+8（gid+suid）被写为 target 指针**，但用 **第 3 笔写**在最后把 cred+8 清零：`gl_write_zero8(pair, S, S+0x908)` → 但 zero8 的附带写会写 `addr`（S+0x908）周边：`parent=addr-8=S+0x900`，读 `parent->rb_left` = S+0x910（cred+16 = sgid/euid!）比较 old 后写 `parent->rb_right`=S+0x908 → 0 ✔，不碰 S+0x910。这样 cred+8 清零，代价多 1 pair。或者把 fake cred 的构造顺序反过来：先 W3/W4 写 task->cred（污染 cred+8），最后用 1 笔 zero8 把 cred+8 清 0（cred+8..15 = gid/suid 0）→ 3 笔。
  → **更好的办法**：`gl_write` 的附带写落点由 `value & ~3` 决定；若把 `value` 的 bit0..1 置为 2（如 `S+0x902`）？`parent = (S+0x902) & ~3 = S+0x900`（同）；`value` 本身作为指针需对齐？`task->cred` 指向 `S+0x902` 未对齐 8 字节 → `cred->...` 字段错位，不行。
  → 最简：接受需要 3 笔（W3,W4 + zero8 清 cred+8），或**把 fake cred 放在 S+0x8F8** 这样 `parent->rb_right` 写 `value+8 = S+0x900`... 不改变相对偏移（始终是 cred+8）。
  → 另一种：不写 `task->cred` 到 S 页 cred，而写 `task->cred->security` 到 S 页 tsec（1 笔），cap 全开仍需改 cred 的 cap_effective/permitted/bset 字段——4 字节路径缺失；所以 fake cred 仍是唯一可行。
  结论：A3 需要 3 笔 `gl_write`（W3 task->cred、W4 task->real_cred、W5 zero8 cred+8）+ 2 笔 A2 + Route A 9 对 + cleanup = **14 对**；`GL_PAIR_COUNT` 需 11→14（模板至 0x860，PRV 0x700 要移到 0x900? 那与 fake cred 冲突 → 需重新排布：pairs 0x160+i*0x80 for 14 pairs 占 0x160..0x860；PRV/scrub 移到 0x880（1 个 qword）；fake cred 放 0x900..0x9A8，fake tsec 0x9B0..0x9C8，伪造 ebitmap node 0x800..0x840 与 pair 区重叠? pair 13 lock=0x160+13*0x80=0x7E0, waiter 0x800 → 与 node@0x800 冲突。需把 node 移到 0xA00 之后（模板扩展到 0xB00；`r6_cap_payload` 3776 字节足够）。**布局重排工作**：pairs 14 → 0x160..0x85F；PRV 0x880；node 0xA00（maps[0]@0xA08）；cred 0xB00..0xBA8；tsec 0xBB0..0xBC8（模板 tpl 扩展 0xC00；<3776）；把 `r6_compact_tpl_init` 的 `tpl[0xA00]` 改 `0xC00`，`GL_R6_TPL_LEN` 等常量/断言同步，`gl_build_obj_template` 的 0xA00 检查改 0xC00。  
  → **简化方案**：放弃 full caps 的 fake cred，A2 + A1 已能 exec 任意程序（permissive）且 uid 0；缺的只是 CAP_SYS_ADMIN 等。可以用 **`init_cred` 作为 cred**？`task->cred = init_cred`（1 笔）虽然 init_cred 有 full caps（cap_eff=0x7fffffffff），但它的 `security`（运行期是 `cred_init_security` 分配的 `SECINITSID_KERNEL` tsec）在 permissive 下无所谓（permissive 下 kernel SID 也 permissive? 只要 permissive_map 命中 kernel type 786，需要 startbit 覆盖 786；可以在 node 的两个 node 链里加第二个 node 覆盖 kernel type，或直接把 startbit 设为 786-20=766? 但那样 shell=1162 不在 766..1150 内 → 不能同时覆盖。可在 fake node 的 `next` 指向第二个 node（S 页预置，startbit=766, maps 位使 bit=786 命中）。或者 `init_cred.security` 是 kernel SID，若 kernel type 不在 permissive_map，则 `security_compute_av` 对 kernel ssid 不置 permissive → 全拒（R9 已验证 init_cred 下无法写 proof）→ 必须在 permissive_map 同时覆盖 kernel type。  
  → **更简单**：写 `task->cred`/`real_cred` 指向 **`init_cred` 的副本**（在 S 页按 init_cred 布局复制，但 `security` 指 `S+ tsec(sid=1162)`、usage 大）——即 §4.2 的 fake cred，唯一麻烦是 cred+8 附带写污染；用第 3 笔 zero8 解决。**pair 扩容不可避免**（14 对 + 布局重排），工作量中等但可离线规划。

### 4.4 A3 的额外风险

- `prepare_creds()` 对 fake cred 做 `memcpy(new, old, 168)` 后 `get_group_info(new->group_info)`、`get_uid(new->user)`、`get_user_ns(new->user_ns)`（对 `root_user`/`init_user_ns`/`init_groups` 增加引用计数，这些是全局可写 .data/static，安全）；`security_prepare_creds` → `selinux_cred_prepare` 从 `old->security`（S 页 tsec）`kmemdup(24)` 到新 kmalloc-32 tsec ✔；`hkip_check_xid_root` 因 B pid=0 放行。
- `commit_creds(new)`: `put_cred(old)` 对 fake cred 的 `usage` 减 1（0x100→0xFF，不触发 free）✔；**若 usage 被附带写覆盖成低 32 位指针值**（大于 0 ✔）但高 32 位覆盖 `uid`？`usage` 仅 4 字节（+0..3），`parent->rb_right` 写的是 `cred+8..15`，不动 usage ✔。
- B 永不 exit/exec → fake cred 不会被 `selinux_cred_free`/`exit_creds` 处理；**但如果 B 的 `CLONE_VM` 子进程 exec（Route A 的 starter）继承了 fake cred**：`copy_creds`（非 CLONE_THREAD）走 `prepare_creds` 产生 kmalloc cred（其 `security` 为 kmalloc tsec），exec 后 `commit_creds` 正常 `put_cred`（旧 cred 是 kmalloc，安全）；B 自己仍持有 fake cred。
- `hkip_init_task` 在子进程 fork 时按 child cred 计算 uid_root（uid 0 或 cap_inh/cap_perm 非空）→ 置位，子进程后续 `prepare_creds` 通过。
- 若 B 的 `hkip` 位于 `hkip_check_uid_root` 被调用而 B pid 被清 0：`hkip_get_task_bit` pid==0 → 返回 def_value=true 放行 ✔（与 Route A 相同）。

---

## 5. 工作量 / 推荐路线

| 阶段 | 内容 | 估计 |
|---|---|---|
| P0 | 把本报告结论与 §3 的 permissive_map 方案评审（两名独立审查，按项目纪律；`GL_CHAIN_ROUTE_A_PERMISSIVE` 为默认关闭的编译开关） | 1 轮 |
| P1 | 实现 A2（2 笔写 + `-DGL_LINK_POLICYDB` + tpl 预置 node）；QEMU 编译并跑（验证写链不 panic、状态可回读） | 小 |
| P2 | 真机（需用户授权、fresh boot、按 RUNBOOK-ROUTE-A 流程）：先跑 A1 确认，再用 A2 变体单次运行；验收见 §3.6 | 1 次真机 |
| P3 | （可选）A3 fake cred + 3 笔写 + pair 13/14 扩容与模板 0xC00（需重排 PRV/scrub/布局） | 中 |
| P4 | （可选）A4 setcon 到 init 域（permissive 下单线程 B 可写 `/proc/self/attr/current`） | 小 |

**给当前交付的建议**：先做 A2（2 笔写，无 layout 改动），性价比最高；A3 只在需要 mount/ptrace/chown 等 `CAP_*` 能力时再做。

---

## 6. 明确不可行（留档，避免重复投入）

1. **改 `selinux_enforcing` / `setenforce 0`**：无变量（编译常量 1）；`sel_write_enforce=NULL`；`/sys/fs/selinux/enforce` 写需 `SECURITY__SETENFORCE` 且 CIL 无任何 allow。
2. **`security_load_policy` 换策略**：`sel_write_load` 需 `SECURITY__LOAD_POLICY`（CIL 无任何 allow）、`kshield_chk_sel_write_load` 需 `is_global_init`、`selinux_pool` RO + `ss_initialized __wr`；即便有任意写也无法写 RO 页（HHEE）。
3. **直接改 `policydb` 的 avtab/symtab/ebitmap**（LIO 的 fake policydb 做法）：policydb 内部数据全在 `selinux_pool`（RO，`hkip_register_ro_mod`）；且 `security_compute_av` 通过 `policydb` 的全局指针读，替换 `policydb` 结构体整体需要多字段写与 RO 内容复制；本设备只有指针值+清零原语，不可行。
4. **加载内核模块/改内核文本/kexec/DEVMEM/Proc/Kcore**：配置关闭 + MODULE_SIG_FORCE + XOM/CFI。
5. **`init_cred` / `kernel` 域 exec**：R9 真机已证失败；CIL `neverallow kernel base_typeattr_224 (file (execute_no_trans entrypoint))`、`allow kernel system_file (file (execute))` 无 `execute_no_trans`；`init` 只能 exec `*_exec` 且 domain 迁移到对应域，无 shell→其它域的 transition。
6. **USER_NS/命名空间**：未开。
7. **`CAP_SYS_PTRACE` 等 via `init` 域**：init 域 capability 无 sys_ptrace（CIL 列表：sys_resource/sys_admin/sys_chroot/dac_override/dac_read_search/sys_time/sys_rawio/mknod/chown/fowner/fsetid/syslog/net_admin/sys_boot/kill/setgid/setuid/setpcap/audit_write/net_raw/sys_nice/sys_module/block_suspend）。

---

## 7. 与既有文档的差异（需要同步）

- `REPORT-ROUTE-A.md` §5 备选 B 说"permissive 需确认 HKIP 是否写保护 `selinux_enforcing`"：已确认**无 `selinux_enforcing` 变量**（编译常量），但**新增 permissive_map 伪造路径**（§3）。该报告无需改（历史记录），本报告为其补充。
- `PLAN-ROUTE-A-FULLCAPS.md` §2"满 caps 在 shell 域不能行使"：在 A2 permissive 后不再成立（`security_capable` 的 capability 类 allow 被 permissive 放行）；但"写满 caps 需 4 字节写"的结论仍成立，A3 用 fake cred 绕过。
- `notes/CURRENT-STATE.md` / `notes/EVIDENCE.md`：可在下次更新时加一条指向本报告（新增反汇编证据：`avc_denied` 0xffffff8008809a44、`security_compute_av` 0xffffff8008820c48、`security_compute_av_user` 0xffffff8008821a00）。

---

## 8. 产物与复现命令

- 本报告：`work/diag/shizuku/REPORT-TEMP-ROOT-EQUIVALENCE.md`
- 反汇编复现（设备 `Image-hma`，需 `toolchain/…/aarch64-linux-objdump`）：
  ```bash
  OD=toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump
  $OD -D -b binary -m aarch64 --adjust-vma=0xffffff8008080000 \
      --start-address=0xffffff8008809a44 --stop-address=0xffffff8008809ab4 work/ota/Image-hma | tail -20   # avc_denied
  $OD -D -b binary -m aarch64 --adjust-vma=0xffffff8008080000 \
      --start-address=0xffffff8008820c48 --stop-address=0xffffff8008820dc0 work/ota/Image-hma | tail -80   # security_compute_av permissive_map
  ```
- 既有真机成功证据：`work/logs/dev-routea-full-1.log`；QEMU：`work/diag/shizuku/logs/routeA-qemu-r4.log`。
