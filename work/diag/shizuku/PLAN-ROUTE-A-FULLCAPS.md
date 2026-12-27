# Route A 满 capabilities 变体方案（评审回应）

日期：2026-12-26
设备：HJS5T18A24021273，HMA-AL00，内核 4.14.116，aarch64
基线：Route A 已在真机成功（handoff/RUNBOOK-SHIZUKU-ROUTE-A.md §9）

## 1. 对独立审查三层结论的裁决

独立审查声称：满 capabilities 被 bounding set、SELinux capability class、SELinux 域/策略三层硬约束锁死。

裁决：三层里只有第一层是错的。另两层是真的，但它们约束的是“行使”能力，不是“持有”能力位图。

| 层次 | 审查说法 | 裁决 | 证据 |
|---|---|---|---|
| bounding set | 0xc0 锁死 | 不成立，可改 | cap_bset 是普通 cred 字段，gl 写原语可写。exec 时 root 规则 permitted = old_bset ∪ old_inh。但 gl_write(C+64,0x7fffffffff) 直接写会 panic（rb_erase 语义要求 value 为映射内核指针），需改用别的写入路径，见 §3 |
| SELinux capability class | 锁死 | 属实（行使时） | shell 域 0 条 capability allow，neverallow base_typeattr_234 禁止授予。持有 full 位图后 commoncap 放行、SELinux 拒。见 §2 |
| SELinux 域/策略 | 锁死 | 属实 | shell 无 domain transition 到有 cap allow 的域；ptrace/binder/file 仍受 shell 策略约束。见 §2 |

一句话：满 bit 全部可拿到（/proc status 会显示 0x7fffffffff），但在 shell 域里没有一条 capability 真能行使。审查把“能拿到”和“能用”混为一谈。

## 2. SELinux 证据（设备 CIL 实测）

来源：/tmp/device_sepolicy/ 三份 CIL（plat 2.09MB + vendor + plat_pub_versioned），attrs 展开核查。

- shell 是 domain/appdomain/coredomain/netdomain/mlstrustedsubject/halclientdomain 成员。
- 全部 capability allow 来源 261 个（具体 type），无一是 shell 或含 shell 的属性。
- (allow shell self ...) 只有 process ptrace 和 netlink_selinux_socket。
- (permissive ...) 三份文件 0 条。shell 是 enforcing。
- neverallow base_typeattr_234 self (capability (...)) 在 P:7666，capability2 在 P:7667。base_typeattr_234 = appdomain 减 bluetooth/network_stack，含 shell。编译期就禁止给 shell 授权。
- capability/capability2/cap_userns 的 allow 都是 init、netd、installd 等具体域的 self 授权。

shell 出发的 typetransition（能跳到的域）：
shell→incident、runas、vendor_shell、perfetto、simpleperf_app_runner、stats、bm。
这些域的 capability allow：incident 0，runas 仅 setgid/setuid（+dontaudit dac_override），vendor_shell 0，perfetto 0，simpleperf_app_runner 仅 setgid/setuid，stats 0，bm 0。
crash_dump 仅 dontaudit sys_ptrace。
对比 init：sys_admin、sys_chroot、dac_override、setuid/setgid/setpcap 等一应俱全。

shell→zygote_exec 有 execute_no_trans（P:14159），exec app_process 留在 shell 域。
其他留在 shell 的 allow：apk_data_file（libshizuku.so）、system_file、shell_data_file、system_linker_exec、binder 到系统服务。

结论：换任何 shell 能到的域，最多多出 setgid/setuid 两个可用 cap。真正的 root 能力集合进不了 shell 血缘，除非 cred 的 security blob 被替换（即放弃 Route A 的 SID 前提）。

## 3. 写原语可行性（子代理审计 + 复核）

### 3.1 mechanism
gl_write(fake_lock, fake_task, target, value)：value 写进伪 waiter 的 __rb_parent_color。
rb_erase 中 tmp->__rb_parent_color = value ⇒ *(target)=value（主写）。
parent = value & ~3。__rb_change_child 写入 parent+8 或 parent+16（查 parent->rb_left）。
所以 value!=0 时 value&~3 必须是已映射内核地址，否则在 __rb_change_child 里 fault。
实测先例：value=0x20000000 在 s2v-r18 panic（PC=rb_erase_cached+0xcc）。

### 3.2 gl_write_zero8(C+36) — 可行
parent = C+28，读 C+44，写 NULL 到 C+36，清 securebits(36..39)+cap_inh 低半(40..43)。
C+36 是 4 字节对齐，glstage 允许。0x7fffffffff 那笔不能走这条原语。

### 3.3 gl_write(C+64, 0x7fffffffff) — 不可行（会 panic）
value=0x7fffffffff，parent=0x7fffffffc。读/写 0x80000004/0x8000000c，在 39 位用户上限之上，fault。
上一轮说“直接 gl_write”是错的，本方案纠正。

### 3.4 两条可行的 bset 写入路径

路径甲（推荐，改动最小）：gl_bytezero 4 字节写
- gl_bytezero(addr, value32) 用 pipe merge 写任意 32 位到目标页偏移。cap_bset 是 kernel_cap_t（u32[2]），C+64 写 0xffffffff、C+68 写 0x0000007f 即可（39 位全 1，留余量到 CAP_LAST_CAP=38）。
- 常量已确认：VA_BITS=39，PAGE_OFFSET=0xffffffc000000000，VMEMMAP_START=0xffffffbf00000000，与 glstage.c:102-115 的默认值一致（bz_pg 校验 off>>6 < 2^32）。
- 设备上 gl_bytezero_init 从未被 arm（Route A 构建不含 S2 集成，设备构建里 S2 在 ghostlock.c:560-572 fail-closed 编译掉）。
- 代价：需要 arm pipe merge 后端（bufs 地址已知 + fake pair）。用空闲 pair 7 或 8。两笔 4 字节写 = 两个 pair。

路径乙（备选）：影子 cred
- 在自控页（S+0x2000 起，chain.md F4）构造 168 字节 cred 副本：usage=4, uid..fsgid=0, securebits=0, cap_* 全 1, user/user_ns/group_info 指向 init 的，security blob 指向 shell 的。
- 把 task->real_cred/cred 指过去（value=影子页地址，合法指针，附带写落页内）。
- 风险：real_cred 与 cred 双指针一致性、refcount、exit_creds 的 put_cred、HKIP 的 hkip_init_task(copy_process) 路径。比甲重，不推荐。

pair 预算（子代理审计，dev-routea-full-1.log 对照）：
已消耗 10(probe) 0(write1) 6(HKIP oracle) 1(HKIP zero8) 2(cred oracle) 3/4/5(cred zero8) 9(cleanup)。
空闲 7、8（GL_PAIR_REDIRECT0/1，Route A 构建里未被 S2 消费）。
新增 3 笔写需要 3 个 pair：zero8(C+36) 1 个，bytezero(C+64) 1 个，bytezero(+68) 1 个。空闲只有 2 个，差 1 个。
解法：GL_PAIR_COUNT 11→12。compact 模板 pair 在 0x160+i*0x80，12 个占用到 0x760 < donor 0x1000（GL_HDR=0 设备构建）。
但要同步改 gl_build_page_compact 的模板复制范围和 out->locks 数组，并重跑 QEMU。

## 4. exec 路径推演（kernel 源码 + Image-hma 反汇编已核）

前提：B 的 cred 在 spawn 前为 uid/gid/suid/sgid/euid/egid/fsuid=0，fsgid=2000，securebits=0（新写），cap_bset=0x7fffffffff（新写），cap_inh=0，cap_perm=0，cap_eff=0，ambient=0，SID=shell，pid=0（HKIP pid 清零已做）。

### 4.1 第一次 exec（子进程 exec libshizuku.so）
- prepare_exec_creds 拷 cred，hkip_check_xid_root：B pid=0 时 hkip_get_task_bit 直接 true 放行；子进程克隆时 hkip_init_task 已按新 cred 算位：cap_perm=0 但 uid/euid=0 ⇒ uid_root=true，位在 fork 时置 1。exec 时检查位=1 通过。
- get_file_caps：无文件 cap，perm 清 0。
- root 规则（securebits=0）：perm = bset ∪ inh = 0x7fffffffff，euid=0 ⇒ effective=true。
- is_setid=false。降权分支：perm ⊄ old_perm（old_perm=0）为真，但 (unsafe & ~PTRACE)==0 且 ptracer_capable 为真（无 ptracer）⇒ 不触发。
- 结果：perm=eff=bset=0x7fffffffff，inh=0，ambient=0，uid 全 0，SID shell。
- commit_creds → hkip_update_xid_root：uid_root=true，位已是 1，不触发 HVC。

### 4.2 第二次 exec（starter fork+exec app_process）
- old cred：perm=eff=bset=full，securebits=0，inh=0。
- 同规则再算一次：perm = bset ∪ inh = full，eff=full。结果不变。
- is_setid=false（uid/gid 都是 0，无变化）。
- 唯一不确定点：真实 starter（libshizuku.so）是否自己调 prctl/capset 降 cap。UNKNOWN。QEMU 的 dummy starter 不降。需在 Phase 2 用嵌套 exec 模型验证，并标注真机未知。

### 4.3 HKIP 对 full caps 的态度
hkip_compute_uid_root 包含 !cap_isclear(cap_inheritable) || !cap_isclear(cap_permitted)。
即 HKIP 把“有 permitted caps”本身当 root 状态。
- B 上 perm=0（只改 bset 和 securebits），不触发新增位；但 uid=0 本来就置位，无影响。
- 子进程 fork 时 copy_creds 拷 B cred（perm=0），hkip_init_task 按 uid=0 置位。
- exec 后 perm=full，commit_creds 时 hkip_update_xid_root 重算仍是 true，位不变。
- 任何时刻 __cap_capable 前的 hkip_check_uid_root：位=1 直接 return 0。perm=full 不会让它失败。
无新增风险。

## 5. 行使层裁决（为什么满 bit 还是锁死）

commoncap：perm/eff=full ⇒ cap_raised 恒真，所有 capable() 过 commoncap。
SELinux：cred_has_capability(cred,cap) 查 (allow shell self (capability <perm>)) → 0 条 → -EACCES。
进程内任何 cap 门控操作先被 commoncap 放行，再被 SELinux 拒。
附加：shell 只有 process ptrace self，没有 dyntransition/setcurrent/execmem。
file 写只在已有 allow 的标签（shell_data_file 等）。

三个可交付目标必须分开说：
1. /proc/<pid>/status 显示 CapPrm/CapEff/CapBnd=0000007fffffffff：可达（Phase 3 验收）。
2. 用 full caps 执行 DAC 绕过、mount、ptrace 别人、setuid 切换：不可达（SELinux 拒）。
3. setgid/setuid：若 exec 跳到 runas/simpleperf_app_runner 域则可用，留在 shell 域不可用。

## 6. 计划

Phase 0 只读复核（已完成大半）
- [x] 设备在线、shell 基线实测（CapBnd=0xc0, NoNewPrivs=0, Enforcing, u:r:shell:s0, 新 boot_id）
- [x] CIL capability allow 全量展开（§2）
- [x] 写原语机制与 pair 审计（§3）
- [ ] 真机 starter 是否降 cap：设备上没有现成证据，Phase 2/真机验收时测

Phase 1 代码改动（diag 变体，不动已成功的 Route A 构建）
- [ ] 在 work/diag/shizuku/tools/ghostlock.c 的 Route A 分支，cred oracle 成功后、zero8 三笔之后新增：zero8(C+36)；bytezero(C+64, 0xffffffff)；bytezero(C+68, 0x7f)。编译开关 GL_CHAIN_ROUTE_A_FULLCAPS，默认关。
- [ ] GL_PAIR_COUNT 11→12（新槽 11 给 bytezero 第二笔用），加断言。
- [ ] gl_bytezero_init 在设备构建里 arm：bufs 地址来源需在代码里明确（S2 的 bufs 定位逻辑目前在设备构建被 fail-closed 编译掉，要么移植定位逻辑，要么用已知 pipe bufs 地址的确定性来源）。此项是 Phase 1 最大不确定性，先在 QEMU 做通再上真机。
- [ ] 任一笔写失败 ⇒ park，不 spawn 子进程（fail closed）。

Phase 2 QEMU 验证
- [ ] 改后构建在 QEMU 跑通 Route A（dummy starter）。
- [ ] dummy starter 增加嵌套 exec 模型：exec 一个打印 /proc/self/status 的小工具，模拟 app_process 第二次 exec。
- [ ] 验收日志含 CapPrm/CapEff/CapBnd=0000007fffffffff、Uid/Gid 全 0、无 panic、无 UID root escalation。

Phase 3 真机单次运行（需用户确认后执行）
- [ ] 重启设备 → adb 确认新 boot_id → 清 .gl-boot-once（用户已表示可重启、adb 已连）。
- [ ] 推新 gl 二进制，校验 sha256，单次运行（runbook 流程，成功即停，不重跑）。
- [ ] 只读验收：/proc/<server>/status caps、Uid/Gid、attr/current、getenforce、Shizuku app 拉起 + binder 日志。

Phase 4 记录与回滚
- [ ] runbook 新增 §10 记录本轮：二进制 sha、日志路径、caps 实测、成功或 park 原因。
- [ ] 若 Phase 3 失败 park：保留现场（marker、日志、proof），不自动重试；结论回填本文件状态。
- [ ] 回滚：重启设备即回到基线（cred 改动全在内存，无持久化）。

## 7. 风险与边界

- bytezero 后端在设备上未验证过（S2 从未在设备成功 arm）。这是 Phase 1/2 的核心风险。若 QEMU 通但真机定位不到 bufs 地址，Phase 3 不执行，交付停在 QEMU 证据。
- 满 bset 会遗传给所有后代进程，攻击面扩大。这是知情代价。
- 真实 starter 是否降 cap 未知。真机验收以 /proc status 为准。
- 本方案不替换 security blob，不动 init_cred。

## 8. 建议

先做 Phase 1+2（代码 + QEMU），不直接上真机。
理由：bytezero 设备定位是唯一未验证环节，QEMU 能裁决；真机运行是单次的（marker + fresh boot），把能离线裁决的东西先裁决掉。
Phase 3 等 Phase 2 通过后，由用户确认再执行真机单次运行。
