# Route A 可行性确认报告：exploit 取得 root 后以 uid 0 + shell 域启动 Shizuku starter

> 状态：离线分析与 QEMU 预演完成；**未对真机执行任何写操作 / exploit / 清 marker / reboot / 启动 Shizuku**。
> 真机仅做过只读探测（`id`、`getenforce`、`ls`、`cat`、`pm path`、`adb exec-out cat` 拉取 APK/库用于离线分析）。
> 日期：2026-12-26（初版）；2026-12-27 增补 §8：真机成功后 ~15 分钟 kernel panic 根因与 sink-lock 修复。
> 实验副本：`work/diag/shizuku/`（`exploit/` 未改动）。

## 0. 结论

**Route A（uid 0 + 保留 shell SELinux 域）在现有证据下成立，可以授权 root。**
核心路径：保留 R8/R9 已经真机验证过的 groom/capture/写原语，只把凭据链从“`task->cred = init_cred`”
改为“**保留 B 的私有 shell-SID cred，原地清零 uid/gid/sgid/euid/egid/fsuid（fsgid 留 2000）**”，
再用 `gl_write_zero8` 清零 `task->pid+tgid` 绕过 HKIP；随后 B（pid=0、uid=0、shell SID、私有 mm 已带
`mm->owner/user_ns` 附带写）用 `clone(CLONE_VM|SIGCHLD)` 派生子进程，子进程裸 syscall `execve`
真实 `libshizuku.so`（`--apk=<base.apk>`）。starter 的 uid=0 分支、SELinux 自检、文件访问、fork+exec
`app_process` 所需的策略与 DAC 权限已逐项核对；QEMU 预演（同设备形态构建、`hhee_enable=false`）
完整通过，无 panic / 无 pair reuse。

**仅剩真机专有、无法在 QEMU 复现的 4 项**（见 §5），均已用设备内核镜像反汇编/设备策略 CIL/
设备文件模式给出确定性论证，属于“高置信、需真机日志确认”的残余项，而非已知阻断。

---

## 1. 为什么不是原方案（R8/R9 的 `cred = init_cred`）

1. AOSP/Huawei 策略的 `kernel` 域没有 `execute_no_trans`/`entrypoint`，且 `neverallow kernel *:file entrypoint`、
   `neverallow * kernel:process transition/dyntransition`（设备 CIL 中同样存在）；从 `u:r:kernel:s0`
   exec 任何用户态程序都被结构性封死。
2. R9 真机成功日志（`work/logs/dev-v9-full-r9b.log`）也侧面证明：B 换成 `init_cred` 后，
   `B_PROOF_MARKER stage=1` 只来自共享页；B 的 `[proof]`/`MARK_UID0` 行没有出现在日志里，
   `/data/local/tmp/proof-uid0.txt` 也不存在（parent 检查的 `/tmp`、`/` 也不存在）。
   说明 `init_cred` 的 security blob（kernel/init 域）既不能写 `shell_data_file`，也不能 exec。
3. 直接写 `init_cred` 还会产生全局副作用：R9 日志 `Uid: 0 0 4294967281 0` 的第三字段正是
   `write2` 的 rb_erase 附带写把 `init_cred->suid` 破坏成 `0xfffffff1` 的结果。

Route A 不触碰 `init_cred`、不写 `task->real_cred/cred` 指针、不改变 cred 的 `security` 指针，
因此 B 与后续所有子进程都留在 `u:r:shell:s0`。

---

## 2. 设备内核与策略证据（离线）

### 2.1 `Image-hma` 反汇编（设备内核，链接地址 `_text=0xffffff8008080000`）

所有函数入口 kallsyms 地址在 CFI thunk 表，先解析 thunk 再反汇编本体：

| 符号 | kallsyms/thunk | 本体 | 核对结果 |
|---|---|---|---|
| `hkip_check_uid_root` | `0xffffff800a318458` | `0xffffff80093ebd3c` | `task->pid = [task+0x5F8]`，为 0 → 返回 0；`cred=[task+0x7B0]`；依次查 `uid+4/euid+20/suid+12/cap_inh+40/cap_perm+48/fsuid+28`，命中 → `pr_alert("UID root escalation!")` + `force_sig(SIGKILL)` + 返回 -1 |
| `hkip_init_task` | `0xffffff800a301b84` | `0xffffff80093ebeb8` | `get_task_cred` 读 `task+0x7A8`（real_cred）；按 cred 计算 uid/gid root；`pid=[task+0x5F8]`；bit != value 时调用 `hkip_hvc4(0xC6001050, hkip_uid_root_bits, pid, value)`（gid 同理） |
| `hkip_update_xid_root` | `0xffffff800a2f4eec` | `0xffffff80093ebae0` | 由 cred 计算 uid/gid root，对 current 的 pid 调 `hkip_hvc4` 置/清位 |
| `hkip_hvc_dispatch` | `0xffffff800a2f4ed8` | `0xffffff80093eb974` | HHEE 存在（设备）走 `hvc #0`；`hhee_enable=false`（QEMU）走软件 `ldxr/stxr` 写 bits |
| `copy_process` | `0xffffff800817c05c` | 同 | `0xffffff800817c274` 调 `hkip_check_xid_root`；`0xffffff800817ce54` 调 `alloc_pid`；**`0xffffff800817cf5c` 调 `hkip_init_task`**（在 `p->pid = pid_nr(pid)` 之后，见 `kernel/fork.c:1996/2018`） |
| `prepare_creds` | `0xffffff800a2de0a0` | `0xffffff80081bf8c8` | `0xffffff80081bfc00` 调 `hkip_check_xid_root`（对 current），失败走 abort |
| `commit_creds` | `0xffffff800a2e4208` | `0xffffff80081bfd6c` | `0xffffff80081c0018` 调 `hkip_update_xid_root(new)` |
| `__set_task_comm` | `0xffffff800a2e0c98` | `0xffffff80084717a8` | `comm` 在 `task+0x7B8`（`add x22,x19,#0x7b8`） |

`struct cred`（设备布局与重建内核一致，见 `notes/REFERENCE-TABLE.md`）：
`usage 0, uid 4, gid 8, suid 12, sgid 16, euid 20, egid 24, fsuid 28, fsgid 32, securebits 36,
cap_inheritable 40, cap_permitted 48, cap_effective 56, cap_bset 64, cap_ambient 72,
security 0x78, user 0x80, user_ns 0x88, group_info 0x90, size 168`。
设备 `task_struct`：`pid 0x5F8, tgid 0x5FC, real_cred 0x7A8, cred 0x7B0, comm 0x7B8`；
`mm_struct`：`owner 0x328, user_ns 0x330`。

### 2.2 关键内核路径结论

- **HKIP 放行**：`hkip_check_uid_root()` 第一句 `hkip_get_current_bit(hkip_uid_root_bits, true)`；
  `hkip_get_task_bit()` 在 `task_pid_nr(task)==0` 时直接返回 `true`。因此 B 清 `task+0x5F8`
  （pid+tgid 8 字节）后，任何 HKIP 检查都放行。
- **子进程 HKIP 位**：`copy_process()` 在 `alloc_pid` 之后调用 `hkip_init_task(p)`，此时 `p->pid` 已赋值；
  子进程 cred 是 `copy_creds→prepare_creds()` 的副本（uid=0、gid=0），`hkip_init_task` 会
  `hkip_set_task_bit(uid_root_bits, p, true)` 与 `gid_root_bits`（设备走 `hkip_hvc4`，与 init
  fork 根服务完全同一路径）。因此子进程以**非零 pid** 进入 `execve` 时，
  `prepare_exec_creds→prepare_creds→hkip_check_xid_root()` 读到的位是 1，检查通过。
- **execve 的 cred 变换**（`fs/exec.c` + `security/commoncap.c`）：
  - `prepare_binprm` 对非 setuid 文件不改 uid/euid；
  - `cap_bprm_set_creds`：`!issecure(SECURE_NOROOT)` 且 `uid==0 || euid==0` →
    `cap_permitted = old->cap_bset`（设备 shell 的 CapBnd=0xc0，即 CAP_SETUID|CAP_SETGID），
    euid==0 → `effective=true` → `cap_effective=cap_permitted`；随后
    `new->suid = new->fsuid = new->euid; new->sgid = new->fsgid = new->egid;`；
  - `is_setid` 判定：old uid=0、new euid=0、old gid=0、new egid=0 → false；
    `bprm->unsafe=0` 且 `ptracer_capable`（无 ptracer）为 true → 不会触发降权分支；
  - `commit_creds` → `hkip_update_xid_root(new)`：uid/gid root 为真，子进程的位在 fork 时已置 1，
    比较相等不触发 HVC；`exec_mmap(new mm)`：`old_mm = B 的 mm`，`mmput(old_mm)` 只把
    `mm_users` 2→1（B 仍持有）；`mm_update_next_owner(old_mm)` 因 `mm->owner == B != current(子进程)`
    直接返回，**不会触碰 B 的 mm 上被 write1 附带写坏的 `mm->user_ns`**；新 mm 由 `mm_alloc()`
    以 `current_user_ns()` 重新初始化（干净的 `init_user_ns`）。
- **exec 后最终 cred**：`uid=0, euid=0, suid=0, gid=0, egid=0, sgid=0, fsuid=0, fsgid=0,
  caps permitted/effective=0xc0（或降为 0，均不影响）, CapBnd=0xc0, security=shell SID`。

### 2.3 SELinux（设备拉取的 CIL 解析，`/tmp/device_sepolicy/`）

解析 `plat_sepolicy.cil + vendor_sepolicy.cil + plat_pub_versioned.cil` 的 `allow` 与
`typeattributeset` 后逐项确认：

| 检查 | 结果 |
|---|---|
| `appdomain` 成员 | 含 `shell` 与 `untrusted_app` |
| `untrusted_app → shell : binder call/transfer` | **ALLOW**（`allow appdomain appdomain (binder (call transfer))`）→ starter 的 `selinux_check_access` 必过 |
| `shell → apk_data_file : file execute/execute_no_trans/read/map/open` | **ALLOW**（`appdomain apk_data_file`）→ 可执行 `lib/arm64/libshizuku.so`、读 `base.apk` |
| `shell → system_file : execute/execute_no_trans/read/map/open` | **ALLOW** → `/system/bin/app_process64`、boot jars |
| `shell → zygote_exec : execute/execute_no_trans` | **ALLOW**（`app_process`/`app_process64` 的 label） |
| `shell → system_linker_exec : execute/execute_no_trans/read/map` | **ALLOW**（`/apex/com.android.runtime/bin/linker64`） |
| `shell → system_lib_file : read/map/execute` | **ALLOW**（`dlopen` libselinux 及其依赖） |
| `shell → shell_data_file : dir rw/create, file rw/create/execute` | **ALLOW** → `/data/local/tmp` 日志/proof |
| `shell → system_server/servicemanager : binder call/transfer` | **ALLOW**（`appdomain→binderservicedomain/servicemanager`） |
| `shell → service_manager find` | **ALLOW**（除 `apex/dnsresolver/gatekeeper/iorapd/incident/installd/netd/system_suspend_control/virtual_touchpad/vold/vr_hwc` 外的 `service_manager_type`；package/activity/user/appops/permission/deviceidle 均允许） |
| `shell` 出发的 domain transition | 无（exec `apk_data_file`/`system_file`/`zygote_exec` 都留在 `shell` 域） |
| `shell` 读 `/proc/self/attr/current` | 允许（self 不检查 `PROCESS__GETATTR`；设备只读实测 `cat` 返回 `u:r:shell:s0`） |
| `shell` 读 `/proc/<pid>/cmdline` | 设备只读实测可读（`/proc/1/cmdline` 返回 `/system/bin/init second_stage`） |

设备只读 `ls -Z` 核对 label：`app_process64 → zygote_exec`，`linker64 → system_linker_exec`，
`libshizuku.so/base.apk → apk_data_file`，`libselinux.so → system_lib_file`，
`/data/local/tmp → shell_data_file`。

### 2.4 DAC / 文件模式（设备只读实测）

| 路径 | 模式/属主 | uid0/gid0（pre-exec） | fsuid0/fsgid0（post-exec） |
|---|---|---|---|
| `/data/app` | `0771 system:system` | other `--x` 可穿越 | 同左 |
| `/data/app/moe.shizuku.privileged.api-1E52mC16aRdXBkLERgYE0g==` | `0775 system:system` | other `r-x` | 同左 |
| `.../lib/arm64/libshizuku.so` | `0755 system:system` | other `r-x` 可 exec | 同左 |
| `.../base.apk` | `0644 system:system` | other `r--` 可读 | 同左 |
| `/system/bin/app_process64` | `0755 root:shell` | other `r-x` | 同左 |
| `/apex/com.android.runtime/bin/linker64` | `0755 root:shell` | other `r-x` | 同左 |
| `/system/lib64/libselinux.so` | `0644 root:root` | other `r--` 可 dlopen | 同左 |
| `/data/local/tmp` | `0771 shell:shell` | **B 的 fsgid=2000 是 group shell → `rwx`** | starter 的 fsgid 见下 |
| `/data/local/tmp/gl-shizuku.log`（parent 预建） | `0666 shell:shell` | child 预 exec fsgid=2000 可写 | 继承 fd1/fd2，写已打开 fd 不再做 DAC 检查 |

`adb shell` 身份：`uid=2000 gid=2000 groups=2000,1004,1007,1011,1015,1028,3001,3002,3003,3006,3009,3011`，
`CapInh=0 CapPrm=0 CapEff=0 CapBnd=0xc0 CapAmb=0`，`getenforce=Enforcing`，SDK=29。

> 说明：Route A 清零 `uid,gid,sgid,euid,egid,fsuid`（3 笔 zero8：C+4、C+16、C+24），
> **保留 fsgid=2000**。B 在 exec 前 fsgid=2000，可写 `/data/local/tmp` 与预建 log；
> `cap_bprm_set_creds` 在 exec 时把 `fsgid` 置为 `egid`（=0），因此 starter/app_process 的
> **fsgid=0**。Shizuku server 启动路径（APK smali 核对）不访问 `/data/local/tmp`、不创建文件/
> 本地 socket、不调用 `createTempFile`/`java.io.tmpdir`；其所需文件（apk、libs、boot jars）全部
> 是 world-readable。见 §2.5。若真机日志显示 server 需要写 shell-owned 目录，备选 A2 见 §5。

### 2.5 真实 `libshizuku.so` starter 行为（反汇编核对，sha256 `523d9eee…`）

- 参数解析：`strncmp(argv[i], "--apk=", 6)==0` → 取 apk 路径；`getuid()` 非 0/2000 → `exit 6`。
- uid==0 分支：
  1. cgroup 检查（`/acct`、`/dev/cg2_bpf`、`/sys/fs/cgroup`、`/dev/memcg/apps`，写 `<path>/cgroup.procs`；
     失败仅 `warn: can't switch cgroup`，非致命）；
  2. `ro.build.version.sdk` >= 29 → `access("/proc/1/ns/mnt", R_OK)` → `open` → `setns(fd, 0)`；
     **返回值被忽略**。Route A 下 starter 的 fsuid/fsgid=0 与 init 的 uid/gid 0 匹配，`access/open`
     成功，`setns` 因无 CAP_SYS_ADMIN 返回 EPERM，非致命；
  3. `getcon(&con)` 读 `/proc/self/attr/current` → `"u:r:shell:s0"`；
     `selinux_check_access("u:r:untrusted_app:s0", con, "binder", "call")` 与 `"transfer"`；
     任一失败 → `fatal: ...` + `exit 10`（§2.3 已证 ALLOW）；
  4. `info: starter begin` → `info: killing old process...` → 扫 `/proc/*/cmdline` 杀
     `shizuku_server`（当前设备无该进程；读失败也不致命）；
  5. 解析 apk（`--apk=` 已给则 `access(apk, R_OK)`，失败 `exit 7`）；
  6. `info: starting server...` → `fork()`：
     - 子进程：`setsid(); chdir("/"); open("/dev/null"); dup2(0/1/2);
       setenv("CLASSPATH", apk, 1);` 构造
       `argv = {"/system/bin/app_process", "-Djava.class.path=<apk>",
       "-Dshizuku.library.path=<dirname(apk)>/lib/arm64", "/system/bin",
       "--nice-name=shizuku_server", "rikka.shizuku.server.ShizukuService", NULL}`，
       `execvp("/system/bin/app_process", argv)`；
     - 父进程：`printf("info: shizuku_server pid is %d\n", child);
       puts("info: shizuku_starter exit with 0"); exit(0)`。

### 2.6 `ShizukuService`（APK smali，`base.apk` sha256 `6e273ab0…`）

- `main()`：`DdmHandleAppName.setAppName("shizuku_server",0)`，读 `shizuku.library.path`，
  `Looper.prepareMainLooper()`，`new ShizukuService()`，`Looper.loop()` 常驻。
- 构造：`PackageManager.getApplicationInfo("moe.shizuku.privileged.api")`（失败 `System.exit(50)`）→
  记录 manager uid；`FileObserver` 监听 `dirname(apk)`（inotify 需目录 read/search，`/data/app/...`
  0775 允许）；`e5.b()` 向 `IActivityManager` 注册 `registerProcessObserver` / `registerUidObserver`。
- 发送 binder 给 manager app：`ActivityManager.getContentProviderExternal("moe.shizuku.privileged.api.shizuku",
  userId, token, tag)`（provider 声明 `android:permission=INTERACT_ACROSS_USERS_FULL`；**uid 0 在
  `checkComponentPermission` 中 `appId==ROOT_UID` 直接 GRANTED**），随后 `IContentProvider.call("sendBinder", ...)`
  把 `IShizukuService` binder 交给 app（`shell→untrusted_app` binder call/transfer 由
  `appdomain→appdomain` 允许；binder `sender_euid = task_euid = 0` → app 判定 root 模式）。
- 全 APK smali 搜索：无 `/data/local/tmp`、无 `createTempFile`/`java.io.tmpdir`、无 `LocalSocket`/
  `ParcelFileDescriptor`；启动阶段无文件写入。

---

## 3. Route A 实现（`work/diag/shizuku/`，未改 `exploit/`）

### 3.1 链写序列与 pair 预算（11 对，9 用，2 空闲）

| 步骤 | 原语 | 目标 | 值/效果 | pair |
|---|---|---|---|---|
| probe（既有） | `gl_write` | `mm_b->total_vm` | 写回已知值并读 `/proc/<pid>/stat` 验证 | 10 |
| write1（既有） | `gl_write` | `random_table[5].data` | `mm_b+0x328` → 读 boot_id 得 B 的 `task` 指针 T | 0 |
| pid oracle（既有） | `gl_write` | `random_table[5].data` | `T+0x5F8` → boot_id BEFORE 校验 pid 字节 | 6 |
| pid zero8（既有） | `gl_write_zero8` | `T+0x5F8` | 0 → 清 pid+tgid，boot_id AFTER 必须 `00000000` | 1 |
| **cred oracle（新）** | `gl_write` | `random_table[5].data` | `T+0x7B0` → 读 boot_id 前 8 字节得 cred 指针 C | 2 |
| **cred zero8 #1（新）** | `gl_write_zero8` | `C+4`（4 字节对齐） | 0 → 清 `uid`、`gid` | 3 |
| **cred zero8 #2（新）** | `gl_write_zero8` | `C+16` | 0 → 清 `sgid`、`euid` | 4 |
| **cred zero8 #3（新）** | `gl_write_zero8` | `C+24` | 0 → 清 `egid`、`fsuid`（**不动 fsgid=C+32**） | 5 |
| cleanup（既有） | `gl_write` | `random_table[5].data` | 指向 `g_gl_page.base+0x700` 后永久 park | 9 |

未用 pair：7、8。所有 `s1_pair()` 调用均唯一，无 `PAIR-REUSE` 风险。

附带写（全部已核对落在无害字段）：
- write1：`random_table+0x148` 的 slot 地址写到 `mm_b+0x330 = mm->user_ns`（R9 既有行为，B 不退出，
  exec 子进程的 `mm_update_next_owner` 因 owner==B 直接返回，不触碰它；新 mm 由 `mm_alloc()` 重建）；
- cred oracle：slot 地址写到 `T+0x7B8 = task->comm[0..7]`（仅进程名变乱码；子进程 exec 后 comm 重置）；
- 三笔 zero8：`rb_erase` Case 1（`rb_left=rb_right=0`, `pc=addr-8`），`parent=addr-8` 非空，
  `__rb_change_child` 读 `addr+8`、写 `addr` 8 字节 0，无其它写；`pc` 低位 bit0=0（RB_RED）→ 无 rebalance。
- 4 字节对齐（`C+4`）分析：`parent = (C+4-8) & ~3 = C-4`；`parent->rb_left` 在 `C+12`（suid+sgid=2000/2000），
  `parent->rb_right` 在 `C+4`（uid+gid）；rbtree 的读写是普通 `ldr/str`，arm64 允许非对齐 normal memory
  访问（内核 `SCTLR_EL1.A=0`）；`rb_next` 的 `parent->rb_right == node` 比较为假，返回 `parent`。
  三笔目标值（`uid/gid`、`sgid/euid`、`egid/fsuid`）在写前均不是 waiter 指针（0x7d0/0x7d0000007d0），
  不会误走 `parent->rb_left == old` 分支。

### 3.2 B 的 cred 状态变化

| 字段 | 改前（B，设备/QEMU） | 改后（B，proof 时） | exec 后（starter/server） |
|---|---|---|---|
| uid | 2000 | **0** | 0 |
| gid | 2000 | **0** | 0 |
| suid | 2000 | 2000 | 0（`cap_bprm_set_creds` 置为 euid） |
| sgid | 2000 | **0** | 0 |
| euid | 2000 | **0** | 0 |
| egid | 2000 | **0** | 0 |
| fsuid | 2000 | **0** | 0 |
| fsgid | 2000 | 2000 | 0 |
| caps（inh/perm/eff/amb） | 0 | 0 | permitted/effective=0xc0（或 0）；CapBnd=0xc0 |
| security SID | shell | **shell** | **shell** |
| task->pid/tgid | 1097/1097 | **0/0** | 子进程为新 pid（HKIP 位已由 hkip_init_task 置 1） |

### 3.3 B 的 spawn hook（`gl_proof_signal` 写 proof 之后）

- 位置：`work/diag/shizuku/tools/ghostlock.c` 的 `gl_proof_signal()` 在写完 proof 文件后、
  进入 `for(;;) pause()` 之前调用 `shizuku_spawn_from_B()`（`#ifdef GL_SHIZUKU_STARTER`）。
- 路径来源：parent 在**任何 fork/groom 之前** `shizuku_resolve_paths()`：
  设备用 `popen("pm path moe.shizuku.privileged.api")` 解析 `package:<base.apk>`，并推导
  `<dirname>/lib/arm64/libshizuku.so`；也可由 host 预解析后经 `GL_STARTER_APK`/`GL_STARTER_BIN`
  环境变量传入（避免 gl 内 popen）；创建 `/data/local/tmp/gl-shizuku.log` 并 `fchmod 0666`；
  结果在 sh2 共享页创建后立即 `shizuku_publish_paths()`，B 在 state==2 时读取。
- B 侧：
  - 构造 `argv = {starter, "--apk=<apk>", NULL}`，`envp = environ`（B 继承 adb shell 的完整环境：
    `ANDROID_ROOT=/system, ANDROID_DATA=/data, ANDROID_RUNTIME_ROOT=/apex/com.android.runtime,
    BOOTCLASSPATH=..., DEX2OATBOOTCLASSPATH=...` 等）；
  - `shizuku_clone_vm(stack_top)`：裸 `svc #0` `SYS_clone(CLONE_VM|SIGCHLD, static_stack_top, 0,0,0)`；
    子进程返回点用 `mov sp,x1; br x9` 跳到 `shizuku_child_main`（不依赖 B 的栈帧/不复制页表）；
  - 子进程只做裸 syscall：`getpid` → `rt_sigprocmask(SIG_SETMASK, 空集, 8)`（B 在 harden 时屏蔽了所有信号）
    → `setsid` → `/dev/null` dup3 到 fd0 → 打开 `gl-shizuku.log` dup3 到 fd1/fd2 → 关闭 3..255
    → `execve(starter, argv, environ)`；失败写 `[shizuku] child: execve failed` 到 fd2 并 `exit_group(126)`；
  - B 以 `wait4(cpid, &status, WNOHANG)` + 100 ms `nanosleep` 轮询最多 10 s 回收 starter 父进程，
    打印 `[shizuku] B: starter reaped status=... exited=... code=... stage=... exec_errno=...`；
    随后 B 进入 `for(;;) pause()` **永不 exit/exec**（保持损坏 mm 不拆）。
- 进程树：R9 supervisor（subreaper）→ attempt(gl) → B（park）→ starter（exit 0，被 B reap）
  → app_process（starter 子进程，自己 setsid；starter 退出后由最近 subreaper=supervisor 收养；
  supervisor 只发心跳不杀进程；若 supervisor 被杀则改由 init 收养）。
- 父进程：proof 文件读取路径增加 `/data/local/tmp/proof-uid0.txt`；child status 打印
  `Uid/Gid/CapInh/CapPrm/CapEff/CapBnd`（Route A 构建）。

### 3.4 构建

重建全部生成物（`build/`、`initramfs/`、`logs/` 均不入库，从跟踪源码可复现）：

```bash
cd work/diag/shizuku
bash rebuild-qemu.sh      # -> build/ghostlock-qemu-routeA (da7332ea…)
bash rebuild-device.sh    # -> build/ghostlock-dev-routeA (cb503baf…)
bash build-initramfs.sh   # -> build/initramfs-routeA.cpio.gz（含 dummy.apk/init/starter）
bash run-routeA-qemu.sh routeA-qemu-r4 1800 1536
python3 check-routeA-log.py logs/routeA-qemu-r4.log   # 必须 RESULT: PASS
```

- QEMU 实验二进制：`work/diag/shizuku/build/ghostlock-qemu-routeA`（与 `ghostlock-scap-null`
  同设备形态 flags + `GL_CHAIN_ROUTE_A=1 GL_SHIZUKU_STARTER=1 GL_SHIZUKU_DEFAULT_APK="/dummy.apk"
  GL_SHIZUKU_DEFAULT_BIN="/starter"`；2026-12-27 起含 sink-lock 修复，sha256 `da7332ea089774e5…`）。
- 设备形态二进制（12-27 时仅本地编译校验、未推真机；**2026-12-29 已推真机复验**）：`work/diag/shizuku/build/ghostlock-dev-routeA`
  （`ghostlock-dev-unix-null` 全部 flags + Route A 两个宏；`strings` 无 `R9-TEST/GL_R9_TEST/GL_TEST_`，
  无独立 `/proc/kallsyms`/`/syms.txt` 字面，含 `pm path moe.shizuku.privileged.api` 与
  `%s/lib/arm64/libshizuku.so`）。

---

## 4. QEMU 预演结果

### 4.1 环境

- 内核：`build/kout-arm64/arch/arm64/boot/Image`（同设备源码编译，`hhee_enable=false` → HKIP
  走软件 bit 路径；QEMU 无 SELinux policy 加载；QEMU CapBnd 满 0x7fffffffff）。
- initramfs：`work/diag/shizuku/build/initramfs-routeA.cpio.gz`（`build/qemu-init` + 本实验
  exploit + `dummy-starter` + `dummy.apk`；用 `fakeroot` 重建了真实 `/dev/ttyAMA0`、`/dev/console`
  等设备节点）。
- dummy starter（`work/diag/shizuku/dummy_starter.c`）镜像真实 starter 的 uid 检查、`--apk=` 检查、
  `info:` 输出、fork/setsid/chdir/stdio 重定向；并额外打印自身凭据、`readlink(/proc/self/fd/1)`、
  HKIP 触发打开（`/exploit`、`/proc/self/stat`）及 server 子进程的凭据/HKIP 打开/存活证明。
- 运行命令：`work/diag/shizuku/run-routeA-qemu.sh routeA-qemu-r3 1800 1536`。

### 4.2 结果（日志 `work/diag/shizuku/logs/routeA-qemu-r3.log`，`check-routeA-log.py` → **RESULT: PASS**）

两次运行（`routeA-qemu-r2.log` 175 s、`routeA-qemu-r3.log` 321 s）均到达
`SERVER: alive after HKIP checks` 并停止；r2 中 starter 的 `info:` 行写入 guest 内
`/data/local/tmp/gl-shizuku.log` 未出现在串口，故 r3 让 dummy starter 先报告 fd1 指向再切到
`/dev/console`，把 starter 的完整输出收进 host 日志。r3 关键行（按时间顺序）：

```
[shizuku] resolve: apk=/dummy.apk (R_OK=0) bin=/starter (X_OK=0) log=/data/local/tmp/gl-shizuku.log (ok=1)
[gl] HKIP-PID0-COLLAT oracle rc=0 BEFORE=49040000-4904-0000-...
[gl] HKIP-PID0-COLLAT zero8 rc=0 AFTER=00000000-0000-0000-...
[gl] HKIP-PID0-VERIFY: pid bytes 00000000 rc=0 -> PASS
[route-a] oracle task->cred rc=0 boot_id=00a03399-f3ff-ffff-... cred=0xfffffff39933a000
[route-a] cred zero8 uid+gid=0 sgid+euid=0 egid+fsuid=0 (cred=0xfffffff39933a000)
[proof] hkip-gate open(/proc/self/stat)=4 errno=0 getuid=0 euid=0
[proof] open /tmp/proof-uid0.txt -> 4 errno=0
[proof] wrote path#0 (uid=0)
[shizuku] B: spawning starter bin=/starter apk=/dummy.apk log=/data/local/tmp/gl-shizuku.log
[shizuku] B: cloned child pid=10026
info: inherited fd1=/data/local/tmp/gl-shizuku.log
info: apk path is /dummy.apk
info: starter begin
info: uid=0 euid=0 gid=0 egid=0 pid=10026
info: getresuid=0,0,0
info: getresgid=0,0,0
info: Uid:	0	0	0	0
info: Gid:	0	0	0	0
info: CapEff:	0000007fffffffff
info: SigBlk:	0000000000000000
info: hkip-open /exploit -> 3 errno=0
info: hkip-open /proc/self/stat -> 3 errno=0
info: starting server...
info: shizuku_server pid is 10027
info: shizuku_starter exit with 0
SERVER: pid=10027 ppid=10026 uid=0 euid=0 gid=0 egid=0
SERVER: getresuid=0,0,0
SERVER: getresgid=0,0,0
SERVER: Uid:	0	0	0	0
SERVER: Gid:	0	0	0	0
SERVER: hkip-open /init -> 3 errno=0
SERVER: hkip-open /proc/self/stat -> 3 errno=0
SERVER: alive after HKIP checks
[gl] B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4 gate_errno=0 (parent shell-SID view)
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=1097
[gl] child status: Uid:	0	0	2000	0
[gl] child status: Gid:	0	0	0	2000
[gl] child status: CapInh:	0000000000000000
[gl] child status: CapPrm:	0000000000000000
[gl] child status: CapEff:	0000000000000000
[gl] child status: CapBnd:	0000007fffffffff
[shizuku] B: starter reaped status=0 exited=1 code=0 signaled=0 sig=0 stage=2 exec_errno=0
[gl] CLEANUP(bootid-restore): boot_id data -> 0xfffffff35bf98700 rc=0; parking for ever (no second attempt in this boot)
```

判定：
- 全程 `Kernel panic` / `Unable to handle` / `Internal error` / `BUG:` / `UID root escalation` /
  `GID root escalation` / `PAIR-REUSE` / `ABORT-` 计数均为 **0**；checker `RESULT: PASS`。
- B 的 `child status` 精确验证了 Route A 的 cred 字段：`Uid: 0 0 2000 0`（real=0, eff=0, saved=2000, fs=0）、
  `Gid: 0 0 0 2000`（real/eff/saved=0, fs=2000）、`CapEff=0`（B 自身未获得 caps，只有 exec 后按
  `cap_bprm_set_creds` 规则获得 permitted/effective=cap_bset）。
- B 的 `MARK_UID0 uid=0 euid=0 pid=1097` 与 `[proof] wrote path#0` 说明 shell 域（QEMU 无 SELinux，
  但路径/权限逻辑一致）下 B 能以 uid 0 写 stdout/proof；`getpid()` 仍为 1097 是因为
  `sys_getpid→task_tgid_vnr` 走 struct pid，而 HKIP 直接读 `task->pid` 字段（已清 0）。
- 子进程（starter，pid=10026）与孙进程（dummy server，pid=10027）都是**非零 pid + uid 0**，
  其 `hkip-open /exploit`（root-owned inode）与 `hkip-open /init` 均成功、无 `UID root escalation!`，
  证明 `hkip_init_task` 在 fork 时设置 HKIP 位、`prepare_creds`/`execve`/`commit_creds` 的 HKIP
  检查链路全部通过（QEMU 走软件 bit 写入；设备走 `hkip_hvc4`，见 §5-1）。
- `info: inherited fd1=/data/local/tmp/gl-shizuku.log` 证明 B 的 CLONE_VM 子进程已正确把
  stdout/stderr 切到 parent 预建的 log 文件后再 exec。
- QEMU 中 CapPrm/CapEff 为满位 `0000007fffffffff` 是 QEMU root 的 CapBnd 满所致；设备
  CapBnd=0xc0，exec 后最多为 `0xc0`（或 0），无 DAC_OVERRIDE/CAP_SYS_ADMIN，不影响本方案。
- `[shizuku] B: starter reaped status=0 exited=1 code=0 ... stage=2 exec_errno=0` 证明
  B 的 `wait4(WNOHANG)` 在 pid=0 下能正常回收 starter 父进程，`execve` 成功（exec_errno=0）。

---

## 5. 真机专有残余项与备选

| # | 残余项 | 离线论证 | 真机确认方式 |
|---|---|---|---|
| 1 | HHEE `hkip_hvc4` SET_BIT 对 B 派生的 uid0 子进程生效 | Image-hma `hkip_init_task` 在 `alloc_pid` 后调用 `hkip_hvc4(0xC6001050, bits, pid, true)`；与 init fork 根服务同路径，每次开机都会执行 | 若失败：execve 的 `prepare_creds` 返回 NULL，子进程被 HKIP SIGKILL，starter 不出现；日志会有 `UID root escalation!` / B 的 `starter reaped ... signaled=1 sig=9` |
| 2 | 真实二进制的 `selinux_check_access` 返回 0 | 设备 CIL 中 `appdomain` 含 `untrusted_app`/`shell`，`allow appdomain appdomain (binder (call transfer))`；`/proc/self/attr/current` 只读实测 `u:r:shell:s0` | 若失败：starter 打印 `info: selinux_check_access ...: -1` + `fatal: ...` 并 `exit 10` |
| 3 | 真实 `app_process`/ART/`ShizukuService` 以 uid0+shell+caps0xc0 启动 | 所有依赖文件 world-readable/executable；`shell→zygote_exec/system_file/system_linker_exec/system_lib_file` 允许；`BOOTCLASSPATH` 等环境由 adb shell 继承；`ShizukuService` 只用 binder/ContentProvider，不写文件 | 看 `gl-shizuku.log` 的 `info: shizuku_server pid is N` + `ps -A`/`logcat` 是否出现 `shizuku_server`；若 ART 失败会在 logcat 留错误 |
| 4 | 设备上 4 字节对齐 `gl_write_zero8` 无对齐 fault | arm64 内核 `SCTLR_EL1.A=0`，`__rb_change_child` 为普通 `ldr/str`；QEMU cortex-a76 已通过 | 若 fault 会 panic；因 `C+4` 的写前值可预期，真机日志会在 `[route-a] cred zero8 ...` 前后体现 |

**备选 A2（若真机发现 server 需要写 shell-owned 目录，如 `/data/local/tmp`）**：
只做 2 笔 zero8（`C+4` 清 uid+gid，`C+16` 清 sgid+euid），保留 `egid=fsuid=fsgid=2000`。
exec 时 `cap_bprm_set_creds` 会令 `fsgid=egid=2000`，server 仍可按 group shell 写 `/data/local/tmp`；
`uid/euid/fsuid` 在 exec 后仍为 0（`cap_bprm_set_creds` 设 `fsuid=euid`），binder `sender_euid=0`，
root 语义不变；代价是 `is_setid=true → AT_SECURE=1` 且 `getegid()=2000`（需真机确认无副作用）。
当前 A1 依据 APK smali 判定 server 不需要 `/data/local/tmp`。

**备选 B（不推荐）**：permissive；需先确认 HKIP 是否写保护 `selinux_enforcing`（`CONFIG_HKIP_SELINUX_PROT=y`），
且整机安全降级；仅作 A 不可行时兜底。

---

## 6. 真机执行前清单（待用户再次授权后才做）

1. 真机侧只读预检（可选）：`pm path moe.shizuku.privileged.api` 确认路径未变；`getenforce`；
   `ps -A | grep shizuku_server` 确认为空；`/data/local/tmp` 无旧 `.gl-boot-once`/`proof-uid0.txt`。
2. 清旧 marker + fresh boot + 塑形/precheck（沿用 RUNBOOK-R9，但把二进制换成本计划的设备构建，
   建议在 RUNBOOK 中先用 `pm path` 由 host 预解析并作为 `GL_STARTER_APK`/`GL_STARTER_BIN` 传入，
   避免 gl 内 popen）。
3. 运行期判定增加：`gl-shizuku.log` 中 `info: starter begin` / `info: shizuku_server pid is N` /
   `info: shizuku_starter exit with 0`；B 日志 `[shizuku] B: starter reaped ... code=0`；
   `ps -A | grep shizuku_server` 属主 root；`logcat` 中 `Shizuku`/`shizuku_server` 启动日志；
   `getenforce` 仍为 Enforcing；无 panic、boot_id 不变。
4. 失败保留日志不自动重试；按 exit code 6/7/10、execve EACCES、`UID root escalation!`、avc denied 定位。

---

## 7. 本次产物

| 路径 | 说明 |
|---|---|
| `work/diag/shizuku/tools/ghostlock.c` | exploit 实验副本（Route A 链 + starter hook；未改 `exploit/`） |
| `work/diag/shizuku/src/glstage.c` | 实验副本（`gl_write_zero8` 支持 4 字节对齐） |
| `work/diag/shizuku/dummy_starter.c` | QEMU 用 starter 替身 |
| `work/diag/shizuku/dummy.apk` | QEMU 用 `--apk=` 路径占位文件（22 B 文本） |
| `work/diag/shizuku/build/ghostlock-qemu-routeA` | QEMU 实验二进制（生成物；sha256 `da7332ea089774e5…`，含 sink-lock 修复） |
| `work/diag/shizuku/build/ghostlock-dev-routeA` | 设备形态二进制（生成物；12-27 记录 sha256 `cb503baf947d1114…`，含 sink-lock 修复，**2026-12-29 已真机复验**；磁盘上现为重编的 `1508b52f…`，A2 变体见 `handoff/RUNBOOK-SHIZUKU-ROUTE-A-PERM.md` §1） |
| `work/diag/shizuku/build/dummy-starter` | QEMU dummy starter（`-O2 -static` 可逐字节复现，sha256 `1c64292dce31ba0c…`；生成物不入库） |
| `work/diag/shizuku/build/initramfs-routeA.cpio.gz` | QEMU initramfs（生成物，不入库；sha256 `52a22c7f0e6b92b7…`） |
| `work/diag/shizuku/run-routeA-qemu.sh` / `check-routeA-log.py` / `build-initramfs.sh` | QEMU 运行/检查/打包脚本 |
| `work/diag/shizuku/rebuild-qemu.sh` / `rebuild-device.sh` | 从跟踪源码重建 QEMU / 设备二进制（`build/` 下产物不入库） |
| `work/diag/shizuku/logs/routeA-qemu-r4.log` | QEMU 运行日志（sink-lock 修复后，`RESULT: PASS`；每次重跑内容不同，sha256 不固定） |
| `work/diag/shizuku/logs/routeA-qemu-r4.check.out` | checker 输出（`RESULT: PASS`） |


---

## 8. 真机成功后 ~15 分钟 kernel panic 的根因与修复（2026-12-27）

### 8.1 现象与证据

2026-12-26 18:47:59 真机 Route A 成功（§9/runbook §9），约 15 分钟后（uptime 1754.09 s，
20:19:34 dropbox 记录）设备发生 `kernel_panic,fatal_exception`。dropbox 的
`SYSTEM_LAST_KMSG`（`/tmp/dropbox_dump.txt` 行 ~10527–11000）给出：

- 崩溃线程 `Comm:glown, CPU:2, pid 18544`（slot 0 的 O 线程），栈：
  `futex_lock_pi+0x77c → rt_mutex_cleanup_proxy_lock+0x9c → remove_waiter+0x214 →
  rt_mutex_adjust_prio_chain+0x1e4 (ldaxr w8,[x25]) → do_mem_abort → die → panic`；
  寄存器 `x19=owner W, x26=[x19+0x8A0]=W->pi_blocked_on, x25=[x26+56]=waiter->lock =
  0x77815b8780`（用户态地址，非伪造 fake_lock）。
- 同一时刻 CPU0 `pid 6328 Comm:suspend@1.0-ser` 正在
  `pm_suspend → freeze_processes → try_to_freeze_tasks → freeze_task+0x2b4`。

### 8.2 因果链

1. 设备进入 suspend，`freeze_task()` → `fake_signal_wake_up()` → `signal_wake_up(p, 0)` →
   `signal_wake_up_state()` **无条件置 `TIF_SIGPENDING` 并 `wake_up_state(TASK_INTERRUPTIBLE)`**
   ——不检查信号屏蔽字，因此阻塞所有信号也挡不住。
2. O 线程被从 `FUTEX_LOCK_PI(g_inner[k])`（`__rt_mutex_slowlock` 的 `TASK_INTERRUPTIBLE` 睡眠）
   唤醒，`signal_pending()` 为真 → `-EINTR` → `futex_lock_pi` cleanup →
   `rt_mutex_cleanup_proxy_lock` → `remove_waiter(inner, O_waiter)`。
3. `inner` 的 owner 是该 slot 的 W（`glwait`）。W 的 `pi_blocked_on` 仍指向 **W 内核栈上
   伪造/残留的 waiter**（CVE-2026-43499 的 `remove_waiter` 清的是 requeuer=main 的
   `pi_blocked_on`，不是 waiter=W 的）。W 此后在用户态自旋约 15 分钟，EL0 IRQ/异常
   `pt_regs` 帧已把该栈槽覆盖（dump 中 `x25=0x77815b8780`），PI chain walk
   `raw_spin_trylock(&lock->wait_lock)`（`ldaxr`）访问非法地址 → panic。
4. 根因一句话：**O 的 `FUTEX_LOCK_PI(inner)` 被 suspend freezer 的伪信号打断后，
   `remove_waiter(inner)` 沿着 W 的残留 `pi_blocked_on` 走了 PI chain walk，而该指针
   指向的 W 栈内存早已被覆盖。**

### 8.3 修复：sink-lock（`src/glstage.c`）

在 main 的 `sched_setattr(W)` walk 完成后（`struct gl_wait_slot` 新增 `walk_done`，main 在
`sched_setattr` 返回后立刻 `__atomic_store_n(&s->walk_done, 1)`；所有 park 路径在
`gl_park_waiter()` 也置位），W 在用户态自旋等待 `walk_done`，然后调用
`FUTEX_LOCK_PI(&g_target[k])` 一次（`gl_waiter_park()`）：

- `g_target[k]` 由 O 持有，O 正阻塞在 `g_inner[k]`（W 持有）上 → O→inner→W 死锁环。
- `futex_lock_pi_atomic` → `attach_to_pi_owner(O)` 建临时 pi_state；
  `__rt_mutex_start_proxy_lock` → `task_blocks_on_rt_mutex` **覆盖** W->pi_blocked_on 为
  栈上新的 rt_waiter；chain walk 发现 `rt_mutex_owner(inner)==W==top_task` → `-EDEADLK`；
  `futex_lock_pi` cleanup → `rt_mutex_cleanup_proxy_lock` → `remove_waiter(target)` 在
  **W 自己的上下文**执行 `current->pi_blocked_on = NULL`，临时 pi_state 被 put/回收。
- 此后 O 的 `remove_waiter(inner)` 看到 owner W 的 `pi_blocked_on == NULL` →
  `next_lock = NULL` → 不再走 chain walk（且即使 O 被再次打断也无害）。
- 仅当 `cmp_done==1`（CMP_REQUEUE_PI 已确认 -EDEADLK，即 O 确已阻塞在 inner 上）才执行；
  正常路径上 W 在 carrier 之后到 sink-lock 之前不做任何 syscall（只 `yield` 自旋），
  保证 main 的 walk 期间伪造 waiter 不被覆盖。
- `gl_owner` 额外阻塞全部信号（`sigfillset`）作为纵深防御，挡普通信号（`complete_signal`
  的 `wants_signal` 对全屏蔽线程返回 false）；但它挡不住 freezer 的伪信号，真正修复是 sink-lock。

### 8.4 验证

- QEMU 预演（`logs/routeA-qemu-r4.log`，`check-routeA-log.py` → **RESULT: PASS**）：
  9 次 walk 各打印一次 `[gl] W sink-lock(target)=-1 e=35`（`-EDEADLK`，即死锁检测与
  cleanup 均按预期走完），全链 starter/B_PROOF/child status/CLEANUP 正常，0 panic/0 ABORT。
- 设备二进制已按 §3.4 命令重编：`cb503baf947d1114a2169b93f371b5bc501f3bf13cc476c76b91a9244693741e`
  （1,353,192 B），`strings` 无 `GL_R9_TEST/GL_TEST_`；**尚未推真机**（当时 adb 无设备）。
- 真机复验要求：按 RUNBOOK §4 执行，成功后至少观察 >20 分钟（覆盖一次 suspend/灭屏），
  确认无 panic（`boot_id` 不变、`persist.sys.boot.reason.history` 无异常）。
