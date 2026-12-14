# 全量代码审查（只读）— 2026-12-14

> 审查对象：`exploit/src`、`exploit/tools`、`exploit/Makefile`、`scripts/`、`work/diag` 诊断代码。
> 审查方式：核心代码逐行阅读；141 个探针按清单分组，重点文件逐行，其余按“越界 / root 写 / 硬编码偏移 / 失败当成功”模式扫描。
> 本次审查**未修改任何代码或数据**。

---

## 0. 结论摘要

核心 `gl_write` 写原语、零符号 slide 捕获、pipe 字节写算术与设备 `Image-hma.kallsyms` 常量是自洽的；但“设备可交付路径”目前不可用，且多条失败路径会留下内核写副作用。

| 级别 | 数量 | 代表问题 |
|---|---|---|
| Critical | 7 | S2 回收顺序错、fail-closed 实际未关闭、cleanup 越界附带写、`init_cred` 污染、geom 校准不可用 |
| High | 12 | 设备构建缺 S2、第二段 spray 用错载荷、`mm->exe_file` 附带写、`GL_SLOTS` 无余量、校验脚本把 QEMU 当设备 |
| Medium | 10+ | armed pipe 无兜底、bytezero 重试账目、fd/pipe 预算、死宏、旧头文件 |
| Low | 7+ | status/文档过期、`-cpu max` 不一致、空扫描、注释错误 |

**建议：在 C1/C3/C4/C7 修复前，不要在真机上执行任何 `ghostlock-dev*` 二进制。**

---

## 1. Critical

### C1. S2 管道回收顺序错误，是 `S2-VERIFY-FAIL` 的机制级根因

`s2_reclaim_and_park()` 在目标块**已释放之后**才 `pipe()`（`exploit/tools/ghostlock.c:416-475`）。`alloc_pipe_info()` 首次分配 `kcalloc(16, 40)=640B`（`build/Code_Opensource/kernel/fs/pipe.c:646-680`），走 kmalloc-1k；本机 `slabgeom` 已实测 1k 缓存是 order-3（32 对象/页），所以 16/64 条 pipe 的 640B 数组会优先从刚释放的 32 KiB 块切出新的 1k slab。一旦发生，后续 `F_SETPIPE_SZ` 的 `kcalloc(256,40)=10KB` 落在 kmalloc-16k，就不可能再位于 S2，验证会稳定失败（与 r6/r8 连续失败一致）。若 1k 缓存恰有足够空闲槽则仍可能成功，但这条路径不受控，不能作为设备方案。

**修法**：pipe 创建 + warm write 全部移到释放窗口之前，释放后只做 `F_SETPIPE_SZ`（`fs/pipe.c:1069-1150`）。

### C2. S2 验证之前已盲写两个候选地址

`s2_verify_and_arm()` 先对 `S2`、`S2+0x4000` 各做一次 `gl_write`，之后才读回验证（`exploit/tools/ghostlock.c:339-347`）。当前 S2 放置本身就不可靠，这两笔写可能落在 1k slab 的其他对象或别人的分配上；未命中时没有任何回滚。建议先读回占位内容/加 owner 校验，再进行写重定向。

### C3. “fail closed”实际没有关闭，且留下悬空 `boot_id` oracle 与 armed pipe

- S2 失败分支打印 `refusing`，但只有 `GL_S2_VERIFY_ONLY` 才 `pause()`；full 构建会继续执行 write1（`exploit/tools/ghostlock.c:4336-4400`）。
- write1 已把 `random_table[5].data` 改成 `mm_b+0x328`；随后 HKIP 失败直接 `return 0`（`exploit/tools/ghostlock.c:4518-4535`），main 退出 → `PR_SET_PDEATHSIG` 杀死 parked 子进程 → mm 释放 → `boot_id` 的 sysctl data 永久指向已释放 mm。
- 同路径下 S2 若已 arm，进程退出会关闭 pipe，`anon_pipe_buf_release()` 对伪造的 `buf->page` 做 `put_page`/`__free_page`（`exploit/src/glstage.c:39-57`、`fs/pipe.c:129-143`），会把 slab 页还给 buddy。

**修法**：S2 不可用或 HKIP 失败时先恢复 `random_table`，并永久 park；所有错误路径统一走 cleanup；armed pipe 绝不关闭。

### C4. cleanup 的 `boot_id` 恢复写有 8 字节越界附带写

`sysctl_bootid` 是 `static char [16]`（`build/Code_Opensource/kernel/drivers/char/random.c:2120`）。恢复写 `value = &sysctl_bootid`，而 rb_erase 必然在 `value+8` 或 `value+0x10` 附带写（`include/linux/rbtree_augmented.h:163-200`）。`sysctl_bootid[8..15]` 是随机字节，几乎不可能等于 waiter 指针，因此走 `+0x10` 分支，**越过 16 字节数组写 8 字节**到相邻 .bss。

**修法**：改用一块专门的 0x18+ 字节 scrub 区作为 `value`，或放弃恢复写、改为明确的重启/停驻策略。

### C5. 附带写污染全局 `init_cred`；同一启动内二次成功会释放静态 cred

两次 cred 写的 `value=init_cred`，附带写落在 `init_cred+8/+0x10`（项目文档也记录为 `init_cred+8`）。`init_cred` 是所有内核线程共享的静态对象，污染会跨进程生效。子进程退出时 `exit_creds` 对 `real_cred`、`cred` 各 `put_cred(init_cred)`，usage 4→2；cleanup 的 `reboot()` 以 uid 2000 执行必然 EPERM（`exploit/tools/ghostlock.c:4648-4677`），只 park 本进程，**用户可再次运行**，第二次成功会把 usage 减到 0 并释放静态 `init_cred`。

**修法**：在二进制内做 boot 级一次性标记/拒绝二次执行，而不是依赖 reboot。

> 待核实：按上述推导 `init_cred+0x10` 会覆盖 euid 高位，但 QEMU 日志 `PROOF uid=0 euid=0` 与之矛盾。建议用 GDB 在 write2/write3 后读 `init_cred+8..0x20`，确认附带写精确落点后再决定修法。

### C6. `geom.c` 校准机制不可用且不安全，不能作为真机门禁

1. 载体 `poll()` 运行在独立 carrier 线程（`exploit/src/geom.c:61-93`），而 waiter 在另一个线程的栈上；跨线程复制永远到不了 waiter。
2. 即使命中，写入的 `waiter->lock = ctx->req_futex` 是**用户态 mmap 地址**，不是内核 `rt_mutex`，walk 会对用户地址 `raw_spin_trylock`（还可能触发 PAN）。
3. 读回检测假设 `poll` 会整块回拷，但 `do_sys_poll` 只 `__put_user(revents)`（`fs/select.c:929-980`）；`waiter_off+0x50` 是 8 的倍数，永远落不到 `revents`（偏移 6），所以“命中”永远表现为 MISS。这解释了 `geomtest-r1 hits=0`，范围不够只是第二重问题。
4. 子进程只杀 supervisor，不杀 grandchild（`exploit/src/geom.c:209-346`），每次探测都可能留下卡死的孤儿进程。

**修法**：不要继续把 `geom_calibrate()` 当作设备写阶段的安全门禁；设备 waiter 深度需要新的、同线程的检测方案，或接受静态值并明确风险。

### C7. `gl_write` 不校验触发结果，却返回“成功”

`sched_nice()` 的返回值只打印不检查；载体 `gl_carrier_send` 的返回值也被忽略（`exploit/src/glstage.c:234-241, 437-442`）。设备上若 SELinux/seccomp 拒绝 `sched_setattr`，或 mcast 返回 EFAULT，walk 根本没跑，`gl_write` 仍返回 0；后续 cred 链没有独立校验，会带着“成功”继续。

**修法**：`sr != 0` 或载体明显失败时返回 -1。

---

## 2. High

### H1. 设备目标缺少 S2 集成，HKIP 必然 fail closed

`ghostlock-dev-unix-nosym`、`ghostlock-dev-nosym`、`ghostlock-dsym` 都定义了 `GL_HKIP_PID_ZERO`，但没有 `GL_S2_INTEGRATION`（`exploit/Makefile:203-204, 213-214, 244-245`），`gl_bytezero` 永远未初始化 → 打印 `HKIP-BYPASS-UNAVAILABLE` 后返回。也就是说**当前没有一个设备二进制能完成提权**，而 C3 还会在返回前留下 oracle。

### H2. 第二段 order-3 spray 发送的是 marker，不是 fake page

`aligned_payload = payload` 指向的是 `0x41` 填充缓冲，fake page 在 `g_xattr_payload`（`exploit/tools/ghostlock.c:3040, 4074-4078`）。若首轮 tight spray 未命中，第二段会用错误内容占据目标 32 KiB 块，随后 walk 直接 panic。

**修法**：改为 `send_burst(g_xattr_payload)`，或在 AF_UNIX 构建里删除这段。

### H3. write1 的附带写破坏 `mm->user_ns` / `exe_file`

`value = mm_b+0x328`，附带写落在 `mm+0x330`（user_ns）或 `mm+0x338`（exe_file）。后者在子进程退出 `set_mm_exe_file(mm,NULL)` 时会被 `fput` 一个伪指针，存在延迟崩溃/数据破坏风险。QEMU 暂未炸不等于设备安全。

### H4. `GL_SLOTS=8` 没有余量

`exploit/src/glstage.c:36`：full 链正好 8 次 `gl_write`（probe 1 + S2 redirect 2 + bytezero 1 + cred 3 + cleanup 1）。任何候选重试、额外诊断写或 S2 第二候选都会回绕到 slot 0，而旧线程仍在运行，正是注释里记录过的 `CMP_REQUEUE_PI` 失败条件。建议直接提到 16/32。

### H5. `GL_HKIP_PID_ZERO_DIRECTMAP` 的 4 GiB 对齐地址可能未映射

`exploit/tools/ghostlock.c:4492-4517` 用 `mm & ~0xffffffff` 当 `value`，但线性区基址是 1 GiB 对齐随机化的，该地址可能落在 direct map 之外；rb_erase 会解引用 `parent`，直接 fault。progress-A 已记录该风险，不应把它当主路径。

### H6. `ksnitch` 搜索窗口固定 2 GiB，设备 8 GB 会漏 mm

`KS_LINEAR_SIZE=0x80000000`、`want_span` 计算（`exploit/tools/ksnitch.c:351-355, 683-710`）只扫 2 GiB。设备 RAM 8 GB，mm_struct 完全可能落在 2 GiB 以上；应读取 `/proc/meminfo` 或至少扩大到设备物理内存上限。

### H7. `verify-offsets.py` 用重建内核偏移，却宣称 “device values”

`EXPECT` 里的 pid 0x6f0 / real_cred 0x8a0 / cred 0x8a8 / pi_* 0x974... 全是 QEMU 重建布局；设备值是 0x5F8 / 0x7A8 / 0x7B0 / 0x87C...。脚本仍打印 “all critical layouts verified against device values”（`scripts/verify-offsets.py:64-77, 183-194`）。这是项目已经踩过的坑的翻版，会直接误导设备偏移核对。

### H8. `gen-target.py` 把 QEMU System.map 写进声称设备事实的头文件

`scripts/gen-target.py:15, 61-66` 用 `build/System.map - BASE` 覆盖 `exploit/include/target_hma_al00.h`。该头文件的 `SYM_*` 是重建内核值（如 `SYM_INIT_CRED=0x23830c0`，设备为 `0x3354060`），`TASK_*` 也是 0x6f0/0x8a0 系列。任何按 README 流程重跑后，头文件会继续把 QEMU 当设备。

### H9. `measure-carriers.py` 深度方向符号反了；`stamp.c` 又反一次

`scripts/measure-carriers.py:143-200` 用 `mcast_lo-(waiter_depth+0x50)`，正确应为 `mcast_lo-waiter_depth+0x50`；`reach` 判据也用了 `waiter_depth+0x60 <= mcast_lo`。生成的 `exploit/include/carriers.h` 因此把 prio/lock/task 放在 0x40/0x58/0x60（实际应约 0xe0/0xc8/0xd0）。`exploit/src/stamp.c:43-87` 又用 `prio + (PRIO-LOCK)` 推导 lock，方向同样反了。`work/diag/ecarrier/scan.py` 的载体判据反而是对的，说明两套工具不一致。

### H10. S2 子进程生命周期与 fd 继承

`s2_spawn()`（`exploit/tools/ghostlock.c:211-241`）的子进程没有 `PR_SET_PDEATHSIG`，父进程崩溃后会永久留下 64 条 1 MiB pipe；同时它 exec 后继承父进程全部（未设 CLOEXEC 的）S1 socketpair fd，再执行自己的 `setup_sockets()`，在设备 fd 硬限制下很容易 EMFILE。另外 `child_close_inherited_fds()` 只扫到 1023（`exploit/tools/ghostlock.c:1112-1116`），RLIMIT 更高时漏关。

### H11. cred 链结束后误调用 `gl_escalate`

`exploit/tools/ghostlock.c:4708-4712`：`wok` 在 `GL_CHAIN_CRED` 里是 write1 的返回值，成功即 0，于是必定执行 `gl_escalate(core_pattern=0, gadget=0, ...)`。QEMU 日志每轮都有 `[gl] escalate rc=-1`。设备上若 `/proc/sys/kernel/core_pattern` 读取失败，`gl_escalate` 会跳过错配检查并 fork 一个故意 SIGSEGV 的进程。

**修法**：在 `GL_CHAIN_CRED` 构建里编译掉这段。

### H12. `device-run.sh` 推送并执行的是无法完成链路的二进制，且参数格式错误

`scripts/device-run.sh:57-64` 固定推 `ghostlock-dsym`（无 S2、无 CHAIN_PROBE），运行时把两个地址作为**一个含逗号的 argv** 传入，`ghostlock` 会因 `argc < 3` 直接 usage 退出；脚本还在 `--push` 分支无条件执行写操作，只在注释里写“需要许可”。

---

## 3. Medium

| 主题 | 事实与影响 |
|---|---|
| armed pipe 无兜底 | `gl_bytezero` 之后任何 `return`/`exit` 都会 close pipe → `put_page` 内核页（`exploit/src/glstage.c:120-162`）。建议 arm 成功后所有退出路径改成 park。 |
| bytezero 重试账目 | `gl_bytezero_init` 清零 `nrbufs/next_lock`，候选重试时既没有重算已入队 buffer，也没有第二把锁；计划中的“另一候选重试”实际不可用。 |
| pipe 参数漂移 | 当前源码 `GL_S2_PIPES=64`（`exploit/tools/ghostlock.c:141`），但 `s2v-r8` 日志仍是 `16/16`，说明结论来自旧二进制；64 条 pipe 会进一步放大 1k/16k 抢块与内存压力。 |
| cleanup 的 slide 依赖 | `bootid = GL_LINK_SYSCTL_BOOTID + g_cap_slide`；若 capture 失败但 kallsyms 路径仍让 cred 链跑起来，`g_cap_slide=0` 会写未重定位地址，rb_erase 解引用可能 fault。应显式要求 `g_cap_slide != 0`。 |
| 编译宏失效 | `GL_TASK_PID_OFF`、`GL_HKIP_ONE_WRITE`、`GL_CAPTURE_MODE` 在代码中无任何使用；Makefile 里的 `-DGL_TASK_PID_OFF=0x5f8` 实际不起作用（真正生效的是默认 `GL_TASK_HKIP_INDEX_OFF=0x5F8`）。 |
| 设备 offset 头文件 | `exploit/include/target_hma_al00.h` 的 `TASK_*`/`CRED_*` 仍是重建内核值，`credpwn.c`/`privup.c` 仍按 0x8a8/0x6f0 写；设备上运行会打 `pi_blocked_on` 等字段，直接 oops。 |
| 工具重复实现 | `exploit/tools/mm_reclaim_probe.c` 是 1650 行的旧 groom 副本（xattr/3776B/0x318），与 `ghostlock.c` 已分叉；用它得到的结论不能直接代表当前链路。 |
| 永久自旋/泄漏 | 每次 `gl_write` 留下 1 个 park owner + 1 个 `yield` 自旋 waiter，且永不回收（`exploit/src/glstage.c:234-261`）；设备上多条自旋会持续占 CPU。 |
| 写原语假设 | `page_struct_for`/`bz_pg` 用编译期 `PAGE_OFFSET/VMEMMAP`，没有运行时校验；至少加一个“PG(page) 读回 page->flags”的自检。 |
| mcast 载体 | 第一次 carrier 调用在 futex 之后先 `socket()` 再 `setsockopt()`，虽然 setsockopt 的复制仍是最后一次写，但与注释“最后一次 syscall”不符，且 socket 失败/分配竞争未处理。 |
| fd 预算 | 512 socketpair = 1024 fd，加上 S2 子进程再建 1024 fd；PLAN §7.5 已指出 `pipe-user-pages-soft`/RLIMIT 风险，代码没有运行时探测硬限与 `F_GETPIPE_SZ` 自检。 |

---

## 4. Low / 构建与文档卫生

- `scripts/status.sh:36-53` 仍写着“唯一阻塞：mm 永不释放”和“reclaim 未完成”，与 `notes/CURRENT-STATE.md` 完全相反。
- `scripts/run-qemu.sh` 用 `-cpu max` 且没有 `hhee_enable=false`，与 `run-exploit.sh` 的 `-cpu cortex-a76 hhee_enable=false` 不一致。
- `scripts/qemu-init.c` 的 `glargs` 末尾 NUL 修复是正确的（`143-150`），但 `cat("/proc/config.gz")` 会把压缩二进制直接灌进串口日志。
- `scripts/kallsyms-extract.py:103-104` 有一个 `for ...: pass` 的空扫描（最多约 100 万次空转）。
- `notes/` 实际 13 份而 `INDEX.md` 声称 9/10 份；`check-docs.sh` 只在 >12 时 WARN，不失败。
- `exploit/src/glstage.c` 注释仍说设备会随机化 `CONFIG_RANDOMIZE_MEMORY`，与 progress-A 09:20 的结论矛盾（x86 专属）。
- README/`status.sh` 说偏移回归 110/110，脚本实际检查数约 122。

---

## 5. 已确认正确、可以保留的部分

- `gl_write` 的 rb_erase 语义与内核源码一致：`rb_right=0`、`rb_left=target`、`__rb_parent_color=value` 走单子节点分支，先写 `*(target)=value`，再在 `value+8/0x10` 附带写（`include/linux/rbtree_augmented.h:163-200`）。QEMU 的 WRITE-LANDED/PROOF 证据可信。
- 设备常量全部与 `work/ota/Image-hma.kallsyms` 一致：`rt_sched_class=0xffffff800a35b430`、`init_cred=...b3d4060`、`random_table=...b662220`、`empty_zero_page=...b873000`、`hkip_*`、`sysctl_bootid=...ba01174`。
- pipe 字节写算术正确：`write(4096)` 跳过 merge，`write(off)` 产生 `offset=0,len=off`，重定向后 `write(4)` 在 `off` 处合并；`off∈[1,4092]` 的边界也正确。
- `work/diag/ecarrier/scan.py` 的 E 载体判据 `0x1f0 <= D_c <= 0x1f0 + L - 0x58` 与 `GL_WAITER_OFF=0x98` 的推导一致。
- 零符号链的 `slide = leaked - GL_LINK_RT_SCHED_CLASS`、五个派生地址的链路自洽，`GL_NO_KALLSYMS` 下确实没有可打开的符号路径。

---

## 6. 建议修复顺序

1. **C3 / C1**：让 S2 失败真正 park，所有退出路径统一 cleanup；把 pipe 创建移到丢弃之前，只在丢弃后 `F_SETPIPE_SZ`。
2. **C4 / C5**：cleanup 改用专用 scrub 区，或在 `g_cap_slide==0` 时拒绝 cleanup；在二进制内实现“同一 boot 只允许一次 cred 交换”。
3. **C7 / H1**：`gl_write` 校验 `sched_setattr` 与载体结果；给设备目标补 `GL_S2_INTEGRATION`，否则不要产出“设备可执行”二进制。
4. **H2 / H3**：第二段 spray 改用 fake page；评估 write1 附带写对 `mm->exe_file` 的影响。
5. **C6**：明确 `geom.c` 不作门禁；设备 waiter 深度改用同线程、可观测的新方案，或只接受静态值并 fail-closed。
6. **H7 / H8 / H9**：统一“QEMU 值”和“设备值”的来源，禁止 `gen-target.py` 覆盖设备头；修正 `measure-carriers.py`/`stamp.c` 的方向错误，或标注“仅 QEMU 旧实验”。
7. **工具链清理**：`status.sh` 重写、`device-run.sh` 修参数/二进制、删除/标注死宏；把 QEMU-only/root-only 工具与设备探针分目录，避免误上真机。

---

## 7. 探针工具分组说明（141 个文件）

| 分组 | 代表文件 | 风险/结论 |
|---|---|---|
| QEMU 旧栈/戳记实验 | `stack_A_v2..v10.c`、`stamp_chain/proof/reach/same_thread.c`、`trigger_test.c`、`selfmutex.c`、`selfref_test.c` | 硬编码 QEMU `0x380/0x3870`；`stamp_chain` 默认 poison lock `0xdead0000dead0000`，命中即 panic；不可上真机。 |
| 旧提权/别名实验 | `credpwn.c`、`privup.c`、`alias_test.c`、`full_chain.c`、`rb_write.c`、`tree_erase.c`、`kread.c`、`wr_proof.c` | 使用重建内核偏移（0x8a8/0x6f0）或线性别名；只能在 QEMU root 下使用，设备上会打错字段/panic。 |
| 内核 oops/panic 探针 | `oops_*`、`pan_test.c`、`multi_oops.c`、`stack_leak.c`、`uid_test.c` | 以 root 身份写 `/proc/sys/kernel/panic_on_oops=0`；设备上即使失败无副作用，但不应作为“只读”探针分发。 |
| mm/slab groom 探针 | `mm_reclaim_probe.c`（1650 行）、`groom_probe*.c`、`mm_slab_*.c`、`mm_ref_test*.c`、`min_release.c`、`order3_reclaim.c` | 与 `ghostlock.c` 重复/分叉；结论只对 QEMU 当前构建成立。 |
| 设备侧探针 | `erec_carrier.c`、`mcarr_probe.c`、`mcast_reach.c`、`pipe_dev_probe.c`、`bpf_dev_probe.c`、`bpfmap_probe.c` | 前三个只建 socket/carrier；后三个会创建 BPF map/pipe（临时内核分配，不算严格只读），但无持久写。 |
| 其余小探针 | `cap_audit.c`、`dev_*.c`、`fork_stress.c`、`geo_*.c`、`layout_probe.c` 等 | 多为一次性诊断，未见统一清理与退出码约定；建议归档而非继续维护。 |

> 详细逐文件结论可按需展开；本次报告优先覆盖会影响真机安全与链路正确性的部分。
