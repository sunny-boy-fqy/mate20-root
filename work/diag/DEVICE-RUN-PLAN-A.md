# 真机执行计划（2026-12-14 修订；**当前状态：BLOCKED，真机零操作**）

> 二进制：`exploit/build/ghostlock-dev-unix-nosym`
> sha256 `18ce18d0696c9faa9f71afb109b4f034edb130cac1dd7efeb8bbd469eba8bf67`（2026-12-14 23:1x 全部重建，
> mcast 载体 `GL_WAITER_OFF=0x58`（M1 订正，`_Static_assert` 钉住）、`GL_PAIR_COUNT=11`；
> 另含 **`--carrier-only` 零写预检模式**（`./gl <start> <end> --carrier-only`：只建 futex 线程 +
> 载体 syscall + park，不 groom、不 `gl_write`、不 `sched_setattr`；QEMU 冒烟 PASS）；
> **不含可达的 S2/bytezero/cleanup 链写**——P0-2 的编译期门禁使 `s2_verify_and_arm()` 恒返 -1，链写被 GCC 判为不可达（§0.7）；
> `strings | grep -cE '^/proc/kallsyms|^/syms.txt'` = **0**（零符号源）
> QEMU 证据：**`work/logs/t2-full-r6.log`**（S2-VERIFY-OK + bytezero + PROOF + CLEANUP，无 panic）。
> `work/logs/scap-drain-r3.log` 是**早期 QEMU 位图写 + AF_UNIX/xattr 介质**的运行，不能当"设备形态证据"。
> 审查后修订：先修完下面 §0 的 5 条门禁，才允许讨论执行。

## 0.5 CRITICAL 更正（2026-12-14 19:30，源码级核验）：S2 不是 slab，没有 kmalloc-16k

前一版计划（以及 `exploit/tools/ghostlock.c` 里 S2 的注释）把第二段 groom 的落位描述成
"两条 1 MiB pipe 的 `kcalloc(256,40)=10240` 从 **kmalloc-16k** 拿两个 16 KiB **对象**"。**错**：

- `include/linux/slab.h:240-247`：`CONFIG_SLUB` ⇒ `KMALLOC_SHIFT_HIGH = PAGE_SHIFT+1 = 13`
  ⇒ `KMALLOC_MAX_CACHE_SIZE = 8192`；`mm/slab_common.c:1106` 只建 3..13 号 cache
  ⇒ **最大 cache 是 kmalloc-8k，kmalloc-16k 从不注册**（`/proc/slabinfo`、`/sys/kernel/slab`
  里都没有它，任何计数永远读不到）。设备 config 同样是 `CONFIG_SLUB=y`、`# CONFIG_SLAB is not set`。
- `fs/pipe.c:1116` 的 10240 B > 8192 ⇒ `mm/slub.c:__kmalloc` 走 `kmalloc_large()` ⇒ 页分配器，
  `get_order(10240)=2` ⇒ **一个 16 KiB order-2 页**。
- 因此正确机制是：被丢弃的 32 KiB order-3 块被 **buddy 拆成两个 order-2 半块** `S2`/`S2+0x4000`，
  两次 `F_SETPIPE_SZ` 的 bufs 数组各占一半。候选地址不变，但落位证据**不能**用 slab 计数。
- 旧代码的 `S2-GUARD-FAIL: ... new_kmalloc16k_slabs=-1` 是**恒真**的死门（不是概率、不是缺 sysfs），
  已删除；现在的门槛是"resize 真的分配了 bufs 数组"，落位由
  `gl_write(cand, PG(cand))` 重定向 `buf[0].page` 后 `read(4095)` 读回 `word0 == PG(cand)` 自证
  （见 `s2_verify_and_arm()`）。设备上同样适用：不写空口无凭的地址。

## 0. 执行前门禁（缺一不可，全部不满足）

| # | 门禁 | 现状 | 依据 |
|---|---|---|---|
| G1 | **载体/waiter 栈几何已确定性标定** | 🟡 设备静态已完成：用 **setsockopt MCAST_*_SOURCE_GROUP** 载体，**`GL_WAITER_OFF=0x58`**（M1 订正，D_c=0x248）、L=0x108（`work/diag/E-CARRIER-CANDIDATES.md`）；搬运 QEMU 已跑通（erec），**mcast 载体本身仍只在静态/指令层验证过** | 载体已定为 **setsockopt `MCAST_*_SOURCE_GROUP`**：逐帧反汇编（见 `E-CARRIER-CANDIDATES.md`）
得 `D_c=0x60+0x40+0x30+0x1b0−0x38=0x248`、`D_W=0xa0+0x220−0xd0=0x1f0` ⇒ **`off=0x58`**，
并由 `exploit/src/glstage.c` 的 `_Static_assert(GL_WAITER_OFF == 0x58u)` 编译期钉住；
`src/geom.c` **未链入任何设备目标，不得作为门禁**（GEOMETRY §7 的 `0x460/0x480` 推导已作废） |
| G2 | **HKIP 绕过在真机可用** | 🟡 已改用 pid=0；`gl_bytezero` 已移植；lead 已核实 `bz_pg()` 编译期常量在真机正确（`RANDOMIZE_MEMORY` 是 x86 专属、华为 `virt_to_page` 用编译期常量） | 真机 `CONFIG_HHEE=y`：三张 hkip 位图是只读+监控页，EL1 直写 fault ⇒ `PANIC_ON_OOPS`。已删掉位图写，改 `task+0x5F8` 置 0 的路径（`GL_HKIP_PID_ZERO`）；但 rb_erase 只能写 8 字节指针，做不到"4 字节清零"，需路线 B 的管道字节写提供 `gl_bytezero()`。**未链接后端时二进制会打印 `HKIP-BYPASS-UNAVAILABLE` 并拒绝换 cred（fail-closed）** |
| G3 | `mm->total_vm` 偏移 | ✅ 已修 | 真机 `task_vsize` 反汇编 `ldr x8,[x0,#200]` ⇒ `total_vm` 在 mm+**0xC8**（0xB8 是 hiwater_rss）。已参数化 `GL_OFF_MM_TOTAL_VM`，设备目标传 0xC8 |
| G4 | 真机从未执行过该二进制 | ⚠️ 事实 | 真机写阶段 0/4；本二进制只在 QEMU 跑过。QEMU 全日志 `hhee enable = 0`（软件回退），**不能代表真机** |
| G5 | 成功后清理/重启纪律已就位 | ✅ 已实现（与旧计划不同，见 §5） | `GL_DEVICE_CLEANUP`：成功后把 `random_table[5].data` 指向**自有页**并 park，不 reboot；§5 已改成实际行为与理由 |

## 1. 它在设备上会做什么（全部 uid 2000）

| 步 | 动作 |
|---|---|
| 1 | KernelSnitch 泄漏 `mm_struct`（≤3 次重试） |
| 2 | 无特权 groom（720 子进程 + 576 压舱 + 13 预填 + 冻结 + drain）丢弃该 mm 的 order-3 slab |
| 3 | 4096 条 32448B AF_UNIX 报文重占该 32 KiB，载荷 = 假 rt_mutex / waiter / fake task |
| 4 | **第一次内核写**：写 `mm+0xC8`（total_vm），用 `/proc/<pid>/stat` vsize 验证 |
| 5 | 逐条 `recv(MSG_PEEK)`（命中即停、不消费）→ 读 `FT.sched_class`（载荷 +0x1550）→ slide |
| 6 | `反转录符号 = 链接时值 + slide`：random_table / init_cred / empty_zero_page |
| 7 | 链写：`random_table[5].data = mm+0x328`（读 boot_id 得 task）→ **HKIP pid 归零（待 B）** → `task->real_cred/cred = init_cred` |
| 8 | 子进程 uid 0，**打印 `PROOF: MARK_UID0` 到控制台**（写文件不作为判据，见 §2） |

## 2. 成功判据（修订）

**只认控制台** `PROOF: MARK_UID0 uid=0 euid=0 pid=...`。原因：SELinux 域变 kernel 后写
`/data/local/tmp` 大概率被拒，父进程也只读固定路径 —— 旧计划里"proof 文件 + adb cat"不可作为判据。

## 3. 失败模式与代价（数字修订）

| 模式 | 概率 | 现象 | 代价 |
|---|---|---|---|
| A. groom 未丢弃 / 丢弃后块被别人接走 | QEMU 实测：`gl-unixprobeq` r24–r32 **5 命中 / 4 panic = 5/9**（旧计划误写 5/7） | 第一次写打到别人对象 → panic 重启 | KASLR 重随机，整轮重来 |
| B. 泄漏失败 | 单次 ~1/3，3 次 ≈4% | 干净退出 | 立刻重跑 |
| C. 链中某笔写失败 | 低（若 G1/G2 未满足则 100%） | 可能 panic | 重启 |
| D. 栈几何错（G1 未解决） | **必然** | 第一次写处 `raw_spin_trylock` 野指针 → panic | 重启 |

QEMU 的 `discard guard`（slab 计数判定）在真机读不到 slabinfo，自动失效 ⇒ 真机失败就是 panic。

## 4. 对手机的影响

- 会 panic 重启 1–N 次；每次 slide 作废；
- 内核全局状态修改（重启恢复）：hkip 位图（若走位图路径）、`random_table[5].data`、
  目标进程 cred；另外**附带写**：hkip 两笔位图会置/清前后约 40 个 pid 的位、
  `empty_zero_page+8` 被写坏、`init_cred+8` 被写坏、write1 附带把 `mm->user_ns` 写成
  random_table 槽地址（都会随重启消失，但可能引发额外 panic）；
- 约 130 MB 内核内存（进程/报文退出即释放）。

## 5. 成功后的清理与重启（**已按实际实现改写**，M3 订正）

实际实现（`gl_park_safe()`，`GL_DEVICE_CLEANUP`）：链末**不再**把 `random_table[5].data` 写回
`&sysctl_bootid`，而是写向**我们自己的 S1 页**（scrub 区，`base+0x2000`，≥0x18 字节），然后
进程永久 `pause()`（不 reboot、不 exit）。
- 为什么不写回 `&sysctl_bootid`：`rb_erase` 的附带写落在 `value+8`，把 16 字节静态数组
  `sysctl_bootid` 当 value 会越界写 .data；指向自有页则附带写落在自己页内，boot_id 读到我们
  的字节（无害），也不存在"指向活子进程 mm 的悬空指针"。
- 为什么 park 而不重启：重启需要 root/CAP_SYS_BOOT（设备上拿不到），park 同时满足
  "同一启动禁止二次成功"（进程不再进入第二次写）。
- 因此 §5 旧文的"写回 + 立即重启"**不是**当前行为，别再按旧文验收。

1. ~~链末写回 `random_table[5].data = &sysctl_bootid`~~ → 改为指向自有页（见上）；
2. ~~立即 `reboot(RB_AUTOBOOT)`~~ → **不 reboot**：实现改为写完恢复写后永久 `pause()`；
   理由：设备上 uid 2000 拿不到 `CAP_SYS_BOOT`，而 park 已满足"同启动禁二次成功"；
3. **禁止同一启动内二次执行**：第二次 `put_cred` 会把静态 `init_cred` 当 slab 释放 → 崩；
   该限制由二进制内的 boot-once 标记强制（`REFUSE` 后 park）。

> 结论：`GL_DEVICE_CLEANUP` **已启用**（4 个设备目标传了 `-DGL_DEVICE_CLEANUP=1`；`ghostlock-devprobe` 是纯探针变体、不带该宏），
> QEMU 日志已跑出 `[gl] CLEANUP(bootid-restore): … rc=0; parking for ever`
> （`work/logs/m2-run-r1.log:1395` 是**改名为 `bootid-restore` 之后**的证据；更早的
> `t2-full-r6.log` 里同一调用打印的仍是旧串 `CLEANUP(post-chain)`）。§5 旧文的"立即重启/未实现"作废。

## 6. 执行方式（**门禁全部通过后**才可用）

```bash
# 二进制需要两个参数（main 在 argc<3 时打印 usage 并 return 2）
adb push exploit/build/ghostlock-dev-unix-nosym /data/local/tmp/gl
adb shell 'chmod 755 /data/local/tmp/gl'
adb shell 'cd /data/local/tmp && ./gl 0xffffffc000000000 0xffffffc080000000'
# 判定只看控制台的 PROOF: MARK_UID0；随后立即重启
```

## 7. 批准范围建议

只批准上面一条命令的一次尝试；不批准 `adb root`、分区/刷机/`adb remount`；失败重启后先汇报再问下一步。

## 0.6 S2 落位机制实测结论（2026-12-14 20:2x，`work/logs/s2v-r18.log`）

**QEMU 已达成 `S2-VERIFY-OK`**（不是概率传闻，是读回自证）：

```
[s2] buddy before resize: order2=165 order3=132 order4=97 order5=60
[s2] resized 16/16 pipes to 4 MiB (order-4 bufs)
[s2] buddy after resize:  order2=165 order3=130 order4=80 order5=61
[s2] HIT cand0: pipe12 word0=0xffffffbfa5638400 == PG(0xffffffe958e10000)
[s2] VERDICT: S2-VERIFY-OK candidate0 bufs=0xffffffe958e10000 pipe=12
[s2] bytezero arm rc=0 remaining=1
```

失败史与机制（不要再走前两条路）：
- 1 MiB pipe（10240 B ⇒ **order-2**）：64 次请求 0 命中（s2v-r16）——order-2 请求先吃 pcp/order-2 链表；
- 2 MiB pipe（20480 B ⇒ **order-3**，与被丢弃块同阶）：64 次请求仍 0 命中（s2v-r17），buddyinfo
  `order3 161→96 / order4 88→89` ⇒ 被丢弃的 32 KiB 块在 `__free_one_page()` 里与空闲 order-3
  buddy **合并成 order-4**，根本不在 order-3 链表；
- **4 MiB pipe（40960 B ⇒ order-4）**：拿到合并后的 64 KiB 块，`pipe->bufs = S2 & ~0x8000`
  （64 KiB 基址），第 **13** 条（pipe12）命中。候选 `base` 与 `base+0x8000` 都在同一 64 KiB 块内，
  后者在合并情形下只是 bufs 数组 offset 0x8000 处的未使用条目（数组 40960 B），写入无害。

### 设备侧硬阻塞（G2 的新增门禁项，需 lead/用户决策）

- 4 MiB pipe 需要 `pipe-max-size ≥ 4 MiB`：本内核 `fs/pipe.c` 的 `pipe_set_size()` 在
  `size > pipe_max_size && !capable(CAP_SYS_RESOURCE)` 时返回 EPERM；`pipe-max-size` 默认 1 MiB，
  uid 2000 没有 CAP_SYS_RESOURCE ⇒ **设备上 4 MiB 直接被拒**，代码会自动回退 2 MiB/1 MiB，
  而这两档在 QEMU 已实测 0 命中 ⇒ **设备 S2 目前不可达**。
- 即使设备 `pipe-max-size` 被系统调大到 ≥4 MiB：`fs/pipe.c:50`
  `pipe_user_pages_soft = 16 × 1024 = 16384 页 = 64 MiB`，一条 4 MiB pipe 占 1024 页 ⇒
  最多 16 条；实测命中在**第 13 条**（52 MiB），勉强在限内但零余量。
- 待验项（真机只读探测，本轮零操作）：`/proc/sys/fs/pipe-max-size` 的实际值。
  若为 1 MiB，则设备 S2 需要换介质（例如让有 CAP_SYS_RESOURCE 的 root 侧预先放大 pipe，
  或换一种能被 uid 2000 触发的 order-4 内核分配），这属于路线级决策，不在本二进制里解决。

## 0.7 设备二进制最终形态：「S2 失败即停」已是编译期事实（2026-12-14 21:0x）

- `GL_S2_ALLOW_BLIND_REDIRECT` 只在 QEMU 演练目标（`ghostlock-scapq-s2v` / `-full`）定义；
  设备目标不定义 ⇒ `s2_verify_and_arm()` 在设备构建里**所有路径都返回 -1** ⇒ GCC 把
  "S2 成功后才执行"的整段链写当作不可达代码删除。
- 这不是缺陷，而是**设备 S2 不可行的自证**：二进制里已经没有一条能在设备上走到 cred 交换的路径。
  实测：`ghostlock-dev-unix-nosym` 的 `strings` 里已无 `hkip pid0` / `write1 (read mm->owner)`
  / `RESULT: uid`，只有 `[s2] S2-UNAVAILABLE: blind redirect writes are compiled out ...`。
- 因此**不得**再把该二进制描述为 device-ready；review2 的"当前不存在能在真机完成提权的二进制"
  与此一致。设备侧要恢复这条路，前提是 S2 有了新的已知地址介质（见 §0.6 的三条约束）。
- 若日后设备 `pipe-max-size` 被证实 ≥ 4 MiB（只读探测 `/proc/sys/fs/pipe-max-size`），
  可以给设备目标加回 `-DGL_S2_ALLOW_BLIND_REDIRECT=1` 并接受"13/16 条 4 MiB pipe 在 64 MiB
  soft limit 内"的边缘预算——但这需要用户明确批准，且仍不是本轮结论。

## 0.8 QEMU 设备形态端到端：**跑通**（2026-12-14 21:5x，`work/logs/t2-full-r6.log`）

`exploit/build/ghostlock-scapq-full`（sha256 `76771953e0eb15ff8e03cd52fc2d9b6f9d8a6c3e578931f6982ff9d22072c505`）：

```
[capture] xattr best index=1 changed=10
[capture] FT.sched_class @payload+0x1530 = 0xffffff9faafcdca0 (sent 0xfffffffc6db41800)
[capture] SLIDE=0x1fa1a00000 (leaked - 0xffffff80095cdca0) 2MB_aligned=1
[s2] HIT cand0: pipe0 word0=0xffffffbff184cc00 == PG(0xfffffffc61330000)
[s2] VERDICT: S2-VERIFY-OK candidate0 bufs=0xfffffffc61330000 pipe=0
[s2] bytezero arm rc=0 remaining=1
[gl] write1 (read mm->owner) rc=0
[gl] boot_id after write1: 40ee1578-fcff-ffff-b8e7-06ac9fffffff
[gl] mm->owner = 0xfffffffc7815ee40
[gl] hkip pid0: task+0x6f0 (0xfffffffc7815f530) <- 0 via byte-write rc=0
[gl] write2/3 rc=0/0
[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
[gl] child status: Uid:	0	0	4294967292	0
[gl] child status: CapEff:	0000007fffffffff
[gl] CLEANUP(post-chain): boot_id data -> 0xfffffffc6db42020 rc=0; parking for ever
```

- `Kernel panic|Unable to handle|kernel BUG|Internal error` 计数 = **0**；
  `UID root escalation` 计数 = **0**。
- 注意三条保留（不可外推）：
  1. T2 用的是 **xattr 捕获**（QEMU 介质）；`DRAIN-CAPTURE-OK` 那条 marker 属 AF_UNIX drain 构建，
     与本次 capture 等价性由"派生地址全部可用 + PROOF"间接证明。
  2. **M2 订正**：`/proc/self/stat` 的 Pid 字段**永远不可能**变成 0——HKIP 读的是
     `task_struct.pid`（`Image-hma`: `ldrsw x8,[x19,#1528]`=0x5f8），而 `getpid()` 走
     `task_tgid_vnr()`（`kernel/sys.c:880`）、`/proc/*/stat` 走 `pid_nr_ns()`（`fs/proc/array.c:526`），
     两者读的是 `task->tgid` + pid 命名空间映射；且 `g_gl_pid_b=207` 就是被换 cred 的那个 leaker
     （旧解释"fd 属别的进程"不对）。现改为 **boot_id oracle 差分读回**：
     `random_table[5].data = task+0x5F8` 后读 `/proc/sys/kernel/random/boot_id`，
     byte 写前应显示 pid 的字节、写后前 4 字节必须为 `00000000`（代码打印
     `HKIP-PID0 readback BEFORE/AFTER` + `HKIP-PID0-VERIFY … PASS/FAIL`）。
     QEMU `hhee_enable=false` 使 HKIP 本身不被真正考验，真机才作数。
  3. `Uid: 0 0 4294967292 0` 的第三个字段（saved uid = -4）正是 A4 的附带写（value+8 污染
     `init_cred.suid`）；`CapEff=0x7fffffffff` 来自 init_cred。
- 本轮同时确认：`SLOT/保存` 的 groom 抽奖仍在——同一二进制前 5 次（r1..r5）分别因 pair 复用/
  capture 回归/页面未清空/order-4 未合并而失败；成功轮 = capture 落地 + order-4 第 1 条 pipe 命中。

## 0.9 已知边界与风险（review2 第二轮补充，M1–M4 之后）

1. **载体门禁（R5-1）**：`_Static_assert(GL_WAITER_OFF == 0x58u)` 只在 `GL_CARRIER_MCAST`
   定义时才生效；若将来某个"设备"目标漏传 mcast 标志，会静默回落到 QEMU 的 erec 默认
   `0x380`（历史上 `ghostlock-devprobe` 就是这么错的）。现已加**编译期门禁**：
   `glstage.c` 里 `#if defined(GL_DEVICE_BUILD) && !defined(GL_CARRIER_MCAST)` → `#error`，
   且 5 个设备目标都注入 `-DGL_DEVICE_BUILD=1`。实测：不定义 mcast 时编译直接失败。
2. **M2 附带写落在 `task->stack_canary`**：oracle 重定向写 `random_table[5].data = task+0x5F8`
   的 value 是 `task+0x5F8`，rb_erase 附带写落 `value+8` = **task+0x600** = `task->stack_canary`
   （设备布局；QEMU 为 task+0x6F8）。**无害**：arm64 的栈保护用全局 `__stack_chk_guard`
   （`arch/arm64/include/asm/stackprotector.h:36-37`），每任务的 `stack_canary` 字段只在
   `fork.c:601` 被写过、从不被读；另外 boot_id 的 16 字节读跨到 `task+0x608`，字节 8..15
   非零，恰好避开 `proc_do_uuid()` 的"全零就重新生成 UUID"分支（日志可见
   `00000000-cf00-0000-b8e7-e6f096ffffff`）。
3. **`s1_pair()` 不是严格 fail-closed**：复用时只打印 `PAIR-REUSE` 并返回 `lock=0`，调用方
   仍会调 `gl_write()`，内核仍可能对脏 pair 走 walk（`fake_lock=0` ⇒ NULL rt_mutex ⇒ 大概率
   panic）。正常流程的 pair 编号是每构建固定的、不会复用；该守卫只是"编码错误检测"，
   不要当安全兜底用（真正的 fail-closed 需要在 `gl_write()` 之前 park）。
4. **`GL_PAIR_ORACLE` 复用 pair 6**：pair 6 同时是 `GL_S2_VERIFY_ONLY` 的 S2-intact 探针，
   安全性依赖"该构建在做完 S2/S1 自检后立即 park、永不进入链写"；11 对的预算
   （write1/bitmap×2/write2/write3/bytezero/S2-probe/redirect×2/cleanup/probe）与这条
   互斥关系必须保持同步，改动任一编号都要重新核对。

### 5 个设备目标全部重建后的 sha256（R2，2026-12-14 23:1x）

| 目标 | sha256 | 备注 |
|---|---|---|
| `ghostlock-dev-unix-nosym` | `18ce18d0696c9faa9f71afb109b4f034edb130cac1dd7efeb8bbd469eba8bf67` | 设备主目标（mcast 0x58 + carrier-only）|
| `ghostlock-dev-nosym` | `db8a081585daebcf26a204e55ce7647fd2b9ee21343bc05949c57b46fca1f25d` | **旧 `334a2658…`（18:38，内嵌 +0x98 与 `post-chain`）已删除重建** |
| `ghostlock-dev` | `2e9fe1c9b4f394a72cf40a85993c4c023517576345a1d1d8ea433d3403f2f530` | oracle 链变体 |
| `ghostlock-dsym` | `17fba87c1ad6224203b7a8b35c4cab8aaf7779dd12ec8ed63f61f0126dbcfed7` | /syms.txt 载体变体 |
| `ghostlock-devprobe` | `abcebbaa6d0d28f4099e169bb79087159a2512e7c065d244297aa4e9de712fb9` | 探针变体（已补 mcast/0x58/设备偏移）|

全部 5 个目标都定义了 `-DGL_DEVICE_BUILD=1 -DGL_CARRIER_MCAST=1 -DGL_WAITER_OFF=0x58`
（`GL_DEVICE_BUILD` 与 mcast 的缺失会由 `glstage.c` 的 `#error` 直接挡住）。

> **零符号设备二进制的口径**：`dev-unix-nosym` / `dev-nosym` / `dsym` / `devprobe`
> 四个的 `strings|grep -cE '^/proc/kallsyms|^/syms.txt'` 均为 0；`ghostlock-dev` 是
> 带 kallsyms 符号源的调试变体（recipe 未定义 `-DGL_NO_KALLSYMS`），**不计入零符号口径**。

## 0.10 2026-12-16：S2-free 叶子清零 HKIP 绕过（QEMU 通过；设备仍未执行）

- 新设备目标 `exploit/build/ghostlock-dev-unix-null` 已按 v6 方案编译（无 S2/
  byte-write；`GL_HKIP_PID_ZERO_COLLAT`；设备常量 0x7a8/0x7b0/0x328/0x5f8、
  mcast 0x58/0x108、AF_UNIX、零符号源保留），**尚未上真机**。
- QEMU 设备形态正向通过：`work/logs/scap-null-r7.log`（`DRAIN-CAPTURE-OK 2MB_aligned=1`
  → `HKIP-PID0-VERIFY PASS`（BEFORE=pid 小端 / AFTER=00000000）→ `write2/3 rc=0/0`
  → `[proof] hkip-gate open(/proc/self/stat)=4` → `MARK_UID0 uid=0 euid=0`
  → `[proof] wrote path#0` → child status Uid/CapEff → `CLEANUP(bootid-restore)` park；
  无 panic/`UID root escalation!`/`hkip bit`/`[s2]`）。
- QEMU 真 HKIP 负向通过：`work/logs/scap-null-hkipneg-r1.log`（跳过清零写，B 带
  init_cred 但 pid 非 0 → `UID root escalation!` ×3，无 gate/MARK/proof，无 panic）。
- 之前 §0.7 的「设备二进制无链写」只适用于旧目标（仍定义 `GL_S2_INTEGRATION`
  且未定义 `GL_S2_ALLOW_BLIND_REDIRECT` 的 5 个目标）；新目标
  `ghostlock-dev-unix-null` 不含 S2，链写恢复可达，但**是否能在真机通过仍需
  G1（载体几何/SELinux setsockopt）、SELinux kernel SID 下 proof 通道、
  `discard guard` 不可观测与 boot-once 清理等设备阶段门禁**。
- 真机执行前仍需：`rm -f /data/local/tmp/.gl-boot-once`（持久分区标记跨重启）；
  `--carrier-only`（现已移出 S2 宏）用同一 sha 预检且只看 copy 后的
  `-1/EADDRNOTAVAIL`；成功判据必须同时有 `[proof] hkip-gate`（getuid=0；
  QEMU 需 fd>=0，设备上 SELinux 允许在 HKIP 检查后返回 EACCES）、
  `MARK_UID0 uid=0 euid=0`、`[proof] open`/`[proof] wrote`，且无
  `UID root escalation!`。child status 的 `Uid/Gid/CapEff` 只作 cred 指针写入
  的旁证（hkipneg 负向里 B 已被杀成 zombie 也显示同样 root creds，不能作为
  “B 存活/HKIP 绕过”的证据）。不要只看父进程 `[gl] PROOF:`（父只读 `/` 与
  `/tmp`）或 `/proc/*/stat` 的 Pid（来自 struct pid，不是 pid 槽）。

## 0.11 2026-12-16：Groom 回收确定性修复（v8；QEMU 10/10；真机仍未执行）

- **目的**：解决此前 QEMU 设备形态链 ~0.20 的回收瓶颈（目标页成员依赖对象
  下标/slot、释放窗口被 slot 推导、post[35] 提前释放、spray 窗口有分配）。
  方案经 `review-kernel`/`review-impl` 多轮独立审查，v8 两审 ACCEPT。
- **实现摘要**：
  * fixed-geom `pre_count=35`、删除 pad；目标 slab 成员按分配顺序释放
    `pre[0..34]+post[0..34]`（跳过 A，保留 post[35] 与 B）；
  * A-last：`/proc/A/mem` fail-closed；A 存活时释放 pre/post（CPU2 冻结），
    16 次 ballast drain（ballast=1152/32 slabs，drain=16），kill A/wait/drop，
    CPU2 `close(A memfd)` 作为最后 mmdrop → 目标 discard；close 后立即
    `sendmmsg`，无 printf/sysfs/分配；
  * ksnitch geometry/MemTotal 首次 setuid 前缓存；失败 attempt 清理 pile/arena；
    `-1` 瞬态/-2/-3 终态；fixed 等待 1500s；B 失败立即清理并 abort；
  * AF_UNIX 32448B = head 16KiB + frag 16KiB order-2；payload 在 offset0 与
    16064 各构建 fake page；capture 对 head/frag 双候选逐候选比较 sent，
    恰一个通过才采用，否则 fail-closed，并记录 `hit_copy`。
- **QEMU 证据**：
  * g4 中间基线：`work/logs/scap-null-g4-r1..r10.log`，全链 4/10；
    guard ok 8/8，guard-ok 首写 panic 4/8，leak abort 2/10。
  * v8 正向：`work/logs/scap-null-v8-r1..r10.log`，**10/10 全链成功**；
    guard ok 10/10、leak abort 0/10、首写 panic 0/10；`hit_copy=frag` 5 次
    （r1/r2/r3/r5/r10）、`head` 5 次（r4/r6/r7/r8/r9）；r5 attempt1→2 重试成功。
    10 份日志均含 `DRAIN-CAPTURE-OK`、`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
    `hkip-gate fd>=0 getuid=0`、`MARK_UID0 uid=0`、`[proof] wrote`、
    `CLEANUP(bootid-restore)`，无 panic/escalation/`hkip bit`/`[s2]`。
  * 负向：`work/logs/scap-null-v8-hkipneg-r1.log`（NEG-SKIP、escalation ×3、
    无 gate/MARK/proof、无 panic）；`work/logs/scap-null-v8-neg-r1.log`
    （capture→BEFORE mismatch FAIL→`CLEANUP(hkip-before-fail)`，无 gate/MARK/panic）。
  * 构建：`ghostlock-scap-null`、`-hkipneg`、`-neg` 及 `ghostlock-dev-unix-null`
    均按 v8 源码重建；旧目标编译通过；`verify-offsets.py` 110/110。
- **仍需真机门禁（本轮未执行）**：G1 mcast 栈几何/SELinux setsockopt、
  kernel SID proof 通道、`task->pid=0` 后 SIGKILL/OOM `do_exit` panic、
  boot-once 清理、首次 `/proc/slabinfo` 读取权限；另注意 v8 残余：frag
  order-2 失败→4×order0 回退不覆盖，以及目标页 discard 后物理 buddy 合并/
  被偷走风险（v8 QEMU 首写 panic 0/10 但未证明消除）。

## 0.12 2026-12-16：真机 v8 预检与 ADB offline 阻断（尚未执行任何设备写）

- **执行前新增（经 review-kernel / review-impl 最终 ACCEPT）**：
  * shared `B_PROOF_MARKER`：`struct shared_result` 新增
    `kernel_proof_stage/uid/euid/gate_fd/gate_errno`；B 在 HKIP gate
    （open `/proc/self/stat`，允许 EACCES）之后、MARK 之前写字段，最后
    RELEASE 写 `stage=1`；父进程 shell SID 在 `state=2` 后 ACQUIRE 轮询 10s
    并打印 `[gl] B_PROOF_MARKER ...`（超时打印 stage=0）。HKIP 在 gate 中杀 B
    时 stage 保持 0。
  * 设备目标 `ghostlock-dev-unix-null` 加 `-DGL_KS_WAIT_MS=3600000`
    （设备 5.7GB H6 span，1h/子进程）；QEMU 仍 1500s。
  * QEMU marker 回归：正向 3/3（`work/logs/scap-null-v9-r1..r3.log`）均
    `B_PROOF_MARKER stage=1 uid=0 euid=0 gate_fd=4` 且全链成功；hkipneg
    stage=0（无 stage1，B 被 gate HKIP 杀）；neg 无 marker、BEFORE mismatch
    + CLEANUP；均无 panic。
  * 新二进制 sha：
    `ghostlock-dev-unix-null`=`e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`；
    `ghostlock-scap-null`=`346e02312b476e1e5870f24d2231ffb252c5002cc86bea553cbc165e1b47b01e`；
    `-hkipneg`=`ce700ce701a627e0878f2c6b31fc5517039049ac33fc1facd2fc898345ea3094`；
    `-neg`=`9ae21d272089c22a814ae1fab5ac77098a8ba385cd90bd5796fca39ea937436c`。
- **真机只读预检（已完成）**：
  * ADB `192.168.1.4:5555`，HMA-AL00 / HWHMA，Android 10 build
    HMA-AL00 10.1.0.163(C00E160R1P8)，Linux 4.14.116 #1 SMP PREEMPT
    Wed Jan 24 01:16:33 CST 2024 aarch64；
  * shell uid=2000 gid=2000，SELinux Enforcing shell 域；`/proc/slabinfo`
    可读（mm_struct 896/36/8）；MemTotal≈5.74GB；boot_id
    `549d7830-f0b9-4e07-9587-e8ed35f7e773`；
  * `/dev/hwlog_exception`（crw-rw--w- root log）写入 open 成功；
    同 uid peer `/proc/<pid>/mem` open 成功（MEM_OPEN_OK）；历史设备 seed fds
    576/576；
  * `/data/local/tmp` 无 `gl`、无 `.gl-boot-once`，`/tmp/.gl-boot-once` 不存在；
  * `adb logcat -b kernel -d` 无输出、`adb shell dmesg` EPERM：kernel printk
    不可从 shell 侧采集，设备证据靠 marker + adb 断连/重启/boot_id。
- **阻断**：只读预检后、首次设备写入前，adb shell 挂起（>600s），随后
  `adb devices` 显示 `192.168.1.4:5555 offline`，`ping` 100% 丢包；
  `adb reconnect`/`disconnect+connect`/`kill-server+start-server` 均未恢复。
  **尚未执行任何设备写**：未 rm 标记、未 push、未 chmod、未运行
  carrier-only/full。待设备唤醒/无线 ADB 重连（或 USB ADB）后，按 §0.11/v2
  计划：carrier-only 硬门（`RESULT=PASS`+`carrier_rc=-1/EADDRNOTAVAIL`+
  `hwlog fd>=0`）→ 一次 full（`HKIP-PID0-VERIFY PASS`+`write2/3 rc=0/0`+
  `B_PROOF_MARKER stage=1 uid=0 euid=0`+无断连/重启/panic；成功后不 kill
  B/父、不 reboot、不清 boot-once、不重跑同 boot）。

### 0.12.1 22:03 设备短暂在线：push + carrier-only PASS，随后再次 offline

- 设备重新在线（同 boot：boot_id `549d7830-f0b9-4e07-9587-e8ed35f7e773`，
  uptime 15260.66s）；只读重检 `MEM_OPEN_OK`、`HWLOG_OPEN_OK`。
- 清理标记/proof 后 `adb push` 新设备二进制到 `/data/local/tmp/gl`，chmod 755；
  主机/设备 sha256 均为
  `e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`。
- carrier-only 后台运行并读取日志（完整记录见
  `work/logs/dev-v8-carrier-r1.log`）：
  * `hwlog fd=3`
  * `carrier landed on tid 21102 (carrier_rc=-1 errno=99)`
  * `RESULT=PASS ... carrier_rc=-1 carrier_errno=99 (Cannot assign requested address)`
  * 明确 `no sched_setattr -> the PI walk is NOT triggered and no kernel object is written`
  * 实际进程：`21100 sh -c ...`、`21101 gl ... --carrier-only`；waiter tid 21102。
- 读取日志后、确认/清理 carrier 进程之前，ADB 再次 offline（5555 端口连接被拒绝；
  reconnect 失败）。**尚未确认 kill/进程消失；full-chain 尚未执行**。
  下次重连后先核对 boot_id/uptime（判断是否重启）与 carrier 进程/标记状态，
  再决定是否沿用“不 kill carrier-only、直接 full”或先清理；full 仍为单次尝试。

### 0.12.2 2026-12-17：r1 full 尝试 → kernel panic；日志丢失；r2 修复方案

- 设备经 USB adb 上线（serial `HJS5T18A24021273`，boot_id `af6a1f7a-3eb1-4157-8ab5-e232b8444bfb`，
  uptime 4948s）；`/data/local/tmp/gl` sha256 `e30ab…`（`ghostlock-dev-unix-null`）核对一致。
- 17:44:36 启动唯一一次 full（实际命令含 `nohup`、无 `setsid`；`&` 把 `cd && rm && nohup ./gl`
  整串放入异步子壳；启动 adb shell 阻塞 94s 到 17:46:10 返回）。
- 17:46:15 adb 无设备；17:46:26 `persist.sys.boot.reason.history` 记录
  `kernel_panic,fatal_exception`；`sys.resettype=abnormal:AP_S_PANIC`；
  新 boot_id `d7a9ef4d-786d-48da-809a-8da1e8a2613a`（内核约 17:46:22 启动）。
- 设备日志 `/data/local/tmp/full-v8-r1.log`：size 6289、mtime 17:45:55.98，panic 后**全零**
  （f2fs checkpoint 未含数据页）；主机未启用实时捕获；重启后无 boot-once/proof、无 gl 进程。
- 结论：单次 full 尝试触发 kernel panic，无提权成功证据。两审查员复核：最可能 panic 点为首次
  PI walk；首要根因候选为**回收 miss / 目标页不是我们那页**（设备 `/proc/slabinfo` 可读但
  `/sys/kernel/slab/*` 被拒，旧 guard FAIL-OPEN），mcast 栈几何（D_c=0x248/D_W=0x1f0/off=0x58）
  静态自洽、为次级。
- 修复方案与实施记录见 `work/diag/DEVICE-FIX-PLAN-R2.md`。**旧 §0.10/0.11 中“设备读不到
  slabinfo / guard 不可观测、失败即 panic”的段落已过时**：`/proc/slabinfo` 可读，回退后设备
  guard 可 fail-closed。

### 0.12.3 2026-12-17 19:05：r2 真机（带捕获+guard）→ clean failure `ABORT-NO-DISCARD`

- 按 `handoff/RUNBOOK-R2.md` 执行：push `ghostlock-dev-unix-null` `a8c7e28e…` 到
  `/data/local/tmp/gl`（核对一致）；`/data/local/tmp/gl-full-r2.log` 建 0 字节；
  host capture（`scripts/device-capture.py`）启动；READY 握手 OK（READY 为 raw 第 1 行）；
  19:05:58 以 `cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000
  </dev/null >>/data/local/tmp/gl-full-r2.log 2>&1 &` 启动；运行期未发设备命令。
- 结果：+65.2s `[groom] ABORT-NO-DISCARD`（guard=0：mm slabs 239→239），exit(3)；
  无 panic/重启（boot_id 仍 `d7a9ef4d…`），无成功标记，无残留 gl。raw 7516B 与设备日志
  BYTE_IDENTICAL（`work/tmp/devpull/full-v8-r2.devicefile`）。
- 关键日志：`[reclaim] tmpfs mount failed (errno=2); using /tmp/xattrspray as-is`、
  `[reclaim] spray armed=0`（无 tight spray/fixed window 行）；guard
  `mm slabs 239 -> 239 ok=0`、`total_objects 2876 -> 2876 objects 2800 -> 2704`；
  blanket release 后 `after spray: total_objects=2336 slabs=200`。
- 根因与 R3 修复方案：`work/diag/DEVICE-FIX-PLAN-R3.md`（A: FORCE_UNIX 下 spray arming
  不依赖 xattr 目录；B: A 后立即 fork post 再释放 ksnitch go）。证据：`notes/EVIDENCE.md`
  §九·三十四。
