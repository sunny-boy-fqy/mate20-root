# T7 真机可行性与阻塞点静态归因（只读，未接触设备、未跑 QEMU）

> 审查者：subagent `device`（task-7）。全程只读本仓库文件，**没有**执行任何 `adb` /
> `scripts/device-run.sh` / `device-sweep.sh` / `probe-device-leaks.sh` / `run-exploit.sh` /
> `run-qemu.sh`。所有结论的证据是 `file:line` 或日志行号。
>
> **行号快照（重要）**：本审查期间 `exploit/tools/ghostlock.c` 被**并发修改多次**
> （19:24 → 20:06 → 20:14 各有一次改动，同时 `work/logs/s2v-r15..r18.log` 在持续产生）。
> 本报告正文的 ghostlock.c 行号按 **20:14 那版**标注（见每条证据旁的数字；
> 关键锚点：`uint64_t base64 = g_s2_cand[0] & ~0x8000ULL;` 在 `:429`，
> `#define S2_PIPES_ORDER4 16` 在 `:623`）；
> 若阅读时行号对不上，先 `date -r exploit/tools/ghostlock.c` 确认版本，
> 再用 `grep -n` 按**引号里的日志字符串**定位（本报告每条都给了原文，便于 grep）。
> `exploit/Makefile`(18:38)、`exploit/src/glstage.c`(18:38)、
> `exploit/include/glstage.h`(19:25) 在这期间未被改动，行号稳定。

---

## 0. 总判定

**在当前代码状态下，真机 uid 0 不可达。** 而且不是"差一个成功率"，是**至少四条彼此独立的
硬阻塞**，其中两条在编译期/几何层面就已经不成立：

| # | 阻塞 | 性质 | 严重度 |
|---|---|---|---|
| B1 | 真机跑过的 `ghostlock-devprobe` 用的载体偏移（`GL_WAITER_OFF=0x380`）在设备构建上是错的，且设备上 erec 载体**几何上装不下整个 waiter**（0x4e0+0x58 > 0x508） | 几何/静态可证 | 致命 |
| B2 | 唯一的真机 HKIP 绕过（`GL_HKIP_PID_ZERO`）依赖 `gl_bytezero`，后者要求一个**已证实的** `pipe->bufs` 内核地址，而 S2 的证实通道在 `work/logs/s2v-r*.log` 15 份日志里 **0 次** `S2-VERIFY-OK` | 代码路径可证 | 致命 |
| B3 | 去掉 `newslabs` 守卫后，S2 的两次 redirect 变成**盲写**（写进一个归属未证明的块；`s2v-r17` 那版已扩大到 64 KiB 的两个半块，见 §4.8）；真机上这是 panic 源 | 代码路径可证 | 高 |
| B4 | QEMU 上"跑通"的 uid 0 走的是 **HKIP 位图写**（`GL_HKIP_BITMAP_WRITES`），设备上该路径被 `CONFIG_HHEE=y` 只读页否决；而设备路径的 HKIP 分支**从未在任何日志里执行过一次** | 证据链可证 | 致命 |

另外两条**任务前提本身有误**（详见 §1 与 §5）：
- `work/logs/dev-devprobe-r1.log` **不存在**；r2 只有一行 `adb: no devices/emulators found`；
  r3/r4/r5 的 `panic`/`Unable to handle`/`WRITE-LANDED` 计数**全为 0**，末行都是
  `[gl] W WAIT_REQUEUE_PI=-1 e=110`。⇒「4 次尝试全部 panic 重启」**没有日志支撑**。
- `[gl] W WAIT_REQUEUE_PI=-1 e=110`（ETIMEDOUT）**不是失败信号** —— QEMU 的成功日志里
  同样是 `e=110`（`work/logs/gl-unixprobeq-r24.log:1151`→`:1152` 紧接着
  `carrier landed on tid 8192; triggering walk`）。所以**不能**把真机的 e=110 当作
  "carrier/几何没对上"的证据。

---

## 0.5 六问速查表（编号 / 严重度 / 结论 / 证据 / 若要真机成功还差什么）

| 编号 | 严重度 | 结论 | 证据（file:line / 日志行） | 若要真机成功还差什么 |
|---|---|---|---|---|
| Q1-真机panic归因 | 高 | 真机**从未进入写阶段**（无 `carrier landed` / `sched_setattr` 行）；r1 日志不存在、r2 只有 adb 失败；「4 次全部 panic」无日志支撑。真正可定死的是载体偏移用了 QEMU 的 0x380 | `dev-devprobe-r3.log:136`、`r4:142`、`r5:156`（末行均为 `W WAIT_REQUEUE_PI=-1 e=110`）；`glstage.c:444/452` 两行缺席；`glstage.h:32`；`Makefile:119-120`；`GEOMETRY-DEVICE-2026-12-14.md` §5/§6 | 换成 mcast 载体并先实测 glide（见 Q2） |
| Q2-mcast vs erec | 高 | 设备 erec 载体 **D_c=0x6d0 且 L=0x508 装不下 waiter**（0x4e0+0x58=0x538>0x508）⇒ erec 在设备上结构性不可用；mcast `off=0x98` 是唯一无节点依赖候选，但**从未被实测**（`mcarr-r3.txt` 抓到的 len=0x24 不是 0x108） | `E-CARRIER-CANDIDATES.md` §3/§6/§8；`ip_sockglue.c:1062-1074`；`work/diag/mcarr-r*.txt` | ①用 `devdis.py` 复核 4 帧并打印指令地址；②QEMU 上量 `D_c`（`$x2==0x108`，非函数入口断点）；③或改用 `do_ipv6_setsockopt`（D_c=0x2f0）在 QEMU 跑通机制 |
| Q3-HDR/WAITER_OFF | 中 | **没有混用**：`GL_WAITER_OFF` 是用户态载体缓冲内偏移，`GL_LOCK_OFF/GL_W_OFF/GL_PAIR_*` 是回收页载荷内偏移（`S+GL_HDR+off`）。`GL_HDR=0` 时二者恰好数值对齐但语义不同。B1 的成因是"设备目标漏改参数"，不是混用 | `glstage.c:385`；`glstage.h:31-52,65`；`Makefile:205`；`glstage.c:342`；`glstage.c:333-336` | 设备目标强制 `-DGL_WAITER_OFF=<实测>` + 编译期硬断言 |
| Q4-S2/g_s2_bufs | **致命** | `g_s2_bufs` **不是猜 S2**，是"2 选 1 + redirect/readback 自证"；但 **`kmalloc-16k` cache 在本内核根本不存在**（`KMALLOC_SHIFT_HIGH=13`），`kcalloc(256,40)=10240` 是 order-2 整页分配；自证 15 份日志 **0 次** `S2-VERIFY-OK`（`s2v-r17.log:1281/1283` 的 buddy 计数给出**机制原因**：目标块释放时与 order-3 伙伴合并成 order-4，`order3` 请求永远拿不到）⇒ `GL_HKIP_PID_ZERO` **必然 fail closed** | `recon/kernel_config.txt:281`；`include/linux/slab.h:244,267`；`mm/slab_common.c:1106-1113`；`mm/slub.c:4131`；`fs/pipe.c:1116`；`ghostlock.c` 的 `S2-GUARD-FAIL`/`VERDICT: S2-VERIFY-FAIL`/`S2 unavailable: refusing`/`HKIP-BYPASS-UNAVAILABLE` 四段；`s2v-r16.log:1278-1296`、`s2v-r17.log:1281-1302` | ①改成几何可推导的 order-2 空洞（不要"抢劈开的 order-3"）；②`bufs` 地址不解决就不要 arm |
| Q5-DIRECTMAP 别名 | 中 | 严格说**不能静态判定**；`mm & ~0xffffffff` 有相当概率落到线性映射已映射区间之外 ⇒ `__rb_change_child()` 读 `parent->rb_left` fault。另需区分两件事：`PAGE_OFFSET/VMEMMAP` 编译期常量**跨启动恒定（成立）**，但线性映射**起始 VA 随机**（`memstart_addr` 按 1 GiB 步长下移） | `arch/arm64/include/asm/memory.h:77-88,332-336`；`arch/arm64/mm/init.c:665-678`；`arch/arm64/kernel/kaslr.c:129`；`kernel-pgtable.h:111-115`；`sparsemem.h:22-26`；`rbtree_augmented.h:183-193,137-143`；`rtmutex.c:312-317`；`dmz-r1.log:1142`、`dmz-r3.log:1146` | 不要再当设备路径（`Makefile:180-183` 的 H5 结论正确） |
| Q6-只读纪律 | **高** | 代码里**没有** `proc/sys` 写、没有 `reboot()`、设备目标无 `shrink`；但 S2 的两次 redirect 是**盲写**（`rc=0` 而 readback 全 miss ⇒ 写进了别人的对象），这条在纪律上是破的 | `ghostlock.c:451`（write）；`ghostlock.c:4185`（shrink，被 `-DGL_NO_SHRINK` 关掉）；`glstage.c:687-689`（mknod，被 SELinux 拒：`dev-devprobe-r5.log:141`）；`ghostlock.c:4603`、`:1742`（用户态写）；`s2v-r16.log:1287/1294/1295` | §7-1 先把 redirect 恢复 fail-closed |

---

## 1. Q1 —— 真机 4 次尝试的机制归因

### 1.1 事实核对（逐轮）

| 日志 | 行数 | `panic` | `Unable to handle` | `WRITE-LANDED` | 末行 |
|---|---|---|---|---|---|
| `work/logs/dev-devprobe-r2.log` | 1 | 0 | 0 | 0 | `adb: no devices/emulators found` |
| `work/logs/dev-devprobe-r3.log` | 136 | 0 | 0 | 0 | `:136 [gl] W WAIT_REQUEUE_PI=-1 e=110` |
| `work/logs/dev-devprobe-r4.log` | 142 | 0 | 0 | 0 | `:142` 同上 |
| `work/logs/dev-devprobe-r5.log` | 156 | 0 | 0 | 0 | `:156` 同上 |

`dev-devprobe-r1.log` **不存在**（`ls work/logs/dev-devprobe*` 只有 r2/r3/r4/r5）。
`notes/CURRENT-STATE.md:49`（「4 次尝试全部 panic 重启」）、`notes/DELIVERY.md:96` 与 `:161`
（「4 次全部在走链时 panic 重启」「走链时 panic 重启」）、`notes/DEVICE.md:495`
（「真机第四次重启」）这些措辞**与日志不符**，应改写。

### 1.2 真正能确定的失败点：**从未进入写阶段**

`gl_write()` 在载体返回后依次打印两行（均受 `verbose` 控制，调用点传 `verbose=1`）：

- `exploit/src/glstage.c:444` `[gl] carrier landed on tid %d; triggering walk`
- `exploit/src/glstage.c:452-455` `[gl] sched_setattr(tid %d, nice 19)=...`

三份真机日志里**这两行都不存在**，且文件末行正好是载体之前的最后一行
（`WAIT_REQUEUE_PI` 在 `exploit/src/glstage.c:241` 打印，载体调用在其后
`glstage.c:247`）。⇒ **真机一次都没有走到 `sched_setattr`，即一次都没有触发 walk，
也就没有任何一次"第一笔写打错对象"。**

同时 `[gl] carrier landed` 是主线程在等到 `g_carrier_done` 后才打印的
（`glstage.c:438-444`），它的缺席说明设备是在**载体 syscall 期间或紧随其后**失联的
（adb 日志通道随掉线截断）。

### 1.3 为什么本次必然失败（不需要 panic 来解释）

真机跑的是 `ghostlock-devprobe`，其 recipe **没有** mcast 相关的 `-D`
（`exploit/Makefile:119-120`，全行只有 `-DKSNITCH…/-DGL_FIXED_GEOM…/-DGL_XATTR_DIR…`，
无 `-DGL_CARRIER_MCAST`、无 `-DGL_WAITER_OFF`）。因此：

- 载体 = `ioctl(hwfd, 0xad01, buf)`，`GL_CARRIER_LEN=0x508`（`glstage.h:35`），
  假 waiter 落在载荷偏移 `GL_WAITER_OFF=0x380`（`glstage.h:32`）；
- 设备 erec 载体 `D_c=0x6d0`、`D_W=0x1f0`（`work/diag/GEOMETRY-DEVICE-2026-12-14.md`
  §5 表），正确偏移应为 `0x4e0`，而 `0x4e0+0x58=0x538 > 0x508`
  ——**同一份文档 §6 已明确指出该载体差 0x30 装不下 waiter**。

深度约定：`深度 d` = 距 syscall 入口 SP 的字节数，`D_c` 是载荷**首字节**的深度，
载荷第 i 字节落在深度 `D_c − i`；waiter 结构占深度 `[0x199, 0x1f0]`
（**偏移 0 = 深度 0x1f0**，`+0x57` = 深度 0x199）。

- 假 waiter 被放在载荷偏移 0x380 ⇒ 写在深度 `0x6d0−0x380=0x350` 起的 0x58 字节，
  区间 `[0x2f9, 0x350]` ⇒ **完全错过**真实 waiter 的 `[0x199, 0x1f0]`；
- 载荷覆盖的总区间是 `[0x1c9, 0x6d0]`（`0x6d0−0x507=0x1c9`），因此它**只压到**
  真实 waiter 的 `+0x00…+0x27`（`tree_entry` 全域 + `pi_tree_entry` 前半），
  而且写进去的全是 `memset(0)` ⇒ **`__rb_parent_color / rb_right / rb_left` 全变 0**；
- `task(+0x30)`、`lock(+0x38)`、`prio(+0x50)` 在深度 `0x1c0/0x1b8/0x1a0`，
  **落在载荷外**，保持内核写入的原值。

⇒ 走链时（`rt_mutex_adjust_prio_chain()`）：

1. `rtmutex.c:678` `prerequeue_top_waiter = rt_mutex_top_waiter(lock)`：`rb_leftmost`
   仍指向真实 waiter，`w->lock` 仍是原值 ⇒ **`BUG_ON(w->lock != lock)`
   （`rtmutex_common.h:69`）不会触发**（这一点与"直接 BUG_ON"的直觉相反）；
2. `rtmutex.c:681` `rt_mutex_dequeue() → rb_erase_cached(&waiter->tree_entry, …)`
   此时 `pc=0, left=0, right=0` ⇒ 走 `rbtree_augmented.h:183-193` 的 case 1：
   `parent = __rb_parent(0) = NULL` ⇒ `__rb_change_child` 落到
   `WRITE_ONCE(root->rb_node, NULL)`（`rbtree_augmented.h:142-143`，root 在 lock 内，
   **不是**我们的目标地址）⇒ **写原语不成立，是"静默的 no-op erase"**；
   同时 `*leftmost = rb_next(node)` 因 `rb_parent(node)=0` 得 NULL（`lib/rbtree.c` 的
   `rb_next`），把 `lock->waiters.rb_leftmost` 清空；
3. 之后链继续用真实 `lock` 走 `[9]`/`[10]`/`[11]`，最终 `rt_mutex_setprio()` 会拿
   `p->pi_top_task`/`p->pi_waiters` 等继续操作——具体在哪一步出错**取决于当时的
   `pi_state` 状态，静态无法定论**（见 §8.1）。

⇒ 因此"真机那几次一定是 panic"**不能从日志证明，也不能从几何唯一推出**：
几何只能证明**写原语不成立（erase 变 no-op）+ 内核的 rb 链被我们清掉**，
这是内核状态破坏（后续 PI 操作可能崩、也可能不崩），而不是必然的 BUG_ON。

**归因结论**：不是「groom 未丢弃」（groom 每一步都打到了日志，`dev-devprobe-r5.log`
的 `:123 target page emptied first: 33 object(s)`、`:126 tight spray: af_unix=4096` 都成功），也不是「CHAIN 第一笔写打错对象」
（**根本没到写阶段**，`:156` 是最后一行）。真正可静态定死的是 **B1：载体偏移用了 QEMU
的 0x380，而设备 erec 载体正确值应是 0x4e0 且该载体长度装不下 waiter** ⇒ 写原语不可能成立，
且会把内核 rb 链清掉（副作用，后果不定）。"那几次是不是 panic" 仍无日志证据（§8.1）。

### 1.4 若要真机成功还差什么

换成 mcast 载体（`GL_WAITER_OFF=0x98`、`L=0x108`，见 §2），并在执行前**实测**一次
glide（§2.3 给方案）。当前 `ghostlock-dev-unix-nosym` 已经是 mcast 配置
（`exploit/Makefile:204-205`），但那个二进制**从未在真机跑过**（`work/diag/DEVICE-RUN-PLAN-A.md:17`
"G4 真机从未执行过该二进制"）。

---

## 2. Q2 —— echo(erec) 载体 vs mcast 载体，以及"QEMU 不可验证"的替代方案

### 2.1 设备侧依据（mcast）

- `setsockopt(IPPROTO_IP, MCAST_JOIN_SOURCE_GROUP, buf, 0x108)` 走到
  `build/Code_Opensource/kernel/net/ipv4/ip_sockglue.c:1060-1075`：
  `if (optlen != sizeof(struct group_source_req)) goto e_inval;` 后
  `copy_from_user(&greqs, optval, sizeof(greqs))`（`:1070-1074`），
  `sizeof(group_source_req)=264=0x108`；
- 逐帧静态账：`SyS_setsockopt 0x60 + sock_setsockopt 0x80 + ip_setsockopt 0x30 +
  do_ip_setsockopt 0x1b0 − b(0x38) = D_c=0x288` ⇒ `off = 0x288−0x1f0 = 0x98`
  （`work/diag/E-CARRIER-CANDIDATES.md` §3）；
- copy 之后只按整数读 `gsr_group/gsr_source` 的 family/addr（`ip_sockglue.c:1076-1087`），
  无效内容走 `EADDRNOTAVAIL`/`EINVAL`，不会解引用我们的字节 ⇒ 载体本身不 panic；
- 容差：`off∈[0, L−0x60]=[0,0xa8]`，设备估算 `off=0x98` ⇒ **向大方向只剩 0x10 余量**
  （`E-CARRIER-CANDIDATES.md` §8）。

### 2.2 这条通道**连 QEMU 都没有被实测过**

`work/diag/mcarr.gdb` 想用 gdbstub 在 `__arch_copy_from_user` 上按 `$x2==0x108` 断点量
`D_c`。实际结果：

- `mcarr-r1.txt` / `mcarr-r2.txt` / `mcarr-r6.txt`：`MARKER NOT FOUND` 或
  `Cannot execute this command while the target is running`（无Hit）；
- `mcarr-r3.txt` 唯一的 `HIT1 dst=0xffffffc078bf9400 len=0x24` —— **len=0x24 不是 0x108**，
  抓的是另一条 copy_from_user；
- `mcarr-r4.txt` / `mcarr-r5.txt`：同样是 `Cannot execute … while the target is running`。

⇒ **`D_c=0x288` 目前只有静态帧账支撑，没有任何实测锚点**，而静态帧账在本仓库曾被证伪过一次
（`exploit/include/carriers.h:1-10` 的 H9：`scripts/measure-carriers.py` 的 depth 方向符号反了，
把字段偏移整体算反）。这是把"真机首次尝试"压在一个**方向曾错过的推算方法**上。

### 2.3 不接触真机的替代验证方案（可执行，按性价比排序）

1. **用已实测的锚点验证方法，而不是验证数字**：erec 载体在 QEMU 上的静态账是
   `0x650`、实测 `0x380`（`GEOMETRY-DEVICE-2026-12-14.md` §3/§5），方法在**补上
   `logger_ioctl` 包装帧**后 6/6 吻合。把同一套逐帧脚本（`work/diag/stackcalc/devdis.py`）
   对 `SyS_setsockopt → sock_setsockopt → ip_setsockopt → do_ip_setsockopt` 再跑一遍，
   并强制要求打印**每一条 `stp …[sp,#-N]!` / `sub sp,sp,#N` 的原始指令地址**，
   人工核对 4 帧之和；这至少能排除"漏一层 wrapper"这类系统性错误（`logger_ioctl`
   就是这么漏的）。
2. **QEMU gdbstub 只量 `D_c`，不要求 `D_c ≥ D_W`**：`E-CARRIER-CANDIDATES.md` §6 已论证
   QEMU 的 `D_c=0x220 < D_W=0x2d0` ⇒ 机制上不可用，但**量 `D_c` 本身仍然可行**：
   在 `__arch_copy_from_user` 上条件断点 `$x2 == 0x108` 之前，先用
   `break *(do_ip_setsockopt 的 copy 站点)` 而非函数入口，避免像 `mcarr-r3` 那样
   抓到别的 copy；探针线程改成"setsockopt 后纯用户态自旋"，再用 gdb `find` 在该线程
   内核栈里搜 0x108 字节的 marker，按 `D_c = (sp&~0x3fff)+0x3ec0 − marker` 反算。
   这条方案就是 `E-CARRIER-CANDIDATES.md` §7 的第二条待办，**至今未完成**。
3. **QEMU 上构造更深的同族载体**：`do_ipv6_setsockopt` 的 `add x0,sp,#0x40、L=0x108`
   链更深（`D_c=0x2f0`，`E-CARRIER-CANDIDATES.md` §8）⇒ 在 QEMU 上它有机会满足
   `D_c ≥ D_W`，可以用它把"`setsockopt` 家族 + 264 字节栈 copy"这一**机制**端到端跑通
   （设备上 on/off 不行是余量问题，不是机制问题）。这是唯一能在 QEMU 上验证
   "mcast 风格载体能覆盖 waiter"的路径。
4. **安全的方向性验证（真机只需一次）**：`exploit/src/geom.c` 的 poll 校准器
   （`geom.c:1-40` 的设计说明：命中时 `rt_mutex_waiter_equal()` 早退、未命中时 waiter
   保持内核原值，**两种结果都不解引用攻击者数据**）能直接测出 `D_W`，再算
   `off = D_c(静态,0x288) − D_W(实测)`。但 **C6 已把它从设备门禁里剔除**
   （`work/diag/REVIEW-FIXES-A.md` C6：`exploit/Makefile` 没有任何设备目标链接 `src/geom.c`，
   只有 `:56` 的 `geomtest` 用它）。要在真机上用它，必须先把 `src/geom.c` 链进设备目标
   ——这是**最小、最值得做**的一步（见 §7）。

---

## 3. Q3 —— `GL_HDR` / `GL_WAITER_OFF` 是否混用

**结论：不混用，但存在一处真实的口径歧义，是 B1 的同源问题。**

- `GL_WAITER_OFF` 是**载体缓冲区内的偏移**（`glstage.c:385` `uint8_t *w = g_carrier + GL_WAITER_OFF;`
  ——写的是 `g_carrier`，一块用户态栈/静态缓冲），与内核栈深度无直接关系；
- `GL_LOCK_OFF 0x040 / GL_W_OFF 0x0C0 / GL_FOPS_OFF 0x200 / GL_PAIR_BASE 0x400`
  是**回收页载荷内偏移**（`glstage.h:45-52`），经 `out->base = S + GL_HDR`（`glstage.h:65`）
  换算成内核地址。`dev-unix-nosym` 传 `-DGL_HDR=0`（`Makefile:205`）⇒ 载荷偏移 == 页偏移，
  于是 fake lock 内核地址 `S+0x40`、fake waiter `S+0xC0`、fops `S+0x200`、
  10 对 pair 占 `0x400…0xE00`、fake task `S+0x1400`（`glstage.c:342`：
  `uint64_t FT = S + 0x1400, PRV = S + 0x1800;`）——**全在同一页内，互不重叠**，且与"栈上的 waiter"（`S` 是**页**地址，
  waiter 在**内核栈**）本来就是两个不同对象，不存在混用。
- 唯一要注意的：`glstage.c:333-336` 有一条明确的"载荷偏移 ≠ 页内偏移"注释
  （xattr 构建 `GL_HDR=0x20` 时踩过 `FT` 整体错位 +0x20 的坑，`scapq-r1` 因此 panic）。
  `dev-unix-nosym` 用 `GL_HDR=0`，这条坑不适用。
- **但**：`GL_WAITER_OFF` 的默认值 `0x380`（`glstage.h:32`）是 **QEMU/gcc 的实测值**，
  而 `ghostlock-devprobe` 没有覆盖它（`Makefile:119-120`）⇒ 真机跑的就是 0x380，
  即 B1。这不是"混用"，是"设备目标漏改参数"。

**要还差什么**：给设备目标强制 `-DGL_WAITER_OFF=<mcast 实测>`，并在编译期加
`#if defined(GL_CARRIER_MCAST) && GL_WAITER_OFF == 0x380 → #error` 之类的硬断言，
避免再次出现"设备二进制悄悄用 QEMU 常量"。

---

## 4. Q4 —— S2 / `g_s2_bufs` 的来源，以及 `GL_HKIP_PID_ZERO` 是否必然 fail closed

### 4.1 lead 的核心事实（我已独立复核，**成立**）

| # | 断言 | 我的复核结果 |
|---|---|---|
| 1 | `recon/kernel_config.txt:281 CONFIG_SLUB=y` | ✅ 同处 `:280 # CONFIG_SLAB is not set` |
| 2 | `include/linux/slab.h:244 KMALLOC_SHIFT_HIGH = PAGE_SHIFT + 1 = 13`；`:267 KMALLOC_MAX_CACHE_SIZE = 1<<13 = 8192` | ✅（`PAGE_SHIFT=12`，4K 页，`recon/kernel_config.txt:625`） |
| 3 | `mm/slab_common.c:1106 create_kmalloc_caches()` 只注册 `KMALLOC_SHIFT_LOW(3)..KMALLOC_SHIFT_HIGH(13)`；`kmalloc_info[]`（`:1004-1012`）里的 `kmalloc-16k/-32k` 永不注册 | ✅ 循环上界就是 `KMALLOC_SHIFT_HIGH`（`slab_common.c:1113`） |
| 4 | `kcalloc(256,40)=10240 > 8192` ⇒ `mm/slub.c:4131` `kmalloc_large()` ⇒ `get_order(10240)=2`（16 KiB order-2），非 slab | ✅（管道侧调用点 `fs/pipe.c:1116`） |

⇒ **`kmalloc-16k` 这个 cache 在本内核根本不存在**，`work/diag/E-CARRIER-CANDIDATES.md` §12
与 `exploit/tools/ghostlock.c:531-532`（旧注释）"两条 1 MiB pipe 的 bufs 落在 kmalloc-16k
slab"的整个前提是**错的**。

### 4.2 `g_s2_bufs` 到底怎么算出来（按当前工作区代码）

1. `page_struct_for()`（`ghostlock.c:159-183`）把候选块地址换算成 `struct page *`：
   用的是**编译期** `PAGE_OFFSET=0xffffffc000000000` / `VMEMMAP=0xffffffbf00000000`
   （`ghostlock.c:113-118`）。这两个常量在 arm64 上确实**跨启动恒定**
   （`arch/arm64/include/asm/memory.h:332-336` 的 `virt_to_page()` 用宏常量；
   被随机化的是 `memstart_addr`，而它只影响 `__va/__pa` 的**物理↔虚拟差**，
   不影响 `(&~PAGE_OFFSET)>>6 | VMEMMAP` 这个位拼接）⇒ **这里是对的**（见 §5）。
2. `s2_verify_and_arm()` 用 S1 的假锁做两次 redirect（`ghostlock.c:451`）：
   把 `pg[k]` 写进 `g_s2_cand[k]`，假设那就是某条 pipe 的 `bufs[0].page`。
3. 再读 64 条 pipe 各 4095 字节（`ghostlock.c:470-489`），
   若某条 `word0 == pg[k]` ⇒ `g_s2_bufs = g_s2_cand[k]`（`ghostlock.c:500-508`）。
4. 只有 `VERDICT: S2-VERIFY-OK`（`ghostlock.c:501`）才 `gl_bytezero_init(g_s2_bufs, …)`
   （`ghostlock.c:512`）。

所以 `g_s2_bufs` **不是猜 S2**，是"猜候选(2 选 1) + 用 redirect/readback 自证"。
设计上是对的；**问题是自证从未成功**。

### 4.3 证据：S2 自证 0 次成功

`grep -ac "VERDICT: S2-VERIFY-OK" work/logs/*.log` 全仓库 = **0**；
`work/logs/s2v-r*.log` 共 15 份，逐份统计：

| 日志 | `S2-VERIFY-OK` | `S2-VERIFY-FAIL` | `S2-GUARD-FAIL` |
|---|---|---|---|
| s2v-r4/r5/r6/r8/r10/r16/r17 | 0 | 1 | 0 |
| s2v-r13 | 0 | 0 | 1 |
| s2v-r1/r3/r9/r11/r14/r15 | 0 | 0 | 0（未到该阶段） |

其中**最新的一次**（`s2v-r16`，对应 19:24 那版重构后的代码）：

```
s2v-r16.log:1278 [s2] S2-PIPES-ARMED resized=64/64 (order-2 pipe bufs; there is no kmalloc-16k cache: KMALLOC_SHIFT_HIGH=13)
s2v-r16.log:1280 [s2] acquired S2=0xffffffd216c18000 candidates=…/…c1c000 … resized=64 delivered=64
s2v-r16.log:1287 [s2] redirect cand0 0xffffffd216c18000 buf[0].page <- pg=0xffffffbf485b0600 rc=0
s2v-r16.log:1294 [s2] redirect cand1 0xffffffd216c1c000 buf[0].page <- pg=0xffffffbf485b0700 rc=0
s2v-r16.log:1295 [s2] readback: read=64/64 hits=cand0:pipe-1 cand1:pipe-1
s2v-r16.log:1296 [s2] VERDICT: S2-VERIFY-FAIL (no pipe bufs at either candidate; …)
s2v-r16.log:1297-1360  pipe0..pipe63 全是 word0=0x5353535353535353（预暖填充）
```

⇒ 64 条 pipe 的 `bufs[0].page` **没有一条**落在 `S2` 或 `S2+0x4000`。
`resized=64/64` 说明 64 次 order-2 分配确实发生了，但没抢到刚删的块。

**最新一次（`s2v-r17`，20:14 那版代码）加进了 buddy 计数，结论更硬**：

```
s2v-r17.log:1281 [s2] buddy before resize: order2=191 order3=161 order4=88
s2v-r17.log:1283 [s2] buddy after resize:  order2=191 order3=96  order4=89
s2v-r17.log:1284 [s2] S2-PIPES-ARMED resized=64/64 bufs_per_pipe=512 buf_order=3
s2v-r17.log:1293 [s2] redirect cand0 0xffffffc660798000 buf[0].page <- pg=… rc=0
s2v-r17.log:1300 [s2] redirect cand1 0xffffffc66079c000 buf[0].page <- pg=… rc=0
s2v-r17.log:1301 [s2] readback: read=64/64 hits=cand0:pipe-1 cand1:pipe-1
s2v-r17.log:1302 [s2] VERDICT: S2-VERIFY-FAIL (no pipe bufs at either candidate; …)
```

`order3 161→96 = −65`（= −1 次合并 −64 次请求），`order4 88→89 = +1`（= 合并出来的那块）
⇒ **目标块在释放时就和 order-3 伙伴合并成了 order-4，`order3` 请求永远拿不到它。**
这解释了 r16 的 64/64 全 miss，并且说明"猜候选 + redirect 自证"的设计对**合并**这一层
完全没有防范：每次 boot 的合并与否不同，候选地址集合也随之不同。

⇒ **`g_s2_bufs` 没有可靠来源，实测层面成立（0/15）。**

### 4.4 `GL_HKIP_PID_ZERO` 是否必然 fail closed —— **是，代码路径如下**

```
GL_S2_INTEGRATION 分支
  ghostlock.c:4513  if (s2_verify_and_arm(hwfd) != 0) {
  ghostlock.c:4517      printf("[s2] S2 unavailable: refusing the pid=0/credential chain and parking (fail closed)")
  ghostlock.c:4519-4520 for (;;) pause();        ← 进程永久 park，后面全部不执行
  }
        ↑ 归一化失败条件：
  ghostlock.c:429  if (g_s2_resized <= 0 || g_s2_nfd_pipes < 2)   → return -1
  ghostlock.c:437  if (!pg[0] || !pg[1])                          → return -1
  ghostlock.c:495  if (hit[0] < 0 && hit[1] < 0)                  → return -1  ← 实测必中（:495 在 :488 的 printf 之后）
  ghostlock.c:527  if (brc == 0) g_s2_ready = 1; 否则 return -1

即使 S2 侥幸成功，HKIP 分支仍然要求 gl_bytezero() 返回 0：
  ghostlock.c:4730  rp = gl_bytezero(idx, 0);
  ghostlock.c:4738  printf("[gl] HKIP-BYPASS-UNAVAILABLE: refusing the credential swap …")
  ghostlock.c:4741  gl_park_safe(hwfd, "hkip-unavailable");
  （gl_bytezero 未 arm 时 return -1：exploit/src/glstage.c:126 `if (!g_bz.ready) return -1;`）
```

**旁证：设备路径的 HKIP 分支从未在任何日志中执行过。**
`grep -rl "hkip pid0" work/logs/` = **0 个文件**；`grep -rl "HKIP-BYPASS-UNAVAILABLE"` = 0；
`grep -rl "S2-VERIFY-OK"` = 0；`grep -rl "bytezero arm"` 只有 `bz-r1/bz-r2`
（那是**独立**的 bztest：`work/logs/bz-r2.log:1020 [bz] VERDICT: BYTEZERO-OK`，
证明 `gl_bytezero` 机制本身在 QEMU 可用，但**它的 `bufs` 地址是 root 引导拿的**）。

### 4.5 反证：QEMU 的 uid 0 走的**不是**这条路

`grep -rl "PROOF: MARK_UID0"` 命中的日志里，HKIP 全部是**位图写**：

```
work/logs/scapq-nosym-r2.log:1197 [gl] hkip bit: bits=0xffffff9ca080c000 pid=207 write@0xffffff9ca080c014 rc=0
work/logs/scapq-nosym-r2.log:1204 [gl] hkip gid bit: bits=0xffffff9ca080b000 rc=0
work/logs/scapq-nosym-r2.log:1222 [gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207
work/logs/scap-drain-r3.log:1191  [gl] hkip bit: … write@…c06e rc=0   → :1216 PROOF: MARK_UID0
```

即 `GL_HKIP_BITMAP_WRITES` 默认分支（`ghostlock.c:4744-4793`），该分支的注释
（`ghostlock.c:4674-4691`）**明确写着 "NOT USABLE ON THE DEVICE"**：`CONFIG_HHEE=y`
下三张位图页是只读+监控（`hkip_register_bits()` → `hkip_hvc3(HKIP_HVC_ROWM_REGISTER,…)`，
`drivers/hisi/hhee/hkip/critdata.c:25-34`、`:152-157`），EL1 store 会 fault。

⇒ **"QEMU 拿到 uid 0" 与 "真机拿到 uid 0" 走的 HKIP 分支不是同一条**，
QEMU 的成功**不能**作为设备路径已验证的证据。

### 4.6 要还差什么（最小）

1. 放弃"靠 slab 计数器证 placement"的思路（cache 不存在），改成**几何证 placement**：
   `F_SETPIPE_SZ` 的 10240 B 是 order-2，一次 resize 就占一个 order-2 块；
   与其猜"刚删的 order-3 被劈成两半"，不如**直接让 order-2 分配的目标块地址可推导**
   （例如先把目标 order-3 块拆开：先做一次 order-2 分配把 32 KiB 劈成两个 order-2，
   再释放其中一个，即可精确知道下一个 order-2 的地址）。
2. 在 `gl_bytezero_init()` 之前加"placement 已自证"的硬门槛（现在 `hit` 判定已经有了，
   只需保证**先自证再 arm**，不要像 §4.7 那样先盲写）。
3. HKIP 仍需要一条**不需要 `bufs` 地址**的 4 字节清零通道（见 §7）。

### 4.7 ★ 新增发现（B3）：去掉 `newslabs` 守卫后，redirect 变成**盲写**

旧代码的 `if (g_s2_newslabs <= 0) return -1;`（守卫）虽然前提错（cache 不存在，
恒为 -1 ⇒ 每份有 `[s2]` 输出的日志都 fail closed（7 份：r13 是 S2-GUARD-FAIL，r4/r5/r6/r8/r10/r16 是 S2-VERIFY-FAIL）），但它**保护了一个危险动作**：`ghostlock.c:451` 的
两次 redirect 是"把 `pg[k]` 写进 `g_s2_cand[k]`"，即
**向一个归属尚未证明的 order-3 块写 8 字节内核指针**。
现在守卫换成了 `g_s2_resized > 0`（`ghostlock.c:429`），
它只证明"有 64 次 order-2 分配发生过"，**不证明** `S2/S2+0x4000` 上坐着 pipe bufs。

`s2v-r16` 就是这个状态：两次 redirect `rc=0`（写成功了），但 readback 全 miss
⇒ **那两笔 8 字节写落在了别的内核对象上**（QEMU 上没崩是运气）。
真机上这是**直接的 panic 源**，且代价比 groom 失败高（KASLR 重随机 + 重启）。

⇒ 这条必须在任何真机执行前修掉：redirect 前必须有**不依赖 GC 的归属证明**
（见 §7 的第 1 条），或者把 redirect 改成"先读、确认是 bufs 再写"
（需要读通道，正好是 `bufs` 不存在的死循环——所以真正的解法是 §7 第 1 条）。

### 4.8 ★ 第二个 B3 级发现：`s2v-r17` 的候选地址集合与"合并"矛盾（仍在盲写）

`s2v-r17` 那版把候选改成 `S2 & ~0x8000` 与 `+0x8000`（`ghostlock.c` 里
`uint64_t base64 = g_s2_cand[0] & ~0x8000ULL;`），但同一份日志的 buddy 计数说明
**目标块的 order-3 伙伴已被合并进来**（`order4 +1`、`order3 −65`）。这两件事合起来意味着：

- 若合并发生（r17 的实际情况），我们**只知道合并后的 64 KiB 块里"目标 32 KiB 是其中一半"**，
  但**不知道是哪一半**（`__free_one_page()` 与 buddy 的左右归并取决于 pfns 与
  `page_is_buddy()` 的判定，`mm/page_alloc.c`）；代码用 `& ~0x8000` 假设"目标块是低半"，
  **这个假设没有任何证据**；
- 若合并没发生，则候选应是两个 32 KiB 半块，而不是 64 KiB 基址。

⇒ 现在这一版**同时**向 `base64` 和 `base64+0x8000` 各写一次 8 字节（`ghostlock.c` 的
`redirect cand` 两次 `gl_write`），**两次都是对"归属未证明的 64 KiB 块"的写入**——
比 r16 的盲写**范围更大**（r16 只碰 32 KiB 的两个半块，r17 碰 64 KiB 的两个半块）。
这在真机上等价于"向一块可能是别人的 order-4 页写 16 字节"。

**结论不变、更强**：§7-1 的"先把 redirect 恢复 fail-closed"仍然是最紧急的一条；
而"猜候选"这条路线在**合并**这一层面前是不可收敛的——正确做法必须是让
`bufs` 地址**可推导**（先自己制造一个确定性的 order-N 空洞并记住它的地址），
而不是每轮换一组候选去试。


---

## 5. Q5 —— `GL_HKIP_PID_ZERO_DIRECTMAP`（`mm & ~0xffffffff`）会不会 fault

### 5.1 lead 的两点必须分开陈述（我复核成立）

- `grep -c RANDOMIZE_MEMORY recon/kernel_config.txt` = **0**：`CONFIG_RANDOMIZE_MEMORY`
  是 x86 专属，arm64 没有这个选项 ⇒ **不能**用它论证"线性映射基址固定"或"随机"。
- `CONFIG_RANDOMIZE_BASE=y`（`recon/kernel_config.txt:783`）在 arm64 上通过
  `memstart_addr` 平移线性映射：
  `arch/arm64/mm/init.c:665-678`（`if (IS_ENABLED(CONFIG_RANDOMIZE_BASE)) { …
  memstart_addr -= ARM64_MEMSTART_ALIGN * ((range * memstart_offset_seed) >> 16); }`），
  `memstart_offset_seed = seed >> 48`（`arch/arm64/kernel/kaslr.c:129`）。
- `ARM64_MEMSTART_ALIGN = 1<<SECTION_SIZE_BITS`（`arch/arm64/include/asm/kernel-pgtable.h:111-115`
  + `arch/arm64/include/asm/sparsemem.h:22-26`，`recon/kernel_config.txt` 与 `work/dev/device-info/config.txt` 均**未设** `CONFIG_HISI_LB_L3_EXTENSION`
  ⇒ `SECTION_SIZE_BITS=30`；且 `CONFIG_SPARSEMEM_VMEMMAP=y`（`recon/kernel_config.txt:676`）
  满足 `ARM64_MEMSTART_SHIFT < SECTION_SIZE_BITS` ⇒ 走 `ARM64_MEMSTART_ALIGN=1<<30` 分支）⇒ 步长 **1 GiB**。

### 5.2 两件不同的事（务必区分）

| 问题 | 答案 | 依据 |
|---|---|---|
| `PAGE_OFFSET` / `VMEMMAP_START` 编译期常量在真机上是否仍成立？ | **成立**（跨启动不变） | `arch/arm64/include/asm/memory.h:77-88` 是纯宏；`virt_to_page()` 在 `CONFIG_SPARSEMEM_VMEMMAP` 下用 `(&~PAGE_OFFSET)>>6 | VMEMMAP_START`（`memory.h:332-336`），随机化只进 `memstart_addr`/`kimage_voffset`，不进这两个宏 |
| 线性映射的**起始虚拟地址**是否随机？ | **随机**（1 GiB 步长，`memstart_addr` 可被减到很小的负值） | 同上 `init.c:665-678` |

⇒ 所以 `page_struct_for()`（`ghostlock.c:159-183`）与 `bz_pg()`（`glstage.c:74-80`）
用编译期常量算 `struct page *` **是对的**（lead 此前对 G2 的判断成立）；
但**"线性映射覆盖哪些虚拟地址"是每次启动不同的**。

### 5.3 `mm & ~0xffffffff` 会不会未映射

写原语的语义（`work/diag/EVIDENCE.md` §四，我复核源码一致）：

```c
/* linux/rbtree_augmented.h:183-193，case 1 的 "child = node->rb_right = 0" 分支 */
pc     = node->__rb_parent_color;      /* = VALUE（我们控制） */
parent = __rb_parent(pc);              /* = VALUE & ~3 */
__rb_change_child(node, tmp, parent, root);   /* :137-143 → if (parent) 读 parent->rb_left */
```

即 **VALUE 必须可解引用**（`EVIDENCE.md` §四结论 2 也是这么写的）。
`mm & ~0xffffffff` 把 mm 向下取整到 4 GiB 边界；mm 在线性映射里，
线性映射的**已映射区间**只有 RAM 那一段（本机 2 GiB 虚拟机 / 设备 6 GiB），
取整后**可能落到该区间之下**（未映射）⇒ `__rb_change_child()` 读 `parent->rb_left`
处 fault（`rt_mutex_dequeue → rb_erase_cached → __rb_erase_augmented`，
`kernel/locking/rtmutex.c:312-317`）。

**能否静态判定？不能。** 但可以给出量级：映射宽度 ≈ RAM 大小（设备 6 GiB），
向下取整位移 ∈ [0, 4 GiB) ⇒ 粗估**约 2/3 的启动会落到未映射区**（还取决于 mm 在映射内的位置）。
真机代价是 panic。

**实证旁证**：QEMU 上 `ghostlock-scapq-dmz` 跑了 3 次，`dmz-r1.log:1142` 与
`dmz-r3.log:1146` 都在 `rt_mutex_adjust_prio_chain+0x1b8` 处
`Unable to handle kernel NULL pointer dereference at virtual address 00000038`，
`dmz-r2.log` 则没崩（但也没拿到结果：全日志无 `hkip dmz` 行）。
⇒ 这条 A/B 从未产出过"pid=0 放行"的证据。

**还要差什么**：`GL_HKIP_PID_ZERO_DIRECTMAP` 不应作为设备路径
（`Makefile:180-183` 已注明 "NOT a device path"，H5 驳回保留为 A/B 也是对的）。

---

## 6. Q6 —— 真机"只读纪律"的缺口（逐条：内核写 vs 用户态写）

| # | 动作 | 代码位置 | 类型 | 真机是否会发生 |
|---|---|---|---|---|
| W1 | `gl_write()` 目标写（`*(TARGET)=VALUE`） | `glstage.c:385-405`（构载体）+ `:452`（触发） | **内核写** | 只有进入写阶段才发生；devprobe 从未进入（§1.2）。`dev-unix-nosym` 一进入就是 1+ 次 |
| W2 | `gl_bytezero()` 的 4 字节合并写 | `glstage.c:124-162`（redirect 字段在 `:149`） | **内核写**（且先有一次 8 字节 redirect） | 需要 S2 armed；从未成功 |
| W3 | S2 redirect：向 `S2 / S2+0x4000` 写 8 字节 | `ghostlock.c:451` | **内核写（盲写）** | 只要 S2 走到这一步就会执行——**B3，最危险的一条** |
| W4 | `shrink` 写 `/sys/kernel/slab/mm_struct/shrink` | `ghostlock.c:4185` | 内核写（写 sysfs） | **不会**：所有设备目标都带 `-DGL_NO_SHRINK`（`Makefile:120/205/215/246/254`） |
| W5 | `random_table[5].data` 恢复写（cleanup） | `ghostlock.c:2297`（`gl_park_safe`） | **内核写** | 只有写阶段之后才发生 |
| W6 | `mknod("/dev/ashmem")` + `unlink()` | `glstage.c:687-689` | 用户态写（根文件系统/设备节点） | 会发生，但被 SELinux 拒：`dev-devprobe-r3.log:121`、`r5.log:141` `[gl] mknod /dev/ashmem: Permission denied` |
| W7 | 把 `/exploit` 拷到 `/tmp/h` 并 `chmod 0755` | `ghostlock.c:4298-4311` | 用户态写 | `/exploit` 不存在 ⇒ 跳过（`dev-devprobe-r5.log` 无 "helper staged: ok"，只有 `FAILED`） |
| W8 | boot-once 标记 `/data/local/tmp/.gl-boot-once`、`/tmp/.gl-boot-once`（`O_CREAT\|O_EXCL`） | `ghostlock.c:4603` | 用户态写 | 进入 cred 链才会执行；SELinux 可能拒（失败仅打 WARNING，不致命） |
| W9 | proof 文件写（多条路径，`O_CREAT\|O_TRUNC`） | `ghostlock.c:1742` | 用户态写 | 只有子进程 uid 0 后才发生 |
| W10 | `kill(pid, SIGKILL)`（仅自己的子进程，~20 处） | 例：`ghostlock.c:1348/1371/1379/1423/2541/3671/3844` | 进程信号（非内核写） | 会大量发生（groom 用 kill 释放 mm）；只杀自己 fork 的子进程 |
| W11 | `pipe()` + `F_SETPIPE_SZ`（S2） | `ghostlock.c:572` | 内核分配（非"写"） | 只有 S2 路径 |
| W12 | 读 `/proc/sys/kernel/random/boot_id`、`/proc/<pid>/stat`、`/proc/zoneinfo`、`/proc/misc` | `ghostlock.c:698/1944/…` | 只读 | 会（无副作用） |

**纪律结论**：当前代码**没有** `proc/sys` 写、没有 `reboot()`、没有 `shrink`（设备目标），
唯一的"内核写"是 W1/W2/W3/W5。**但 W3 是盲写**，它的触发条件比"链跑通"低得多
（S2 acquire 成功即可），因此**"只读纪律"在 S2 这一段实际上是破的**：
设备上一个 uid 2000 进程可以在**没有证明归属**的情况下向任意 order-3 块写指针。
必须先在代码层把 W3 关掉（§7-1）。

---

## 7. 最小可行修复方向（只给方向，不写代码）

按"先解阻塞、再谈成功率"排序。**1→3 不做完，不应再接触设备。**

1. **消除 S2 盲写（B3，最高优先）**
   在 `ghostlock.c:451` 两次 redirect 之前加"归属已证"的前置条件，且这个条件必须
   **不依赖 slab 计数器**（cache 不存在）。可行方向：不要让 order-2 分配去"抢"
   一个刚被劈开的 order-3；改成**先制造已知的 order-2 空洞**——
   先做一次 10240 B 的 order-2 分配把 32 KiB 目标块劈成两半（此时两半地址可从上一次
   已知块推出来），释放其中一半，再做 `F_SETPIPE_SZ` 吃掉它。这样 `bufs` 地址是
   **推导**的而不是**猜+自证**的，`readback` 从"安全前提"降级为"断言"。
   在做到之前，把 redirect 恢复成 fail-closed（宁可 0 成功率，也不要盲写）。

2. **补一个真机能用的 `D_W` 实测（B1 的前提）**
   把 `exploit/src/geom.c` 的 poll 校准器链进设备目标（`Makefile` 设备 recipe 现在是
   `tools/ghostlock.c src/glstage.c`，加 `src/geom.c`），真机首次执行**只做校准**
   （它命中/未命中都不解引用攻击者数据，`geom.c:1-40` 的设计论证成立）。
   拿到 `D_W` 之后，`GL_WAITER_OFF = 0x288(静态 D_c) − D_W(实测)`，
   并按 `off ≤ 0xa8` 硬校验；越界就整体放弃。

3. **给设备目标加编译期硬断言**
   `#if defined(GL_CARRIER_MCAST) && (GL_WAITER_OFF == 0x380) → #error`；
   以及 `#if GL_HDR != 0 && defined(GL_CARRIER_MCAST)` 之类的口径检查，
   防止再出现"设备二进制悄悄用 QEMU 常量"（B1 的直接成因）。

4. **HKIP 4 字节清零的另一条通道（B2 的替代）**
   当前设备路径把整条提权链**押在**一个需要 `pipe->bufs` 内核地址的原语上。
   替代方向（都不需要在真机上先做无守卫的写）：
   - 用**写原语的"值"字段**构造一个低 32 位为 0 的**已映射**指针
     （不是 `mm & ~0xffffffff`，而是取一块我们**自己拥有**的、地址已知的 order-3 块
     的 4 GiB 对齐别名——但需要先证明别名已映射，见 §5，仍不可取）；
   - **★ 方向（源码层成立，几何层仍卡在同一个 4 GiB 对齐难题）：让 `task->pid` 本身变成 0，但用一次
     普通指针写而不是字节写。** `hkip_check_uid_root()` 的第一步是
     `hkip_get_current_bit(hkip_uid_root_bits, true)` → `hkip_get_task_bit()` →
     `pid_t pid = task_pid_nr(task); if (pid != 0) return hkip_get_bit(...)`
     （`include/linux/hisi/hkip.h:55-62` + `drivers/hisi/hhee/hkip/critdata.c:57-64`），而本内核的
     `task_pid_nr(tsk)` 是 **`return tsk->pid;`**（`include/linux/sched.h:1698-1701`），
     `tsk->pid` 就是 `struct task_struct` 里的那个 `pid_t` 字段本身。
     ⇒ 把那个 4 字节字段清 0 需要字节写；**但 `pid` 与 `tgid` 在
     `task_struct` 里是相邻的两个 `pid_t`**，所以一次 8 字节写
     `*(u64*)(task+pid_off) = VALUE` 只要 VALUE 的低 32 位为 0 就等价于 `pid=0`
     （tgid 变成 VALUE 高 32 位，`EVIDENCE.md` 九·二十五补 已实测设备上
     `pid` 的 HKIP 索引字段在 `task+0x5F8`，且 `hkip_get_bit`（`hkip.h:32-38`）对
     `pos >= PID_MAX_DEFAULT`（=0x8000，`include/linux/threads.h:28`）时返回 false ⇒ tgid 变脏也无副作用）。
     关键：**VALUE 必须是可解引用内核指针**（§5.3）。低 32 位为 0 的合法内核指针
     ⇒ 需要一块 4 GiB 对齐的 **已映射** 内核地址，这正是 §5.3 里
     `mm & ~0xffffffff` 的同一个难题，所以**这条不能靠"取整"**，只能靠
     "找一块已知 4 GiB 对齐的内核映射"（例如某个固定 VA 的 `vmemmap`/`fixmap`
     区段——需在设备 Image 上确认这些区段的首个已映射页是否 4 GiB 对齐）。
   - 另一条更省事的思路：`hkip_init_task()`（`critdata.c:133-148`）与
     `commit_creds()` 的 `hkip_update_xid_root(new)`（`kernel/cred.c:696`）都会按
     `task_pid_nr(task)` 维护位图；若能让 `task->pids[PIDTYPE_PID].pid` 指向
     `init_struct_pid`（`work/ota/Image-hma.kallsyms:181980 ffffff800b3d3bc8 d init_struct_pid`，
     **该符号确实在设备符号表里**），`__task_pid_nr_ns(...)` 会走
     `pid_nr_ns(rcu_dereference(task->pids[type].pid), ns)`（`kernel/pid.c:535`）
     返回 0。但这**只影响 `__task_pid_nr_ns()`**，而 HKIP 用的是
     `task_pid_nr()` = 直接读字段（`sched.h:1698`）⇒ **这条路对 HKIP 无效**，
     仅记录以免后人重走。

5. **核实 `tgid` 的设备偏移（"8 字节写 `pid=0`"方案依赖它，但它是可核实的）**
   源码层：`struct task_struct` 里 `pid_t pid; pid_t tgid;` 是**相邻两行**
   （`include/linux/sched.h:1136-1137`），且 `task_pid_nr()` 直接 `return tsk->pid;`
   （`sched.h:1698-1701`）——注意本内核 **`CONFIG_NAMESPACES` 未开**
   （`recon/kernel_config.txt:199 # CONFIG_NAMESPACES is not set`），所以
   `task_pid_nr()` 不受 pid-ns 影响，读的就是那个字段。
   ⇒ 若设备 `pid=0x5F8`，则 `tgid=0x5FC`，一次 8 字节写 `*(u64*)(task+0x5F8)`
   的低 4 字节正好覆盖 `pid`（小端）。
   **仍需核实**：`notes/REFERENCE-TABLE.md:684` 只给了 `pid=0x5F8`，没给 `tgid`；
   要再找一处**同时读 pid 与 tgid** 的代码（`task_tgid_nr` / `__set_task_comm` /
   `getppid` 路径）在 `work/ota/Image-hma` 上交叉验证 `0x5FC`。
   **在此之前，`task+0x5F8` 写 8 字节的方案只能算"源码自洽"，不算"设备已验证"。**

6. **文档口径修正（低优先但必要）**
   - `notes/CURRENT-STATE.md:49`、`notes/DELIVERY.md:96/161`、`notes/DEVICE.md:495` 的"4 次全部 panic 重启"
     → 改为"4 次尝试中 3 次有日志、1 次未连上；3 次均止步于载体，无 panic 记录
     （adb 通道无法记录 panic）"；
   - `work/diag/DEVICE-RUN-PLAN-A.md:13` 的 G2 行把 `bz_pg()` 的正确性当成
     `GL_HKIP_PID_ZERO` 可用的依据 —— 这两件事无关（`bz_pg` 只解决**地址换算**，
     不解决 `bufs` **地址来源**）；应补一句"`bufs` 地址来源未解决 ⇒ G2 仍不满足"。

---

## 8. 静态层面无法判定的（如实列出，不编造）

1. **真机 r3/r4/r5 到底有没有 panic**：日志是被 adb 通道截断的（末行正好是载体前一行
   `dev-devprobe-r3.log:136` / `r4:142` / `r5:156`），panic 记录需要串口/`pstore`，
   本仓库没有（`/sys/fs/pstore` 目录 0750，`notes/DEVICE.md` 五·补十一 已实测不可读）。
   只能确定"未进入写阶段"；"是否 panic"**既不能证实也不能证伪**。
   若要以后能取证，唯一办法是接串口（`console=ttyAMA0` 在设备上是真实可用的 UART，
   见 `work/logs/gl-dev-r1.log:962` 的 `console=ttyAMA0 earlycon=pl011,0x9000000`）。
2. **mcast 的 `D_c=0x288` 是否准确**：本仓库从未实测过这条链（§2.2），
   且静态方法的方向曾经错过一次（H9）。
3. **设备上 `setsockopt(MCAST_JOIN_SOURCE_GROUP)` 是否被 SELinux 拦**：
   `selinux_socket_setsockopt` 只查 `SOCKET__SETOPT`（`security/selinux/hooks.c:4664-4673`），
   与 `/dev/hwlog_exception` 的 `ioctlcmd` 按命令号放行不是同一套规则，
   大概率放行，但**必须在真机读一次返回值**（只读、无副作用：载荷全 0 的 264 字节
   setsockopt 会被 `EADDRNOTAVAIL` 拒，不写任何内核对象）。
4. **S2 的 64 次 order-2 分配为何抢不到目标块**：需要 buddy 侧观测（`/proc/buddyinfo`
   在设备上不可读），只能靠 QEMU 复现。
5. **`mm & ~0xffffffff` 在具体某次启动是否已映射**：取决于该次 `memstart_offset_seed`，
   无法静态判定（§5.3）。

---

## 9. 一页结论（给 lead）

- **可达性**：当前代码状态下，真机 uid 0 **不可达**。理由分两类：
  - *几何类*：真机跑过的二进制用错载体偏移（`0x380` vs 需要的 `0x4e0`），而且 erec 载体
    在设备上**物理装不下** waiter（`0x538 > 0x508`）⇒ 写阶段根本没开始；
  - *设计类*：设备 HKIP 分支唯一可行路径依赖 `gl_bytezero`，后者依赖一个**从未自证成功**的
    `pipe->bufs` 地址（`kmalloc-16k` cache 在本内核不存在，`kcalloc(10240)` 是 order-2），
    而 `s2_verify_and_arm()` 的 fail-closed（`ghostlock.c:4513-4520`）会把整条链停在
    `HKIP-BYPASS-UNAVAILABLE`（`ghostlock.c:4738`）之前。
- **QEMU 的 uid 0 不能外推到真机**：它走的是 HKIP **位图写**
  （`scapq-nosym-r2.log:1197/1204`），该分支源码注释自己写着设备上不可用（`ghostlock.c:4674-4691`）。
- **最紧急的安全问题**不是可行性，而是 S2 的两次 **redirect 盲写**
  （`s2v-r16.log:1287/1294` 写成功、`:1295` 全 miss ⇒ 写进了别人的对象；
  `s2v-r17` 把盲写范围从一个 32 KiB 块扩到两个 32 KiB 半块，见 §4.8）。
  这一条在真机上等价于"随机 8 字节内核写 + 大概率 panic"，**与 uid 0 可达性无关地必须先修**。
- **一个必须写进结论的时序事实**：`ghostlock.c` 在本次审查期间被持续修改
  （19:24、20:06、20:14 各一次，`s2v-r15/r16/r17/r18` 四份日志对应至少三版不同实现），
  S2 那一段每版都在变：`s2v-r16` 是 order-2 候选（两个 32 KiB 半块），
  `s2v-r17` 是 order-3(2 MiB pipe)+order-4(4 MiB pipe) 双档并改成 64 KiB 基址候选，
  `s2v-r18`(20:15) 连 `[s2]` 都没打印到（停在 ks 侧）。任何"已经修好了/已经验证了"的说法
  都要先钉住二进制 sha256 与日志时间戳（`work/diag/E-CARRIER-CANDIDATES.md` §7 记过
  `ghostlock-dev-unix-nosym` 的 sha256 `cd036c2f…`，`DEVICE-RUN-PLAN-A.md` 记过
  `7c24c86c…`——**两者不同**，说明设备二进制也被重建过至少一次）。
- **最小修复顺序**：§7-1（关掉盲写）→ §7-2（真机只做 geom 校准）→ §7-3（编译期断言）
  → §7-4（找一条不需要 `bufs` 地址的 HKIP 通道）。
  在 §7-1 完成前，**不建议对真机做任何操作**（包括"只读探测"，因为 mcast 那一发也是
  一次真实的 `setsockopt`，虽然无害，但没有必要在盲写未修时增加变量）。
