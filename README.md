# HMA-AL00 内存态 root 项目

> 华为 Mate 20 (HMA-AL00) / Kirin 980 / HarmonyOS 4.0.0 / Linux 4.14.116
> 目标：**不解 bootloader 锁**，纯内存态提权，重启回滚
> 漏洞：**GhostLock (CVE-2026-43499)** —— futex PI `remove_waiter()` UAF

---

## 现在到哪一步了

- **原厂内核已在 QEMU 跑到用户态**（稳定，零 panic）
- **`-EDEADLK` 回滚 + 悬空 `pi_blocked_on` 稳定复现**
- **KASLR slide 已解决**：uid 2000 下 `/proc/kallsyms` 仍给真实地址
- **写原语已证实**：内核解引用了我们填进 `rt_waiter.lock` 的值
- **内核栈地址已能拿到**（第 41 轮）：一个普通 SIGSEGV + `print-fatal-signals=1`
  即可让内核打印 `task:` 与 `task.stack:` 真实地址，uid 2000 有效
- **栈方案 walk 已走到断言**（第 44–45 轮）：`A = stack + 0x3870` 可行，
  载体数据被内核读到（`x28==A`、`x24==我们填的值`）
- **提权（uid=0）未完成** —— 卡在"泄漏到的栈地址"与"实际使用的栈"
  因 `fork`/`exec` 后的分配顺序而错配

> 权威状态见 **[notes/CURRENT-STATE.md](notes/CURRENT-STATE.md)**。

### 已证实的写原语（第 21 轮，仍有效）

载体：`erecovery_write_event_user`（`/dev/hwlog_exception`，`ioctl 0xad01`），
1288 字节栈拷贝落在 T 自己的栈上，缓冲区偏移 `0x380` 正好覆盖悬空 waiter。

只改 `waiter->lock` 的 8 字节，内核崩溃地址精确跟随：

| 填入 `lock` | 内核报错地址 | PC |
|---|---|---|
| `0` | `00000000` | `_raw_spin_trylock+0x1c` |
| `0xdead0000dead0000` | `dead0000dead0000` | `_raw_spin_trylock+0x1c` |
| `0xdead0000dead1111` | `dead0000dead1111` | `_raw_spin_trylock+0x1c` |

详见 [notes/WRITE-PRIMITIVE-PROVEN.md](notes/WRITE-PRIMITIVE-PROVEN.md)、
[notes/DEREF-CHAIN.md](notes/DEREF-CHAIN.md)。

### 写链的真实语义（第 36 轮修正，务必以此为准）

第 21 轮的"写 A"是**错误**的。反汇编修正后是**自引用写**：

```asm
+0x4a8  ldr  x0,  [x27, #24]      ; x0  = *(x27 + 0x18)
+0x4ac  add  x24, x27, #0x18      ; x24 = x27 + 0x18      <- 覆盖 x24
+0x4b0  cmp  x0,  x24
+0x4b4  b.eq +1372                ; 相等 -> 整个写块跳过
+0x4c0  bl   rb_erase_cached      ; 否则先把 *(x27+0x18) 当 rb_node 遍历
+0x4c4  str  x24, [x27, #24]      ; *(x27+0x18) = x27+0x18
+0x4d8  brk  #0x800               ; 断言 *(x27+0x38) == A
```

**`*(P) = P`，`P = *(A+0x10) + 0x18`**，`A = waiter->lock`。
不能写任意值到任意地址。两个可用行为：
`*(P)==P` 时**跳过写块、零 OOPS**（1-bit 探测）；否则先 `rb_erase_cached(*(P))`
再自引用写。详见 [notes/ROUND36-WRITE-IS-SELF-REFERENCE.md](notes/ROUND36-WRITE-IS-SELF-REFERENCE.md)。

### 栈地址方案：每一环已验证，只差分配顺序命中（第 41–46 轮）

1. **栈地址能拿到**（第 41 轮）：`print-fatal-signals=1` + 未处理 SIGSEGV →
   内核打印 `task: %p task.stack: %p`（真实地址），uid 2000 有效。
   调用链 `__do_user_fault → __show_regs → show_regs_print_info`。
2. **`A = stack + 0x3870` 可行**（第 44 轮，**推翻了第 43 轮的"结构性矛盾"**）：
   walk 走到断言 `+0x4d8`，`x28==A`、`x24==我们填的 x27`。
3. **只有"主线程 walk 兄弟线程"这个形状能触发**（第 44–46 轮）：
   自己 walk 自己、跨进程 walk 都不触发。
4. **载体必须由被 walk 的线程自己写**：v5 里 `x28` 对、`x27` 错，
   就是因为载体由 pthread 写而 `A` 指向主线程栈。
5. **槽位错配**（第 46 轮）：同样"第 1 个 pthread"在不同进程拿不同地址
   （1/5），无法用固定偏移修正；最小干扰把跨进程命中率从 0/8 提到 3/10。
6. **候选集很小**（第 46 轮）：409 样本低 24 位仅 112 种，全部 `0x4000` 对齐。
7. **枚举实测**（第 45–46 轮）：候选集里**确实包含正确答案**，
   但跨进程错配，7/7 未命中、零 OOPS。

**一句话：链路每一环都验证过了，唯独"泄漏到的地址"与"实际使用的栈"
不能保证是同一个对象。这是一个纯粹的分配顺序问题。**

### 已排除：`/dev/hisi_perf_ctrl` 不是读原语（第 47–48 轮）

发现一个**完全无权限检查**的 vendor misc 设备（`kernel/drivers/hisi/perf_ctrl/`），
`perf_ctrl_open()` 直接 `return 0`，全文件无一处 capability 检查，且内建进内核。
但实测：

- 节点模式是 **0644**（不是推测的 0666），uid 2000 **只能 O_RDONLY**
- `GET_DEV_CAP` 确实回读真实数据 `0x7`，但读类返回的是**固定能力掩码/统计值**，
  **不是任意内核内存**
- `SET_VIP_PRIO` 返回成功但效果未证实
- **没有提供项目最缺的"任意内核内存读"原语**

详见 [notes/ROUND47-PERF_CTRL-NO-PERM-CHECK.md](notes/ROUND47-PERF_CTRL-NO-PERM-CHECK.md)、
[notes/ROUND48-PERF_CTRL-REACHABLE.md](notes/ROUND48-PERF_CTRL-REACHABLE.md)。

### 卡在哪：泄漏地址 × 实际栈 错配

要让 walk 解引用到我们的载体，`A` 必须精确等于**被 walk 线程的**
`stack + 0x3870`。泄漏发生在会死的牺牲进程里，攻击发生在另一个进程里，
而 `thread_stack` 的分配顺序在 `fork`/`exec` 之后不可控。

完整清单见 **[notes/OFFLINE-STATUS.md](notes/OFFLINE-STATUS.md)** 与
**[notes/CURRENT-STATE.md](notes/CURRENT-STATE.md)**。

---

## 从哪里开始读

| 想了解 | 读这个 |
|---|---|
| **权威状态 / 证据 / 还没做什么** | **[notes/CURRENT-STATE.md](notes/CURRENT-STATE.md)** ← 先读 |
| 离线阶段门与实测结论 | [notes/OFFLINE-STATUS.md](notes/OFFLINE-STATUS.md) |
| **各 syscall 栈帧几何（实测）** | [notes/CARRIER-GEOMETRY.md](notes/CARRIER-GEOMETRY.md) |
| 内核算过哪些补丁、为什么 | [work/PATCHES.md](work/PATCHES.md) |
| 全部实测数据与结论 | [notes/REPORT.md](notes/REPORT.md) |
| 参数对照表 | [notes/GHOSTLOCK-PARAM-TABLE.md](notes/GHOSTLOCK-PARAM-TABLE.md) |
| 栈地址方案各轮进展 | `notes/ROUND41` ~ `notes/ROUND48` |

---

## 快速开始

```bash
# 一键看状态
bash scripts/status.sh

# 启动原厂内核到用户态（TCG，约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 带 payload 启动
TIMEOUT=250 bash scripts/boot-offline.sh exploit/build/stamp_chain

# 从 cmdline 给 payload 传参，免重打 initramfs
TIMEOUT=180 bash work/qb.sh "0xe0"
```

### 改内核后必须重跑

```bash
python3 scripts/verify-offsets.py          # 110 项设备偏移回归
python3 scripts/measure-carriers.py --write # 重算栈帧几何，刷新 carriers.h
python3 scripts/gen-target.py               # 刷新符号偏移
```

这三步是硬约束：`carriers.h` 和 `target_hma_al00.h` 里的数字都是
**编译器产物**，重编一次就可能变；脚本是唯一的真相来源。

---

## 已经证明的东西

| 项 | 证据 |
|---|---|
| 原厂内核能到用户态，`hw_futex_pi_enabled=1`，8 核 | `work/baseline/qemu-boot-ok.log` |
| 110 项关键结构体偏移与设备一致 | `python3 scripts/verify-offsets.py` |
| `-EDEADLK` 回滚可稳定复现（3/3） | `work/baseline/proof-edeadlk.log` |
| 超时能把 waiter 拉回用户态（信号不行） | `work/baseline/proof-timeout-unblock.log` |
| slide 可由 `kallsyms` 直接得到（uid 2000） | `work/logs/kres3.log` |
| 内核沿悬空 `pi_blocked_on` 走进 walk 并崩在 `waiter->lock` | `work/logs/scan_0x58.log` |
| **栈上盖章能命中 waiter** | ✅ `erecovery` 载体，偏移 `0x380`（第 21 轮） |
| **内核解引用我们填的 `waiter->lock`** | ✅ 三组值 → 三个精确匹配的崩溃地址 |
| **CVE 确切位置 `rtmutex.c:1847`** | `rt_mutex_start_proxy_lock()` 替别人排队却清 `current`（第 43 轮） |
| **栈地址能拿到（uid 2000）** | SIGSEGV + `print-fatal-signals=1` → `task:`/`task.stack:`（第 41 轮） |
| **`A = stack + 0x3870` 可行** | walk 走到断言，`x28==A`、`x24==我们填的值`（第 44–45 轮） |
| **pthread 栈跨进程复用 6/11** | 候选集仅约 23 个对象（第 45 轮） |
| **`/dev/hisi_perf_ctrl` 无权限检查、可达** | 节点 0644，uid 2000 可 O_RDONLY，`GET_DEV_CAP` 回读 `0x7`（第 47–48 轮） |

---

## 还没做的（离"能 root"还差这些）

1. **解决"泄漏地址 × 实际栈"错配** —— 这是当前唯一的核心卡点。
   栈地址方案每一环都已验证，只差让泄漏到的地址等于被 walk 线程的
   `stack + 0x3870`。候选策略：同进程内不杀进程地打印自己栈（`bad_el0_sync`
   形状理想但触发难）；或用 1-bit 探测在 8–11 个候选里搜索（每次失败要 panic）。
2. **持久 fake waiter / 页回收原语** —— 现在 fake waiter 只能落在**栈**上
   （生命周期极短）。需要把 `mm` 的 order-3 slab 释放掉抢回来，前提是先拿到
   `mm` 地址（KernelSnitch 侧信道已可泄漏 `mm`）。
3. **`rb_erase_cached` 写原语** —— 有了持久 fake waiter 之后才谈得上。
4. **提权** —— `pid=0` 绕过 HKIP，`real_cred/cred = init_cred`。
5. **端到端 uid=0**。

> 第 36 轮已证明写链是**自引用写** `*(P)=P`，所以"写任意值"这条路不通，
> 提权需要另找"把 P 写成 P 自己即等于提权"的目标，或解决上面的栈错配。

参考实现的体量是 3900~4000 行，且大量依赖真机时序标定；这部分没有捷径。

---

## 必须真机才能定的事情

- 真机 clang9+LTO 的栈帧几何（虽然本机已用工具测出，真机要再测一次，
  `scripts/measure-carriers.py` 的思路可以照搬，但需要在真机上取 vmlinux）
- 竞态时序（TCG 时钟 ≠ 真机）
- HKIP / HHEE 的 EL2 行为（QEMU 走软件位图）

---

## 目录

```
scripts/        启动、测量、回归、状态
exploit/        exploit 源码（include/ + src/ + tools/）
notes/          文档：状态、几何、报告、参数表
work/           日志、补丁说明、baseline 证据
build/          内核构建产物（勿删，5816 个 .o 支撑增量编译）
refs/           参考实现
toolchain/      aarch64 交叉工具链
```
