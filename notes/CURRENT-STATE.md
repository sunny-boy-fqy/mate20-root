# 当前状态（唯一权威）

> **⚠️ 硬警告（2026-12-14，第二轮独立审查 `work/diag/review2/SUMMARY.md`）**
> **当前不存在任何能在真机上完成提权的二进制。** 设备链的认证环节依赖
> `task+0x5F8` 的字节级清零；它的载体原先假设 pipe bufs 落在
> "kmalloc-16k slab" 上——该前提不成立（本内核 SLUB 的
> `KMALLOC_MAX_CACHE_SIZE = 8192`，16 KiB/20 KiB/40 KiB 的 bufs 都走
> `kmalloc_large` 的 order-2/3/4 **页分配**，不是 slab）。真正不可行的是
> 设备侧：S2 需要 order-4（4 MiB pipe），而 uid 2000 受 `pipe-max-size`
> （1 MiB）与 `CAP_SYS_RESOURCE` 限制做不到 ⇒ S2/HKIP 是 fail-closed 死路。真机上的写原语**也从未跑完一次**
> （所有设备日志都止于 `WAIT_REQUEUE_PI`，没有 `carrier landed`）。
> 真机执行一律暂停，直到该环节有确定性方案。

> 事实与证据见 [EVIDENCE.md](EVIDENCE.md)；未解问题见 [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md)；
> 参考实现的移植差异见 [PORTING.md](PORTING.md)；源码位置与查证规则见
> [../README.md](../README.md) 第一、二节。

---

## 一、这是什么

对 **CVE-2026-43499（GhostLock）** 的移植与复现。成因：`rt_mutex_start_proxy_lock()`
失败路径里的 `remove_waiter()` 清的是 `current->pi_blocked_on`，而真正排队的
任务保留了一个指向已摘除 waiter 的悬空指针（`kernel/locking/rtmutex.c:1847`）。

| 项 | 值 |
|---|---|
| 设备 | HUAWEI HMA-AL00（Mate 20），Kirin 980，HarmonyOS 4.0.0，Linux 4.14.116 |
| 设备归属 | 自有设备 |
| 已验证环境 | 本机 QEMU（TCG，`-cpu cortex-a76 -smp 8 -m 2048`） |
| **未验证环境** | **真机 —— 已可连接并跑通了侧信道、groom、order-3 报文；写阶段仍会 panic（见 §四）** |
| 内核源码 | `build/Code_Opensource/kernel/`（唯一权威，见 README §一） |
| 产出重心 | 防御性结论（[SECURITY-IMPACT.md](SECURITY-IMPACT.md)）；复现用于验证这些结论 |

---

## 二、进度总览

| 环节 | 状态 | 证据 |
|---|---|---|
| 原厂内核在 QEMU 跑到用户态 | ✅ | `work/baseline/qemu-boot-ok.log` |
| 110 项结构体偏移回归 | ✅ | `scripts/verify-offsets.py` |
| 漏洞位置（`rtmutex.c:1847`） | ✅ | EVIDENCE §二 |
| `-EDEADLK` 回滚 + 悬空 `pi_blocked_on` | ✅ | `work/logs/proof-edeadlk.log` |
| 1288 字节内核栈覆盖，`rt_waiter` 在 payload `0x380` | ✅ guest 内实测 | EVIDENCE §九 |
| KernelSnitch 泄漏 `mm_struct`（uid 2000） | ✅ | EVIDENCE §3.4 |
| 指针写语义（只能写指针/NULL，唯一 `BUG_ON`） | ✅ 源码级定案 | EVIDENCE §四 |
| CFI-free 读 oracle（`random_table[5].data` → boot_id） | ✅ | EVIDENCE §3.7 |
| 目标 slab 可被丢弃（独立探针，无 `shrink`） | ✅ `42→41` | `work/logs/groom2-r5.log` |
| 端到端 uid 2000 → uid 0（旧链，用 `shrink`） | ✅ 单次 1/2~1/3 | [END-TO-END.md](END-TO-END.md)、`work/logs/gl-r2.log` |
| 无 `shrink` 全链：groom → 指针写 → 内核读 | ✅ `gl-ns-r22.log` | EVIDENCE §九·三补 |
| 无 `shrink` 完整提权：五笔写 → 活子进程 uid 0 + 全 capability | ✅ `gl-cred-r25.log`、`gl-cred-r35.log` | EVIDENCE §九·八补 |
| **uid 0 的进程写出 proof 文件** | ✅ `[proof] wrote path#0 (uid=0)`、`PROOF: MARK_UID0 uid=0` | EVIDENCE §九·十四补、`gl-cred-r35.log` |
| 完整流水线里无特权丢弃目标 slab | ✅ 无 `shrink`、无 root-only 写；`post` 修正后不再依赖槽位 | `work/logs/gl-ns-r20.log`、`gl-cred-r17.log` |
| 真机：内核与符号 | ✅ 与设备同源（banner 逐字节相同），205184 个符号 | `work/ota/NOTES.md` |
| 真机：侧信道拿 `mm` | ✅ 日志里共 29 次 `MM_LEAKED=`（不稳定，约 2/3） | `work/logs/dev-*.log` |
| 真机：无特权 groom | ✅ burn/pad/prefill/冻结/放空全部执行 | `dev-devprobe-r5.log` |
| 真机：order-3 分配 | ✅ 32448 字节 AF_UNIX 报文，4096 条 | 同上 |
| 真机：配置下回收+零符号写 | ✅ QEMU 上用同一份源码与参数 **4/7 命中** | `gl-unixprobeq-r24..r30.log` |
| **真机：回收+零符号写** | ❌ **4 次尝试全部 panic 重启** | `dev-devprobe-r1..r5.log` |
| **真机：uid 0 + proof** | ❌ 未达成（还缺 slide 与可观测的回收） | — |

---

## 三、链路

```
① KernelSnitch            → mm_struct 的内核地址（uid 2000）
② 让 mm 所在 order-3 slab 被丢弃，再用可控内容重占这 32 KiB
                           ⇒ "地址已知 ∩ 内容可控"的内核对象
③ rb_erase 指针写         → *(TARGET) = VALUE（VALUE 须是可读内核指针）
④ 打数据指针（CFI 无关）  → boot_id oracle / cred
⑤ 取得 uid 0
```

第 ② 步之所以必要：`rt_mutex_adjust_prio_chain()` 会在
`rt_mutex_dequeue()` **之前无条件**调用 `rt_mutex_top_waiter(lock)`
（`kernel/locking/rtmutex.c:678` vs `:681`），而 `tree_entry` 在
`struct rt_mutex_waiter` 偏移 0。所以 `lock->waiters.rb_leftmost` 必须
非空，且其 `+0x38` 等于 `lock` —— 这一对关系必须落在**我们控制内容**的页里。

---

## 四、当前困境（2026-12-13，需要上下文就读这一节）

### 4.1 一句话

**QEMU 上已经能稳定拿到 uid 0；真机上卡在"拿不到一个内核地址"。**
不是某个 bug 没修，而是本设备的权限模型 + 本设备内核的代码路径，把已知的
所有地址来源都堵死了。

### 4.2 已经确定能用的（真机侧，均有日志）

| 能力 | 证据 |
|---|---|
| 与设备同源的内核 + 205184 个符号 | `work/ota/Image-hma{,.kallsyms}`，banner 与设备 `/proc/version` 逐字节相同 |
| 侧信道泄漏 `mm_struct` 地址 | `work/logs/dev-*.log` 里 29 行 `MM_LEAKED=` |
| 无特权 groom（不读 slabinfo/sysfs/kallsyms） | `dev-devprobe-r5.log` 全流程执行 |
| order-3 分配（32448 字节 AF_UNIX 报文，最多 4096 条） | 同上 |
| 真机配置下"丢弃 + 报文回收 + 零符号写" | QEMU 上 `r24–r32` 为 **5/9**、`r24–r30` 为 **4/7**（按 `RECLAIM_HOLD` 统计；只写"5/7"是错的）：`gl-unixprobeq-r24/r26/r27/r29/r32.log` |
| 页内容可读回（内核写了什么） | `gl-probeq-r18/r19.log`（xattr + `getxattr` 差分） |
| QEMU 完整提权 | `gl-cred-r35..r40.log` 六次 `PROOF: MARK_UID0 uid=0` |

### 4.3 困境一：真机上拿不到任何内核地址（本轮调查确认）

`CONFIG_RANDOMIZE_BASE=y` 已编进内核（`work/dev/device-info/config.txt`），
所以必须知道 slide。而候选来源逐个实测都被拒：

| 来源 | 结果 | 依据 |
|---|---|---|
| `/proc/kallsyms` | ❌ 被拒 | `notes/DEVICE.md` |
| `perf_event_open`（op7p / Fire 7 的主路线） | ❌ `perf_event_paranoid=3`，两种模式都 EACCES | `work/dev/perf_probe.c` 实测 |
| tracefs `sys_enter_*` tracepoint | ❌ 两个 tracing 路径都没有事件目录 | 实测 |
| `/proc/sys/kernel/kptr_restrict` | ❌ 无读权限 | 实测 |
| `dmesg` | ❌ `CONFIG_SECURITY_DMESG_RESTRICT=y` + 无读权限 | `config.txt` |
| `/proc/cmdline`、`/proc/device-tree`、`/sys/fs/pstore` | ❌ 全被拒 | `notes/DEVICE.md` |
| OTA 的 boot.img 命令行（看有无 `nokaslr`） | ❌ 已查：命令行里**没有 `nokaslr`**，结合 `/chosen/kaslr-seed` ⇒ KASLR 确实生效 | `notes/DEVICE.md` 附录附记 |
| direct map 基址（物理映射别名路线的前提） | ❌ 实测：direct map 虚拟基址**每次启动随机**（delta 0…253 GiB），而取它的入口（`/dev/kmsg` 的 `"memory :"`、`/proc/kcore`、`/dev/mem`）在本设备全部不可用 | `notes/REFERENCE-TABLE.md` §0.2 |
| 预编译符号档案（LSPrivilege 路线） | ⚠️ 有同源符号表，但不知道 slide，链接时地址用不了 | — |
| 猜 slide（IonStack 路线） | ⚠️ 猜错即内核 panic 重启，候选空间不可承受 | — |

**其他项目（op7p、Fire 7 的 ghostlock-414-arm64）能成，是因为它们的设备
允许 perf 或允许读 kallsyms**；这两个前提在本设备都不成立。详见
`notes/DEVICE.md` 附录「slide / 内核地址来源的调查」。

### 4.4-bis ★ 零符号链路已跑通（2026-12-13，QEMU 验收达成）

`ghostlock-scapq-nosym` 在 `GL_NO_KALLSYMS` 下（无 `/syms.txt`、无 `/proc/kallsyms`）
完整跑通：捕获 `sched_class` 得 slide `0x1c95e00000`（2 MB 对齐）→ 六个符号地址
全部 = System.map 链接时值 + slide（lead 独立复核 6/6）→
`PROOF: MARK_UID0 uid=0 euid=0` + `wrote path#0` + `child status: Uid: 0 0`。
证据 `work/logs/scapq-nosym-r2.log`、`notes/EVIDENCE.md` 九·二十六补。

**剩余未完成**：真机 uid 0。设备侧读回介质已解决（AF_UNIX 全队列 drain，
`scap-drain-r3` 的 `DRAIN-CAPTURE-OK`）；真正的缺口是 **HKIP 认证环节**：
`task+0x5F8` 的字节级清零在设备上没有可行后端（S2 需要 4 MiB pipe，uid 2000
做不到；`VMEMMAP_START` 因 memstart 随机为负而不可解引用）；因此设备二进制
在**不定义** `GL_S2_ALLOW_BLIND_REDIRECT` 的构建里（= 5 个设备目标）编译期 fail-closed
（QEMU 演练目标才定义该宏），设备二进制因此不含 S2 之后的任何链写。

### 4.4 困境二（**已被推翻**）：我们以为"没有路径把内核指针写进可控页"

> 2026-12-13 由独立子代理 `strategist` 推翻。以下是**错的**旧结论与**新的正确机制**。

**旧结论（错）**：`rt_mutex_adjust_prio_chain()` 的 `[6]` 不取锁、`rb_leftmost` 不是
task 指针、实测 `owner(+0x18)` 恒为 0 ⇒ 没有路径写 task 指针 ⇒ 拿不到泄漏。

**错在哪**：我们只走过 **ownerless 路径**——`exploit/src/glstage.c:142` 把 fake lock 的
`owner` 置 0，于是链在 `[9] !rt_mutex_owner(lock)` 处就 `return 0`，永远到不了
`[10]/[11]`。实测"`owner` 恒为 0"只是这条路径的必然结果。

**正确机制（参考实现的做法）**：把 `lock->owner` 设成**页内的 fake task**，
链就会进入 `[10] task = owner` → `[11]`，其中 `rt_mutex_adjust_prio()` →
`rt_mutex_setprio(p, pi_task)` 在 `kernel/sched/core.c:4783/4790/4796` 执行
`p->sched_class = &rt_sched_class / &fair_sched_class / &dl_sched_class` ——
**内核自己把静态符号地址写进我们页里的 fake task（`FT+0x150`）**。
`MSG_PEEK` 读回该字段即得一个真实的 text 指针 ⇒ **减链接时地址即得 slide，全程不需要任何可读接口**。

依据：

- `refs/ghostlock-hlk-al00/`（同 4.14.116，自述"零 slide 利用链"）：
  `docs/EXPLOIT.md §7`、`exploit/ghost1.c:100–119`；
- `strategist` 在本机离线构建内核上以模块直接调用 `rt_mutex_setprio` 验证两种形态
  都写回 `&rt_sched_class` 且无 oops：`work/logs/capmod-r3.log`；
  两次启动的泄漏值减 System.map ⇒ slide `0x17e9400000` / `0x15ff000000`（均 2 MB 对齐）；
- 设备常量已备：`rt_sched_class = 0xffffff800a35b430`（`work/ota/Image-hma.kallsyms`）；
  **设备** task_struct 偏移（`Image-hma` 反汇编实测）：`prio 0x140 / normal_prio 0x148 /
  sched_class 0x150 / pi_lock 0x87c / pi_waiters 0x888 / pi_top_task 0x898 /
  pi_blocked_on 0x8a0 / real_cred 0x7a8 / cred 0x7b0 / pid 0x5f8`
  （注意：重建内核是 0x974/0x980/0x990/0x998/0x8a0/0x8a8/0x6f0 —— 不要混用）。

⇒ **"拿不到 slide"不再是阻塞**；剩下的是把 capture 在真机配置下跑通（进行中）。

### 4.5 已经排除、别再重复的路线（省时间用）

- 用链接时地址直接写：真机 panic 并重启（`dev-full-r1`）；
- 靠 `/proc/slabinfo`、`/sys/kernel/slab/*`、`/proc/buddyinfo` 观测丢弃：
  全被拒；`/proc/zoneinfo` 只有全局 `nr_slab_unreclaimable`，噪声远大于一次 32 KiB 丢弃；
- xattr 桩（`mount`/`setxattr`/memfd `fsetxattr`）：真机 SELinux 全部 EACCES；
- 报文 spray 的"命中率"问题：曾经以为是它，实际是 groom 的槽位推断错
  （`CONFIG_SLAB_FREELIST_RANDOM=y`，见 `notes/EVIDENCE.md` 九·二十补），已修；
- 调 drain 的 push 次数/种子分组（r34–r37）：都是"先放空再推"的顺序错误，
  改成"邻域 ±35 释放 + 冻结时仍在链上"的配方后才稳定（`r24–r32` 5/9；`r24–r30` 4/7）。

### 4.6 解除条件（任一，具体可检验）

1. **一个 uid 2000 可读的内核指针**：任意 `/proc`、`/sys` 文件或驱动 `ioctl`
   返回结构里带一个内核地址即可。有了它 slide 直接算出，后续都是已有能力：
   五笔指针写 → 置 HKIP 位 → `cred = init_cred` → uid 0 → 写 proof。
2. **一个 uid 2000 可读的 slab/页分配状态接口**：能把 5/9 的回收命中率推近 1，
   但**不解决 slide**，仍需第 1 条。
3. **确认本设备启动时不带 KASLR**（例如 `/proc/cmdline` 里有 `nokaslr`）：
   那么链接时地址可直接用，也能走通。

### 4.7 上下文（接手前先看这些）

- 设备：`192.168.1.4:5555`，HMA-AL00，HarmonyOS 4.0.0，内核 `4.14.116`，
  `uid=2000(shell)`、`CapEff=0`、SELinux Enforcing。adb 连接**不稳定**，会掉线。
- 产物：`work/ota/`（内核与符号表）、`work/dev/`（探针与设备信息）、
  `exploit/`（构建：`make -C exploit build/ghostlock-cred` 等）、
  `scripts/`（`run-exploit.sh` 跑 QEMU，`device-run.sh` 跑真机，`check-docs.sh` 自检）。
- 真机纪律：**写操作必须先经用户同意**；只读探测可以直接做；
  一次只跑一个 QEMU（并发会 OOM）。
- 每轮结论都记在 `notes/EVIDENCE.md`（按「补」递增）与 `notes/DEVICE.md`，
  动手前先读这两份的最后一节。

## 五、下一步（按顺序）

1. 若拿到 4.6 的第 1 条：先在 QEMU 上用假 slide 验证"用运行时地址跑完整链"，
   再真机一次；
2. 若拿到第 3 条：直接把 `work/ota/syms-hma.txt` 的链接时地址喂给
   `ghostlock-dsym`（真机版已带 `GL_NO_KALLSYMS`），走已有链路；
3. 两条都拿不到：这个目标在本设备上无法完成，不要再在真机上试写操作。

## 六、阅读顺序

1. [../README.md](../README.md) —— 路径总表 + 查证规则（先读，避免重复踩坑）
2. [EVIDENCE.md](EVIDENCE.md) —— 所有实测结论与证据路径
3. [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md) —— 未解问题与验证方案
4. [END-TO-END.md](END-TO-END.md) —— 已跑通的链路与它的三条前提
5. [DEVICE.md](DEVICE.md) —— 真机差在哪
6. [SECURITY-IMPACT.md](SECURITY-IMPACT.md) —— 防御性产出
7. [REFERENCE-TABLE.md](REFERENCE-TABLE.md) —— 常量表
8. [PORTING.md](PORTING.md) —— 参考实现哪些能抄
