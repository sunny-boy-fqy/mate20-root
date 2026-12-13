# 当前状态（唯一权威）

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

## 四、当前卡点（2026-12-13）

**真机上还差两步，且两步都缺"可观测量"。**

真机侧已跑通：与设备同源的内核与 205184 个符号、侧信道拿 `mm`（多次）、
无特权 groom（burn 720 / pad / prefill 13 / 冻结 / 1 次 push / 精确放空）、
order-3 分配（32448 字节 AF_UNIX 报文，最多 4096 条）。

卡住的是：

1. **回收是否命中无法判断**。同一份源码与编译参数在 QEMU 上 3/4 命中
   （`gl-unixprobeq-r24/r26/r27`），真机上 4 次全部在走链时 panic。
   真机没有 `/proc/slabinfo`、`/sys/kernel/slab/*`、`/proc/buddyinfo`，
   `/proc/zoneinfo` 只有全局 `nr_slab_unreclaimable`（噪声远大于一次 32 KiB 丢弃），
   所以既不能确认 `discard_slab()` 是否发生，也不能确认回收页是否是我们写入的内容。
2. **KASLR slide 未知**。`CONFIG_RANDOMIZE_BASE=y` 已确认编进内核；用链接时地址
   直接写数据段会 panic（`dev-full-r1`）；`/proc/kallsyms`、`kptr_restrict`、
   `/proc/cmdline`、`/proc/device-tree`、`/sys/fs/pstore` 全部不可读。

**解除条件（任一）**：一个 uid 2000 可读的 slab/页分配状态接口；或一个 uid 2000
可读的内核指针（后者同时解决 slide）。在有其一之前，真机上的写实验只会以
1/3~1/2 的概率重启且无法定位。

历史缺口（QEMU 上已解决，保留备查）：

1. **无特权 groom（真机要求 (a)）——已在完整流水线里跑通。**
   流水线里目标页从不被丢弃的**根本原因已经找到并证实**：
   SLUB 把刚冻结的页放在 per-CPU partial 链的**链头**，而
   `___slab_alloc()` 需要新 slab 时会弹出链头。所以“冻结之后、drain 之前”
   只要发生一次同 cache 分配，目标页就被摘走，drain 再也看不到它。
   `g2-base-r1`（不插分配，**`slabs 42→41` 丢弃**）与 `g2-steal-r1`
   （插 72 次分配，`cpu_slabs 3→2`、**不丢**）是同一构建同一配方的对照。
   修法已验证：**预填 13 次 push → 冻结目标（第 14 次）→ 再 push 一次即 drain
   → 立刻放空**（`g2-prefill-r1`：`partial 0→490`，`slabs 42→41`）。
   冻结到 drain 之间只剩一次 `kill+waitpid`。
   完整流水线已跑通：`work/logs/gl-ns-r20.log` 里 `slabs 45→44`、
   `total −36`，全程没有调用 `shrink`、也没有任何 root-only 写操作。
   关键前提是**目标 slab 里不能有活的 `/proc/<pid>/mem` fd**——它会被之后
   fork 的 wave 子进程继承，`mm_count` 恒 >0，对象永不释放。
2. **★ 真机符号地址（要求 (b)）——2026-12-11 侦察后判定：目前无解。**
   设备已连上（`192.168.1.4:5555`，uid 2000、SELinux Enforcing、零 capability），
   但所有非特权地址来源全被封：`/proc/kallsyms`、`/proc/sys/kernel/kptr_restrict`、
   `dmesg`、`/proc/iomem`、`/proc/timer_list`、`/proc/sched_debug`、
   `/proc/vmallocinfo`、`/proc/self/stack`、`/proc/slabinfo`、
   `/sys/kernel/slab/mm_struct/*` 全部 Permission denied。
   `/proc/modules` 地址列全 0。
   能拿到的只有 `mm_struct` 的堆地址（KernelSnitch）与 `boot_id`。
   arm64 上线形映射与内核镜像各自随机化，堆地址推不出镜像 slide。
   ⇒ 现有设计的第一次写（`&random_table[5].data`）**没有落点**。
   详见 [DEVICE.md §五·补三](DEVICE.md)。

3. **载体已在真机实测可用**：`ioctl(0xad01)` 对 uid 2000 返回 0
   （`struct erecovery_write_event` 正好 1288 字节；SELinux 按 `ioctlcmd`
   逐条放行，fdleak/logger 的命令被拒但这条例外）。GhostLock 触发路径成立。

4. **groom 侧的三个真机适配（已明确，未实现）**：不读任何 cache 计数器，
   `objs_per_slab` 按 36 硬编码（`mm_struct -> :A-0000896` 印证 `s->size=896`）；
   边界检测改用泄漏到的 `mm` 地址反推 `S = mm & ~0x7fff`；
   `/dev/hwlog_exception` 必须用 `O_WRONLY` 打开（shell 有组写、无组读）。

---

## 五、下一步（按顺序）

| 步 | 内容 | 代价 | 判据 |
|---|---|---|---|
| P0 | `groom_probe2` 加开关：冻结后、drain 前插 1 次 mm 分配 | 3 分钟 | 目标块是否不再被丢 |
| P1 | 若 P0 成立：把 exploit 的"冻结→drain"之间改成零分配 | ~1h + 2 次 13 分钟 | `total_objects` 正好 −36，`S±0x40000` 找到 marker |
| P2 | 若 P0/P1 失败：改用静态 `.bss` 当 `lock`（不需要 groom）。注意 `top_waiter` 前置条件，第一笔写必须先建出 `(lock, leftmost→waiter)` 对 | ~半天 | 零 groom 下 boot_id 变全零 |
| P3 | 真机验收 | 需设备接上 `adb` | 真机 `Uid: 0` |

---

## 六、阅读顺序

1. [../README.md](../README.md) —— 路径总表 + 查证规则（先读，避免重复踩坑）
2. [EVIDENCE.md](EVIDENCE.md) —— 所有实测结论与证据路径
3. [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md) —— 未解问题与验证方案
4. [END-TO-END.md](END-TO-END.md) —— 已跑通的链路与它的三条前提
5. [DEVICE.md](DEVICE.md) —— 真机差在哪
6. [SECURITY-IMPACT.md](SECURITY-IMPACT.md) —— 防御性产出
7. [REFERENCE-TABLE.md](REFERENCE-TABLE.md) —— 常量表
8. [PORTING.md](PORTING.md) —— 参考实现哪些能抄
