# Mate 20 (HMA-AL00) Root 候选漏洞台账

## 设备基线
| 项 | 值 |
|---|---|
| 型号 | HMA-AL00 (Mate 20), Kirin 980 |
| 系统 | 10.1.0.163(C00E160R1P8) / Android 10 / HarmonyOS 4.0.0 外壳 / EMUI 14 |
| 内核 | Linux 4.14.116, build 2024-01-24, clang 9.0.3, LTO+CFI |
| SELinux | Enforcing, shell uid=2000, CapEff=0, CapBnd=0xc0 |
| BL | locked, vbmeta digest 固定, verity enforcing |
| 关键裁剪 | CONFIG_NAMESPACES=n, USER_NS=n, AF_ALG=n, SCTP=n, io_uring 无, USERFAULTFD=n |

## 结论：AI 浪潮(2025-2026) 的 LPE 绝大多数在 4.14 上不存在

原因：4.14 于 **2024-01 EOL** (4.14.336)。AI 扫描目标是现代内核(6.x/7.x)，
挖出的 bug 多依赖 4.15+ 之后引入的代码路径。

## 逐条判定

| CVE / 名称 | 子系统 | 引入版本 | 4.14 有代码? | 本机可达? | 判定 |
|---|---|---|---|---|---|
| **CVE-2026-43499 GhostLock** | futex PI / rtmutex | **2.6.39 (2011)** | ✅ 是 | ✅ FUTEX_PI=y | **唯一可行** |
| CVE-2026-46242 Bad Epoll | epoll | 6.4 (2023) | ❌ 否 | — | 排除 |
| CVE-2026-98260 Infinity-Timer | posix cpu timer | 5.7+ (begin_new_exec) | ❌ 否 | — | 排除 |
| CVE-2026-98256 Infinity-Signal | sigqueue/exec | 5.x | ❌ 否 | — | 排除 |
| CVE-2026-89754 Infinity-MM | mincore 页表遍历 | 6.x | ❌ 否 | — | 排除 |
| CVE-2026-80775 Infinity-Futex | futex private hash | 4.16+ | ❌ 否 | — | 排除 |
| CVE-2026-98385 Infinity-Sched | sched cache | 需 SCHED_CACHE | ❌ 未配置 | — | 排除 |
| CVE-2026-97941 Infinity-SLUB | slub list | 6.x | ❌ 否 | — | 排除 |
| CVE-2026-31431 Copy Fail | AF_ALG/authencesn | **4.14 起** | ⚠️ 有 bug | ❌ CRYPTO_USER=n | 排除(配置) |
| CVE-2026-43284 DirtyFrag | page cache | 6.5 MSG_SPLICE_PAGES | ❌ 否 | — | 排除 |
| CVE-2026-43503 DirtyClone | page cache | 同上 | ❌ 否 | — | 排除 |
| CVE-2025-38236 MSG_OOB | AF_UNIX OOB | 5.15 | ❌ 否 | — | 排除 |
| CVE-2025-40214 | AF_UNIX SCM_RIGHTS | 6.9 GC 重写 | ❌ 否 | — | 排除 |
| CVE-2026-64109 | af_unix StreamWait | 需查 | 待定 | 待定 | 低优先 |
| DiagSpill | SCTP sctp_diag | 老 | ✅ 有 | ❌ IP_SCTP=n | 排除(配置) |
| DirtyAH6/TUNderflow/PPPoEject | net | 老 | 部分 | ❌ 需 user ns | 排除 |
| CVE-2021-22555/2022-0185/2023-0386/2021-3490 | net/fs/bpf | 老 | 部分 | ❌ 需 user ns | 排除 |
| CVE-2025-40271 | proc rb-tree | 5.x | ❌ 否 | — | 排除 |
| CVE-2026-99491 | Wacom HID | — | ✅ HID_WACOM=y | ❌ 无硬件 | 排除 |
| CVE-2026-98432 | IPv4 TCP (远程) | 4.4+ | ✅ 有 | ⚠️ 需 MPTCP 监听 | 排除(不适用) |

## 唯一幸存：GhostLock
- 引入 2011，修复 2026-04，本机 build 2024-01 → 必存在
- 前置仅需 CONFIG_FUTEX_PI=y，**无需任何特权**
- 同族 4.14.116 设备(HLK-AL00 / MRX-W09) 均已实机 root 成功
- 障碍：LTO/CFI/HKIP 需要额外处理；需自推偏移

## 补记: CVE-2026-64109 (af_unix StreamWait UAF)
- 引入: 2b514574f7e8 (2015, "implement splice for stream af_unix sockets") -> **4.14 有**
- 4.14 有 `tail->len` 检查逻辑, 且 `tail` 被解引用 -> 理论上存在 UAF read
- 修复者 Jann Horn 明确: "this fix is not suitable for kernels before 6.5",
  `Cc: stable # 6.5.x` -> **6.5 以下内核仍带此 bug, 只是需要不同修法**
- 但: 原语只是 UAF **read** + 比较 (`tail->len != last_len`), 无已知 LPE 利用
- 判定: 存在但原语弱, 列为"低优先备选"
