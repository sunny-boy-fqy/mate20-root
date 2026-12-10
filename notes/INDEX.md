# 文档索引

> 65 份文档的导航。**先读 [CURRENT-STATE.md](CURRENT-STATE.md)** —— 那是唯一权威状态。
> 本文只负责"想了解 X 该读哪份"。

---

## 一、先读这三份

| 文档 | 说明 |
|---|---|
| **[CURRENT-STATE.md](CURRENT-STATE.md)** | ⭐ **唯一权威状态**。威胁模型、已证/已排除、关键偏移、下一步、真机待验清单 |
| [OFFLINE-STATUS.md](OFFLINE-STATUS.md) | 离线阶段门与逐轮实测结论（§3.x 系列），复现命令 |
| [REPORT.md](REPORT.md) | 成果总报告：环境侦察、漏洞选型、内核编译、结构体/符号提取 |

---

## 二、按主题导航

### 漏洞与利用链

| 文档 | 内容 |
|---|---|
| [ROUND43-EDEADLK-TOPOLOGY.md](ROUND43-EDEADLK-TOPOLOGY.md) | **CVE 确切位置 `rtmutex.c:1847`**；`-EDEADLK` 三方死锁拓扑（§1–6 有效，§7 已被 R44 推翻） |
| [ROUND32-WALK-ASSERTION-DECODED.md](ROUND32-WALK-ASSERTION-DECODED.md) | walk 的失败点是断言不是解引用；反汇编全貌（含 R36 补的 `+0x4ac`） |
| [ROUND36-WRITE-IS-SELF-REFERENCE.md](ROUND36-WRITE-IS-SELF-REFERENCE.md) | ⭐ **写链真实语义 = 自引用写 `*(P)=P`**，不是"写 A"；1-bit 探测 |
| [WRITE-PRIMITIVE-PROVEN.md](WRITE-PRIMITIVE-PROVEN.md) | 写原语首次证实（R21）：三组值 → 三个精确匹配的崩溃地址 |
| [DEREF-CHAIN.md](DEREF-CHAIN.md) | 两级解引用链的反汇编与实测吻合 |
| [RB-WRITE-PATH.md](RB-WRITE-PATH.md) | `rb_erase_cached` 的写路径分析 |
| [WRITE-CARRIER-CONSTRAINT.md](WRITE-CARRIER-CONSTRAINT.md) | 载体深度约束与三条出路 |

### 栈地址方案（第 41–46 轮，当前主线）

| 文档 | 内容 |
|---|---|
| [ROUND41-STACK-LEAK-VIA-FATAL-SIGNAL.md](ROUND41-STACK-LEAK-VIA-FATAL-SIGNAL.md) | ⭐ **栈地址能拿到**：SIGSEGV + `print-fatal-signals=1` → `task:`/`task.stack:` 真实地址，uid 2000 有效 |
| [ROUND42-STACK-BASED-A-PROGRESS.md](ROUND42-STACK-BASED-A-PROGRESS.md) | 栈版 A 的三个设计错误（必须同一线程 / `sched_setattr` 只能对自己 / futex 地址错位） |
| [ROUND44-STACK-A-WORKS.md](ROUND44-STACK-A-WORKS.md) | ⭐ **`A = stack + 0x3870` 可行**，walk 走到断言；**推翻 R43 结构性矛盾**；只有"主线程 walk 兄弟线程"能触发 |
| [ROUND45-PTHREAD-STACK-REUSE.md](ROUND45-PTHREAD-STACK-REUSE.md) | pthread 栈跨进程复用 6/11；首次让 walk 带着我们的数据跑到断言（`x24` 证据） |
| [ROUND46-SLOT-AND-ENUM.md](ROUND46-SLOT-AND-ENUM.md) | ⭐ **当前卡点**：槽位错配不稳定（1/5）、最小干扰命中率 0/8→3/10、枚举 7/7 未命中 |

### uid 2000 权限面审计

| 文档 | 内容 |
|---|---|
| [ROUND34-REALITY-CHECK-UID2000.md](ROUND34-REALITY-CHECK-UID2000.md) | ⭐ **真实威胁模型核查**：root 下测出的多数能力在 uid 2000 不成立 |
| [ROUND35-UID2000-ATTACK-SURFACE.md](ROUND35-UID2000-ATTACK-SURFACE.md) | 可写面穷举：0 个 sysctl、2 个 proc 节点、8 个设备 |
| [ROUND37-CRASH-READ-CHANNEL-DEAD.md](ROUND37-CRASH-READ-CHANNEL-DEAD.md) | 崩溃回读通道全灭；`hisi_vip_prio` 当不了数据通道 |
| [ROUND38-DUMPABLE-WAS-THE-WALL.md](ROUND38-DUMPABLE-WAS-THE-WALL.md) | ⭐ **"读通道全关"的墙其实是 `dumpable`**：`prctl(PR_SET_DUMPABLE,1)` 恢复 pagemap/stack/syscall/mem |
| [ROUND39-FCRED-AND-FINAL-LIMITS.md](ROUND39-FCRED-AND-FINAL-LIMITS.md) | `file->f_cred` 解释权限现象；**`cap_effective = P` 天然含 CAP_SYS_ADMIN** |
| [ROUND47-PERF_CTRL-NO-PERM-CHECK.md](ROUND47-PERF_CTRL-NO-PERM-CHECK.md) | 发现 `/dev/hisi_perf_ctrl` 完全无权限检查 |
| [ROUND48-PERF_CTRL-REACHABLE.md](ROUND48-PERF_CTRL-REACHABLE.md) | ⭐ **实测该接口可达但能力有限**：节点 0644、只能读、非任意内存读 |

### 诊断与工具链

| 文档 | 内容 |
|---|---|
| [ROUND40-WARN-PRINTS-REAL-TASK-ADDR.md](ROUND40-WARN-PRINTS-REAL-TASK-ADDR.md) | `task:` 行用 `%p` 而非 `%pK`；完整调用链 `__do_user_fault → __show_regs → show_regs_print_info` |
| [MEASUREMENT-ERRORS.md](MEASUREMENT-ERRORS.md) | ⭐ 历次测量错误汇总（含"跨 boot 栈偏移可预测"这个被推翻的结论） |
| [SCANNER-BLIND-SPOTS.md](SCANNER-BLIND-SPOTS.md) | 离线扫描器的盲区 |
| [DIRECT-OBSERVATION.md](DIRECT-OBSERVATION.md) | 直接观测方法 |
| [GDB-OBSERVATION.md](GDB-OBSERVATION.md) | gdb 观测记录 |
| [SLIDE-AND-LEAKS.md](SLIDE-AND-LEAKS.md) | KASLR slide 与泄漏面 |
| [KERNELSNITCH-WORKS.md](KERNELSNITCH-WORKS.md) | futex 桶计时侧信道（泄漏 `mm_struct`） |

### 载体与栈几何

| 文档 | 内容 |
|---|---|
| [ERECOVERY-CARRIER.md](ERECOVERY-CARRIER.md) | `erecovery` 1288 字节栈载体 |
| [CARRIER-GEOMETRY.md](CARRIER-GEOMETRY.md) | 各 syscall 栈帧几何（实测） |
| [CARRIER-SCAN-COMPLETE.md](CARRIER-SCAN-COMPLETE.md) | 675 个 syscall 载体扫描结论 |
| [WRITE-CARRIER-CONSTRAINT.md](WRITE-CARRIER-CONSTRAINT.md) | 载体深度约束 |
| [OFFSETS-ARM64.md](OFFSETS-ARM64.md) | arm64 结构体偏移 |

### 早期被取代的结论（保留备查）

| 文档 | 状态 |
|---|---|
| [ADDRESS-CONTENT-GAP.md](ADDRESS-CONTENT-GAP.md) | R23 的"交集为空"**已被 R41–45 推翻**（栈地址已能拿到），顶部有修正横幅 |
| [ROUND33-LINEAR-ALIAS-BREAKTHROUGH.md](ROUND33-LINEAR-ALIAS-BREAKTHROUGH.md) | 线性别名机制为真，但**依赖 root 才有的 pagemap PFN**，不能用于真实攻击 |
| [ROUND31-STACK-OFFSET-DETERMINISTIC.md](ROUND31-STACK-OFFSET-DETERMINISTIC.md) | **已被 R31-CORRECTION 推翻**（那是选择偏差） |
| [ROUND31-CORRECTION-STACK-OFFSET-NOT-PREDICTABLE.md](ROUND31-CORRECTION-STACK-OFFSET-NOT-PREDICTABLE.md) | 正确的测量：同二进制跨 boot 散布 1.3 MiB |
| [ROUND32-ONE-OOPS-PER-BOOT.md](ROUND32-ONE-OOPS-PER-BOOT.md) | 一次 boot 只能一次 OOPS（RCU stall） |
| [ROUND31-PAN-BLOCKS-USER-MUTEX.md](ROUND31-PAN-BLOCKS-USER-MUTEX.md) | PAN 拦截用户空间 fake `rt_mutex` |
| [CONCLUSION.md](CONCLUSION.md) / [NEXT.md](NEXT.md) / [YOUR_TASKS.md](YOUR_TASKS.md) / [PLAN-OFFLINE.md](PLAN-OFFLINE.md) | 归档（2026-12-08），已被 REPORT/CURRENT-STATE 取代 |

### 其他

| 文档 | 内容 |
|---|---|
| [CHRONOMALY-PORT-TABLE.md](CHRONOMALY-PORT-TABLE.md) | 参考实现的参数对照 |
| [GHOSTLOCK-PARAM-TABLE.md](GHOSTLOCK-PARAM-TABLE.md) | GhostLock 参数表 |
| [GHOSTLOCK-PLAN.md](GHOSTLOCK-PLAN.md) | 早期计划 |
| [CVE-2025-38352-TRANSPLANT.md](CVE-2025-38352-TRANSPLANT.md) | 另一个 CVE 的移植尝试 |
| [ROOT-CAUSE-FOUND.md](ROOT-CAUSE-FOUND.md) | 根因定位 |
| [DEEP-SCAN.md](DEEP-SCAN.md) / [COVERAGE-SCAN-RESULT.md](COVERAGE-SCAN-RESULT.md) / [TWO-CONDITION-SCAN.md](TWO-CONDITION-SCAN.md) / [STAMP-PROVEN-STABLE.md](STAMP-PROVEN-STABLE.md) / [POLL-STAMP-PROVEN.md](POLL-STAMP-PROVEN.md) / [HEAP-ADDRESS-FOUND.md](HEAP-ADDRESS-FOUND.md) / [HEAP-CACHE-ANALYSIS.md](HEAP-CACHE-ANALYSIS.md) | 各阶段扫描/分析记录 |
| [ROUND10-FINDINGS.md](ROUND10-FINDINGS.md) | 第 10 轮发现 |
| [ROUND27-*](ROUND27-HASH-MODEL-VERIFIED.md) / [ROUND28-RECLAIM-WORKING.md](ROUND28-RECLAIM-WORKING.md) / [ROUND29-RECLAIM-BREAKTHROUGH.md](ROUND29-RECLAIM-BREAKTHROUGH.md) / [ROUND30-PANIC-OFF-MULTI-LEAK.md](ROUND30-PANIC-OFF-MULTI-LEAK.md) | 侧信道与 slab 回收阶段 |
| [PORT-SUMMARY.md](PORT-SUMMARY.md) | 移植总结 |

---

## 三、按"我想知道什么"导航

| 问题 | 读这个 |
|---|---|
| 现在到哪一步了？ | [CURRENT-STATE.md](CURRENT-STATE.md) |
| 漏洞在哪一行？ | [ROUND43-EDEADLK-TOPOLOGY.md](ROUND43-EDEADLK-TOPOLOGY.md) §1 |
| 写原语到底是什么？ | [ROUND36-WRITE-IS-SELF-REFERENCE.md](ROUND36-WRITE-IS-SELF-REFERENCE.md) |
| 栈地址怎么拿到的？ | [ROUND41-STACK-LEAK-VIA-FATAL-SIGNAL.md](ROUND41-STACK-LEAK-VIA-FATAL-SIGNAL.md) |
| 为什么栈方案还没成？ | [ROUND46-SLOT-AND-ENUM.md](ROUND46-SLOT-AND-ENUM.md) |
| uid 2000 能做什么？ | [ROUND34-REALITY-CHECK-UID2000.md](ROUND34-REALITY-CHECK-UID2000.md) + [ROUND35-UID2000-ATTACK-SURFACE.md](ROUND35-UID2000-ATTACK-SURFACE.md) |
| 哪些路试过且不通？ | [CURRENT-STATE.md](CURRENT-STATE.md) §8（21 条排除表） |
| 真机上要验什么？ | [CURRENT-STATE.md](CURRENT-STATE.md) §10 方向 B |
| 哪些结论曾经错过？ | [MEASUREMENT-ERRORS.md](MEASUREMENT-ERRORS.md) |
| 关键偏移是多少？ | [CURRENT-STATE.md](CURRENT-STATE.md) §9 |