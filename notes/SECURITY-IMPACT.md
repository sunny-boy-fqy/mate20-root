# 漏洞影响、检测与加固建议

> 本文是与复现工作配套的**防御性产出**：把 CVE-2026-43499 的成因、可达条件、
> 检测特征与可落地的加固项写清楚。所有技术结论的来源见 [EVIDENCE.md](EVIDENCE.md)。

---

## 1. 漏洞摘要

| 项 | 内容 |
|---|---|
| 编号 | CVE-2026-43499（公开分析中称 "GhostLock"） |
| 类型 | 本地提权（use-after-free / 悬空指针），`kernel/locking/rtmutex.c` |
| 成因 | `rt_mutex_start_proxy_lock()` 失败路径调用 `remove_waiter()`，该函数清除的是 **`current->pi_blocked_on`** 而不是 **`waiter->task->pi_blocked_on`**。异常路径下二者不是同一个任务，导致：<br>① 调用者自己的 `pi_blocked_on` 被误清；<br>② 真正排在 `uaddr1` 上的任务仍保留指向已被 `rt_mutex_dequeue()` 摘除的 waiter 的指针 |
| 引入 | 2.6.39 起的 futex PI 重排队逻辑（`futex_requeue()` → `rt_mutex_start_proxy_lock()`） |
| 触发入口 | `FUTEX_WAIT_REQUEUE_PI` + `FUTEX_CMP_REQUEUE_PI` 组合，配合 `sched_setattr` 等调度器接口 |
| 前置权限 | **无**。普通应用（uid 2000、零 capability）即可触发 |
| 命中配置 | `CONFIG_FUTEX_PI=y`（绝大多数发行版/手机内核默认） |

同一函数内其余三个 `remove_waiter()` 调用点的 `current` 与 `waiter->task` 相同，
因此只有 `rtmutex.c:1847` 这一处产生错误的悬空状态。

---

## 2. 可达性与影响

### 2.1 为什么这台设备上其它常见提权链不成立（说明本漏洞的"不可替代性"）

该机型裁剪了大量现代内核特性，很多常规 LPE 依赖的入口不存在：

```
CONFIG_NAMESPACES=n    CONFIG_USER_NS=n     CONFIG_AF_ALG=n
CONFIG_SCTP=n          无 io_uring            CONFIG_USERFAULTFD=n
```

因此在 4.14 的老内核上排查"哪些公开漏洞仍可用"时，结论是只有 futex PI 这条路径
具备"无需任何前置权限"的条件。这不是攻击面扩大的理由，而是加固时必须优先处理
它的理由——**其它路径已被裁掉，它就是最短的那条**。

### 2.2 本机复现观察到的加固缺口（均已实测，可直接作为整改项）

| 观察 | 现状 | 建议 |
|---|---|---|
| `/proc/kallsyms` 对普通用户泄露内核符号真实地址 | `kptr_restrict=0` | 置 `2`（或至少 `1`），使非特权用户读到全 0 |
| 厂商调试设备 `/dev/hwlog_exception` 允许普通用户写入 | initramfs 中为 `0666`；`ioctl(0xad01)` 可向当前线程内核栈写入 1288 字节 | 该节点应仅 root 可访问；真机需核查实际权限 |
| 内核启动参数可被利用来放宽限制 | 靶场用 `hhee_enable=false` 启动 | 生产设备不应允许关闭完整性保护 |
| `panic_on_oops=1` | 已开启 | **保持开启**：它把"一次失败 = 一次重启"变成利用的现实成本，显著降低多阶段利用成功率 |

> 表中第二项是本项目能复现出写原语的关键条件之一，也是最直接可整改的厂商侧问题。

---

## 3. 检测特征

### 3.1 内核侧行为特征

该漏洞的利用必须让同一个任务反复经历"进入 futex PI 等待 → 被重排队 →
异常返回"，随后又对**同一任务**做调度属性调整。可监测的组合信号：

1. 同一线程短时间内多次出现 `FUTEX_CMP_REQUEUE_PI` 返回 `-EDEADLK`；
2. 紧随其后对同一 tid 调用 `sched_setattr` / `sched_setscheduler`；
3. 该线程长时间停留在内核态而不返回用户态（等待被"唤醒"的窗口）。

### 3.2 崩溃/异常特征

利用失败时会留下很有辨识度的崩溃点：

| 特征 | 含义 |
|---|---|
| `PC is at _raw_spin_trylock+0x1c`，且故障地址等于用户可控的 8 字节值 | 内核解引用了伪造的 `rt_mutex` |
| `PC is at rt_mutex_adjust_prio_chain+0x4d8`，`brk #0x800` | 命中 `rt_mutex_top_waiter()` 里 `BUG_ON(w->lock != lock)` |
| 故障地址为 `0x38`、`0x0` 等小整数 | 伪造对象未布置成功 |

对应的源码位置：`kernel/locking/rtmutex_common.h:69`，
`kernel/locking/rtmutex.c:784`（内联点）。

### 3.3 日志关联

若设备开启了 `print-fatal-signals`，会看到普通段错误前后出现
`task:` / `task.stack:` 真实地址打印 —— 这类"用户态崩溃却泄露内核地址"
的组合本身即值得告警（正常情况下不应开启该开关）。

---

## 4. 加固建议（按优先级）

1. **打补丁**：把 `rt_mutex_start_proxy_lock()` 失败路径改为清理
   `waiter->task->pi_blocked_on`（或直接改为调用
   `rt_mutex_cleanup_proxy_lock()` 的等价清理逻辑）。这是唯一根治手段。
2. **收紧信息泄露面**：`kptr_restrict=2`、`dmesg_restrict=1`、
   关闭 `print-fatal-signals` 与 `exception-trace`。
3. **收紧设备节点**：`/dev/hwlog_exception` 等厂商调试节点不应对普通用户开放。
4. **保持 `panic_on_oops=1`**：崩溃即重启会破坏多阶段利用的状态连续性。
5. **SELinux 保持 enforcing**，不要依赖"显示层伪装"。
6. **监控**上述 3.1 / 3.2 的行为与崩溃特征。

---

## 5. 本仓库的定位

本仓库提供的是**可复现的分析环境**，用于验证上述结论：

- 偏移回归脚本（`scripts/verify-offsets.py`，121 项：字段偏移/sizeof/必需符号）保证分析对得上具体内核构建；
- QEMU 靶场（仅本机虚拟机）用于安全地观察崩溃点与堆布局；
- 自有 HMA-AL00 真机于 2026-12-19 完成一次全链验证（R8，uid 2000 → uid 0），全部证据带日志路径；
- 全部结论附带日志路径，便于复核。

它**不是**面向任意设备的通用工具：所有偏移与符号都与单一内核构建绑定，
换一个构建就必须重新测量（见 [PORTING.md](PORTING.md)）。
