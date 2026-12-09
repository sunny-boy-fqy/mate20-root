<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> chronomaly 是 **CVE-2025-38352**（不同漏洞），参数**不适用于** GhostLock。本文仅存档。


---

# chronomaly → arm64 / 4.14.116 移植参数表

## 实测验证 (本机 gcc 编译确认 arm64 LP64 布局)

```
__ARCH_SI_PREAMBLE_SIZE = 16
sizeof(siginfo_t)       = 128
sizeof(struct sigqueue) = 160  (0xa0)
objs_per_slab(4096)     = 25
```

## 参数替换表

| 宏 | PoC (x86_64/5.10) | 目标 (arm64/4.14) | 依据 |
|---|---|---|---|
| `SIGQUEUE_obj_size` | 80 | **160** | 实测 |
| `SIGQUEUE_objs_per_slab` | 51 | **25** | 4096/160 |
| `SIGQUEUE_cpu_partial` | 30 | **待测** | 需看 /sys 或实测 |
| `SIGQUEUE_slab_count` | 33 | **待调** | 依赖 cpu_partial |
| `SIGQUEUE_list_next_offset` | 0 | **0** | 不变 |
| `SIGQUEUE_list_prev_offset` | 8 | **8** | 不变 |
| `SIGQUEUE_info_si_signo_offset` | 24 | **24** | 不变 |
| `SIGQUEUE_flags_offset` | 16 | **16** | 不变 |
| `SIGQUEUE_user_offset` | 72 | **152** | 实测 0x98 |
| `SIGQUEUE_PREALLOC` | 1 | **1** | 不变 |

## 根因：4.14 与 5.10 的 sigqueue 结构不同

| | 4.14 | 5.10 |
|---|---|---|
| info 类型 | `siginfo_t` | `kernel_siginfo_t` |
| info 大小 | 128 | 48 |
| 结构大小 | 160 | 80 |
| objs/slab | 25 | 51 |

5.10 引入 `kernel_siginfo_t` 精简了内核内部信号结构，
4.14 还没有这个改动。**这是移植的主要工作量来源。**

## 仍需确认的项

1. `SIGQUEUE_cpu_partial`：4.14 SLUB 默认 `slub_cpu_partial = 30`（按对象数计）
   实际值需 `cat /sys/kernel/slab/sigqueue/cpu_partial`（设备上被 SELinux 拦）
   → 可用源码 `slub.c` 的 `set_cpu_partial()` 默认值推算

2. `CRED_JAR_slab_size` / `cred` 偏移：需确认 arm64 4.14 的 `struct cred`

3. `pipe_buffer` 大小：arm64 = 40 字节（已算，与 x86_64 相同）

4. 竞态参数 `CPU_USAGE_THRESHOLD` / `PARENT_SETTIME_DELAY_US`：
   必须实测校准，无法静态推导

## 工作量评估

| 阶段 | 工作 | 难度 |
|---|---|---|
| 参数替换 | 改 6~8 个宏 | 低（1 小时） |
| cred 偏移 | 确认 arm64 布局 | 低 |
| 竞态参数校准 | 反复实测 | **高（主要时间）** |
| 跨 cache 稳定性 | 需调 slab 状态 | 中高 |
| KASLR 绕过 | prefetch 侧信道 | 中 |
