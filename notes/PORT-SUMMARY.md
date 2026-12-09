<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> 本文的移植总结基于早期推测；实测结论见 `notes/REPORT.md`。


---

# chronomaly 移植总结（基于华为 GPL 源码实测算出）

## 好消息：cred 部分完全兼容
```
sizeof(struct cred) = 192      vs PoC CRED_JAR_slab_size   192   ✅
offsetof(euid)      = 0x14=20  vs PoC CRED_JAR_euid_offset  20   ✅
offsetof(egid)      = 0x18=24  vs PoC CRED_JAR_egid_offset  24   ✅
```
前提：`CONFIG_HKIP_PROTECT_CRED=n`（已确认）、`CONFIG_DEBUG_CREDENTIALS=n`、
`CONFIG_KEYS=y`、`CONFIG_SECURITY=y`（均已确认）。

## 需改：sigqueue 部分（4.14 vs 5.10 结构差异）

| 宏 | PoC | 目标 | 状态 |
|---|---|---|---|
| `SIGQUEUE_obj_size` | 80 | **160** | 需改 |
| `SIGQUEUE_objs_per_slab` | 51 | **25** | 需改 |
| `SIGQUEUE_user_offset` | 72 | **152** | 需改 |
| `SIGQUEUE_flags_offset` | 16 | 16 | ✅ 不变 |
| `SIGQUEUE_list_next_offset` | 0 | 0 | ✅ 不变 |
| `SIGQUEUE_list_prev_offset` | 8 | 8 | ✅ 不变 |
| `SIGQUEUE_info_si_signo_offset` | 24 | 24 | ✅ 不变 |
| `SIGQUEUE_cpu_partial` | 30 | 待定 | 需实测 |
| `SIGQUEUE_slab_count` | 33 | 待定 | 需实测 |

根因：5.10 用 `kernel_siginfo_t`(48B)，4.14 用 `siginfo_t`(128B)。

## 未被华为定制阻碍
- 漏洞代码 `posix-cpu-timers.c`：**SHA256 与上游完全相同**
- `signal.c` 差异：仅私有功能，不触及竞态路径
- SLUB canary（`HW_SLUB_DF`）：初始关闭，只拦 double-free，不拦 UAF
- `SLAB_DOUBLEFREE_CHECK`：需先触发双释放才全局开启
- `sigqueue` 独立 cache，order-0，25 objs/slab（跨 cache 反而更容易）

## 剩余工作量
1. 改 3 个硬编码宏（30 分钟）
2. 实测 `cpu_partial` / `slab_count`（需真机或 vmlinux）
3. 校准竞态参数（**主要时间成本**）
4. KASLR prefetch 侧信道适配 arm64

## 结论
**移植难度中等偏低。** 主要风险不在静态参数（已基本搞定），
而在竞态参数的实测校准 —— 这必须在真实硬件上迭代。
