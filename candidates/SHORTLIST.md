# 候选漏洞分级清单 (2026-12-08 第二轮)

## 判定方法
关键洞察: 要找的不是"新 bug"(4.14 没有那些新代码),
而是 **"AI 新发现的陈年老 bug"** —— AI 扫描现代内核的同时,
也把 2011~2019 年就潜伏、一直没人发现的 bug 挖出来了。
这类 bug 在 4.14 上照样存在。

---

## A 级: 已确认在 4.14 存在且可达

### A1. CVE-2026-43499 GhostLock 【首选】
- 子系统: kernel/locking/rtmutex.c  remove_waiter()
- 引入: 2.6.39 (2011), 修复: 2026-04
- 前置: 仅 CONFIG_FUTEX_PI=y, 无任何特权
- 本机: FUTEX_PI=y, HW_FUTEX_PI=y ✅
- **实证: 两个 4.14.116 海思设备已 root 成功**
  - MRX-W09 (Kirin990, EMUI11): github.com/0ch4/ghostlock-mrx-w09
  - HLK-AL00 (荣耀9X, HarmonyOS2): github.com/xiaobright/ghostlock-hlk-al00
- 障碍: LTO+CFI+HKIP

### A2. CVE-2026-64468 / CVE-2019-2213  binder_free_transaction UAF 【待验证, 高价值】
- 子系统: drivers/android/binder.c
- 引入: commit a370003cc301
- **关键**: 该 commit 正是 2019 年 CVE-2019-2213 的修复补丁本身,
  修复引入了新的 UAF (快照 to_proc 后放锁)。Android 4.14/4.19 都 backport 了这个修复。
  => 华为 4.14.116 极可能同样带此模式
- 本机: ANDROID_BINDER_IPC=y, /dev/binder 0666, **shell 实测可 open** ✅
- 利用难度: 需 prefetch 侧信道泄露 KASLR (KASLD), 无 user ns 要求
- 需验证: 反汇编 binder_free_transaction 看是否 `spin_unlock` 后再 `binder_inner_proc_lock`

---

## B 级: 存在但原语弱

### B1. CVE-2026-64109 af_unix StreamWait UAF
- 引入: 2b514574f7e8 (2015) -> 4.14 有
- 但只有 UAF **read** + 比较, 无 LPE 链
- Jann Horn 修复明确 "not suitable for kernels before 6.5" -> 6.5 以下仍有 bug

---

## C 级: 已排除 (附理由)

| CVE/名称 | 排除理由 |
|---|---|
| Copy Fail CVE-2026-31431 | CONFIG_CRYPTO_USER=n, AF_ALG 不存在 |
| DirtyFrag / DirtyClone | 需 MSG_SPLICE_PAGES (6.5+) |
| Bad Epoll CVE-2026-46242 | 引入于 6.4, 4.14 无此代码 |
| Infinity Core x6 | 引入 2022+ 或需 SCHED_CACHE / futex private hash |
| cls_u32 CVE-2026-74544 | 需 user/net namespace 配置 tc (无 CAP_NET_ADMIN) |
| DiagSpill | CONFIG_IP_SCTP=n |
| MSG_OOB CVE-2025-38236 | 引入 5.15 |
| CVE-2025-40214 | 引入 6.9 |
| CVE-2025-38352 POSIX timer | 需 TASK_WORK=n, 但 arm64 强制 TASK_WORK=y |
| CVE-2026-98432 TCP | 需 MPTCP 监听, 且是远程 |
| Wacom CVE-2026-99491 | 无 Wacom 硬件 |
| rhashtable CVE-2026-64563 | 本机 netlink_diag/TIPC 均未配置 |
