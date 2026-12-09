<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> 本计划的阶段一（编译 vmlinux、提符号、提偏移）**已完成**。
> 实际执行中的修正见 `notes/REPORT.md` §2.3（补丁从 5 处增至 10 处）。


---

# GhostLock (CVE-2026-43499) 本机调试计划

> 目标：在 HMA-AL00 (Kirin 980 / HarmonyOS 4.0.0 / Linux 4.14.116) 上取得临时 root
> 前提：BL 锁不解，只做内存态提权，重启回滚

---

## 0. 已完成的前置工作

### 0.1 环境侦察（Phase 1）
- 设备已连接：`192.168.1.4:5555`
- 内核：`4.14.116 #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024`
- 编译工具链：clang 9.0.3 (r353983c)
- SELinux：Enforcing，shell = uid 2000，CapEff = 0，CapBnd = 0xc0
- `/dev/binder`、`/dev/hwbinder`、`/dev/vndbinder` = 0666（可 open）
- `/proc/config.gz` 世界可读（7069 行完整配置）

### 0.2 漏洞确认
- 引入：Linux 2.6.39 (2011)
- 修复：2026-04
- 本机 build 2024-01-24 < 修复时间 → **必然存在**
- 前置：仅需 `CONFIG_FUTEX_PI=y`（已确认）
- 同族先例：MRX-W09 (Kirin990/4.14.116)、HLK-AL00 (荣耀9X/4.14.116) 均实机 root 成功

### 0.3 关键配置（已从 /proc/config.gz 提取）
```
CONFIG_FUTEX=y          CONFIG_FUTEX_PI=y
CONFIG_HW_FUTEX_PI=y    CONFIG_RT_MUTEXES=y
CONFIG_SMP=y            CONFIG_PREEMPT=y
CONFIG_CONFIGFS_FS=y    CONFIG_ASHMEM=y
CONFIG_UNIX=y           CONFIG_ANDROID_BINDER_IPC=y
```

### 0.4 华为定制障碍（已分析）
| 配置 | 影响 | 应对 |
|---|---|---|
| `CONFIG_LTO_CLANG=y` | 符号/内联重塑 | 需从 vmlinux 提符号 |
| `CONFIG_CFI_CLANG=y` | 间接调用校验 | fake_fops 必须指向真实函数 |
| `CONFIG_HKIP_XOM_CODE=y` | 代码不可读 | 只能 data-only 改写 |
| `CONFIG_HKIP_EARLY_RODATA_PROTECTION=y` | rodata 锁定 | 同上 |
| `CONFIG_HISI_DDRC_KERNEL_CODE_PROTECTION=y` | DDR 级代码保护 | 同上 |
| `CONFIG_HKIP_PROTECT_CRED` | **未开启** | ✅ 可改写 cred |
| `CONFIG_HKIP_ATKINFO=y` | 记录攻击尝试 | 操作要克制 |

**核心策略：data-only，改 cred 不改代码。**

---

## 1. 阶段一：获取内核镜像与符号（阻塞项）

### 1.1 已有资源
- ✅ 华为 GPL 源码：`HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` (566M)
- ✅ 交叉工具链：bootlin gcc 8.4.0（`toolchain/`）
- ✅ 源码已解压 + Makefile 已打补丁（可用 gcc 编译）
- ✅ 配置已生成并备份：`build/backup/kirin980.config`

### 1.2 待完成
- [ ] 编译出 `vmlinux`（**进行中，被打断，需重启**）
- [ ] 从 vmlinux 提取 `System.map`（kallsyms）
- [ ] 提取关键结构体偏移（`task_struct`、`cred`、`rt_mutex_waiter`）

### 1.3 编译方案（已验证可行路径）
```bash
cd build/Code_Opensource/kernel
export PATH=~/projects/mate20-root/toolchain/aarch64--glibc--stable-2020.02-2/bin:$PATH
make O=build/kout-arm64 ARCH=arm64 CROSS_COMPILE=aarch64-linux- -j4
```
**已打的 4 处补丁（缺失会编译失败）：**
1. Makefile: `HOSTCC=gcc-9`（避免 gcc15 的 -fno-common 冲突）
2. Makefile: `CC=$(CROSS_COMPILE)gcc`（去 clang 硬编码）
3. Makefile: 注释掉 5 处 `-Werror=*`（华为私有驱动有大量警告）
4. `block/blk.h`: `elevator_exit` → `__elevator_exit`（递归内联）
5. `fs/f2fs/sdp.h`: `static const int` → `#define`（变长数组）

**注意：`/tmp` 是 3.6G tmpfs，必须编译到磁盘（`build/kout-arm64`）。**

---

## 2. 阶段二：参考实现分析

### 2.1 主要参考
| 项目 | 设备 | 价值 |
|---|---|---|
| `0ch4/ghostlock-mrx-w09` | MatePad MRX-W09, Kirin990, 4.14.116 | **同代海思，含 HKIP 绕过** |
| `xiaobright/ghostlock-hlk-al00` | 荣耀9X, 4.14.116 | 纯海思，含管理器 |
| `Octobersama/OnePlus7P_4.14_Jailbreak` | 一加7Pro, 4.14.190 | 完整 Magisk 集成 |
| `R0rt1z2/GhostLock` | Fire TV, **4.14 分支** | 最简 4.14 实现 |

### 2.2 攻坚点：HKIP
MRX-W09 作者的关键发现：
> HKIP 的 `hkip_check_uid_root()` 在 `task_pid_nr(task) == 0` 时返回 true（放行）。

验证方法（在 Image 上）：
```bash
strings Image | grep "UID root escalation!"
```
- 有 → HKIP uid 检查已编译，需绕过
- 无 → 省一大块工作

反汇编特征：
```asm
mrs x19, sp_el0
ldrsw x8, [x19, #2080]   ; current->pid，偏移 build-specific
cbz w8, allow
```

### 2.3 参考实现的利用链
```
futex FUTEX_WAIT_REQUEUE_PI + FUTEX_CMP_REQUEUE_PI
  → 触发 -EDEADLK 回滚路径
  → remove_waiter() 操作 current 而非 waiter->task
  → pi_blocked_on 悬空指向已释放的内核栈帧
  → pselect() 的 fd_set 覆盖该栈帧
  → 伪造 rt_mutex_waiter，rb_erase 得到受限任意写
  → 替换 fops 为 configfs 的 read/write_iter
  → 通过 /dev/ashmem 获得任意内核 R/W
  → 遍历 init_task.tasks 找到目标 tgid
  → 改写 cred 的 uid/gid/caps
```

---

## 3. 阶段三：本机适配

### 3.1 需要重新推导的偏移
| 项 | 说明 |
|---|---|
| `task_struct.tasks` | init_task 遍历起点 |
| `task_struct.pid` / `tgid` | 目标定位 |
| `task_struct.cred` / `real_cred` | 改写点 |
| `struct cred` 布局 | uid/gid/euid/egid/caps 偏移 |
| `rt_mutex_waiter` | 栈帧布局 |
| `configfs_read_iter` / `configfs_bin_write_iter` | fake fops 目标 |
| `ashmem` 私有结构 | 载体 |
| KASLR 泄漏点 | 需额外的信息泄露 |

### 3.2 与参考实现的差异
- **Kirin 980 ≠ Kirin 990**：偏移不同，必须重推
- **HarmonyOS 4.0 ≠ EMUI 11**：可能有额外加固
- **CFI 影子表**：`CONFIG_CFI_CLANG_SHADOW=y`，fake fops 必须用真实函数地址

---

## 4. 阶段四：执行与验证

### 4.1 载体
```
/data/local/tmp/      # 可写可执行（已验证）
```

### 4.2 成功判据
```
uid=0(root) gid=0(root)
cat /proc/self/attr/current   # 期望仍为 enforcing 或受限域
```

### 4.3 临时 root 的形态
- 只改内存中的 cred
- 不写任何分区
- 重启即回滚
- SELinux 保持 Enforcing（或仅对目标进程放宽）

---

## 5. 风险与回滚

| 风险 | 概率 | 应对 |
|---|---|---|
| kernel panic 自动重启 | **高**（预期内） | 重启后重跑，通常 1~3 次成功 |
| bootloop | 低 | eRecovery / 强制重启 |
| 数据损坏 | 低 | **先备份** |
| `HKIP_ATKINFO` 留痕 | 确定 | 操作克制，不反复刷 |

### 回滚
**重启即可。** 不动 boot/vbmeta/system 任何分区。

---

## 6. 时间线

| 阶段 | 预计耗时 | 阻塞 |
|---|---|---|
| 编译 vmlinux | 40~60 min（i3-8130U, -j4） | 无 |
| 提符号 + 偏移 | 1~2 h | 需 vmlinux |
| 分析参考实现 | 2~3 h | 无（可并行） |
| 本机适配 | 数天 | 需偏移 |
| 真机调试 | 数天~数周 | 需适配 |

---

## 7. 当前状态与下一步

**已完成**：环境侦察、漏洞确认、配置分析、工具链准备、源码补丁

**进行中**：vmlinux 编译（被打断，需重启）

**下一步**：
1. 重启编译（配置已备份，补丁已生效）
2. 编译期间并行阅读 MRX-W09 的 HKIP 分析
3. vmlinux 出来后立即提符号
