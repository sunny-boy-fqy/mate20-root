# 参考实现与外部来源（不在仓库内）

`refs/` 被 `.gitignore` 排除，因为它们是上游 git clone。2026-12-26 整理后，
`refs/`、`LIO-AL00-Proot/` 与固件包已移出仓库根目录，外置留存于
`/home/fangqiyu/projects/mate20-root-external/`（本机无独立外置盘，暂为仓库外同盘目录；
待接外置盘后迁移）。下表路径仍可按 URL + commit 重新拉取（commit 为锁定版本，不随上游漂移）：

```bash
mkdir -p refs && cd refs
git clone <URL> <dir> && git -C <dir> checkout <commit>
```

## refs/ 上游克隆（外置留存）

| 目录 | 上游 | 锁定 commit | 用途 |
|---|---|---|---|
| `refs/ghostlock-hlk-al00/` | https://github.com/xiaobright/ghostlock-hlk-al00.git | `9a55974` | **最接近的参考**：华为 HLK-AL00（Kirin 980 同族）上的 GhostLock 移植，`refs/ghostlock-hlk-al00/exploit/ghost1.c` 3954 行 |
| `refs/ghostlock-414-arm64/` | https://github.com/R0rt1z2/GhostLock.git | `ea4f75f` | 4.14 arm64 通用移植（quartz 目标），`src/rootchain.c`（两段式 stamp）+ `src/kernelsnitch/` |
| `refs/cybermeowfia/` | https://github.com/NebuSec/CyberMeowfia.git | `94ae8ab` | `IonStack/CVE-2026-43499/` 下有 Android 15 的独立实现，含完整 kernelsnitch |
| `refs/op7p/` | https://github.com/Octobersama/OnePlus7P_4.14_Jailbreak.git | `5828d11` | 一加 7 Pro / 4.14 越狱，另一条 4.14 链的写法对照 |
| `refs/chronomaly/` | https://github.com/farazsth98/chronomaly.git | `a966b86` | futex PI 原始漏洞分析（CVE-2014-3153 思路），`exploit.c` 单文件 |
| `refs/ghostlock-aresin/` | https://github.com/NothingFumo/ghostlock-aresin | `6bd7973` | aresin 目标 GhostLock 记录（真机偏移获取/验证/适配） |
| `refs/gh/` | 见下表（5 个独立 clone） | 见下表 | 2026-12-12 集中检索的华为相关 GhostLock 实现 |

### refs/gh/ 子仓库（外置留存）

| 目录 | 上游 | 锁定 commit |
|---|---|---|
| `refs/gh/g0/` | https://github.com/r0rt1z2/GhostLock.git | `8ebd909` |
| `refs/gh/GhostLock-H80GT/` | https://github.com/yakidango-official/GhostLock-H80GT.git | `3295de7` |
| `refs/gh/GhostLock-Huawei-HWWLZ/` | https://github.com/Eknight-Eutopia/GhostLock-Huawei-HWWLZ.git | `0047e27` |
| `refs/gh/LSPrivilege/` | https://github.com/LSPosed/LSPrivilege.git | `ca9ff82` |
| `refs/gh/sesame-root/` | https://github.com/Haoyu-UT/sesame-root.git | `9ef0ac5` |

### 其它参考文件（外置留存）

| 文件 | 来源 | 校验 |
|---|---|---|
| `refs/linux-4.14.116.tar.xz` | 上游 Linux 4.14.116 源码 tarball（kernel.org） | sha256 `a05afa95163eab4ec76dabb51f54aea8c40ef63d5ea2d112ac04e6b79a8e8dbd` |

## 外部参考工程（外置留存）

| 目录 | 来源 | 锁定 commit | 说明 |
|---|---|---|---|
| `LIO-AL00-Proot/` | https://github.com/djakh564/LIO-AL00-Proot.git | `2d385e13cdd0db64fd2e5fcfe54959f6091ef005` | Mate30 Pro（LIO-AL00，麒麟 990，5.10）root 工具包；外部 clone，不入库 |

## 固件 / 源码包（外置留存）

| 文件 | 版本/说明 | sha256 | 来源/备注 |
|---|---|---|---|
| `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` | HMA-AL00 / TL00 HarmonyOS 4.0.0 开源内核源码包 | `f2fd7d239844a7a52292860413664da9313a9b2d140d13c825a5e8121b078036` | 华为开源发布；解出的 `Code_Opensource/kernel/` 与 `build/Code_Opensource/kernel/` 逐字节一致；已移出仓库、外置留存 |
| `update_full_base.zip` | `HMA-LGRP1-CHN 104.0.0.121` 全量 OTA 包（含 `UPDATE.APP` 内 boot.img） | `ae3611e4df2aedba6e7312a2b7e8c58d247d522d918d747eb3340648457f9ede` | 用户提供；`notes/DEVICE.md` 记录了 boot.img 提取位置；已移出仓库、外置留存 |
| `boot.img` | 从 `update_full_base.zip` 的 `UPDATE.APP` 偏移 `0x22d7b6a` 提取（`ANDROID!`，`header_version=1`，`page_size=2048`，`kernel_size=22505149`，总长 22507520 B） | `b84b3dd8e44b2ba90dac2fa4c05685d90a7428d28274f0b9dd200b60b9f951b8` | 外置于 `mate20-root-external/firmware/boot.img`，重打包/校验头部时用 |

> 固件包不可依赖“随时可重新下载”：外置至少保留一份，且以上 sha256 用于校验。
> 整理后 `refs/`、`LIO-AL00-Proot/`、固件包等大件移出仓库根目录，外置位置与
> 隔离/归档清单记录在 `work/CLEANUP-2026-12-26.md`。

---

## 内核源码在哪里

**完整源码在 `build/Code_Opensource/kernel/`（74472 个文件），不在 `refs/`。**

它同样被 `.gitignore` 排除（`/build/`），但**已在磁盘上**，是所有源码查证的唯一位置：

```bash
grep -rn --include=*.c --include=*.h 'rt_mutex_adjust_prio_chain' \
     build/Code_Opensource/kernel/
```

要重新解包的话（源码包已移出仓库，外置于 `mate20-root-external/firmware/`）：

```bash
tar xzf /home/fangqiyu/projects/mate20-root-external/firmware/HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz -C /path/to/dest
# 解出来是 Code_Opensource/kernel/...；先只解这一个子树即可
tar xzf /home/fangqiyu/projects/mate20-root-external/firmware/HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz \
    Code_Opensource/kernel/lib Code_Opensource/kernel/kernel/locking
```

> 历史上仓库里还有 `huawei-src/Code_Opensource/kernel/`，那是 17 个文件的手摘
> 子集，曾被误当成全部源码。2026-12-11 已删除，规则见
> [README.md](README.md) §二。不要再在 `notes/` 之外的旧路径里找源码。
