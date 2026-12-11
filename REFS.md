# 参考实现出处（不在仓库内）

`refs/` 被 `.gitignore` 排除，因为它们是上游 git clone，体积 154MB。
需要时按下面的 URL + commit 重新拉取：

```bash
mkdir -p refs && cd refs
git clone <URL> <dir> && git -C <dir> checkout <commit>
```

| 目录 | 上游 | 锁定 commit | 用途 |
|---|---|---|---|
| `refs/ghostlock-hlk-al00/` | https://github.com/xiaobright/ghostlock-hlk-al00.git | `9a55974` | **最接近的参考**：华为 HLK-AL00（Kirin 980 同族）上的 GhostLock 移植，`exploit/ghost1.c` 3954 行 |
| `refs/ghostlock-414-arm64/` | https://github.com/R0rt1z2/GhostLock.git | `ea4f75f` | 4.14 arm64 通用移植（quartz 目标），`src/rootchain.c`（两段式 stamp）+ `src/kernelsnitch/` |
| `refs/cybermeowfia/` | https://github.com/NebuSec/CyberMeowFia.git | `94ae8ab` | `IonStack/CVE-2026-43499/` 下有 Android 15 的独立实现，含完整 kernelsnitch |
| `refs/op7p/` | https://github.com/Octobersama/OnePlus7P_4.14_Jailbreak.git | `5828d11` | 一加 7 Pro / 4.14 越狱，另一条 4.14 链的写法对照 |
| `refs/chronomaly/` | https://github.com/farazsth98/chronomaly.git | `a966b86` | futex PI 原始漏洞分析（CVE-2014-3153 思路），`exploit.c` 单文件 |

---

## 内核源码在哪里

**完整源码在 `build/Code_Opensource/kernel/`（74472 个文件，1.2 GB），不在 `refs/`。**

它同样被 `.gitignore` 排除（`/build/`），但**已在磁盘上**，是所有源码查证的唯一位置：

```bash
grep -rn --include=*.c --include=*.h 'rt_mutex_adjust_prio_chain' \
     build/Code_Opensource/kernel/
```

要重新解包的话（598MB 的包在仓库根目录，也被 ignore）：

```bash
tar xzf HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz -C /path/to/dest
# 解出来是 Code_Opensource/kernel/...；先只解这一个子树即可
tar xzf HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz \
    Code_Opensource/kernel/lib Code_Opensource/kernel/kernel/locking
```

> 历史上仓库里还有 `huawei-src/Code_Opensource/kernel/`，那是 17 个文件的手摘
> 子集，曾被误当成全部源码。2026-12-11 已删除，规则见
> [README.md](README.md) §二。不要再在 `notes/` 之外的旧路径里找源码。
