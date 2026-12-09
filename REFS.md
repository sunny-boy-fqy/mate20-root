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
| `refs/ghostlock-414-arm64/` | https://github.com/R0rt1z2/GhostLock.git | `ea4f75f` | 4.14 arm64 通用移植（quartz 目标），`src/rootchain.c` + `src/kernelsnitch/` |
| `refs/cybermeowfia/` | https://github.com/NebuSec/CyberMeowfia.git | `94ae8ab` | `IonStack/CVE-2026-43499/` 下有 Android 15 的独立实现，含完整 kernelsnitch |
| `refs/op7p/` | https://github.com/Octobersama/OnePlus7P_4.14_Jailbreak.git | `5828d11` | 一加 7 Pro / 4.14 越狱，另一条 4.14 链的写法对照 |
| `refs/chronomaly/` | https://github.com/farazsth98/chronomaly.git | `a966b86` | futex PI 原始漏洞分析（CVE-2014-3153 思路），`exploit.c` 单文件 |

## 从源码包抽出的文件

`huawei-src/` 保留的是**从 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` 里
按需抽取**的关键文件（slub.c / signal.c / cred.h / sched.h 等 17 个），
用来核对结构与逻辑。完整源码包 566MB，不入库。

重新抽取：

```bash
tar xzf HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz \
    Code_Opensource/kernel/mm/slub.c  # 按需替换路径
```
