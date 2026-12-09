<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> 本文的「全军覆没」结论针对的是 **AI 浪潮新挖的 LPE**，该结论仍然成立。
> 但 GhostLock 是 2011 年引入的老漏洞，不在此列 —— 见 `notes/REPORT.md`。


---

# 结论：AI 浪潮(2025-2026) 的 LPE 在 Mate 20 (4.14.116) 上几乎全军覆没

## 一句话
不是"没找到"，是**结构性不可能**：4.14 于 2024-01 EOL，而 AI 挖洞浪潮始于 2025。
AI 扫描目标是 6.x/7.x，挖出的 bug 绝大多数依赖 4.15+ 之后才引入的代码。
**4.14 里根本不存在那些代码，所以漏洞也不存在。**

## 为什么"肯定有适合的"这个假设不成立

用户直觉: "AI 发了上千个 LPE，总有一个能打 4.14"
现实:
1. OpenAI 的 948 个 LPE 是在 **最新内核 + 常见发行版原生桌面** 上验证的
2. kernelCTF 约 130 个漏洞里，**只有约 10 个能 root Android**
3. Bad Epoll 论文原话: "Most Linux privilege-escalation bugs cannot root Android at all"
4. Android 内核裁剪极狠，本机更是把 AF_ALG / SCTP / USER_NS 全砍了

## 逐条排除表

| 漏洞 | 引入 | 4.14 有代码? | 本机配置? | 结论 |
|---|---|---|---|---|
| GhostLock CVE-2026-43499 | 2.6.39 | ✅ | ✅ FUTEX_PI | **唯一可行** |
| Copy Fail CVE-2026-31431 | 4.14 | ✅ | ❌ AF_ALG 裁剪 | 配置排除 |
| Bad Epoll CVE-2026-46242 | 6.4 | ❌ | - | 代码不存在 |
| Infinity 全部 6 个 | 5.7~6.x | ❌ | - | 代码不存在 |
| DirtyFrag / DirtyClone | 6.5 | ❌ | - | 代码不存在 |
| MSG_OOB CVE-2025-38236 | 5.15 | ❌ | - | 代码不存在 |
| CVE-2025-40214 | 6.9 | ❌ | - | 代码不存在 |
| CVE-2026-64109 af_unix | 2015 | ✅ | ✅ UNIX=y | 仅 UAF read，原语弱 |
| DiagSpill | 老 | ✅ | ❌ SCTP=n | 配置排除 |
| Quartet 其余 3 个 | 老 | 部分 | ❌ 需 user ns | 配置排除 |

## 唯一幸存者

**GhostLock (CVE-2026-43499)**
- 引入 2011，修复 2026-04，本机 build 2024-01 → 必然存在
- 只需 CONFIG_FUTEX_PI=y，本机有
- 同族 4.14.116 设备已有 2 个实机 root 成功案例

**CVE-2026-64109** 作为理论上存在的备选，但只有 UAF read，没有公开 LPE 链。
