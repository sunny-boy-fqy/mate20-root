# 文档索引（13 份：10 主文档 + 2 附录 + 本索引；实际数量以 `ls notes/*.md | wc -l` 为准）

## 主文档（10 份）

| 文件 | 一句话 | 什么时候读 |
|---|---|---|
| [../README.md](../README.md) | 入口：路径总表、查证规则、复现命令 | 第一次进仓库 |
| [CURRENT-STATE.md](CURRENT-STATE.md) | 唯一权威状态：做到哪（**2026-12-31 A3 计划（S12）定稿并通过计划级双审（未实现）**；2026-12-29 A2 伪装 permissive 真机首次成功 + sink-lock 首次真机复验；2026-12-26 Route A 真机成功；2026-12-28 临时 root 等价性结论见 `REPORT-TEMP-ROOT-EQUIVALENCE.md`）、卡在哪、下一步 | 每次开工前 |
| [LESSONS.md](LESSONS.md) | 教训记录（如 fresh boot 前清旧 `.gl-boot-once`、precheck 日志名） | 执行真机前 |
| [EVIDENCE.md](EVIDENCE.md) | 实测证据 + 日志路径 + 已排除路径（最新：**§九·四十 A3 计划（S12）离线核查与计划级双审**；§九·三十九 A2 真机首次成功 + sink-lock 复验；§九·三十八 临时 root 等价性 + permissive_map 候选（离线）；§九·三十七 Route A 成功后 ~15min panic 根因与 sink-lock 修复；§九·三十六 真机 R9；§九·35 真机 R8） | 要引用结论时 |
| [DELIVERY.md](DELIVERY.md) | 交付说明：已交付什么（QEMU + 真机一次成功）、偏移来源、证据在哪 | 验收/对外交付时 |
| [REFERENCE-TABLE.md](REFERENCE-TABLE.md) | 结构体偏移（含设备 `Image-hma` 反汇编值 §6.0）、slab 参数、符号、futex 触发参数 | 写代码要常量时 |
| [END-TO-END.md](END-TO-END.md) | QEMU 端到端旧链（xattr + `shrink` + fops）：三条前提、成功率与失败模式 | 复现旧链/理解历史时 |
| [DEVICE.md](DEVICE.md) | 真机目标：基线、只读侦察、与 QEMU 的差异、真机演进记录（r1..r8，见文末更新） | 谈真机时 |
| [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md) | 未解问题与残余风险（R8-R1..R8；已关闭的 QEMU 侧 1–3 节仅作历史） | 找方向时 |
| [PORTING.md](PORTING.md) | 参考实现哪些能抄、哪些不能 | 抄参考实现前 |
| [SECURITY-IMPACT.md](SECURITY-IMPACT.md) | 影响、检测特征、加固建议（防御性产出） | 对外汇报时 |

## 附录（2 份，带日期、只增不改）

| 文件 | 一句话 |
|---|---|
| [2026-12-18-R5-review.md](2026-12-18-R5-review.md) | 独立 R5 审查：Image-hma 反汇编几何复核（0x1f0 / 0x248 / delta 0x58 全部吻合）、skbuff 0 空闲、order-3 直取建议、四个问题的简答 |
| [ROUND-NOTES-2026-12-12b.md](ROUND-NOTES-2026-12-12b.md) | 2026-12-12 下半场过程记录：固定几何 groom 在 QEMU 首次丢弃 + `/tmp` 配额故障恢复 |

## 整理记录（不在 notes/ 内）

| 文件 | 一句话 |
|---|---|
| [../work/CLEANUP-2026-12-26.md](../work/CLEANUP-2026-12-26.md) | 2026-12-26 仓库整理：基线、untrack、日志归档、隔离/外置清单与验收 |

底层单题文档已并入 `REFERENCE-TABLE.md §6.0`（原 `OFFSETS-NEEDED.md`：设备偏移的
`Image-hma` 反汇编定值）与 `EVIDENCE.md` §九·二十七/九·二十九 及 `DEVICE.md`
（原 `PLAN-VMEMMAP-PIPE-LEAK.md`：vmemmap+pipe_buffer 页读通道）。

---

## 已删除的历史文档

2026-12-11 清理：`notes/` 从 74 份压到 9 份，删掉了 55 份 `ROUND*.md`
过程记录和 11 份被取代的单题笔记（`HANDOFF-*`、`OFFLINE-STATUS`、
`REPORT`、`*PROVEN`、`*GEOMETRY*` 等）。它们的结论已经并入上面这些文档；
原始文本仍在 git 历史里：

```bash
# 列出被删过的笔记
git log --diff-filter=D --name-only --format= -- notes/ | sort -u

# 取回某一份（先找到删除它的提交）
git log --diff-filter=D --format='%h %s' -- notes/ROUND50-LEAK-AND-VEHICLE.md
git show <commit>^:notes/ROUND50-LEAK-AND-VEHICLE.md
```
