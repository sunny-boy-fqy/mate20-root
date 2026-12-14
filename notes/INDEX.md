# 文档索引（13 份：实际数量以 `ls notes/*.md | wc -l` 为准）

| 文件 | 一句话 | 什么时候读 |
|---|---|---|
| [../README.md](../README.md) | 入口：路径总表、查证规则、复现命令 | 第一次进仓库 |
| [CURRENT-STATE.md](CURRENT-STATE.md) | 唯一权威状态：做到哪、卡在哪、下一步 | 每次开工前 |
| [EVIDENCE.md](EVIDENCE.md) | 实测证据 + 日志路径 + 已排除路径 | 要引用结论时 |
| [REFERENCE-TABLE.md](REFERENCE-TABLE.md) | 结构体偏移、slab 参数、符号、futex 触发参数 | 写代码要常量时 |
| [END-TO-END.md](END-TO-END.md) | QEMU 端到端链路、三条前提、成功率与失败模式 | 验证/复现时 |
| [DEVICE.md](DEVICE.md) | 真机目标：要求、与靶场的差异、阻塞、下一步 | 谈真机时 |
| [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md) | 未解问题与验证方案 | 找方向时 |
| [PORTING.md](PORTING.md) | 参考实现哪些能抄、哪些不能 | 抄参考实现前 |
| [SECURITY-IMPACT.md](SECURITY-IMPACT.md) | 影响、检测特征、加固建议（防御性产出） | 对外汇报时 |
| [DELIVERY.md](DELIVERY.md) | 交付说明：已交付什么、偏移来源、缺什么、证据在哪 | 验收/对外交付时 |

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
