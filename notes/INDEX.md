# 文档索引

## 先读这四份

| 文档 | 内容 |
|---|---|
| **[../README.md](../README.md)** | 项目边界、进度、快速开始 |
| **[CURRENT-STATE.md](CURRENT-STATE.md)** | 唯一权威状态：适用范围、进度总览、技术路线、卡点 |
| **[EVIDENCE.md](EVIDENCE.md)** | 全部实测结论与证据路径（含 22 条已排除路径） |
| **[OPEN-PROBLEMS.md](OPEN-PROBLEMS.md)** | 未解问题、根因分析、待验证假设、需要外部输入的问题 |
| **[PORTING.md](PORTING.md)** | 参考实现哪些能抄、哪些不能（`HW_FUTEX_PI` 与 futex 键序） |
| **[SECURITY-IMPACT.md](SECURITY-IMPACT.md)** | 漏洞影响、可达条件、检测特征、加固建议 |

## 参考资料

| 文档 | 内容 |
|---|---|
| [GHOSTLOCK-PARAM-TABLE.md](GHOSTLOCK-PARAM-TABLE.md) | 各参考实现（IonStack / GH-4.14 / HLK / OP7P）与本目标的参数对照 |
| [CARRIER-GEOMETRY.md](CARRIER-GEOMETRY.md) | 各 syscall 栈帧几何（脚本实测） |
| [CVE-2025-38352-TRANSPLANT.md](CVE-2025-38352-TRANSPLANT.md) | 早期移植笔记 |
| [REPORT.md](REPORT.md) | 早期成果总报告（部分结论已被 EVIDENCE 取代） |
| [../work/PATCHES.md](../work/PATCHES.md) | 为让原厂内核在 QEMU 启动所做的 11 处最小补丁及理由 |
| [../REFS.md](../REFS.md) | 参考实现的出处（URL + 锁定 commit） |

## 历史轮次记录

`ROUND*.md`、`*FINDINGS*`、`*SCAN*` 等是本项目推进过程的逐轮记录，
用于追溯"某个结论是怎么来的、又在哪一轮被推翻"。**结论以上面的
CURRENT-STATE / EVIDENCE 为准**，历史文档仅作过程备查。

被后续轮次明确推翻、已删除的文档（内容已并入 EVIDENCE §六）：

- `ADDRESS-CONTENT-GAP.md` —— 第 23 轮"地址×内容交集为空"（第 41、44 轮推翻）
- `ROUND31-STACK-OFFSET-DETERMINISTIC.md` —— 第 31 轮"跨 boot 栈偏移可预测"（同轮修正推翻）
- `NEXT.md` / `YOUR_TASKS.md` / `CONCLUSION.md` / `PORT-SUMMARY.md` —— 2026-12-08 的归档计划（`PLAN-OFFLINE.md` 因被 `scripts/boot-offline.sh` 引用而保留）
- `GHOSTLOCK-PLAN.md` —— 早期计划


## 按问题找文档

| 想知道 | 读这个 |
|---|---|
| 现在到哪一步 | [CURRENT-STATE.md](CURRENT-STATE.md) |
| 哪些结论有实测支撑 | [EVIDENCE.md](EVIDENCE.md) |
| 为什么回收没成 | [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md) §1 |
| 参考实现能不能直接抄 | [PORTING.md](PORTING.md) |
| 哪些路已经排除了 | [EVIDENCE.md](EVIDENCE.md) §六 |
| 关键偏移是多少 | [EVIDENCE.md](EVIDENCE.md) §五 |
| 这个漏洞怎么检测/怎么修 | [SECURITY-IMPACT.md](SECURITY-IMPACT.md) §3–§4 |
