# 两条路线的实时进度（本目录）

- `progress-A.md` —— 路线 A（xattr 读回 + fake-task 捕获 `FT.sched_class`），负责代理：`capture`
- `progress-B.md` —— 路线 B（管道内核页读通道），负责代理：`piperead`

**只有一条路线需要成功**（用户 2026-12-13 明确）。任何一条产出"2 MB 对齐且与 `/syms.txt` 交叉核对一致的 slide"即达成目标。

## QEMU 串行协议（防爆内存）

两条路线共用同一台机器的 QEMU（`-m 2048`），**必须**用同一把锁：

```bash
flock /tmp/gl-qemu.lock -c 'TIMEOUT=900 bash scripts/run-exploit.sh <bin> <log> 900 <range>'
```

`flock` 会阻塞直到另一条路线的那次运行结束。跑前也可 `pgrep -f "[q]emu-system"` 确认。

## 记录格式

每行：`HH:MM 结论 日志名`，例如
`21:55 A: 去掉 waiter prio=200 后写阶段不再 panic，但仍无 +0x1550  scapq-r2`
`22:10 B: pipe read 读到 empty_zero_page 全 0，通道可用  pipe-r1`
