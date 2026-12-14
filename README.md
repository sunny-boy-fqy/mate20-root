# HMA-AL00 内存态 root（GhostLock / CVE-2026-43499 移植）

> **⚠️ 硬警告（2026-12-14，第二轮独立审查 `work/diag/review2/SUMMARY.md`）**
> **当前不存在任何能在真机上完成提权的二进制。** 设备链的认证环节依赖
> `task+0x5F8` 的字节级清零；它的载体原先假设 pipe bufs 落在
> "kmalloc-16k slab" 上——该前提不成立（本内核 SLUB 的
> `KMALLOC_MAX_CACHE_SIZE = 8192`，16 KiB/20 KiB/40 KiB 的 bufs 都走
> `kmalloc_large` 的 order-2/3/4 **页分配**，不是 slab）。真正不可行的是
> 设备侧：S2 需要 order-4（4 MiB pipe），而 uid 2000 受 `pipe-max-size`
> （1 MiB）与 `CAP_SYS_RESOURCE` 限制做不到 ⇒ S2/HKIP 是 fail-closed 死路。真机上的写原语**也从未跑完一次**
> （所有设备日志都止于 `WAIT_REQUEUE_PI`，没有 `carrier landed`）。
> 真机执行一律暂停，直到该环节有确定性方案。

一句话：把 CVE-2026-43499（`rt_mutex_start_proxy_lock()` 失败路径清错
`pi_blocked_on` 的归属）移植到华为 4.14.116 arm64 内核，已在本机 QEMU 上
跑通 uid 2000 → uid 0（零符号源）。**真机链路未验收，且当前没有任何设备二进制能完成提权**——见下方硬警告。

---

## 一、先看这一节：路径总表（唯一权威）

| 用途 | 唯一路径 | 说明 |
|---|---|---|
| **内核源码（完整、唯一）** | `build/Code_Opensource/kernel/` | 74472 个文件 / 1.2 GB，4.14.116、kirin980。**所有源码查证只认这里** |
| 源码包（校验、重建用） | `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz` | 592 MB；其 `Code_Opensource/kernel/` 与上面逐字节一致 |
| 内核构建产物 | `build/kout-arm64/`、`build/System.map`、`build/symbols.json`、`build/layouts.json`、`build/stack-geometry.json` | 由上面那份源码编出 |
| 设备配置（真机 `/proc/config.gz`） | `recon/kernel_config.txt` | 与我们的构建不同（CFI 等），见 `notes/DEVICE.md` |
| exploit | `exploit/src/`、`exploit/tools/`、`exploit/include/`、`exploit/Makefile` | |
| 运行日志 | `work/logs/`、`work/diag/` | 大件，不入库 |
| 参考实现 | `refs/` | 上游 clone，不入库 |
| 交叉工具链 | `toolchain/` | 不入库 |
| 文档 | `notes/`（共 10 份，见 `notes/INDEX.md`） | |

`build/`、`refs/`、`toolchain/` 都在 `.gitignore` 里 —— **它们不在 git 里，但在磁盘上**。
这正是过去误判"源码不在本地"的根源。

---

## 二、查证规则（硬规则；违反过一次，不要再犯）

1. **源码只有一个位置**：`build/Code_Opensource/kernel/`。
   2026-12-11 之前仓库里还有个 `huawei-src/Code_Opensource/kernel/`，那只是
   17 个文件的手摘子集（`mm/slub.c`、几个头、`kernel/signal.c` 等），
   **已删除**，避免再被当成全部源码。
2. **不许用 `-maxdepth` 找源码。** `lib/rbtree.c` 在第 6 层
   （`build/Code_Opensource/kernel/lib/rbtree.c`），`-maxdepth 4` 必然漏。
   用 `grep -rn --include=*.c --include=*.h <符号> build/Code_Opensource/kernel/`
   或 `glob` 工具。
3. **说"源码里没有 X"之前，必须贴出执行的命令和 0 命中结果。**
   没有命中的 grep 不算证据；搜不到只说明搜法不对。
4. **引用源码一律写 `文件:行`**，并在文首注明源码根是
   `build/Code_Opensource/kernel/`。
5. **向外部提问前，先在本地树里查一遍**，并在提问文件里写明查过的路径与命令
   （`外援/QUESTION-FORMAT.md` 规则 9）。
6. **文档不再只增不删。** `notes/` 只保留 10 份主文档；历史稿从 git 取：
   `git log --diff-filter=D --name-only -- notes/`。
7. **真机操作纪律（用户明确要求，2026-12-11）**
   - 真机上**只允许只读命令**：`id`、`getprop`、`cat`、`ls`、`head`、`zcat`、
     `dumpsys` 这类。不写 `sysfs`/`proc`、不 `mknod`、不 `kill`、不 `reboot`、
     不 `install`/`push`/`pull`。
   - **在真机上执行 exploit 必须先取得用户明确许可**。没有许可不得运行任何
     会改变设备状态的二进制。
   - 需要等待时**不要自己 `sleep`**：起后台 job，用 `job_output(wait:true)` 等；
     本轮起的所有 job 要在结束前收齐或 kill。

8. **每次改完文档跑一遍自检**：`bash scripts/check-docs.sh`。
   它会检查完整源码树是否在位、文档链接是否可解析、是否又出现
   `huawei-src` 或 `find -maxdepth` 这类浅层搜索的用法；不通过就不许提交。

---

## 三、复现

```bash
# 0. 文档/源码树自检（改文档后必跑）
bash scripts/check-docs.sh

# 1. 结构体偏移回归（必须 110/110）
python3 scripts/verify-offsets.py

# 2. 启动到用户态（约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 3. 端到端（每次约 13 分钟；单次成功率 1/2~1/3，重试必须在 boot 级别）
bash scripts/run-exploit.sh exploit/build/ghostlock gl-rN 960 \
     0xffffffc000000000,0xffffffc080000000
grep "uid 2000 -> uid 0" work/logs/gl-rN.log

# 需要 GDB 观测时加 QEMU_DEBUG=1（gdbstub 在 tcp::1247）
```

**改内核后必须重跑三件套**（这些数字是编译器产物）：
`verify-offsets.py` → `measure-carriers.py --write` → `gen-target.py`。

---

## 四、文档地图

见 `notes/INDEX.md`。核心三份：`CURRENT-STATE.md`（状态）、
`EVIDENCE.md`（实测证据）、`OPEN-PROBLEMS.md`（未解）。

---

## 五、边界

自有设备；只做漏洞成因分析、检测与加固建议（`notes/SECURITY-IMPACT.md`）。
不涉及刷写、分区修改、固件/二进制分发、bootloader 解锁、持久化载荷。
