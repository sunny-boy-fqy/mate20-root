# CVE-2026-43499（GhostLock）移植与复现

> 目标设备：HUAWEI **HMA-AL00**（Mate 20）/ Kirin 980 / HarmonyOS 4.0.0 / Linux **4.14.116**
> 漏洞类型：Linux 内核提权（`rt_mutex_start_proxy_lock()` 失败路径的 `remove_waiter()`
> 清错 `pi_blocked_on` 归属）
> 执行环境：**仅本机 QEMU 虚拟机**（TCG，`-machine virt -cpu cortex-a76 -smp 8 -m 2048`）

---

## 边界与用途

| 项 | 说明 |
|---|---|
| 设备 | 自有设备；内核来自华为已公开的 GPL 源码包，本机重新编译 |
| 运行环境 | 只在本机 QEMU 虚拟机内运行，不接触实体设备 |
| 不涉及 | 真机刷写、分区/bootloader 修改、固件或二进制分发 |
| 用途 | 分析 CVE-2026-43499 的成因并给出加固建议（研究对象为自己持有的设备） |
| 产出物 | ① 影响/检测/加固建议（[notes/SECURITY-IMPACT.md](notes/SECURITY-IMPACT.md)）<br>② 偏移回归脚本与实测证据<br>③ 沙箱内的复现环境 |
| 明确不做 | 不针对任何第三方系统；不发布可直接用于任意设备的成品工具；不涉及持久化或恶意载荷 |

---

## 现在到哪一步

| 环节 | 状态 |
|---|---|
| 原厂内核在 QEMU 跑到用户态 | ✅ |
| 漏洞位置源码级确认（`rtmutex.c:1847`） | ✅ |
| `-EDEADLK` 回滚 + 悬空 `pi_blocked_on` | ✅ 3/3 |
| 1288 字节内核栈覆盖原语 | ✅ |
| KASLR slide（普通用户态） | ✅ |
| KernelSnitch 泄漏 `mm_struct` | ✅ 21/21、19/19、17/17 |
| 提权出口（`core_pattern`，普通用户 → uid 0） | ✅ 实测 |
| 写原语语义（指针写 + 唯一 `BUG_ON`） | ✅ DWARF 定案 |
| **回收泄漏 mm 所在的 order-3 slab** | ❌ **当前唯一卡点** |
| 端到端 | ❌ 未完成 |

**权威状态**：[notes/CURRENT-STATE.md](notes/CURRENT-STATE.md)
**实测证据**：[notes/EVIDENCE.md](notes/EVIDENCE.md)
**未解问题**：[notes/OPEN-PROBLEMS.md](notes/OPEN-PROBLEMS.md)
**移植差异**：[notes/PORTING.md](notes/PORTING.md)
**影响与加固**：[notes/SECURITY-IMPACT.md](notes/SECURITY-IMPACT.md)

---

## 技术路线

```
① KernelSnitch       → 得到 mm_struct 的内核地址（普通用户态，无需特权）
② 回收 mm 所在 slab   → 用可控内容重占这 32 KiB
                      ⇒ "地址已知 ∩ 内容可控"的内核对象
③ rb_erase 指针写     → *(TARGET) = VALUE（VALUE 须为合法可写内核指针）
④ 打一个全局指针
⑤ 取得 uid 0
```

第 ② 步是唯一未打通的部分，原因与待验证假设见
[notes/OPEN-PROBLEMS.md](notes/OPEN-PROBLEMS.md) §1。

---

## 快速开始

```bash
# 偏移回归（必须 110/110）
python3 scripts/verify-offsets.py

# 启动原厂内核到用户态（约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 带复现程序启动（自动重打 initramfs，日志写入 work/logs/）
TIMEOUT=800 bash scripts/run-exploit.sh exploit/build/<bin> <logname> 800

# 需要 GDB 观测时加 QEMU_DEBUG=1（gdbstub 在 tcp::1247）
QEMU_DEBUG=1 TIMEOUT=800 bash scripts/run-exploit.sh ...
```

### 改内核后必须重跑

```bash
python3 scripts/verify-offsets.py          # 110 项偏移回归
python3 scripts/measure-carriers.py --write # 重算栈帧几何，刷新 carriers.h
python3 scripts/gen-target.py               # 刷新符号偏移
```

这三个数字都是**编译器的产物**，重编一次就可能变；脚本是唯一真相来源。

---

## 目录

```
scripts/        启动、测量、回归、状态
exploit/        include/（偏移与符号）+ src/（原语实现）+ tools/（探针）
notes/          文档：CURRENT-STATE / EVIDENCE / OPEN-PROBLEMS / PORTING + 历史轮次
work/           日志、内核补丁说明、baseline 证据、GDB 观测产物
build/          内核构建产物（勿删，5816 个 .o 支撑增量编译）
refs/           参考实现（上游 clone，由 REFS.md 记录 URL+commit）
toolchain/      aarch64 交叉工具链（含 gdb/addr2line/objdump）
```

`build/`、`toolchain/`、`refs/`、源码包均已 gitignore，可按需重建。

---

## 报错与排障

- 启动脚本用 `scripts/boot-offline.sh`，**不要用 `scripts/run-qemu.sh`**（旧入口，缺
  `hhee_enable=false` 与 `cortex-a76`，会在 `has_ssbd_mitigation()` 撞无保护 `hvc`）。
- 内核无 `CONFIG_VIRTIO` / `CONFIG_DEVTMPFS` ⇒ 只能 initramfs，`/dev` 为 cpio 静态节点。
- 单次 QEMU 回收实验约 8~12 分钟（TCG），每个实验应设计成"一次给出布尔结论"。
