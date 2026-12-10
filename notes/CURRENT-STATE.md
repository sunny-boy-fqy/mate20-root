# 当前状态（唯一权威）

> 本文件取代此前所有状态叙述。事实与证据见 **[EVIDENCE.md](EVIDENCE.md)**，
> 未解问题见 **[OPEN-PROBLEMS.md](OPEN-PROBLEMS.md)**，
> 参考实现的移植差异见 **[PORTING.md](PORTING.md)**。

---

## 一、这是什么

对 **CVE-2026-43499（GhostLock）** 的移植与复现：一个 Linux 内核提权漏洞，
成因是 `rt_mutex_start_proxy_lock()` 失败路径里的 `remove_waiter()` 清错了
`pi_blocked_on` 的归属。

**适用范围（明确边界）**

| 项 | 值 |
|---|---|
| 设备 | HUAWEI HMA-AL00（Mate 20），Kirin 980，HarmonyOS 4.0.0，Linux 4.14.116 |
| 设备归属 | 自有设备 |
| 执行环境 | **仅本机 QEMU 虚拟机**（TCG，`-machine virt -cpu cortex-a76 -smp 8 -m 2048`） |
| 不涉及 | 真机刷写、分区修改、固件/二进制分发、bootloader 解锁 |
| 内核来源 | 华为已公开的 GPL 源码包，本机重新编译 |
| 用途 | 分析漏洞成因、给出检测与加固建议；研究自己的设备 |
| 产出重心 | 防御性结论（[SECURITY-IMPACT.md](SECURITY-IMPACT.md)）；沙箱复现只用于验证这些结论 |
| 明确不做 | 不针对第三方系统；不发布面向任意设备的成品工具；不涉及持久化/恶意载荷 |

---

## 二、进度总览

| 环节 | 状态 | 证据 |
|---|---|---|
| 原厂内核在 QEMU 跑到用户态 | ✅ | `work/baseline/qemu-boot-ok.log` |
| 110 项结构体偏移回归 | ✅ | `scripts/verify-offsets.py` |
| 漏洞位置（`rtmutex.c:1847`） | ✅ | EVIDENCE §二 |
| `-EDEADLK` 回滚 + 悬空指针 | ✅ 3/3 | `proof-edeadlk.log` |
| 1288 字节内核栈覆盖 | ✅ | `proof-stamp-landed.log` |
| KASLR slide（uid 2000） | ✅ | `/proc/kallsyms` 可读 |
| KernelSnitch 泄漏 `mm_struct` | ✅ 21/21、19/19、17/17 | EVIDENCE §3.4 |
| 提权出口（`core_pattern`） | ✅ uid2000→uid0 实测 | `cp-probe-r2.log` |
| 写原语语义（指针写 + 唯一 `BUG_ON`） | ✅ DWARF 定案 | EVIDENCE §四 |
| **回收泄漏 mm 所在的 order-3 slab** | ❌ **当前唯一卡点** | OPEN-PROBLEMS §1 |
| fake page（`HW_FUTEX_PI` 布局） | ⬜ 未开始 | OPEN-PROBLEMS §2 |
| 指针写 → 全局指针 → 任意读写 | ⬜ 未开始 | OPEN-PROBLEMS §3 |
| 端到端 uid 2000 → uid 0 | ❌ 未完成 | — |

---

## 三、技术路线

```
① KernelSnitch            → 得到 mm_struct 的内核地址（uid 2000，无需特权）
② 回收 mm 所在 order-3 slab → 用可控内容重占这 32 KiB
                            ⇒ "地址已知 ∩ 内容可控"的内核对象
③ rb_erase 指针写          → *(TARGET) = VALUE（VALUE 须为合法可写内核指针）
④ 打一个全局指针           → 见 OPEN-PROBLEMS §3 的两个候选
⑤ 取得 uid 0
```

第 ② 步是整个项目唯一未打通的部分。它之所以必要：`rt_mutex` 的
`waiters.leftmost` 必须指向一个内容受我们控制的 waiter，
这个页必须**同时**满足"地址已知"与"内容可控"，而 uid 2000 下没有其它对象两者兼备
（见 EVIDENCE §六 的排除表）。

---

## 四、当前卡点（一句话）

**泄漏到的 `mm_struct` 没有被释放**：GDB 实测 `mm_users=0` 但 `mm_count=8`
（一个 vCPU 一份 `active_mm` 惰性 TLB 借用）。已把 8 压到 1，但最后 1 个引用未消失，
因此对象始终留在 slab 里，后续 `discard_slab()` 无从谈起。

详见 [OPEN-PROBLEMS.md](OPEN-PROBLEMS.md)。

---

## 五、复现命令

```bash
cd /home/fangqiyu/projects/mate20-root

# 偏移回归（必须 110/110）
python3 scripts/verify-offsets.py

# 启动到用户态（约 60~90s）
TIMEOUT=250 bash scripts/boot-offline.sh

# 带 payload 运行（自动重打 initramfs，日志落在 work/logs/）
TIMEOUT=800 bash scripts/run-exploit.sh exploit/build/<bin> <logname> 800

# 回收实验（需要内核虚拟地址区间参数）
TIMEOUT=800 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe r-name 800 \
    0xffffffc000000000,0xfffffffe00000000

# 需要 GDB 观测时加 QEMU_DEBUG=1（gdbstub 在 tcp::1247）
QEMU_DEBUG=1 TIMEOUT=800 bash scripts/run-exploit.sh ...
```

**改内核后必须重跑三件套**（这些数字是编译器产物）：
`verify-offsets.py` → `measure-carriers.py --write` → `gen-target.py`。

---

## 六、阅读顺序

1. **[EVIDENCE.md](EVIDENCE.md)** —— 所有实测结论与证据路径
2. **[OPEN-PROBLEMS.md](OPEN-PROBLEMS.md)** —— 未解问题与待验证假设
3. **[SECURITY-IMPACT.md](SECURITY-IMPACT.md)** —— 影响、检测特征、加固建议（防御性产出）
4. **[PORTING.md](PORTING.md)** —— 参考实现哪些能抄、哪些不能
5. **[CVE-2025-38352-TRANSPLANT.md](CVE-2025-38352-TRANSPLANT.md)** —— 早期移植笔记
6. `notes/ROUND*.md` —— 历史过程记录（结论已被 EVIDENCE 取代，仅备查）
