# 当前状态与下一步（第 30 轮结束时）

> 本文档取代此前所有 "CURRENT-STATE" 版本。权威细节见
> [ROUND30-PANIC-OFF-MULTI-LEAK.md](ROUND30-PANIC-OFF-MULTI-LEAK.md)
> 与 [ROUND29-RECLAIM-BREAKTHROUGH.md](ROUND29-RECLAIM-BREAKTHROUGH.md)。

---

## 一句话

**写原语的最硬约束"栈地址不可知"已被打破**：`panic_on_oops` 可在运行时
关掉，OOPS 日志会打印 `task.stack`。剩下的问题是"拿到栈地址的任务会死"。

---

## 已经稳的东西（可复现）

| 能力 | 证据 |
|---|---|
| 原厂内核在 QEMU 跑到用户态 | `work/baseline/qemu-boot-ok.log` |
| 110 项结构偏移对得上 | `scripts/verify-offsets.py` → 110/110 |
| 线性映射基址（KASLR 下） | `/dev/kmsg` 读 `memory  :` 行 |
| mm 泄漏（KASLR 下） | KernelSnitch，多轮 4/4、7/7、8/8、12/12 |
| `-EDEADLK` + 悬空 `pi_blocked_on` | 多轮复现，`requeue=-1 errno=35` |
| 栈上 1288 字节覆盖悬空 waiter | `exploit/tools/erec_carrier.c` |
| 内核解引用我们填的 `waiter->lock` | 崩溃地址精确等于填入值 |
| **`panic_on_oops` 运行时关闭** | `[oo] panic_on_oops now = 0` |
| **OOPS 后内核继续运行** | OOPS 后仍有 9 条日志、PID 1 存活 |
| **OOPS 打印 `task.stack`** | `task: ffffffc4f79f0000 task.stack: ffffffc4f76f0000` |
| 读小值指针字段 | `init_task.mm` → `NULL deref at 0x38` |

## 关键几何（全部实测）

```
rt_mutex_waiter 在 stack+0x3bf0，系统调用入口 sp 在 stack+0x3ec0
rt_mutex_waiter: tree_entry 0x00 | pi_tree_entry 0x18 | task 0x30
                 lock 0x38 | major_prio 0x40 | ... size 96

erecovery 载体:
  SyS_ioctl 0x40 + do_vfs_ioctl 0x90 + erecovery_ioctl 0x10 = 0xe0
  erecovery_write_event_user 帧 0x540, 缓冲区 sp+0x30, 长度 1288
  缓冲区起点深度 0x5f0 -> waiter 在缓冲偏移 0x380

结构偏移: mm_struct.owner 0x318, mm_struct.start_stack 0x120
          task_struct.stack 0x20, task_struct.mm 0x640, tasks 0x5f0
          sizeof(struct page) 0x40, sizeof(mm_struct) 0x360
```

## 设备节点（initramfs 已备）

```
/dev/kmsg             c 1 11    读内核日志（含 OOPS 的 task.stack）
/dev/hwlog_exception  c 10 118  1288 字节栈载体
```

## 已经排除的路（不要重复尝试）

| 思路 | 结论 |
|---|---|
| 静态 `.data`/`.bss` 构造两级解引用链 | 离线扫描 **0 处**（`work/scan_deref.py`） |
| 从 `task_struct` 地址推算栈地址 | 偏移不固定（0x1f2c0 vs 0x300000） |
| 读大指针字段 | 只回显小值（0/1）；大指针走成 `Oops - BUG` |
| 无 OOPS 拿栈地址 | 9 线程运行后日志无 `task.stack` 行 |
| `/proc/<tid>/stack`、`syscall`、`kstkesp` | 全部 EPERM / 0 |

## 下一步（唯一待验证项）

**验证 OOPS 之后创建的线程，其栈地址是否按固定步长排列。**

若固定 → 一个诱饵线程触发 OOPS 泄露栈地址，就能预测目标线程 T 的栈，
进而构造自洽 fake `rt_mutex`，把两级解引用变成确定性的受限写。

`CONFIG_VMAP_STACK` 未开，栈是线性映射下 `thread_stack` 缓存的
16 KiB（order-2）slab 对象，步长固定是有希望的。

实现要点：把"创建线程"和"触发 OOPS"接进同一个程序
（`exploit/tools/oops_multi.c` 已有前半部分），
从 `/dev/kmsg` 读出每个故障任务的 `task.stack` 再比较。
