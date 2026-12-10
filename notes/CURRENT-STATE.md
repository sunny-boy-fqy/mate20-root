# 当前状态与下一步（第 31 轮结束时）

> 本文档取代此前所有版本。细节见
> [ROUND31-CORRECTION-STACK-OFFSET-NOT-PREDICTABLE.md](ROUND31-CORRECTION-STACK-OFFSET-NOT-PREDICTABLE.md)、
> [ROUND31-PAN-BLOCKS-USER-MUTEX.md](ROUND31-PAN-BLOCKS-USER-MUTEX.md)、
> [ROUND30-PANIC-OFF-MULTI-LEAK.md](ROUND30-PANIC-OFF-MULTI-LEAK.md)。

---

## 一句话

**可控的任意 64 位内核解引用已经确认无疑**，但把 fake `rt_mutex` 放在哪里
仍未解决：内核栈地址拿不到（只能靠 OOPS，而 OOPS 杀死泄露者），
用户空间被 PAN 挡住，静态数据里没有可用的两级链。

---

## 已经稳的东西（可复现）

| 能力 | 证据 |
|---|---|
| 原厂内核在 QEMU 跑到用户态 | `work/baseline/qemu-boot-ok.log` |
| 110 项结构偏移对得上 | `scripts/verify-offsets.py` → 110/110 |
| 线性映射基址（KASLR 下） | `/dev/kmsg` 的 `memory  :` 行；`selfmutex` 自读实测与日志吻合 |
| mm 泄漏（KASLR 下） | KernelSnitch，多轮 4/4、7/7、8/8、12/12 |
| `-EDEADLK` + 悬空 `pi_blocked_on` | 多轮复现，`requeue=-1 errno=35` |
| 1288 字节栈覆盖悬空 waiter | `exploit/tools/erec_carrier.c`、`selfmutex.c` |
| **`waiter->lock` 是任意可控 64 位解引用起点** | 填入 `0xdead0000dead0000` → 崩在该值；填入用户地址 → 崩在该用户地址 |
| `panic_on_oops` 运行时关闭 | `[oo] panic_on_oops now = 0` |
| OOPS 后内核继续运行 | OOPS 后仍有后续日志、PID 1 存活 |
| OOPS 打印 `task.stack` | `task: ... task.stack: ...` |
| 读小值指针字段 | `init_task.mm` → `NULL deref at 0x38` |
| **自洽 fake `rt_mutex` 布局正确** | 传入 S → 精确崩在 `S + 0x3870`（两次不同 S 都吻合） |

## 关键几何（全部实测）

```
rt_mutex_waiter 在 stack+0x3bf0；载体缓冲区 = stack+0x3870，长度 1288
rt_mutex_waiter: tree_entry 0x00 | pi_tree_entry 0x18 | task 0x30
                 lock 0x38 | major_prio 0x40 | prio 0x50 | size 96

自洽布局（全部落在 1288 字节缓冲内）:
  A  = S + 0x3870            waiter->lock
  *(A+0x10)  = T2 = S+0x3a00      缓冲偏移 0x010
  *(T2+0x38) = A                  缓冲偏移 0x1c8
  *(A)       = spinlock 值        缓冲偏移 0x000（回文半字才触发写）

结构偏移: mm_struct.owner 0x318, start_stack 0x120
          task_struct.stack 0x20, mm 0x640, tasks 0x5f0
          sizeof(struct page) 0x40, sizeof(mm_struct) 0x360
```

## 已经排除的路（**不要重复尝试**）

| 思路 | 结论 | 依据 |
|---|---|---|
| 用户空间 fake `rt_mutex` | ❌ PAN 拦截 | 填入用户地址 → `permission fault`（ISS=0xf），PTE 有效但 AP 不许 EL1 |
| 绕过 PAN | ❌ 无接口 | `SW_TTBR0_PAN` 未开（硬件 PSTATE.PAN）；`UAO` 未开，`set_fs` 只切 UAO |
| 静态 `.data` 构造两级链 | ❌ 0 处 | `work/scan_deref.py` 离线扫描 |
| 栈偏移跨 boot 预测 | ❌ 不可行 | 同一二进制 6 次 boot 偏移散布 1.3 MiB（≈84 个 16 KiB 步长） |
| 从 `task_struct` 推算栈 | ❌ 不固定 | 78 个样本出现 67 种差值 |
| 无 OOPS 拿栈地址 | ❌ | 9 线程运行后日志无 `task.stack` 行 |
| `/proc/<tid>/{stack,syscall}`、`kstkesp` | ❌ EPERM / 0 | — |

**注意**：第 31 轮我一度写"栈偏移可跨 boot 预测"，那是把 OOPS 横幅里
**兄弟线程**的栈当成了我们自己的。已纠正，见
`ROUND31-CORRECTION-STACK-OFFSET-NOT-PREDICTABLE.md`。

## 设备节点（initramfs 已备）

```
/dev/kmsg             c 1 11    读内核日志（含 OOPS 的 task.stack）
/dev/hwlog_exception  c 10 118  1288 字节栈载体
```

## 下一步（三条，按可行性排序）

1. **让目标线程自己泄露自己的栈，且在同一次内核路径里用完。**
   关键观察：OOPS 打印 `task.stack` 之后，进程并没有立刻死——同一份日志里
   `Unable to handle`（行 999）之后还有 `WARNING`（行 1138）、
   `exited with preempt_count 3`（行 1269）。
   如果能在这个窗口里再发一次载体 ioctl + `sched_setattr`，
   就能用刚泄露的地址完成攻击。

2. **找一个不杀死任务的日志泄露源。** `WARN` 会打印 `task.stack`
   且 `panic_on_warn=0`，但本轮观察到的 WARN 都是 OOPS 的后果而非独立源，
   需要找一个能主动触发的 WARN 点。

3. 放弃栈方案，找别的载体（例如把 fake mutex 放进某个内核对象，
   并用 KernelSnitch 之类的侧信道确定其地址）。
