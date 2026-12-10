# 未解问题

> 事实与证据见 [EVIDENCE.md](EVIDENCE.md)。本文只写"还不知道什么"和"下一步怎么验"。
> 需要更详细的交接版（含文件地图、环境备注、复跑命令）见
> [HANDOFF-CURRENT-BLOCKER.md](HANDOFF-CURRENT-BLOCKER.md)。

---

## 1. ★ 阻塞项：泄漏到的 `mm_struct` 无法被释放

### 现象

给回收链每一步加 SLUB 计数器采样后，五个阶段**逐字节不变**
（`work/logs/r50-diag-r4.log`）：

```
before free:            total_objects=756 slabs=21 partial=14 objects_partial=392 cpu_slabs=3
after seed/pre free:    total_objects=756 slabs=21 partial=14 objects_partial=392 cpu_slabs=3
DIAG after leak close:  total_objects=756 slabs=21 partial=14 objects_partial=392 cpu_slabs=3
DIAG after drain:       total_objects=756 slabs=21 partial=14 objects_partial=392 cpu_slabs=3
after spray:            total_objects=756 slabs=21 partial=14 objects_partial=392 cpu_slabs=3
```

采样本身可信（`slab_sysfs()` 每次新开 fd，无偏移复用；数值随运行在 21/22 间变化）。

### 根因（GDB 实测）

通过 QEMU gdbstub 读泄漏到的 `mm_struct`（`mm_users` @0x48、`mm_count` @0x4c）：

| 时点 | `mm_users` | `mm_count` |
|---|---|---|
| kill + close memfd 之后 | 0 | **8** |
| `drop_active_mm()` 24 轮之后 | 0 | **1** |

`mm_users=0` 而 `mm_count>0` ⇒ `__mmdrop()` 不执行 ⇒ 对象留在 slab 里。
那 8 个是 **`active_mm` 惰性 TLB 借用**（一个 vCPU 一份）：CPU 在跑内核线程
而当时 `current->mm` 是该 mm 时，切走前 `mmgrab()` 一次。这些引用不在任务引用里，
杀进程/关 memfd 都不会释放。

### 已试

`drop_active_mm()`：给每个 CPU 投一个短命线程（绑核 + `sched_yield`/`usleep`），
迫使 CPU 切到用户任务，从而在 `finish_task_switch()` 里 `mmdrop(rq->prev_mm)`。
**有效：8 → 1**（`work/diag/gdbout2.txt`）。

### 未解

最后 1 个引用为什么不消失。候选解释：

1. 它是 `mmput_async()` 的 workqueue 回调尚未执行（已加 `usleep(300ms)` 让 kworker 跑，仍为 1）；
2. 它来自尚未识别的持有者（某个 `mmgrab` 路径）；
3. 读数与真正释放之间存在竞争。

### 下一步（按顺序）

1. 把 `drop_active_mm` 之后再加一次 GDB 读数，确认 300ms 等待是否真的没让计数变化；
2. 在 `__mmdrop` 上设断点，看它是否被调用、调用时 `mm_count` 的值；
3. 若确认是异步路径，改为等待可观测的完成信号（例如 `mm_count==0` 只能由内核侧确认，
   考虑改用"让持有者进程 `exec` 后单 CPU 退出"这种可控退出方式）。

---

## 2. `HW_FUTEX_PI` 布局下的 fake page 字段表（未推导）

需要构造三个假对象：fake `rt_mutex`、fake waiter、fake task，使得
`rt_mutex_adjust_prio_chain` 走到 `rt_mutex_dequeue_pi()` 的 `rb_erase_cached`
且不触发 `BUG_ON(w->lock != lock)`。

已知约束：

- `lock->waiters.leftmost` 必须非 NULL，且其 waiter 的 `->lock == lock`；
- 该 waiter 不必是被 walk 的 `A`，可以放在自己的页里 ⇒ 不需要栈地址；
- `waiter_less()` 依次比 `qos → vip_prio → prio`；`can_all_pi()` 要求 `!major_only`；
- 写是**指针写**：`VALUE` 必须是合法可写内核指针（副作用 `*(VALUE)=pc`）。

参考实现（`refs/ghostlock-hlk-al00/exploit/ghost1.c`）的布局是为**无**
`CONFIG_HW_FUTEX_PI` 的内核写的，不能照抄。详见 [PORTING.md](PORTING.md)。

---

## 3. 指针写的落点（两个候选，均未验证）

写原语只能写**指针**，因此候选必须是"指针型字段"：

| 候选 | 思路 | 未验证的点 |
|---|---|---|
| `ashmem_misc.fops = 自己的 fake fops 表` | 打开 `/dev/ashmem` 后 f_op 被劫持，read/write/ioctl 重定向到真实内核函数 ⇒ 任意内核读写 | 4.14 的 CFI（`CONFIG_CFI_CLANG`）如何取得 `.cfi_jt` 跳板地址；`CONFIG_ASHMEM=y` 与 `/dev/ashmem` 已确认存在 |
| `cred` / `real_cred = init_cred` | 一步到 uid 0 | 需要 `current->task_struct` 地址；`/proc/kallsyms` 只给全局符号，拿不到运行中进程的 task |

另一个未验证的方向是"写一段字符串"是否真的不可能 —— 按 EVIDENCE §四 的语义推导
是不行（副作用会解引用非指针值），但尚无反对照实验。

---

## 4. 需要外部输入的四个问题

1. 如何可靠把 `mm_count` 打到 0（是否要显式等待 `mmput_async` 的 workqueue /
   是否需要 `membarrier` / 是否有更干净的退出方式）；
2. 是否存在于"地址已知 ∩ 内容可控"的第三类对象，可绕过 slab 回收；
3. `HW_FUTEX_PI` 布局下 fake page 的完整字段取值；
4. 指针写落在 `ashmem_misc.fops` 的可行性与 CFI 跳板取址方法。
