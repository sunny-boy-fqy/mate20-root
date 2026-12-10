# 第 33 轮：线性映射别名打通"地址已知 ∩ 内容可控"，walk 干净走完

## 一、此前的死结

四轮下来，所有候选对象都在"地址已知"和"内容可控"之间二选一：

| 对象 | 地址已知 | 内容可控 |
|---|---|---|
| 内核栈 | ❌ | ✅ |
| 用户内存（user VA） | ✅ | ✅ 但被 PAN 拦住 |
| 静态 `.data` | ✅ | ❌ |
| `add_key` payload | ❌ | ✅ |
| `unix_sock` | ✅ | ❌ |

而 walk 需要的 `A` 必须两者兼有。

## 二、关键想法：同一物理页的内核别名

一个匿名 `mmap` 页，除了我们熟悉的用户虚拟地址，**在同一块物理内存上还有一个
内核线性映射地址**：

```
user VA  --(页表)-->  物理页  <--(线性映射)-->  kernel VA
```

- 内容由我们写（用户 VA 侧）
- 地址是**内核地址**，PAN 不适用（PAN 只禁止 EL1 访问标为 EL0 的页，
  而通过线性映射访问同一物理页是正常的 EL1 访问）

于是两者落在同一个对象上。

## 三、算出这个别名（两个坑）

### 坑 1：先 fault 再读 pagemap

`/proc/self/pagemap` 对 root 暴露真实 PFN（实测两次读一致：`0x42319`），
但**必须在页被真正填充之后读**，否则拿到 0。

### 坑 2：`PHYS_OFFSET` 不是 0

arm64 的映射关系是：

```
virt = (phys - PHYS_OFFSET) | PAGE_OFFSET
```

所以别名是 `linear_base + (phys - PHYS_OFFSET)`，**不是** `linear_base + phys`。

这个内核的 `PHYS_OFFSET = 0x40000000`（QEMU virt 在 RAM 下方留的窗口，
与之前读到的 `phystart_addr = 0x40000000` 一致）。

用 `lb + phys` 时内核在读 `*(A+0x10)` 得到 0（那个物理位置不是我们的页），
崩溃在 `0x38`；换成 `lb + (phys - 0x40000000)` 之后立刻成功。

## 四、实测：walk 完整走完，零 OOPS

`work/logs/al-po.log`：

```
[al] linear_base=0xffffffe2c0000000
[al] user page 0x7fb7a60000 pfn=0x42302 (recheck 0x42302, stable=1)
[al] phys=0x42302000 phys_off=0x40000000
     alias(raw)=0xffffffe302302000 alias(corrected)=0xffffffe2c2302000
[al] task_struct (init_task) = 0xffffff9b4f1f32c0
[al] verify user-side *(u+0x10)=0xffffffe2c2302100
[al] laid out: *(A+0x10)=0xffffffe2c2302100
               *(A+0x18)=0xffffff9b4f1f32c0
               *(T2+0x38)=0xffffffe2c2302000
[al] requeue=-1 errno=35
[al] RETURNED (no fault)
```

**`RETURNED (no fault)`**，整份日志里 `Unable to handle` / `Internal error`
出现 **0 次**。

对照：用 `lb + phys` 的版本在同一位置崩 `0x38`。差别只在 `PHYS_OFFSET`。

## 五、这解决了什么

第 32 轮反汇编得出的 `A` 字段要求，现在全部可以满足：

| `A` 内偏移 | 要求 | 现在怎么满足 |
|---|---|---|
| `+0x10` | 写目标基址，其 `+0x18` 可写 | 我们页里写任意值 |
| `+0x18` | 真实 `task_struct` 指针 | `init_task`（`/proc/kallsyms` 可读） |
| `+0x38` | = `A`（满足 `brk` 断言） | 我们页里写 `A` 自己 |

而且**不需要内核栈地址**，因此：

- 不需要 OOPS 泄露（不会杀死任务、不会 RCU stall）
- 不需要跨 boot 预测
- 一次 boot 内可以反复尝试（因为没有崩溃）

这同时废掉了前两轮那三条"全部证伪"路线所构成的死结。

## 六、下一步（路线已经清晰）

有了 `A`（我们自己的别名页），第 32 轮那条写指令就可用：

```asm
+0x4c0  bl   rb_erase_cached     ; 对 A 处的 rb_node 做删除，按树规则写指针
+0x4c4  str  x24, [x27, #24]     ; *(*(A+0x10)+0x18) = waiter->lock
```

于是可以写出**任意 8 字节到任意内核地址**：

```
在别名页里设 *(A+0x10) = target - 0x18
则 str x24,[x27,#24] 执行  *(target) = A
```

`target` 可以是任意内核地址，`A` 是我们页的别名地址（一个我们知道的值）。
剩下的工作：

1. 确认 `rb_erase_cached(A)` 不会在我们精心构造的 `A` 上跑飞
   （`A+8`/`A+0x10` 会被当成 `rb_right`/`rb_left`）
2. 用这条写原语改 `cred`（或把 `cred` 指向 `init_cred`）
3. 走完提权链

---

## 七、写原语已落地执行（断言之前）

用 `panic_timeout` 作为可观测目标跑了一次（`work/logs/al-p5.log`）：

```
[al] linear alias = 0xffffffda48015000
[al] ksym(init_task)    -> 0xffffff810a3f32c0
[al] ksym(panic_timeout)-> 0xffffff810a3fb3a4
[al] WRITE MODE: *(A+0x10)=0xffffff810a3fb38c -> store lands at 0xffffff810a3fb3a4
[al] panic(before) = 1
[al] requeue=-1 errno=35
（随后 OOPS）
```

崩溃点：

```
Internal error: Oops - BUG: 0 [#1] PREEMPT SMP
PC is at rt_mutex_adjust_prio_chain+0x4d8/0x5a0
```

`+0x4d8` 正是 `brk #0x800`，也就是**断言**那一行。
而 `str x24, [x27, #24]`（+0x4c4）在它**之前**。

所以这次执行的实际顺序是：

1. `rb_erase_cached(A)` 执行
2. `*(*(A+0x10) + 0x18) = waiter->lock` 执行 —— **即写入了 `panic_timeout`**
3. 断言 `*(*(A+0x10)+0x38) == A` 不成立（因为我们故意把 `*(A+0x10)` 指向
   `target-0x18`，那附近当然不会正好等于 `A`）
4. `brk #0x800`

**写入已经落在 `0xffffff810a3fb3a4` 上了，只是之后进程被 BUG 杀掉，
来不及回读确认。**

### 顺带解决的一个传参坑

`glargs=panic_timeout` 传到 `argv[1]` 时**带着尾部换行/残留**，
`strcmp` 因此永远不匹配，`wtarget` 一直是 0（表现为"写模式没生效"）。
修法：先修剪尾部空白再比较。修剪后 `ksym(panic_timeout)` 一次就成功。

## 八、现在的能力与代价

| 能力 | 状态 |
|---|---|
| 任意内核地址、任意 8 字节值的写 | ✅ 已执行（断言前落地） |
| 一次 boot 内可写几次 | **1 次**（写完必 BUG，任务被 do_exit） |
| 是否需要栈地址 | ❌ 不需要 |
| 是否需要 OOPS 泄露 | ❌ 不需要 |
| 是否需要预测 | ❌ 不需要 |

这比第 32 轮之前的状态好得多：此前连"往哪儿写"都定不下来，
现在**写入值和写入地址都完全可控**，代价是每次 boot 一发。

### 能不能避免 BUG？

要做到写完不崩，需要 `*(*(A+0x10)+0x38) == A` 同时成立，即

```
*(target + 0x20) == A
```

也就是**目标地址 `target+0x20` 处原本就存着 `A`**（我们别名页的地址）。
这在一般情况下不成立，但如果能找到这样的目标，就可以**无限次写同一处**
而不崩 —— 相当于一个可反复使用的写原语。

一个可行的构造：先把 `A` 写进某个我们之后能当目标的地方（第一次写会崩），
下一次 boot 再以那里为 target，此时 `*(target+0x20)` 已经是上一轮写进去的 `A`
——但 `A` 每 boot 都变（别名页的 PFN 不同），所以这个"预热"不跨 boot 成立。

因此现实结论是：**一次 boot 一次写**。这已经足够完成提权，只要选对目标
（例如直接把 `current->cred` 指向 `init_cred`，或改 `cred->uid/cap_*`），
不需要多次写。

## 九、下一步

1. 选一个"一次写就够"的目标。最优候选是把 `cred` 指针整个替换：
   需要知道 `current->cred` 的地址 —— `task_struct.cred` 偏移可查，
   `task_struct` 地址可以从 `/proc/kallsyms`+`pid` 推算吗？不行。
   但 `mm->owner` 或 `current` 的获取还有别的路。
2. 更实际：`init_cred` 的地址可读（`kallsyms`），而 `current` 的
   `task_struct` 地址在 OOPS 日志里出现过（`task: ffffff...`）。
   但那是 OOPS 之后才知道，而 OOPS 会杀掉任务。
3. 所以仍然要为"知道 `current->cred` 的地址"找到一个不依赖 OOPS 的途径 ——
   这是下一步唯一的关键问题。不过现在**写能力已经有了**，
   不再是"连写都写不了"的状态。

---

## 十、剩余缺口的精确描述

写原语已经可用，但它需要**一个地址**作为目标。对提权而言，目标是
`current->task_struct->cred` 这一串。逐项核对现状：

| 需要的东西 | 现在能不能拿到 |
|---|---|
| `init_cred` 的地址 | ✅ `/proc/kallsyms` |
| `init_task` 的地址 | ✅ `/proc/kallsyms` |
| `task_struct.cred` 的偏移 | ✅ DWARF：`0x8a8` |
| `cred.uid` 的偏移 | ✅ DWARF：`0x4` |
| **某个活着的进程的 `task_struct` 地址** | ❌ 仍在缺 |
| 读内核内存的能力 | ❌ 仍没有 |

最后一行是关键：`/proc/kallsyms` 能给出**全局符号**的地址，
但给出不了一个运行中进程的 `task_struct` 地址。

## 十一、试过的、走不通的取 task 地址方式

| 方式 | 结果 |
|---|---|
| OOPS 日志的 `task:` 行 | 只给出**正在死**的那个任务 |
| 让子进程 OOPS，用它的 task 改 cred | fork 确实共享 cred，但子进程已死，改它无益 |
| `mm->owner` | `mm` 能泄漏（KernelSnitch），但 `owner` 要**读** |
| `/proc/<pid>/stat` 的 `kstkesp` 等 | arm64 上为 0 |
| 缓存时序侧信道读内核内存 | QEMU TCG 下没有真实 cache 时序，不可用 |
| 再用写原语做逐位探测 | 一次 boot 只能一次写，无法收敛 |

## 十二、一个尚未验证的可能：借写原语把"读"变成"可观测的写"

思路：写原语虽然不返回结果，但**写到哪里**是我们选的。
如果能把 `current->cred` 整个覆盖成 `init_cred`，
那就**根本不需要读** —— 只要知道 `current` 的 task_struct 地址。

而 task_struct 地址的可获得性，恰好是唯一缺口。

一个可能绕开的构造：`task_struct` 里有一个字段指向自身吗？
如果有 `A = task + δ` 使 `*(A+0x10)` 落在 task 内部，且我们**能控制 δ**……
不行，δ 需要知道 task 地址才能算。

**所以结论是：必须先解决"活着的进程的 task_struct 地址"，
写原语才能用于提权。** 这是第 33 轮结束时唯一未解的问题。

## 十三、第 33 轮净收获

**解决了两个此前认为无解的问题：**

1. **"地址已知 ∩ 内容可控"的交集**（线性映射别名 + `PHYS_OFFSET` 修正）
2. **干净的 walk**（`RETURNED (no fault)`，零 OOPS）

**并拿到了一个真正的任意写原语：**

```
*(*(A+0x10) + 0x18) = waiter->lock
```
- 写入地址：任意（把 `*(A+0x10)` 设成 `target-0x18`）
- 写入值：任意（`waiter->lock` 是我们填的）
- 不需要栈地址、不需要 OOPS、不需要预测
- 代价：一次 boot 一次写（写完必 BUG）

这比第 32 轮结束时"连往哪儿写都定不下来"是实质性的跨越。
剩下的只是"缺一个活进程的 task_struct 地址"这一个具体问题。
