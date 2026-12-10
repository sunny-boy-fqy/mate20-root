# 第 23 轮：地址 × 内容 的交集已穷举完毕

> ⚠️ **⚠️ 本文的"交集为空"结论已被第 41–48 轮部分推翻，请务必先看下面这段。**
>
> 第 23 轮时，内核栈的**地址**确实拿不到，所以"自己的内核栈"一行是 ❌。
> **第 41 轮**发现：`print-fatal-signals=1` 时，一个未处理的用户态 SIGSEGV
> 会让内核打印 `task:` / `task.stack:` 真实地址，**uid 2000 有效**。
> **第 44–45 轮**实测：`A = stack + 0x3870` 完全可行，walk 走到断言，
> 载体数据被内核读到（`x28==A`、`x24==我们填的值`）。
>
> 也就是说：**"自己的内核栈"这一行已从"地址 ❌"变成"地址 ✅、内容 ✅"**，
> 交集**不再是空集**。第 23 轮对栈、`add_key`、`unix_sock`、静态数据四类的
> 穷举方法本身仍然有效，但**栈这一项的地址已知性结论已失效**。
>
> 当前真正的卡点不是"交集为空"，而是**分配顺序**：泄漏发生在会死的牺牲进程里，
> 攻击发生在另一个进程里，`thread_stack` 的分配顺序在 `fork`/`exec` 后不可控，
> 导致"泄漏到的地址"与"实际使用的栈"错配（第 46 轮，7/7 未命中）。
> **权威状态见 [CURRENT-STATE.md](CURRENT-STATE.md)。**

## 需要什么

一条干净走完的 walk 需要：

```
*(A + 0x10) = T        且        *(T + 0x38) = A
```

这要求 **A 处 0x40 字节的内容由我们控制**，同时**我们知道 A 的绝对地址**。
两个条件必须落在同一个对象上。

## 四类候选，逐个实测

| 对象 | 地址已知 | 内容可控 | 依据 |
|---|---|---|---|
| 自己的内核栈（`g_buf` 落在 `stack+0x3870`） | ❌ | ✅ | `/proc/<tid>/stack` 被拒；`stat` 的 `kstkesp` 为 0；`/proc/<tid>/syscall` 被拒 |
| `add_key` payload（`user_key_payload`） | ❌ | ✅ | `/proc/keys` 只打印序列号，无指针 |
| `unix_sock`（`/proc/net/unix` 的 `%pK`） | ✅ | ❌ | 字段全为标量/内核指针，无连续可写区 |
| 静态数据（`.data` / `.bss`） | ✅ | ❌ | 见下 |

### 静态数据的穷举

直接读 vmlinux 的 `.data`（`0xffffff800a3d3000`，`0x408610` 字节），
不需要运行内核：

```
扫描 A 使 *(A+0x10) == A                     -> 0 处
扫描 A 使 *(A+0x10)=T 且 *(T+0x38)==A        -> 0 处
```

静态区里不存在可以天然满足这条两级链的结构（`rt_mutex` 只在被使用时才成形）。

## uid 2000 下被拒绝的泄露面（本轮实测）

```
/proc/<tid>/stack        Permission denied
/proc/<tid>/syscall      Permission denied
/proc/<tid>/personality  Permission denied
/proc/slabinfo           Permission denied
/proc/vmallocinfo        Permission denied
/proc/kpageflags         Permission denied
/sys/kernel/debug/...    No such file or directory
/proc/self/stat kstkesp  0
```

可读的只有：`/proc/kallsyms`（**真实地址，带 slide**）、`/proc/net/unix`、
`/proc/<tid>/wchan`、`status`、`sched`。这些都不含栈或堆对象地址。

## 读预言的边界（重要）

上一轮确认的读预言是：给地址 A，内核做 `*(A+0x10)` → 再把结果当指针取 `+0x38`。
它泄露的是**某个固定偏移处的值**，而不是"任意地址的 8 字节"，
也不能告诉我们自己对象的地址。

所以它无法用来把"内容可控"的对象地址挖出来。

## 本轮结论

```
地址已知 ∩ 内容可控 = ∅   （在本机 uid 2000 可达的范围内，已穷举）
```

这解释了为什么后续所有构造都会在最后一刻断掉：
第 22 轮那个自洽的 fake `rt_mutex` 设计本身是对的，
`g_buf` 里放得下完整的 `rt_mutex` + top waiter，逻辑自洽；
缺的只是那个每次运行都不同的栈地址。

## 这条路要真机信息才能继续

真机上需要确认（任一成立即可推进）：

1. `/proc/<tid>/stack` 是否可读（某些华为 ROM 放开）；
2. `kptr_restrict` 是否为 0 且 `perf_event_paranoid` 允许 →
   可用 `perf` 或 `bpf` 取栈地址；
3. 是否有本内核特有的 ioctl 返回内核指针；
4. `SLAB_FREELIST_RANDOM` 是否真的开启（若关闭，`unix_sock` 页内偏移可预测，
   第 18 轮那条路立刻可行）。

---

## 补充实测：安全开关的取值

```
/proc/sys/kernel/kptr_restrict        = 0     <- kallsyms 给真实地址
/proc/sys/kernel/perf_event_paranoid  = 3     <- 禁 perf
/proc/sys/kernel/dmesg_restrict       = 1     <- 禁 dmesg
/proc/sys/vm/mmap_min_addr            = 4096
```

`kptr_restrict=0` 解释了为什么 `/proc/kallsyms` 和 `/proc/net/unix` 都能给出
真实地址；但它只泄露**静态符号**与**socket 对象**，不含线程栈。

## `init_thread_union` 是静态的，但不是我们的栈

`kallsyms` 里能查到：

```
ffffff85857d4000 D init_thread_union
ffffff85857d4000 D __start_init_task
```

它正是 `init_task.stack`（`0xffffff800a3d4000` 加 slide 后）。
**静态、地址已知、内容部分已知** —— 但它是 init 进程的栈，不是我们的。

每个线程的内核栈由 `alloc_thread_stack_node()` 从专门的 cache 分配，
落在 `0xffffffc0xxxxxxxx`，与任何静态符号都没有可推导的关系。

## 因此最终结论（本轮穷举完成）

```
地址已知 ∩ 内容可控 = ∅
```

四类候选全部实测排除，不是推测：

| 候选 | 地址 | 内容 | 实测依据 |
|---|---|---|---|
| 线程内核栈 | ❌ | ✅ | `stack`/`syscall`/`personality` 均 EPERM，`kstkesp`=0 |
| `key` payload | ❌ | ✅ | `/proc/keys` 无指针 |
| `unix_sock` | ✅ | ❌ | 字段无非标量可写区 |
| 静态数据 | ✅ | ❌ | 扫描 `.data` 0 处满足两级链 |

第 22 轮那个自洽 fake `rt_mutex` 的设计本身正确，
`g_buf` 里放得下完整结构；它卡在"栈地址每次运行都变且不可读取"这一点上。

## 要推进必须依赖真机信息

以下任一成立即可继续：

1. 真机 `/proc/<tid>/stack` 可读（部分华为 ROM 放开）；
2. 真机 `perf_event_paranoid < 3`，可用 perf 取栈；
3. 真机 `SLAB_FREELIST_RANDOM` 关闭 → 第 18 轮 `unix_sock` 页内偏移可预测；
4. 本内核某 ioctl 会回写内核指针（未扫完的部分）。
