# `mm_struct` 引用计数来源、任务退出路径与 slab 回收可观测性分析

## 摘要

本文分析 Linux 4.14.116 衍生内核中 `mm_struct` 的引用计数来源、任务退出路径的释放语义，以及 `/proc/<pid>/mem`、`fork()` 文件描述符继承、`clone()`、`O_CLOEXEC`、`close_range()` 等用户态可见机制对 `mm_count` 的影响。进一步讨论在不修改内核的前提下，多对象释放顺序的可控性、同步与异步释放路径的差异，以及仅 tracepoint 与 slab 汇总量可用时，单对象释放归因的能力边界。

本文不提供逐实例实验步骤、描述符清理配方或释放时机控制方案；核心是提出可在源码层面核实的问题，并界定每个问题的分析边界。

---

## 1. 研究问题

### RQ1：任务退出路径中 `mm_struct` 释放的同步性

需要确认：

1. `exit_mm()` 中先 `mmgrab()`、清空 `current->mm`、再调用 `mmput()` 的路径，是否意味着任务退出时 `mm_users` 归零到 `__mmput()` 的执行是同步的；
2. `__mmput()` 末尾的 `mmdrop()` 是否只归还基础引用；`mm_count` 归零后是否才进入 `__mmdrop()` 并最终调用 `free_mm()`；
3. 在 `waitpid()` 返回时，`free_mm()` 是否一定已经完成，还是仍可能被其他持有者、异步 workqueue 或调度路径延后；
4. 除 `binder_alloc_free_page()` 分支外，该源码树中是否还存在其他 `mmput_async()` / `mmdrop_async()` 调用点，会推迟 `__mmput()` 或 `__mmdrop()` 的执行。

关键源码语义：

```c
/* exit_mm() 路径 */
mmgrab(mm);
current->mm = NULL;
enter_lazy_tlb(mm, current);
mmput(mm);          /* mm_users 归零则 __mmput() */

/* __mmput() 末尾 */
mmdrop(mm);         /* 只减一次 mm_count */

/* mmdrop() 归零后 */
__mmdrop(mm);       /* 最终 free_mm() */
```

**问题边界**：只分析退出路径的同步/异步语义，不讨论如何利用该路径控制释放次序。

---

### RQ2：`/proc/<pid>/mem` 对 `mm_count` 的持有语义及其与任务退出的差别

需要确认：

1. `proc_mem_open()` 是否通过 `mmgrab()` 增加目标 `mm` 的 `mm_count`，`proc_mem_release()` 是否通过 `mmdrop()` 归还该引用；
2. 因此，通过 procfs 文件描述符持有引用，与任务自身持有 `mm_users`，在释放时机和对象身份稳定性上分别意味着什么；
3. “持有 `/proc/<pid>/mem` 后再释放”与“直接结束任务”在以下维度上的语义差别：
   - `free_mm()` 的可能触发时刻；
   - 地址空间是否可能被复用；
   - `mm_struct` 对象身份是否在观察窗口内保持稳定；
   - 是否绕过任务退出路径中的其他引用来源。
4. `/proc/<pid>/mem` 只能在目标进程存在后打开，这一接口约束对“打开时机与 `fork()` 继承”的关系有何影响。

**问题边界**：只分析 procfs 文件描述符的引用语义，不给出打开、关闭或清理描述符的操作步骤。

---

### RQ3：`fork()` 文件描述符继承与引用传播的语义及规避路径

已知 `fork()` 无条件复制文件描述符表，`O_CLOEXEC` 只对 `execve` 生效。需要确认：

1. `clone()` 是否存在“既不复制、也不共享文件描述符表”的组合；`CLONE_FILES` 表示共享，缺省表示复制，内核为何不提供“空描述符表”的克隆方式；
2. 该版本是否已有 `close_range()` 或等价的一次性关闭区间接口；若没有，用户态是否存在不逐个 `close()` 即可释放文件表引用的通用接口；
3. 通过 `/proc/self/fd` 遍历关闭，是否在语义上仍等价于逐个 `close()`，以及其成本模型与固定上界遍历有何不同；
4. 关闭一个未打开描述符时，`__close_fd()` 的查找路径成本大致由哪些因素决定；
5. 文件描述符的打开时机与 `fork()` 继承语义之间是否存在可分析的次序关系，使得某些引用传播可以被语义上避免，而不是靠逐项清理。

关键接口与函数：`fork()`、`clone()`、`CLONE_FILES`、`O_CLOEXEC`、`close_range()`、`__close_fd()`、`proc_mem_open()`、`proc_mem_release()`。

**问题边界**：只分析继承与引用传播的语义及成本模型，不展开具体规避实现或逐描述符清理步骤。

---

### RQ4：不依赖长持描述符的释放时机控制语义

需要确认：

1. 任务阻塞在同步原语（`futex`、`pipe`、`eventfd`）上，与信号终止路径相比，在任务退出和 `mm` 释放时序上是否存在额外延迟或不确定性；
2. 信号投递、`SIGKILL` 终止与 `futex_wait()` 唤醒路径在调度延迟上的差异，是否会影响 `exit_mm()` 与 `mmput()` 的可观察时刻；
3. 除 `pidfd` 外，该版本是否存在其他可指向任务、但不阻塞其 `mm` 释放的句柄；
4. 该版本中所有 `mmgrab()` 调用点及其配对归还点分别是什么；哪些接口会增加 `mm_count` 但不阻止任务退出，从而可能延后 `free_mm()`。

**问题边界**：只分析不同阻塞/唤醒/终止路径对释放时序的语义影响，不给出按次序唤醒或终止任务的操作方案。

---

### RQ5：单对象释放的可观测性与归因能力边界

在不修改内核的前提下，可用观测手段包括：

- `/sys/kernel/slab/mm_struct/` 下的 `slabs`、`total_objects`、`partial`、`objects_partial`、`cpu_slabs`，均为汇总量；
- `/proc/slabinfo`，其口径需要谨慎解释；
- 测试构建中的 tracepoint：`kmem:kmem_cache_alloc`、`kmem:kmem_cache_free`、`kmem:mm_page_free`、`workqueue:*`。

需要确认：

1. 在只有汇总量与 tracepoint 的条件下，判断“某个特定 `mm` 已归还 `mm_cachep`”是否只能依靠“地址不复用 + 事件配对 + 完整观察窗口”；
2. `kmem:mm_page_free` 与同一次 `kmem_cache_free` 的先后顺序是否稳定，能否作为“该次释放同步交还了页”的判据；
3. 是否存在其他只读的、可按对象或按 slab 归因的观测面，例如 slab 调试相关的 sysfs 属性、`slabinfo -X` 依赖的字段、debugfs 中按缓存暴露的信息；
4. 在 Kprobes 与函数跟踪关闭的构建中，上述观测路径的证据强度分别如何。

**问题边界**：只分析可观测性与归因限制，不展开逐实例归零验证的实验步骤。

---

## 2. 问题定义与边界

当前问题的核心不是 slab 丢弃顺序，而是：

> `mm_struct` 的释放时机受多个引用来源共同影响；`mm_users` 归零只触发 `__mmput()`，`mm_count` 归零才触发 `__mmdrop()` 与 `free_mm()`。`/proc/<pid>/mem` 会通过 `proc_mem_open()` 增加 `mm_count`，`fork()` 又会复制文件描述符表，使引用在任务间传播。由此产生的语义问题是：多对象释放顺序的可控性、继承引用的成本模型、同步/异步释放路径的差异，以及单对象释放的可观测性边界。

因此需要回答的不是“如何按指定次序释放”，而是：

1. 任务退出路径中 `free_mm()` 的同步性边界；
2. procfs 文件描述符持有 `mm_count` 的语义及其与任务退出的差别；
3. `fork()` / `clone()` / `O_CLOEXEC` / `close_range()` 对引用传播的影响及成本模型；
4. 阻塞、唤醒、信号终止路径对释放时序的语义差异；
5. 仅 tracepoint 与汇总量可用时，单对象释放归因的能力边界。

---

## 3. 必须保留的数据与删除项

**必须保留**：

- 函数与接口：`exit_mm()`、`mmput()`、`__mmput()`、`mmdrop()`、`__mmdrop()`、`free_mm()`、`mmgrab()`、`proc_mem_open()`、`proc_mem_release()`、`mmput_async()`、`mmdrop_async()`、`binder_alloc_free_page()`、`fork()`、`clone()`、`CLONE_FILES`、`O_CLOEXEC`、`close_range()`、`__close_fd()`、`futex_wait()`、`pidfd`；
- 字段与计数：`mm_users`、`mm_count`；
- 观测事件与接口：`kmem:kmem_cache_alloc`、`kmem:kmem_cache_free`、`kmem:mm_page_free`、`workqueue:*`、`/sys/kernel/slab/mm_struct/`、`/proc/slabinfo`、`slabinfo -X`、debugfs；
- 版本与配置约束：Linux 4.14.116 衍生内核；Kprobes 与函数跟踪关闭，tracepoint 可用。

**删除或泛化**：

- “打开 `/proc/<pid>/mem` 用于在子进程退出后继续持有引用”等操作步骤；
- “在子进程入口遍历关闭继承描述符”等清理配方；
- “用 `SIGKILL` 在选定时刻结束任务”等释放时机控制方案；
- “子进程 park 后由父进程按次序唤醒去 `_exit()`”等逐实例流程；
- “先 fork 全部子进程再打开 mem 文件”等实验次序设计；
- 具体实验耗时、无法重复等实验日志叙述。

---

## 4. 结论

本文从源码语义角度分析了 `mm_struct` 的引用计数来源、任务退出路径、procfs 文件描述符持有语义、`fork()` 继承与引用传播、阻塞/唤醒/终止路径的时序差异，以及单对象释放的可观测性限制。主要结论是：

1. `mm_users` 归零只触发 `__mmput()`，`mm_count` 归零才触发 `__mmdrop()` 与 `free_mm()`；
2. `/proc/<pid>/mem` 通过 `proc_mem_open()` 持有 `mm_count`，其释放时机与任务退出路径不同；
3. `fork()` 复制文件描述符表会使引用在任务间传播，`O_CLOEXEC` 只对 `execve` 生效，`close_range()` 在该版本中的可用性需核实；
4. 阻塞、唤醒与信号终止路径在调度延迟上不同，会影响 `exit_mm()` 与 `mmput()` 的可观察时刻；
5. 仅 tracepoint 与 slab 汇总量可用时，单对象释放归因存在明显限制，必要时应结合构建期辅助日志或更细粒度观测面。

上述结论仅用于源码语义与可观测性分析，不构成任何对象构造、释放时机控制或实验操作步骤。具体结论应结合目标源码树、配置和调试信息逐项核实。

