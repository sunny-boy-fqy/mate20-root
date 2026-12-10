# 第 38 轮：整堵墙其实是 `dumpable`，不是权限

## 一、我错了整整四轮

第 34 轮起我一直写"uid 2000 下 `/proc/self/pagemap`、`/proc/self/stack`、
`/proc/*/syscall` 全部 EACCES，读通道全关"。**这个结论的测试条件是错的。**

所有那些测量都是在 `setuid(2000)` 之后立刻做的。而 `setuid()` 会把
`mm->dumpable` 设成 `SUID_DUMP_DISABLE`：

```c
/* fs/proc/base.c */
static int lock_trace(struct task_struct *task)
{
        ...
        if (!ptrace_may_access(task, PTRACE_MODE_ATTACH_FSCREDS)) {
                mutex_unlock(&task->signal->cred_guard_mutex);
                return -EPERM;
        }
```

而 `__ptrace_may_access()` 在 `dumpable == SUID_DUMP_DISABLE` 时会拒绝
`PTRACE_MODE_ATTACH`。`/proc/<pid>/stack`、`/proc/<pid>/syscall`、
`/proc/<pid>/mem`、`pagemap` 的访问检查全都走这条路。

也就是说：**那不是"没有权限"，而是"进程自己把自己标记成了不可 dump"。**
而 `prctl(PR_SET_DUMPABLE, 1)` 可以把它设回来，不需要任何 capability。

## 二、实测：一调就通

`exploit/tools/dumpable_fix.c`：

```
[df] --- BEFORE prctl(PR_SET_DUMPABLE,1) ---
[df] /proc/self/stack             fd=-1 Permission denied
[df] /proc/self/pagemap           fd=-1 Permission denied
[df] prctl(PR_SET_DUMPABLE,1) ok
[df] --- AFTER prctl(PR_SET_DUMPABLE,1) ---
[df] /proc/self/stack             fd=3 OK
[df] /proc/self/pagemap           fd=3 OK
```

`exploit/tools/unlock_audit.c` 在 `dumpable` 恢复后重扫整个面：

```
[ua] uid=2000, dumpable restored
[ua] /proc/self/pagemap                 READABLE
[ua] /proc/self/stack                   READABLE
[ua] /proc/self/syscall                 READABLE
[ua] /proc/self/maps                    READABLE
[ua] /proc/self/mem                     READABLE
[ua] /proc/slabinfo                     Permission denied
[ua] /proc/kpageflags                   Permission denied
[ua] /proc/kpagecount                   Permission denied
[ua] /proc/kallsyms                     READABLE
[ua] /dev/kmsg                          Operation not permitted
[ua] /proc/sys/kernel/*                 Permission denied
[ua] /proc/self/mem pread(text) -> 8 ok
```

**`pagemap`、`stack`、`syscall`、`mem` 全部回来了。**

## 三、但 `pagemap` 的 PFN 仍然是 0

这是重要的下一层限制：

```
[df] pagemap entry=0x8100000000000000 present=1 pfn=0
```

`present=1` 但 PFN 字段是 0。因为 `pagemap` 只在
`CAP_SYS_ADMIN`（或 `PTRACE_MODE_READ_FSCREDS` 且 `kptr_restrict` 允许）
时才填真实 PFN，否则清零。而我们 `CapEff=0`。

**所以线性映射别名那条路仍然不通**（需要真实 PFN 才能算 `linear_base + phys`）。

## 四、`/proc/self/stack` 回来了，但仍然只给 text 地址

内容形如：

```
[<ffffff98e38e636c>] proc_pid_stack+0xcc/0x130
[<ffffff98e38e2fe4>] proc_single_show+0x54/0xc0
...
```

是**调用栈的返回地址**（内核 text 段），不是 `task_struct` 地址、也不是栈基址。
对"拿到内核地址"这件事帮助有限 —— 不过它确实能在 uid 2000 下给出
**内核 text 的运行时地址**，也就是可以自己算 slide，不必依赖 kallsyms
（虽然 kallsyms 本来也可读）。

## 五、这一轮真正改变了什么

| 之前的结论 | 现在的事实 |
|---|---|
| uid 2000 下 `/proc/self/{pagemap,stack,syscall,mem}` 全 EACCES | **全部可读**，只是要先 `prctl(PR_SET_DUMPABLE,1)` |
| "读通道全关" | 只有 `slabinfo`/`kpageflags`/`kpagecount`/`kmsg`/`sysctl` 关 |
| `pagemap` 可用就能算线性别名 | ❌ PFN 被清零，仍需 `CAP_SYS_ADMIN` |

所以：**打通了四个 proc 接口，但它们都没给出"内核内存地址"。**
`pagemap` 缺 PFN、`stack` 只给 text、`syscall` 只给用户寄存器、`mem` 只到用户空间。

## 六、这仍然是有价值的修正

1. 之前四轮的"读通道全关"是**错误的测量结论**，必须纠正 ——
   否则后续会一直绕开本该可用的接口
2. 更重要的是：它提示了一类**被忽略的自我限制**。`setuid` 之后进程会
   关掉自己的 dumpable；反过来，**任何会降低权限或改变 cred 的操作都可能
   有类似的副作用**，值得系统性地检查一遍
3. `prctl(PR_SET_DUMPABLE,1)` 之后能读 `/proc/self/mem`，
   这意味着可以**用 `pread` 读自己地址空间里任意地址**。
   虽然内核地址不行，但如果哪天能拿到一个"指向用户页的内核指针"，
   就可以用它把内容读回来

## 七、下一步

`pagemap` 的 PFN 需要 `CAP_SYS_ADMIN`。有没有别的办法拿到物理地址？

1. **`/proc/self/numa_maps`** 或其他 NUMA 接口是否暴露物理位置
2. **`/sys/kernel/debug/...`** 虽然多半不可读
3. **`vmsplice`/`pipe` 之类** 有没有把页帧信息带出来的路径
4. 放弃"物理地址"，改用**别的、内容可控且地址已知的内核对象**

第 4 条仍是主线：现在 `PR_SET_DUMPABLE` 这个教训说明，
**"某个接口不可用"的结论必须核实到根因**，而不是停在 `EACCES` 上。
下一步应当把此前判过"不可用"的每一个接口，都回头问一遍
"真的是权限不够，还是又一次 dumpable 之类的自我限制？"
