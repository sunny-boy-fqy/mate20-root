# 第 16 轮：三个测量错误，以及它们如何污染了前面的结论

本轮目标是精确测量 futex/ppoll 的栈深度。结果没测出来，但**发现了三个
一直存在的测量错误**，它们足以解释前面若干轮里互相矛盾的结论。

## 错误 1：`pi_blocked_on` 到底属于谁 —— 我反复拿错对象

单次运行同时打印三方地址：

```
FWRP sp        = 0xffffffc0759f7d20   stack ...9f4000   (futex 调用者 T)
WALK task      = pid=159  stack ...a80000
pi_blocked_on  = 0xffffffc075a83bf0   stack ...a80000   off 0x3bf0
SAME stack as the walk's task: 1
```

**结论（可靠）：`pi_blocked_on` 总是位于「walk 所属 task 自己的栈」上，偏移 `0x3bf0`。**

但前几轮我做过两次相反判断：

| 轮次 | 判断 | 错在哪 |
|---|---|---|
| 第 9 轮 | "指向别的线程的栈" | 拿 `orig_waiter`（**另一个线程**的 waiter）去比 |
| 第 10 轮 | "在 task 自己栈上" | 正确 |
| 第 14 轮 | "指向相邻栈" | 又拿不同线程的 FWRP sp 去比 |

**根因：同一次运行里我只测了其中一个，跨运行比较不同线程。**

## 错误 2：断点抓到的往往不是我们触发的 walk

```
WALK pid=159 comm=exploit pi_blocked_on=...a83bf0 stack=...a80000
WALK pid=159 comm=exploit pi_blocked_on=...a83bf0 stack=...a80000
WALK pid=158 comm=exploit pi_blocked_on=...9f7bf0 stack=...9f4000
```

有多个线程、多次 walk。`hbreak rt_mutex_adjust_prio_chain` 命中的是
**内核里第一个发生的 chain walk**，它可能是 init、kworker 或别的进程的，
与我们无关。

我曾据此得出"`orig_waiter` 与 `pi_blocked_on` 差 0x4000"这类结论 ——
其实是**两个不同线程**的数据被放在一起解释。

**修法：断点必须过滤 `task->comm == "exploit"` 且 `pid` 匹配。**

## 错误 3：`g_inpoll` 的语义

```c
g_inpoll = 1;                       /* 设置在 syscall 之前 */
long pr = syscall(__NR_ppoll, ...); /* 真正的系统调用 */
```

主线程把这个标志当作"T 已经在 ppoll 里"，但它实际只表示"T 即将进入"。
两者之间有一个未定义的窗口，TCG 下还可能很长。

**修法：不能用用户态标志判断"已阻塞"。** 已验证 `ppoll` 确实会阻塞
（`work/logs/...`：pipe 写入前 300ms 不返回），所以需要用内核态证据
（如 `/proc/<tid>/wchan` 或 gdb 断点本身）来同步。

## 这三个错误共同解释了什么

- 为什么"对照组和实验组崩溃一模一样" —— 抓到的 walk 常常不是我们那个；
- 为什么几何计算与实际不符 —— 比较的是不同线程的内存；
- 为什么换 slot 无效 —— 前提（谁在做载体、载体落在谁的栈）本身没确定。

## 本轮没有做到的

**没有拿到 ppoll 的栈数组实际地址。** 断点在 `-smp 1` 下不命中（T 阻塞时
另一个 CPU 在跑），在 `-smp 4` 下命中的又不是我们那个 walk。
需要一个能**按 comm/pid 过滤**并在多核下稳定工作的断点方案，
或者改用"在 T 的 syscall 内部直接读 sp"的方式（如 gdb 条件断点）。

## 已确认可用的方法（保留）

| 方法 | 状态 |
|---|---|
| `nokaslr` + vmlinux 符号 | ✅ 断点地址正确 |
| `gdbinject.py` 改写 `waiter->lock`/`prio` | ✅ 能改变 walk 走向，因果可靠 |
| 单次运行内同时打印多个地址 | ✅ 本轮改用此法后矛盾消失 |
| `ppoll` 确实阻塞 | ✅ 独立程序验证 |

---

## 本轮最终拿到的准确数据

过滤后抓到 `SyS_ppoll` 入口（`-smp 2` + 软件断点）：

```
PPOLL-ENTER  sp = 0xffffffc075b2fec0
   stack base   = 0xffffffc075b2c000
   sp 在栈内偏移 = 0x3ec0          <- 不是我假设的 E=0x3ef0
```

推导（与实测吻合）：

```
do_sys_poll sp = ppoll_sp - 0x90
entries        = do_sys_poll_sp + 0xb8 = ppoll_sp + 0x28 = stack + 0x3ee8
覆盖区间        = 0x3ee8 .. 0x3fd8
waiter         = stack + 0x3bf0
```

**`waiter` 比缓冲区低 `0x2f8` —— ppoll 不是差 8 字节，是差 0x2f8。**

### 为什么之前的数字错得这么离谱

| 项 | 我假设的 | 实测 |
|---|---|---|
| 系统调用入口 sp 偏移 | `E = 0x3ef0` | `0x3ec0`（差 `0x30`） |
| ppoll 缓冲区起点 | `stack+0x3be8` | `stack+0x3ee8`（差 `0x300`） |

两个错误叠加，导致我把"差 0x2f8"算成了"差 8 字节"。
**这是本轮最有价值的纠正**：前面第 10–12 轮关于"只差 8 字节"的全部讨论都建立在这个错误之上。

---

## 第 15 轮补充：修正深度后重扫，仍无可用载体

用实测锚点（`SyS_futex` 入口 sp 在栈内 `0x3ec0`，`rt_mutex_waiter` 在 `0x3bf0`）：

```
futex 深度 = 0x3ec0 - 0x3bf0 = 0x2d0     <-- 正确目标，不是 0x300
```

按 `0x2d0` 重跑四层扫描，只剩一个候选：

```
depth=0x2d8  via SyS_prctl > prctl_set_mm > prctl_set_auxv
```

它对应缓冲区起点 `stack+0x3be8`，**waiter 在其中偏移仅 8 字节**，
看起来是可用载体。但实测：

| 测试 | 结果 |
|---|---|
| uid 0 调 `PR_SET_MM_AUXV`（opt=12） | ✅ 成功 |
| uid 2000 调 `PR_SET_MM_AUXV` | ❌ **EPERM** |

原因：`if (!capable(CAP_SYS_RESOURCE)) return -EPERM;`，
setuid(2000) 后 `CapEff = 0`。

### 一个自己踩的坑

中途用 `opt = 13` 测出"uid 2000 也能成功"，差点当成突破。
实际 `PR_SET_MM_AUXV = 12`，`13` 是 `PR_SET_MM_EXE_FILE`，走的是完全不同的分支。
**又一次是测试写错了常量，而不是内核行为变了。**

### 修正后的结论

```
目标深度   0x2d0
可用载体   无
```

- `SyS_poll`：entries 覆盖，但 `__NR_poll` = ENOSYS
- `SyS_ppoll`：可达，entries `0x3ee8..0x3fd8`，比 waiter **浅 0x2f8**
- `prctl_set_auxv`：深度正好，但 uid 2000 被 EPERM

三条路都堵死，且都不是"再调一下"能解决的。
