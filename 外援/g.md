# 以下几处代码的具体语义确认

对象：Linux 4.14.116 衍生 arm64 内核（`kernel/sched/core.c`、`kernel/locking/rtmutex.c`、
`fs/proc/array.c`、`arch/arm64/kernel/setup.c`、`kernel/kcov.c`）。
下文每条都给出一段源码，并只问这段代码本身：哪个分支会走到、字段在哪里被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 4.14.116 有差异，请指出差异处。

提问方手里只有内核源码；以下问题都只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。
若某个答案需要结构大小或字段偏移，请按源码字段声明推算并指出依据的声明。

---

## A. `rt_mutex_adjust_prio()` → `rt_mutex_setprio()` 的数据流

```c
/* kernel/locking/rtmutex.c */
static void rt_mutex_adjust_prio(struct task_struct *p)
{
	struct task_struct *pi_task = NULL;

	lockdep_assert_held(&p->pi_lock);

	if (task_has_pi_waiters(p))
		pi_task = task_top_pi_waiter(p)->task;

	rt_mutex_setprio(p, pi_task);
}
```

```c
/* kernel/sched/core.c:4670 */
static inline int __rt_effective_prio(struct task_struct *pi_task, int prio)
{
	if (pi_task)
		prio = min(prio, pi_task->prio);

	return prio;
}
```

```c
/* kernel/sched/core.c:4696 */
void rt_mutex_setprio(struct task_struct *p, struct task_struct *pi_task)
{
	...
	prio = __rt_effective_prio(pi_task, p->normal_prio);
	if (p->pi_top_task == pi_task && ...)
		return;
	...
```

1. 设 `pi_task` 非空。`rt_mutex_setprio()` 传给 `__rt_effective_prio()` 的第二个实参
   是否就是 `p->normal_prio`？`prio` 最终是否等于 `min(p->normal_prio, pi_task->prio)`？
   给出决定这一点的行。
2. 该函数在 `prio` 算出之后、返回之前，写入了 `p` 的哪些字段？请把每一处赋值列出
   （字段名 + 行号），特别是 `pi_top_task`、`prio`、`sched_class`。
3. `sched_class` 的赋值是在哪个条件下发生的？请给出该条件表达式与所在行；
   若 `prio >= MAX_RT_PRIO`，`p->sched_class` 是否一定被赋成 `&fair_sched_class`？
4. `p->prio` 有没有被 `clamp`/`max()`/`MIN_NORMAL_PRIO` 之类的表达式再加工一次？
   若有，给出那一行；若没有，明确说明它是直接赋 `prio`。
5. `CONFIG_HW_FUTEX_PI` 打开时，`rt_mutex_mix_prio_equal()` 与
   `rt_mutex_calculate_vip_prio()` 是否可能让函数在写入 `p->prio` 之前就提前返回？
   请给出这两个函数里与 `prio`、`vip_prio` 比较的表达式和行号。

## B. `task->prio` 从 `/proc/<pid>/stat` 读回时的取值

```c
/* fs/proc/array.c:518-541 */
	priority = task_prio(task);
	...
	seq_put_decimal_ll(m, " ", priority);
```

6. `task_prio()` 的完整定义是什么（文件 + 行）？它是否等于 `p->prio - MAX_RT_PRIO`？
   若不是，请写出完整表达式。
7. `/proc/<pid>/stat` 里这个值是不是第 18 个字段（`/proc/<pid>/stat` 的
   `state … priority …` 顺序中）？请按 `array.c` 中 `seq_put_decimal` 的调用顺序
   数出它前面有几个字段。
8. 读取 `/proc/<pid>/stat` 时，`task_prio()` 的实参是 `task` 还是 `current`？
   给出 `do_task_stat()` 把 `task` 传进来的那一行，以及是否有任何
   `ptrace_may_access()` 之外的判定会让同进程的另一线程读不到该字段。

## C. `kaslr_offset()` / `kimage_vaddr` / `kimage_voffset` 的输出去向

```c
/* arch/arm64/include/asm/memory.h:210-212 */
	return kimage_vaddr - KIMAGE_VADDR;
```

```c
/* arch/arm64/kernel/setup.c:357 */
static int dump_kernel_offset(struct notifier_block *self, unsigned long v,
			      void *p)
{
	const unsigned long offset = kaslr_offset();

	if (IS_ENABLED(CONFIG_RANDOMIZE_BASE) && offset > 0) {
		pr_emerg("Kernel Offset: 0x%lx from 0x%lx\n",
			 offset, KIMAGE_VADDR);
	} else {
		pr_emerg("Kernel Offset: disabled\n");
	}
	return 0;
}
```

9. `dump_kernel_offset()` 注册在哪个 notifier 上？该 notifier 在哪些事件下被调用
   （给出注册语句与调用点所在行）。它的输出是否会进入除 printk 环形缓冲之外的
   任何持久化路径（pstore / ramoops / 厂商日志接口）？
10. 全树范围内，`kaslr_offset()` 的调用点请全部列出（文件 + 行 + 所在函数）。
11. 这些调用点中，哪些把返回值（或由它算出的地址）格式化进了**可以被 uid 非 0 的进程
    读到的文件**（而不是 `printk`/`seq_printf` 到 `/proc` 之外的调试通道）？
    请逐个说明其输出去向。
12. `kimage_voffset` 的赋值点在哪一行？它的取值表达式是否包含 `kaslr_offset()`？

## D. 以整数形式输出的指针字段

13. `fs/proc/array.c` 中所有 `seq_put_decimal_ull` / `seq_put_decimal_ll` /
    `seq_printf("%lu"/"%llu"/"%lx")` 的调用里，实参表达式属于
    “结构体里的指针字段”的，请全部列出（字段名 + 行号）。
14. 除 `array.c` 之外，`fs/proc/` 目录下还有哪些文件直接把指针字段以整数形式输出
    （不经 `%p` 家族）？请列出文件 + 行 + 字段名。
