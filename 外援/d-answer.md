# Linux 4.14.116 arm64 内核源码答复

以下行号以源码包中的 `Code_Opensource/kernel/` 为根。版本由 `Makefile:9–12` 确认。配置采用包内构建说明指定的 `arch/arm64/configs/merge_kirin980_defconfig`，下文简称 defconfig。上游对照采用 Linux 主线标签 `v4.14`。包内未找到这个内核的最终 `.config`、配套 `System.map` 或带 DWARF 的 `vmlinux`。第 2、7、18 题的布局数字因此标为源码与 ABI 推算。构建说明见 `README_Kernel.txt:17–22`。

## A. `__slab_free()` 中的 `n` 与冻结状态

1. **有另外两处赋空值，非空赋值只有一处。** `n` 在第 3099 行初始化为 `NULL`。比较交换失败后重试，若上一轮取得了节点锁，第 3109–3112 行先解锁，再把 `n` 清为 `NULL`。唯一取得节点的语句是第 3137 行的 `n = get_node(s, page_to_nid(page))`。到达条件是 `(!new.inuse || !prior) && !was_frozen && !(kmem_cache_has_cpu_partial(s) && !prior)`，其中 `new.inuse` 已扣除本次的 `cnt`。见 `mm/slub.c:3099–3115,3120–3146`。

2. **两者读的是同一位。** `struct page` 将 `inuse:16`、`objects:15`、`frozen:1` 依次声明在同一个 32 位字段组中。按参考配置的小端 arm64 ABI，从最低位 0 计，三者依次为位 0–15、16–30、31。`new.counters = counters` 复制快照，`was_frozen = new.frozen` 保存位 31 当时的值。文件直接用 `new.frozen = 1` 和 `new.frozen = 0` 修改位域，无单独的 `set_frozen()` 或 `clear_frozen()` 定义。见 `include/linux/mm_types.h:67–98`、`mm/slub.c:3113–3122,3133,2423`、defconfig 第 623 行。

3. **否，两项都还没发生。** 旧页尚未冻结、`prior == NULL` 且缓存支持 CPU partial 时，第 3133 行只改变局部变量。`set_freepointer(s, tail, prior)` 先把本次对象链的尾对象接到旧链头，此例中尾对象的逻辑后继为 `NULL`。第 3151–3154 行比较交换成功，本次释放才把 `page->freelist` 更新为 `head`，同时提交计数器。随后第 3162–3163 行才调用 `put_cpu_partial()`。本树还在第 3116–3119 行增加了 `CONFIG_HW_SLUB_SANITIZE` 回读检查，上游该处直接复制计数器。见 `mm/slub.c:322–339,3113–3119,3133,3151–3164`。[上游 v4.14 的 SLUB 实现](https://github.com/torvalds/linux/blob/v4.14/mm/slub.c)

## B. CPU partial 链与 `pobjects`

4. **只有一处显式写入。** `put_cpu_partial()` 中的 `page->pobjects = pobjects` 是 `mm/slub.c` 唯一以该成员为左值的语句。第 2476 行读取旧链头的累计值，第 5499、5513 行读取统计值。见 `mm/slub.c:2476,2498,5499,5513`。

5. **取本轮插入尝试时的值。** 第 2495 行把当时的 `page->objects - page->inuse` 加到累计数中，第 2498 行保存它。如果第 2501 行的比较交换失败，下一轮会重新取值。成功后，同一页的 `inuse` 继续变化不会自动更新链上已有的 `pobjects`。这个字段的声明也注明它是近似计数。见 `mm/slub.c:2470–2502`、`include/linux/mm_types.h:128–132`。

6. **否，逐页摘取。** 第 2399 行 `while ((page = c->partial))` 取得当前链头，第 2403 行 `c->partial = page->next` 把链头前移。摘取最后一页时，后继为 `NULL`，链头也随之变成 `NULL`。见 `mm/slub.c:2392–2405`。上游 v4.14 的取链方式相同。[上游 v4.14 的 unfreeze_partials](https://github.com/torvalds/linux/blob/v4.14/mm/slub.c)

## C. `unfreeze_partials()` 与页释放

7. **`new.inuse` 来自原计数器的 `inuse` 位域。** 按第 2 题的 ABI 推算，对应低 16 位。第 2417 行把 `page->counters` 读到 `old.counters`，第 2420 行复制给 `new.counters`，第 2423 行执行 `new.frozen = 0`。比较交换成功后，第 2430 行才用这份快照中的 `new.inuse` 判断。见 `include/linux/mm_types.h:94–99`、`mm/slub.c:2414–2435`。

8. **取 `compound_order(page)`。** 关键两行是 `int order = compound_order(page)` 和 `__free_pages(page, order)`。`discard_slab()` 先调用 `free_slab()`。普通路径在第 1944 行进入 `__free_slab()`，带 `SLAB_TYPESAFE_BY_RCU` 的路径经 RCU 回调在第 1924 行进入。两条路径都从要释放的页取阶数。见 `mm/slub.c:1880–1883,1908–1909,1924,1927–1950`。

9. **增减分别在第 1959、1978 行。** `add_partial()` 在第 1970 行调用 `__add_partial()`，后者执行 `n->nr_partial++`。`remove_partial()` 在第 1977 行摘链，下一行执行 `n->nr_partial--`。两处外层函数都断言持有 `n->list_lock`。见 `mm/slub.c:1956–1979`。

## D. 缓存参数与合并

10. **`MIN_PARTIAL = 5`，`MAX_PARTIAL = 10`，直接调用有两处。** `kmem_cache_open()` 在第 3982 行传 `ilog2(s->size) / 2`。`min_partial_store()` 在十进制解析成功后，于第 5419 行传解析得到的 `min`。函数把参数限制到闭区间 [5, 10]。第 4424 行的 memcg 停用路径直接给成员赋 0，因此这个区间只约束经 setter 写入的值。见 `mm/slub.c:185,192,3762–3769,3940,3982,4424,5409–5420`。

11. **支持 CPU partial 时为 13，否则为 0。** 参考配置启用了 `CONFIG_SLUB_CPU_PARTIAL`，页大小为 4096。896 小于页大小和 1024，满足 `s->size >= 256`。若该缓存带有使 `kmem_cache_debug(s)` 成立的标志，最前面的分支会先把值设为 0。见 `mm/slub.c:133–139,158–164,3771–3801`、defconfig 第 288、617 行。

12. **是，同一缓存的 `/proc/slabinfo` 的 `objsize` 列就是 `s->size`。** 表头在 `mm/slab_common.c:1265`，输出该列的实参在同文件第 1321–1323 行。`set_cpu_partial()` 也读 `s->size`。硬件缓存行对齐可以使分配步长 `s->size` 大于对象大小 `s->object_size`。见 `mm/slab_common.c:69–72,363–373`、`mm/slub.c:3904–3910,3791–3800`。上游的 `objsize` 列取值相同。[上游 v4.14 的 slabinfo 输出](https://github.com/torvalds/linux/blob/v4.14/mm/slab_common.c)

13. **合并成功时，两个名称共用 `find_mergeable()` 返回的已有根缓存。** `cpu_partial`、`min_partial`、`oo` 和 `min` 都属于这个缓存。`__kmem_cache_alias()` 增加其引用计数，按需扩大 `object_size` 和 `inuse`，登记别名，返回同一个指针。仅凭 `mm_struct` 的创建语句和默认允许合并，无法指定实际命中的缓存名称。见 `kernel/fork.c:2465–2468`、`mm/slab_common.c:52,474–485`、`mm/slub.c:4648–4676`。

    选择顺序是先检查全局合并开关和构造函数，计算对齐后的请求大小、对齐和 flags，再从 `slab_root_caches` **逆序取第一个合格项**。候选必须可合并、容量足够、`SLAB_MERGE_SAME` 各位匹配、步长满足所需对齐，且剩余差小于 `sizeof(void *)`。普通根缓存在表头插入，所以逆序通常先看到较早登记的根缓存。本树在请求和候选两侧都增加了 HiSilicon 的 `SLAB_HISI_NOTRACE` 排除条件。见 `mm/slab_common.c:42–47,233–237,273–295,298–346`。[上游 v4.14 的缓存合并选择](https://github.com/torvalds/linux/blob/v4.14/mm/slab_common.c)

## E. `__kmem_cache_shrink()` 与 `flush_all()`

14. **SLUB 实现共有三处直接调用。**

    - `kmem_cache_shrink()` 每次进入该公共函数都会调用内部实现。见 `mm/slab_common.c:873–883`。
    - `kmemcg_cache_deact_after_rcu()` 在启用 `CONFIG_MEMCG` 的缓存停用回调中调用。第 4413 行的 `if` 检查的是调用的返回值，返回 0 才移除 sysfs 项。见 `mm/slub.c:4398–4415,4417–4431`。
    - `slab_mem_going_offline_callback()` 收到 `MEM_GOING_OFFLINE` 事件时，对 `slab_caches` 中每个缓存调用一次。参考配置关闭了架构内存热插拔，该配置下不会注册这个通知回调。见 `mm/slub.c:4434–4443,4530–4532,4608`、`mm/Kconfig:205–208`、`include/linux/memory.h:125–136`、defconfig 第 628 行。

    `shrink_store()` 调用公共函数 `kmem_cache_shrink()`，属于第一项的上层调用。见 `mm/slub.c:5738–5745`。

15. **遍历在线 CPU，只对条件为真的 CPU 执行回调。** `has_cpu_slab()` 检查该缓存的 `c->page || slub_percpu_partial(c)`。`flush_all()` 调用 `on_each_cpu_cond(..., wait=1, ...)`，等待回调完成。回调 `flush_cpu_slab()` 在目标 CPU 上进入 `__flush_cpu_slab()`。只要 `c` 存在，有当前页就先 `flush_slab()`，随后调用 `unfreeze_partials(s, c)`。只有 partial 链、没有当前页的 CPU 也会处理。见 `kernel/smp.c:673–702`、`mm/slub.c:2527–2556`。

16. **节点 partial 链扫描不检查 `min_partial`。** 扫描为每页读取一次 `free = page->objects - page->inuse`。若当时 `inuse == 0`，将页移到 `discard`，递减 `nr_partial`，解锁后调用 `discard_slab()`。若仍有在用对象且有 1–32 个空闲对象，则按空闲数分组，再移到链头，空闲更少的排在前面。空闲数大于 32 的非空页留在原链。满页出现在 partial 链会触发第 4369 行的断言。第 2430 行的 `min_partial` 判断属于此前 flush 可能经过的 `unfreeze_partials()`。见 `mm/slub.c:2430,4325,4348–4389`。[上游 v4.14 的 shrink 扫描](https://github.com/torvalds/linux/blob/v4.14/mm/slub.c)

## F. `devkmsg_write()` 与日志记录

17. **参考配置的 `LOG_LINE_MAX = 944`。** `CONFIG_HISI_TIME=y` 选中 `PREFIX_MAX = 80`，计算式为 `1024 - PREFIX_MAX`。上游 v4.14 使用 32，结果为 992。见 defconfig 第 247、6488 行及 `kernel/printk/printk.c:437–442`。[上游 v4.14 的 printk 定义](https://github.com/torvalds/linux/blob/v4.14/kernel/printk/printk.c)

    题中参数序号有误。`printk_emit(facility, level, dict, dictlen, fmt, ...)` 的第 3、4 个参数才是字典。实调用的第 5、6 项是 `"%s", line`。`vprintk_store()` 用 `vscnprintf()` 得到正文长度，并扣掉末尾换行符。直接存储时，这个长度传给 `log_store()` 的末参 `text_len`，续行缓冲刷出时传累计的 `cont.len`。本树启用 HiSilicon 时间扩展时，还会把附加前缀长度计入记录。见 `kernel/printk/printk.c:607–621,653–657,862,1821–1822,1902,1919–1925,2007–2015`。

18. **存储层使用 `memcpy`。** 参考配置分两次复制扩展前缀和正文，记录空间不足而截短时还会复制截短标记。`/dev/kmsg` 入口的 `"%s"` 格式化会在首个 NUL 停止，已经传入 `log_store()` 的正文则按长度复制。见 `kernel/printk/printk.c:626–632,647–659,862,1919`。

    参考配置使用 `include/linux/printk.h:537–551` 的声明。字段顺序为 `u64 ts_nsec`（8 字节），`u16 len`、`u16 text_len`、`u16 dict_len`（各 2 字节），`u8 facility`（1 字节），最后是 `flags:5` 和 `level:3`（合占 1 字节）。配置启用 `__packed __aligned(4)`，按声明推算头大小为 **16 字节**。正文由 `log_text(msg)` 返回，其位置为记录起点加 `sizeof(struct printk_log)`，推算偏移也是 **16 字节**。结构没有 `lg->text` 成员。见 defconfig 第 296、6488 行及 `kernel/printk/printk.c:479–487`。这两个 16 均未经该构建 DWARF 核验。

19. **会回到 0。** 静态变量在第 427 行声明，隐式初值为 0。两个直接写点都在 `log_store()`。第 635 行检查 `log_next_idx + size + sizeof(struct printk_log) > log_buf_len`，需要在末端额外容纳一个空记录头。条件成立时第 641–642 行写回绕标记并把索引置 0。写完新记录，第 680 行执行 `log_next_idx += msg->len`。本实现没有 `LOG_BUF_MASK` 宏。`log_buf_len` 初值为 `1 << CONFIG_LOG_BUF_SHIFT`，扩容路径按 2 的幂取整。见 `kernel/printk/printk.c:425–427,453–458,635–642,672–681,1089–1100,1181–1184`。

20. **限流状态按打开的文件实例初始化。** `___ratelimit()` 以 `interval` 和 `begin` 判定窗口，以 `burst` 和 `printed` 判定额度。`interval == 0` 直接放行，尝试获取 `lock` 失败则拒绝。窗口到期时重设起点和已准许计数。额度用尽时增加 `missed`，`flags` 决定何时报告被抑制的消息。见 `lib/ratelimit.c:28–69`。

    `devkmsg_log` 初值为 **0**，即默认限流。`kernel/printk/Makefile:5` 定义了 `DEVKMSG_LIMIT_CONTROL`，所以本包的 open 分支将 `user->rs` 清零、初始化锁，设置 **interval = 5 个 jiffies，burst = 100**，再设置 `RATELIMIT_MSG_ON_RELEASE`。这里的 5 没有乘以 `HZ`。release 调用 `ratelimit_state_exit()`，有漏报时打印计数并清零 `missed`，随后释放整个 `user`，没有再整块清零。上游 open 使用默认的 `5 * HZ` 和 10。见 `kernel/printk/printk.c:106–109,447–450,998–1001,1017–1022,1035–1046`、`include/linux/ratelimit.h:9–13,40–71`。[上游 v4.14 的 devkmsg_open](https://github.com/torvalds/linux/blob/v4.14/kernel/printk/printk.c) · [上游默认限流参数](https://github.com/torvalds/linux/blob/v4.14/include/linux/ratelimit.h)

21. **否，剥掉有效前缀后局部 `len` 已扣减。** 第 856–858 行先越过 `>`，执行 `len -= endp - line`，再移动 `line`。第 862 行实际调用 `printk_emit(facility, level, NULL, 0, "%s", line)`，两个候选长度都没有作为参数传入。成功写入返回的是第 812 行预先保存的原始输入长度 `ret`。这几行与上游一致。见 `kernel/printk/printk.c:811–815,846–864`。[上游 v4.14 的 devkmsg_write](https://github.com/torvalds/linux/blob/v4.14/kernel/printk/printk.c)

## G. `devkmsg_log` 与 sysctl

22. **一处初始化，五处后续写入。** 第 109 行初始化为 0。`__control_devkmsg()` 在第 117、120、123 行分别按 `on`、`off`、`ratelimit` 将整个值赋为 **1、2、0**。启动参数处理函数 `control_devkmsg()` 在解析成功后，于第 152 行按位或入 **4**，设置 LOCK。ON、OFF、LOCK 的位号依次是 0、1、2。sysctl 写入复用同一解析函数，已有 LOCK 时直接拒绝，输入校验失败时在第 189 行恢复旧值。见 `kernel/printk/printk.c:94–123,129–156,160–192`。

23. **`.mode = 0644`，`.proc_handler = devkmsg_sysctl_set_loglvl`。** `kern_table` 的条目名为 `printk_devkmsg`，`.data` 指向 `devkmsg_log_str`。见 `kernel/sysctl.c:1066–1072`。上游该条目取值相同。[上游 v4.14 的 sysctl 表](https://github.com/torvalds/linux/blob/v4.14/kernel/sysctl.c)

## H. RT-mutex 唤醒时的状态

24. **返回 `NULL`。** `RT_MUTEX_HAS_WAITERS` 是 `1UL`。`rt_mutex_owner()` 用 `READ_ONCE(lock->owner)` 读取字段，转成 `unsigned long`，返回 `(struct task_struct *)(owner & ~RT_MUTEX_HAS_WAITERS)`。当原值恰为 1，去掉标志位后的值为 0。见 `kernel/locking/rtmutex_common.h:115–122`、`kernel/locking/rtmutex.c:1069–1077`。[上游 v4.14 的 owner 定义](https://github.com/torvalds/linux/blob/v4.14/kernel/locking/rtmutex_common.h)

25. **就该函数的直接效果，树根非空，最左节点仍是 `&waiter->tree_entry`，`waiter->lock == lock`。** 第 1066 行摘的是 `current->pi_waiters` 中的 `pi_tree_entry`，锁自己的等待树保留该 waiter。`rb_root.rb_node` 指向原树根，单节点树中它与 `rb_leftmost` 相等，多节点树中题设无法确定根是哪一个。调用者释放 `wait_lock` 后，其他 CPU 可以修改等待树，仅凭“该 waiter 尚未运行”无法确定稍后观察到的两个指针值。见 `kernel/locking/rtmutex.c:345–352,875,982–984,1055–1091,1431–1432`、`kernel/locking/rtmutex_common.h:57–71`。

26. **`leftmost == true` 时，函数直接把最左缓存设为传入的 `node`。** 包装函数把 `&root->rb_leftmost` 传入 `__rb_insert()`。标志为假时，插入函数跳过此次赋值。若调用者把非最左节点误标为真，缓存就会与树的真实最小节点不一致，`rb_first_cached()` 会返回缓存中的节点。正常的 `rt_mutex_enqueue()` 在搜索路径第一次向右时就把标志设为假。见 `lib/rbtree.c:96–106,466–471`、`include/linux/rbtree.h:91`、`kernel/locking/rtmutex.c:289–308`。[上游 v4.14 的红黑树插入](https://github.com/torvalds/linux/blob/v4.14/lib/rbtree.c)

27. **[5] 会重读，[9] 返回 0，[7] 使用节点自身地址作空标记。**

    - **[5]** 尝试加锁失败后释放 `task->pi_lock`，执行 `cpu_relax()`，跳到 `retry`。再取得 `task->pi_lock` 后重新执行 `waiter = task->pi_blocked_on`。见 `kernel/locking/rtmutex.c:515–524,602–605`。
    - **[9]** 重新排队路径中，只有队首发生变化才调用 `wake_up_process()`。无 owner 时，无论是否唤醒，都执行 `raw_spin_unlock_irq(&lock->wait_lock)` 并返回 0。`task->pi_lock` 和 task 引用已在进入分支前释放。另一个 `!requeue` 路径也有 [9]，它直接解锁并返回 0。见 `kernel/locking/rtmutex.c:630–644,707–727`。
    - **[7]** 对传入的 `node = &waiter->tree_entry`，`RB_EMPTY_NODE(node)` 判断 `node->__rb_parent_color == (unsigned long)node`。已标为空就返回，否则摘除节点，`RB_CLEAR_NODE(node)` 将该成员赋为 `(unsigned long)node`。本树另外在重排时有 `CONFIG_HW_FUTEX_PI` 的 waiter 信息更新。见 `include/linux/rbtree.h:70–74`、`kernel/locking/rtmutex.c:311–319,678–705`。[上游 v4.14 的 PI 链重排](https://github.com/torvalds/linux/blob/v4.14/kernel/locking/rtmutex.c)

## I. 符号显示、链接与段

28. **本源码树没有 `kallsyms_show_value()`。** 实际的 `s_show()` 先跳过无名称的项，参考配置还启用了 `CONFIG_HUAWEI_HIDESYMS`，命中隐藏规则时直接跳过整行。其余项用 `%pK` 显示地址。`kptr_restrict` 的三个分支在格式化函数里，第 1383 行才有 `has_capability_noaudit(current, CAP_SYSLOG)`。上游 v4.14 和 v4.14.116 的 `s_show()` 也使用 `%pK`，本树多了隐藏名称的过滤。见 `kernel/kallsyms.c:631–659`、`lib/vsprintf.c:1359–1396`、defconfig 第 6756 行。[上游 v4.14 的 kallsyms](https://github.com/torvalds/linux/blob/v4.14/kernel/kallsyms.c) · [稳定版 v4.14.116 的 kallsyms](https://github.com/gregkh/linux/blob/v4.14.116/kernel/kallsyms.c)

29. **这四种格式都进入 `pointer()`，其中 `%pK` 调用 `restricted_pointer()`。** 参考树对 `%pK` 的判定如下。见 `lib/vsprintf.c:1349–1396,1842–1843,2195–2199`。

    | `kptr_restrict` | `%pK` 输出 |
    | --- | --- |
    | 0 | 按十六进制格式化传入的指针值。 |
    | 1 | 硬中断、正在处理软中断或 NMI 上下文输出 `pK-error`。普通上下文须同时具有 `CAP_SYSLOG`、有效 UID 等于真实 UID、有效 GID 等于真实 GID，才输出指针值，否则输出零。 |
    | 2 或其他未识别值 | 输出零。 |

    对非空指针，普通 `%p` 走默认十六进制分支。本树的 `pointer()` 没有单独的 `case 'x'`，`%px` 也走该默认分支。`%pS` 转给 `symbol_string()`，有符号信息时输出符号及偏移。上游 v4.14 把 `%pK` 检查直接放在 `pointer()` 的 `case 'K'` 内，本树拆成了辅助函数。见 `lib/vsprintf.c:669–689,1755–1779,1842–1843,1868–1876,2195–2199`。[上游 v4.14 的指针格式化](https://github.com/torvalds/linux/blob/v4.14/lib/vsprintf.c)

30. **同一次最终链接中，这几个映像内符号的链接时差值固定。** 链接脚本定义 `_text`、只读数据起点、`_sdata` 和 BSS 起点。KASLR 整体移动该映像时，共同位移在两符号相减时抵消。对 `R_AARCH64_RELATIVE`，启动代码第 739 行先把 `x23` 中的映像位移加到读出的 addend 上，再在第 740 行写入同样经过位移修正的槽位。包内缺配套 `System.map`，无法报告这一构建的数值差。见 `arch/arm64/kernel/vmlinux.lds.S:111,151,230–231,255`、`include/asm-generic/vmlinux.lds.h:377–379,1012–1015`、`arch/arm64/kernel/head.S:725–741`。[上游 v4.14 的 arm64 重定位](https://github.com/torvalds/linux/blob/v4.14/arch/arm64/kernel/head.S)

31. **影子表本身没有与 `_text` 的链接时差值。** 源码声明的是名为 `cfi_shadow` 的静态指针。影子表在 `update_shadow()` 中按页分配，随后通过 RCU 发布。参考配置给静态指针加了 `__wr` 标记，链接脚本将这类静态数据放入 `.prmem_wr_data`。这是指针变量的归属，表的存储由运行时分配。见 `kernel/cfi.c:47–74,195–219`、`include/linux/cache.h:34–46`、`include/asm-generic/vmlinux.lds.h:283–289,317–325`、`arch/arm64/kernel/vmlinux.lds.S:227`、defconfig 第 335–336、377、5527、5538 行。

    包内源码没有题称的 `__cfi_shadow` 声明。`__cfi_check` 是函数符号名，`CONFIG_CFI_CLANG` 启用编译器插桩，该开关本身不能确定最终 ELF 中存在同名前缀的独立输出节。此构建的静态指针与 `_text` 的具体差值、最终节名清单及其 `sh_flags` 无法从现有材料确认。`System.map` 记录符号值，`sh_flags` 属于 ELF 节头。本树的 `CFI_CLANG` 和 `CFI_CLANG_SHADOW` 是相对上游 v4.14 增加的配置。见 `include/linux/cfi.h:6–20`、`arch/Kconfig:698–713`、`Makefile:963–973`。[上游 v4.14 的架构配置](https://github.com/torvalds/linux/blob/v4.14/arch/Kconfig)
