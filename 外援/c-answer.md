# HMA-AL00/TL00 内核中 `mm_struct` 的生命周期与释放归因

在这份 Linux 4.14.116 衍生源码中，任务退出、最后一个地址空间使用者离开、`mm_struct` 归还 slab 缓存，以及缓存交还物理页，是四个可以发生在不同时刻的事件。父进程通过 `waitpid()` 得到子进程的终止状态时，子进程已经走过 `exit_mm()`，而其他持有者仍可能保有该 `mm_struct`。要把一次缓存释放归因给特定任务，还需要知道事件中的指针对应该任务的哪一次地址空间分配。依据见 `kernel/exit.c:851`、`kernel/exit.c:884`、`kernel/fork.c:1015`、`include/trace/events/kmem.h:124`。

**版本与证据。** 源码包为 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz`，SHA-256 为 `f2fd7d239844a7a52292860413664da9313a9b2d140d13c825a5e8121b078036`。下文路径均相对于包内的 `Code_Opensource/kernel/`。版本取自 `Makefile:9`，参考配置取自构建说明指定的 `arch/arm64/configs/merge_kirin980_defconfig`。该配置启用 SLUB、tracepoint 和事件跟踪，关闭 Kprobes 和函数跟踪。以下结论来自本地源码与配置文本，测试设备的实际配置、事件记录和耗时均未经实测。依据见 `README_Kernel.txt:18` 及该配置第 277–292、6621–6630 行。

## RQ1　退出路径在哪一层同步

1. **`exit_mm()` 对本次 `mmput()` 的调用是同步的。** 普通用户任务退出时，`exit_mm()` 为调度器仍在使用的 `active_mm` 执行一次 `mmgrab()`，清空 `current->mm`，进入 lazy TLB 状态，再调用 `mmput()`。若这次递减使 `mm_users` 从 1 变为 0，`mmput()` 在当前调用栈中执行完 `__mmput()` 才返回。同步调用仍可能睡眠。若其他线程共享该地址空间，或内核仍有临时使用引用，退出者可能只减一次计数，最终清理由最后一个使用者触发。依据见 `kernel/exit.c:497`、`kernel/exit.c:538`、`kernel/exit.c:548`、`kernel/fork.c:1055`、`kernel/fork.c:1361`。
2. **`mm_users` 整体占用一份基础 `mm_count` 引用。** 普通新建的 `mm` 两个计数均从 1 开始。`__mmput()` 在清理地址空间的过程中调用 `exit_mmap()`，末尾的 `mmdrop()` 归还这一份基础引用。对已初始化并交付使用的对象，普通 `mmdrop()` 只有在 `mm_count` 从 1 变为 0 时才直接执行 `__mmdrop()`。后者清理顶级页表和体系结构上下文，最后通过 `free_mm(mm)` 调用 `kmem_cache_free(mm_cachep, mm)`。这个缓存以 `mm_struct` 为名创建。另有初始化失败时直接 `free_mm()` 的回滚路径，因此缓存释放记录也可能来自从未交付给任务的对象。依据见 `include/linux/mm_types.h:405`、`include/linux/sched/mm.h:40`、`kernel/fork.c:845`、`kernel/fork.c:904`、`kernel/fork.c:967`、`kernel/fork.c:1027`、`kernel/fork.c:1049`、`kernel/fork.c:2465`。
3. **`waitpid()` 报告终止时，最后的结构体引用仍可能存在。** `do_exit()` 先执行 `exit_mm()`，随后执行 `exit_files()`、`exit_notify()`，最后进入 `do_task_dead()`。`wait_task_zombie()` 检查退出状态。调度器则在切换时把前一任务借用的 `active_mm` 交给 `rq->prev_mm`，在 `finish_task_switch()` 中归还。文件、驱动或异步工作也可能保有各自的引用。这里的 `waitpid()` 特指返回子进程 PID 且状态为正常退出或信号终止的情形。依据见 `kernel/exit.c:719`、`kernel/exit.c:851`、`kernel/exit.c:859`、`kernel/exit.c:884`、`kernel/exit.c:919`、`kernel/exit.c:1115`、`kernel/sched/core.c:3528`、`kernel/sched/core.c:3632`。
4. **内核树共有三个直接调用异步辅助函数的位置。** 两种辅助函数都在调用点递减计数，只有减到零才投递工作。区别在于 `mmput_async()` 推迟地址空间清理 `__mmput()`，`mmdrop_async()` 推迟结构体析构 `__mmdrop()`。依据见 `kernel/fork.c:1065`、`include/linux/sched/mm.h:46`。

| 直接调用位置 | 归还的引用及适用条件 |
| --- | --- |
| `drivers/android/binder_alloc.c:1019` | `binder_alloc_free_page()` 已用 `mmget_not_zero()` 取得临时使用引用，随后尝试获取 `mmap_sem` 写锁失败，调用 `mmput_async()`。成功分支在第 1004 行调用普通 `mmput()`。这是树中唯一直接调用 `mmput_async()` 的位置。 |
| `kernel/fork.c:429` | `free_signal_struct()` 遇到非空的 `sig->oom_mm` 时调用 `mmdrop_async()`。该引用由 `mark_oom_victim()` 取得，见 `mm/oom_kill.c:710`。 |
| `mm/xreclaimer/xreclaimer.c:198` | 厂商的 `xreclaimer_executor()` 归还队列持有的结构体引用。参考配置关闭 `CONFIG_HW_XRECLAIMER`，见 `mm/Makefile:112`、`arch/arm64/configs/merge_kirin980_defconfig:721`。 |

## RQ2　`/proc/<pid>/mem` 持有什么引用

**打开与释放。** `proc_mem_open()` 从 proc inode 查找任务，`mm_access()` 在访问检查下取得其当前 `mm` 的一份临时 `mm_users` 引用。取得非空 `mm` 后，`mmgrab()` 增加 `mm_count`，紧接着的 `mmput()` 还回临时使用引用。`__mem_open()` 把指针存入 `file->private_data`。题中的 `proc_mem_release()` 在这棵树里的实际函数名是 **`mem_release()`**，由 `proc_mem_operations.release` 注册，对非空指针调用一次 `mmdrop()`。依据见 `kernel/fork.c:1162`、`kernel/fork.c:1179`、`fs/proc/base.c:849`、`fs/proc/base.c:869`、`fs/proc/base.c:973`。

| 比较维度 | 任务结束 | 已绑定 `mm` 的 procfs 文件 |
| --- | --- | --- |
| `free_mm()` 的可能时刻 | 任务放下自己的使用引用。基础引用、调度引用和其他结构体引用各有归还点。 | 文件还持有结构体引用期间，目标对象不能归还缓存。文件最终释放时，若它恰好归还最后一份引用，`mem_release()` 可触发 `__mmdrop()`。 |
| 地址空间与复用 | 其他使用者可继续使用同一个地址空间。最后一份使用引用消失后，`__mmput()` 拆除用户映射。 | 文件自身不保留用户映射或其物理页。相同的用户虚拟地址数值可以出现在别的地址空间。`mem_rw()` 还须取得 `mmget_not_zero()`，计数已归零时，正常分配临时缓冲区后读写返回 0 字节。 |
| 结构体身份 | 单凭任务终止或 PID，无法判断旧 `mm_struct` 是否仍在，或其存储地址后来是否被复用。 | 文件绑定打开时的对象。即使目标 `execve()` 更换 `mm`，原文件仍指向旧对象。结构体引用有效期间，同一存储位置不能被重新分配给另一代 `mm_struct`。 |
| 其他引用 | 共享地址空间的使用者、`active_mm` 及驱动等按自己的生命周期归还引用。 | procfs 只是额外持有一份引用。目标任务仍走正常退出路径，文件释放也不能替其他持有者归还引用。 |

表中读写与更换地址空间的实现见 `fs/proc/base.c:890`、`fs/proc/base.c:907`、`fs/proc/base.c:939`、`fs/exec.c:1033`、`fs/exec.c:1045`。

**目标存在与继承。** 查找新任务的 proc 路径以该任务对 procfs 可见为前提。若 `proc_mem_open()` 在已有 inode 上找不到任务，它返回 `-ESRCH`。任务存在却已没有 `mm` 时，打开可成功，文件保存空指针。创建该子任务的普通 `fork()` 先复制文件表，随后才把新任务关联到 PID。因而这次复制只能继承当时已有的打开文件。通过新子任务自身 PID 首次打开的文件不可能出现在这次复制中，继承项则保留原有绑定。依据见 `fs/proc/base.c:851`、`fs/proc/base.c:873`、`fs/proc/base.c:899`、`fs/file.c:324`、`kernel/fork.c:1937`、`kernel/fork.c:2126`。

## RQ3　`fork()`、`clone()` 与文件引用传播

1. **普通用户任务的 `clone()` 有共享和复制两种文件表语义。** 有 `CLONE_FILES` 时，`copy_files()` 递增同一 `files_struct` 的引用计数。无该标志时，`dup_fd()` 新建文件表，对已安装的非空槽调用 `get_file()`。普通 `fork()` 使用复制语义，父子对应槽指向同一 `struct file`。继承一个 `mem` 描述符时，增加的是文件引用，目标 `mm_count` 的直接增量为 **0**。继承项可以推迟该文件最终释放。再次独立打开并成功绑定同一 `mm`，则另取一份结构体引用。子任务自身的地址空间由 `copy_mm()` 分别处理，`CLONE_VM` 表示共享，普通 `fork()` 通过 `dup_mm()` 创建自己的 `mm`。现有 clone 标志没有“创建空文件表”的选项，代码中的空指针分支处理原任务本来就没有文件表的情况。设计者的历史动机缺少包内材料。依据见 `include/uapi/linux/sched.h:11`、`kernel/fork.c:1361`、`kernel/fork.c:1369`、`kernel/fork.c:1402`、`kernel/fork.c:2349`、`fs/file.c:319`、`include/linux/fs.h:960`、`fs/proc/base.c:860`。
2. **该树没有 `close_range()` 系统调用，也没有供普通进程继续运行并一次关闭任意 fd 区间的通用内核接口。** arm64 原生表与 32 位兼容表均注册了单 fd 的 `close()`，全树中名为 `close_range` 的无线子系统字段与文件关闭无关。`O_CLOEXEC` 在打开时设置该 fd 的 close-on-exec 位，复制文件表时该位随之复制，成功执行新程序时由 `do_close_on_exec()` 处理。任务退出可以一次放下它的文件表引用，表的最后一个持有者离开时，内核遍历并释放表项。`unshare(CLONE_FILES)` 需要拆分共享表时仍调用 `dup_fd()`，保留现有表项。依据见 `arch/arm64/include/uapi/asm/unistd.h:20`、`include/uapi/asm-generic/unistd.h:183`、`arch/arm64/include/asm/unistd32.h:36`、`include/net/cfg80211.h:2591`、`fs/file.c:399`、`fs/file.c:423`、`fs/file.c:505`、`fs/file.c:616`、`fs/exec.c:1303`、`kernel/fork.c:2530`。
3. **`/proc/self/fd` 枚举改变查找成本，每个有效 fd 的关闭语义相同。** 对稳定文件表，设表容量为 `M=max_fds`，打开槽数为 `N`。本树的 `proc_readfd_common()` 在内核中逐槽扫描至 `M`，只为非空槽生成数字目录项。因而完整枚举仍有约 `M` 次槽检查和 `N` 个目录项的生成与传输成本。针对返回项的关闭约有 `N` 次单 fd 调用，而逐号遍历固定上界 `U` 约有 `U` 次系统调用，包括空槽。并发打开、关闭或复用 fd 时，整个目录枚举不能作为同一瞬间的快照。依据见 `fs/proc/fd.c:219`、`fs/proc/fd.c:235`、`fs/proc/fd.c:246`、`fs/open.c:1172`。
4. **未打开 fd 的失败查找是常数次表操作。** `__close_fd()` 获取 `files->file_lock`，检查 `fd >= max_fds`。范围内再读取一个数组槽，空槽与越界均解锁并返回 `-EBADF`。实际耗时受系统调用、锁竞争和缓存命中影响。只有有效槽才继续做表项清除和 `filp_close()`。文件最终的 `.release` 取决于最后一份文件引用，普通 `fput()` 路径还可能经 task work 或延迟工作执行 `__fput()`。依据见 `fs/file.c:593`、`fs/open.c:1145`、`fs/file_table.c:217`、`fs/file_table.c:293`、`fs/file_table.c:353`。
5. **是否传播取决于复制时该槽中是否已经安装文件。** 一个只预留了 fd 编号、尚未安装 `struct file` 的槽，在新表中会被清除。复制结束后再发生的文件表变化不会追溯到独立副本。`CLONE_FILES` 的参与者持续看到同一张表的变化。这个关系可以解释引用传播，无需假定不同任务的释放顺序。依据见 `fs/file.c:283`、`fs/file.c:319`、`fs/file.c:330`、`kernel/fork.c:1414`。

## RQ4　阻塞、信号与任务句柄

**等待期间。** 任务阻塞在普通的 `futex_wait()`、pipe 或 eventfd 等待路径时，仍持有原有地址空间使用引用。等待条件满足后，任务取得运行资格，恢复执行并检查结果或条件。普通唤醒本身没有退出语义。三种等待也没有共同的固定额外退出延迟。另一个容易混淆的细节是，私有 futex 的键只需内存屏障。在有 MMU 的构建中，只有 `FUT_OFF_MMSHARED` 键分支会另取一份结构体引用，并在释放键时 `mmdrop()`。依据见 `kernel/futex.c:435`、`kernel/futex.c:473`、`kernel/futex.c:1728`、`kernel/futex.c:2730`、`kernel/futex.c:2863`、`fs/pipe.c:114`、`fs/eventfd.c:237`、`fs/eventfd.c:301`。

**信号终止。** 信号投递先更新待处理状态，并按任务状态发出唤醒。`SIGKILL` 的唤醒范围包括可中断及带 `TASK_WAKEKILL` 标志的等待，纯不可中断等待仍可能延后响应。在 arm64 的信号处理路径中，目标任务处理致命信号后进入 `do_group_exit()` 和 `do_exit()`。投递者返回、目标变为可运行、目标执行 `exit_mm()` 是不同的时刻。普通同步原语被唤醒后还取决于任务接下来的行为，因此源码既不给出两条路径谁一定更快，也不给出多个任务的最终释放次序。依据见 `include/linux/sched/signal.h:360`、`kernel/signal.c:683`、`kernel/signal.c:1042`、`arch/arm64/kernel/signal.c:713`、`kernel/signal.c:2487`、`kernel/exit.c:942`、`kernel/exit.c:966`。

**不长期持有 `mm` 的任务句柄。** 此树的 arm64 ABI 没有 `pidfd_open()`、`pidfd_send_signal()` 或 `CLONE_PIDFD`。已打开的 **`/proc/<pid>` 目录 fd** 则可指向原任务的 PID 对象。目录 inode 通过 `get_task_pid()` 持有 `struct pid`，需要访问任务时再通过 `get_pid_task()` 临时取得任务引用，回收 inode 时 `put_pid()`。持有目录本身不增加 `mm_users` 或 `mm_count`。原任务消失后，旧目录不能凭相同的数字 PID 重新指向另一任务，也不提供 pidfd 的退出通知、信号发送语义。依据见 `include/uapi/linux/sched.h:8`、`arch/arm64/include/asm/unistd.h:46`、`include/uapi/asm-generic/unistd.h:739`、`fs/proc/base.c:2164`、`fs/proc/base.c:3576`、`fs/proc/base.c:3687`、`fs/proc/internal.h:101`、`kernel/pid.c:477`、`fs/proc/inode.c:41`。

**结构体持有者。** 包内内核源码有 **47 处直接调用 `mmgrab()`**，其中 26 处位于体系结构目录，逐点配对见附录。对普通用户任务，能跨越任务退出保有结构体身份的来源包括 procfs 打开文件、调度器借用的 `active_mm`、Binder 映射记录、Mali 驱动上下文、OOM 的 `signal_struct` 等。部分扫描器和驱动只在特定配置下存在。每份 `mmgrab()` 的效果都是增加 `mm_count`，单靠这一份引用不会阻止任务退出，也不会保留用户映射。临时引用是否实际延后 `free_mm()`，取决于它是否活过其他持有者。依据见 `include/linux/sched/mm.h:17`、`include/linux/mm_types.h:416`。

## RQ5　哪些观测可以支持单对象归因

**1. 对象身份。** `kmem:kmem_cache_alloc` 记录调用点、返回指针、请求大小、分配大小和标志。`kmem:kmem_cache_free` 记录调用点及对象指针。两者都没有缓存名、目标 PID 或分配代号。事件的公共 PID 是执行该代码的当前任务。例如，`dup_mm()` 可在父任务上下文中分配子任务的 `mm`，释放又可能发生在调度后的任务或工作线程上下文中。依据见 `include/trace/events/kmem.h:22`、`include/trace/events/kmem.h:124`、`kernel/trace/trace.c:2133`、`kernel/fork.c:1294`。

因此，题中“地址不复用＋事件配对＋完整观察窗口”**仍缺少目标任务与该次对象分配的可靠对应，以及调用点与目标缓存释放路径的对应**。有了独立确定的对象身份，一个可唯一归因的释放事件即可支持该对象经过缓存释放路径。如果论文还要断言对象槽此刻已可重新分配，须考虑该构建的分配器行为。这个事件没有成功状态字段，例如 SLUB 调试检查提前返回后，外层仍可发出事件。依靠事件配对重建身份时，要能排除窗口缺口、丢失事件和同址不同代的歧义。同一地址可以先后对应多个对象，只要有关的每一代都能可靠区分。若只有 PID、大小和相近时间，结论应停留在相关性。事件缺失也可能来自记录丢失。依据见 `mm/slub.c:3021`、`mm/slub.c:3104`、`mm/slub.c:3318`、`Documentation/trace/ftrace.txt:602`。

**2. 对象释放与页释放的先后。** 此树的 SLUB 在 `kmem_cache_free()` 中先调用 `slab_free()`，返回后才发出对象释放事件。如果**同一次调用**同步处置了包含该对象的 slab，并走到页释放跟踪点，`kmem:mm_page_free` 会在该次 `kmem:kmem_cache_free` **之前**发出。缓存也可以留住 slab，由后续操作交还页。页事件字段只有页帧号（PFN）和 order，触发位置在 `free_pages_prepare()` 前部，后面还有检查和页分配器操作。时间上相邻的页事件还可能来自用户页、页表或另一 CPU。因此看到这种先后顺序，仍不足以证明是目标对象所在的 slab 同步交还了页，更不能单凭该事件确认页已进入伙伴分配器。依据见 `mm/slub.c:1894`、`mm/slub.c:1947`、`mm/slub.c:3205`、`mm/slub.c:3318`、`mm/page_alloc.c:1145`、`mm/page_alloc.c:1390`、`include/trace/events/kmem.h:151`。

**3. 只读统计与已有调试信息。**

| 观测面 | 该版本实际提供的证据 |
| --- | --- |
| `/sys/kernel/slab/mm_struct/` | `slabs` 是 slab 数，`total_objects` 是这些 slab 的对象槽总容量。`partial` 是节点 partial 链上的 slab 数，`objects_partial` 是该链上各 slab 的 in-use 槽数之和。`cpu_slabs` 汇总 CPU 当前 slab 及实现所计入的 per-CPU partial slab。各属性分别读取，均无单个对象的标识。见 `mm/slub.c:5220`、`mm/slub.c:5283`、`mm/slub.c:5461`、`mm/slub.c:5562`。 |
| `/proc/slabinfo` | SLUB 的 `num_objs` 是总槽数，`active_objs` 按“总槽数减去节点 partial 链可见空槽数”计算。CPU 本地仍可分配的槽不一定在减项内，因此 `active_objs` 不能当作存活 `mm` 的精确数量。`active_slabs` 和 `num_slabs` 在此实现中同取 `nr_slabs`。根缓存的输出还会汇入适用的 memcg 子缓存统计。见 `mm/slub.c:6330`、`mm/slab_common.c:1292`、`mm/slab_common.c:1312`。 |
| 包内的 `slabinfo -X` | 工具读取 sysfs 中的 `slabs`、`objects`、`objects_partial`、`object_size`、`order` 等，计算总量并按大小和空间损耗排序。工具另读名为 `objects_total` 的属性，内核在这里导出的是 `total_objects`。缺失属性经 `get_obj()` 返回 0，`-X` 的主要计算使用 `objects` 等字段。输出没有新增对象或 slab 身份。见 `tools/vm/slabinfo.c:167`、`tools/vm/slabinfo.c:338`、`tools/vm/slabinfo.c:1203`、`tools/vm/slabinfo.c:1302`、`mm/slub.c:5568`。 |
| SLUB 调试 sysfs 与日志 | `alloc_calls`、`free_calls` 为只读属性，要求该缓存已经启用 `SLAB_STORE_USER`，否则返回 `-ENOSYS`。读取时实现先 `flush_all(s)`，再扫描可见对象的跟踪记录，按代码位置汇总。因此读取也会影响 CPU slab 状态，输出无法恢复每个对象的完整历史。若测试构建已为该缓存启用 `SLAB_TRACE` 并保留日志，日志能记录缓存名、对象和操作，比汇总项多了对象层证据。参考配置启用 `CONFIG_SLUB_DEBUG`，关闭 `CONFIG_SLUB_DEBUG_ON`，具体缓存标志仍属运行态事实。见 `mm/slub.c:1190`、`mm/slub.c:5013`、`mm/slub.c:5054`、`mm/slub.c:5696`、`arch/arm64/configs/merge_kirin980_defconfig:6529`。 |
| 页级信息与 debugfs | 参考配置支持 `/proc/kpageflags` 的 `KPF_SLAB` 位，只能说明给定页帧取样时属于 slab 类别。通用 SLUB 源码未提供按缓存列出每个对象或 slab 身份的 debugfs 目录，也未找到 `alloc_traces`、`free_traces` 这类文件。厂商的 HiSilicon SLUB 跟踪按调用地址计数，厂商 debugfs 中同名的 `slub` 测试项读取时只报告其开关状态。另有配置依赖的 `page_owner` 和 `kmemleak`，参考配置均关闭。见 `fs/proc/page.c:163`、`fs/proc/page.c:299`、`mm/hisi/slub_track.c:192`、`drivers/rphone/rmemleak/rmemleak.c:58`、`drivers/rphone/rmemleak/rmemleak.c:346`、`arch/arm64/configs/merge_kirin980_defconfig:6506`、`arch/arm64/configs/merge_kirin980_defconfig:6532`。 |

**4. Kprobes 和函数跟踪关闭时的结论强度。** 仍可用已编入且可读的静态 tracepoint 确认相应代码位置发出了事件。`workqueue:*` 中的入队和开始执行事件带工作项及回调函数，结束事件只有工作项，可支持某项工作进入或离开执行阶段。它们没有目标 `mm` 或引用计数值。slab 汇总量只支持缓存层变化，页事件只支持页释放路径，身份明确的对象事件才支持一次对象释放。在这些观测条件下无法逐次读出 `mm_users`、`mm_count` 的变化，也不能仅借工作队列活动认定某个任务的对象已经最终释放。依据见 `include/trace/events/workqueue.h:38`、`include/trace/events/workqueue.h:87`、`include/trace/events/workqueue.h:112`。

## 附录　RQ4 的 `mmgrab()` 调用点与归还点

统计单位是内核源码中实际写出的直接调用位置，覆盖各架构及条件编译分支。定义、声明、注释和经同一辅助函数进入的多个上层接口均不重复计数。表中归还位置按引用的持有者配对，跨函数移交的引用可能有多个正常归还分支。

### 通用内核、文件系统及驱动的 21 处

| 持有者 | 取得位置 | 归还位置或所有权转移 |
| --- | --- | --- |
| 退出任务的 `active_mm` | `kernel/exit.c:538` | 由上下文切换移交给 `rq->prev_mm`，见 `kernel/sched/core.c:3641`、`kernel/sched/core.c:3528`。 |
| 调度器为无用户 `mm` 的下一任务借用 `oldmm` | `kernel/sched/core.c:3634` | 借用者后来切出时归还，见 `kernel/sched/core.c:3528`。离线 idle 的归还见 `kernel/sched/core.c:6565`。 |
| 启动 idle 线程的 `init_mm` | `kernel/sched/core.c:7254` | 纳入上述 `active_mm` 生命周期。`init_mm` 是静态对象，见 `mm/init-mm.c:18`。 |
| futex 的 `FUT_OFF_MMSHARED` 键 | `kernel/futex.c:356` | `drop_futex_key_refs()` 在同一键类型分支归还，见 `kernel/futex.c:488`。 |
| procfs 打开文件 | `fs/proc/base.c:860` | `mem`、`environ`、`auxv` 均用 `mem_release()`，见 `fs/proc/base.c:977`。经同一取得点的 maps 类文件、pagemap 分别见 `fs/proc/task_mmu.c:318`、`fs/proc/task_mmu.c:1769`。无 MMU 的 maps 分支见 `fs/proc/task_nommu.c:301`。 |
| procfs 调整共享 `mm` 的 OOM 评分时的临时引用 | `fs/proc/base.c:1283` | 同函数在检查完共享者后归还，见 `fs/proc/base.c:1315`。 |
| userfaultfd 上下文 | `fs/userfaultfd.c:1947` | 最后一个上下文引用释放时归还，见 `fs/userfaultfd.c:165`。文件创建失败的归还见 `fs/userfaultfd.c:1952`。 |
| 内核线程借用地址空间的 `use_mm()` | `mm/mmu_context.c:30` | 更换时归还旧 `active_mm`，见 `mm/mmu_context.c:41`。`unuse_mm()` 清除 `tsk->mm` 后仍保留 `active_mm`，供后续替换或调度归还，见 `mm/mmu_context.c:59`、`kernel/sched/core.c:3528`。 |
| MMU notifier 注册 | `mm/mmu_notifier.c:308` | 两种注销分支分别见 `mm/mmu_notifier.c:416`、`mm/mmu_notifier.c:435`。 |
| OOM 受害任务关联的 `signal->oom_mm` | `mm/oom_kill.c:710` | `free_signal_struct()` 异步归还，见 `kernel/fork.c:429`。 |
| OOM 处理中的临时比较引用 | `mm/oom_kill.c:941` | `oom_kill_process()` 末尾归还，见 `mm/oom_kill.c:1003`。 |
| KSM 扫描槽 | `mm/ksm.c:2508` | 槽随退出、扫描或取消合并而移除时归还，见 `mm/ksm.c:2547`、`mm/ksm.c:2319`、`mm/ksm.c:973`。 |
| khugepaged 扫描槽 | `mm/khugepaged.c:426` | 退出或扫描端收走槽时归还，见 `mm/khugepaged.c:470`、`mm/khugepaged.c:1259`。 |
| 厂商 xreclaimer 队列 | `mm/xreclaimer/xreclaimer.c:147` | 队列执行线程异步归还，见 `mm/xreclaimer/xreclaimer.c:198`。 |
| Binder 的映射记录 | `drivers/android/binder_alloc.c:776` | `binder_alloc_deferred_release()` 归还，见 `drivers/android/binder_alloc.c:853`。这份长期结构体引用与 RQ1 中 shrinker 的临时使用引用各有归还点。 |
| Mali 上下文的 `process_mm` | `drivers/gpu/arm/bifrost-r18p0-01rel0/mali_kbase_context.c:152` | 上下文析构时归还，见 `drivers/gpu/arm/bifrost-r18p0-01rel0/mali_kbase_context.c:434`。 |
| Mali 导入用户缓冲区的记录 | `drivers/gpu/arm/bifrost-r18p0-01rel0/mali_kbase_mem_linux.c:1609` | 导入对象析构时归还，见 `drivers/gpu/arm/bifrost-r18p0-01rel0/mali_kbase_mem.c:2802`。 |
| AMD KFD 进程销毁中的额外引用 | `drivers/gpu/drm/amd/amdkfd/kfd_process.c:263` | 移交给 SRCU 回调 `kfd_process_destroy_delayed()`，见 `drivers/gpu/drm/amd/amdkfd/kfd_process.c:206`。 |
| i915 userptr 的 `i915_mm_struct` | `drivers/gpu/drm/i915/i915_gem_userptr.c:346` | 析构工作项内归还，见 `drivers/gpu/drm/i915/i915_gem_userptr.c:367`。 |
| HFI1 打开文件的私有结构 | `drivers/infiniband/hw/hfi1/file_ops.c:201` | 文件释放回调归还，见 `drivers/infiniband/hw/hfi1/file_ops.c:821`。 |
| KVM 虚拟机对象 | `virt/kvm/kvm_main.c:618` | 虚拟机销毁时归还，见 `virt/kvm/kvm_main.c:744`。创建回滚见 `virt/kvm/kvm_main.c:691`。 |

参考配置启用 FUTEX、Android Binder 和 Mali NORR，关闭 USERFAULTFD、KSM、透明大页、HW_XRECLAIMER、DRM、InfiniBand 和虚拟化。由此可区分该源码版本具有的调用点和 Kirin 980 参考构建可选入的路径。见 `arch/arm64/configs/merge_kirin980_defconfig` 第 252、263、683、687、721、3510、4474、4935、5011、6474 行，以及 `drivers/gpu/arm/Kbuild:38`。

### 体系结构目录的 26 处

这些调用取得的都是静态 `init_mm`，赋给启动或 idle 任务的 `active_mm`。普通调度切换的归还点是 `kernel/sched/core.c:3528`。支持相应 CPU 离线路径的平台还会经过 `idle_task_exit()` 的 `mmdrop()`。本机型对应的 arm64 入口见 `arch/arm64/kernel/smp.c:416`，归还见 `kernel/sched/core.c:6565`。Blackfin 的离线路径另有直接递减，见 `arch/blackfin/mach-common/smp.c:427`。这些位置涉及内核启动地址空间，普通用户的 `mm_cachep` 释放不应计入它们。

| 架构 | 直接调用位置 |
| --- | --- |
| arm64 | `arch/arm64/kernel/smp.c:262` |
| alpha、arc、arm | `arch/alpha/kernel/smp.c:148`、`arch/arc/kernel/smp.c:178`、`arch/arm/kernel/smp.c:376` |
| blackfin、hexagon、ia64 | `arch/blackfin/mach-common/smp.c:312`、`arch/hexagon/kernel/smp.c:166`、`arch/ia64/kernel/setup.c:1001` |
| m32r、metag、mips、mn10300 | `arch/m32r/kernel/setup.c:407`、`arch/metag/kernel/smp.c:350`、`arch/mips/kernel/traps.c:2238`、`arch/mn10300/kernel/smp.c:593` |
| parisc、powerpc、s390、score、sh | `arch/parisc/kernel/smp.c:281`、`arch/powerpc/kernel/smp.c:967`、`arch/s390/kernel/processor.c:81`、`arch/score/kernel/traps.c:343`、`arch/sh/kernel/smp.c:182` |
| sparc | `arch/sparc/kernel/leon_smp.c:97`、`arch/sparc/kernel/smp_64.c:130`、`arch/sparc/kernel/sun4d_smp.c:97`、`arch/sparc/kernel/sun4m_smp.c:63`、`arch/sparc/kernel/traps_32.c:454`、`arch/sparc/kernel/traps_64.c:2893` |
| tile、x86、xtensa | `arch/tile/kernel/smpboot.c:164`、`arch/x86/kernel/cpu/common.c:1689`、`arch/x86/kernel/cpu/common.c:1747`、`arch/xtensa/kernel/smp.c:142` |

**直接修改计数的来源。** “47 处”回答的是命名辅助函数的调用数。如果研究对象扩展到全部 `mm_count` 来源，还须计入初始化和直接的原子递增。例如 userfaultfd 的 fork 分支直接递增 `ctx->mm->mm_count`，Mali GMC 也有直接递增与归还。个别其他架构驱动有相同写法，Mali 用户缓冲区中的旧内核兼容分支则与 4.14 的 `mmgrab()` 分支互斥。依据见 `kernel/fork.c:904`、`fs/userfaultfd.c:694`、`fs/userfaultfd.c:165`、`drivers/gpu/arm/bifrost-r18p0-01rel0/platform/hisilicon/gmc/mali_kbase_gmc.c:341`、同文件第 299 行、`drivers/misc/cxl/context.c:354`、`drivers/vfio/vfio_iommu_spapr_tce.c:129`、`drivers/gpu/arm/bifrost-r18p0-01rel0/mali_kbase_mem_linux.c:1606`。
