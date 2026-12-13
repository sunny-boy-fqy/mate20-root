# 发现：不依赖 slide 的内核静态指针泄漏（HLK v4 "capture"），已在 QEMU 验证

日期 2026-12-13，来源：本地 `refs/ghostlock-hlk-al00/`（HONOR 9X HLK-AL00，
HarmonyOS 2.0.0 / kernel **4.14.116** 的同类零 slide 链），已在本机离线构建内核上实测。

## 1. 机制（为什么以前认定不可行是误判）

我们此前只用了 **ownerless** 路径：`src/glstage.c:142` 把 fake lock 的 `owner` 置 0，
于是 `rt_mutex_adjust_prio_chain()` 的 `[9]` 直接 `return 0`，永远走不到 `[10]/[11]`；
我们观察到的"页里只被改 wait_lock/waiters/rb_leftmost、owner 恒 0"就是这条路径。
把 `lock->owner` 设成页内 fake task 后：

```
kernel/locking/rtmutex.c:661-760   [9] !rt_mutex_owner(lock) -> return 0 (ownerless 到此为止)
                                   [10] task = rt_mutex_owner(lock)         <- fake task
                                   [11] waiter == rt_mutex_top_waiter(lock)
                                        -> rt_mutex_adjust_prio(task)
kernel/locking/rtmutex.c:356-364   rt_mutex_adjust_prio(p): pi_task = top pi waiter->task
                                        -> rt_mutex_setprio(p, pi_task)
kernel/sched/core.c:4783/4790/4796 rt_mutex_setprio(): p->sched_class = &{rt,fair,dl}_sched_class
```

三个 `sched_class` 都是**内核镜像里的静态符号**；`p` 是页内 fake task，
于是内核自己把一个 `链路 = link_time + slide` 的指针写进我们可控/可读的页。
这推翻 notes/CURRENT-STATE.md §4.4 "没有任何路径把内核指针写进可控页"的前提
（那条只排查了 ownerless 分支与 task 指针，`sched_class` 回写没有被测到）。

## 2. 本机验证（模块直调，真内核代码路径）

`work/diag/capmod/capmod.c`：module 用 `kallsyms_lookup_name` 取
`rt_mutex_setprio` / `rt_sched_class` / `fair_sched_class`，在一张
`__get_free_page()` 的假 task_struct 上调用，字段偏移全部 `offsetof()` 自同一构建。
initramfs：`work/diag/capmod/initramfs.cpio.gz`，module 由 `/exploit`（root）`init_module()` 装入。

`work/logs/capmod-r1.log`（pi_task=NULL 分支）与 `work/logs/capmod-r3.log`：

```
CAPMOD: offs usage=40 cpu=284 on_rq=316 prio=320 normal=328 class=336 pilock=2420 piw=2432 pil=2456
CAPMOD: A after class=ffffff96085cdca0 want_rt=ffffff96085cdca0 prio=50 OK=1
CAPMOD: B after class=ffffff96085cdca0 want_rt=ffffff96085cdca0 prio=40 pi_top=ffffffcb376fd400 OK=1
```

A：pi_task=NULL（空 pi_waiters）→ 写法 = `&rt_sched_class`；B：pi_task=fake donor(prio 40)
（模拟 walk 里 `rt_mutex_enqueue_pi` 之后的 `task_top_pi_waiter(p)->task`）→ 同值、无 oops。
`rt_sched_class` 运行时值减离线构建 System.map 的 `ffffff80095cdca0`：
slide = 0x17e9400000 / 0x15ff000000（两次启动不同，均 **2MB 对齐且在 128G 窗口内**）。

## 3. HMA-AL00 需要的常量（同源构建/设备 kallsyms）

- 设备符号（`work/ota/Image-hma.kallsyms`，链接时）：`rt_sched_class=0xffffff800a35b430`、
  `fair_sched_class=0xffffff800a35af30`、`dl_sched_class=0xffffff800a35b4f8`、
  `init_cred=0xffffff800b3d4060`、`core_pattern=0xffffff800b4091d0`、
  `ashmem_misc=0xffffff800b6ef940`、`elf_format=0xffffff800b408eb8`、`init_user_ns=0xffffff800b3d2510`
- task_struct 偏移（离线构建 DWARF，设备 config 与离线构建的差异只有
  LTO/CFI/MODULE_SIG/TEE/EIMA/GATOR，均不影响结构体布局）：
  usage 0x28、on_cpu 0x118、cpu 0x11c、on_rq 0x13c、prio 0x140、normal_prio 0x148、
  sched_class 0x150、pi_lock 0x974、pi_waiters.rb_root 0x980 / rb_leftmost 0x988、
  pi_top_task 0x990、pi_blocked_on 0x998、real_cred 0x8a0、cred 0x8a8、pid 0x6f0
- mm_struct（供备选方案）：binfmt 0x2c8(712)、user_ns 0x320(800)、exe_file 0x328(808)、pgd 0x40
- `CONFIG_HW_FUTEX_PI` 的 `is_hw_futex_pi_enabled()` 需要 `SUPPORT_FUTEX_PI|USER_SPACE_ENABLE`
  两位（`kernel/futex.c:4215` 只置前者），默认 **关闭**；设备上该 sysctl 被 SELinux 拒读。
  因此 `rt_mutex_mix_prio_equal()` 走简单分支（`prio==p->prio && !dl_prio`），
  只需让 fake task 的 `prio != normal_prio`；`task_top_pi_waiter` 传进来的 waiter 不会被解引用。

## 4. 与现有链的拼接（下一步工作，尚未在 QEMU 端到端跑）

1. KernelSnitch 泄漏 mm（已有）；2. 无权限 groom/回收 32K 页 S（已有，QEMU 4/7 命中）；
3. **capture 一笔**：fake lock 的 owner = 页内 fake task，`[7]` 的 rb_erase 写入目标先设成
   S 内的安全地址（**不需要 slide**），walk 进 [10]/[11] 后内核把 `&rt_sched_class`
   写到 S+FT+0x150；`recv(MSG_PEEK)` 读回 → slide = leaked - 0xffffff800a35b430（校验 2MB 对齐）；
4. 有 slide 后用已经验证过的五笔写（`notes/EVIDENCE.md` 九·十四补）：
   `random_table[5].data=mm+0x318` 读 boot_id 取活子进程 task → hkip uid/gid 位 →
   real_cred/cred = init_cred → 子进程 uid 0 写 proof。
   注意 walk 需要多把 fake lock（HLK v4 用 6 把，0x500 起 stride 0x80），我们的
   glstage 页面布局要按此扩展而不是复用单锁 —— 这是纯工程移植，机制已被上面验证。

## 5. 备选（未验证）：fake `mm->exe_file` + d_path 任意读

已知 mm 地址后，把 `mm->exe_file`（0x328）写成一页内 fake `struct file`（f_path @0x10、
f_count @0x38），其 `f_path.dentry` 指向页内 fake dentry（d_parent=根 dentry、d_name.name=目标
地址、d_name.len=N，d_hash.pprev 非 0 避免 "(deleted)"），fake mount 的 mnt_parent 指向自身。
`readlink("/proc/self/exe")` -> `do_proc_readlink()` -> `d_path()` -> `prepend_name()` 会把
目标地址的字节 memcpy 进用户缓冲（遇 0 字节截断）。用 6 个 dentry 读同一个 8 字节指针的
0..5 偏移即可重建指针 → 读 `mm->binfmt`(= &elf_format，静态) 得 slide。
风险：`proc_exe_link()` 里 `path_get()` -> `mntget()` 是 `this_cpu_add(mnt->mnt_pcp->mnt_count)`
（fs/namespace.c:176），fake mount 需要**合法的 per-cpu 指针**，否则写到随机地址 → oops；
未经实测，仅作机制备选。
