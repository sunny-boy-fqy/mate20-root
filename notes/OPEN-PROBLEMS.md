# 未解问题

> 状态见 [CURRENT-STATE.md](CURRENT-STATE.md)，证据见 [EVIDENCE.md](EVIDENCE.md)。
> 本文只写"还不知道什么"和"怎么验"。源码根：`build/Code_Opensource/kernel/`。
>
> **★ 2026-12-19 摘要**：§1–§3 的问题（无特权丢弃目标 slab、`.bss` 路线第一笔写、
> 真机符号地址）**已在 QEMU 上全部解决并在真机验证一次**（R8 真机全链成功，
> `EVIDENCE §九·三十五`）；下文 §1–§3 保留为过程记录。**当前真正未解的是 R8 残余
> R8-R1..R8-R8**（waiter 覆盖不可完全消除、FIQ/EL1 IRQ/`prev==next` 无计数、
> capture 物理归属、memhold/zram 漂移、core_ctl 依赖 readback 等），详见
> `work/diag/DEVICE-FIX-PLAN-R8.md` §3/§8.4 与文末 §6。

---

## 1. ★ 完整流水线里无法无特权丢弃目标 slab

### 已知

- 机制在独立探针里成立：`work/logs/groom2-r5.log`，`42 slabs → 41`、
  `1512 → 1476`（正好 36 个对象），全程无 `shrink`。
  配方四步：冻结 → 24 块对齐满 slab 各释放一个对象（第 15 次插入触发 drain，
  此时目标页仍非空，被 `add_partial` 到 node 链表）→ 立刻放空目标页 →
  `__slab_free` 走 `!new.inuse && n->nr_partial >= s->min_partial` → `discard_slab()`。
- 在完整流水线里 61 块中有 52 块被丢，但目标块从不被丢：
  `work/diag/near-r1.txt`（`S±0x40000` 内找不到 marker）、
  `work/diag/mmref-r4.txt`、`r5.txt`（`36/36` 个槽位的 `task_size` 完好）。
- 四次机制性修正均零效果：leaker 退出前 re-pin、对齐 seed 波、
  drain 后立刻放空、波次释放挪到 spray 之前。

### 已证实：冻结页在 drain 之前被“下一次需要新 slab 的分配”摘走

链是**头插**，drain 判定用的是**插入之前**的链头计数（`mm/slub.c:2476`、`:2499`）：

```c
oldpage = this_cpu_read(s->cpu_slab->partial);
if (oldpage) {
        pobjects = oldpage->pobjects;
        if (drain && pobjects > s->cpu_partial) {   /* 严格大于，且新页还没算进去 */
                unfreeze_partials(s, this_cpu_ptr(s->cpu_slab));
                oldpage = NULL; pobjects = 0;
        }
}
pobjects += page->objects - page->inuse;
page->pobjects = pobjects;
page->next = oldpage;                                /* 头插 */
```

而 `___slab_alloc()` 需要新 slab 时会**弹出链头**（`mm/slub.c:2828-2831`）：

```c
if (slub_percpu_partial(c)) {
        page = c->page = slub_percpu_partial(c);
        slub_set_percpu_partial(c, page);            /* c->partial = page->next */
        goto redo;
}
```

被弹出的页仍旧 `frozen == 1`；等 CPU 的 freelist 用尽、`get_freelist()` 读到
`page->freelist == NULL` 时才 `new.inuse = objects; new.frozen = 0`，变成
“真满、不在任何链上”。此后任一释放又满足 `prior == NULL && was_frozen == 0`，
重新冻结并回到链头。

⇒ **冻结页在“下一次需要新 slab 的分配”时会被摘走，drain 再也看不到它。**
这解释“独立探针成功、完整流水线 6 轮全败”的分界。

另一条同样重要的结论（问 11）：**页处于 `frozen` 时，它的释放完全不碰链表**——
`mm/slub.c:3123` 的 `((!new.inuse || !prior) && !was_frozen)` 为假，`n` 保持
`NULL`，`3172` 直接返回。所以冻结页只有两条出路：被 drain（`2430`）解冻，
或被摘成 `c->page` 后经 `deactivate_slab()`（`2316`）处理。

### 证据（P0，已完成）

`work/logs/g2-base-r1.log` vs `work/logs/g2-steal-r1.log`：同一构建、同一配方，
后者在冻结之后 drain 之前 fork 72 个进程（强制 72 次 `mm_struct` 分配）。

| 观测 | 不插分配 | 插 72 次分配 |
|---|---|---|
| 冻结后 `cpu_slabs` | 2 → 3 | 2 → 3 |
| 插分配后 | — | 3 → **2（−1）**，`slabs 42→43` |
| 放空目标页后 | **`slabs 42→41`** | **`slabs 43→43`，不丢** |

`cpu_slabs` 那 −1 没有任何插入配合，只能是被 `new_slab:` 从链头弹出。

### 修法（P1，已完成并验证）：把窗口压到一次 push

drain 阈值是“插入前链头 `pobjects > 13`”，新页在 drain 之后才算进去。所以：

1. **先把链预填到 13 次 push**（目标页此时是满页、不在任何链上，不受影响）；
2. 杀掉 leaker —— 这是第 14 次 push：目标页被插到链头，`pobjects = 14`；
3. **紧接一次 push**（释放另一块满 slab 的一个对象）—— 此时 `oldpage->pobjects
   = 14 > 13`，`unfreeze_partials()` 当场遍历整条链，目标页被解冻并
   `add_partial()` 到节点链；
4. 立刻放空目标页 —— 最后一次释放走 `3175`，`nr_partial` 已 ≥ 15，丢弃。

这样“冻结 → drain”之间只剩**一次 `kill + waitpid`**，把被摘走的窗口压到最小。
原来的做法要等 14 次 push，窗口大得多。

**实测（`work/logs/g2-prefill-r1.log`，预填 13 次）：**

```
after prefill                    slabs=42 total=1512  cpu_slabs=15
target frozen (one below drain)  slabs=42 total=1512  cpu_slabs=16
after the single push (drain)    slabs=42 total=1512  partial=490  cpu_slabs=3
after emptying the target        slabs=41 total=1476   ← 丢弃
```

三次运行里“填满 40 块之后 `cpu_slabs` 都是 2”，所以预填次数可当常数用；
若不想读 `cpu_slabs` 自校准，直接固定 13 即可。

### 第 1 次搬进 exploit：窗口仍然太宽（`gl-ns-r8.log`）

预填与 drain 的计数都对上了，但目标页仍未被丢：

```
prefill: 13 push(es) on cpu 2 before the freeze
DIAG after leak close:        total=1656 slabs=46 partial=0  objects_partial=0    cpu_slabs=16
drain push(es)=2 after the freeze (kept tight)
DIAG after target emptied:    total=1656 slabs=46 partial=14 objects_partial=490  cpu_slabs=4
```

`objects_partial` 从 0 涨到 490（约 14 页 × 35），说明 drain 确实发生了；
但 `total` 一个都没减——目标页不在被 drain 的那条链上。

原因：**冻结发生在 `drop_active_mm()` 里面**（它才是最后一次 `mmdrop` 的执行者），
而当时 `drop_active_mm()` 是在 leaker 死后调用的，后面还跟着 `usleep`、
一次 `report_mm_cache()` 和 40 轮串行 churn，最后才 push。这中间隔了好几秒，
足够被任意一次“需要新 slab 的分配”把链头摘走。

### 第 2 次：把 churn 移到 leaker 死之前（`gl-ns-r9.log`）——仍然不丢，但拿到了判据

```
borrows churned before the kill
prefill: 13 push(es) on cpu 2 before the freeze
DIAG after leak close:  total=1620 slabs=45 partial=0 objects_partial=0 cpu_slabs=15
drain push(es)=2 after the freeze
DIAG after target emptied: total=1620 slabs=45 partial=14 objects_partial=490 cpu_slabs=3
```

独立探针里的对照是：预填 13 之后**冻结会让 `cpu_slabs` +1**（15 → 16），
这里 kill 完却仍是 **15**——**冻结根本没落在 cpu2 的链上**。

原因：`sched_setaffinity(leak.pid)` 只改线程组组长，而 leaker 是带
`KS_THREADS(1024)` 个堆线程的进程。那些线程在各 vCPU 间迁移，任何 CPU 在
该 mm 仍是 current 时切到内核线程，就会 `mmgrab` 一份 `active_mm`——
多一份 `mm_count`。最后一次 `mmdrop` 落在哪个 CPU，`free_mm()` 就在哪个 CPU
执行，冻结也就落在那个 CPU 的链上。

**修法**：kill 之前遍历 `/proc/<leak.pid>/task/*`，把**每一个 tid** 的亲和性
都设到 groom CPU（`pin_threads()`），让整个进程（包括最后退出）都留在 cpu2。

### 第 3 次：不再依赖 mm 的释放来冻结（`gl-ns-r11`）

r9/r10 的 `cpu_slabs` 在 kill 之后始终是 15（预填 13 + 原有 2），
说明**冻结从没落在 cpu2 的链上**——把 1025 个线程全部 pin 到 cpu2 也没用。
根因是冻结由 `free_mm()` 执行，而它由**最后一次 `mmdrop`** 触发，
那个 CPU 不可控。

所以换掉这个依赖：**用目标 slab 里我们自己的一个对象来冻结它**。
目标 slab 是满的（`boundary` + 34 个 `pre` + leaker），在 cpu2 上杀掉
`pre[0]`，这次释放就是该 slab 的"满 → 部分"转换，`put_cpu_partial()` 必然
在 cpu2 上执行。之后 leaker 的 `free_mm()` 只是往一个**已冻结**的页上加一个
空闲对象：`mm/slub.c:3123` 的 `!was_frozen` 为假 ⇒ `n` 保持 `NULL` ⇒
`3172` 返回，完全不动链表。

新顺序：`预填 13 → 杀 pre[0] 冻结（第 14 次 push）→ 杀 leaker → churn 掉
active_mm → 1 次 push 触发 drain → 放空`。

### 第 4 次：冻结终于"发生"了，但没进链（`gl-ns-r12`/`r13`）

r12 加了 `pre[0]` 冻结后，打印出 `target slab frozen by pre[0]`，但
`cpu_slabs` 在冻结前后**没有 +1**（r13：`after freeze cpu_slabs=15`，
`objects_partial=0`），drain 之后 `objects_partial` 仍是 490 且放空不减。

原因：`pre[0]` 的 `mm_struct` 并没有被释放。父进程还开着
`/proc/<pre[0]>/mem`，而 `proc_mem_open()` 做过 `mmgrab()`——杀任务只把
`mm_users` 归零，对象还被那份 `mm_count` 持有。**必须先关掉那个 fd 才是真正的释放**，
而且要在 groom CPU 上关，冻结才会落在这条链上。

（这正是原代码在"seed/pre free"那一步做的 `kill` + 逐个 `close` 的原因；
我插的冻结只做了 `kill`，漏了 `close`。）

### 第 5 次：关了 mem fd，仍然没有冻结（`gl-ns-r15`）

冻结行打印了，`close(pre[0].mem_fd)` 也做了，但 `cpu_slabs` 依然是 15、
`partial` 依然是 0——**没有发生"满 → 部分"转换**。

在独立探针里，这一步是必然发生的（`g2-prefill-r1`：冻结后 `cpu_slabs` 15→16）。
两者唯一的区别是探针的目标 slab 是**确定满的**（boundary + 35 个对象全存活），
而流水线里的目标 slab 可能并不是满的：只要它已经有空闲对象，
`__slab_free()` 的 `!prior` 为假、`!was_frozen` 为真但 `(!new.inuse || !prior)`
整体为假 ⇒ `n` 保持 `NULL`，既不冻结也不进任何链表。

**下一轮的判据**：先做一次"冻结探针"——在目标 slab 里释放一个对象，
看 `cpu_slabs` 是否 +1。若没有 +1，就说明 slab 不满，要先修填充顺序
（`boundary` → 34×`pre` → leaker 这 36 个必须都落在同一块 slab 里，且没有多余的
`post`/其它对象混进来）。

### 第 6 次：定位到"close fd 并不释放对象"（`gl-ns-r18`）

在同一时刻做四类释放，只看 `cpu_slabs`：

| 释放的对象 | 有没有 `/proc/<pid>/mem` fd | `cpu_slabs` |
|---|---|---|
| `pre[0]` | 有（杀后 close） | 15 → 15（**无变化**） |
| `pre[1]`、`pre[2]` | 有（杀后 close） | 15 → 15 |
| **wave 子进程** | **没有** | **15 → 16（+1）** |
| `post[0]` | 有（杀后 close） | 16 → 16 |

⇒ 冻结机制本身是好的（wave 那一次立刻 +1），**问题在于带 fd 的那条释放路径
根本没有释放对象**。合理成因：fd 被后来的 fork 继承——994 个 wave 子进程
各自继承了一份 `pre[i]` 的 mem fd，于是 `mm_count` 一直不为 0，close 父进程
那一份也不够。这和本项目第 28 轮"子进程继承 /proc/<pid>/mem 导致回收不掉"是
同一个坑，只是这次踩在冻结这一步。

**修法**：`GL_NO_SHRINK` 下目标 slab 的子进程用 `start_sleeper_nofd()`
（只 fork、不 open `/proc/<pid>/mem`），杀即释放。旧的 shrink 路径仍用带 fd 的版本。

### 第 7 次：目标页还差最后 1 个对象（`gl-ns-r19`）

改用 no-fd 的 `pre`/`post` 之后，"放空"这一步终于**动到了目标页**：
`objects_partial` 从 488 掉到 456（正好 −32 = 34 个 `pre` 减去已释放的 3 个，
再加 `boundary`）。但 `slabs` 仍是 45 —— 页里还剩 **1 个对象：leaker 的 mm**。

原因同一条：`start_ksnitch_child()` 给 leaker 打开了 `/proc/<pid>/mem`，
而**之后 fork 的 994 个 wave 子进程都继承了这个 fd**，`mm_count` 永远不为 0，
leaker 的 `mm_struct` 也就永远不释放。杀 leaker、关父进程那一份 fd 都不够。

**修法**：`GL_NO_SHRINK` 下 leaker 也不开 mem fd（`process->mem_fd = -1`）。
drain 路径本来就用"杀进程"释放，不需要那个 fd。

### 一个尚未解决的细节：冻结可能不落在 groom 的 CPU 上

`free_mm()` 由**最后一次 `mmdrop`** 执行，也就是由“最后一个借用过该 mm 的 CPU”
在 `finish_task_switch()` 里执行，所以冻结落在哪条 per-CPU 链上，取决于谁最后
放掉借用。之前的 `drop_active_mm()` 同时给 8 个 CPU 各起一个 yielder 线程，
最后一次 drop 落在哪个 CPU 是随机的——这也是为什么“drain 在 cpu2”经常看不到目标页。

当前改法：`drop_active_mm()` 改成**逐个 CPU** 串行 churn，顺序 0,1,3,4,5,6,7,2
（groom CPU 放最后），使最后一次 drop 落在 cpu2。若仍不成立，退路是
**每个 CPU 都放一个 drain agent**：预填每个 CPU 的链（每个 push 的解冻任务
` sched_setaffinity` 到该 CPU 后再杀，保证 push 落在该 CPU），冻结发生后
每个 CPU 各补 1~2 次 push；哪个 CPU 拿到了冻结，它的链就在那一刻 drain。

### 还差什么

把这条顺序搬进 exploit：把原来的“冻结 → 14 次 push → drain”改成
“预填 13 → 冻结 → 1 次 push → drain → 立刻放空”，同时保证冻结之后
drain 之前本进程**不再 fork**（`drop_active_mm` 之类的线程要在冻结前做完）。

## 2. `.bss` 路线：第一笔写的前置条件未解决

### 已知

`rt_mutex_adjust_prio_chain()` 在 dequeue 之前**无条件**取队首：

```c
/* kernel/locking/rtmutex.c:678-681 */
prerequeue_top_waiter = rt_mutex_top_waiter(lock);
/* [7] Requeue the waiter in the lock waiter tree. */
rt_mutex_dequeue(lock, waiter);
```

而 `rt_mutex_top_waiter()`（`kernel/locking/rtmutex_common.h:62-70`）读的是
`lock->waiters.rb_leftmost`，`rb_entry()` 的成员是偏移 0 的 `tree_entry`：

```c
w = rb_entry(lock->waiters.rb_leftmost, struct rt_mutex_waiter, tree_entry);
BUG_ON(w->lock != lock);
```

⇒ 把一个 `rb_leftmost == NULL` 的全零页当 `lock` 用，会在 `:678` 直接读
`0x38` 崩掉。**"零页 + 一次平写"不成立。**

### 要解决的设计问题

第一笔写必须在一个已经满足
`lock->rb_leftmost == &waiter->tree_entry && waiter->lock == lock`
的锁上完成。可选方向：

1. 第一笔骑在我们自己 futex 的**真锁**上（地址未知，需要泄漏或推出来）；
2. 用某次写同时建立这一对关系（参考实现的两段式 stamp：一个 slot 内做两笔写，
   `STAMP_TWO_PHASE`，见 `refs/ghostlock-414-arm64/src/rootchain.c`）；
3. 找一处静态数据，其现存字节天然满足这一对关系。

### 怎么验

先读 `refs/ghostlock-414-arm64/src/rootchain.c` 的 `stamp_prepare()` 与
`stamp_once()`，把两段式的顺序抄成注释，再在 QEMU 里只验"零 groom 的一笔指针写"
（`T = &random_table[5].data`、`pc = empty_zero_page` → boot_id 变全零）。

---

## 3. ★ 真机符号地址（要求 (b)）——侦察后确认：所有常规来源被封

设备只读侦察（[DEVICE.md §五·补三](DEVICE.md)）：`/proc/kallsyms`、
`/proc/sys/kernel/kptr_restrict`、`dmesg`、`/proc/iomem`、`/proc/timer_list`、
`/proc/sched_debug`、`/proc/vmallocinfo`、`/proc/self/stack`、`/proc/slabinfo`、
`/sys/kernel/slab/mm_struct/*` **全部 Permission denied**；`/proc/modules` 地址列全 0。
能拿到的只有 KernelSnitch 的 `mm_struct` 堆地址与 `boot_id`；arm64 的线性映射与
内核镜像各自随机化，堆地址推不出镜像 slide。

### 已排除：`fdleak` 的栈回溯 ioctl（实测 EACCES）

设备上实测：`/dev/hwlog_exception` 可以 open（三种模式都行），但
`LOGGER_GET_LOG_BUF_SIZE`、`FDLEAK_ENABLE`(wp=2..6)、`FDLEAK_GET_STACK`
全部返回 `EACCES`——SELinux 在驱动之前就拒了。同机 `/dev/ashmem` 的 ioctl 能到
驱动（`ENOTTY`），说明不是全局禁止，而是这个节点的标签。

⇒ 这条路作废。**同时它暴露了一个更严重的问题**：现有载体的
`ERECOVERY_WRITE_EVENT`(`0xad01`) 在同一个节点上，若策略也按 `ioctlcmd`
拒掉，真机上就没有"把 1288 字节拷进内核栈"的手段了。见下面第 5 条。

### 原候选（源码级，已被上面的实测否掉）：`fdleak` 的栈回溯 ioctl

`FDLEAK_ENABLE_WATCH` / `FDLEAK_GET_STACK`（`_IO(0xAC,1/3)`）经
`/dev/hwlog_exception` 可达，`fdleak_check_parameter()` 只校验 magic 与 pid，
`fdleak_process_onoff()` 没有 capability 判定，`GET_STACK` 直接返回内核栈回溯的
地址数组。这条路径若在真机上可用，就给出内核 **text** 地址。

### 但 text 地址本身解不出 slide

本构建 LTO+CFI，函数在镜像内的链接时偏移与我们的 gcc 构建不同，
`地址 = 基址 + 偏移 + slide` 中偏移未知。要用它必须先有**设备内核的链接时偏移**：

1. 弄到设备的 `Image` / `System.map`（目前没有）；
2. 或用 clang 9 + LTO + CFI 按 `merge_kirin980_defconfig` 复现构建
   （可行但重：需要 Android prebuilt clang 与一次完整 LTO 构建）。

在拿到其中一样之前，(b) 无法闭合。

## 3·补、一条不需要任何静态符号的候选路线（未验证）

现有写原语的目标地址可以是**已经知道的堆地址**，不需要静态符号：

1. 泄漏给出 `mm`；回收后我们拥有页 `S = mm & ~0x7fff` 的全部内容。
2. 写 `*(&mm->exe_file) = S + off`（目标 `mm+0x328` 是已知堆地址），
   把一个完全由我们构造的 fake `struct file` 装进 `S`。
3. `/proc/self/exe` 的 `readlink` 走 `d_path(&file->f_path)`，沿 dentry 链把名字
   拷进用户缓冲；把 `d_name.name` 指到任意内核地址，就**把该地址起的内存当字符串
   读回用户态**——一次写 + 一次 `readlink`，最多几百字节 ⇒ **任意内核读**。
4. 有了任意读就绕开 `kallsyms`：在**线性映射**里按内容扫描，
   `struct ctl_table` 里有 `"boot_id"` 字符串，据此定位 `random_table[5].data`
   的线性别名。线性别名与镜像虚拟映射指向同一物理页，写别名等同写符号。
5. 之后 `boot_id` oracle、`mm->owner`、`cred` 都能继续；`init_cred` 也可以靠
   扫描（uid=0、全 capability 的 `struct cred`）找出来。

风险与前提：需要已回收的页（groom 已通）、`d_path` 的 fake 结构要能走通、
扫描很慢（每次几百字节）。这是目前唯一想得到的、不需要任何设备符号表的路。

## 3·补二、cred 链暴露的设计错误：泄漏到的 mm 属于**已死的 leaker**

`gl-cred-r4/r5` 两次都走到了 `write1 rc=0`，但随后 `mm->owner` 读不出来
（`write1 failed or owner unreadable`）。原因不是写失败，而是**对象选错了**：

- KernelSnitch 泄漏的是 **leaker 子进程**的 `mm_struct`；
- groom 必须杀掉 leaker 才能让那个对象被释放、那块 slab 被丢弃；
- 所以等我们拿到可写的页 `S` 时，`mm->owner` 指向的 task 早已退出、
  `task_struct` 已被释放 —— 把它的 `cred` 指到 `init_cred` 没有任何作用。

**正确形态（两段泄漏）：**

1. 泄漏子进程 A 的 `mm` → 杀 A → groom 把 A 那块 slab 丢弃并回收成我们控制的页 `S`
   （`S` 里有三组 fake lock/waiter）；
2. **再** fork 一个保持存活的子进程 B，用 KernelSnitch **第二次**泄漏 B 的 `mm`；
3. 用 `S` 里的假锁写 `random_table[5].data = B_mm + 0x318`，读 `boot_id` 得到 B 的
   `task_struct`（B 活着，这个指针有效）；
4. 写 `B_task->real_cred`、`B_task->cred` = `init_cred`；
5. 由 B 以 uid 0 写出 proof 文件。

成本：KernelSnitch 要跑两次（每次约 2~3 分钟扫描），写原语三次。

## 3·补三、spray 抢不到刚丢弃的块的机制原因（待验证）

`gl-cred-r20/r21/r22` 三连：groom 都成功丢弃了目标 slab，但随后的
`gl_write` 在 `sched_setattr` 里空转（fake lock 不是我们的页）——spray 没抢到。

机制上的原因：原来的 xattr 载荷是 8160 字节，加 `struct simple_xattr` 头正好
落在 **kmalloc-8192（order-1）**；而 buddy 分 order-1 时先看 order-1 空闲链表，
**不会去切** 我们刚释放的那块 order-3。加"活子进程泄漏"之后，泄漏那三分钟的
churn 会在 order-1 链表上留下不少空闲页，于是 spray 更不会去碰 order-3 块。

改法：把载荷改成 ~32 KiB（32700 字节），`kmalloc_large()` 会直接
`alloc_pages(order=3)`，只能由一块连续的 32 KiB 满足——刚释放的那块正在该阶链表
头部。已在 `gl-cred-r24` 上试。

## 3·补四、参考实现给出的 slide 获取方式（HLK-AL00，同为 Kirin 980 / 4.14.116）

`refs/ghostlock-hlk-al00`（HONOR 9X HLK-AL00，HarmonyOS 2.0.0.270，kernel 4.14.116，KASLR）
给出一条**完全不读内核内存**的 slide 路径（`exploit/ghost1.c:2120-2260`）：

1. 让 PI 链走 `rt_mutex_adjust_prio(G)` → `rt_mutex_setprio(G, A)`；
2. `rt_mutex_setprio` 里 `p->prio = min(p->normal_prio, pi_task->prio)`，
   而 `pi_task` 的 `prio` 字段地址由我们控制（`A = G + 0x10` ⇒ `A + 0x130 = G + 0x140`
   = `G->sched_class`）；
3. 于是 `G->prio` 被写成 `min(normal_prio, *(int*)(G+0x140))`，
   即 `fair_sched_class` 运行时地址的**低 32 位**；
4. main 从 `/proc/self/task/<G>/stat` 第 18 字段把 `G->prio` 读回来
   ⇒ `slide = (u32)prio - FAIR_SCHED_CLASS_LOW`（slide 2MB 对齐，可校验）。

对 HLK-AL00 的常量：`fair_sched_class = 0xffffff8009c18ef0`、
`init_cred = 0xffffff800ae39ce8`、`init_user_ns = 0xffffff800ae37ff0`、
`policydb = 0xffffff800b214608`；task 偏移 `pid +0x830`、`real_cred +0x9F0`、
`cred +0x9F8`、`sched_class +0x140`、`prio +0x130`。

本机构建（gcc + 设备 config）对应值不同：`fair_sched_class = 0xffffff80095cdba8`、
`init_cred = 0xffffff800a4030c0` —— 说明 HLK 的常量**不能直接用于 HMA-AL00**。

另外两个项目也是同一套路：
- `r0rt1z2/GhostLock` 内嵌 per-build profile 表（`src/gl_profiles_embedded.h`，
  按 fingerprint/incremental/kernel_release 匹配，直接给绝对地址）；
- `sesame-root` 从内核镜像**生成** profile。

⇒ 业界做法一致：**每个构建一份偏移表**。所以 (b) 的缺口收敛为"HMA-AL00 这个构建的
符号表"，而不再需要任何运行时地址。

## 3·补五、固定几何下 `pre[0]` 冻结不到目标页（`gl-dsym-r6`）

去掉计数式 boundary 之后，`gl-dsym-r6` 的诊断：

```
before free: total=684 slabs=19 partial=14 objects_partial=392 cpu_slabs=3
after freeze: total=828 slabs=23 partial=0  objects_partial=0   cpu_slabs=2
after drain : total=828 slabs=23 partial=0
order3 spray: armed=1 xattr=256
```

`partial=0` 说明**节点 partial 链是空的**，于是 `__slab_free` 结尾那条
`!new.inuse && n->nr_partial >= min_partial` 永远不可能成立，丢弃不会发生；
而 `pre[0]` 冻结到的也不是目标页。

正确做法：用泄漏到的 slot 反推目标页的槽 0。填充顺序是
`pre[0], …, pre[pre_count-1], leaker`，所以槽 `k` 对应
`pre[pre_count - slot + k]`，冻结用 `pre[pre_count - slot]`。
已在 `GL_FIXED_GEOM` 下改掉（`gl-dsym-r7` 起）。

## 3·补六、`waiter->task` 不能用"页内零页假 task"顶替（`gl-probeq-r1`，QEMU 演练）

在 QEMU 上把 `waiter->task` 指到回收页内的全零区域（`S+0x1000`），目标用堆地址
`mm_b + 0x120`（`mm_struct.start_stack`），再从 `/proc/<pid>/stat` 第 28 字段读回：

```
[probe] write rc=0
[probe] start_stack(before)=0
[probe] start_stack(after)=0  no-change
```

- **不会崩内核**（`sched_setattr` 正常返回），说明零页假 task 在锁/树字段上是安全的；
- 但**那次写没有发生**：`start_stack` 没有变化。工作版本里 `waiter->task` 用的是
  `empty_zero_page`，`rc=0` 且写确实落地（`gl-cred-r35` 起每次都读到 `mm->owner`）。
  差别在链的 `[7]` requeue 段用 `waiter->task` 参与优先级比较，指向一个"假 task"
  会让 requeue 条件不成立，于是根本走不到 `rb_erase`。

⇒ 真机 `dev-probe-r2` 那次崩溃更可能是"spray 没抢到页、假 task 指针落到别人的内存"，
而不是零页本身不安全。要确认真机回收，必须先用别的手段验证页归属。

## 3·补七、"用 `/proc/<pid>/stat` 读回写原语"要选对字段（`gl-probeq-r1/r2`）

`mm->start_stack` 在 QEMU guest 里对被 fork 出来的探针子进程读出来是 **0**
（`[probe] opened /proc/207/stat` 成功、pid 存活、字段解析无误——本机用同一套
索引验证过第 28 字段是 0x7ffd... 的有效地址）。所以"写 `mm+0x120` 再读第 28 字段"
在 QEMU 上给不出信号，不能据此判断写有没有落地。

改用 `mm->start_code`（`mm+0xF0`，`/proc/<pid>/stat` 第 26 字段）：exec 过的镜像
这个字段一定非零。

## 3·补八、根因：活子进程 B 与 target leaker A 落在同一块 slab（`dev-devprobe-r3`）

真机日志：

```
[probe] mm_b=0xffffffdcc60e5780   S=0xffffffdcc60e0000
```

`mm_b & ~0x7fff == S` —— 活子进程 B 的 mm 就在目标 slab 里面（偏移 0x5780 = 槽 25）。
B 是"凭据目标"，必须一直活着；它在这块 slab 里，这块 slab 就永远不可能变空，于是：

1. 丢弃不发生 → spray 抢不到 → 假锁/假 waiter 不是我们的 → 走链崩内核（这次的重启）；
2. QEMU 的固定几何版同样如此：`gl-dsym-r7`（mm_b 与 S 同块，槽 5）、`gl-dsym-r9`（槽 19）。

**为什么计数版没有这个问题**：boundary 扫描会一直 fork 到"slab 数增长"为止，
把填充起点推到一块新 slab；固定几何版没有扫描，B 之后的 34 个 `pre` 正好把 B 那块
填满，A 就落在同一块。

**修法**：泄漏完 B 之后，先 fork 一整块 `objects_per_slab` 个"垫片"进程把 B 那块
slab 填满，后面的 `pre`/A 就会落到新 slab。

## 3·补九、流程教训：分别验证 ≠ 验证组合（`dev-devprobe-r4` 又重启了一次）

- "固定几何 + xattr"验证过：`gl-probeq-r10`（`WRITE-LANDED`）
- "计数版 + AF_UNIX"验证过：`gl-unixspray-r2`（`PROOF`）
- **"固定几何 + AF_UNIX"——也就是真机真正跑的那个组合——从没验证过**

结果真机上 `mm_b` 与 `S` 已经不同块（垫片修复生效），但走链仍崩：说明这个组合下
回收没命中。已新增 `ghostlock-unixprobeq`（固定几何 + 强制 AF_UNIX + 零符号写 + 读回），
**在它于 QEMU 上出现 `WRITE-LANDED` 之前，不再对真机做任何写操作**。

## 3·补十、固定几何 groom 的回收**不可重复**（QEMU 三跑：1 成 2 败）

| 运行 | pad | drain pushes | 丢弃？ | 结果 |
|---|---|---|---|---|
| `gl-unixprobeq-r2` | 13（slot 22） | 1 | ✅ `-36`、`slabs-1` | `WRITE-LANDED` |
| `gl-unixprobeq-r3` | 19（slot 16） | 2 | ❌ `total` 不变 | spray 未命中 |
| `gl-unixprobeq-r5` | 26（slot 9） | 4 | ❌ `total` 不变 | spray 未命中 |

同一个二进制配置，只因泄漏槽位/链上状态不同，丢弃就有成有败。说明固定几何版的
"把目标页送到节点 partial 链"这一步不可靠：drain 是否把目标页一起带走，取决于
插入时刻链上的计数，而这个计数我们无法观测（真机/固定几何都没有 slab 计数）。

**结论**：真机路径在这一点收敛不了之前，不应再上真机（已经因它重启三次）。
下一步只有两个选择：
1. 找一个不依赖"链计数"的、确定性的把目标页放进节点 partial 链的办法；
2. 或者放弃固定几何版，只用计数版（QEMU 6/6 稳定），真机换别的思路。

## 3·补十一、`外援/g-answer.md` 给出的 SLUB 语义（决定 groom 的写法）

| 问题 | 答案要点 | 依据 |
|---|---|---|
| `pobjects` 是什么 | 挂链时采样的**空闲对象累计数**（`page->objects - page->inuse` 之和），不是页数 | `mm/slub.c:2476、2495、2498` |
| 何时 drain | 从空链开始、每次插入 1 个空闲对象、`drain=1` 时，是第 **T+2** 次插入（T = `cpu_partial`）。896 字节对象 `size >= 256` ⇒ **T=13** ⇒ 第 **15** 次插入 | `2475–2485、3791–3800` |
| `put_cpu_partial` 调用点 | 只有两处：`2067`（`get_partial_node`，传 0）、`3163`（`__slab_free`，传 1） | 答 6 |
| 对冻结页再 free | `(!new.inuse \|\| !prior) && !was_frozen` 恒假 ⇒ `n` 保持 NULL ⇒ `3170–3172` 直接返回，**不改链、不重算 `pobjects`** | 答 7/8 |
| 冻结页怎么离开 CPU 链 | **两条**：`unfreeze_partials()`（`2399、2403` 摘链头）；以及 `___slab_alloc()` 在 `2828–2832` **把链头摘成 `c->page`** | 答 9 |
| `unfreeze_partials` 的 `n` | `s->node[page_to_nid(page)]` | `2399–2405`、`mm/slab.h:506–509` |
| 空页会不会挂上节点链 | 会：`new.inuse == 0` 但 `nr_partial < min_partial` 时走 `add_partial()`，节点链可以放**完全空闲**的页 | 答 11 |
| 已挂节点链的空页何时被丢 | 只有 `free_partial()`（`4049–4052`/`4061`）与 `__kmem_cache_shrink()`（`4362–4373`/`4389`）会扫描回收；另有 `deactivate_slab`/`unfreeze_partials`/`__slab_free` 三处按 `!new.inuse && nr_partial >= min_partial` 丢 | 答 12 |
| `deactivate_slab` 对刚满的页 | **不调用** `put_cpu_partial`；满页走 `M_FULL`（`2329–2330`），只有开了 `SLAB_STORE_USER` 才真的挂 `n->full` | 答 13 |

**对 groom 的两个直接结论**：
1. 冻结之后要推动 **≥15** 次插入才会 drain 一次（我此前按 14 算，差了 1）；
2. 放空之后必须再来一次 drain——否则"冻结期间变空"的页既不进节点链、也不会被丢，
   而且它还可能被 `___slab_alloc()` 重新摘成 `c->page`。

## 3·补十二、真正卡住的是"分配落点"，不是 drain（`gl-unixprobeq-r10`）

r10 里 drain 明明发生了（`partial` 27→41），但 `slabs` 始终 71、
`total_objects` 始终 2556 —— 目标 slab 没被丢弃。原因是：

- mm cache 的节点 partial 链上有几十个页，且**其中的对象大多属于别的进程**；
- `___slab_alloc()` 在 freelist 用尽时优先从这条链取页，所以我们的 `pre[0]`
  经常落在一个**带外来对象**的旧页上；
- 这样的页永远不可能 `inuse == 0`，于是 `!new.inuse && nr_partial >= min_partial`
  永远不成立。

计数版靠 boundary 扫描（盯 slab 计数）能确认"新 slab"，固定几何版没有这个信息，
所以必须在填充**之前**把 partial 链烧掉：连续 fork 足够多的子进程，让分配器把
链上的页吃干，之后的分配才会来自 buddy 给的新 slab。

实现：`GL_BURN`（默认 288）在活子进程之前 fork 一批只占 mm 的子进程。

## 3·补十三、`CONFIG_HW_SLUB_DF` 只是双重释放检查，不改丢弃语义（自查源码）

`mm/slub.c:392` 的 `hw_check_and_set_canary()`、`1638`/`3246` 的调用点，以及
`3946` 的 `hw_random_free = get_random_long()`，配合 `6457` 的
`SLAB_DOUBLEFREE_CHECK`：这个华为补丁给每个 cache 一把随机 canary，free 时写入、
再 free 时校验。它**只在缓存带 `SLAB_DOUBLEFREE_CHECK` 时生效**，且不改
`__slab_free()` 的 `!new.inuse && n->nr_partial >= s->min_partial`、也不改
`unfreeze_partials()` 的 `discard_slab()`。⇒ 我们的 SLUB 模型在真机上成立，
真机失败不是华为补丁导致的。

同一文件里的 `CONFIG_HW_SLUB_SANITIZE`（`3116–3119`）只是快路径写完空闲指针后的
回读校验，校验失败会提前返回。

### 烧 partial 链之后仍未丢弃（`gl-unixprobeq-r11`）

加了 `GL_BURN=288` 之后分配落点确实好了：
`[groom] pad: 35 child(ren), live child slot=0` —— 活子进程落在**新 slab 的槽 0**，
垫片 35 把它那块封满。但目标页依然没有被丢弃：

```
target slab frozen by pre[4] (slot=30)
tight spray: af_unix=448
DIAG after target emptied (tight): total_objects=2880 slabs=80 partial=27
final drain pushes: 16
DIAG after final drain: total_objects=2880 slabs=80 partial=41
```

按模型：冻结（slot 0 的 pre[4]）→ 16 次 push 触发 drain（第 14 次）→ 目标页
（此时 inuse=35）进节点链 → 放空 35 个 → 最后一次 free 满足
`!new.inuse && nr_partial >= 5` → `discard_slab()`。实际 `slabs` 不变。

两种可能，都需要外部信息才能定：
1. 目标页在 drain 时不在链上（`___slab_alloc()` 把它摘成了 `c->page`，此后 free 走快路径）；
2. 放空没有覆盖目标页的全部 36 个对象（有外来对象）。

## 3·补十四、**丢弃已经成立**，剩下的是 spray 没抢回来（`gl-unixprobeq-r11`）

把 r11 的计数按顺序排出来，目标 slab 在"放空"那一步被丢弃了：

```
after churn:                 total_objects=2916 slabs=81 partial=28
after drain:                 total_objects=2916 slabs=81
after leak close:            total_objects=2916 slabs=81
pad released too (35 children)
after target emptied (tight):total_objects=2880 slabs=80 partial=27   ← -36、slabs-1
tight spray: af_unix=448
```

即：`pad`（35 个）+ `pre`/`post` 把目标页放空，最后一次 free 命中
`!new.inuse && nr_partial >= 5` ⇒ `discard_slab()` 成立。r2 与 r11 在这一步完全一致。

区别只在于之后的 spray：r2 命中、r11 没命中。最可能的原因是这块被 buddy
**向上合并**了（与伙伴合成 order-4/5），448 个 order-3 请求不足以把它拆回来。
对策：加大 socket 缓冲（1 MiB → 8 MiB）与 burst 上限（512 → 4096）。

## 3·补十五、**教训：我自己把已验证的配方改坏了**

`notes/CURRENT-STATE.md` 第 74–79 行早就写明了正确配方，并且当时用对照实验验证过：

> SLUB 把刚冻结的页放在 per-CPU partial 链的**链头**，而 `___slab_alloc()` 需要新
> slab 时会弹出链头。所以"冻结之后、drain 之前"只要发生一次同 cache 分配，目标页
> 就被摘走，drain 再也看不到它。
> 修法：**预填 13 次 push → 冻结目标（第 14 次）→ 再 push 一次即 drain → 立刻放空**
> （`g2-prefill-r1`：`partial 0→490`、`slabs 42→41`）。

这几轮我为了"更稳"，先关掉了 prefill（`GL_FIXED_PREFILL 0`），又把 push 次数加到
16、40 —— 恰好破坏了"目标页此刻正在链头、紧接着被那一次 push 带走"的时序：
push 变多以后，目标页在链上停留的时间变长，中间任何一次同 cache 分配都能把它摘成
`c->page`，之后它的 free 全走快路径、`inuse` 不再更新，于是永不丢弃。

`gl-unixprobeq-r7..r14` 的失败都可以用这一条解释。已恢复为
`GL_FIXED_PREFILL 13` + `GL_FIXED_DRAIN_PUSHES 1`。

## 3·补十六、groom 已确定，瓶颈是 AF_UNIX 报文的命中率（`gl-probeq-r11` vs `gl-unixprobeq-r17`）

同一套固定几何 groom（burn 288 → pad → prefill 13 → 冻结 → 1 次 push → 放空），
目标 slab 在两次运行里都被丢弃（`slabs 113→112`）。但回收结果相反：

| 构建 | spray | 结果 |
|---|---|---|
| `ghostlock-probeq` | `xattr=256` | **`WRITE-LANDED`**（`vsize == S<<12`） |
| `ghostlock-unixprobeq` | `af_unix=448` | panic（S 不是我们的） |

偏移可以排除：`net/core/skbuff.c` 的 `__alloc_skb` 里 `skb->head = data; skb->data = data;`，
没有 headroom，`skb_copy_datagram_from_iter(skb, 0, ...)` 从 `skb->data+0` 拷，
所以 32448 字节报文的数据就在 32 KiB 块的第 0 字节，`GL_HDR=0` 正确。

`/proc/buddyinfo` 证明报文确实变成 order-3 页：spray 前 153 个空闲 order-3，之后 27 个。

⇒ 差别只在**发送速度**：`xattr=256` 是 256 次直接 syscall，`af_unix=448` 是 448 次
`send()`，中途更容易被别的分配把刚释放的块拿走。改为 `sendmmsg()` 批量发送。

## 3·补十七、丢弃已可重复（第 3 次），spray 命中率仍是唯一缺口

`gl-unixprobeq-r23`（按 fork 顺序精确计算页内对象）：

```
[leak] S=0xffffffe56c7e0000 slot=4/36
[reclaim] target slab frozen by pre[30] (slot=4)
[reclaim] target page emptied first: 33 object(s)
[reclaim] tight spray: af_unix=448
[reclaim] DIAG after target emptied (tight): total_objects=1692 slabs=47   ← 48→47
```

丢弃在第 3 次运行里再次成立（r11、r16、r23 都是 `slabs -1`），说明
"burn 288 → pad(按 slot) → prefill 13 → 冻结 → 1 次 push → 精确放空" 这条路径可用。

仍未命中的是 AF_UNIX 报文回收。对比：同一 groom 下 `xattr=256` 必中
（`gl-probeq-r11`：`WRITE-LANDED`），`af_unix=448` 九次里只中过一次。

## 3·补十八、成功与失败在 drain 之前完全同构（`r24` vs `r25`）

| 阶段 | r24（成功） | r25（失败） |
|---|---|---|
| 冻结后 | `partial=0 cpu_slabs=15` | `partial=0 cpu_slabs=15` |
| churn 后 | `partial=14 cpu_slabs=3` | `partial=14 cpu_slabs=3` |
| pad 释放 | 24 个 | 5 个 |
| 放空后 | `slabs 48→47` ✅ | `slabs 47→47` ❌ |

两次在放空之前的一切计数完全相同，所以分歧只能在**目标页的成员**上：
页里的 36 个对象是否全部属于我们、以及它们是否都在这个紧凑块里被释放。
`pad released`（紧凑块之前）与冻结用的 `pre[freeze_idx]` 会提前杀掉页里的
1~2 个对象，所以紧凑块里只数到 33。

⇒ 要让结果稳定，必须让目标页的成员与 `slot` 无关。方向：在 `pre` 之后插一批
填充者，把当前页填满，使 leaker 恒落在新页的槽 0；或者把 `pad` 的释放也移进
紧凑块、按 fork 顺序统一处理。

## 3·补十九、`外援/i-answer.md` 的关键结论与据此的改动

| 问 | 答案要点 | 依据 |
|---|---|---|
| 1 | `inuse==35` 的页解冻时一定是 `add_partial(n, page, DEACTIVATE_TO_TAIL)`，**与 `nr_partial` 无关** | `2420–2428`、`2434`、`1959–1961` |
| 2 | **存在摘链窗口**：`unfreeze_partials()` 放锁返回后，`acquire_slab():2022`（经 `get_partial_node():2050–2068`）可以把该页取成 `c->page`（`2063`） | 答 2 |
| 3 | 快路径本身不写 `page->inuse`/`frozen`；但"曾是当前页"不代表之后还走快路径 | `3258–3298` |
| 4 | `deactivate_slab()` 的调用点：`flush_slab():2517`、`___slab_alloc():2785/2796/2856` | 答 4 |
| 5 | 若页是 `c->page` 且 36 个对象都进了 `c->freelist`，第二段 `new.inuse` 算到 0 ⇒ `M_FREE` ⇒ `discard_slab()`（`2375–2377`） | `2257–2314`、`2316` |
| 6 | 空页挂在节点链上后，**没有第三条**自动回收路径，只有 `free_partial()`/`__kmem_cache_shrink()` | `4049–4061`、`4362–4389` |
| 7 | 这两个的入口是缓存销毁、sysfs `shrink`、memcg 停用、内存下线——**没有 uid 2000 可达的** | 答 7 |
| 8 | **不存在**"必然丢弃"的路径：`!new.inuse && n->nr_partial >= min_partial` 的第二项无法由页地址与初始占用推出 | 答 8 |
| 9 | 若页是**被分配取走**才变成 `c->page`，那次分配会交出首对象，`new.inuse` 至少为 1，`M_FREE` 不成立 | `2821–2825` |
| 10 | `slab_empty` 与 `M_FREE` 的判空表达式相同，但 `__slab_free` 走到那里要求 `prior != NULL`（页不满） | `3175–3176`、`2316–2317`、`3123` |

**据此的改动**：既然摘链窗口来自"drain 之后、目标页最后一次 free 之前"的任何同 cache
分配，就把这段压到最短——移除了窗口内的 `report_mm_cache()`（它会
`open("/proc/slabinfo")`，分配 file/dentry）、`printf`/`fflush`，以及 `pad` 的释放。

## 3·补二十、**根因：`CONFIG_SLAB_FREELIST_RANDOM=y` 让 slot 不再等于分配次序**

独立队友（checker）查出的根因，已用实验证实：

- 本内核 `CONFIG_SLAB_FREELIST_RANDOM=y`（`build/kout-arm64/.config:284`），每个新 slab
  的 freelist 由 `shuffle_freelist()` 打乱（`mm/slub.c:1733–1760`，`1831` 调用）；
- 所以泄漏到的 `slot` 是**对象在页内的下标**，而不是它在 36 次连续 fork 中的**分配次序**；
- 旧代码 `freeze_idx = pre_count - slot` 因此约一半运行冻结的是**相邻页**，目标页仍是满页、
  不在任何链上，之后对它的 free 全走 `was_frozen` 早退（`slub.c:3123` 条件为假 → `3172`），
  永远到不了 `discard_slab()`；
- 成功率 ≈ `(36-slot)/36`：按 r24–r30 各自 slot 期望 4.14 次成功，实测 4/7 —— 43% 失败是
  **必然**，不是噪声。

**修法**：不再推断顺序，改为释放 leaker **邻域 ±35（71 个）**。页里的 36 个对象必在这段
连续分配之内，所以无论顺序如何都会被覆盖；第一个释放的满页自动冻结，其余释放把它清空。

`gl-unixprobeq-r32`（slot=12）验证：
```
DIAG after churn:          slabs=62
DIAG after target emptied: slabs=61     ← -36、丢弃
[probe] vsize(after)=0xfffe469d00000000 ... WRITE-LANDED
```

```
## 4. 设备连接（2026-12-11 时为硬阻塞；**已解决**：12-12 起设备可连，12-19 真机 R8 成功）

（历史记录）当时 `adb devices` 为空，真机上除 `/proc/config.gz` 之外的运行时事实、
符号可读性、SELinux 限制、CFI 下的实际行为都还没验证过。后续结果见 `DEVICE.md §十`。

---

## 5. 已关闭的问题（不要重复尝试）

| 曾考虑 | 结论 | 依据 |
|---|---|---|
| `/dev/kmsg` 写不受限流就能当"已知地址 + 可控内容" | **死路**。`devkmsg_write()` 开头 `if (!user \|\| len > LOG_LINE_MAX) return -EINVAL;`，而 `devkmsg_open()` 对 `O_WRONLY` 直接返回 0、不建 `private_data` ⇒ `user` 恒为 NULL。uid=0 跑也是 `EINVAL` | `work/logs/kmsg-r1.log` |
| 放宽 `/dev/kmsg` 限流 | `printk_devkmsg` 是 `.mode=0644`，改不了；且默认 `interval=5 jiffies / burst=100`，限流本来就不是瓶颈 | B/C 轮外援答复 |
| 打 CFI 影子表 | 本树没有 `__cfi_shadow` 符号；`cfi_shadow` 是运行期按页分配、RCU 发布的指针 | 外援 D 轮答复 |
| 用 `.data` 里的静态指针当落点 | 文件里这些槽是 0，真值由 `R_AARCH64_RELATIVE` 在启动时填（addend + 位移） | EVIDENCE §3.3 |
| `/proc/self/pagemap` 拿物理页 | 4.14 起需要 `CAP_SYS_ADMIN` | EVIDENCE §六 |
| 写字符串（如 `core_pattern` 内容） | 写原语只能写指针或 NULL | EVIDENCE §四 |

---

## 6. 当前残余风险（2026-12-19，R8 真机成功之后仍按概率性记录）

来源 `work/diag/DEVICE-FIX-PLAN-R8.md` §3 / §8.4；一次成功不消除它们：

| 编号 | 残余 | 缓解 / 状态 |
|---|---|---|
| R8-R1 | waiter 覆盖不可完全消除：`prev==next` 的 `__schedule`、FIQ、carrier epilogue 内 EL1 IRQ 均无计数；`nv` 门非物理证明；`nv` 检查后到 `sched_setattr` 前仍可能被抢 | W 阻塞全部信号 + 独立 exact-singleton CPU + nice -20 + main busy 降低概率 |
| R8-R2 | 设备上 `/proc/self/task/<tid>/status`、`sched_getaffinity`、`setpriority(-20)` 等可能因 SELinux/权限失败 | walk 前 fail-closed；预检需要 sibling helper（waiterprecheck） |
| R8-R3 | fair 策略切换（OTHER↔BATCH）仍走 `dequeue/enqueue_task_fair`；若 HRTICK 被打开可能 `resched_curr` | 默认 HRTICK=false；列为残余 |
| R8-R4 | park 旧 W 的 `set_user_nice(-20→0)`/迁移会触发 resched/stop_one_cpu，覆盖旧 waiter | 依赖 slot/pair 不复用（全局 pair-reuse fail-closed）；parked W 留在 park CPU（最多 ~7 个），success 即停不清理；超过 16 次 gl_write fail-closed |
| R8-R5 | `nv`/`vol` 门可能因迁移/stopper/正常唤醒统计假阳性 | 安全 fail-closed abort，不会误判成功 |
| R8-R6 | 去掉 carrier 后/walk 前日志与 delay 后，若再次 panic，host 最后完整行是 `waiter-armed:`/`W WAIT...`，按最后 armed 行 + 重启判断 | 分析纪律 |
| R8-R7 | R7-R1..R6 捕获残余不变（S 页物理归属未直接证明，可能被后台偷走/拆散） | 若再次首轮 panic，先判断 waiter 残余 vs 捕获 miss |
| R8-R8 | core_ctl 扩张实测（设备 readback `{6}→{4,5,6}`、`{7}→{4,5,7}`，故选 waiter 5 / park 4）；选择逻辑依赖 readback | 设备策略/cgroup 变化使 exact singleton 不可得 → fail-closed 不 walk；预检 `affinity_sel` 硬门 |

**已关闭（不再需要处理）**：§1 无特权丢弃（固定几何 groom + AF_UNIX order-3 报文，
QEMU 10/10、真机 R8 一次成功）；§2 `.bss` 第一笔写；§3 真机符号地址（零符号捕获 +
`Image-hma` 符号表）；旧 S2/HKIP 后端（`task+0x5F8` 清零替代）；`E-0x1d0`（HLK 参考，
HMA 为 0x1f0）。

---

## ★ 2026-12-27：Route A 成功后 ~15 分钟 kernel panic（已定位、已修复；2026-12-29 真机复验，freezer 触发路径未重放）

- 现象：真机 Route A 成功后约 15 分钟 `kernel_panic,fatal_exception`；栈
  `futex_lock_pi → rt_mutex_cleanup_proxy_lock → remove_waiter → rt_mutex_adjust_prio_chain+0x1e4`
  于 `glown`（O 线程），同时 CPU0 `suspend@1.0-ser` 在 `freeze_processes → try_to_freeze_tasks`。
- 根因：suspend freezer 的 `fake_signal_wake_up()` 置 `TIF_SIGPENDING` 唤醒 O 的
  `FUTEX_LOCK_PI(inner)`（信号屏蔽无效）→ cleanup `remove_waiter(inner)` 沿 owner W 的残留
  `pi_blocked_on`（指向 W 内核栈上已失效/被覆盖的伪造 waiter）chain walk → 访问非法地址 panic。
- 修复：sink-lock（`work/diag/shizuku/src/glstage.c` `gl_waiter_park()` + `walk_done` 握手）。
  QEMU `routeA-qemu-r4.log` PASS。**已于 2026-12-29 真机复验**（与 A2 合并运行；walk/sink-lock 各 11、
  0 panic；park 后 >20 分钟无自发 panic，**但该 boot 内核从未发起 suspend ⇒ freezer 触发路径未在真机重放**；详见 `notes/EVIDENCE.md` §九·三十九）。注：12-27 pin 的
  `cb503baf…` 本轮未能逐字节复现（同一源码换构建目录即换 sha：`-g` 的 DWARF 嵌入 `comp_dir` 与行号 ⇒ 跨目录/跨源码天然不可逐字节比较），本次为**源码同一性**复验。

---

## ★ 2026-12-29：A2（伪装 permissive）真机首次成功后的残余

- 已完成：A2 真机成功（`[route-a-perm] … W1=0 W2=0`；`ls -ld /data/system/dropbox` rc=0 且审计
  `permissive=1`；`getenforce` 仍 Enforcing；DAC 阴性对照仍被拒）。
- **残余（未解 / 待验）**：
  1. shell 源 type 的真实值未在仓库内证实（1162 为报告反推值）；实现用宽窗口 1137..1225 覆盖，
     取错值为良性失败（无效果、不崩）。
  2. `kshield_chk_sel_write_load()` 的定义不在本树 ⇒ “策略 reload 在 A2 后可达”是**待证假设**
     （结论方向保守：只多一条禁令）。
  3. A2 后 `permissive_map.node` 指向 S 页：**窗口内禁止读 `/sys/fs/selinux/policy`**
     （`ebitmap_write` 多序列化 36 B ⇒ 越界写 36 B + `plm->len` 膨胀越界读，约 0.9% 跨 guard page）；
     收尾只能重启（kill/close/recv 会让 node 悬垂）。
  4. 已缓存的 AVC 拒绝不因 A2 失效，且节点会被 `avc_reclaim_node` 回收 ⇒ “缓存对照”不可靠；
     正证必须用新鲜三元组。可选 flush（`avc_cache_threshold`→0）需额外 pair + 布局迁移，未做。
  5. 拆弹写（`gl_write_zero8(policydb+0x1d0)` 让 highbit=0 使 node 不可达）需第 3 个 pair
     ⇒ `GL_PAIR_COUNT 11→13` + 模板扩 `0xC00` + PRV/scrub 迁移（会动 slide 捕获链），未做。
  6. 天花板不变：DAC 仍生效（uid 0 但 `CapEff=0`）、`CAP_*`/mount/ptrace 需 A3、无内核模块/持久化。
  7. 设备 `.bss`（`policydb`）首次被本原语写入——本次成功即证明可写（源码层无 `__wr`/prmem 保护）。
  8. **sink-lock 的 freezer 触发路径未在真机重放**：本 boot 内核从未发起 suspend（`suspend_stats`
     全 0；`mHalAutoSuspendModeEnabled=true` 且两个 suspend blocker 均未持有、灭屏 >30 分钟），
     shell 无权写 `/sys/power/state`（`system:system 0660`）、`dumpsys suspend_control` 被厂商拦
     ⇒ 无法从 shell 侧强制 suspend。真机覆盖的是「11 次写全完成 + park 后 >29 分钟无自发 panic」。
     直接验证须让设备真正进入 suspend（拔 USB / 灭屏后等待）后再观察。
  9. **收尾重启必然 panic**（已定位，与 A2 无关）：关机 teardown 杀 B（victim），而 Route A 的
     HKIP-PID0 把 B 的 `task->pid` 清零 ⇒ `do_exit()` 命中 `kernel/exit.c:784-785`
     `panic("Attempted to kill the idle task!")`。本轮实测 `sys.boot.reason=kernel_panic,
     attempted_to_oomd_the_idle_task!`、`resettype=abnormal:AP_S_PANIC`，设备经 RDR 自动重启恢复。
     推论：任何时候 kill B 都会走同一条 panic 路径（这正是「成功即停、不 kill exploit 进程」的原因）。

---

## ★ 2026-12-31：A3（部分 capabilities）不再 blocked；剩余是实施门（未执行）

- **blocked 标记已纠正**：`work/diag/shizuku/FIX-DESIGN-A3-BB.md` 的 `A3 状态 = BLOCKED` 只对当时已否决的
  **D2**（S 页 fake cred：三个绝对指针需 slide，而模板先于 slide 一次成型；且 `gl_write` 附带写毁 `P+8`）与
  **D4**（`init_cred`：`usage=4`、`prepare_kernel_cred` 固化垃圾、推翻 A1/A2 路线）成立。该文件已加 superseding 注记。
- **现行方案 S12**（唯一现行计划 `work/diag/shizuku/PLAN-A3-FAKECRED.md`，984 行 / sha256 `b1c38fc2…`）：
  `gl_write` 的 `value` 取自有页地址 `S+0x9C7` 原地写 B 的真实 cred 的 `cap_effective`（`cred+56`）；
  附带读写落 `S+0x9CC/S+0x9D4`（自有页空闲区）⇒ 无 slide 依赖、无全局对象写、无伪造对象生命周期；
  保持 shell 域（`tsec` 不动）；13 对 pair / 13 次 walk（A1/A2 11 笔全保留 + `CRED_EFF` pair 11 + `PERM_W1B` pair 12）；
  窗口严格 `S..S+63`（36 个 domain，比 A2 的 39 个更小）、`ebitmap_write` 越界 2 组/24 B（A2 为 3 组/36 B）。
- **计划级独立双审**：两名独立审查员（机制正确性 / 安全与就绪性）三轮，首轮双 REJECT → 逐条返修 →
  复审、pin 确认、终稿均**双 ACCEPT**（评审 pin `cfc7e49d…`，终稿 pin `b1c38fc2…`）；记录见计划 §13。
- **未做 / 待验（按计划 §6）**：Phase 0 离线门 G0.1–G0.18（fail-closed，含 `shell→capability` 掩码 = 0 的
  判别力硬门）→ Phase 1 实现与派生脚本（`GL_CHAIN_ROUTE_A_S12`，非 S12 构建非调试节逐字节一致）→
  Phase 2 QEMU 门 → **Phase 3 对实际 diff + 4 个产物 sha256 + QEMU `RESULT: PASS` 日志的双人独立审查** →
  Phase 4 真机单次运行（含 `/sys/fs/selinux/access` 88 唯一 type 读回）。计划级 ACCEPT **不替代** Phase 3。
- **明确不承诺**：39 位满 caps（`0x7fffffffff`）构造上不可达（`value` 必为内核指针 ⇒ `cap[0]` 只有低 12 位可控）；
  `cap[0]` bit12..31 / `cap[1]` bit32..37 随线性映射地址随机；子进程 exec 后不保证保留 caps（不写 `cap_bset`）；
  无内核模块/持久化/改内核文本（硬约束不变）。
