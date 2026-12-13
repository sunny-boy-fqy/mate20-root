# 计划与成果：内核页读通道（vmemmap + pipe_buffer）及 slide 主路径复核

> 版本：第 3 版（经三轮独立对抗式复审后重写）。
> 状态：**Part B 的读路径算术已在 QEMU 实测；Part A 的机制经源码复核后需补条件；真机未执行任何写操作**。
> 证据：`work/logs/diag-slabgeom.log`、`work/logs/diag-piperead3.log`、
> `work/diag/diag-piperead3.gdbout`、`work/diag/{slabgeom.c,piperead_probe.c,piperead.gdb,pipereadrun.sh}`。

---

## 0. 一句话结论

本轮的**实质成果**不是"又一条提权路线"，而是三件事：

1. **把 `mm_addr` 变成了一个可读的内核页**：用 `vmemmap` 的编译期基址构造一个假
   `struct page *`，写进一个位于**已知地址**的 `pipe_buffer`，`read()` 就能把那一页
   640 字节交回用户态——**不需要 slide、不需要 memstart、不经过任何可读接口**，且
   未命中时可以读回自证（真机目前最缺的观测能力）。
2. **用设备自己的 `Image-hma` 反汇编，证明项目里沿用至今的 `task_struct`/`mm_struct`
   偏移全部是"重建内核"的值，真机差 0xF8 / 0x10**（详见 §2.1）。这是一条会直接导致
   真机 panic 的项目级错误。
3. **把 `CURRENT-STATE.md §4.4` 的"零 slide"机制复核到可执行粒度**：机制成立，但
   §4.4 引用的行号、条件与 fake task 必需字段都不完整（详见 §4）。

---

## 1. 我实际做了什么（可复现）

### 1.1 两个 QEMU 实验

| 实验 | 做了什么 | 结果 |
|---|---|---|
| `work/diag/slabgeom.c` | guest（root）读 `/proc/slabinfo` + `/dev/kmsg` | `mm_struct 896B/36obj/8页`、`kmalloc-1k 1024B/32obj/8页`、`2k/4k/8k` 同为 order-3；`memory : 0xffffffcfc0000000`（线性映射基址，delta=63 GiB） |
| `work/diag/piperead_probe.c` + `piperead.gdb` + `pipereadrun.sh` | gdb 在 `pipe_read` 入口（**链接地址 + slide**）取下 `iocb->ki_filp->private_data->bufs`，把 `bufs+0` 改成 `PG(bufs 所在页)`、`bufs+8` 改成页内偏移，然后让 guest 正常 `read()` | 见下 |
| `work/diag/pipewrite_probe.c` + `pipewrite.gdb` + `pipewriterun.sh` | gdb 在 `pipe_write` 入口把 `{page,offset,len}` 指向 `panic_on_oops` 所在页的 `+0x398`，guest 正常 `write(4B)` | `panic_on_oops` **1→7**，`/proc` 读回确认，无 oops（`work/logs/diag-pipewrite4.log`）⇒ **字节粒度内核写成立** |

`diag-piperead3` 的读数（这是本方案的核心证据）：

```
BUFS=0xffffffe4778a0800  page0=0xffffffbf91dd9fc0  off0=0  len0=4096  ops0=0xffffff9c4bbe6668
S   =0xffffffe4778a0000  PG   =0xffffffb091de2800  OFF=0x800
POKED page=0xffffffb091de2800 off=2048 len=4096
guest: read=1024
  page+00 = 0xffffffb091de2800      ← 我们写入的 struct page
  page+08 = 0x0000100000000800      ← offset/len 被原样采纳
  page+10 = 0xffffff9c4bbe6668      ← &anon_pipe_buf_ops，与 kallsyms 值 MATCH
```

这一次同时钉死了六件事：`PG()` 的位运算形式、`sizeof(struct page)=64`、
`page_address()` 不含 `memstart`、`page_copy_sane()` 走快路径不解引用 `struct page`、
`len=4096` 时读 1024 字节不触发 release、以及 `slide = ops − 链接地址`。

**必须如实记录的负面结果**：同一次运行结束时 guest 退出，触发
`free_pipe_info → anon_pipe_buf_release → page_count(buf->page)`，
在 `0xffffffb091de2820`（= 被 poke 的指针 `+0x20`）oops。原因是我当时写的基址
`0xffffffb0…` 不在 vmemmap 区间（正确区间是 `[0xffffffbf…, 0xffffffc0…)`）。
这既证明了"基址错只在解引用时暴露"，也实证了"被改过的 pipe 不能关"。

### 1.2 常量定值（全部可复现）

- `VMEMMAP_START = 0xffffffbf00000000`：`objdump` 设备 `Image-hma` 中
  `movz x0,#0xffbf,lsl32` + `movk x0,#0xffff,lsl48` 相邻出现 **293 处**；
  QEMU 内 `kfree` 的 `virt_to_page` 展开即
  `mov x0,#0xffbf00000000 / movk #0xffff,lsl48 / ubfx x19,x20,#12,#26 / orr x19,x0,x19,lsl#6`。
  `page_to_virt` 侧是 `and #0x7fffffffff` + `and #0xffffffc0ffffffff`（合并掩码
  `0x00000040ffffffff`）⇒ 取 `pgoff` 的 bit0–31，**要求 `(V-PAGE_OFFSET)>>6 < 2³²`**；
  39-bit 线性区恰好 256 GiB，故对线性映射内任意 V 恒成立，但仍保留断言。
- `sizeof(struct page)=64`：pahole（配置同源的 `kout-arm64/vmlinux`）；
  字段实为 `flags@0, mapping@8, index/freelist@0x10, _mapcount@0x18/_refcount@0x1c,
  lru/next/compound_head@0x20, private/slab_cache@0x30, mem_cgroup@0x38`
  （**这是 4.14 布局，`lru` 不在 0x08**）。
- `sizeof(struct pipe_buffer)=40`：pahole；`page@0 offset@8 len@0xc ops@0x10 flags@0x18 private@0x20`。

---

## 2. 关键更正：设备偏移 ≠ `layouts.json`

### 2.1 用 `Image-hma` 反汇编定死（本轮最重要的发现）

| 函数（设备符号） | 指令 | 结论 |
|---|---|---|
| `hkip_check_uid_root` | `mrs x19,sp_el0` → `ldrsw x8,[x19,#1528]` | `task->pid = 0x5F8` |
| `exit_creds` | `ldr x8,[x0,#1960]` / `str xzr,[x0,#1960]` | `real_cred = 0x7A8` |
| `exit_creds`（同函数） | `[x0,#1968]` | `cred = 0x7B0` |
| `mm_update_next_owner` | `ldr x8,[x0,#808]` → `cmp x8,sp_el0` | `mm->owner = 0x328` |
| `init_task+0x7b8` | 文件实测 `b"swapper"` | `comm = 0x7B8` |

而 `build/layouts.json`（以及 `REFERENCE-TABLE.md` §6 标称"HMA-AL00 实测"的表）给的是
`pid 0x6f0 / real_cred 0x8a0 / cred 0x8a8 / comm 0x8b0`、`mm->owner 0x318`——
**这是我们自己 gcc 重建内核的布局，差值恒为 -0xF8（task）/ -0x10（mm）**。

后果（会直接炸）：
- 用 `task+0x8a0` 当 `real_cred`，在设备上打的是 `pi_blocked_on`：不提权，且把
  `init_cred` 塞进 `pi_blocked_on` 后下一次 PI/futex 操作会把它当 `rt_mutex_waiter`
  解引用 ⇒ oops（`PANIC_ON_OOPS=y`）。
- 用 `mm+0x318` 当 `owner`，在设备上打的是 `ioctx_table`（普通进程为 NULL）⇒
  `uuid[8]` 恒 0 ⇒ 走 `generate_random_uuid()`，boot_id 返回随机 UUID，解析必然失败。
- `REFERENCE-TABLE` §6.1 声称"`#1776 = 0x6f0` 已汇编验证"——那是对**我们重建的
  `vmlinux`** 验证的，不是设备。

⇒ 真机所有偏移必须以 `Image-hma` 反汇编为准。本文后续一律使用设备值。

### 2.2 设备常量表（逐条核过）

| 项 | 设备值 |
|---|---|
| `PAGE_OFFSET` / `VMEMMAP_START` | `0xffffffc000000000` / `0xffffffbf00000000` |
| `mm` 缓存 | `896`/36 obj/8 页（order-3）；`sizeof(mm_struct)=864` |
| `anon_pipe_buf_ops` | `0xffffff800a377840` |
| `init_cred` | `0xffffff800b3d4060` |
| `empty_zero_page` | `0xffffff800b873000` |
| `random_table`（`[5].data = +0x148`） | `0xffffff800b662220` |
| `init_user_ns` | `0xffffff800b3d2510` |
| `rt_sched_class` / `fair_sched_class` | `0xffffff800a35b430` / `0xffffff800a35af30` |
| `hkip_uid_root_bits` / `hkip_gid_root_bits` | `0xffffff800ba71000` / `0xffffff800ba72000` |
| `_text` | `0xffffff8008080000` |
| task：`pid / real_cred / cred / comm` | `0x5F8 / 0x7A8 / 0x7B0 / 0x7B8`（反汇编确证） |
| task：`prio / normal_prio / sched_class / usage` | `0x140 / 0x148 / 0x150 / 0x28`（反汇编确证：真机 `rt_mutex_setprio` 体的 `#320/#328/#336`、`__put_task_struct` 的 `#40`） |
| task：`pi_waiters.rb_leftmost / pi_top_task` | `0x890 / 0x898`（反汇编确证：`ldr x8,[x19,#2192]` 后 `sub x22,x8,#0x18`；`str x23,[x19,#2200]`） |
| task：`pi_waiters.rb_root` | `0x888`（= rb_leftmost − 8，推断） |
| task：`pi_lock / pi_blocked_on` | `0x87C / 0x8A0`（反汇编确证：`add x21,x19,#0x87c` 紧跟 `ldaxr/stxr` 自旋锁；`ldr x26,[x19,#2208]`） |
| task：`cpu / on_rq` | `0x11C / 0x13C`（反汇编确证：`ldr w8,[x19,#284]` / `ldr w8,[x19,#316]`） |
| mm：`owner / user_ns / exe_file` | `0x328 / 0x330 / 0x338`（owner 反汇编确证；其余按 -0x10 推断） |

> 规律：**0x150 之前的字段与重建内核一致，之后整体 -0xF8**（`pid/cred/comm` 与
> `pi_*` 块都符合）；`mm_struct` 整体 -0x10。真机 `task+0x8a0` 恰好是
> `pi_blocked_on`，这正是"用 0x8a0 当 real_cred 会 oops"的原因。

---

## 3. Part B：读通道（本文的核心产出）

### 3.1 原理

`pipe_read` 对 `buf->offset/len` 零校验（`fs/pipe.c:288-302`），而 `page_to_virt()`
只用 `struct page*` 的低位做算术、`page_copy_sane()` 在 `n+offset ≤ PAGE_SIZE` 时
直接放行且不解引用 `struct page`（`lib/iov_iter.c:699-721`），该路径还**绕过
HARDENED_USERCOPY**（`iov_iter.c:133-144` 的 `copyout()` 直接 `access_ok+raw_copy_to_user`）。
于是：**把 `buf->page` 改成 `PG(X)`，`read()` 就返回内核虚拟地址 `X` 处的字节**。

### 3.2 步骤

记 `S_X = mm_X & ~0x7fff`（order-3 物理对齐 + `memstart` 1 GiB 对齐 ⇒ VA 32 KiB 对齐）。

1. 泄漏 `mm_A`（KernelSnitch）→ groom 其 slab → 用 32448B AF_UNIX 报文重占，
   载荷中放 **8 对**假 lock/waiter（`lock@S_A+0x400+0x100*i`、`waiter@+0x80`、
   `waiter+0x38=lock`、`owner=NULL`；末字节 `0xBE0`）。此页常驻，作为写原语宿主。
2. 泄漏 `mm_B`（另一进程）→ groom → 立刻喷 512 条 `pipe()`，**每条 `write(4096)`**
   （空 pipe 上恰好产生 `bufs[0].offset=0/len=4096/ops=anon_pipe_buf_ops`、`curbuf=0`，
   见 `fs/pipe.c:397-473`、`:283-327`）。
3. **写 #1**：`*(S_B+0) = PG(S_B)`，先过断言：`(V&0x3fff)==0`、`(V-PAGE_OFFSET)>>6 < 2³²`。
4. **读回自证**：对每条 pipe `read(fd,640)`，命中那条 `word0 == PG(S_B)`；
   `+0x10 = ops` ⇒ `slide = ops - 0xffffff800a377840`，断言 `&0x1fffff==0` 且 `<128 GiB`。

### 3.3 这一步的真实代价（复审后修正）

- **附带写无法回避**：写原语除主写外还会 `if (parent->rb_left == old) WRITE_ONCE(parent->rb_left,new)`
  （`rbtree_augmented.h:137-144`，`parent = value & ~3`）。`value = PG(S_B)` 时，
  `parent->rb_left` 是 `*(PG+0x10)` = `page->index/freelist`，不会等于 waiter，
  于是写落在 `*(PG+0x8) = S_B`，即 **`page->mapping`**（不是 `lru`）。
- 本树的 `free_pages_check_bad()` **未被 `CONFIG_DEBUG_VM` 关掉**（`page_alloc.c:1053-1076`
  没有 stub），且明确把 `page->mapping != NULL` 列为 bad reason。⇒ 该页一旦被 free
  （或若它当时其实是空闲页、随后被 alloc）就会 `bad_page` 并被丢弃：**泄漏一个
  32 KiB order-3 块 + 日志刷屏，不 panic**。
  所以"未命中可低成本重试"应改为：**每次未命中泄漏一块 32 KiB，并可能毒化并不属于
  我们的对象（见下）**。
- **未命中不是无害的**：若 `S_B` 那页已被别的 order-3 缓存（mm_struct、task_struct、
  inode…）收走，写点 `S_B+0` 就是该对象的首个字段（例如 mm 的 `mmap`），随后的
  mmap/缺页会解引用垃圾 ⇒ oops → 重启。若该页仍是空闲页且 offset 0 是空闲对象，
  写进去的 `PG(S_B)` 会被 SLUB 当 freepointer（`s->offset=0`、FREELIST_HARDENED）
  异或解码，下一次分配即崩。
- **识别只对 offset 0 那个对象有效**：`S_B` 永远是页首，32 个槽里只有页首对象能被
  `word0==PG(S_B)` 认出；若它不是我们的 pipe，扫全表也找不到（静默未命中）。
- **纪律**：命中那条 pipe 只 `read` 一次、累计 ≤3456 字节、永不 `close`、永不再
  `write`、不 `splice`；否则 `anon_pipe_buf_release → tmp_page=PG(S_B) → __free_page`
  会把仍属 SLUB 的页还给 buddy（`fs/pipe.c:129-143,690-705`），而
  `page->private@0x30` 与 `slab_cache@0x30` 同偏移，buddy 合并会覆盖 `slab_cache`，
  造成**延迟崩溃**。进程/父进程退出同样触发。

### 3.4 字节写（本轮新验证，绕开 `__rb_change_child`）

同一条被改过的 `pipe_buffer` 还能做**写**：`pipe_write` 的合并分支条件是
`buf->ops->can_merge`（`anon_pipe_buf_ops.can_merge=1`），取
`offset = buf->offset + buf->len`，再
`copy_page_from_iter(buf->page, offset, chars, from)`（`fs/pipe.c:396-419`）。
于是只要把 `{page,offset,len}` 指到「目标页 + 目标偏移」，`write(fd, 我们的字节, n)`
就**把任意 n 字节写进任意内核页的任意偏移**。

**QEMU 实测**（`work/logs/diag-pipewrite4.log`、`work/diag/diag-pipewrite4.gdbout`）：
把目标设为全局 `panic_on_oops`（可通过 `/proc/sys/kernel/panic_on_oops` 读回，改成 7 无害）：

```
TARGET_ALIAS=0xffffffd5c23fb398  page_base=0xffffffd5c23fb000  PG=0xffffffbf5708fec0  off=0x398
before: page=0xffffffbf58dd6880 off=0 len=1
after : page=0xffffffbf5708fec0 off=920 len=0
guest: write2 (merge) = 4
guest: panic_on_oops after = 7   MBYTE-WRITE-OK
```

为什么这是关键：`rb_erase` 只能写**指针大小**的值，且必然附带一次
`__rb_change_child`（§3.3），这正是 `EVIDENCE §九·十一补` 里 `pid=0` 失败的原因
（`pc=0 → parent=NULL → root->rb_node=TARGET`）。字节写没有这个附带写，所以
**`task->pid = 0` 变成可行**——而 `hkip_check_uid_root()` 的第一句就是
`pid==0 → return 0`（真机 `ldrsw x8,[x19,#1528]; cbz w8, ret`），
**HKIP 的 UID/GID 两道检查一并绕过，不再需要写位图**（也就绕开了 R1/HHEE）。

目标地址还有个好处：`task` 来自 boot_id oracle，本身就是**线性映射地址**，
不需要 linear alias，也不需要知道 `memstart`。

注意：写方向若 `PG()` 算错会 `copy_page_from_iter` 直接 fault → oops → panic
（不像读方向会 EFAULT），所以断言必须在写之前。

---

## 4. Part A：slide 主路径（复核 §4.4）

### 4.1 成立的部分

`rt_mutex_adjust_prio_chain()` 的 `[10] task = rt_mutex_owner(lock)`（`rtmutex.c:730`，
`owner & ~RT_MUTEX_HAS_WAITERS`）→ `[11]` 的 `rt_mutex_adjust_prio(task)`
（`rtmutex.c:745/761`）→ `rt_mutex_setprio(p=task, pi_task)`（`rtmutex.c:354-364`）。
`p` 就是我们页内的 fake task，**这条是真的**。

### 4.2 §4.4 的三处不准确

1. **行号与条件**：真正的写点是 `kernel/sched/core.c:4795/4801/4807`
   （`dl_sched_class` / `rt_sched_class` / `fair_sched_class`），**由 `prio` 决定，
   不是无条件**。`prio = min(__rt_effective_prio(pi_task, p->normal_prio), pi_task->prio)`
   （`:4709`、`:4670-4676`）⇒ 要拿到 `&rt_sched_class` 必须 `0 ≤ prio < 100`。
   若 `prio ≥ 100` 会写 `&fair_sched_class`，随后 `switched_to_fair → attach_task_cfs_rq
   → update_load_avg → cfs_rq_of(se)` 读 `se.cfs_rq`（页内为 0）⇒ **必崩**；
   `prio < 0` 走 DL 的 hrtimer/dl_bw ⇒ **必崩**。
2. **写完立刻有第二颗雷**：`check_class_changed()`（`core.c:1315-1326`）会用**写入前**的
   `p->sched_class` 取 `prev_class->switched_from`（`sched_class+0x90`）。若页里该字段
   为 0 ⇒ 在 `0x90` 处 fault；若非 0 ⇒ 间接调用 + **CFI**（设备 `CFI_CLANG=y` 且非
   permissive，`kernel/cfi.c:31-45` ⇒ 失败即 `VENDOR_EXCEPTION`/重启）。
   ⇒ fake task 的 `sched_class` 初值必须是**页内可读地址且 `+0x90 == 0`**。
3. **fake task 还必须满足**（否则不写就崩，或静默早退；偏移为**真机值**，见 §2.2）：
   `usage(0x28) ≥ 1`（`[10] get_task_struct`/`[13] put_task_struct`，为 0 会
   `__put_task_struct` 释放**活着的 skb 页**）、`cpu(0x11C) ∈ [0,7]`（`task_rq`）、
   `on_rq(0x13C)=0`（否则走真 rq）、`pi_lock(0x87C)=0`、
   `pi_waiters(0x888/0x890)=0`、`pi_top_task(0x898) ≠ pi_task`、
   `pi_blocked_on(0x8A0)=0`（否则链继续往下走）、`prio(0x140)` 与最终 `prio` 不等
   （否则 `core.c:4740` 早退，不写 `sched_class`）。
   注意 `pi_blocked_on` 的真机偏移 0x8A0 正是很多人误当 `real_cred` 的那个地址。

### 4.3 为什么不能拿 `capmod-r3.log` 当"已验证"

`work/diag/capmod/capmod.c` 是**直接调用** `rt_mutex_setprio(ft, …)`：跳过了
`[1]–[11]` 整条链、跑在**无 CFI 的 gcc 内核**（`kout-arm64/.config` 无任何 `CONFIG_CFI`）、
且 fake task 来自 `__get_free_page` 的真实线性映射页。设备是 `CFI_CLANG=y`。
所以它只证明"`rt_mutex_setprio` 本体在 `prio∈[0,99]` 时会写 `&rt_sched_class`"，
不证明"通过 futex 链能走到那里"、更不证明"真机 CFI 下不炸"。

### 4.4 若走 Part A，capture 那一枪的写法

那一枪不需要写值，只需让链走完：`[7]` 的 `rb_erase` 之后 `root->rb_node = TARGET`
（当 value 低 2 位为 0 时），随后 `rt_mutex_enqueue(lock, waiter)` 会把 `TARGET`
当 `rt_mutex_waiter` 读 `+0x44/+0x4c/+0x50/+0x58` ⇒ **`TARGET` 必须落在本页内**，
不能再用外部任意目标。

---

## 5. 终局（3 次泄漏 + 2 次 groom + 4 笔 rb_erase 写 + 2 次字节写；**不需要 HKIP 位写**）

5. 泄漏 `mm_live`：在**任何 groom 之前** fork 专用 leaker 子进程，让它泄漏后**常驻**、
   **绝不 groom**（被 groom 的 mm 的 `owner` 是死 task —— `ghostlock.c:3541-3546` 的注释
   明确记录了这个坑）。
6. 写 #2：`*(&random_table[5].data) = mm_live + 0x328`（**设备 owner 偏移**）→ 读
   `/proc/sys/kernel/random/boot_id`。返回的是 **36 字符 UUID 文本**（`random.c:2150`
   `sprintf(buf,"%pU",uuid)`），按十六进制反解成 16B 得 `task`。
   判据改为"**qword0 是 `0xffffffc0…` 线性地址、8 字节对齐、非 0**"——
   **不要**拿第二 qword 去比 `init_user_ns`：它是附带写的值（`&random_table[5].data`）。
   另外 `random.c:2145` 的 `if (!uuid[8])` 不会触发：`uuid[8]` 是 `mm->user_ns`
   （设备 `mm+0x330`）首字节，恒为 `0x10`。
7. 写 #3（字节写）：把命中 pipe 的 `{page,offset,len}` 指向 `task+0x5F8`，
   `write(fd, 4×0x00, 4)` → **`task->pid = 0`**。`hkip_check_uid_root` 第一句就是
   `pid==0 → return 0`（真机 `ldrsw x8,[x19,#1528]; cbz w8, ret`）⇒ **HKIP 的 UID/GID
   两道检查一起绕过，无需位图、无需 HHEE**。副作用：`PG(task_page)+0x8` 被附带写成
   `task`（`page->mapping` 非 NULL），该 slab 页将来被 free 时会 `bad_page` 并泄漏。
8. 写 #4（字节写）：再指向 `task+0x7A8`，`write(fd, init_cred_rt 的 16 字节, 16)`
   → `real_cred = cred = init_cred`（设备上两字段相邻，一次写完）。
9. 由被改的子进程自己发 syscall（HKIP 检查点在 `fs/namei.c:305/309`、`cred.c:433`、
   `cred.c:696`、`fork.c:1758`、`fork.c:2018`、`commoncap.c:84`、`uaccess.h:50`）；
   父进程用共享标志唤醒它并保持存活；子进程写 `/data/local/tmp/…` 的 proof 后 `pause()`。

---

## 6. 判据与失败代价

| # | 判据 | 失败代价 |
|---|---|---|
| 1/2/5 | `MM_LEAKED=` | 无（重试） |
| 3 | 写原语 `rc=0` | **可能 panic**；`S_B+0` 与 `page->mapping` 已被盲写 |
| 4 | `word0==PG(S_B)` 且 slide 合法 | 无 panic，但泄漏 32 KiB + 可能毒化他人对象 |
| 6 | boot_id 反解出线性地址 | 无 |
| 7 | 无 `GID root escalation!` | 进程被杀 |
| 8/9 | `getuid()==0`、proof 存在 | — |

---

## 7. 仍待确认（真机未知量，按严重度）

1. ~~HKIP 位图是否可被 EL1 直写~~ —— **已绕过**：终局改用字节写把 `task->pid` 置 0
   （§3.4、§5 第 7 步），`hkip_check_uid_root()` 对 `pid==0` 直接放行，不再写位图，
   因此 `HKIP_HVC_ROWM_REGISTER` / `hhee_is_present()` 是否保护位图都不再影响终局。
   （保留此条作历史：QEMU 是 `hhee_enable=false`，位图路径在真机从未验证过。）
2. ~~Part A 的 fake task 字段~~ —— **已全部用设备 `Image-hma` 反汇编确证**
   （`prio 0x140 / normal_prio 0x148 / sched_class 0x150 / usage 0x28 / cpu 0x11C /
   on_rq 0x13C / pi_lock 0x87C / pi_waiters.rb_leftmost 0x890 / pi_top_task 0x898 /
   pi_blocked_on 0x8A0`），只剩 `rb_root 0x888`（与 rb_leftmost 同一 rb_root，
   二者相邻，实测 0x890 即 leftmost）属于推断。
3. **groom 命中**：`discard_slab` 需 `nr_partial ≥ min_partial=5` 且 slab 全空；
   归还后 `free_area[3]` 头取页可能被合并、`list_add_tail`、并发 order-3 抢走。
4. **`S_B` 是否被 1k 缓存收走、页首对象是否属于我们**（见 §3.3）。
5. **fd 预算**：512 pipe = 1024 fd，需 `RLIMIT_NOFILE` 抬到硬限（`ghostlock.c:1486-1489`
   只抬到硬限，硬限本身未知）；若越过 `pipe-user-pages-soft`（512×16=8192 < 16384），
   `fs/pipe.c:657-665` 会把 `pipe_bufs` 降到 1 → `kcalloc(1,40)` → kmalloc-64，静默失效。
   自查用 `F_GETPIPE_SZ`：正常 **65536**，降级 **4096**。
6. **SELinux**：`init_cred.security` 是 `SECINITSID_KERNEL`，提权后域为 `u:r:kernel`，
   写 `/data/local/tmp` 与父进程读 `/proc/<pid>/status` 都可能被拒（仓库无策略文件）。
7. **写原语在真机 4/4 panic**（`CURRENT-STATE.md` §二，全部发生在写阶段）。

---

## 7.5 成功率期望（我的判断，非精确测量）

单次尝试的各环节估计（真机）：

| 环节 | 单次成功 | 依据 |
|---|---|---|
| KernelSnitch 泄漏（每份 mm，共需 3 份） | 0.67 | 设备 29 次 `MM_LEAKED=`；可安全重试 |
| 控制页 groom（A） | 0.70 | QEMU 同配方 5/7 |
| rb_erase 写 #1（`PG(S_B)`） | 0.85 | QEMU 4/7~6/6；真机 4/4 崩在"回收未命中"，非原语本身 |
| 管道页 groom（B：1k 收走 + 槽 0 属我们） | 0.45 | 三项未知，未验证 |
| 读回自证（Part B） | 0.95 | QEMU 已验机制 |
| rb_erase 写 #2（boot_id oracle） | 0.85 | 同上 |
| boot_id 反解出 task | 0.90 | CFI-free，QEMU 用过 |
| rb_erase 写 #3/#4（重指 `task+0x5F8` / `+0x7A8`） | 0.85 ×2 | 同上；每次都要重设 `{page,offset,len}` |
| 字节写真正落地（`pipe_write` 合并分支） | 0.90 | QEMU 已验（`panic_on_oops` 1→7） |
| uid 0 下写 proof（SELinux `u:r:kernel`） | 0.65 | 设备策略未知 |

合成（乘起来）：

| 目标 | 单次 | 备注 |
|---|---|---|
| **只拿 slide** | ~7.6% | 3 次泄漏 + 2 次 groom + 1 笔写 + 读回 |
| **uid 0 + proof** | **~2.5%** | 已去掉 HKIP 位写这一项 |

结论：
- 去掉 HKIP 位写（改用 `pid=0` 字节写）后，终局**不再受 HHEE 支配**，这是本轮最大的
  期望值提升（原来 0.25 的乘子换成 0.85²×0.90 ≈ 0.65）。
- "拿到 slide" 仍是最可累积的目标；20 次尝试累计 `1-(1-0.076)^20 ≈ 80%`，但每次 panic
  都要重启设备（分钟级 + 掉线）。
- **设计级信心**：机制上只剩三处没在 QEMU 打通（cross-cache 到 1k 缓存、rb_erase 写进
  kmalloc 对象、真机 SELinux 下的 proof 路径）；我已验证的部分（读路径算术、字节写、
  vmemmap 常量、设备偏移）都给了设备侧指令级证据。综合判断 **45–55%** 能跑通，
  比上一轮（25–35%，且被 R1 卡死）明显提高。

## 8. 需要用户批准

真机执行 §3 的两次 groom 与那一次 `*(S_B)=PG(S_B)`；以及 §5 的 4 笔写。
在 R1（HHEE）与 §2.1 的偏移更正落到工具里之前，**不建议**上真机做第 7 步。

---

## 附录：三轮复审的修正记录

**第 1 轮**
- `VMEMMAP_START` 由 `0xffffffb000000000` 更正为 `0xffffffbf00000000`（我的减法失误；
  设备 `Image-hma` 293 处立即数 + QEMU `kfree` 反汇编双向确证）。
- 删掉 `pid=0` 那笔（`EVIDENCE §九·十一补`：`pc=0 → parent=NULL` 把假锁 `rb_root`
  写脏，`[7]` 的 `rt_mutex_enqueue` 从脏根下走崩在 `0x53`）。
- 补 `(V-PAGE_OFFSET)>>6 < 2³²` 断言；补"命中后不得 close"。

**第 2 轮**
- 结构性缺口：`mm_A+0x318` 是死 task ⇒ 增加第三次泄漏 `mm_live`。
- `boot_id` 是 36 字符 UUID，不是 16 字节。
- 写原语的 `value` 必须**可读可写**。

**第 3 轮（本轮）**
- **设备偏移更正**：`pid 0x5F8 / real_cred 0x7A8 / cred 0x7B0 / comm 0x7B8 / owner 0x328`
  （`layouts.json` 的 0x6f0/0x8a0/0x8a8/0x318 是重建内核的，差 0xF8/0x10）。
- `struct page` 布局更正：`mapping@0x08`（不是 `lru`），附带写命中 `page->mapping`；
  `free_pages_check_bad` 未被 `CONFIG_DEBUG_VM` 关掉 ⇒ 未命中会 `bad_page` + 泄漏 32 KiB。
- Part A 修正：写点 `core.c:4795/4801/4807`（由 `prio` 决定）、`check_class_changed`
  的 `prev_class->switched_from` 是第二颗雷、fake task 需 9 个字段自洽、
  `capmod-r3.log` 是"跨内核 + 跳链 + 无 CFI"的验证。
- 判据更正：boot_id 的第二 qword 是附带写值而非 `init_user_ns`；`F_GETPIPE_SZ`
  是 65536/4096；HKIP 位写一次触及约 24 个 pid。
- 删除"SLUB order 会被内存压力改变"这一伪风险（order 在 cache 创建时定死）。
