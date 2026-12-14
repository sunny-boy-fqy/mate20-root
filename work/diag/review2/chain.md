# 链阶段独立审查（T4）— 零符号 slide / 五笔 cred 写 / HKIP / cleanup / ksnitch

审查人：chain（只读）。日期 2026-12-14。

**审查快照**：`exploit/tools/ghostlock.c` md5 **`776c02081d8e4e6086aeff153a18fa0b`**（5107 行，20:16 前后）；`ksnitch.c` md5 `e6029d2c…`；`exploit/Makefile` md5 `4262db10…`。本报告所有 `:行号` 都以该快照为准并已逐条 `sed -n` 复核。

**快照漂移警告（必读）**：审查期间该文件被并发修改了至少 4 次（5008 → 5064 → 5106 → 5107 行；md5 从 `b4c537a9` 变到 `776c0208`）。因此：
- 本报告的**行号会随时间失效，函数名/代码片段不会**。引用时请以"函数名 + 片段"为准，行号仅作定位辅助。
- 其中 19:24 那次改动**重写了 S2 的判据**（把 kmalloc-16k 的 `newslabs` 计数器换成 `resized` + `nfd_pipes` + redirect 读回自证），旧审查 C2 与旧日志里的 `S2-GUARD-FAIL … (newslabs=-1)` 已不是当前语义，我在 §6 单独复核。
- 属主（lead/其它代理）需要知道：**我审的这几条 Critical 在 4 次改版中都没有被触碰**（S2 fail-closed、`init_cred` 附带写、no-slide 不 park、`locks[0]` 复用、capture 判据），所以结论对当前版仍然成立。

标注约定：**【事实】**= 直接来自源码 / 内核源码 / 镜像字节 / 日志；**【推测】**= 我的推断，未在设备验证。未跑 QEMU、未连真机、未编译。

---

## 0. 结论摘要（先给出题人最关心的三条）

### 0.1 「当前有没有任何一个二进制能在真机上完成提权」→ **没有**。三条独立证明

**证明 A：代码路径（决定性，与版本无关）**
设备链路的硬前置是 S2 成功，而 S2 失败是 `fail closed → 永久 pause`，不是降级：
```
ghostlock.c:4612  if (s2_verify_and_arm(hwfd) != 0) {
ghostlock.c:4616      printf("[s2] S2 unavailable: refusing the pid=0/credential chain and "
ghostlock.c:4619      for (;;) pause();
```
S2 又是 HKIP `pid=0` 路径的**唯一**后端（`gl_bytezero_init` 只在 `s2_verify_and_arm()` 内被调用，`:539`）：
```
ghostlock.c:4829      rp = gl_bytezero(idx, 0);          // 后端未 arm 时返回 -1
ghostlock.c:4836      if (rp != 0) {
ghostlock.c:4837          printf("[gl] HKIP-BYPASS-UNAVAILABLE: ...
ghostlock.c:4840          gl_park_safe(hwfd, "hkip-unavailable");
```
⇒ **S2 不成功 → bytezero 不可用 → HKIP 必失败 → 永远到不了 write2/3。** 这条链没有旁路。

**证明 B：QEMU 证据 —— S2 在全部已记录运行中 0 次成功【事实】**
```
$ grep -h "S2-VERIFY\|S2-GUARD" work/logs/*.log | sort | uniq -c
   3 "[s2] VERDICT: S2-VERIFY-FAIL (pipe0 bufs not at either candidate…)"
   2 "[s2] VERDICT: S2-VERIFY-FAIL (no pipe bufs at either candidate…)"
   1 "[s2] S2-GUARD-FAIL: resize created no kmalloc-16k slab (newslabs=-1)"
   0 "S2-VERIFY-OK"
```

**证明 C：真机证据 —— 写原语本身从未跑通【事实】**
`work/logs/dev-devprobe-r{3,4,5}.log` 的**最后一行**全部是
```
[gl] W WAIT_REQUEUE_PI=-1 e=110        ← ETIMEDOUT
```
之后**没有任何输出**。对照 QEMU 的同一行（`gl-cred-r39.log`、`scap-drain-r3.log`）紧接着就是
`[gl] carrier landed on tid 9144; triggering walk`。
```
$ grep -c "carrier landed" work/logs/dev-*.log      →  全部 0
```
即真机上 **`[probe] write rc=` / `vsize(after)=` / `[s2]` 三行一次都没出现过**，`mm->total_vm` 的 `WRITE-LANDED` 零次。

> **结论：链路断在写原语之前，不是"某个偏移写错了"。** 任何"设备上已能提权 / 只差偏移"的说法都不成立。设备验收的第一个门禁必须是 `ghostlock-devprobe` 打印出 `WRITE-LANDED`。

**补充（F16，已降级为 Medium）**：`ghostlock-dsym` 的"零符号"是假的（`gl_ksym` 的 `GL_SYMS_FILE_DEFAULT` 分支先于 `GL_NO_KALLSYMS`），且它的 `gl_park_safe` 因 `g_cap_slide==0` 不会恢复 `random_table`。但它缺少 `GL_OFF_*`/`GL_CHAIN_PROBE`，且 S2 闸在 write1 之前——**目前不可达**，属潜在风险，不是当前危险源。

### 0.2 五笔写的附带写：逐笔算清（这是本报告最硬的产出）
`rb_erase` 的语义我已逐行核对（`include/linux/rbtree_augmented.h:163-200` 与 `:134-144` `__rb_change_child`）：
- fake waiter 的 `tree_entry`（偏移 0）= `__rb_parent_color=value / rb_right=0 / rb_left=target`；
- 因为 `rb_right==0 && rb_left!=0`，走 `else if (!child)` 的 **Case 1（child 是 rb_left）**：
  - `tmp->__rb_parent_color = pc` ⇒ **`*(target) = value`（主写）**
  - `parent = __rb_parent(pc) = value & ~3`
  - `__rb_change_child(node, tmp, parent, root)`：`parent` 非空 ⇒ 比较 `parent->rb_left == node`；`node` 是**我们页内的候选地址**，与 `*(u64*)(value+0x10)` **几乎必然不等** ⇒ 走 else ⇒ **`*(u64*)(value + 0x8) = target`**
- ⇒ **附带写恒落 `value+8`，不是 `value+0x10`。**（`+0x10` 分支只有在 `*(u64*)(value+0x10) == node` 时才发生，我们无法构造。）

| # | target | value | 主写效果 | **附带写落点** | 破坏什么 | 等级 |
|---|---|---|---|---|---|---|
| probe | `mm+0xB8`(QEMU)/`+0xC8`(设备) `total_vm` | 回收页 `S` | vsize 变怪值 | `S+8` | 我们自己的页 | 无 |
| write1 | `random_table+0x148` | `mm+0x318`(QEMU)/`+0x328`(设备) | boot_id oracle | **`mm+0x320` = `mm->user_ns`**（QEMU）| 见 F5 | **高** |
| bytezero 前的 S2 redirect ×2 | `S2` / `S2+0x4000`（pipe bufs 数组） | `PG(candidate)` | `bufs[0].page` | `PG+8` | `struct page` 的 `freelist/s_mem` 区 | 中 |
| HKIP pid=0 | `task+0x5F8`（4 字节） | 0，走 **pipe 合并路径**，**不是 rb_erase** | pid=0 | **无** | — | — |
| write2 | `task+0x7A8` | `init_cred` | `real_cred=init_cred` | **`init_cred+8`** | `{init_cred.gid, init_cred.suid}` | **严重** |
| write3 | `task+0x7B0` | `init_cred` | `cred=init_cred` | **`init_cred+8`**（最后一笔胜出=`task+0x7B0`） | 同上 | **严重** |
| cleanup（`gl_park_safe`） | `random_table+0x148` | `S+GL_HDR+0x2000` | boot_id 指向本页 | 本页 `+8` | 无 | 无 |

### 0.3 C5 的"待核实项"→ **已证实，且精确定位到 gid / suid**
我独立复算 lead 的日志算术（脚本见附录），**15 个 gl-cred 日志里 14 个精确命中**：
```
( status.suid << 32 ) | status.Gid[0]  ==  mm->owner + 0x8A8      （14/15）
唯一不匹配的 gl-cred-r24：该轮子进程是 "Uid: 2000 2000 2000 2000 / Gid: 2000 …"，
即 cred 交换根本没生效 ⇒ 属"未发生"，不是反例。
```
现成样本（`gl-cred-r35.log`）：`mm->owner=0xffffffd6f81a2f40`，`Gid: 4162467816`=`0xf81a37e8`，`suid: 4294967254`=`0xffffffd6` ⇒ 拼成 `0xffffffd6f81a37e8` = `owner+0x8A8` = **write3 的 target**。
`struct cred` 布局（`include/linux/cred.h` + DWARF 实测）：`usage 0x0 / uid 0x4 / gid 0x8 / suid 0xC`。所以 `init_cred+8` 这 8 字节 = `{gid, suid}`，被写成 `task+GL_OFF_CRED` 的两半。
⇒ **`init_cred` 这个全内核线程共享的静态对象，每次成功提权就被写坏一次 gid/suid；QEMU 上那 6 次 `PROOF uid=0 euid=0` 全部是在这个已被污染的内核里拿到的。**

---

## 1. Critical

### F1【Critical】【事实】真机上写原语从未跑通，"carrier 之后"全空白
- 事实：`dev-devprobe-r{3,4,5}.log` 末行均为 `[gl] W WAIT_REQUEUE_PI=-1 e=110`；`dev-devprobe-r2.log` 只有 1 行；`dev-full-r1.log` 停在 `[gl] now uid=2000 euid=2000` 后再无输出。所有 `dev-*.log` 中 `carrier landed` 计数 = 0。
- 事实：`gl_waiter()`（`exploit/src/glstage.c:247`）在 futex 返回后**无条件**发 carrier 并把 `g_carrier_done=1`；所以"没有 carrier landed"意味着该线程在 carrier 之前就没了（被 PDEATHSIG / 宿主超时 kill），或 carrier syscall 没有返回。
- 后果：真机从未观测到 `WRITE-LANDED`，也从未进入 `[s2]` 阶段。**所有关于"设备偏移已修正"的结论都缺少这一步的前置验证**，包括我自己下面的 F5/F10 也只能停在"代码与文档冲突"层面。
- 建议：把"真机 WRITE-LANDED"设为**独立硬门禁**（只跑 `ghostlock-devprobe`，不碰 cred）。同时在 `gl_waiter` 的 carrier 前后各加一条 `write(2,…)` 无缓冲标记，把"为什么没到"变成可观测事实。

### F2【Critical】【事实】设备二进制必停在 park：S2 是硬前置且 0 次成功
见 §0.1 证明 A/B。补充：S2 失败**不降级**，直接 `for(;;) pause();`（`:4619`），且该分支在 `GL_DEVICE_CLEANUP` 之上（cleanup 在 `:4967`），所以连 `boot_id` 恢复都不做——此时还没到 write1，安全，但**宿主只能靠超时判断失败**。
- 建议：所有 park 点先打印一行结构化终态（如 `CHAIN-ABORT reason=s2`），宿主按字符串判定，别靠"进程不退出"。

### F3【Critical】【事实】`init_cred` 污染未解决，只被"二次执行 marker"挡住；且 marker 语义错（持久化 vs 每 boot）
- 事实（代码）：
```
:4894  int r2 = gl_write(g_gl_page.locks[3], g_gl_page.task,
:4895                    task + GL_OFF_REAL_CRED, g_gl_init_cred, hwfd, 1);
:4896  int r3 = gl_write(g_gl_page.locks[4], g_gl_page.task,
:4897                    task + GL_OFF_CRED,      g_gl_init_cred, hwfd, 1);
```
  `value` 两笔都是 `g_gl_init_cred`，附带写按 §0.2 落在 `init_cred+8` = `{gid,suid}`。
- 事实（marker）：
```
:4697  static const char *mk_paths[] = {
:4698      "/data/local/tmp/.gl-boot-once", "/tmp/.gl-boot-once"
:4719  if (made < 0)
:4720      printf("[gl] WARNING: could not create the boot-once marker; a
:4721             "second run in this boot is not prevented\n");
```
  `/data/local/tmp` 是**持久化**分区；`init_cred.usage = ATOMIC_INIT(4)`（`kernel/cred.c:81`）是**每 boot 重置**。二者语义冲突：**重启后第一次之外都会被 REFUSE**（除非手工 `rm`）。`/tmp` 在 Android 上通常不存在，两个候选都失败时退化为"完全无保护"。
- 【推测】SELinux 对 shell 域写 `/data/local/tmp` 一般允许，故第一个候选大概率可用；但代码没有任何 `faccessat`/`statfs` 校验。
- 后果：(a) 重启后误拒（可用性 bug）；(b) marker 缺失 ⇒ C5 的"二次减 `put_cred` 到 0 释放静态 cred"风险原样回归，而第一次就已经把 gid/suid 写坏了。
- 建议：marker 改成**每 boot 唯一**（从 `/proc/sys/kernel/random/boot_id` 派生 `"/data/local/tmp/.gl-once-<bootid>"`），或放 tmpfs；创建失败不要只 WARNING，改为 **park（fail closed）**。

### F4【Critical】【事实】修法：`value` 不能再用裸 `init_cred`（三选一）
1. **影子 cred（推荐）**：先在自控页（`S` 的 payload 里还有空区，`GL_PAIR_BASE 0x400..0xE00`、fake task `0x1400`、`0x2000` 起是 cleanup scrub）内构造 168 字节 `struct cred` 副本：`usage=4, uid..fsgid=0, securebits=0, cap_*=全1, user=&root_user, user_ns=&init_user_ns, group_info=&init_groups`，把 `task->real_cred/cred` 指向影子副本。附带写落在影子副本 `+8`（页内，无害）。代价：需要 `init_user_ns` / `init_groups` / `root_user` 的 `-D`（设备值可从 `work/ota/Image-hma.kallsyms` 取；`init_user_ns` 在 `REFERENCE-TABLE.md:370`）。
2. **接受污染 + 明确契约**（现状）：必须把"成功一次即污染内核，必须重启"写进 `notes/`，且 F3 的 marker 语义修对。
3. **放弃 write2、只写 write3**：`task->cred` 是实际生效的那份（`current_cred()` 读 `cred`），只写 `task+GL_OFF_CRED` 能减少一次污染（从"写两次"变成"写一次"），但 `real_cred` 仍是旧的 ⇒ `exit_creds` 对两份做 `put_cred` 会不一致。**不推荐**，仅记录。
4. **无论选哪种，必须先补一次 GDB 读回**（write2/3 之后读 `init_cred+0..0x20`），把"落 +8"从日志算术升格为内存实测——这仍是旧审查 C5 的遗留待办。

---

## 2. High

### F5【High】【事实】write1 的附带写破坏 `mm->user_ns`；"park 不退出"只是延后爆炸
- 事实（DWARF 实测 QEMU `mm_struct`）：`owner 0x318`、`user_ns 0x320`、`exe_file 0x328`（`gdb -ex "ptype /o struct mm_struct"`）。
- 事实（代码）：
```
:4726  wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
:4727                 g_gl_random_table + GL_BOOTID_SLOT,
:4728                 mm_b + GL_OFF_MM_OWNER, hwfd, 1);
```
  默认 `GL_OFF_MM_OWNER 0x318`（`:92`）⇒ `value = mm+0x318` ⇒ 附带写落 **`mm+0x320` = `mm->user_ns`**，写入值 = `random_table+0x148`。
- 事实（内核消费者，两处）：
  - `kernel/fork.c:1023` `put_user_ns(mm->user_ns);` 在 `__mmdrop()` 内 → `kernel/user_namespace.c:195` `__put_user_ns()` → `schedule_work(&ns->work)`，`ns` = 垃圾 ⇒ **野指针进 workqueue**；
  - `fs/proc/base.c:2122` `struct user_namespace *user_ns = mm->user_ns;` → `make_kuid(user_ns, 0)` ⇒ 读垃圾 `ns->owner`（`user_namespace` 的 `count 0xC0 / parent 0xC8` 也都在垃圾指针上）。
- 后果：子进程一旦被 SIGKILL / OOM / 宿主清理（**非常可能**，见 F1），`__mmdrop` 就会拿垃圾 `user_ns` 去 `schedule_work`。"proof 子进程 park 不 exit"（`:1861-1866`，`/* H3 (review): … park instead of exiting. */ for (;;) pause();`）只把这一步推迟，**没有消除**。这解释了为什么 H3 的修复记录写的是"部分修了"。
- **额外发现（文档冲突，需 lead 定案）**：设备值 `GL_OFF_MM_OWNER=0x328`（`Makefile:205/215`、`REFERENCE-TABLE.md:688`）与 `REFERENCE-TABLE.md:705` 的 "`mm_struct` 则整体 -0x10" 自相矛盾：QEMU 实测 `owner=0x318`，-0x10 应得 **0x308**，不是 0x328。若设备真值是 0x308，write1 的 `value` 会指向 `mm+0x308`，附带写落 `mm+0x310`（不是 user_ns），`boot_id` 读到的也不是 task 指针 ⇒ `:4747` 的条件（`task >= 0xffff000000000000`）失败 ⇒ 链路静默停在此处。
- 建议：(a) 先定案 `0x308 vs 0x328`（用 `Image-hma` 反汇编 `mm_update_next_owner` 的 `ldr x8,[x0,#808]`——注意 kallsyms 地址落在 CFI thunk，要顺 `b <body>` 找本体，`REFERENCE-TABLE.md:690-700` 有方法）；(b) 保守做法：write1 之后**立刻再补一笔**把 `mm->user_ns` 恢复成 `&init_user_ns`（多 1 笔写 + 1 个 `-D`，`locks[6]` 目前空置可用）。

### F6【High】【事实】slide 捕获判据过宽：把"页被改过"当"`sched_class` 被写入"
```
:2231  memcpy(&leaked, buf + CAP_SCLASS_PAYLOAD_OFF, 8);
:2232  if (leaked >= 0xffff000000000000ull)
:2233      g_cap_slide = leaked - GL_LINK_RT_SCHED_CLASS;
:2239  if (g_cap_slide && (g_cap_slide & 0x1fffffull) == 0)
:2240      printf("[capture] DRAIN-CAPTURE-OK …");
:2241  else
:2242      printf("[capture] DRAIN-CAPTURE-FAIL (leaked not a canonical pointer)\n");
```
- 事实：唯一真正影响后续行为的是 `leaked >= 0xffff0000_00000000`；2MB 对齐只是 printf 的条件（`:2209` 附近 `hit = (int)i;` 之后同样没有 gate）。**FAIL 不打 return、不清零 `g_cap_slide`、不 park。**
- 事实：`hit` 的判定（`:2209` 一带）是"任意 8 字节窗口与发送内容不同"。对一张被内核改写过 `wait_lock`/`rb_leftmost` 的页，这个条件**必然成立**——它证明的是"某页被改过"，不是"`FT->sched_class` 被写成了 `&rt_sched_class`"。
- 事实（真实值范围）：QEMU 上 `rt_sched_class` 形如 `0xffffff8237dcdca0`（`scap-drain-r3.log:1171`），设备链接值 `0xffffff800a35b430`。任何落在 `>=0xffff…` 的垃圾都会被当成合法泄漏。
- 后果：错误 slide ⇒ `random_table` / `init_cred` / hkip 位图全部错位 ⇒ `gl_write` 往任意内核地址写指针 ⇒ 设备 `PANIC_ON_OOPS=y` 直接重启。
- 建议：把以下四条合并成一个 `capture_ok`，失败则 **`g_cap_slide=0` 并 park**：
  ① 2MB 对齐；② `(leaked>>48) == (GL_LINK_RT_SCHED_CLASS>>48)`；③ `0 < slide < 128GiB`；④（QEMU）kallsyms/syms 三路交叉（`:2295-2330` 已有，但目前只是 printf）升级为硬门禁。

### F7【High】【事实】`GL_NO_KALLSYMS` 下"没有 slide"只打印不加锁，链路被静默跳过并被当成成功
```
:4602  } else {
:4603      printf("[gl] SLIDE-CHAIN: capture produced no slide -- the cred chain
:4604             "would have no symbol source, refusing to run\n");
:4605  }
:4606  fflush(stdout);
```
- 事实：`slide==0` 时 `gl_ksym()` 在 `GL_NO_KALLSYMS` 下直接 `return -1`（`glstage.c:646-650`），故 `g_gl_random_table/g_gl_init_cred/g_gl_zero` 保持 0 ⇒ `:4725` 的 `if (mm_b && hwfd >= 0 && g_gl_random_table && g_gl_init_cred)` 为假 ⇒ **整段 cred 链被跳过**，但此前 `:4520` 的 probe 写**已经**把 `mm->total_vm` 写成 `S`，进程继续跑完 reclaim 报告并按 `burst_sends == SPRAY_SOCKS` 决定返回码。
- 后果：**"refusing to run" 是假话**；返回码不反映"没提权"。当前设备目标因 S2 先 park（`:4612`）而侥幸挡住——属于"靠另一个 bug 兜底"。
- 建议：`:4602` 分支改 `gl_park_safe(hwfd, "no-slide")` 或至少 `pause()`；main 在"未执行任何 cred 写"时返回非 0。

### F8【High】【事实】probe 与 write1 复用同一个 fake lock（`locks[0]`），违反 glstage 自己的不变量
```
:4520  wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
:4521                 g_gl_mm_b + GL_OFF_MM_TOTAL_VM, target_page, hwfd, 1);   // probe
…
:4726  wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
:4727                 g_gl_random_table + GL_BOOTID_SLOT,
:4728                 mm_b + GL_OFF_MM_OWNER, hwfd, 1);                          // write1
```
- 事实（不变量，`exploit/include/glstage.h:50-52`）：
```
/* Each *(target) = value needs its own (fake lock, fake top waiter) pair,
 * because the walk dequeues the waiter and clears its rb node. */
```
  而设备目标（`dev-nosym` / `dev-unix-nosym` / `devprobe`）**同时**定义 `GL_CHAIN_PROBE` 与 `GL_CHAIN_CRED`，所以同一进程里 probe 先跑、write1 后跑，**都取 `locks[0]`**。
- 事实（机制）：`rt_mutex_dequeue`（`kernel/locking/rtmutex.c:312-319`）`rb_erase_cached(&waiter->tree_entry, &lock->waiters)`；但 `__rb_change_child` 在 `parent != NULL`（= `value & ~3`，永不为 0）时**不更新 `root->rb_node`**（`rbtree_augmented.h:134-144`）。⇒ 第一次写完后，fake lock 的 `waiters.rb_root.rb_node` 仍指向那个**已在空转 waiter 线程栈上**的旧节点。第二次 `rt_mutex_enqueue`（`rtmutex.c:994`）会把它当 `parent` 并写它的 `rb_right`，`rb_insert_color_cached` 再顺 `__rb_parent_color` 上溯到 `value&~3` 指向的内存。
- 【推测】QEMU 上"侥幸"通过（`write1 rc=0` 且 boot_id 能读）是因为旧节点字段恰好全 0、上溯很快停止。属未定义行为，不值得继续赌。
- 建议：probe 保留 `locks[0]`，write1 改 `locks[1]`，HKIP/bytezero 顺延。当前 `GL_PAIR_COUNT=10` 的分配是 `0(probe) 1/2(hkip bitmap) 3,4(cred) 5(bytezero) 7,8(S2 redirect) 9(cleanup)`，**没有余量**（`locks[6]` 是唯一空位）⇒ 同时把 `GL_PAIR_COUNT` 提到 12。

### F9【High】【事实】HKIP 三条路径：QEMU 验的不是设备要用的那条；DIRECTMAP 的 tgid 破坏是确定性的
1) **bitmap 写**（默认分支 `:4843-4892`）：QEMU 上 6 次 PROOF 全部走这条（`[gl] hkip bit: bits=0x… pid=207 write@0x…+0x14 rc=0` + `hkip gid bit`）。设备 `CONFIG_HHEE=y` 把位图页注册为只读+监控，EL1 直写 fault ⇒ `PANIC_ON_OOPS` 重启。代码注释 `:4793-4798` 已承认。**⇒ "QEMU 提权成功"不能外推到设备。**
2) **pid=0 via bytezero**（设备路径 `:4825-4842`）：写 4 字节 0 到 `task+0x5F8`。按 `include/linux/hisi/hkip.h:52-56`，`pid==0` 直接返回 `def_value`，而 `drivers/hisi/hhee/hkip/critdata.c:61` 传 `true` ⇒ `hkip_check_uid_root()` 在 `:62` 立刻 `return 0`（放行），不碰位图。**副作用**：同一个 `pid==0` 让**所有以 pid 为索引的 HKIP 位图检查**都走 `def_value`（`hkip.h:105` `hkip_is_kernel_fs()` 也用同一宏）⇒ 对该任务整套 HKIP 位图防护等于关闭。这是"能用但有代价"的旁路，必须写进契约。
3) **DIRECTMAP**（`:4799-4824`，A/B 专用）：`value = g_gl_mm_b & ~0xffffffff` ⇒ `*(u32*)(task+0x5F8)=0`，同时 `*(u32*)(task+0x5FC) = value>>32 = 0xffffffXX`。`0x5FC` 紧邻 pid，就是 **`tgid`**（`REFERENCE-TABLE.md:684`，`task_struct` 连续布局）。
   - **后果（不需设备即可确定）**：`getpid()` 仍返回旧值（glibc 缓存），但 `/proc/<pid>` 目录名按 **tgid** 生成 ⇒ 父进程随后**所有** `snprintf("/proc/%d/…", g_gl_pid_b)` 全部 ENOENT：`:4902` 之后的 `/proc/<pid>/status` 读回（`:4938`）、以及 `:4910-4919` 的 proof 文件等待（40×100 ms）整段静默跳过。这比旧审查 H5（"地址可能未映射"）更硬、更确定。

### F10【High】【事实】"两套常量混用"逐目标核对：**偏移没混，地址混在一处死宏**
逐目标核对（`exploit/Makefile`）：

| 目标 | 行 | 类型 | `GL_TASK_HKIP_INDEX_OFF` | `GL_OFF_REAL_CRED/CRED/MM_OWNER` | `GL_LINK_*` |
|---|---|---|---|---|---|
| `ghostlock-dev-unix-nosym` | 205 | **设备** | 不传 ⇒ 默认 **0x5F8** ✓ | 0x7a8/0x7b0/0x328 ✓ | 设备地址 ✓；但多传 `GL_LINK_SYSCTL_BOOTID=0xffffff800ba01174` |
| `ghostlock-dev-nosym` | 215 | 设备 | 不传 ⇒ 0x5F8 ✓ | ✓ | 同上 |
| `ghostlock-dsym` | 246 | 设备 | 不传 ⇒ 0x5F8 ✓ | **不传** ⇒ 默认 0x8A0/0x8A8/0x318（QEMU 值）**✗** | 只传 `GL_LINK_SYSCTL_BOOTID`；**同时定义 `GL_NO_KALLSYMS=1` 与 `GL_SYMS_FILE_DEFAULT="/data/local/tmp/syms.txt"`（自相矛盾，见 F16）** |
| `ghostlock-dev` | 254 | 设备 | 不传 ⇒ 0x5F8 ✓ | 不传（QEMU 值）**✗** | 只传 `GL_LINK_SYSCTL_BOOTID` |
| `ghostlock-scap-full` | 160 | QEMU | **0x6F0** ✓ | 默认 QEMU ✓ | 含 `GL_LINK_SYSCTL_BOOTID=0xffffff800a98c100` |
| `ghostlock-scapq-full` | 184 | QEMU | 0x6F0 ✓ | 默认 ✓ | 含 QEMU 值 |
| `ghostlock-scapq-dmz` | 187 | QEMU | 0x6F0 ✓ | 默认 ✓ | — |

- **结论 1（任务里担心的冲突不成立）**：`0x5F8` 默认 vs `-D…=0x6F0` 没有混用——传 0x6F0 的只有两个 QEMU 目标，**设备目标全部走默认 0x5F8**，与 `REFERENCE-TABLE.md:684` 一致。这条可以关掉。
- **结论 2（真问题）**：`GL_LINK_SYSCTL_BOOTID` **在全文件只出现在定义处**（`:108-109` `#ifndef / #define GL_LINK_SYSCTL_BOOTID 0ull`，`grep -c` = 2），**没有任何使用点**。而四个设备目标都传了它（`0xffffff800ba01174`），三个 QEMU 目标传的是 **QEMU 值 `0xffffff800a98c100`**。这是"两套常量混用"的**唯一实例**；目前无害（宏未使用），但只要有人"顺手"在 cleanup 里启用它，QEMU 地址就会写进设备 `.data`。
- **结论 3（真问题）**：`ghostlock-dsym` / `ghostlock-dev` 是**设备目标却用 QEMU 偏移**（0x8A0/0x8A8/0x318），且 `dsym` 没有 `GL_CHAIN_PROBE`/`GL_SCHED_CAPTURE` ⇒ 无 slide、无 `random_table` ⇒ 触发 F7 的静默跳过。**必须标记为"非提权目标"**，否则会被当成设备二进制推上去（旧审查 H12 的 `device-run.sh` 就固定推 `ghostlock-dsym`）。
- **结论 4（新发现，F16）**：`ghostlock-dsym` 同时定义 `-DGL_NO_KALLSYMS=1` 与 `-DGL_SYMS_FILE_DEFAULT='"/data/local/tmp/syms.txt"'`，而 `gl_ksym()`（`exploit/src/glstage.c`）**先走 `GL_SYMS_FILE_DEFAULT` 分支、后走 `GL_NO_KALLSYMS` 的 `return -1`**。即：`dsym` 名字叫"零符号"，实际**会读 `/syms.txt`**，而 `:2426-2434` 的启动横幅仍无条件打印"no /proc/kallsyms, no /syms.txt, no GL_SYMS_FILE"。更关键的是：`dsym` **没有** `GL_CHAIN_CRED` 之外的 `GL_SCHED_CAPTURE`/`GL_CAPTURE_OWNER`，所以 `g_cap_slide` 恒 0，`gl_ksym` 的成功也救不了它——`g_gl_random_table` 能取到（`:4387` 无条件调 `gl_ksym`），但 `:4587` 的 `GL_NO_KALLSYMS && GL_CHAIN_PROBE` 块整段不编译（无 `GL_CHAIN_PROBE`），于是 `:4725` 条件里的 `g_gl_init_cred` 为 0 ⇒ 整段 cred 链跳过。**`dsym` 是彻底的僵死目标**（既无 slide 也无 probe），必须从"设备候选"里删除或重命名。
- 建议：删掉 `GL_LINK_SYSCTL_BOOTID`（含 7 处 `-D`）；`dsym`/`dev` 的 recipe 加显式 QEMU 偏移注释或改名。

### F11【High】【事实】`gl_park_safe()` 只是"park"，不是终态：armed pipe + PDEATHSIG 一杀就炸
```
:2390  static void gl_park_safe(int hwfd, const char *why)
:2392      uint64_t scrub = g_gl_page.base ? g_gl_page.base + 0x2000 : 0;
:2395      if (g_gl_random_table && g_cap_slide && scrub)
:2396          rb = gl_write(g_gl_page.locks[GL_PAIR_COUNT - 1], g_gl_page.task,
:2397                        g_gl_random_table + GL_BOOTID_SLOT, scrub, hwfd, 1);
:2402      for (;;) pause();
```
- **C4 的修法是对的（旧审查该项可判闭合）**：`scrub` 指向**我们自己的页** +0x2000（payload `0x1000-0x1FFF` 是 fake task，0x2000 起空闲），附带写落在 `scrub+8` 仍在页内；且要求 `g_cap_slide!=0` 才写，避免"未重定位地址"（旧审查 Medium 项也闭合）。`proc_do_uuid` 若见 `uuid[8]==0` 会 `generate_random_uuid(scrub)`（`random.c:2144-2148`），写入同样在本页内，无害。
- **未闭合的部分**：
  1. **park 不防 SIGKILL**。仓库里所有相关子进程都设了 `PR_SET_PDEATHSIG=SIGKILL`（`:295`、`:1395`、`:1879`）。父进程被 `kill -9`/OOM/adb 断开带走 ⇒ 子进程被杀 ⇒ `exit_files` → `free_pipe_info()`（`fs/pipe.c:690-704`）→ `pipe_buf_release` → `anon_pipe_buf_release()`（`fs/pipe.c:129-143`）：`page_count(page)==1 && !pipe->tmp_page` 时把**伪造的 slab 页**存进 `pipe->tmp_page`，否则 `put_page()`。两条分支都在伪造的 `struct page` 上操作（`_refcount`/`lru`/`slab_cache`），而 S2 redirect（`:475`）已经把 `buf[0].page` 改成了 `PG(candidate)`。
  2. `gl_park_safe` 的调用点只有三处（`:4840` hkip 失败、`:4967` 成功、`:4975` owner 读失败）；**F7 的 no-slide 路径没有调用它**。
  3. `locks[GL_PAIR_COUNT-1] = locks[9]` 只够一次；若 `gl_park_safe` 被调用两次（例如 hkip 失败后又落到别的分支），第二次会在已污染的 fake lock 上做写（同 F8 机制）。
- 建议：统一所有失败路径到 `gl_park_safe`；进入 armed 状态后 `prctl(PR_SET_PDEATHSIG, 0)` 并 `signal(SIGTERM/SIGINT/SIGHUP, SIG_IGN)`，把"sudden death"面关到最小；残余风险（父被 SIGKILL 时内核可能炸）写进契约。

---

## 3. Medium

### F12【Medium】【事实】`GL_BOOTID_SLOT=0x148`：**两套构建都正确**（独立字节级验证，可结案）
- 源码事实：`random.c:2177` `struct ctl_table random_table[]`，index 0..4 = poolsize / entropy_avail / read_wakeup_threshold / write_wakeup_threshold / urandom_min_reseed_secs，**index 5 = boot_id**（`:2214-2221`，`.data = &sysctl_bootid`）；`struct ctl_table` 在本内核是 **0x40 字节**（`procname 0x0 / data 0x8 / maxlen 0x10 / mode 0x14 / child 0x18 / proc_handler 0x20 …`，`include/linux/sysctl.h:117-128`），故 `random_table[5].data = base + 5*0x40 + 8 = base + 0x148` ⇒ `:754 #define GL_BOOTID_SLOT 0x148u` **正确**。
- **独立验证（不依赖上述布局假设）**：两套镜像的 `.rela.dyn` 都在**恰好 `random_table+0x148`** 有一条重定位，addend 就是 `sysctl_bootid`：
  - 设备 `work/ota/Image-hma`：offset `0xffffff800b662368`（= `0xffffff800b662220 + 0x148`），addend `0xffffff800ba01174` = `sysctl_bootid`（`Image-hma.kallsyms:199283`）✓
  - QEMU `build/kout-arm64/vmlinux` + `build/System.map`：同一 +0x148，addend `0xffffff800a98c100` = QEMU `sysctl_bootid` ✓
- ⇒ **任务第 2 问的"核对 `GL_BOOTID_SLOT` 与 random.c 索引语义"：通过。** write1 的 target 是对的；问题在 `value`（F5）与其附带写。

### F13【Medium】【事实】bytezero 的 `off` 与 `task+0x5F8` 配合正确，但账目只能撑 1 次
```
glstage.c:130   if (off < 1 || off > 4092) return -2;
ghostlock.c:539 int brc = gl_bytezero_init(g_s2_bufs, g_s2_wr[g_s2_sel],
:540                                  (unsigned)g_s2_bufs_per_pipe, hwfd,
:541                                  &lock, 1, g_gl_page.task);   ← n_locks = 1
:542 gl_bytezero_seed(1);
```
- 事实：`0x5F8 & 0xfff = 0x5F8 ∈ [1,4092]` ✓。
- 事实：`n_locks=1` + `seed(1)` ⇒ `gl_bytezero_remaining()` = `min(1-0, (256-1)/2)` = **1**。即**只够写一次**；当前只有一个 pid 字段要清，刚好够，但任何"失败重试一次"的改动都会拿到 -3。
- 建议：改传 `&g_gl_page.locks[5]` 且 `n_locks=2`（`locks[5]`、`locks[6]`，后者当前空置），给重试留余量。

### F14【Medium】【事实】ksnitch：判据在真机可用、线程不泄漏；两处可改进
- 事实（真机成功）：`dev-devprobe-r{2..5}.log` 都有 `[ks] MM_LEAKED=0x…`，约束数 12/12 到 24/24 全匹配（`full match at base 0x…`），**这条侧信道是本项目在真机上唯一被证实工作的部分**。
- 事实（H6 闭合）：`ksnitch.c:354-355` `KS_LINEAR_SIZE=2GiB`、`KS_LINEAR_MAX=16GiB`；`:696` `want_span = (end>start) ? (end-start) : KS_LINEAR_SIZE`；`:701-721` 读 `MemTotal` 取大再钳到 16 GiB；真机日志 `pages=32769 span=128MB`。⇒ 设备 8 GiB 被覆盖。
- 事实（线程不泄漏）：`drop_pile()`（`:247-273`）`pthread_join` 全部线程并 `g_made=0`；所有早退分支（`:398` slabinfo 失败、`:435` mmap 失败、`:502/561/618` calloc 失败）都发生在 `build_pile*` 之前 ⇒ 无线程残留。另外 `ksnitch` 在 ghostlock 里是 fork 出来的子进程（`ghostlock.c:26 #define main ksnitch_main`），退出即整体回收。
- **可改进 1**：`argc != 3` 分支（`:675-680`）在 pile 已建、扫描之前 `return 2`——但**它确实设置了 `g_shared_mm_state=-2`**（`:677-678`），所以我原先担心的"父进程干等 300 s"不成立；**改为**：早退分支里 `return 1` 的几处（`:561`、`:618`）**没有**设 state，那几处才是会让父进程白等的点（`ghostlock.c:2497` 的 `while state==0 && <300000ms`）。
- **可改进 2**：接受逻辑里 `full_match` 可覆盖预测反驳（`:870-883`）：`ncons>=8` 时即使预测被反驳也接受，真机日志 `model accepted: 13 constraints, prediction unavailable` 走的正是这条。若 13 条"约束"取自同一 8 字节字的多个偏移，实际熵远低于 2048^13。建议对 `cons[]` 做去重（同 cacheline/同页只计 1 条）并打印去重后的有效约束数。

### F16【Medium】【事实】`ghostlock-dsym` 的"零符号"是假的，且它的 `GL_DEVICE_CLEANUP` 在无 slide 时等于空转

> **更正声明**：这一条我最初判成 High，写"`dsym` 会执行 write1 却没有 cleanup"；逐条核对 Makefile 246 行的完整 `-D` 集合后**该结论不成立**，现降级为 Medium 并按事实重写。保留此条是因为它下面的"横幅说假话"与"cleanup 空转"两点仍然成立。

- 事实（`Makefile:246` 的完整 `-D` 集合，22 个）：含 `-DGL_S2_INTEGRATION=1`、`-DGL_DEVICE_CLEANUP=1`、`-DGL_CHAIN_CRED=1`、`-DGL_HKIP_PID_ZERO=1`、`-DGL_NO_KALLSYMS=1`、`-DGL_SYMS_FILE_DEFAULT='"/data/local/tmp/syms.txt"'`；**不含** `GL_CHAIN_PROBE`、`GL_SCHED_CAPTURE`、`GL_CAPTURE_OWNER`、`GL_LINK_*`、`GL_OFF_REAL_CRED/CRED/MM_OWNER`。
- 事实（假"零符号"，`exploit/src/glstage.c` 的 `gl_ksym`）：`GL_SYMS_FILE_DEFAULT` 分支**先于** `#ifdef GL_NO_KALLSYMS` 求值：
```
#ifdef GL_SYMS_FILE_DEFAULT
    if (gl_ksym_file(GL_SYMS_FILE_DEFAULT, name, out) == 0) return 0;
#endif
    const char *envf = getenv("GL_SYMS_FILE"); …
#ifdef GL_NO_KALLSYMS
    (void)name; (void)out; return -1;
#else
    … /proc/kallsyms …
```
  ⇒ 只要设备上存在 `/data/local/tmp/syms.txt`，`dsym` **就会读它**。而 `:2426-2434` 的启动横幅仍无条件打印 `"syms: disabled (GL_NO_KALLSYMS: no /proc/kallsyms, no /syms.txt, no GL_SYMS_FILE)"`——**打印的是假话**。
- 事实（cleanup 空转）：`gl_park_safe()` 的恢复写有 `g_cap_slide` 门槛（`:2395`）；`dsym` 无 `GL_SCHED_CAPTURE`/`GL_CAPTURE_OWNER` ⇒ `g_cap_slide` 恒 0 ⇒ **即便走到 `gl_park_safe`（`:4840` 的 hkip 失败路径），也只会 park，不会恢复 `random_table[5].data`**。`GL_DEVICE_CLEANUP`（`:4955`）虽然已定义，但它位于 `:4902` 的 `if (rp==0 && rg==0 && r2==0 && r3==0 && …)` 内层，成功路径以外进不去。
- 事实（真正的后果链，且被前置条件挡住）：`dsym` 的 `write1` 守卫是 `:4725` `if (mm_b && hwfd >= 0 && g_gl_random_table && g_gl_init_cred)`——有 `/syms.txt` 时两个符号都能取到，所以**只要 S2 成功**，`dsym` 就会执行 `write1`（`random_table+0x148 ← mm_b + 0x318`，QEMU 偏移，附带写打坏 `mm->user_ns`），然后 HKIP 失败 park 且不恢复。**但 `:4612` 的 S2 闸在 write1 之前，且 S2 至今 0 次成功 ⇒ 这条路径目前不可达**。
- 结论：`dsym` 是"名字与行为不符 + cleanup 空转的**潜在**风险目标"，不是当前危险源。**别把它当设备候选**，但也不必紧急处置。
- 建议：给 `dsym` 补 `GL_SCHED_CAPTURE`+`GL_CHAIN_PROBE`+`GL_OFF_*`（或直接删除该目标）；把 `:2426-2434` 的横幅改成按 `GL_SYMS_FILE_DEFAULT` 是否存在来打印。

---

### F15【Medium】【事实】`GL_TASK_PID_OFF` 是死宏，且注释仍在误导

```
:77  #ifndef GL_TASK_PID_OFF
:78  #define GL_TASK_PID_OFF 0x6F0ull
:83   * real_cred 0x7A8 / cred 0x7B0 / mm->owner 0x328 … and GL_TASK_PID_OFF 0x5F8 -- no code change, just -D flags.
```
全文件除定义/注释外**无任何使用**；真正生效的是 `GL_TASK_HKIP_INDEX_OFF`（`:104`）。`REVIEW-FIXES-A.md` 说"已移除 Makefile 里的 `-DGL_TASK_PID_OFF=0x5f8`"——Makefile 确实没了，但源码定义与 `:83` 的误导注释还在。
- 建议：删 `:77-79`，把 `:83` 改成 `GL_TASK_HKIP_INDEX_OFF`。

---

## 4. 旧审查条目闭合度复核（C3/C4/C5/C7/H1/H3/H5/H11）

| 旧编号 | 我的独立判定 | 证据 |
|---|---|---|
| **C3**（fail closed 没关闭 / 悬空 oracle / armed pipe） | **部分闭合**。S2 失败 park（`:4612-4619`）、HKIP 失败 park（`:4840`）、成功 park（`:4967`）、owner 读失败 park（`:4975`）。**但 no-slide 不 park（F7），且 park 不防 SIGKILL（F11）**。 | `:4612`、`:4840`、`:4967`、`:4975`、`:4603` |
| **C4**（cleanup 用 `sysctl_bootid` 当 value ⇒ 8 字节越界） | **闭合**。value 改为本页 `base+0x2000`，附带写留在页内；且加 `g_cap_slide!=0` 门槛。 | `:2392`、`:2395-2397` |
| **C5**（污染 `init_cred` / 二次成功释放静态 cred） | **"污染"已证实且更严重（精确到 gid/suid，§0.3）；"二次释放"被 marker 挡住，但 marker 语义错且失败仅 WARNING** ⇒ **仍 Critical**。 | `:4894-4897`、`:4697-4721`、日志 14/15 |
| **C7**（`gl_write` 不校验触发结果却返回成功） | **部分闭合**。`sched_setattr` 返回值已检查（`glstage.c:452-460`），`carrier_rc` 已记录（`:165`、`:239`）。**但 `g_carrier_rc` 没有参与返回判定**，而真机上恰恰是 carrier 没到（F1）⇒ 建议把 `carrier_rc` 纳入。 | `glstage.c:437-460` |
| **H1**（设备目标缺 S2 集成 ⇒ HKIP 必 fail closed） | **闭合**（四个设备目标都有 `-DGL_S2_INTEGRATION=1`：Makefile 205/215/246/254）。**但 `dsym`/`dev` 缺 `GL_CHAIN_PROBE`/`GL_SCHED_CAPTURE` ⇒ 无 slide ⇒ F7/F10**。 | Makefile |
| **H3**（write1 附带写破坏 `mm->user_ns`/`exe_file`） | **未闭合，只是延后**（F5）。proof 子进程 park 确实避免了立刻 `__mmdrop`，但 SIGKILL 仍触发；且 `0x308 vs 0x328` 的文档冲突未定案。 | `:4726-4728`、`fork.c:1023`、`REFERENCE-TABLE.md:688/705` |
| **H5**（DIRECTMAP 4 GiB 对齐地址可能未映射） | **未闭合（已降级为 A/B 专用）**；我补一条更确定的后果：`tgid` 被写坏 ⇒ `/proc/<pid>` 全 ENOENT（F9-3）。 | `:4799-4824` |
| **H11**（cred 链后误调 `gl_escalate`） | **闭合**。`#if !defined(GL_CHAIN_CRED) && !defined(GL_CHAIN_ORACLE)`（`:5006-5009`）。 | `:5006-5009` |

**旧审查里我认为"确实已闭合、不要再去动"的**：C4、H1（就"集成"这一点）、H11、以及 Medium 的"cleanup 的 slide 依赖"。**不要**在下一轮再改这四处。

---

## 5. 附带写破坏总表（回答"每一笔到底破坏什么、要不要修"）

| 写 | 附带写地址 | 本来是什么 | 后果 | 修不修 |
|---|---|---|---|---|
| probe | `S+8` | 我们的填充 | 无 | 否 |
| write1 | `mm+0x320`（QEMU）/ `mm+0x328/+0x310`（设备，待定案） | `mm->user_ns` | `__mmdrop→schedule_work(垃圾)`；`proc_pid_owner→make_kuid(垃圾)` | **要**（F5） |
| S2 redirect ×2 | `PG+8` | `struct page.freelist/s_mem` | SLUB 下次分配该页时读伪造 `freelist`（`slub.c:497-546` cmpxchg_double）；该页是 pipe 私有页且进程 park 不释放，风险被推迟 | 观察 |
| HKIP pid=0 | **无**（pipe 合并路径） | — | — | 否 |
| write2 + write3 | `init_cred+8` | `{gid, suid}` | **全局静态 cred 污染，跨进程、不可撤销** | **要**（F4） |
| cleanup | `scrub+8`（本页） | 我们的填充 | 无 | 否 |

---

## 6. 对 19:24 并发改版（S2 判据重写）的意见

改版后 `s2_verify_and_arm()` 用 `resized>0 && nfd_pipes>=2` 作 fail-closed 门槛（`:451-457`），并用"redirect 两个候选 + 读回 `word0 == PG(candidate)`"作**自证**（`:475-530`）。方向我认同（读回优于 slab 计数器），但三点必须补：
1. **"先证后写"仍不成立**：两笔 redirect 写（`:475`）发生在"候选属于我们的 pipe"被证明**之前**，只是事后能判真假。这与旧 C2 的诉求（先证后写）仍有差距。
2. **读回判据逻辑正确**（我逐行验过）：redirect 后 `buf[0].page = PG(candidate)`，`read(fd, b, 4095)` 读的正是 `candidate` 指向的 bufs 数组，其首 8 字节就是 `bufs[0].page` ⇒ `w0 == pg[k]` 是自证；未命中的 pipe 读到 warm 填充（`:449-457` 注释已说明），判据能正确拒绝。
3. **真机上 `resized` 是"自报家门"**（子进程通过 `s2_pkt.resized` 上报，`:159` 字段定义、`:397` 父进程赋值）。若子进程 `F_SETPIPE_SZ` 静默失败但计数器仍加 1，门槛即失效。建议父进程侧对拿到的 fd 用 `fcntl(F_GETPIPE_SZ)` 逐个复核。

---

## 7. 四句话总结

1. **"当前有没有任何一个二进制能在真机上完成提权"→ 没有**，且卡点不在 cred 偏移，而在**写原语之前**：真机 4 次运行全部停在 `WAIT_REQUEUE_PI=-1 e=110` 之后（`carrier landed` 计数 0）；即便 carrier 通了，S2 也是 fail-closed 硬前置且 0 次成功；即便 S2 通了，bytezero 只够一次、`GL_PAIR_COUNT` 无余量、probe 与 write1 复用同一 lock。
2. **C5 已可定案并要升级**：`init_cred.gid/suid` 被 write3 的附带写改成 `task+0x8A8` 的两半（14/15 日志精确命中，r24 是"未发生"）。**QEMU 那 6 次 PROOF 是污染内核里的成功**，不能作为链路干净的证据。
3. **F16（Medium，我自我更正过）**：`ghostlock-dsym` 的"零符号"是假的（会读 `/syms.txt`），且无 slide ⇒ `gl_park_safe` 不恢复 `random_table`。但缺少 `GL_OFF_*`/`GL_CHAIN_PROBE`、且 S2 闸在 write1 之前，所以**目前不可达**；删掉或补齐即可，不必紧急处置。
4. **附带写落点已逐笔算清**：恒落 `value+8`（不是 +0x10）。真正炸的三处：`init_cred+8`（gid/suid）、`mm->user_ns`（write1）、DIRECTMAP 的 `tgid`。**`GL_BOOTID_SLOT=0x148` 两套镜像都对（`.rela.dyn` 定案）；`GL_TASK_HKIP_INDEX_OFF` 的 0x5F8/0x6F0 也没有混用**——唯一真实的两套常量混用是**未被使用的死宏 `GL_LINK_SYSCTL_BOOTID`** 被塞进了设备目标。

---

## 附录：本报告用到的复现命令（全部只读）

```bash
# A) C5 污染复算（14/15 命中；r24 是"未发生"）
python3 - <<'X'
import re,glob,os
for f in sorted(glob.glob('work/logs/gl-cred-r*.log')):
    u=open(f,errors='ignore').read()
    mo=re.search(r'mm->owner = (0x[0-9a-f]+)',u)
    m=re.search(r'Uid:\t\S+\t\S+\t(\S+)\t\S+\s*\nGid:\t(\S+)',u)
    if mo and m:
        w=(int(m.group(1))<<32)|int(m.group(2))
        print(os.path.basename(f), hex(w), hex(int(mo.group(1),16)+0x8a8),
              w==int(mo.group(1),16)+0x8a8)
X

# B) GL_BOOTID_SLOT 独立验证（设备镜像 .rela.dyn，找 offset==random_table+0x148 的记录）
python3 - <<'X'
import struct
d=open('work/ota/Image-hma','rb').read()
base=0xffffff8008080000
want=0xffffff800b662220+0x148
target=struct.pack('<Q',want)
# 已知该区间的 reloc 记录在 0x31d9000..0x31da000（file offset）
lo,hi=0x31d9000,0x31da000
for o in range(lo,hi,8):
    if struct.unpack_from('<Q',d,o)[0]==want:
        info,add=struct.unpack_from('<Qq',d,o+8)
        print('reloc@',hex(o),'type',hex(info&0xffffffff),'addend',hex(add&0xffffffffffffffff))
X
# 期望输出：addend = 0xffffff800ba01174 == sysctl_bootid（Image-hma.kallsyms:199283）

# C) 真机写原语状态
grep -c "carrier landed" work/logs/dev-*.log      # 全部 0
tail -6 work/logs/dev-devprobe-r5.log             # 停在 WAIT_REQUEUE_PI=-1 e=110

# D) S2 历史战绩
grep -h "S2-VERIFY\|S2-GUARD" work/logs/*.log | sort | uniq -c   # 0 次 OK

# E) QEMU mm_struct 偏移（用于 F5 的 0x308/0x328 冲突）
gdb -batch -ex "ptype /o struct mm_struct" build/kout-arm64/vmlinux | \
  grep -E "owner|user_ns|exe_file"
```
