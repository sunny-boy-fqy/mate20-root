# T2 写原语独立审查（只读）— glstage.c / stamp.c / carriers.h

> 审查范围：`exploit/src/glstage.c`、`exploit/include/glstage.h`、`exploit/src/stamp.c`、
> `exploit/include/stamp.h`、`exploit/include/carriers.h`，必要时对照 `exploit/tools/ghostlock.c`
> 调用点、`exploit/Makefile` 构建宏、`build/Code_Opensource/kernel`（GPL 源码）、
> `recon/kernel_config.txt`、`build/layouts.json`、`work/logs/*.log`。
> 本次**未修改任何代码**，未跑 QEMU，未连设备。
>
> 约定：〔事实〕= 我在源码/日志里逐行核对过的；〔推测〕= 需要实测确认的推断。

---

## 0. 结论摘要

写原语的内核侧推理（rb_erase 单子节点路径、伪造 waiter 字段布局、chain walk 早退条件、
bz_pg 的地址算术）**经核对是正确的**，`target_hma_al00.h` 的 waiter/task/cred 偏移与
`build/layouts.json` 完全一致。但有 **2 条 Critical 级问题会让现役设备二进制把"没写进去"报成成功、
并让一整套工具链的载体模型从根上无效**，另有 6 条 High；这些上一轮审查
（`CODE-REVIEW-2026-12-14.md` C6/C7/H9/H4）都没有指到，或指到了但结论不够/修得不完整：

| 级别 | 数量 | 代表 |
|---|---|---|
| Critical | 2 | P2 `rc=0` 与"写落地"无关联（有日志实证）；P3 stamp.c 的 mcast 载体在内核里根本不落栈 |
| High | 6 | P1 伪 lock/waiter 对被复用、rbtree 残留；P4 measure-carriers.py 的 H9 修复只改了一半；P5 stamp.c 方向确实反、但 H9 给的替代值错；P6 `GL_WAITER_OFF=0x98` 的推导表漏一帧；P7 握手标志全局非 per-slot；P8 400ms 超时是机制载荷 |
| Medium | 4 | P9 自旋线程泄漏；P10 slot 回绕 + pair 边界；P11 bytezero 账目；P12 donor/FT 重叠 |
| Low | 3 | P13 RANDOMIZE_MEMORY 注释错（但常量对）；P14 qos 注释错；P15 四处矛盾的 waiter 深度 |

**建议：P2、P6 修好之前，不要让任何 `GL_CHAIN_PROBE`+`GL_CHAIN_CRED` 同时定义的二进制上真机**
（`ghostlock-dev`、`ghostlock-dev-nosym`、`ghostlock-dev-unix-nosym` 全部命中，见 Makefile:205/215/246）。

---

## 1. Critical

> 编号按发现顺序保留（P1 因复核后降级到 High，见 §2），不是按严重度排序。

### P2. `gl_write` 返回 0 与"这一笔写入是否落地"没有任何关系（有日志实证）

**严重度**：Critical

**事实**
- `exploit/src/glstage.c:447-462` 是唯一的错误判定：
  ```c
  /* C7 (review): ... 载体 ... 只把 scheduling call 当硬错误 */
  errno = 0;
  long sr = sched_nice(g_w_tid, 19);
  ...
  if (sr != 0) { ... return -1; }
  return 0;
  ```
  即：只要 `CMP_REQUEUE_PI` 回了 `-EDEADLK`（`:427`）且 `sched_setattr` 返回 0，
  就 `return 0`——不管载体的 `copy_from_user` 有没有发生、不管 `rb_erase` 有没有执行。
- 载体本身没有任何判定：`gl_carrier_send()` 的返回值只被记进 `g_carrier_rc` 并打印
  （`:247`、`:455`），从未参与控制流。mcast 分支的 `setsockopt` 在
  `copy_from_user` 失败时返回 `-EFAULT`（`net/ipv4/ip_sockglue.c:1072-1075`），
  这与"copy 成功、后续 family 校验失败返回 `-EADDRNOTAVAIL`"（`:1076-1080`）
  **在返回值上无法区分**——前者意味着栈上什么都没写。
- `sched_setattr` 也不是"walk 跑了"的充分条件：`rt_mutex_adjust_pi()` 在
  `waiter == NULL` 或 `rt_mutex_waiter_equal(waiter, task_to_waiter(task))` 时
  直接 return（`kernel/locking/rtmutex.c:1167-1170`），完全可能什么都没做，而系统调用照样返回 0。
- **实证**：`work/logs/scapq-r3.log:1202-1204`
  ```
  [gl] write2/3 rc=0/0
  [gl] RESULT: uid=2000 euid=2000
  ```
  两笔 cred 写都报告 rc=0，进程 `euid` 仍然是 2000。也就是说现役代码在 QEMU 上就已经
  "成功返回 + 未生效"，而链里**没有任何一步对 rc=0 做独立校验**。
- 设备 5 笔链里最后两笔（`ghostlock.c:4878-4881`：`real_cred` / `cred`）以及
  HKIP 那一笔，全都没有读回；`gl_park_safe` 的 cleanup 写也没有。

**后果**
- 设备上失败会被静默当成成功，然后继续往下写（cred 链后面的 cleanup 会去写
  `random_table`），把一次"没落地"放大成"半落地状态"：`boot_id` 的 `data` 指向
  `mm->owner` 之后没恢复、pipe 已 arm、`init_cred` 的 usage 已经减过——
  正是 C3/C4/C5 描述的那类不可逆污染，只是触发条件从"某一步失败"变成了
  "某一步静默失败"。
- 无法用返回值做任何 fail-closed 决策，也无法在真机上定位"到底哪一步没写进去"。

**建议修法**
1. 每笔写都要有**独立读回**：写 `mm->total_vm` 用 `/proc/<pid>/stat`（代码已有），
   写 cred 用 `/proc/self/status` 的 `Uid:`/`CapEff:`，写 `task->cred` 前后对比
   `getuid()`/`geteuid()`；写 HKIP 字段用一个可读回的代理（例如先写 `mm->start_code`）。
   把"读回值 == 期望值"作为 `gl_write` 的成功定义。
2. 载体必须能区分"copy 是否发生"：mcast 分支要求 `setsockopt` 返回
   `-EADDRNOTAVAIL`/`-EINVAL`（copy 已发生）；返回 `-EFAULT` 一律视为硬失败并返回 -1。
   erec 分支同理（`-ENOTTY`/`-EBADF` = 没进 copy）。
3. `gl_write` 增加一个"预期效果"参数（读回回调），或至少让调用点统一
   `if (rc != 0 || !readback_ok())`。
4. 保留 `-EDEADLK` 判定（那一条是对的），但不要把它当成写成功的证据。

---

### P3. `stamp.c`/`stamp.h` 的 mcast 载体（MCAST_MSFILTER）在内核里**不落栈**，整套几何模型与该 optname 无关

**严重度**：Critical（对 stamp 系列工具；对主链是"文档/工具误导"）

**事实**
- `exploit/include/stamp.h:18-23` 声称：
  ```
  * WHY THE CARRIER IS MCAST_MSFILTER
  *   Measured on this build (scripts/measure-carriers.py):
  *       setsockopt -> do_ip_setsockopt copy_from_user(sp+0x70, optval, 0x108)
  ```
  `exploit/include/stamp.h:56-62` 与 `exploit/src/stamp.c:103-107` 都按
  `MCAST_MSFILTER` 发火，payload 布局是 `struct group_filter`
  （`stamp.c:64-67`：`gf_interface@0`、`gf_group.ss_family@4`、`gf_fmode@132`、`gf_numsrc@136`）。
- 但本内核 `MCAST_MSFILTER` 分支**没有栈上 copy**：
  `net/ipv4/ip_sockglue.c:1114-1131`
  ```c
  case MCAST_MSFILTER:
  {
      ...
      gsf = memdup_user(optval, optlen);      /* 堆分配，不是栈 */
  ```
  `memdup_user` = `kmalloc_track_caller(len)` + `copy_from_user`（`mm/util.c:155-169`）。
  整个分支后续只操作 `gsf`/`msf`（`:1133-1170`），从未把 0x108 字节放在调用者栈帧上。
- 而 `check_from_user` 落栈的是**另一个** optname：`MCAST_*_SOURCE_GROUP`
  （`ip_sockglue.c:1060-1075`，`struct group_source_req greqs;` + `copy_from_user(&greqs,...)`），
  这正是 `glstage.c` 用的那个（`glstage.c:205`）。
- 两者不可互换：`group_filter` 的 `gf_group` 在 **+4**，`group_source_req` 的
  `gsr_group` 在 **+8**（`gsr_interface` 4 字节 + 8 字节对齐填充，见
  `include/uapi/linux/socket.h:14-20` 的 `aligned(_K_SS_ALIGNSIZE)`），
  `gsr_source` 在 +136。同一份 payload 不可能同时满足二者。

**后果**
- `stamp_reach`/`stamp_proof`/`stamp_chain`/`stamp_same_thread`/`trigger_test`
  （Makefile:65-78 全部链接 `src/stamp.c`）**无论怎么调 `prio_off` 都不可能命中 waiter**：
  它改的是 kmalloc 出来的临时对象，随后被 `kfree(gsf)`（`ip_sockglue.c:1163`）。
  这些工具历史上的 "hits=0 / 没反应" 有第二个独立解释，不只是 C6 说的跨线程问题。
- `stamp.h` 的"WHY THE CARRIER IS MCAST_MSFILTER"一段是**错误结论**，
  会继续误导后来者把 `CAR_MCAST_*` 当成有效几何。

**建议修法**
1. 把 `stamp.c/stamp.h/stamp_*` 明确标注为"历史 QEMU 实验，载体模型已证伪"，
   或者干脆把 optname 改成 `MCAST_JOIN_SOURCE_GROUP` 并重做 payload 布局
   （`gsr_interface@0`、`gsr_group.ss_family@8`、`gsr_source@136`）。
2. 从 `stamp.h` 删除 "WHY THE CARRIER IS MCAST_MSFILTER" 的结论段，改为指向
   `work/diag/E-CARRIER-CANDIDATES.md`（那份文档用的确实是 JOIN_SOURCE_GROUP，是对的）。
3. 若保留，加一行运行期断言：`setsockopt(fd, IPPROTO_IP, X, buf, sizeof)` 的
   `sizeof` 必须等于 `sizeof(struct group_source_req)`（0x108），用错 optname 时
   `optlen != sizeof` 会走 `e_inval`（`ip_sockglue.c:1070-1071`），根本到不了 copy。

---

## 2. High

### P1. 同一份伪 (lock, waiter) 对被两支写复用；伪 lock 的 rbtree 会跨调用累积指向栈上的陈旧 waiter

**严重度**：High

**事实**
- `exploit/include/glstage.h:49-53` 明确写下设计前提：
  ```c
  /* Each *(target) = value needs its own (fake lock, fake top waiter) pair,
   * because the walk dequeues the waiter and clears its rb node. */
  ```
  `glstage.h:78-83` 进一步声称 10 对"刚好余一对"。
- 但两支不同的写用了**同一对** `locks[0]`：
  - `exploit/tools/ghostlock.c:4477`（`GL_CHAIN_PROBE` 探针写）
    ```c
    wok = gl_write(g_gl_page.locks[0], g_gl_page.task, ...);
    ```
  - `exploit/tools/ghostlock.c:4683`（`GL_CHAIN_CRED` write1）
    ```c
    wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
                   g_gl_random_table + GL_BOOTID_SLOT, mm_b + GL_OFF_MM_OWNER, hwfd, 1);
    ```
- 这两个宏在**设备目标里同时定义**：`exploit/Makefile:205`（`ghostlock-dev-unix-nosym`）、
  `:215`（`ghostlock-dev-nosym`）、`:246`（`ghostlock-dsym`）都同时给了
  `-DGL_CHAIN_PROBE=1` 与 `-DGL_CHAIN_CRED=1`。即"probe 写成功后紧接着 write1 复用同一对"
  是**默认路径**，不是边角情况。
- 关键机制〔事实，逐个核对 `kernel/locking/rtmutex.c`〕。写原语真正产生
  `*(target)=value` 的不是页内那个假 top waiter，而是**伪造的内核栈 waiter**：
  chain walk 的 [7] 步 `rt_mutex_dequeue(lock, waiter)`（`:681`）→
  `rb_erase_cached(&waiter->tree_entry, &lock->waiters)`（`:317`），
  waiter 的 `rb_right=0`、`rb_left=target`、`__rb_parent_color=value`
  命中 `include/linux/rbtree_augmented.h:192-198` 的 `else if (!child)` 分支，
  执行 `tmp->__rb_parent_color = pc`（即 `*(target)=value`）。
- 但 [7] 步的**后半段** `rt_mutex_enqueue(lock, waiter)`（`:632`）会把这个
  **内核栈地址**写进我们载荷里的伪 lock：
  `rb_link_node(&waiter->tree_entry, parent, link)` 的 `*link = node`
  （`include/linux/rbtree.h:109`）会把 `lock->waiters.rb_root.rb_node`
  设成伪造 waiter 的栈地址；`rb_insert_color_cached(..., leftmost)`
  还会把 `rb_leftmost` 设成它。
- 伪 lock 的这两个字段在载荷里是**一次性静态布置**的
  （`glstage.c:321-324`：`plk+0x08=0`、`plk+0x10=waiters[i]`、`plk+0x18=?`），
  `gl_write` 不会在调用前修复它们。所以第二次写面对的是一个
  "`rb_node` 指向上一轮那个仍在自旋的线程栈槽、`rb_leftmost` 也指向它"的假 lock。
- 该线程**永不退出**（`glstage.c:249-251` 永久 `yield` 自旋），所以那块栈不会被复用，
  `rt_mutex_top_waiter()` 里的 `BUG_ON(w->lock != lock)`
  （`kernel/locking/rtmutex_common.h:66-73`）读的是上一轮的载荷。
  只要那一个字节被任何后续 syscall 覆盖，就是 BUG_ON panic。

**后果**
- 〔事实〕伪 lock 的 rbtree 状态跨调用残留，与 `glstage.h:49-53` 的设计前提直接冲突；
  `glstage.h:78-83`"余一对"的余量结论因此不成立（实际余量是 0）。
- 〔推测〕第二次写的 `*(target)=value` 大概率**仍然落地**：我按
  `rt_mutex_dequeue`/`rt_mutex_enqueue`/`rb_erase` 逐步推演，第二轮
  `leftmost` 是上一轮的栈地址、`a_new` 不在树里，走的仍是
  `else if (!child)` 分支，写语句本身成立。因此**这不是一个必然失败的 bug**，
  不要按"必然 panic"处理。
- 〔推测〕真正的危险是**残留状态随调用次数增长**：每笔写都会把
  `lock->waiters.rb_node` 改成该笔的 `value`（经 `__rb_change_child`）
  或改成该笔的伪造 waiter 栈地址（经 `rb_link_node`），
  而 `rb_leftmost` 永远停在第一轮那个栈地址上。
  一旦 `leftmost` 所属的线程栈被后续 syscall 覆盖（例如同一线程上又发生了别的
  系统调用，或该 slot 被复用），`rt_mutex_top_waiter()` 的 `BUG_ON` 就会 panic；
  这正是我无法在只读条件下排除的失败模式。

**建议修法**
1. 立刻让 `GL_CHAIN_PROBE` 的探针写改用**不与 CHAIN_CRED 共享**的一对
   （例如 `locks[9]`，目前只被 cleanup 用一次），并在 Makefile 里
   断言 `GL_CHAIN_PROBE` 与 `GL_CHAIN_CRED` 的 pair 集合不相交。
2. 给 `gl_write` 加 pair 使用登记：`struct gl_page` 增加
   `uint8_t pair_used[GL_PAIR_COUNT]`，`gl_write` 按传入的 `fake_lock`
   反查下标，第二次使用直接 `abort()` 并打印下标。这是零成本的护栏。
3. `GL_PAIR_COUNT` 从 10 提到 16（`0x400 + 16*0x100 = 0x1400`，正好顶到 FT，
   所以要么把 `GL_PAIR_STRIDE` 降到 0x80，要么把 FT 挪到 0x1800 并同步
   `GL_SCHED_CAPTURE` 的 `PRV = S + 0x1800`）。
4. 如果要保留"复用同一对"，就必须在每次 `gl_write` 之前**重新 spray 覆盖**
   该 pair 的 `rb_node`/`rb_leftmost`，或者把伪 lock 的 `waiters` 换成
   每次写都不同的地址（等于"每笔写一对"）。
5. 加 `_Static_assert(GL_PAIR_BASE + GL_PAIR_COUNT*GL_PAIR_STRIDE <= 0x1000 - GL_HDR)`，
   把"pair 区不撞 donor"变成编译期约束（donor 在 0x1000，见 P12）。

### P4. H9 的修复只改了一半：`measure-carriers.py` 打印对了，**生成头文件仍是反向公式**

**严重度**：High

**事实**
- 已修（`scripts/measure-carriers.py:168-176`）：
  ```python
  reach = mcast_hi <= waiter_depth - 0x58 and waiter_depth <= mcast_lo
  ...
  print(f"  -> prio offset inside payload = {mcast_lo-waiter_depth+0x50:#x}")
  ```
  这个方向**是对的**：深度 D 表示地址 `E−D`；waiter 起点在 `E−waiter_depth`，
  字段 F 在 `E−waiter_depth+F`（深度 `waiter_depth−F`）；payload 第 i 字节在
  `E−mcast_lo+i` ⇒ `i = mcast_lo − waiter_depth + F`。✓
- 未修（`scripts/measure-carriers.py:203-207`，就是写 `exploit/include/carriers.h` 的那段）：
  ```python
  #define CAR_MCAST_PRIO_OFF     {mcast_lo-(waiter_depth+0x50):#x}   /* payload[..] = prio */
  #define CAR_MCAST_LOCK_OFF     {mcast_lo-(waiter_depth+0x38):#x}
  #define CAR_MCAST_TASK_OFF     {mcast_lo-(waiter_depth+0x30):#x}
  ```
  仍然是 H9 指出的反向式。`git show ffecc8d -- scripts/measure-carriers.py` 确认
  该 commit 只动了 print 块，没动 hdr 块。
- 头文件里 `LO/HI` 的注释与数值也反了：`measure-carriers.py:200-201` 生成
  `CAR_MCAST_PAYLOAD_LO {mcast_lo} /* shallowest */`，
  但 `:164` 的 print 自己写着 `E-{mcast_lo} (deepest)`。现存的
  `exploit/include/carriers.h:32-33`（`LO 0x1a0 /* shallowest */`、`HI 0x98 /* deepest */`）
  就是这个错位。

**后果**
- 任何人按 README/流程跑一次 `scripts/measure-carriers.py --write`，
  就会把 `carriers.h` 重新覆盖成**反向**的 0x40/0x58/0x60，H9 的修复被静默回滚。
- 名字 LO/HI 与语义相反，`stamp_*` 读这些宏做边界判断时容易再次取反。

**建议修法**
1. 把 `:203-207` 改成 `{mcast_lo-waiter_depth+0x50:#x}` / `+0x38` / `+0x30`，
   并加一行 `CAR_MCAST_REACH` 布尔（`reach`）一起写进头文件，让使用者不可能忘记判据。
2. 把 `mcast_lo`/`mcast_hi` 改名为 `mcast_deepest`/`mcast_shallowest`（或
   `CAR_MCAST_START_DEPTH`/`CAR_MCAST_END_DEPTH`），彻底消除 LO/HI 的歧义。
3. 生成后加自检：若 `CAR_MCAST_PRIO_OFF > CAR_MCAST_LOCK_OFF > CAR_MCAST_TASK_OFF`
   就不成立（正确关系是 prio > lock > task），直接 `SystemExit`。

### P5. `stamp.c` 的方向**确实**反了（H9 对）；但 H9 给的"正确值"有一处算错

**严重度**：High

**事实**
- `exploit/src/stamp.c:76-85`
  ```c
  *   lock_index = prio_index + (WAITER_PRIO_OFF - WAITER_LOCK_OFF)
  long o = (long)prio_off + (WAITER_PRIO_OFF - WAITER_LOCK_OFF);
  ```
  用 `target_hma_al00.h:39-46`（TASK 0x30 / LOCK 0x38 / PRIO 0x50）代入得 `prio_off + 0x18`。
  按 P4 的正确关系 `index = mcast_lo − waiter_depth + F`，F 越大 index 越大，
  所以 `lock_index = prio_index + (0x38−0x50) = prio_index − 0x18`。**方向和符号都反**。
- `stamp.c:96-100` 的 deadline 也错两处：用了 `prio_off − (0x58−0x50)` = `prio_off − 8`
  （应为 `+8`），且只写 4 字节（`WAITER_DEADLINE_OFF` 是 8 字节，
  `target_hma_al00.h:46`、`build/layouts.json` 的 `deadline off=88 size=8`）。
- `stamp.c:81/86/91/96` 都用 `if (w->field)` 做门；而本例最关键的取值恰好是
  `prio = 0`（RT 优先级，见 P14），会被当成"未设置"跳过。
- **H9 自身的算术错误**：`CODE-REVIEW-2026-12-14.md` H9 说正确位置是
  "prio/lock/task 约 **0xe0/0xc8/0xd0**"，并被抄进 `exploit/include/carriers.h:6`
  和 `exploit/src/stamp.c:1-13` 作为"正确值"。`task` 那个 0xd0 是错的，用**相对关系**
  就能证伪，不依赖任何有争议的绝对基准：
  按 P4 的正确关系 `index = base + F`（base = `mcast_lo − waiter_depth`，三个字段共用），
  而 `target_hma_al00.h:39/45` 给出 `PRIO−TASK = 0x50−0x30 = 0x20`，
  故必有 `task_index = prio_index − 0x20 = 0xe0 − 0x20 = **0xc0**`。
  H9 的 0xd0 相当于把 `TASK` 当成了 0x40（那是上游取向的 inbox 值，不是本设备的 0x30）。
  同一相对关系也确认 `lock_index = 0xe0 − (0x50−0x38) = 0xc8` ✓（这个是对的）。

**后果**
- 任何按 H9/carriers.h:6 的"正确值"去调 `stamp_*` 的人，`task` 字段会**偏深 0x10**
  ⇒ 落进 `waiter->major_prio(0x40)/major_only(0x44)`（`target_hma_al00.h:41-42`），
  而 `waiter->task` 保持内核自己写下的值 ⇒ walk 会去 boost 一个真实但无关的 task。
  （注意：`stamp_*` 工具本身根本不落栈，见 P3，所以这条只在"将来修好 optname 之后"
  才会真正咬人——但错值必须先改掉，否则修好 optname 会立刻踩。）
- `w->prio = 0` 被跳过 ⇒ 用 stamp 工具永远无法复现"prio=0 让
  `hw_rt_mutex_waiter_equal` 退回通用比较"这个关键条件（P14）。

**建议修法**
1. 符号：`lock_index = prio_index - (WAITER_PRIO_OFF - WAITER_LOCK_OFF)`，
   `task_index = prio_index - (WAITER_PRIO_OFF - WAITER_TASK_OFF)`，
   `deadline_index = prio_index + (WAITER_DEADLINE_OFF - WAITER_PRIO_OFF)` 且写 8 字节。
2. 把 `if (w->field)` 改成显式的 `has_*` 位掩码（`struct fake_waiter { uint32_t set_mask; }`），
   否则 0 值不可表达。
3. 修掉 `carriers.h:6`、`stamp.c:1-13` 里的 `0xd0` → `0xc0`。

### P6. `GL_WAITER_OFF=0x98` 的推导表漏了 `udp_setsockopt` 一帧，仓内两份推导互相矛盾

**严重度**：High

**事实**
- 载体由 `socket(AF_INET, SOCK_DGRAM, 0)` 创建（`glstage.c:196`），因此
  `sock_setsockopt()` 里的 `sk->sk_prot->setsockopt` 跳的是 **udp_setsockopt**，
  它再调 `ip_setsockopt`。
- 但设备侧的推导表把这条链**直连**了：
  `work/diag/E-CARRIER-CANDIDATES.md:§3` 的表格是
  `SyS_setsockopt(0x60) → sock_setsockopt(0x80) → ip_setsockopt(0x30) → do_ip_setsockopt(0x1b0)`，
  合计 `D_c = 0x288`，⇒ `off = 0x288 − 0x1f0 = 0x98`。整张表没有 udp_setsockopt。
- 而同一个仓里的 `scripts/measure-carriers.py:110-113` 反而**加了** `f_udp`：
  ```python
  f_syss = find("SyS_setsockopt", ...)
  f_udp  = find("udp_setsockopt", udp_sock, ip_sock)
  f_ip   = find("ip_setsockopt", ip_sock, do_ip)
  ...
  chain = f_syss + f_udp + f_ip + f_doip
  ```
  两个"权威"推导对 `chain` 的定义不同，而**上线用的是文档那个（0x98）**。
- 若 `udp_setsockopt` 有非零栈帧（它是 `switch` + `bl ip_setsockopt`，
  通常必有 `stp/sub` 序言），则真实 `off = 0x98 + frame(udp_setsockopt)`，
  现有 0x98 系统性偏小。

**后果**
- 伪造 waiter 会整体前移到更高地址（更浅的 payload 下标）：`waiter->lock`、
  `waiter->task`、`prio` 全部错位 ⇒ walk 读到的是上一轮内核写下的残值，
  而不是我们布置的值。表现是"载体明明跑了、walk 也进了，但写没落地或 panic"，
  且**很难从现象反推**是几何错。
- `status.sh:52` 写着"margin only 0x10"，说明余量本来就很薄（0x108 − 0x98 − 0x60 = 0x10），
  再漏一帧就会让伪造 waiter 尾部越出 `copy` 范围（`0x98+0x60 = 0xf8 ≤ 0x108` 是当前唯一的安全边界）。

**建议修法**
1. 在 `Image-hma` 上把 `udp_setsockopt` 的 `.cfi` 序言和 `bl ip_setsockopt` 处的 sp
   逐指令读出来（照 `E-CARRIER-CANDIDATES.md:§2` 的 scan.py 方法），得到 `f_udp`，
   重算 `D_c` 与 `off`；**在拿到这个数之前，把 0x98 降级为"未验证假设"**，
   并在 `Makefile` 里不产出可上真机的二进制。
2. 修好 `measure-carriers.py`（P4）后，用它的 `--write` 输出当唯一来源，
   删掉文档里的手算表，避免两套并存。
3. 加运行期自检：载体返回 `-EADDRNOTAVAIL` 后读回 payload 区域……
   这一条做不到（用户态看不到内核栈），所以只能靠**写后读回目标字段**（P2）来间接验证几何。
   替代方案：先用一个"良性目标"（`mm->total_vm`，代码已有）验证几何对了，再写真东西——
   当前 `GL_CHAIN_PROBE` 的写本身就是这个探针，但因为它和 write1 共用 `locks[0]`（P1），
   现在不可用。

### P7. 握手标志是全局变量，不是 per-slot；超时残留线程会污染下一次调用

**严重度**：High

**事实**
- `exploit/src/glstage.c:28-37` 的注释声称已经按调用隔离：
  ```c
  /* One set of futex words PER CALL. ... A fresh slot per call keeps them apart. */
  #define GL_SLOTS 16
  static uint32_t g_inner[GL_SLOTS], g_park[GL_SLOTS], g_target[GL_SLOTS];
  ```
- 实际只有**futex 字**是 per-slot（`:37`）；握手用的状态全是单例（`:164-166`）：
  ```c
  static volatile int g_w_tid, g_w_ready, g_o_started, g_carrier_done;
  static volatile int g_carrier_rc;
  ```
  以及 `g_carrier[]`（`:168`）、`g_verbose`、`g_hwfd`。
- 每次 `gl_write` 开头无条件清零（`:381-382`）：
  ```c
  g_w_ready = g_o_started = g_carrier_done = 0;
  g_w_tid = 0;
  ```
- 失败路径**不回收线程**：`:438-441` 在 `carrier never ran` 时直接 `return -1`，
  此时 waiter 线程还活着（可能仍卡在 `FUTEX_WAIT_REQUEUE_PI` 的 400ms 超时里）。
  它稍后执行 `:247-248`
  ```c
  g_carrier_rc = gl_carrier_send(g_carrier, GL_CARRIER_LEN);
  __atomic_store_n(&g_carrier_done, 1, __ATOMIC_RELEASE);
  ```
  就会把**下一次调用**的 `g_carrier_done` 置 1。
- 下一次调用的轮询（`:433-437`）因此在第一轮就 break，跳过了"等载体落地"，
  直接 `:452` 对 `g_w_tid` 调 `sched_nice`。而 `g_w_tid` 是**新**线程写的
  （`:223`），新线程在 `:228` 就置 `g_w_ready`，但它在 `:239` 才进
  `FUTEX_WAIT_REQUEUE_PI`。`gl_write` 只等到 `g_w_ready`（`:409-410`），
  不等到"已经进 WAIT_REQUEUE_PI"。

**后果**
- 新 waiter 的 `pi_blocked_on` 可能还是 NULL ⇒ `rt_mutex_adjust_pi()` 第一行就
  `if (!waiter) goto out`（`rtmutex.c:1167`）⇒ walk 没跑，`sched_setattr` 返回 0，
  `gl_write` 返回 0。这就是 P2 的"假成功"的一个具体产生机制。
- 上一轮的 owner 线程（`:267-268` `for(;;) pause()`）永远卡在 `g_inner[k]` 的
  `FUTEX_LOCK_PI` 里；旧 waiter 线程仍在自旋。

**建议修法**
1. 握手状态全部 per-slot：`struct gl_slot { uint32_t inner, park, target; volatile int tid, ready, o_started, carrier_done, carrier_rc; } g_slots[GL_SLOTS];`
   并让 `gl_waiter`/`gl_owner` 只读写自己 slot 的成员。
2. 在 `gl_write` 里加"http 世代号"：`g_slot_epoch[slot]++`，线程只对自己启动时的
   epoch 置位，`gl_write` 只认当前 epoch，彻底免疫上一轮的迟到写。
3. 把 `:438-441` 的超时分支改成"标记 slot 为 poisoned，永不再用"，
   并在 `g_slot_next` 分配时跳过 poisoned slot。
4. 更稳的做法：等 `g_carrier_done` 之前先确认 waiter **已进** `WAIT_REQUEUE_PI`
   （例如 waiter 在 `fx(WAIT_REQUEUE_PI)` **之前**再置一个 `g_w_armed`，
   但注意那会多一条用户态指令、不产生栈帧，安全）。

### P8. 400ms 超时是机制的**载荷**，不是时序上界；改成 NULL 会让原语静默失效

**严重度**：High（属于"注释与真实因果不符"，会导致后续优化踩雷）

**事实**
- `glstage.c:232-241` 把 400ms 描述成"超时"：
  ```c
  ts.tv_nsec += (long)GL_FUTEX_TIMEOUT_MS * 1000000L;
  r = fx(&g_park[k], FUTEX_WAIT_REQUEUE_PI, 0, &ts, &g_target[k], 0);
  ```
- 但原语成立的**前提**恰好是 W 走"早唤醒"分支而不是 requeue 成功分支：
  - `-EDEADLK` 路径里 `rt_mutex_start_proxy_lock()` 失败后调用
    `remove_waiter()`（`kernel/locking/rtmutex.c:1838-1852`），而 `remove_waiter()`
    清的是 **`current->pi_blocked_on`**（`:1109-1112`），`current` 是**requeuer（主线程）**，
    不是 W。W 的 `pi_blocked_on` 因此留在自己的栈槽上——这就是漏洞本体。
  - W 侧随后在 `futex_wait_requeue_pi()` 里：`handle_early_requeue_pi_wakeup()`
    返回非 0 时直接 `goto out_put_keys`（`kernel/futex.c:3403-3407`），
    **不会**走到 `rt_mutex_wait_proxy_lock()` / `rt_mutex_cleanup_proxy_lock()`
    （`:3455-3459`），也就**不会**再调一次 `remove_waiter()` 把 W 的
    `pi_blocked_on` 清掉。
  - 而 `handle_early_requeue_pi_wakeup()` 只有在 `q->key != key2`（即 requeue
    没有发生）时才返回非 0（`futex.c:3265-3295`）。**是 400ms hrtimer 超时制造了这个
    "requeue 没发生"的状态**。
- 换句话说：**超时是必需事件**。若 `to == NULL`（永不超时），W 会一直睡，
  carrier 永不执行；若超时太短以至于在 `CMP_REQUEUE_PI` 之前就到期，
  则 W 已从 hb1 出队，`CMP_REQUEUE_PI` 找不到 waiter，返回 0 而非 `-EDEADLK`，
  `gl_write` 在 `:427` 检测到并返回 -1（这一条是对的）。
- 另外，`ghostlock.c:523` 的 `gl_bytezero_seed(1)` 注释也把"计时"当成了可调项。

**后果**
- 任何"把超时调大以增加稳定性"的改动，都会把 `CMP_REQUEUE_PI → carrier` 的窗口拉长；
  而"把超时去掉/设 NULL"会让整条链永久 hang。当前代码没有一行注释说明这一点，
  下一轮维护极易踩。
- 400ms 也意味着**每笔 `gl_write` 至少 400ms**（主线程在 `:433` 等 carrier），
  设备 8 笔链 ≥3.2s，加上 pipe/xattr spray 已经超过常见 ANR/看门狗窗口；
  这一点在 `DEVICE-RUN-PLAN-A.md` 里没有被估算。

**建议修法**
1. 把注释改成事实描述：
   "W 必须靠自己的 hrtimer 超时进入 `handle_early_requeue_pi_wakeup` 的
    `-ETIMEDOUT` 分支，`rt_mutex_cleanup_proxy_lock()` 才不会被调用，
    stale `pi_blocked_on` 才留得住。`to == NULL` 会让原语失效。"
2. 把 `GL_FUTEX_TIMEOUT_MS` 与 `usleep(60000)` 的关系写成不变量并加
   `_Static_assert(GL_FUTEX_TIMEOUT_MS > 60 + 余量)`。
3. `:433` 的 3000ms 轮询与 400ms 超时的关系也写清楚（当前是 3000ms，
   覆盖 400ms + carrier 时间，够；但没人知道为什么是 3000）。

---

## 3. Medium

### P9. 每次 `gl_write` 泄漏 1 个 100% CPU 自旋线程 + 1 个 park owner，且不可回收

**严重度**：Medium

**事实**
- `glstage.c:249-251`：
  ```c
  for (;;)
      __asm__ __volatile__("yield" ::: "memory");
  ```
  AArch64 的 `yield` 是 hint 指令，不是系统调用，**不会让出 CPU**（真正的让出需要
  `sched_yield()`，但那会产生栈帧，破坏"最后一条 syscall"约束）。所以这是纯忙等。
- owner 线程 `glstage.c:267-268` 永久 `pause()`，卡在内核 `FUTEX_LOCK_PI`。
- 两者都没有任何回收路径（`gl_write` 不 join、不 cancel、不保存 `pthread_t`：
  `:403` 的 `wt`/`ot` 是栈上的局部变量，函数返回即丢失句柄）。

**后果**
- 设备链 8 笔 ⇒ 8 个线程各自 100% 占一个 CPU（设备 8 核，`target_hma_al00.h:176-180`
  还指定了 cpu6/cpu7 做关键工作）⇒ 关键路径被自己的自旋线程抢占，
  `usleep(60000)` 与 400ms 超时的时序假设全部变得脆弱。
- 加上 `gl_park_safe()`（`ghostlock.c:2374-2388`）的"永久 pause"，
  进程成功或失败都会把这些线程永久留在系统里，只能靠重启清掉。

**建议修法**
1. 至少把自旋改成"带 `nanosleep` 的慢循环"——但会破坏栈约束。折中：
   在 carrier 之前保持纯忙等，carrier 之后线程已经完成任务，可以改为
   `for(;;) syscall(SYS_pause)`？不行：carrier 之后的 syscall 会在**同一栈深度**压新帧，
   但此时 carrier 已经写完、walk 也已经由主线程触发过，只要**不再触发 walk** 就安全。
   当前是在最坏情况下多发一次 syscall。安全做法仍是让 `g_verbose`/`g_hwfd` 之外
   不再有任何内核交互，接受忙等。
2. 现实修法：把 `GL_SLOTS` 降低到正好够用（8），并**在真正进入 cred 阶段前一次性建好
   所有需要的 pair**，让自旋线程数从 8 降到 1~2；或者在 `gl_park_safe` 之前
   用 `pthread_cancel` + `SIGSTOP` 把非必需线程停掉。
3. 文档必须写明"此进程一旦跑过写阶段，CPU 占用永久 +N，不可恢复"。

### P10. `GL_SLOTS` 回绕无保护；`locks[]` 只有 10 个且无边界检查

**严重度**：Medium

**事实**
- `glstage.c:379`：`int slot = g_slot_next++ % GL_SLOTS;` — 单调递增取模，
  没有任何"该 slot 的旧线程已死"的检查（它们永远不会死，见 P9）。
- 调用点统计（`ghostlock.c`，设备 profile `GL_S2_INTEGRATION + GL_CHAIN_PROBE +
  GL_CHAIN_CRED + GL_CAPTURE_OWNER + GL_SCHED_CAPTURE + GL_DEVICE_CLEANUP`）：

  | # | 位置 | 用的 pair |
  |---|---|---|
  | 1,2 | `:459-461` S2 双候选重定向 | `locks[7]`,`locks[8]` |
  | 3 | `:4457` CHAIN_PROBE 探针写 | `locks[0]` |
  | 4 | `:4629` write1 (mm->owner) | `locks[0]` ← 复用 |
  | 5 | `:4729` gl_bytezero（`ghostlock.c:516-522` 传 `&locks[5]`, n=1） | `locks[5]` |
  | 6,7 | `:4878-4881` real_cred / cred | `locks[3]`,`locks[4]` |
  | 8 | `:2298` `gl_park_safe` cleanup | `locks[9]` |

  合计 **8 次 `gl_write`**，`GL_SLOTS=16` 有余量 ✓（这是 H4 修复的结果，正确）。
- 但 **pair 只有 10 个**且 `g_gl_page.locks[]` 是 `uint64_t[10]`（`glstage.h:70`）。
  一旦有人在同一 build 里再加一笔（例如 `GL_S2_VERIFY_ONLY` 也用 `locks[6]`，
  `ghostlock.c:4585`），`locks[10]` 就越界读到 `waiters[0]`；
  `ghostlock.c:4772/4813/4839` 等处已经出现 `locks[1]`/`locks[2]`，
  与 `locks[7]`/`locks[8]` 并存时索引空间只剩 2 个空位。
- 没有任何 `_Static_assert` 或运行期检查。`glstage.h:78-83` 的"余一对"因为 P1（pair 复用）已不成立。

**后果**
- slot 回绕后，旧的 `g_inner[k]` 在内核里仍有 `pi_state`（owner = 旧 O），
  而 `:380` 把用户字重置为 0。新的 `FUTEX_LOCK_PI` 会走
  `futex_lock_pi_atomic()` 的 `if (!(uval & FUTEX_TID_MASK)) { /* we take over */ }`
  分支（`kernel/futex.c:~1447-1460`），把所有权"抢"过来，旧 O 变成永远不会被唤醒的
  waiter（它的 `pi_blocked_on` 仍指向内核里的 rt_mutex_waiter）。
  后续 chain walk 的 `rt_mutex_waiter_equal` / `task_blocked_on_lock` 判断会看到
  不一致的链状态，可能误报 `-EDEADLK` 或误 boost。
- 越界读 `locks[10]` 得到的是 `waiters[0]` 指针（一个页内地址），
  后续 walk 会把假的 owner 当 task 去 `raw_spin_lock(&task->pi_lock)` ⇒ 写坏载荷，
  静默失败或 panic。

**建议修法**
1. `GL_PAIR_COUNT` 提到 16，`glstage.h:78-83` 的布局说明同步更新（0x400..0x1200
   会撞到 FT 0x1400 之前，注意别越界）。
2. `gl_write` 增加 pair 使用登记（同 P1 建议），并在 `gl_build_page` 里
   `_Static_assert(GL_PAIR_BASE + GL_PAIR_COUNT*GL_PAIR_STRIDE < 0x1000 - GL_HDR)`。
3. 给 `g_slot_next` 加 saturating 逻辑：超过 `GL_SLOTS` 时打印并 `abort()`，
   而不是静默回绕。

### P11. `gl_bytezero` 的账目一旦错位就静默算错，并把**仍存活**的 pipe_buffer 页改成内核页

**严重度**：Medium

**事实**
- 正常路径核对无误：
  1. `write(fd, fill, 4096)`：`chars = total_len & (PAGE_SIZE-1) = 0` ⇒
     merge 分支被跳过（`fs/pipe.c:397-404`），走慢路径追加一个满 buffer；
     `nrbufs++`（`glstage.c:137-140`）。
  2. `write(fd, fill, off)`，`off∈[1,4092]` ⇒ `chars = off != 0`，
     merge 候选是上一步那个满 buffer，`offset = 0 + 4096`，`4096+off > PAGE_SIZE`
     ⇒ 拒绝合并，走慢路径产生 `offset=0, len=off` 的新 buffer；`nrbufs++`（`:143-146`）。
  3. `entry = bufs + (nrbufs-1)*40`（`struct pipe_buffer` 40 字节，
     `target_hma_al00.h:168` `PIPE_BUFFER_SIZE 0x28` ✓）⇒ 指向第 2 步的 buffer ✓（`:149`）。
  4. `write(fd, &value, 4)` ⇒ merge 命中该 buffer，`offset = 0+off`，
     在页偏移 `off` 处写 4 字节（`fs/pipe.c:404-411`）✓。
- 但**任何一步失败都不回滚 `nrbufs`**：`:144-145` 返回 -5 时 `nrbufs` 已经 +1；
  `:150-152` 返回 -6 时已经 +2 但锁没消耗；`:153` 的 `next_lock++` 在
  `gl_write` 之前完成，`gl_write` 失败也照样烧掉一把锁。
- 失败后的下一次调用 `entry` 会指向上一步那个**满 4096 的 buffer**，
  把它的 `->page` 改成内核页；随后 `write(4)` 因为 `4096+4 > PAGE_SIZE` 无法合并，
  会新建一个正常内核页 buffer 并写入 ⇒ **写入静默丢失**，而那个满 buffer 的
  `->page` 已经指向内核页且**仍在 `nrbufs` 里、仍可被读者读到**。
- `gl_bytezero_seed(1)`（`ghostlock.c:517`）是对"pipe 里已排队 buffer 数"的**人工猜测**，
  没有任何 `ioctl(FIONREAD)` / `F_GETPIPE_SZ` 校验；arm 前 pipe 已被 resize 到 1MiB
  （256 buffers，`ghostlock.c:606`、`ghostlock.c:618`）并写过 warm 数据，真实 `nrbufs` 未必是 1。

**后果**
- 一次失败之后所有后续 `gl_bytezero` 都会"成功返回 0 但写错对象"，
  而且会把一个可读 pipe buffer 的页指向任意内核页——读它就把内核页内容读到用户态，
  关闭/耗尽它就在 `anon_pipe_buf_release()` 里对错页 `put_page()`（`fs/pipe.c:237-243`
  的 `anon_pipe_buf_ops`），直接搞坏 page refcount。
- 设备链里 `gl_bytezero` 只有 **1 把锁**（`ghostlock.c:516-522` 传 `n_locks=1`），
  所以一次失败就再也没有重试机会（HKIP pid 清零永远做不到），
  这与 `glstage.h:78-83` 说的"device needs 2"也不一致。

**建议修法**
1. 每步失败都把 `nrbufs`/`next_lock` 回滚到调用前的快照（`saved = g_bz.nrbufs`），
   并且**在 redirect 之前**先校验 `entry` 是否真的在 `nrbufs` 的有效范围内。
2. 用 `ioctl(fd, FIONREAD, &n)` 或 `F_GETPIPE_SZ` 在 arm 时实测已排队字节数，
   推导 `nrbufs`，删掉 `gl_bytezero_seed()` 这个人工猜测接口。
3. `ghostlock.c:517` 传 `n_locks=2` 并把 `locks[5]`,`locks[6]` 都给它，
   让"一次失败还能重试"成立；同时修 `glstage.h:78-83` 的注释。
4. 在 `gl_bytezero` 成功后把 `entry` 记录下来，禁止第二次 redirect 同一个 entry。

### P12. `GL_SCHED_CAPTURE` 的 donor 与 FT 两个 fake task 跨度重叠；捕获依赖 hw-futex-pi 细节

**严重度**：Medium

**事实**（先回答任务里明确问的两点）
- **偏移全部正确**：`glstage.c:343-344` 用
  ```c
  size_t fto = (size_t)(0x1400 - GL_HDR);   /* payload offset of FT */
  size_t dno = (size_t)(0x1000 - GL_HDR);   /* donor */
  ```
  这个"内核地址 X ⇒ 载荷偏移 X−S−GL_HDR"的换算是**对的**（`out->base = S + GL_HDR`，
  `glstage.c:295`），也确实是 r24 panic 的根因修复。
  逐字段核对 `glstage.c:350-361` 与 `build/layouts.json` 的 `task_struct`：
  `usage 0x28` ✓、`on_cpu 0x118` ✓、`cpu 0x11c` ✓、`on_rq 0x13c` ✓、
  `prio 0x140` ✓、`normal_prio 0x148` ✓、`sched_class 0x150` ✓
  ——与 `target_hma_al00.h:83-86`（0x140/0x144/0x148/0x150）一致。
- **写 `0x100` 到 `usage` 不会导致提前释放**〔事实，可排除旧审查的担心〕：
  `rt_mutex_adjust_prio_chain` 的 `get_task_struct(task)`（[10]，`rtmutex.c:723-725`）
  与 `put_task_struct(task)`（[8]，`:709`）严格配对；`put_task_struct` 只在
  `atomic_dec_and_test(&p->usage)` 为真时才 `__put_task_struct`。
  初值 0x100 且引用计数始终配平 ⇒ 永不归零。
- **donor（0x1000）与 FT（0x1400）不是两块独立的 fake task，它们的 task_struct 跨度重叠**：
  `build/layouts.json` 的 `task_struct.size = 0xfc0`（4032），于是
  donor 覆盖 `0x1000..0x1fc0`、FT 覆盖 `0x1400..0x23c0`，**重叠区 `0x1400..0x1fc0`（0xbc0 字节）**。
  两个指针都是活的：`gl_build_page` 把 `lock->owner` 设成 FT（`glstage.c:360`），
  而 `ghostlock.c:3356` 把 `fake_task_ptr = target_page + 0x1000`（= donor）传给
  `gl_write`，最终成为 `waiter->task`（`glstage.c:392` `put64(w + 0x30, fake_task)`）。
  当前**恰好**无害：两边被显式写的字段互不相交——
  donor 只写 `0x1028/0x1140/0x1148`（`glstage.c:350-352`），
  FT 只写 `0x1428/0x1518/0x151c/0x153c/0x1540/0x1548/0x1550`（`glstage.c:353-359`），
  且 FT 因 owner 分支被 `get_task_struct` 读写的 `pi_waiters(0x1980)`、
  `pi_top_task(0x1990)`、`pi_blocked_on(0x1998)` 全在重叠区内、全为 0（空树/无阻塞）。
  但"FT+0x150（=0x1550）就是 donor+0x550"这件事没有任何断言保护：
  **以后谁往前挪一下 FT 或 donor、或给 donor 补字段，就会在同一个 task_struct 语义下互相踩。**
**后果**
- donor 是死代码，误导后续维护者以为有第二份隔离的 task 副本可用。
- 捕获路径能否成功依赖 `hw_rt_mutex_pi_enabled()` + `waiter_equal` 的组合，
  而这套逻辑在设备（clang9 + LTO，`CONFIG_HW_FUTEX_PI=y`、`CONFIG_HUAWEI_SCHED_VIP=y`、
  `CONFIG_HW_QOS_THREAD=y`，`recon/kernel_config.txt:119/254/484`）上**无法静态确认**
  ——设备是否走 `rt_mutex_setprio` 的 `sched_class` 分支完全未验证。

**建议修法**
1. 删掉 donor 区（或真的把 `lock->owner` 指向 donor，让 FT 只当 waiter->task，
   这样 `rt_mutex_setprio` 的 `p != pi_task`，路径更接近真实内核用法）。
2. 在 `GL_SCHED_CAPTURE` 的捕获失败分支里加明确诊断：
   读回 `FT+0x150` 若等于初始值 `PRV` 就打印
   "rt_mutex_setprio 未到达 sched_class 赋值点"，与"没回收"区分开。
3. 设备侧不要假设这套偏移/路径成立：先在真机上用一个只读手段
   （`/proc/<pid>/stat`、`sched_getscheduler`）确认 `rt_sched_class` 的可观测性。

---

## 4. Low

### P13. `glstage.c:53-55` 的 `CONFIG_RANDOMIZE_MEMORY` 说法是错的；但 bz_pg 的常量本身**正确**

**严重度**：Low（注释错，代码对）

**事实**
- `exploit/src/glstage.c:51-55`：
  > "They are compile-time here (QEMU values); the device randomises the memory
  >  layout (CONFIG_RANDOMIZE_MEMORY), so a device build must obtain them at run time"
- `recon/kernel_config.txt` 中 `RANDOMIZE_MEMORY` 出现 **0 次**（`CONFIG_RANDOMIZE_MEMORY`
  是 x86_64 专属，arm64 没有该选项）。旧审查的 Low 项说这条与 `progress-A.md` 矛盾，
  这里给出配置证据：**它确实不存在**。
- 反过来，`glstage.c:57-62` 的两个常量对这台设备是**精确的**：
  - `CONFIG_ARM64_VA_BITS=39`（`recon/kernel_config.txt:630`）
  - `PAGE_OFFSET = ~0UL − (1 << (VA_BITS−1)) + 1 = 0xffffffc000000000`
    （`arch/arm64/include/asm/memory.h:68-69`）✓ 与 `GL_BZ_PAGE_OFFSET` 一致
  - `STRUCT_PAGE_MAX_SHIFT = 6`（`arch/arm64/include/asm/memory.h:51`）
  - `VMEMMAP_SIZE = 1 << (39−12−1+6) = 1<<32`，
    `VMEMMAP_START = PAGE_OFFSET − VMEMMAP_SIZE = 0xffffffbf00000000`
    （`memory.h:57, 75`）✓ 与 `GL_BZ_VMEMMAP` 一致
  - `struct page` 大小 = `1<<6 = 64`（`include/linux/mm_types.h:44-...`，
    `flags` + mapping + index + counters/refcount ≈ 64 字节）✓ `off>>6` 正确
  - `(off >> 6) >= (1ULL << 32)` 的上界也正确：VMEMMAP 覆盖 2^32 个 page = 2^38 字节内存。

**后果**
- 注释会让下一个人去加"运行时校准 PAGE_OFFSET"的无用工作，
  而真正的缺口是 **`bz_pg()` 不校验 `page` 是否真的存在**（没有 `pfn_valid`、
  没有读回 `page->flags`），garbage 的 `bufs_kva` 会变成任意内核页写。

**建议修法**
1. 删掉 `:51-55` 的 RANDOMIZE_MEMORY 说法，改成"依赖 VA_BITS=39 + SPARSEMEM_VMEMMAP，
   本设备 config 已确认；若换内核必须重算两个常量"，并加
   `_Static_assert(GL_BZ_PAGE_OFFSET == 0xffffffc000000000ULL)` 之类的守卫。
2. 给 `bz_pg()` 加自检：`gl_bytezero_init` 时读一个已知页（例如 `S2` 所在的
   pipe bufs 页）的 `page->flags`（`PG_slab` 位）验证映射正确，再 arm。

### P14. `glstage.c:396` 注释对 `qos=3` 的作用描述是错的（真正起作用的是 `prio=0`）

**严重度**：Low

**事实**
- `exploit/src/glstage.c:396`
  ```c
  put32(w + 0x48, 3);   /* qos: keeps waiter_equal() from short-circuiting */
  ```
- 实际短路条件是 `hw_rt_mutex_waiter_equal()`（`hw_pi.h:246-252`）：
  ```c
  return (is_hw_futex_pi_enabled() && left && right &&
          !rt_prio(left->prio) && !rt_prio(right->prio)) ? waiter_equal(...) : -1;
  ```
  伪造 waiter 的 `prio = 0`（`glstage.c:398`）满足 `rt_prio(0)==true`，
  于是整个 hw 分支返回 **-1**，`rt_mutex_waiter_equal()` 退回通用比较
  （`rtmutex.c:264-287`），`0 != 120(W->prio)` ⇒ 不等 ⇒ 继续走链。
  **`qos` 从头到尾没被读**。
- 同理 `glstage.c:398-399` 的注释"0 is RT, so the generic rule applies"是对的，
  两条注释互相矛盾。

**后果**
- 若有人为了"让 waiter 看起来像普通任务"把 `prio` 改成 120 并保留 `qos=3`，
  hw 分支会真正生效并读 `qos`（`get_preempt_qos(W)` 的返回值），
  结果是 `waiter_equal()` 返回 0/1 不可控 ⇒ walk 可能不跑。

**建议修法**
1. 修注释：说明"`prio=0`（RT）使 `hw_rt_mutex_waiter_equal()` 返回 -1，
   从而 `rt_mutex_waiter_equal()` 走通用比较；`qos` 在此路径不被读取，
   保留 3 只是为了防止将来把 prio 改成非 RT 时静默短路"。
2. 加一个 `#ifdef` 或运行期断言，把"prio 必须是 RT"这个不变量写死。

### P15. 仓内对同一个 waiter 深度存在 4 个互相矛盾的数字；`measure-carriers.py` 算了 `f_fwrp` 却不用

**严重度**：Low（但会持续误导载体几何）

**事实**
- `scripts/measure-carriers.py:111-117`
  ```python
  waiter_depth = (f_sysf + f_dof) - waiter_in_frame
  ```
  假设 `futex_wait_requeue_pi` 与 `do_futex` 用同一个 sp（即 `f_fwrp` 不计）。
  但 `:80` 明明算了 `f_fwrp = find("futex_wait_requeue_pi", ...)`，之后从未使用。
- 仓内对 QEMU 同一构建的 waiter 深度至少有 4 个数：
  | 来源 | 数值 |
  |---|---|
  | `measure-carriers.py` 公式（`0x80+0x120−0x90`）→ `carriers.h:27` | **0x110** |
  | `GEOMETRY-DEVICE-2026-12-14.md:70`（含 `0x1c0`） | **0x2d0** |
  | `GEOMETRY-DEVICE-2026-12-14.md:34`（静态） | **0x320** |
  | 实测可用 `GL_WAITER_OFF=0x380` 反推 `D_c(0x5f0) − 0x380` | **0x270** |
- 同一文档自相矛盾：`GEOMETRY-DEVICE-2026-12-14.md:37-38` 说"静态值正好差 0x60"，
  而 `:73` 又说"静态推导方法已被 QEMU 实测值 0x380 验证"。

**后果**
- 没有任何脚本能复现实际在用的 `0x380`（QEMU）或 `0x98`（设备）⇒ 两个 `GL_WAITER_OFF`
  都是"历史实测值"而非"可重算值"。设备换内核/换编译器时无法重算，只能重新盲试。

**建议修法**
1. `measure-carriers.py` 里把 `f_fwrp` 用上（`waiter_depth = f_sysf + f_dof + f_fwrp − waiter_in_frame`），
   并打印两种口径，让使用者看到差异来自哪一帧。
2. 在 `measure-carriers.py` 里加一个 `--verify-offset <D_c> <known_off>` 模式，
   用回推的 `waiter_depth` 与已知可用的 `GL_WAITER_OFF` 交叉验证；
   QEMU 上应能反推出 0x380 对应的 `D_W`。
3. 统一 `GEOMETRY-DEVICE-2026-12-14.md` 的结论，删掉 `:73` 的自相矛盾句。

---

## 5. 与上一轮审查（CODE-REVIEW-2026-12-14）的差异

| 上一轮条目 | 本轮判断 |
|---|---|
| **C7**（`gl_write` 不校验触发结果） | **部分成立，但结论过窄**。修好的 `sr != 0` 只挡住 `sched_setattr` 被拒；语义上"载体没执行"（mcast `-EFAULT`、erec `-EBADF`）和"sched_setattr 成功但 walk 早退"两条路径依然返回 0，且已有 `scapq-r3.log:1202-1204` 实证 rc=0 而不生效 → 升级为 **P2 Critical** |
| **H4**（`GL_SLOTS=8` 无余量） | 已修（16，够）；但**漏了 pair 复用**：`locks[0]` 被 CHAIN_PROBE 与 CHAIN_CRED 各用一次 → **P1 High**（H4 只算了 slot 数，没算 pair 复用） |
| **H9**（`measure-carriers.py` 方向反 + `stamp.c` 又反一次） | **stamp.c 确实反了**（P5）；但 H9 给的替代值 `task=0xd0` 算错，应为 `0xc0`（P4/P5）。且修复只改了 print、没改头文件生成（P4），**H9 实际未完成** |
| **C6**（geom.c 不可用，跨线程 poll） | 本次未复核 `geom.c`（不在任务范围），但补充了一个更根本的原因：`stamp.c` 用的 `MCAST_MSFILTER` 在内核里走 `memdup_user`（堆），根本不落栈 → **P3**，"hits=0"有第二个独立解释 |
| **"armed pipe 无兜底 / bytezero 重试账目"（Medium 表）** | 方向对，但没指出**失败后 `nrbufs` 偏会导致下一次静默写错对象并把可读 pipe_buffer 的页指向内核页** → 升级为 **P11 Medium，后果更重**；且 `n_locks=1` 使设备端"根本没有重试" |
| **"永久自旋/泄漏"（Medium 表）** | 成立，但没量化：设备链 8 笔 ⇒ 8 线程 100% CPU，与 400ms 时序假设互相干扰 → **P9** |
| **Medium 表"mcast 载体：第一次 carrier 调用在 futex 之后先 socket() …"** | **这条已经修好了**：`gl_carrier_prepare()` 现在在 `:378`（`pthread_create` 之前）调用，`g_mcast_fd` 只在 `glstage.c:193-197` 建一次。旧审查这一条已作废 |
| **C5 的"待核实：init_cred+0x10 会覆盖 euid 高位"** | 本次没有直接证据推翻或确认；但可以确认 **`usage` 写 0x100 不会提前释放**（P12），把"是否写坏 usage"这一类担心排除。`init_cred+8/+0x10` 的附带写仍然真实存在（`__rb_erase_augmented` 的 `else if (!child)` 分支，`rbtree_augmented.h:192-198`：`tmp->__rb_parent_color = pc` 写 `target` 处，`__rb_change_child` 写 `parent(value&~3)` 的 `rb_left` 或 `rb_right`） |

---

## 6. 已确认为**正确**、不需要改的部分（供 lead 参考）

1. `rb_erase` 的写语义：`rb_right=0`、`rb_left=target`、`__rb_parent_color=value`
   ⇒ 走 `else if (!child)` 分支，先 `tmp->__rb_parent_color = pc = node->__rb_parent_color`
   （即 `*(target) = value`），再 `__rb_change_child(node, tmp, parent=&value&~3, root)`
   （附带写 `value+8` 或 `value+0x10`）。与 `include/linux/rbtree_augmented.h:163-200` 一致 ✓
   （`glstage.c:386-388` 的字段赋值正确）。
2. 伪造 waiter 的字段全表与 `build/layouts.json` 的 `rt_mutex_waiter` 一致：
   `task@0x30` ✓、`lock@0x38` ✓、`major_prio@0x40` ✓、`major_only@0x44` ✓、
   `qos@0x48` ✓、`vip_prio@0x4c` ✓、`prio@0x50` ✓、`deadline@0x58` ✓
   （`glstage.c:386-401` vs `layouts.json` 与 `target_hma_al00.h:36-46`）。
3. mcast 载体的**参数合法性**：`optlen == 0x108 == sizeof(struct group_source_req)`
   （`ip_sockglue.c:1070` + `socket.h:14-20` + `in.h:202-206`），
   伪造 waiter 占 payload `0x98..0xf8`，`0x108 − 0xf8 = 0x10` 余量；
   `gsr_group.ss_family@8` 落在伪造区之前（=0）⇒ copy 后返回 `-EADDRNOTAVAIL`，
   不会解引用任何我们的字节 ✓（`glstage.c:202-207` 的注释与这个行为一致）。
4. `g_carrier[]` 的大小与载体长度**匹配**：`glstage.c:168` 用
   `static uint8_t g_carrier[GL_CARRIER_LEN];`（mcast 0x108 / erec 0x508），
   写入最远到 `GL_WAITER_OFF + 0x60`（0xf8 / 0x3e0），`gl_carrier_send(g_carrier, GL_CARRIER_LEN)`
   长度一致 ✓ 两个分支都安全。
5. `unsigned_ioctl` 4 字节分段写 `core_pattern` 的 merge 语义正确
   （`glstage.c:549-557`：每笔 8 字节 store，高 4 字节为 0，被下一笔覆盖；
   末笔在 `n..n+3` 写 0 正好终止字符串，仍在 `CORENAME_MAX_SIZE=128` 内）。
6. `sched_attr` 的本地结构体布局 = 48 字节，`attr.size = sizeof(attr)` 与
   `SCHED_ATTR_SIZE_VER0 = 48` 一致（`include/uapi/linux/sched/types.h:1-19`，
   `kernel/sched/core.c` 的 `sched_copy_attr` 要求 `size >= 48`）；
   `__sched_setscheduler(p, attr, true, true)` 的 `pi=true` ⇒
   确实会调 `rt_mutex_adjust_pi()`（`kernel/sched/core.c:5334`）✓
7. `bz_pg()` 的地址算术对这台设备精确（见 P13 的正向核对）。

---

## 7. 建议修复顺序（本轮）

1. **P2**（读回校验 + 载体 errno 分类）——没有它，后面所有"成功"都不可信。
2. **P1**（互斥 pair / 加使用登记 / pair 区不撞 donor）——把 `glstage.h:49-53` 的设计前提变成代码约束。
3. **P6 + P4**（重算 `GL_WAITER_OFF`，修 `measure-carriers.py` 的头文件生成）
   ——几何错了，P1/P2 修好也只是"确定地失败"。
4. **P7 + P10**（握手状态 per-slot + pair 边界检查）——消除跨调用污染。
5. **P11**（bytezero 账目回滚 + FIONREAD 实测 + n_locks=2）。
6. **P3 + P5**（把 `stamp.c/stamp.h` 标死为已证伪，或改 optname 重做）。
7. P8/P9 的注释与线程生命周期、P12 的 donor/FT 重叠加断言，P13/P14/P15 的文字修正。

> 只读声明：本次审查未修改任何源码、未执行 QEMU、未连接设备。
> 唯一写入的文件是本报告 `work/diag/review2/prim.md`。
