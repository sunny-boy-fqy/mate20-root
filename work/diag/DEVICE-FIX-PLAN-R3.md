# 真机 v8 r3 修复方案（rev3，按两名审查员 REQUIRED CHANGES 修订；待复核）

日期：2026-12-17
前置：r2 真机（`gl-full-r2.log` / `work/logs/dev-v8-full-r2.log`）为 **clean failure**
（`ABORT-NO-DISCARD`，guard=0，无 panic、boot_id 未变、无成功标记）。r2 证据见
`notes/EVIDENCE.md` §九·三十四；本次方案**复核 ACCEPT 后才实施/重建/上真机**。

> rev3 变更（响应 reviewer-kernel 与 reviewer-execution 的 REQUIRED CHANGES）：
> 1) Fix B 错误路径：post fork 失败时显式 kill/reap/reset A；`post_forked` 函数级声明、
>    全部 36 个成功后才置 1；保留 `[groom] post=...` 打印位置。
> 2) Fix C：设备 guard 的 pre 采样移到 `close(leak_mem_fd)` 之前（16 次 drain push 之后，
>    缓存 `/proc/slabinfo` fd、无 open/printf），并要求 `post<pre` 且 `total_objects` 降幅
>    `>= objects_per_slab`（36），防 order-0 回退目标 slab 假通过 → walk 错页 panic；
>    QEMU 分支不变。
> 3) Fix D：重排 fixed release：先在目标 slab 仍满时 kill A（memfd 保对象）+ 2 次
>    `drop_active_mm()`；再 kill pre/post；然后 16 次 drain push → Fix C pre 采样 →
>    close(memfd) → tight spray 连续执行（目标 slab 部分释放后的暴露从 ~13s 降到 <1s）。
>    不再在 pre/post kill 之后调用 drop_active_mm（pre/post 自 fork 起 pin CPU2，父进程随后
>    在 CPU2 上运行即完成 switch；QEMU 回归验证）。
> 4) Fix A 增加 `xattr_spray()` 在 `GL_FORCE_UNIX_SPRAY` 下返回 0 的防御分支。
> 5) 验证计划补：重建并校验 initramfs 内嵌 `exploit` sha 后再跑 QEMU；新 runner v11 不覆盖
>    v10 证据；必编 `ghostlock`（非 fixed）/`ghostlock-memfd`（MEMFD_XATTR）等编译矩阵；
>    RUNBOOK-R3 明确命令块与判定表。
> 6) 措辞更正：A fork ≈ +17.44s → post fork +40.380s（~22.9s，hold 区间 +20.356→+40.380）；
>    device errno=2 是 `/tmp` 不存在导致的 ENOENT（旧 `/data/local/tmp/glx` 路径是 EACCES=13），
>    不是 mount 被拒；armed=0 时后续第二次 `send_burst` 在 guard/blanket release 之后才跑，
>    不是 close 后的 tight spray。

## 0. r2 结论与根因

r2 日志要点（设备 build `a8c7e28e…`，`GL_FIXED_GEOM`/`GL_FORCE_UNIX_SPRAY`/`GL_DEVICE_BUILD`）：

- 捕获/启动/ksnitch/groom 正常：`target child pid=28728 pre=35`，
  `[leak] S=0xffffffc00ffd8000 slot=19/36 stride=896 full=0`，
  `before free: total_objects=2876 slabs=239`。
- `[reclaim] tmpfs mount failed (errno=2); using /tmp/xattrspray as-is` →
  `[reclaim] spray armed=0` → **没有** `tight spray: af_unix=...` 行、**没有**
  `fixed window: released=...` 行。
- fixed release window（`A memfd=2500 open ...; target inuse=1 held until close`）约 13.5s，
  `discard guard: mm slabs 239 -> 239 ok=0`，`total_objects 2876 -> 2876 objects 2800 -> 2704`
  → `ABORT-NO-DISCARD`。
- blanket release（seeds/held 等）之后 `after spray: total_objects=2336 slabs=200`：
  39 个 slab 丢弃，说明设备 mm_struct slab 丢弃机制本身可用（且混阶）。

### 根因 A（确定）：设备 build 从未执行 AF_UNIX tight spray

- `exploit/Makefile:238`（`ghostlock-dev-unix-null`）定义 `GL_FORCE_UNIX_SPRAY=1`，但未定义
  `GL_XATTR_DIR`（`ghostlock.c:1017` 默认 `"/tmp/xattrspray"`）。设备无 `/tmp`：
  `mkdir`/`mount` ENOENT（errno=2），`xattr_spray_prepare()` 仍返回 0，`xattr_spray_arm()`
  在 `open(XATTR_MOUNT "/f%d")` 失败返回 -1 ⇒ `g_xattr_armed` 恒 0。
- tight spray 与 `fixed window` 打印都在 `if (g_xattr_armed)` 块内（`ghostlock.c:4704-4770`）。
  设备上整块跳过：AF_UNIX 4096 报文从未发出；本应在 `close(leak_mem_fd)` 后立即执行的
  tight spray 缺失（后续第二次 `send_burst` 在 guard/blanket release 之后才跑，太晚；且
  guard=0 会先 abort）。
- QEMU `scap-null(-d200)` 同一 `GL_FORCE_UNIX_SPRAY=1`，`/tmp` 可写 ⇒ arm 成功、
  `tight spray: af_unix=4096`、guard 71→70 ok=1。旧设备 build 显式带
  `-DGL_XATTR_DIR='"/data/local/tmp/glx"'` ⇒ armed=1、af_unix=512。

### 根因 B（高概率）：目标 slab 在 ~22.9s 间隔内暴露给后台 mm_struct 分配

- fixed geometry 依赖：leaker A 所在 order-3 slab 的 36 个对象全部属于
  `pre[0..34]+A+post[0..35]`。
- 当前顺序：fork `pre[0..34]` → fork A（ksnitch 子进程，~+17.44s）→ 等 ksnitch（~3s）→
  无条件 `sleep(20)`（+20.356→+40.380）→ `pin_threads(A)` → fork `post[0..35]`（+40.380）。
- A fork 后到 post fork 前约 22.9s 内，A 所在 slab 最多 35 个空闲 slot，且是 CPU2 的当前
  slab（`c->page`）。真机 Android 后台在 CPU2 上 fork/exec 新 mm 会直接从该 slab 分配
  mm_struct，把常驻外部对象放进目标 slab ⇒ 目标 slab 永远无法 `inuse==0` ⇒ 不丢弃 ⇒ guard=0。
  QEMU 无后台并发。

### 其他事实（不改变几何/偏移）

- 设备 `/proc/slabinfo` 显示 mm_struct cache 混阶：r2 `before free` 2876 objects / 239 slabs
  = 60×36 + 179×4（`allocate_slab()` order-3 失败回退 `s->min`=order-0/4 objects，
  `slub.c:1778-1816,3932-3933`）。r2 目标 slab 由 `slot=19/36` 证实为 order-3；r3 若目标
  slab 是 order-0，`target_page` 32KiB 对齐会错，Fix C 的 `total_objects` 降幅 ≥36 会
  fail-closed。
- ballast 索引 `1+s*36` 对任意 slab 阶（≤36 objects）仍命中不同 slab；单对象 free 在
  order-0/order-3 上都贡献 pobjects=1，13 prefill + 16 drain 计数仍成立（仅 p=0 边界会提前
  drain；Fix D 把它在目标存活/已释放后的暴露压到 <1s）。不改几何/`GL_WAITER_OFF`/push 数。
- 另一残余风险（reviewer 指出）：live child B 的 leak 约 12s（burn 之后）期间，节点 partial
  list 可能被后台/系统 slab 复用，A 的 slab 可能来自含外部对象的节点 partial 页。该风险
  不因 Fix B 消除；若 r3 仍 guard=0 需结合新 pre/post 数值分析。

## 1. 修复设计（只改 `exploit/tools/ghostlock.c`）

### Fix A：`GL_FORCE_UNIX_SPRAY` 下不再依赖 xattr 目录/文件来 arm

- `xattr_spray_prepare()`（约 1841-1856 行）与 `xattr_spray_arm()`（约 1871-1884 行）最前面加
  `#ifdef GL_FORCE_UNIX_SPRAY return 0; #endif`：不 mkdir/mount、不创建 256 个 xattr 文件。
- 防御性：`xattr_spray()` 顶部加
  `#ifdef GL_FORCE_UNIX_SPRAY (void)payload; (void)calls; return 0; #endif`。
- 依据：`GL_FORCE_UNIX_SPRAY=1` 的 tight-spray 调用点（`ghostlock.c:4712`）已把 `calls` 固定为 0，
  直接走 AF_UNIX `sendmmsg`；payload（`g_xattr_payload` + `gl_build_page`）与 `spray_sockets[1]`
  （`setup_sockets()`）均提前准备好；`g_xattr_armed` 进入块后立即置 0（`ghostlock.c:4710`），
  后续 `ghostlock.c:5087` 不会调用 `xattr_spray()`。当前 Makefile 无同时定义
  FORCE_UNIX 与 MEMFD_XATTR/CAPTURE_XATTR/XATTR_READBACK 的目标。
- 影响：QEMU scap-null/d200 同样走该分支（仍 armed=1、af_unix=4096）；非 FORCE_UNIX /
  `GL_MEMFD_XATTR` 目标不变。

### Fix B：A fork 后立即 fork `post[0..35]`，再释放 ksnitch `go`

- `start_ksnitch_child()`（约 2160-2313 行）增加参数 `int defer_go`；末尾
  `if (!defer_go) __atomic_store_n(&shared->go, 1, __ATOMIC_RELEASE);`。
  - live child 调用点（约 3049 行）传 `0`；leaker A 调用点（约 3317 行）在 `GL_FIXED_GEOM`
    下传 `1`（非 fixed 传 0）。
- `int post_forked = 0;` 在函数级、`if (gdb_mode) ... else { ... }` 之前声明（可见于
  ~3584 行）。
- 非 gdb ksnitch 循环内、`start_ksnitch_child(defer_go=1)` 成功后（`GL_FIXED_GEOM`）：
  ```c
  for (size_t i = 0; i < objects_per_slab; i++) {
      if (start_sleeper_nofd(&post[i]) < 0) {
          perror("allocate post slab");
          if (held[held_count].pid > 0) {
              kill(held[held_count].pid, SIGKILL);
              waitpid(held[held_count].pid, NULL, 0);
          }
          held[held_count] = (struct proc_ref){.pid = -1, .mem_fd = -1};
          goto fail_with_leak;
      }
  }
  post_forked = 1;                          /* 全部 36 个成功后才置 1 */
  __atomic_store_n(&shared->go, 1, __ATOMIC_RELEASE);
  ```
- 原 post fork 循环（约 3590 行）改为 `if (!post_forked) { ... }`；保留其后的
  `printf("[groom] post=%zu mm_slabs=%ld\n", ...)` 位置不变。
- 顺序仍为 `pre[0..34]` → A → `post[0..35]`（fixed 不变式不变）；A 的 slab 在 A fork 后
  数十毫秒内被 post 填满，消除 ~22.9s 暴露窗口。ksnitch 时序不受扰动（`go` 释放时 post
  子进程已在 `pause()` 睡眠；父进程仍 `usleep(10ms)` 等待）。
- 错误路径：post fork 失败显式 kill/reap A 并清零 `held[held_count]`（`held_count` 尚未递增，
  `fail_with_leak` 不处理该槽；已 fork 的 post 由 `fail_grooming` 清理）。
- gdb_mode / 非 fixed：不进入 defer，`post_forked=0`，原路径。

### Fix C：设备 guard 的 pre 采样收紧 + `total_objects` 降幅条件

问题：当前 `mm_slabs_pre_spray` 在 fixed release window 之前采样（`ghostlock.c:4464-4466`），
窗口在设备上约 13.5s（r2 +50.037→+63.565，主要是 3 次 `drop_active_mm()`）。期间后台丢弃
一个空 slab 可使 `post < pre` 而目标 slab 从未丢弃 ⇒ 允许 walk 在旧页上运行（panic）；后台
分配也可掩盖真实丢弃；且混阶下单个 order-0 slab 丢弃只 -4 objects 却同样满足 slabs < pre。

修改（仅 `GL_DEVICE_BUILD` 固定几何路径）：

1. fixed 块内、16 次 drain push 完成且 `drain_pushes` 校验通过之后、`close(leak_mem_fd)`
   **之前**，用已缓存 `/proc/slabinfo` fd 再读一次（`mm_slabinfo_read`，无 open、无 printf、
   无 malloc——静态缓冲）：
   ```c
   #ifdef GL_DEVICE_BUILD
   {
       struct mm_slabinfo pre_mi;
       if (mm_slabinfo_read(&pre_mi) == 0) {
           mm_slabs_pre_spray = pre_mi.num_slabs;
           mm_total_pre_spray = pre_mi.num_objs;
           g_mm_objects_pre_spray = pre_mi.active_objs;
           g_last_mm_slabs = pre_mi.num_slabs;
           g_last_mm_total = pre_mi.num_objs;
           g_last_mm_objects = pre_mi.active_objs;
       } else {
           mm_slabs_pre_spray = -1;
           mm_total_pre_spray = -1;
           g_mm_objects_pre_spray = -1;
           g_last_mm_slabs = -1;
           g_last_mm_total = -1;
           g_last_mm_objects = -1;
       }
   }
   #endif
   ```
   随后 `close(leak_mem_fd)`；本读取在 close 之前，目标 slab 仍持有 A 的对象、尚未进 buddy，
   seq_file 缓冲此前已分配（首次读取已在更早的 report 完成），不会抢 order-3。
2. guard 设备分支（`ghostlock.c:4809-4830`）收紧：
   - `g_reclaim_ok = 1` 需同时满足：`pre>0 && post>0 && pre_total>0 &&
     post_slabs < pre_slabs && pre_total - post_num_objs >= (long)objects_per_slab`（36）；
   - 计数不可读时仍打印 `UNAVAILABLE ... FAIL-CLOSED`；
   - 其余打印 `discard guard: mm slabs A -> B ok=0  (will abort before the walk)`；
   - 保留 `discard guard: total_objects A -> B objects C -> D` 行（pre 为新采样）。
3. QEMU（非 `GL_DEVICE_BUILD`）分支完全不改（仍在窗口前 pre + sysfs，避免临界窗口 open
   sysfs；QEMU r1/d200 的 total_objects 降幅均为 36）。

效果：order-3 目标被丢弃（-1 slab、-36 objects）→ ok=1；order-0 回退目标（-4 objects）→
ok=0（不 walk）；未丢弃/被占 → ok=0；窗口前 ~13s 的后台噪声只影响旧行打印，不参与判定
（仅 close→post ≈ tight spray 的百 ms 级窗口）。

### Fix D：release 重排，把目标 slab 部分释放后的暴露压到 <1s 并移除 pre/post 后 churn

重排（同一 fixed 块、`A memfd` 打开之后、16 次 drain push 之前）：

```c
/* 1) kill A first: memfd 保住 A 的对象，目标 slab 仍满（pre/post 全活）。 */
if (leak.pid > 0) {
    kill(leak.pid, SIGKILL);
    waitpid(leak.pid, NULL, 0);
    leak.pid = -1;
}
/* 2) 2 次 drop_active_mm：清 A 在所有 CPU 上遗留的 active_mm borrow。
 *    此时目标 slab 仍 full（36 objects），不会被 freeze/暴露。 */
usleep(50000);
drop_active_mm();
usleep(100000);
drop_active_mm();
/* 3) 再 kill pre/post（目标 slab full->partial 冻结在 CPU2 链）；随后不再 churn。 */
for (long k = win_first; k <= win_last; k++) { /* 原循环，跳过 a_pos */ }
/* 4) 16 次 ballast drain push -> Fix C pre 采样 -> close(leak_mem_fd) -> tight spray */
```

- 为何可以去掉 pre/post kill 后的 drop：pre/post 自 fork 起 pin CPU2（`g_pin_child_cpu=2`），
  其 mm 只可能在 CPU2 被 idle/kworker 借用；parent 在 CPU2 上 kill/waitpid 返回即发生
  user-task switch，finish_task_switch 会 mmdrop `rq->prev_mm`。A 的 1025 线程在 ksnitch 阶段
  跨 CPU 运行过，其 borrow 必须由 2 次 drop 清掉——已完成且发生在目标 slab 仍满时。
  QEMU 回归验证此顺序（若 QEMU guard 失败再恢复 1 次 drop 并重新审查）。
- 结果：pre/post kill + 16 ballast push + pre 采样 + close 在设备上约 0.1-0.2s 内连续完成
  （r2 数据：13.5s ≈ 3×4.3s drop + ~0.15s 其余），部分释放后的暴露 <1s（含 p=0 边界）。
- 残余（如实记录）：<1s 内目标 slab（inuse=1）仍可能被 CPU2 后台分配/buddy 活动干扰；Fix C
  的 guard fail-closed 保证不会在未确认丢弃时走 walk。

## 2. 验证计划（实施后）

### 2.1 构建与编译矩阵（必须）

- 构建：`ghostlock-dev-unix-null`、`ghostlock-scap-null`、`ghostlock-scap-null-d200`；
  同时编译 `ghostlock`（非 FIXED / 非 FORCE_UNIX 路径）与 `ghostlock-memfd`（`GL_MEMFD_XATTR`）
  确认 #ifdef 分支均可编译。记录所有新 sha256；
  `python3 scripts/verify-offsets.py` 通过（110 项；注：它只校验 rebuilt QEMU vmlinux 布局）。
- 重建 initramfs（新文件名，不覆盖 v10）：
  ```bash
  python3 work/tmp/replace-cpio.py build/initramfs-v9.cpio.gz \
      build/initramfs-v11.cpio.gz exploit/build/ghostlock-scap-null
  python3 work/tmp/replace-cpio.py build/initramfs-v9.cpio.gz \
      build/initramfs-v11-d200.cpio.gz exploit/build/ghostlock-scap-null-d200
  ```
  （若 v9 base 不含所需条目则用 `build/initramfs-v10.cpio.gz` 为 base，保持同样替换方式。）
  启动前从新 cpio 中提取 `exploit` 条目并核对 sha 等于新构建 sha。

### 2.2 QEMU 回归（新增 runner，不覆盖 v10 日志/统计）

- 新建 `work/tmp/run-v11-qemu.sh`：对 `initramfs-v11.cpio.gz`（r1）与
  `initramfs-v11-d200.cpio.gz`（d200）**顺序**运行（一次仅一个 2GB QEMU；预算约
  601s + 349s），日志写 `work/logs/scap-null-v11-r1.log` / `scap-null-v11-d200.log`，
  统计写 `work/logs/v11-qemu-stats.txt`（不触碰 v10 文件名/内容）。
- 期望：`spray armed=1`、`tight spray: af_unix=4096 ...`、
  `fixed window: released=70 (...); drain pushes=16`、
  `discard guard: mm slabs A -> A-1 ok=1` 且 `total_objects` 降 36、
  完整成功链（`HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
  `B_PROOF_MARKER stage=1 uid=0 euid=0`、`CLEANUP`），无 panic。

### 2.3 r3 真机（新增 `handoff/RUNBOOK-R3.md`，最终 sha 构建后填入）

- 预检（只读）：`adb devices -l`；serial `HJS5T18A24021273`；boot_id 应仍
  `d7a9ef4d-786d-48da-809a-8da1e8a2613a`；无 marker/proof/gl 进程；`/proc/slabinfo` 可读；
  记录旧 `/data/local/tmp/gl` sha（`a8c7e28e…`）；保留 `gl-full-r2.log`。
- push 新设备二进制到 `/data/local/tmp/gl`，`chmod 755`，核对 sha = `<NEW_SHA>`。
- `rm -f /data/local/tmp/gl-full-r3.log; : > /data/local/tmp/gl-full-r3.log`；
  启动 `scripts/device-capture.py HJS5T18A24021273 /data/local/tmp/gl-full-r3.log
  work/logs/dev-v8-full-r3.raw work/logs/dev-v8-full-r3.log --timeout 14400`
  （background）；确认 ts 首行 `# capture start`；READY 握手并检查 raw 第 1 行为
  `[host] CAPTURE-READY`；`setsid ./gl ... >>/data/local/tmp/gl-full-r3.log 2>&1 &`；
  运行期不发任何设备命令。
- 结束时主动停止 host capture（tail -f 不会 EOF）；若为 clean failure，pull
  `/data/local/tmp/gl-full-r3.log` 到 `work/tmp/devpull/full-v8-r3.devicefile` 并
  `cmp` raw。
- 约束：不 remount/不 root/不刷机/不改系统分区；设备写仅限 `/data/local/tmp`；panic 后记录
  boot_id/uptime/boot reason/主机日志并停止、不自动重试；成功即停（不 kill B/父、不 reboot、
  不清 boot-once、不重跑同 boot）。
- r3 判定表：
  * 必须看到 `spray armed=1`、`tight spray: af_unix=N`（记录 N；设备旧证据为 512，
    QEMU 是 4096；N=0/很小 ⇒ 目标页归属未证实，按非充分处理）、
    `fixed window: released=70 ... drain pushes=16`；
  * guard 必须为真实数值且 `ok=1`，并核对 `total_objects` 降幅 ≥36；`ok=0`/`UNAVAILABLE`
    → 停，按新 pre/post 数值、af_unix=N、fixed window 分析，不改几何/`GL_WAITER_OFF`、
    不盲目重试；
  * 成功判据：`HKIP-PID0-VERIFY ... PASS` + `write2/3 rc=0/0` +
    `B_PROOF_MARKER stage=1 uid=0 euid=0`，且无 panic/重启/断连；marker 缺失但前两项存在
    只记“gate 未验证”，不判成功。

## 3. 请审查员复核的问题

1. Fix A（FORCE_UNIX 下 prepare/arm/xattr_spray 直接返回 0）是否安全、完整？
2. Fix B（defer go + 先 fork post；错误路径显式 kill A；`post_forked` 函数级）是否保持
   固定几何不变式、不扰动 ksnitch、对 gdb/非 fixed/错误路径无副作用？
3. Fix C（close 前缓存-fd 采样 pre；要求 slabs 降 + total_objects 降 ≥36；仅设备 build）
   是否安全（临界窗口无 open/malloc/printf；seq_file 缓冲已分配）？
4. Fix D（kill A → 2×drop → kill pre/post → 16 push → pre 采样 → close；去掉 pre/post
   后 drop）是否正确保持 SLUB freeze/drain/close 语义、borrow 清理充分？残余 <1s 暴露与
   live-child leak 期间节点 partial 复用风险是否可接受并记录？
