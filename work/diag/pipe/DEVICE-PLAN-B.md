# 路线 B 设备执行计划（草案；真机零操作，仅 QEMU 验证过的部分）

> 目标：用 `read()` 把**内核页字节**交回用户态，补上设备上"能写不能读"的缺口。
> QEMU 通道已端到端成立（`work/logs/pipe-r2.log`）：`pipe->bufs` 页自读得 `ops` → slide
> `0x934800000`（2MB 对齐、三路一致）；`empty_zero_page` 全 0；`_text` 页 4077/4095B==Image；
> `ashmem_misc.fops->open` 同一 slide。写原语是项目自己的 `gl_write()`，不是 gdb poke。

## 0. 设备前提（已确认/已否决）

| 项 | 状态 | 依据 |
|---|---|---|
| uid 2000 `F_SETPIPE_SZ(1 MiB)` | ✅ 可用 | lead 真机实测（`pipe_dev_probe.c`） |
| 10240B → kmalloc-16k = **order-3 slab / 2×16 KiB 对象** | ✅ 源码定值 | `calculate_order(16384)`→order 3 |
| AF_UNIX 32448B = order-3 kmalloc_large | ✅ 设备 groom 已验证 | `dev-devprobe-r5.log` |
| `setxattr`/`getxattr`、`BPF_MAP_CREATE` | ❌ EACCES | CURRENT-STATE §4.5；lead 实测 |
| `MSG_PEEK` 读内核写入 | ❌ 读不回 | `scap-r11` |
| `pagemap` PFN、`kpageflags`/`kpagecount`、`/dev/kmsg` | ❌ uid 2000 不可用 | EVIDENCE §六 R38/R39、§4.5 |
| `read()` 内核页（本方案） | ✅ QEMU 端到端 | `pipe-r2.log` |

## 1. 设计：两段**串行** groom（不要同一次 groom 里放两块）

读通道需要两块"地址已知"的页：**S1** 放 fake rt_mutex/waiter（写原语宿主），
**S2** 放 pipe bufs（被改写的 `buf[0].page`）。

**不同一次 groom 丢两块的三个理由**：
1. 两块同批 discard 时，哪块在 order-3 空闲链表头不可知 ⇒ AF_UNIX 载荷（按 S1 地址构造）
   与 pipe 的 kmalloc-16k slab 可能**互换地址**。
2. 一旦互换，`gl_write` 会把 pipe bufs 数组当 `struct rt_mutex`：`rt_mutex_top_waiter()`
   读出的 `rb_leftmost` 是 bufs 数组里的字段，随后 `BUG_ON(w->lock != lock)`
   （`kernel/locking/rtmutex_common.h:69`）⇒ **panic**。
3. 这个歧义只能在"做任何写之前用读"消除，而读又依赖写 ⇒ 死锁。
   设备上唯一的逐页 oracle（pagemap/kpageflags）都被拒（见 §0），**无解**。
   串行方案每段 discard 后立即回收，地址归属永远确定，不需要 oracle。

**同一段里的 discard 是"成批"的（QEMU 设备配置实测）**：
`gl-unixprobeq-r20`：`slabs 48 → 36`（一次 drain 丢 **12** 块）；`r32`：`61 → 51`（10 块）。
⇒ 一段 groom 丢掉 10~12 个 32 KiB 块，其中含我们泄漏的那块。
**回收时不用猜哪次分配命中**：AF_UNIX 报文雨（256 条）/pipe resize（≥16 条）会把整批
空闲块依次吃掉，目标块必定被吃到；识别靠"读/写是否落在预期内容"，不靠地址推断。

**代价**：单段（discard+回收）QEMU 设备配置 ≈5/7 ⇒ 两段串行 ≈ **0.49**。

### 步骤（全部 uid 2000，无需 root）

1. **预热管道**：创建 16–24 条 pipe，每条先 `write(4096)`（数据页预分配），**先不 resize**。
2. **第一段 groom（拿 S1）**：`burn → ballast → pre → KernelSnitch(mm_A) → post → seeds →
   freeze → drain → discard`（现有 fixed-geometry 配方）。
3. **回收 S1**：AF_UNIX 32448B 报文雨，载荷 = 路线 A 的 fake task（`GL_SCHED_CAPTURE` 布局）
   **+** 路线 B 的 fake lock/waiter 对（`GL_PAIR_*` 布局）；`GL_HDR=0`。
   判据 = 现有 `GL_CHAIN_PROBE` 的 `mm_b->total_vm → /proc/<pid>/stat` 可读（`WRITE-LANDED`）。
4. **第二段 groom（拿 S2）**：另起一个 leaker（与 mm_A 隔 ≥36 个 fork，保证不同 slab），
   再跑一遍同一配方；这次**跳过它的 AF_UNIX 回收**（我们改用 pipe）。
5. **回收 S2 为 pipe bufs**：对预热的 pipe 连续做 `F_SETPIPE_SZ(1 MiB)`。
   kmalloc-16k 的每块新 slab = 一个 order-3 块，2 个 16 KiB 对象；连续 resize 会把整批
   空闲块吃光，S2 上必然形成一个 2 对象的 kmalloc-16k slab，且**两个可能地址**
   `S2+0`、`S2+0x4000` 都是 pipe bufs（不是"一个 bufs 一个载荷"，所以没有互换歧义）。
6. **写重定向（两次）**：用 S1 的两对 fake lock：
   `gl_write(lock_i, fake_task, S2+0,      PG(S1))`
   `gl_write(lock_j, fake_task, S2+0x4000, PG(S1))`
   `PG(X)=VMEMMAP_START|((X-PAGE_OFFSET)>>6)`（X 4 KiB 对齐、1024 以内线性区）。
7. **读回**：对所有 resize 过的 pipe 做 `read(fd, buf, 4095)`（**只读 4095，len 留 1，
   不触发 `anon_pipe_buf_release`**）。命中两条（bufs 在 S2 的两个对象上）会返回 S1 页内容，
   其中 `+0x1550` 处就是路线 A 捕获的 `sched_class` ⇒ **slide**；其余返回 0x41 填充。
8. 之后接路线 A 已有链路（设备偏移 `real_cred 0x7A8 / cred 0x7B0 / pid 0x5F8 /
   mm->owner 0x328`），HKIP 位写 / pid=0 按现有计划。

## 2. panic 风险与回滚

| 步 | 危险动作 | 失败后果 | 回滚 |
|---|---|---|---|
| 3 | AF_UNIX 载荷雨 + 第一次 `gl_write`（写 `mm_b->total_vm`） | 载荷未命中/S1 不是我们的页 ⇒ 写坏错误对象 → oops → **panic** | 重启；KASLR 重随机，slide 作废，从头来 |
| 4 | 第二段 groom | 不 panic；最坏没 discard（判据：步骤 6 后 read 无命中） | 重试/重启 |
| 5 | `F_SETPIPE_SZ` | 纯分配，不 panic | — |
| 6 | 第二次/第三次 `gl_write`（改 `buf[0].page`） | 目标不是 bufs ⇒ 写坏错误对象 → **panic**；`PG()` 算错 ⇒ `read()` fault → panic | 重启 |
| 7 | `read()` | ≤4095B 不 release；**但 close/进程退出会 `put_page(PG(S1))`** | 读完后进程常驻 `pause()`；父进程不退出、不 close 这些 fd |
| 8 | cred/HKIP 写 | 现有设备风险（CURRENT-STATE §二 4/4 panic，旧偏移问题已修待重验） | 重启 |

**纪律**（计划 §3.3）：命中 pipe 只读一次、累计 ≤3456 B、永不 close/write/splice；
进程在写完/读完后必须常驻，绝不能让进程退出（退出会 free_pipe_info → put_page 内核页）。

## 3. 设备执行前还缺什么

1. **QEMU 设备配置下把 §1 的 1–8 步串成一个二进制并跑通**：现有 `ghostlock-scap` 只到
   "步骤 3 + 捕获写回页"，缺第二段 groom、pipe 回收、重定向与 read 回显。**这是下一步主工作**。
   建议先只做到步骤 7（拿 slide），不接提权。
2. 复核真机写原语现状（CURRENT-STATE §二 的 4/4 panic 是否已随偏移修复）。
3. 用户批准范围建议：先只批准"步骤 2→7（两个 groom + 三次写 + 一次读，目标只有 slide）"；
   任何 panic ⇒ 重启重来，slide 每次启动都变。
