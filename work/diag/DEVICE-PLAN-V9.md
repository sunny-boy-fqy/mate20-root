# 真机 v8 bring-up v2：实时日志捕获 → 真机 panic 定位 → 修复 → 迭代验证

日期：2026-12-17
任务：HMA-AL00（Android 10 / Linux 4.14.116，shell uid 2000，SELinux Enforcing）
状态：**已被 `work/diag/DEVICE-FIX-PLAN-R2.md` 取代（2026-12-17）**。两名新审查员
（reviewer-capture / reviewer-kernel）已审阅本文件并给出 REQUIRED CHANGES；修复方案与
实施/复核见 DEVICE-FIX-PLAN-R2.md。本文件保留为历史记录。

## 1. 已知事实（本轮 r1 真机运行，2026-12-17）

- 设备：USB adb，serial `HJS5T18A24021273`；r1 前 boot_id `af6a1f7a-3eb1-4157-8ab5-e232b8444bfb`，
  uptime 4948s（16:22:10 用户请求重启后启动）。
- 设备二进制：`/data/local/tmp/gl` sha256 `e30ab4917b436ff1ae4f75b687b57a892bd5f7f7ad625109c4db8489d416bfe8`
  （`exploit/build/ghostlock-dev-unix-null`，v8 设备 build，已核对一致）。
- 运行命令（17:44:36 启动；实际 transcript 含 `nohup`、无 `setsid`；`work/logs/dev-v8-full-r1.log`
  的 header 漏记了 `nohup`，其第 8 行还写了当时并不存在的 "Host capture below via adb shell tail -f"）：
  `cd /data/local/tmp && rm -f full-v8-r1.log full-v8-r1.pid && nohup ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >/data/local/tmp/full-v8-r1.log 2>&1 & sleep 0.3; echo "PIDFILE=..."; ps -A | grep " gl"`
- 启动 0.3s 后进程树正常：主进程 pid 10503 + 约 780 个 `gl` 孙进程（do_sys_poll）。
- **设备内日志** `/data/local/tmp/full-v8-r1.log`：created 17:44:36.18、size 6289、
  mtime/ctime 17:45:55.98（f2fs，`/data` 挂载 `f2fs ... fsync_mode=posix`）；**panic 后内容全为 0**
  （f2fs checkpoint 未包含数据页；已 pull 到 `work/tmp/devpull/full-v8-r1.devicefile`，6289 字节全零）。
- 启动用的 `adb shell` 直到 **17:46:10** 才返回（94s）。随后 17:46:15 `adb exec-out` 报
  `no devices/emulators found`（USB 断开）。
- 17:46:56 USB adb 重新出现；新 boot_id `d7a9ef4d-786d-48da-809a-8da1e8a2613a`；
  17:47:01 `/proc/uptime`=38.90 ⇒ 新内核约 17:46:22 启动。
- **重启原因（已确认）**：
  - `persist.sys.boot.reason.history = kernel_panic,fatal_exception,1797500786`（= 17:46:26）
    `shutdown,userrequested,1797495730`（= 16:22:10）
  - `sys.boot.reason` / `sys.boot.reason.last` = `kernel_panic,fatal_exception`
  - `sys.resettype` = `abnormal:AP_S_PANIC`；`ro.boot.bootreason` = `abnormal`
- 重启后：无 `/data/local/tmp/.gl-boot-once`、`/tmp/.gl-boot-once`、`/tmp/proof-uid0.txt`、
  `/proof-uid0.txt`，无 `gl` 进程；shell uid=2000；设备可正常 shell。
- 内核 printk 仍不可从 shell 采集：`dmesg` EPERM、`adb logcat -b kernel -d` 空；
  `/sys/fs/pstore` 目录 `system:log dr-xr-x---` 权限拒绝；`/proc/last_kmsg`、`/dev/pmsg0` 不存在。

## 2. 问题

### P1 日志丢失（必须先修）
1. 设备侧文件写入进 page cache，f2fs 只在 checkpoint 落盘；panic 后磁盘内容全零，只剩旧 size。
2. r1 启动命令的 `&` 把 `cd && rm && nohup ./gl` 整串放进异步子壳，子壳继续持有 adb shell 的
   pty/pipe 等待 gl（reviewer-capture M1）；`setsid`（r1 未用）本身也不关闭子壳 fd。
   `adb shell` 阻塞 94s，直到设备 panic 才返回；主机没能在运行期间启动实时捕获。
3. gl 已在 `main()` 设置 `setvbuf(stdout, NULL, _IONBF, 0)`（无缓冲），每行立即 `write()` 到设备文件；
   问题在设备文件没落盘/没被主机实时读走，而不是用户态缓冲。

### P2 真机 panic 根因未知
- 运行约 94s 后在 17:46:10 前后 kernel panic（AP_S_PANIC），无成功标记。
- 设备日志最后 checkpoint（17:45:55.98，启动后 79.8s）只有 6289 字节。reviewer-kernel 按 QEMU
  `scap-null-v9-r1.log` 的用户输出偏移复算，6289B 落在 `[reclaim] DIAG after target emptied (tight)`
  行末附近（~6178-6296B），说明两轮 ksnitch/两次 MM_LEAKED/固定窗口/tight spray 已执行；
  但 f2fs 的 size/mtime 只是最后一次 checkpoint，不是最后写入点，不能据此断言 panic 就在该行。
- 首要嫌疑（两审查员一致）：**回收 miss / 目标页不是我们那页**。设备 `/proc/slabinfo` 可读，
  但 `/sys/kernel/slab/mm_struct/*` 被 SELinux 拒绝；设备 build 的 `GL_FIXED_GEOM` 使
  `cache_slabs()` 恒 -1，`report_mm_cache()`/discard guard 走 sysfs ⇒ 设备上 `slabs` 恒 -1、
  guard **FAIL-OPEN**（QEMU 是有效的 72→71）。真机后台 Android 分配/释放 mm_struct、CPU2 为 A55
  小核，可能破坏 v8 fixed-geometry 假设；未丢弃时 walk 读到非我方页的 fake lock → panic。
- 并列/次级嫌疑：G1 首次 probe write 的 mcast 栈几何/结构差异。静态几何已由两名审查员独立逐帧
  复核（Image-hma 与设备 uname 一致）：SyS_setsockopt 0x60→sock_common 0x40→udp 0x30→do_ip 0x1b0，
  copy dst sp+0x38、len 0x108 ⇒ D_c=0x248；SyS_futex 0xa0→do_futex 0x220（stp -96 + sub 0x1c0），
  waiter `add x2, sp, #0xd0` ⇒ D_W=0x1f0；off=0x58，自洽。`E-0x1d0` 是 HLK-AL00 参考，不是 HMA。
  运行时几何仍未经 HMA 动态证明，但证据弱于 reclaim；carrier-only 已证明 futex/carrier 路径
  （rc=-1 errno=99）与 mcast copy 不破坏自身栈帧。
- 其他（低）：内存压力/第二次 burst（5.7GB，QEMU 2GB 已过；panic 是 AP_S_PANIC 非 OOM）；
  HKIP/SELinux/f2fs/hwlog 不参与首写。
- 另需记录：`tight spray: af_unix=N` 可能 <4096（旧设备日志 512）；N=0/很小 ⇒ 即使 guard=1，
  “目标页归属”也未被证实。
- 精确 panic 位置需要下一轮主机实时捕获的最后一行判定（见 DEVICE-FIX-PLAN-R2 判定表）。

### P3 真机与 QEMU 的已知差异（build flags 层面）
QEMU 参考目标 `ghostlock-scap-null` vs 设备目标 `ghostlock-dev-unix-null`（Makefile）：
- carrier：QEMU 用默认 erec ioctl（`g_hwfd`，`GL_WAITER_OFF` 默认 0x380）；设备用
  `GL_CARRIER_MCAST=1`（`setsockopt(MCAST_JOIN_SOURCE_GROUP, len=0x108)`，`GL_DEVICE_BUILD=1`，
  `GL_WAITER_OFF=0x58`，`GL_CARRIER_LEN=0x108`）。
- 符号：两个目标都定义 `GL_NO_KALLSYMS=1`，都用 `GL_LINK_*`（QEMU 常量来自
  `build/kout-arm64/System.map`，设备来自 `Image-hma.kallsyms`）；不是“QEMU 有 kallsyms”。
- 偏移：QEMU 显式 `GL_TASK_HKIP_INDEX_OFF=0x6F0`、`GL_DEVICE_CLEANUP=1`，其余用默认
  `0xB8/0x8A0/0x8A8/0x318`；设备显式 `0x5f8`、`0xC8/0x7a8/0x7b0/0x328`。
- `GL_KS_WAIT_MS`：设备 3600000ms（1h）；QEMU 默认 1500000ms（1500s）。
- 两目标都定义 `GL_DEVICE_CLEANUP=1`、`GL_HKIP_PID_ZERO_COLLAT=1`、`GL_FORCE_UNIX_SPRAY=1`；
  `ghostlock-dev-unix-null` **没有** `GL_XATTR_DIR`（默认 `/tmp/xattrspray`），xattr 关闭。
- **设备 slab 可读性（关键）**：`/proc/slabinfo` 可读（`mm_struct 396 396 896 36 8 … : slabdata 11 11 0`）；
  `/sys/kernel/slab/mm_struct/*`、`/proc/buddyinfo`、`/proc/kpageflags` 被拒；`/proc/zoneinfo` 可读。
  因此设备上原来的 sysfs guard **FAIL-OPEN**；修复见 DEVICE-FIX-PLAN-R2（/proc 回退 + fail-closed）。
- 运行环境：设备真 HHEE/HKIP（QEMU `hhee enable=0`）；设备 #1 clang 内核 vs QEMU #13 gcc 重建；
  8 核 big.LITTLE（`GL_GROOM_CPU=2` 小核）vs QEMU 8 个等价 vCPU；真机后台 Android 进程持续
  分配/释放 mm_struct；LMKD/OOM；f2fs；内存 5.7GB vs 2GB。
- 设备 SELinux shell 域、hwlog（设备 carrier-only fd=3；QEMU 参考 fd=11）；mcast carrier 不使用 g_hwfd。

## 3. 计划（分阶段，审查 ACCEPT 后才执行）

### Stage 1：修复日志捕获（先做，不改 exploit 逻辑）

> **已被 `work/diag/DEVICE-FIX-PLAN-R2.md` §1/§2/§3 取代**：启动必须用 `cd ... || exit 1; setsid
> ./gl ... &` 形态（避免异步子壳持 pty）；捕获用 `adb exec-out "tail -n +1 -f ..."` 到主机
> raw+时间戳（实测中位 29.4ms/最大 37.4ms、字节一致）；加 READY 握手/启动前清空日志/运行期
> 不发设备命令；并加入 /proc/slabinfo guard 回退与 pre-walk 200ms 诊断延迟。以下正文仅作归档。
1. **设备侧**（仅 `/data/local/tmp` 写入）：
   - `rm -f /data/local/tmp/gl-full-r2.log /data/local/tmp/gl-full-r2.launch`，`touch gl-full-r2.log`。
2. **主机侧捕获**（启动前就绪，单一长进程，避免 mm_struct 噪声）：
   - 新脚本 `work/tmp/capture-live.py`：运行
     `adb -s HJS5T18A24021273 shell "tail -n +1 -f /data/local/tmp/gl-full-r2.log"`，
     逐行收到即写主机文件（raw + 时间戳副本，每行 flush/fsync），adb 退出时记录时间。
   - 只启动这一条 `tail`（设备侧仅 1 个长驻进程，运行期间不轮询 shell / 不读 B 的 /proc）。
   - 捕获先于启动就绪（确认 tail 已运行，例如先 touch 日志文件并等待进程存在）。
3. **启动方式**（避免 adb shell 阻塞）：
   - 用 `setsid` 让 gl 脱离 adb shell 会话，stdout/stderr 以 `>>` 追加（不截断，tail 不丢头部）：
     `adb shell 'cd /data/local/tmp && setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r2.log 2>&1 & echo LAUNCHED'`
   - 启动命令本身作为主机后台任务执行；即使 adb shell 阻塞也不影响捕获，且不依赖其返回。
   - 启动前后记录主机时间、boot_id、uptime。
4. **捕获验证**（不运行 gl）：
   - 无害 writer：后台 `sh -c 'for i in 1..N; do echo line$i; sleep 1; done' >> log`，
     主机确认逐行实时到达；然后 `kill -9` writer，确认已到达主机；再确认 tail 在文件追加时不丢行。
   - 验证 `setsid` 启动方式下 adb shell 立即返回、目标进程继续运行。
   - 若 toybox `tail -f` 延迟/缓冲不可接受，则改为主机侧短轮询 `adb exec-out cat`（记录偏移，只追加新字节）；
     对比两种方式的延迟与设备进程开销后选定。
5. 产物：`work/logs/dev-v8-full-r2.log`（带时间戳，主机为准）+ `.raw`（原始字节）+ 启动/重启元数据。

### Stage 2：真机 r2（单次，带捕获）
- 按 Stage 1 方式运行一次完整链，主机实时接收日志直到设备 panic/重启或成功。
- panic/重启后：等待 USB 重新枚举，记录 boot_id/uptime/boot reason；保留主机日志（最后一行）+ 主机侧断连
  时间 + 设备文件大小（如可读）。**停止，不自动重试。**
- 产物：r2 主机日志、重启证据、记录。

### Stage 3：诊断真机 panic
- 从 r2 主机日志取最后 N 行，确定：最后完成的阶段、最后一条 `[gl]/[reclaim]/[probe]` 行、
  是否进入 `gl_write` 的 carrier/sched_setattr、是否已过 `spray done`/`boot_id(before)`。
- 与 QEMU `scap-null-v9-r1.log` 逐项对照；对照 P3 的设备/QEMU 差异；
- 检查相关源码（`exploit/src/glstage.c` 的 mcast carrier、栈几何注释、`gl_write_common`、
  `exploit/tools/ghostlock.c` 的 v8 groom、`ksnitch` 阶段、设备 offsets）；
- 需要时查设备内核源码/镜像（不是 QEMU kernel）与设备 build 的链接地址，推导正确几何/偏移；
- 必要时设计**仅用于诊断**的 device 变体（如停在 `spray done` 的 groom-only）——任何真机运行前先审查。
- 产物：根因结论 + 证据链（日志行 + 源码/内核依据）。

### Stage 4：修复方案
- 按根因给出最小必要修改（预计会涉及 `exploit/src/glstage.c` 的 carrier/waiter 几何或
  `exploit/tools/ghostlock.c` 的设备路径/offsets/阶段门禁），列出：
  改动点、设备上预期日志、失败模式与回退、QEMU 参考回归影响、编译/静态检查/verify-offsets 结果。
- **交审查队友审查（review-fix）ACCEPT 后才实施。**
- 实施后重建设备目标 + QEMU 参考目标；QEMU 回归（仅参考）、verify-offsets、静态检查。

### Stage 5：真机迭代验证
- 在捕获就绪下重复“真机运行 → 捕获 → 诊断 → 审查修复 → 再运行”，直到 rN 日志满足成功判据。
- 成功判据（沿用已批准的 v2）：
  * `HKIP-PID0-VERIFY ... PASS`
  * `write2/3 rc=0/0`
  * `B_PROOF_MARKER stage=1 uid=0 euid=0`
  * 主机日志持续到完整链 end；无 panic/重启（boot_id 不变、无 AP_S_PANIC）/无 ADB 断连。
  * 可选项（缺失不单独判失败）：`DRAIN-CAPTURE-OK`、`MARK_UID0`、`[proof]`、child status。
  * marker 缺失但前两项存在 → 记“gate 未验证”，不判成功。
- 成功即停：不 kill B/父、不 reboot、不清 boot-once、不重跑同一 boot。

## 4. 安全/边界约束

- 不 remount、不 root、不刷机、不改系统分区；设备写只限 `/data/local/tmp`（已 push 的 `gl`、
  运行日志/pid 文件）与既定的临时标记清理（`/tmp/.gl-boot-once` 等，仅在运行前按计划）。
- 每次 panic 后停止并记录（boot_id/uptime/boot reason/主机日志）；分析并修改后才进行下一次运行，
  不盲目重试。
- 不在 A 的 ksnitch 扫描期间轮询 B 的 `/proc`；捕获只读设备日志文件。
- 成功链一经达成：不 kill B/父进程、不 reboot、不清 boot-once、不重跑同一 boot。
- 审查队友不得操作真机（不执行 adb 写/不运行 exploit），只读代码/本地证据。

## 5. 需要审查队友回答的问题

1. 捕获方案能否保证在 panic/重启前拿到日志？`tail -f`（toybox）的读取/缓冲/通知行为、行到达延迟、
   USB 断连时主机侧是否已写入磁盘；`setsid`+`&` 启动是否真的让 adb shell 立即返回且进程不被 SIGHUP 杀；
   是否需要设备侧 `sync`/其他冗余。设备侧只保留一条长驻 tail 是否足够、是否会对 v8 groom 的
   mm_struct 布局产生可接受/不可接受的噪声。
2. 启动/捕获/验证步骤有无命令级错误、竞态或会触发额外设备活动的隐患。
3. 诊断路径是否足够；P3 的差异清单有无遗漏（请核对 Makefile targets、源码宏、kernel config、
   HKIP、SELinux、f2fs、mcast 栈几何、offset 默认值）；哪些差异最可能导致 r1 的 panic；
   希望 r2 日志回答的关键判别问题是什么。
4. 当前计划是否会在下一次运行中引入新的风险；有无更安全/更小步的替代（例如先只验证 groom）。
5. 结论：ACCEPT / REQUIRED CHANGES（逐条给出必须修改项与依据）。
