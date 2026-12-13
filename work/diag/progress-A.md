# 路线 A 进度（xattr 读回 + fake-task capture）

每行：`HH:MM 结论 日志名`

22:00 定位到 scapq panic/超时的唯一原因：**GL_HDR 偏移错位**。载荷 p[0] 落在内核页 S+GL_HDR
     （xattr 介质 GL_HDR=0x20；AF_UNIX GL_HDR=0），`gl_build_page()` 里 `GL_SCHED_CAPTURE`
     那段却直接用 `p+0x1400 / p+0x1000` 写 FT/donor，于是在 xattr 构建里 FT 的所有字段都
     错放了 +0x20：`FT->usage(+0x28)` 读成 0 ⇒ get_task_struct/put_task_struct 把 usage 打到 0
     ⇒ `__put_task_struct` → WARN(fork.c:441) → exit_creds → NULL deref（scapq-r1 的 panic），
     或者空 pi_lock/rq 路径上的 soft lockup（scapx-r1，`_raw_spin_unlock_irq` + CPU stuck）。
     证据：scapq-r1 崩溃 dump 里 FT=0xffffffdb2d101400，而 `0x100`（我们写的 usage）在
     0xffffffdb2d101448 = FT+0x48（差 0x20）；probeq-r18 的 xattr 差分把内核写回的 wait_lock
     报在载荷 +0x400，而锁的地址是 S+0x420（也差 0x20）——两条独立证据都指向 GL_HDR。
     **旁证：scap-r9（GL_HDR=0 的 AF_UNIX 构建）owner 分支走路完全成功、WRITE-LANDED、
     整条 cred 链跑完 uid=0 无 panic** —— 说明 FT 布置本身（usage=0x100、prio=0/50、
     sched_class=PRV、pair0 owner=FT、waiter prio=200）在偏移正确时是安全的，此前
     "加了 GL_SCHED_CAPTURE 就崩"不是机制问题，纯粹是偏移。

22:05 已修：glstage.c 的 capture 块改成 `p + (0x1400-GL_HDR)` / `p + (0x1000-GL_HDR)`；
     ghostlock.c 新增 `capture_xattr_diff()`（getxattr 逐字差分 + 专看载荷 +0x1530 =
     S+0x1550 = FT+0x150，并用 kallsyms 的 rt_sched_class 做 MATCH 判定）。
     注意：回退 484868d 时把原来的 xattr 读回函数一起删了（GL_CAPTURE_XATTR 只是编译宏、
     代码里没人用），scapq 之前其实**根本没读回**，所以本轮同时补上了读回。scapq-r2 进行中。

22:10 给路线 B 的备注：本仓库里唯一被证明能读回"内核写进我们页的字节"的介质是
     **shmem/xattr + getxattr**（gl-probeq-r18/r19、以及本次 capture 差分）；AF_UNIX 报文
     `recv(MSG_PEEK)` 读不回（scap-r11：peek 成功但 512 个报文内容与发送值逐字节相同）。
     另外记住载荷偏移到内核地址的换算：`kernel = S + GL_HDR + payload_off`，
     xattr 是 GL_HDR=0x20，AF_UNIX 是 0——任何"我写 p+X、内核读 S+Y"的布置都必须过这一层。

22:12 **OK: slide=0x11a4a00000**  scapq-r3  ← 路线 A 成功，捕获值与同一次启动的三个符号三方一致
     日志 work/logs/scapq-r3.log：
     - `[capture] xattr best index=127 changed=10`
     - `[capture]   +0x1530 (kernel 0x1550): 0xffffffd96d079800 -> 0xffffff91adfcdca0`
     - `[capture] FT.sched_class @payload+0x1530 = 0xffffff91adfcdca0`
     - `[capture] kallsyms rt_sched_class=0xffffff91adfcdca0  MATCH (slide capture OK)`
     - `[capture] leaked-link_rt=0x11a4a00000 (2MB aligned: 1)`
     三方交叉核对（同一次启动）：
       capture : 0xffffff91adfcdca0 - 0xffffff80095cdca0 = 0x11a4a00000
       _text   : 0xffffff91aca80000 - 0xffffff8008080000 = 0x11a4a00000
       random_table（同一 boot 的 kallsyms，与 /syms.txt 同源）:
                 0xffffff91af06e670 - 0xffffff800a66e670 = 0x11a4a00000
     三次都 = 0x11a4a00000 = 36133 × 2MB，无 panic，写原语 WRITE-LANDED，
     并且整条链跑完：`[gl] PROOF: MARK_UID0 uid=0 euid=0 pid=207`。
     结论：**路线 A 可行且端到端跑通**（不再需要路线 B 来拿 slide）。

22:16 scapq-r3 收尾：exploit 在 150s 静置后继续跑完整条 cred 链，`[gl] PROOF: MARK_UID0 uid=0 pid=207`
     早于静置已打印（QEMU 因 330s 超时被杀，exit=124，但结果在静置前已出，全程无 panic）。
     另：r3 的 `[gl] random_table=0xffffff91af06e670` 与 /syms.txt 同源（harness 就是把
     /proc/kallsyms 的 random_table 写进 /syms.txt），减链接时 0xffffff800a66e670 也得
     0x11a4a00000。
     **对设备的含义**：A 证明了"owner 分支写 &rt_sched_class → 读回 → 减链接时地址 = slide"
     这条链在 QEMU 上成立；但设备上 xattr 被 SELinux 拒、AF_UNIX MSG_PEEK 读不回
     （scap-r11），所以设备还需要一个"能读回被 walk 写过的页"的通道——路线 B（pipe 读）
     若能做到对同一页的读回，就能和 A 直接拼起来。

22:15 **设备读回介质的新线索（重要，之前"MSG_PEEK 读不回"的结论是测量错误）**：
     scap-r11 只对每个 socket **peek 队首 1 个**报文：`capture_diff()` 对 512 个 socket
     各 recv(MSG_PEEK) 一次，而 spray 是 `SPRAY_PER_SOCKET=8`、共 4096 个 order-3 报文
     （`socket_index=(spray_index/8)%SPRAY_SOCKS`），被 walk 写过的那个报文只有 1/8 概率
     在队首 → 只覆盖了 1/8 的 spray，"512 个报文内容全一致"是**抽样偏差**，不是 MSG_PEEK
     的物理限制。正确做法：**把队列 drain 干净、对每个报文逐字 diff**（recv 把 skb data
     区拷回用户态，而 skb data 区就是那块 order-3 kmalloc 页）。已在 scap 构建里实现
     `capture_unix_drain()`（GB 级显存无压力：4096×32 KiB=133 MB 拷贝）。
     如果这条成立，**路线 A 在设备上不再需要 xattr**（AF_UNIX send/recv 对 shell 域是允许的），
     slide 捕获可以直接在真机配置下完成。QEMU 验证实验排在 nosym 之后。
     另：GL_HDR=0 的 AF_UNIX 构建不受本次修复影响（`fto=0x1400-0=0x1400`、`dno=0x1000`），
     即 scap 的 FT/donor 偏移原来就是对的（scap-r9 全链 uid=0 无 panic 亦印证）；
     但 AF_UNIX 载荷 offset 0 对应内核 S+0，xattr 对应 S+0x20，两者别混用。

22:16 已按 lead 要求加 `ghostlock-scapq-nosym`：全链零符号源。
     slide 来自捕获，`random_table/init_cred/empty_zero_page/hkip_uid_root_bits/
     hkip_gid_root_bits` 全部 = `build/kout-arm64/System.map` 链接时值 + slide；
     `strings build/ghostlock-scapq-nosym | grep -c 'kallsyms\|syms.txt'` = 0/0
     （GL_NO_KALLSYMS 下 `gl_ksym()` 直接 return -1，/syms.txt 读取分支也被编译掉）。
     scapq-nosym-r1 运行中。
