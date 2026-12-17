# R6 真机运行增补（rev3，两名独立审查员 ACCEPT）：闲置内存塑形 helper

日期：2026-12-18。基线：`DEVICE-FIX-PLAN-R6.md` rev5.4（commit `280ddf6`）已 ACCEPT；
R6 QEMU v14 r1/r4 基本回归 SUCCESS，强制 H 测试按预期 fail-closed（见 EVIDENCE §12）。
本增补**不修改 exploit 二进制/代码**，只补充真机启动前的内存状态整理步骤、memhold
工具与预检门槛。rev3 已按两轮审查意见修正（见 §6）。

## 1. 问题（实测）

设备 fresh boot（2026-12-18 04:00，boot_id `fd170350-3380-47eb-8486-1919bf8da357`，
hh0=0，cma 随后台服务波动）出现两个极端：

1. 未清后台：开机完成（uptime~177s）free_p 仅 21882 页（MemFree 92MB）；低于 R6
   运行所需（setup 消耗实测估算 ~42000 页，QEMU r4/r1/H 的 r6-early free~116.9k 到
   seed pad 后 F_init~74.9-75.0k，差 ~41.9-42.0k 页；设备 fork/对齐/ballast/seeds
   与 QEMU 同构）。
2. `am kill-all` 清后台后：先升至 139773→148145 页（cma=2900），异步重启服务后
   稳定在 **~350-357k 页**（MemFree~1.4GB，cma=47，hh=0；uptime 409-782s 读数
   350739–358852，见 EVIDENCE）。直接跑 R6 会在 step4b prewarm 配额门安全 abort：
   - cma=47/hh0=0：A_FLOOR=14273（low=10781/high=12217/reserve0），
     C_est=A_FLOOR+hh0+cma+4096=18416；
   - F0=356k → F_init≈314k → target_skb≈225.8k → N≈262k → keep_count≈32771 →
     `keep*1024≈33.6MB > sk_sndbuf(16MiB)-64KiB`，ABORT-CAPTURE-PREP（安全但失败）。

需要在启动 gl 前把 free_p 可控地整理到 R6 设计窗口（目标 160k 页附近）。

## 2. 方案（rev3）：`/data/local/tmp/memhold <target_pages>` + 预检门

### 2.1 memhold 工具（已按审查意见加固，`work/tmp/memhold.c`，sha256 `e2a28d82…`）

- 目标参数校验：只允许 `[130000,210000]`（默认/本次用 160000）；越界打印
  `MEMHOLD FAIL invalid target` 并 exit2（不打印成功行）。
- `/proc/zoneinfo` 解析：遍历所有 zone，要求**唯一 populated zone 且 name=="DMA"**，
  否则 `MEMHOLD FAIL zoneinfo parse`；读取该 DMA zone 的 `pages free`。
- 分配：当 `free_p > target` 时循环 `mmap(MAP_PRIVATE|MAP_ANONYMOUS)`+逐页写首字节
  （不 munmap；每次最多4096页）；**held 页数上限 240000 页**，超限打印
  `MEMHOLD FAIL held cap exceeded` exit2（防止在未稳定的高 free_p 如 502k 时持有
  342k 页）；循环结束再读 zoneinfo，若仍 `free_p > target` 打印
  `MEMHOLD FAIL target not reached` exit2。
- 成功后打印 `MEMHOLD pid=<pid> free=<p> target=<t> held=<h> zone=DMA` 并 `pause()`
  永久持有；无任何系统/文件写入（stdout 由调用方重定向到
  `/data/local/tmp/memhold-r6.log`），无 rlimit/oom_score_adj 修改。
- **仅允许单实例**：启动前 `ps -A | grep '[m]emhold'` 检查并清理旧实例；运行期不得
  kill-all/重跑/启动第二个 memhold。成功后停止时保留 memhold 进程并记录其 pid。

### 2.2 真机流程（rev3，已写入 `handoff/RUNBOOK-R6.md` §0.1-0.5/§2.5）

1. §0.1 O_PATH 非 self 测试（同前，临时二进制删除）。
2. §0.2 streamtest 实际测量 `sndbuf`，输出写入 `/data/local/tmp/streamtest-r6.log`
   （预检脚本读取实测 sndbuf，不硬编码 16MiB），测试二进制删除但保留 log。
3. §0.3 `am kill-all` **在 memhold 之前**执行；等待后台异步释放完成，连续两次间隔
   10s 的 `/proc/zoneinfo` 读数要求：`cma<=8192`、`hh==0`、`free_p∈[320000,390000]` 且两次
   相对差≤5%（或差≤2000页）；典型稳定 free_p~356k、cma=47、hh=0。
4. §0.4 先 push `gl` 与 `memhold`（避免 shaping 后被 push/page cache 改变 free_p），
   清理旧 memhold，启动
   `setsid /data/local/tmp/memhold 160000 >/data/local/tmp/memhold-r6.log 2>&1 &`；
   要求出现成功 `MEMHOLD ... zone=DMA` 行（无 FAIL），记录 pid；此时实测 free_p
   应在 [130000,210000]、cma<=8192、hh=0、held 在[150000,230000]（典型 ~190-196k）。
5. §0.5 运行 `scripts/r6-device-precheck.py`（已实现以下硬门）：
   - 解析 `streamtest-r6.log` 的 sndbuf（>=16MiB）并用于容量门；
   - 解析 `memhold-r6.log` 成功行，要求 target∈[130000,210000]、
     held∈[150000,230000]、**pid 存活 (`kill -0`)**、
     `/proc/<pid>/oom_score_adj == -1000`、`VmRSS >= 4*held - 4096` kB
     （约 4KB/页，允许极小 slack；被 swap 超过~1MB 即 fail）、无重复 memhold；
   - push 后校验 memhold sha256=`e2a28d82151008e27b7b1fe785bd7d0909d267a27893e79c870a4a065eefa6ec`；
   - zoneinfo：唯一 populated DMA；CPU2 pageset batch>8、count/high 有值；
     cma<=8192；hh==0；free_p∈[130000,210000]；
     `A0>=A0_req` 且估算门：
     `setup_drop=42000`，`F_init_est=free_p-42000`，`C_est=A_FLOOR+hh+cma+4096`，
     `target_skb=ceil(max(0,F_init_est-2*C_est+16384)/1.30)`，
     `N=ceil(target_skb*8/7)+4096`，`keep=floor((N-1)/8)+1`，`discard=N-keep`，
     `prewarm_pages=ceil(N/skbuff_objper)*skbuff_pages + ceil(N/dma512_objper)*dma512_pages`
     （从 */proc/slabinfo* 行解析并校验 geometry：skbuff_head_cache、dma-kmalloc-512、
     dma-kmalloc-4k 8/8、mm_struct 36/8；当前 QEMU/设备典型值为 25/2、32/4），
     `F_after_est=F_init_est-prewarm_pages`，
     `A0_est=F_after_est-cma-hh >= A0_req`，
     `keep*1024 <= sndbuf_obs-65536`，
     `skbuff_est=discard-330 >= max(target_skb, max(0,F_after_est-2*C_des+2048)+8192)`；
   - 其余原预检项（F4k==0、slab 行、limits、cgroup root、wmem/rmem 可读、
     无 marker/proof/gl 残留、gl sha、记录 `/proc/swaps` EACCES 与
     `/proc/meminfo` SwapTotal/SwapFree）。
6. capture/READY 之后、启动 gl 之前，§2.5 用**最后一次只读 adb 命令**复核：
   `kill -0 <MH_PID>` 存活、当前 free_p∈[130000,210000]、cma<=8192、hh=0；
   失败则停 capture、不启动 gl。之后启动 gl 是最后一条设备命令，运行期不再发 adb。

## 3. 数值验证（rev3 精确；target=160000，cma=47，hh0=0，A_FLOOR=14273）

- C_est=18416；F_init=160000-42000=118000；
  X=118000-2*18416+16384=97552；target_skb=ceil(97552/1.30)=75040；
  N=ceil(75040*8/7)+4096=89856；keep=11232，discard=78624。
- keep*1024=11,501,568 ≤ 16,777,216-65,536=16,711,680（余量 5,210,112 B）。
- prewarm 页数=`ceil(89856/25)*2 + ceil(89856/32)*4 = 3595*2 + 2808*4 = 18422`；
  F_after_est=118000-18422=99578；A0=F_after_est-cma-hh=99531；
  C_des=18416；A0_req=2*18416+14273+8192=59297；A0 余量 ~40,234 页。
- post-prewarm skbuff 门：`max(0,99578-36832+2048)+8192 = 72,986 ≤ target 75040`；
  可见 free 估算 `discard-330=78,294 ≥ max(75040,72986)`（QEMU r4 实测
  skbuff_free=45010 vs target41455/discard45039，hidden≈29；330 为滑动/current 上界
  保守估计）。
- per_sock_cap=floor((16777216-1)/5120)-8=3268（仅用于 drain socket D 配额）；
  maxmsgs=99578-36832+4096=66842；need=maxmsgs+4096=70938；
  D=clamp(ceil(70938/3268),16,128)=22≤128；D*cap=22*3268=71896≥70938（余量958）；
  prewarm 的 8 个 socket 每对 wc[j]=11232 消息 ≤ 队列容量
  `(sndbuf-65536)/1024 = 16320`（不是 per_sock_cap=3268），keep*1024=11.50MB ≤
  写入前检查的 16.71MB 预算。
- 垫片后 free_p_est=F_after_est-C_des=99578-18416=81162；A_post_est=
  81162-cma=81115 ≥ A_FLOOR+512=14785（余量 66,330 页）。
- **Phase1 最坏界（rev3 修正）**：maxmsgs=66842 恰好等于从 A_post_est 消耗到
  A_FLOOR 的页数（81115-14273=66842）；若 UMR order≥3 块多到触发 M_bound 上限，
  最坏 free_p=81162-66842=14320、A=14273=A_FLOOR < floor+512=14785，运行时 Phase1
  的 `A < floor+512` 检查会在 walk 前 abort（若该 32 条批次在 F4k>0 处先 break，
  则 Phase2a 仍要求实时 A≥floor+256 且 A_conf0 记账，最坏可到 ~A_FLOOR+480 仍
  >floor，安全）；**不存在 17,951 页额外余量**。
  可通过的最坏情形（无 background 新造 order3、垫片偶数页被占）：垫片后
  free_p=F_after_est-C_des=81162，其中垫片本身占 C_des=18416 页（order0 隔离）；
  耗尽全部非垫片高阶页所需消息 ≤ F_after_est-2*C_des=62746 条 → 剩余
  free_p≈18416、A≈18369，仍高于 floor+512=14785 约 3,584 页；此时可见
  skbuff_free≈discard/N 预算剩余 ~15.5k 页对象，仍 ≥512（QEMU r4 实测 Phase1
  发 26,304 条、A=19,266、skbuff_free=18,747）。本增补依赖运行时 A/A_conf0 检查
  fail-closed，不声称最坏情形必成功。
- cma 最坏 8192 时（F0=160k）：C_est=26561，target=62510，N=75536，
  prewarm_pages=15488，F_after_est=102512，A0=102512-8192=94320≥A0_req=75587（仍过）；
  运行时若 cma 变化，代码按实测重算并用 A0/A 检查。
- 敏感性：setup_drop 在 ~38000-50000 页变化时，F0=160k 的 keep*1024 约
  10.60–11.95 MB（十进制；仍≤16.71MB 容量门），A0_est 仍 ≥A0_req；实际运行时参数门
  fail-closed。

## 4. 安全性/残余风险（按审查意见修正）

- 约束：仅写 `/data/local/tmp/memhold`、`memhold-r6.log`、
  `streamtest-r6.log` 与 `gl`/`gl-full-r6.log`；不 remount/root/刷机/改系统分区；
  不触碰 boot-once/proof/旧日志/旧 gl。`am kill-all` 必须在 memhold 前；memhold 后
  不得 kill-all。重启仅用于新 fresh-boot 预检，不在 run 后/失败后自动重启。
- 几何：memhold 在 exploit 前启动并 pause，只有一个长期 mm、不循环 mm_struct，
  不触碰 mm_struct/skbuff/dma4k 缓存；burn 720 先消耗 partial list，align 后
  pre/A/post/B 连续分配，目标 slab 几何不变。QEMU glshape 已用同构 helper 回归通过。
- **LMK/OOM 风险（rev3 实测/修正）**：设备 adb shell 的 `/proc/self/oom_score_adj =
  -1000`（实测 2026-12-18），`setsid` 启动的 memhold 继承 **-1000**；预检硬门验证
  `oom_score_adj==-1000`，因此与 QEMU glshape 的 OOM 保护等价（lmkd 不优先杀它），
  这解决了首轮审查指出的“自由 800MB 可被杀”。但 shell 无 root，不能由父进程在
  run 期监控 memhold 死亡（主机运行期禁止 adb 轮询）；若外部 SIGKILL/进程崩溃，
  或内核 zram swap 回收其匿名页，仍会释放页并可能产生 §11.1 残余。预检同时记录
  `/proc/swaps`（shell EACCES）与 `/proc/meminfo` SwapTotal/SwapFree（实测设备有
  2,867,196 kB zram swap，816,384 kB 已用（见 `work/tmp/r6-device-oom-swap.txt`）；memhold 匿名页理论上可被 swap 回收）。
  这是新增残余（见 §11 扩展），必须纳入用户/项目残余签署；运行时无法检测。
- **内存压力**：Phase1 最坏可触发 abort 的 free_p 边界≈A_FLOOR+512+cma+hh≈14832 页
  （~60.75MB 十进制/~57.9MiB；cma=47,h=0）；无 background 且垫片偶数页保留时的可通过最坏剩余
  free_p≈18416 页（~75.4MB 十进制/~71.9MiB）。memhold 保持 -1000 但系统 lmkd/kswapd 仍可能活动；
  与 QEMU 不同，设备有 zram/lmkd background；属于既有 §11.1 残余；预检的
  A/A0/hh 门与运行时检查 fail-closed，但若 memhold 被 swap/杀后释放高阶页，仍可能
  walk-on-stale。需残余签署。实测记录文件：
  `work/tmp/r6-device-oom-swap.txt`（uptime1078s：oom_score_adj=-1000、SwapTotal
  2867196 kB、SwapFree 2050812 kB、/proc/swaps Permission denied、free_p=322514、
  cma=0、hh=0）。
- 额外验证（**设备前置门**）：在 QEMU 用 `glshape=160000` 做一次 device-scale 回归
  （N≈90k、D≈22、免费页≈160k，helper 同构），必须 SUCCESS/0 panic；已写入
  `handoff/RUNBOOK-R6.md` 前置条件。QEMU 无 lmkd/zram/设备驱动，不能替代残余签署。

## 5. 请求复核

请两名独立审查员复核 rev3（已实现上述代码/脚本/RUNBOOK）：
1) §3 数值、precheck 实现与 memhold 加固是否闭合首轮所有 REQUIRED 项；
2) LMK 保护（oom_score_adj=-1000 继承+预检硬门）与 zram/swap/父无法监控残余是否明确
   记录，是否需额外缓解；
3) RUNBOOK 顺序/pre-launch 复核/fail-closed 是否足够。
返回 ACCEPT 或具体 REJECT。

## 6. 审查闭合（rev3）

- A 需修正：§3 数值 slip（已改 F_after=99578/maxmsgs=66842/need=70938，D=22）；
  line73 阈值/余量措辞与 skbuff-free 估算（已明确）；预检/RUNBOOK 实现（已实现）；
  memhold zone 解析加固（已实现唯一 populated DMA）；残余补记（已写 §4/§11）。
- B REJECT 各项：1) 数值/maxmsgs/need/补 skbuff 门（已改/已加）；2) 预检/RUNBOOK
  硬门、MEMHOLD 成功行+pid 存活、held/RSS/oom_score_adj、quiescence free_p 稳定、
  旧实例、streamtest sndbuf、swap 信息（已实现）；3) memhold target 范围/zone DMA/
  held cap/未达标 FAIL 不打印成功行（已实现）；4) LMK 风险分析（实测 shell
  oom_score_adj=-1000，memhold 继承并硬门验证；修正 Phase1 free_p 可降至 ~57MB；
  zram/swap 与父无法监控残余明确记录并要求签署）。

- B 二轮 REJECT 各项（rev3）：1) §3 Phase1 最坏界改为垫片后 A_post=81115；
  maxmsgs=66842 恰好到 A_FLOOR，运行时 A 检查 fail-closed，无 17,951 页余量；修正
  cma8192 A0=94320、敏感性 10.6–12.0MB、wc 队列容量说明；2) RUNBOOK §0.4 增补
  memhold sha256；3) RUNBOOK 前置条件加入 QEMU glshape=160000 device-scale 回归
  SUCCESS/0 panic（完成后再真机）；4) RUNBOOK 去掉 pkill 自匹配（用 ps 解析 PID），
  有界轮询 MEMHOLD/FAIL 行并校验 free≤target；预检脚本从 slabinfo 解析并校验
  skbuff_head_cache/dma-kmalloc-512 geometry 计算 prewarm_pages；VmRSS 门收紧为
  >=4*held-4096；§3 明确 wc≤16320 队列容量而非 per_sock_cap。
