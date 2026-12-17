# R6 QEMU v14 回归/强制测试汇总（2026-12-18，最终）

所有 QEMU 测试严格顺序执行（同一时间一个 QEMU）；日志在 `work/logs/`。
后续测试用 `-seed 15`（linear map base `0xffffffc200000000`, index 8/252）
加速。设备 exploit 二进制不含 QEMU-only hook（`GL_DEVICE_BUILD` 排除）。

## 最终构建哈希
- `exploit/build/ghostlock-dev-unix-null` = `c1809246a2aa1cf1f3632ec1b4025bc5c2ae5c94732f40cbad3abf49669490f1`
  （.text sha256 `e38257321c0f1b591e597ec9e887507a984d03f732eb203a0b691b781ec11646`，
  与预检阶段设备实测二进制 ec2b405c…/845e1736… 的 .text 逐字节相同；不含 QEMU hooks）
- `exploit/build/ghostlock-scap-null` = `11f8c2e5c5c152d3510fa9c51edec753355b453f70bd944cfc3693145f2ea7bd`
- `exploit/build/ghostlock-scap-null-d200` = `384b96463da45107272fd1832b1fe838823378c9dddd35a94d9ef5260e38d1cd`
- `build/initramfs-v14.cpio.gz` = `7dae027aa078595597acecb63cb2bb680aca286cb71d52d70c7af9ac0b10c994`
- `build/initramfs-v14-d200.cpio.gz` = `6ba31169c76d8d6cc62d466b019c73a6cfbcb8e772cac43efe9a2d1aab133421`
- `scripts/verify-offsets.py` = 121/121 checks passed。

注：最终 initramfs 在 qemu-init 的 glstress helper 内加入 65s 延迟（见下）后重建；
glstress=0 的路径不受影响，因此 scale/lowmem/glnoise/forced 的运行结果继续有效；
最终 basic d200/r1 与 stress5 全部在最终 initramfs 上重跑。

## 基本回归（最终 initrd，seed 15）
- `v14-final-d200`: **SUCCESS** 94s，`pcp 180→181`、skbuff/dma4k Δ0、`guard=ok`、
  stream valid=1、HKIP PASS、write2/3 rc=0/0、B marker stage=1 uid=0 euid=0；
  `check-v14-log.py` PASS，0 panic。
- `v14-final-r1`: **SUCCESS** 98s，`pcp 172→173`、skbuff/dma4k Δ0、`guard=ok`、
  stream valid=1（scap-null r1 initrd）；`check-v14-log.py` PASS，0 panic。
- 早期（hooks/ORDER3 修正前）随机 seed 回归：`v14-r4-d200` SUCCESS 130s、
  `v14-r1-scap-null` SUCCESS 260s（记录见 EVIDENCE）。

## 强制 fail-closed / 路径覆盖测试（均 0 panic）
- `v14-forced-H` (pageblock 改 HIGHATOMIC): ABORT-CAPTURE-VERIFY，pcp 159→152 (Δ=-7)，
  free_area[3..10] U/M/R/H/C/I 全空，guard=fail，exit6，no walk。
- `v14-forced-ISO` (pageblock 改 ISOLATE): ABORT-CAPTURE-VERIFY，pcp 168→161 (Δ=-7)，
  guard=fail，exit6，no walk。
- `v14-forced-PCPHIGH` (GDB 置 CPU2 pageset.count=185=high-1): ABORT-CAPTURE-PREP
  final baseline pcp0=185 > high-2=184，exit5，no close/send/walk。
- `v14-forced-FALLBACK` (GDB 强制 frag order3 alloc 返回 NULL): ABORT-CAPTURE-VERIFY，
  pcp 168→161 (Δ=-7)，exit6，no walk。
- `v14-forced-STEP3B` (ballast s=0 memfd 持留): SUCCESS，reset_kills=14/reset_drop=28，
  check PASS。
- `v14-forced-STEAL_DMA` (seed15): 新 dma4k slab 在 9 条消息后填满，`dma4k_delta=(9,16)`，
  ABORT-CAPTURE-VERIFY，no walk。
- `v14-forced-STEAL_SKB` (seed15): 新 skbuff slab 在 18718 条后填满，
  `skbuff_delta=(2,50)`、dma4k Δ0、pcp 168→169，ABORT-CAPTURE-VERIFY，no walk。
- `v14-forced-AMBIG` (seed15): `ABORT-DRAIN-AMBIG: confirm delta=(10,10) iter=0`，exit5，
  no walk。
- `v14-forced-ORDER3` (修正版，step0 预持 2 条 order3 frag，Phase2a/final 各释放 1 条):
  SUCCESS，两阶段均 `confirmed_empty=1 fallback_slabs=33/34 conf_pages=9`（正确识别 (1,8) 并继续
  排空）；pcp 165→166，check-v14-log PASS。

## 规模/低内存/背景噪声
- `v14-scale-d200` (`glshape=160000`, seed15): **SUCCESS** 125s；
  free=160402，A0=100174，target=75007/N=89819/keep=11228，D=22，
  maxmsgs=66828/drain_msgs=62082，post Δ0、pcp 157→158、guard=ok，marker PASS。
- `v14-lowmem` (`glshape=90000`, seed15): fail-closed
  `ABORT-CAPTURE-PREP: post-prewarm A0=42179 < A0_req=60259`，0 panic，no walk。
- `v14-glnoise` (`glnoise=1`, seed15): **SUCCESS** 102s，background dma4k 3776B
  8-send/8-recv churn 下 post Δ0、pcp 175→176、guard=ok，marker PASS，0 panic。

## 背景压力 5 次（fork/exit + anon churn, `glstress=1`, seed15, 最终 initrd）
- 说明：首版 glstress 从 init 即刻开跑，fork 风暴干扰 Ksnitch 计时确认，使其得到
  104 个（正常 9~24）约束，O(252-base) 搜索期间超时/极慢；该无效尝试已保留为
  `work/logs/v14-stress-1-knn-noise-invalid.log`（0 panic），未进入 exploit 固定窗口。
  helper 改为在 65s 后开始（两次 Ksnitch ~60s 完成后），专门覆盖 R6 fixed
  release/drain/confirmation/baseline 窗口（正常 ~62-100s）。
- 有效 5 次结果（0 次 panic/walk-on-stale；4 次 SUCCESS，1 次解释清楚的 false abort）：
  | run | Ksnitch confirmed (2轮) | pcp0→pcp1 | mm slabs/objs/active | skbuff/dma4k Δ | free before→after | 结果 |
  |---|---|---|---|---|---|---|
  | stress-1 | 14 / 17 | 168→169 | 74/2664/2482→73/2628/2481 | (0,0)/(0,0) | 18595→18591 | SUCCESS 108s, check PASS |
  | stress-2 | 9 / 14 | 165→166 | 75/2700/2518→74/2664/2517 | (0,0)/(0,0) | 18652→18652 | SUCCESS 106s, check PASS |
  | stress-3 | 17 / 16 | 178→179 | 75/2700/2510→74/2664/2509 | (0,0)/(0,0) | 18717→18672 | SUCCESS 110s, check PASS |
  | stress-4 | 15 / 20 | final baseline pcp0=188 > high-2=184 (high=186,batch=31) | — | — | — | ABORT-CAPTURE-PREP exit5, 0 panic, no close/send/walk |
  | stress-5 | 17 / 20 | 155→156 | 75/2700/2518→74/2664/2517 | (0,0)/(0,0) | 18551→18644 | SUCCESS 112s, check PASS |
- stress-4 的 abort 由背景 fork/exit/anon churn 改变了 CPU2 pageset count，最终 baseline
  `pcp0<=pageset.high-2` 门正确 fail-closed（exit5，未 close/send、未 walk）；日志尾部显示
  exploit exited status=1280（exit5）后 QEMU 自行 powerdown（runner 因 QEMU 先退出把状态
  打印为 running，实际终态行明确为 ABORT-CAPTURE-PREP）。

## 残余风险
QEMU 无法覆盖设备 `CONFIG_HARMONY_PERFORMANCE_AQ`/proactive compaction/HARMONY free
路径；§11.1-11.3/11.8 与 memhold 增补的 zram/swap、父无法运行期监控残余仍需项目/用户
显式签署（RUNBOOK 前置 2）。
