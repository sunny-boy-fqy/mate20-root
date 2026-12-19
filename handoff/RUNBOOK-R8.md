# RUNBOOK：R8 真机执行（waiter-stack 覆盖修复 + core_ctl exact-singleton CPU 选择）

> **状态（2026-12-19）**：历史手册（已执行并成功）。当前执行手册为 `RUNBOOK-R9.md`
> （同 boot 安全重试 supervisor）；R9 未上真机前 R8 流程与二进制仍可作回滚。
>
> 前置（未满足任一不得启动 gl）：
> 1. R8 方案 `work/diag/DEVICE-FIX-PLAN-R8.md` 经**两名独立审查员 ACCEPT**；实现
>    （commits `0349977`/`b676770`/`3424438`/`c7517f3`）同样经复核，无 blocking。
> 2. `python3 scripts/check-device-waiter-geometry.py` → `RESULT: PASS`；
>    `python3 scripts/verify-offsets.py` → `121/121`。
> 3. QEMU R8 gates：`v14-r8-final-basic`/`v14-r8-final-hm4`/`v14-r8-stress-noise`
>    SUCCESS（`check-v14-log.py` PASS）；`v14-r8-abort` 按预期 `PRE-CARRIER-ABORT`；
>    `v14-r8-rtpreempt{,2}` 按预期 `waiter-guard FAIL`、不 walk；0 panic。
>    若 22:39 的 stress-noise 重跑未完成，需补跑一次或明确记录以 22:06 成功 run 为准。
> 4. 用户明确残余风险签署：接受 R8-R1..R8-R8（waiter 覆盖不可完全消除、FIQ/EL1 IRQ、
>    capture miss、memhold/zram 漂移等），允许一次性真机 run；panic/ABORT 后停止分析，
>    不自动重试。
> 5. 设备 USB adb 在线（serial `HJS5T18A24021273`），fresh boot，无残留 gl/memhold/
>    r6fill/marker/proof；同一时间只跑一个 QEMU / 一个真机 run。

设备二进制：`exploit/build/ghostlock-dev-unix-null`
sha256 `b88910f0b38ea17271c29dc804e7286d2dbe4403fb80be976f0b26be539cc938`
（`scripts/r6-device-precheck.py` 的 `EXPECTED_GL_SHA`）。

R8 关键行为（与 R7 的差异，日志里必须看到）：
- `[gl] host-cpus: count=8 main_cpu=2`
- `[gl] waiter-armed: tid=... main_cpu=2 waiter_cpu=5 park_cpu=4 state=S policy=0->3
  nice=-20 nv=... vol=... guard=ok`（设备 core_ctl 使 6/7 扩张，故选 5/4）
- `[gl] sched_setattr(tid ..., policy 3->0 nice -20)=0 ... waiter_guard=nv=..->..
  vol=..->.. guard=ok`
- 设备 build **不得**有 `GL_PREWALK_DELAY_MS`（静态 checker 已断言）与任何 `GL_TEST_*`。

---

## 0. fresh boot 与塑形

```bash
cd /home/fangqiyu/projects/mate20-root
S=HJS5T18A24021273
adb -s $S reboot            # fresh boot（一次 run 一次 boot）
# 等待 sys.boot_completed=1；记录 boot_id/uptime/boot.reason/resettype
adb -s $S shell 'cat /proc/sys/kernel/random/boot_id; cat /proc/uptime; getprop sys.boot.reason; getprop sys.resettype'
adb -s $S shell 'am kill-all'
# 等待 free_p 稳定。目标先落在 [320000,390000]、cma<=8192、hh=0。
```

### 0.1 push 二进制（每次 boot 后重推，核对 sha）

```bash
for f in waiterprecheck streamtest memhold r6fill opathtest; do
  adb -s $S push work/tmp/$f /data/local/tmp/$f
done
adb -s $S push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s $S shell 'chmod 755 /data/local/tmp/{gl,waiterprecheck,streamtest,memhold,r6fill,opathtest};
  sha256sum /data/local/tmp/{gl,waiterprecheck,streamtest,memhold,r6fill,opathtest}'
```

期望：
- gl `b88910f0…`
- waiterprecheck `383b4c46…`
- streamtest `4acf4f0b…`
- memhold `e2a28d82…`
- r6fill `864af886…`
- opathtest `555a7ec3…`
（memhold/gl 由 precheck 硬门校验；waiterprecheck 由 `EXPECTED_WAITERPRECHECK_SHA` 校验。）

### 0.2 只读能力预检

```bash
adb -s $S shell '/data/local/tmp/opathtest'          # 期望 same=1 uid=2000
adb -s $S shell '/data/local/tmp/streamtest > /data/local/tmp/streamtest-r6.log 2>&1; cat /data/local/tmp/streamtest-r6.log'
# 期望 sndbuf=16777216、send/peek=36544、dgram 3776 queue_ok=1
adb -s $S shell '/data/local/tmp/waiterprecheck > /data/local/tmp/waiterprecheck-r8.log 2>&1; cat /data/local/tmp/waiterprecheck-r8.log'
# 期望 WAITERPRECHECK ok=1 ... affinity_sel: main_cpu=2 waiter_cpu=5 park_cpu=4
#      masks=main:exact,waiter:exact,park:exact；RLIMIT_NICE 40/40
```

### 0.3 塑形（目标 memhold 160000）

- 若稳定后 `free_p > 390000`：先 `setsid /data/local/tmp/r6fill 370000
  >/data/local/tmp/r6fill-r6.log 2>&1 &`，轮询 `R6FILL pid=... free≈370000 ...`，
  要求 pid 存活、`oom_score_adj=-1000`、`VmRSS >= 4*held-4096`。
- 若稳定后 `free_p < 320000`：等待/继续 `am kill-all`；仍不行则记录并重 boot，
  不硬跑。

```bash
adb -s $S shell 'setsid /data/local/tmp/memhold 160000 >/data/local/tmp/memhold-r6.log 2>&1 & echo MH_LAUNCHED'
# 轮询 MEMHOLD pid=<N> free=... target=160000 held=... zone=DMA（无 FAIL）
MH=<N>
adb -s $S shell "kill -0 $MH && echo MH_ALIVE; cat /proc/$MH/oom_score_adj; grep VmRSS /proc/$MH/status"
# 期望 MH_ALIVE、oom=-1000、VmRSS >= 4*held-4096 kB
```

### 0.4 最终预检（memhold 运行中）

```bash
python3 scripts/r6-device-precheck.py | tee work/tmp/r8-precheck-final.out
# 必须 RESULT: PASS；关键门：
#  - zone DMA free∈[130000,210000], cma<=8192, hh==0
#  - F4k=0；mm_struct 36/8；skbuff/dma4k/dma512 几何
#  - affinity_sel main/waiter/park exact 且与 summary 一致
#  - gl sha=b88910f0…、waiterprecheck sha=383b4c46…
#  - 无 .gl-boot-once / proof / 残留进程
# 不满足 → 停，不启动 gl。
```

---

## 1. 启动 host 实时捕获与 READY 握手

```bash
# 必须先建空日志，再启动 capture（tail -f 对不存在的文件会 EOF）
timeout 8 adb -s $S shell 'rm -f /data/local/tmp/gl-full-r8.log; : > /data/local/tmp/gl-full-r8.log; ls -l /data/local/tmp/gl-full-r8.log'
python3 scripts/device-capture.py $S \
  /data/local/tmp/gl-full-r8.log \
  work/logs/dev-v8-full-r8.raw \
  work/logs/dev-v8-full-r8.log \
  --timeout 14400 \
  > work/logs/dev-v8-full-r8.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
sleep 1
timeout 8 adb -s $S shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r8.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v8-full-r8.raw && break; sleep 0.1; done
head -1 work/logs/dev-v8-full-r8.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

`READY_MISSING` ⇒ 不启动 gl。

### 1.5 启动前最后复核（只读）

```bash
timeout 8 adb -s $S shell "kill -0 $MH && echo MH_ALIVE; grep VmRSS /proc/$MH/status; \
  grep -m1 'pages free' /proc/zoneinfo; grep -m1 nr_free_cma /proc/zoneinfo; \
  grep -m1 nr_highatomic /proc/zoneinfo; cat /proc/uptime"
# 要求 MH_ALIVE、free_p∈[130000,210000]、cma<=8192、hh=0
```

## 2. 启动 gl（运行期最后一条设备命令）

```bash
date -Is
timeout 8 adb -s $S shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r8.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
sleep 3; tail -20 work/logs/dev-v8-full-r8.log
```

- 之后到结束前**不发任何 adb 命令**；只看 host 日志。

## 3. 结果判定

### 成功
host 日志同时出现：
- `[gl] waiter-armed: ... waiter_cpu=5 park_cpu=4 ... guard=ok`
- `[gl] sched_setattr(tid ...)=0 ... waiter_guard=... guard=ok`
- `HKIP-PID0-VERIFY ... PASS`、`write2/3 rc=0/0`
- `B_PROOF_MARKER stage=1 uid=0 euid=0`
- `r6 stream: mode=dgram_tpl ... valid=1`、`r6-post: ... guard=ok`
- 无 `ABORT-*`/panic/重启

⇒ **立即停止**：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；只停 host capture；
记录证据并更新 EVIDENCE/CURRENT-STATE。

### Clean failure / ABORT
记录最后阶段与 `ABORT-*`；停止，不自动重试。可清理残留 gl 进程，不改系统。

### Panic / 设备重启
立即停止；记录 boot_id/uptime/boot reason/resettype/history、host 日志最后行（是否已有
`waiter-armed`/`sched_setattr`）、设备日志 pull；**不自动重试**。R8 后若仍 panic，
优先按 R8-R7 判断：有 `waiter-armed guard=ok` 但无 `sched_setattr` ⇒ 仍可能是 waiter
覆盖（FIQ/EL1 IRQ/prev==next）或 capture miss；有 `sched_setattr` 行 ⇒ 已进入 walk，
转向 capture/页归属分析。

## 4. 约束

- 不 remount/不 root/不刷机/不改系统分区；设备写仅限 `/data/local/tmp`。
- 保留旧日志；成功即停。
- 任何新修复仍需两名独立审查 ACCEPT 后才能再上真机。

## 5. 执行结果记录（2026-12-19）

- 本次真机 R8 预检 **PASS**（`work/tmp/r8-precheck-final.out`，gl `b88910f0…`；
  r6fill pid 7020 free 369946 held 109640；memhold pid 7041 free 159970 held 208865；
  cma 26 hh 0；affinity_sel main 2/waiter 5/park 4 exact）。
- host 日志 `work/logs/dev-v8-full-r8.{raw,log}`；设备日志
  `work/logs/dev-v8-full-r8.devicefile`（12892B）。
- 全链成功（+298.7s）：`MM_LEAKED=0xffffffef74fb2a00` → `r6-post guard=ok
  tpl_groups=1` → `WRITE-LANDED` → `slide=0x147fa00000 2MB_aligned=1` →
  `HKIP-PID0-VERIFY PASS` → `write2/3 rc=0/0` → `B_PROOF_MARKER stage=1
  uid=0 euid=0` → 子进程 `Uid: 0 0`、`CapEff=0000007fffffffff` →
  `CLEANUP(bootid-restore) rc=0`。
- 七次 walk 全部 `waiter-armed … guard=ok` / `sched_setattr=0 …
  waiter_guard=…guard=ok` / `walk completed`；无 panic/ABORT/guard=fail。
- 设备未 panic（`sys.boot.reason=reboot,adb`、boot_id 未变）；成功即停：
  未 kill B/父/memhold/r6fill、未 reboot、未清 boot-once、未重跑同 boot。
- 汇总见 `work/diag/R8-GATE-SUMMARY.md`；证据见 `notes/EVIDENCE.md` §九·三十五。
