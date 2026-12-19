# RUNBOOK：R7 真机执行（R7 rev2：dma4k slab 模板穷举捕获 + 新残余签署）

> **状态（2026-12-19 标注）**：历史手册，已执行：r7 首轮 walk kernel panic；R8 修复后成功。当前手册为 `RUNBOOK-R8.md`。

> 前置（未满足任一不得上真机）：
> 1. R6 方案 `work/diag/DEVICE-FIX-PLAN-R6.md` rev5.4（commit `280ddf6`）经两名独立
>    审查员 ACCEPT；实施二进制经 QEMU v14 r1+d200 基本回归 SUCCESS、5 次背景压力
>    run 0 panic、§9.3 强制 fail-closed 测试按预期 abort 且 0 panic（记录见
>    `notes/EVIDENCE.md` §12/§13）；R6 memhold 增补 rev3 经两名独立审查员 ACCEPT；
>    并完成 QEMU **device-scale `glshape=160000` 回归**（N≈90k、D≈22、free≈160k，
>    `work/logs/v14-scale-d200.log` SUCCESS/0 panic）。最终汇总见
>    `work/diag/R6-QEMU-GATE-SUMMARY.md`（5 次背景压力：4 SUCCESS + 1 次
>    `pcp0=188>high-2` 可解释 fail-closed，0 panic；最终 initrd basic d200/r1 PASS）。
> 2. **项目残余风险决策门（必须显式签署，不得默认跳过）**：本地 QEMU 内核无
>    `CONFIG_HARMONY_PERFORMANCE_AQ`/proactive compaction，无法覆盖设备
>    proactive/HARMONY 路径；§11.1-11.3/11.8 的 background S-identity/alias/PCP-mask
>    残余，以及 memhold 增补的 zram/swap 与“父无法在运行期监控 memhold 死亡”残余
>    可能导致 walk-on-stale panic。必须二选一并在交付记录中注明：
>    (a) 项目/用户明确接受该残余风险后进行一次性真机 r6 run；或
>    (b) 先重建 `BUILD_WITH_AQ=true` QEMU 内核并重做全部 QEMU 偏移/回归后再跑。
>    **2026-12-18 已记录用户签署：选择 (a) 接受残余，执行一次性真机 r6。**
>    **R7 前置（必须）：两名独立审查员已对 R7 rev2（work/diag/DEVICE-FIX-PLAN-R7.md §7）
>    ACCEPT；上真机前必须重新 AskUserQuestion 明确签署 R7-R1..R6 新残余（不得沿用 R6
>    旧签署）；R7 QEMU gates 记录见 work/logs/v14-r7-*。**
> 3. 设备 USB adb 在线（serial `HJS5T18A24021273`，不用无线 ADB）；同一时间只跑
>    一个 QEMU / 一个真机 run。
> 任何一步与这里不同（设备不在线、有残留 gl/标记、sha 不符、boot_id 非 fresh）→
> 停下记录，不硬跑。

设备二进制（R7 设备目标，2026-12-18）：
- `exploit/build/ghostlock-dev-unix-null` = `488646c9f8823de83fbca5f5dfa9d326823aaa035122e9332a343feb1a412bd0`
- 设备当前 `/data/local/tmp/gl` 旧 sha 记录：原 r5 `0b8cd289…`；预检阶段曾 push `ec2b405c…`（其 .text 与当前 `c1809246…` 逐字节相同，sha256 .text=e3825732…），r6 启动前必须按 §0.4 重新 push `c1809246…` 并核对 sha。
- boot_id 预期：fresh-boot 后以预检实测记录（2026-12-18 04:00 复启后为 `fd170350-3380-47eb-8486-1919bf8da357`；若变则记录）

## 0. 预检（启动前；先确保 fresh-boot/空闲；**不得在 gl 启动后发任何 adb 命令**）

```bash
cd /home/fangqiyu/projects/mate20-root
adb devices -l
adb -s HJS5T18A24021273 shell 'cat /proc/uptime; cat /proc/sys/kernel/random/boot_id; date'
```

### 0.1 O_PATH 非 self 硬门（临时文件，仅写 /data/local/tmp，测试后删除）

```bash
adb -s HJS5T18A24021273 push work/tmp/opathtest /data/local/tmp/opathtest
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/opathtest; /data/local/tmp/opathtest; rm -f /data/local/tmp/opathtest'
# 期望 same=1（mem_fd 与 O_PATH fstat st_dev/st_ino 一致），uid=2000
```

### 0.2 SO_SNDBUF / AF_UNIX stream 能力预检（写 streamtest-r6.log 供预检脚本读取）

```bash
adb -s HJS5T18A24021273 push work/tmp/streamtest /data/local/tmp/streamtest
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/streamtest; /data/local/tmp/streamtest > /data/local/tmp/streamtest-r6.log 2>&1; cat /data/local/tmp/streamtest-r6.log; rm -f /data/local/tmp/streamtest'
# 期望 sndbuf>=16777216，send=36544 errno=0，peek=36544 match=1，opath mem fd>=0，
# 且 dgram sndbuf>=16777216 send=3 peek2=3776 match2=1 peek1=3776 match1=1 queue_ok=1
# 该 log 保留；scripts/r6-device-precheck.py 会解析 sndbuf 并用于 prewarm 配额门。
```

### 0.3 清后台并等待稳定（fresh-boot 后：避免 free_p 过低或过高）

```bash
adb -s HJS5T18A24021273 shell 'am kill-all; echo kill-all_rc=$?'
# 等待后台异步释放完成、free_p 稳定（约 1-3 分钟），连续两次间隔 10s：
adb -s HJS5T18A24021273 shell 'cat /proc/uptime; grep -m1 "pages free" /proc/zoneinfo; grep -m1 "nr_free_cma" /proc/zoneinfo; grep -m1 "nr_highatomic" /proc/zoneinfo'
sleep 10
adb -s HJS5T18A24021273 shell 'cat /proc/uptime; grep -m1 "pages free" /proc/zoneinfo; grep -m1 "nr_free_cma" /proc/zoneinfo; grep -m1 "nr_highatomic" /proc/zoneinfo'
# 门（进入 memhold 前）：必须 cma<=8192、hh=0、free_p∈[320000,390000] 且两次读数
# 相对差<=5%（或差<=2000 页）；典型稳定值约 free_p~350-357k、cma=47、hh=0（本次
# 实测；502k 平台期会触发 memhold held cap FAIL，故明确排除 >390k）。
# 若 free_p 仍在剧烈变化/超出 [320000,390000] 则等待；如长时间仍无法落入窗口则记录并
# 按用户授权决定重启（仅新 fresh-boot 预检；注意重启纪律），不硬跑。
# 注意：am kill-all 必须在启动 memhold 之前执行；memhold 启动后不得再 kill-all。
```

### 0.3b R7 可选 r6fill 预占（仅当 free_p>390000；用户 2026-12-18 指示）
若 quiescence 稳定后 free_p>390000，则按 R6 实际做法先 push/启动 r6fill（sha
864af88668094a40d3162f9b1ca3472bbd832b295d693b07a83dba715ad220d7）：
`setsid /data/local/tmp/r6fill 370000 >/data/local/tmp/r6fill-r6.log 2>&1 &`
轮询其日志 `R6FILL pid=... free=... target=370000 held=... zone=DMA`，要求 pid 存活、
oom_score_adj=-1000、VmRSS>=4*held-4096；随后 prehold free_p 落在 [320000,390000]
并保持稳定，再执行 §0.4 memhold target160000。r6fill 与 memhold 均须在 §0.5 预检/§2.5
复核中存活；两者均无 mlock（zram/swap 可回收、父无法运行期监控）列 R7-R5 残余。

### 0.4 push 二进制、准备日志、启动 memhold 塑形（target=160000）

```bash
adb -s HJS5T18A24021273 push exploit/build/ghostlock-dev-unix-null /data/local/tmp/gl
adb -s HJS5T18A24021273 push work/tmp/memhold /data/local/tmp/memhold
adb -s HJS5T18A24021273 shell 'chmod 755 /data/local/tmp/gl /data/local/tmp/memhold; sha256sum /data/local/tmp/gl /data/local/tmp/memhold; ls -l /data/local/tmp/gl'
# 期望 gl sha = 488646c9f8823de83fbca5f5dfa9d326823aaa035122e9332a343feb1a412bd0
# 期望 memhold sha = e2a28d82151008e27b7b1fe785bd7d0909d267a27893e79c870a4a065eefa6ec
timeout 8 adb -s HJS5T18A24021273 shell 'rm -f /data/local/tmp/gl-full-r6.log /data/local/tmp/memhold-r6.log; : > /data/local/tmp/gl-full-r6.log; ls -l /data/local/tmp/gl-full-r6.log'
# 期望 -rw-rw-rw- ... 0 ... /data/local/tmp/gl-full-r6.log
# 单实例检查/清理旧 memhold（仅启动前；不得在运行期 kill）
timeout 8 adb -s HJS5T18A24021273 shell 'ps -A 2>/dev/null | grep "[m]emhold" || true'
# 若上面列出旧 memhold，宿主解析其 PID 后显式 `kill <OLD_PID>`（不要用 pkill -f，
# 以免匹配 adb shell 自身命令行）；确认无残留后再启动新实例。
# 启动 memhold（写日志；setsid 脱离 adb shell；继承 adb shell 的 oom_score_adj=-1000）
timeout 8 adb -s HJS5T18A24021273 shell 'setsid /data/local/tmp/memhold 160000 >/data/local/tmp/memhold-r6.log 2>&1 & echo MH_LAUNCHED'
# 有界轮询成功/失败行（不要只 sleep 2）：
for i in $(seq 1 60); do
  out=$(timeout 8 adb -s HJS5T18A24021273 shell 'cat /data/local/tmp/memhold-r6.log 2>/dev/null' 2>/dev/null || true)
  echo "$out" | grep -q 'MEMHOLD FAIL' && { echo "MEMHOLD_FAIL"; echo "$out"; break; }
  if echo "$out" | grep -q 'MEMHOLD pid='; then echo "MEMHOLD_READY"; echo "$out"; break; fi
  sleep 0.5
done
timeout 8 adb -s HJS5T18A24021273 shell 'ps -A 2>/dev/null | grep "[m]emhold"'
# 期望且必须出现：MEMHOLD pid=<N> free=<p> target=160000 held=<h> zone=DMA 且无 FAIL；
# 校验日志 free<=160000，随后实测 free_p∈[130000,210000]，cma<=8192，hh=0，
# held∈[150000,230000]（典型~190-196k，对应 memhold 前稳定~350k）；记录 pid=<N>，
# 不得启动第二个 memhold。
```

### 0.5 最终预检（memhold 运行后；脚本会解析 streamtest/memhold、PID 存活、oom_score_adj、VmRSS）

```bash
python3 scripts/r6-device-precheck.py | tee work/tmp/r6-precheck-final.out
```

必须 RESULT=PASS，且同时满足/记录：
- `boot_id/uptime/date/uname/pid_max/MemFree/MemAvailable/SwapTotal/SwapFree`；
  无 `.gl-boot-once`、proof、gl/order3_probe 残留；`/data/local/tmp/gl` sha 正确。
- slabinfo：dma-kmalloc-4k `F4k=(8*num_slabs-num_objs)/7==0`；skbuff_head_cache/
  dma-kmalloc-4k/dma-kmalloc-512/mm_struct 行存在；几何校验 mm_struct 36/8、
  dma-kmalloc-4k 8/8、skbuff_head_cache/dma-kmalloc-512 objper/pagesper 用于
  prewarm 页数估算（当前典型 25/2 与 32/4）。
- zoneinfo：唯一 populated zone DMA；CPU2 pagesets `batch>8`、count/high 有值；
  `cma<=8192`；`hh==0`；`free_p∈[130000,210000]`；计算 A_FLOOR/C_des/scratch/A0_req；
  预检脚本按 rev5.4 §5.2 公式估算（setup_drop≈42000，prewarm 页数
  `ceil(N/skbuff_objper)*skbuff_pages+ceil(N/dma512_objper)*dma512_pages`，几何
  来自 slabinfo 行）并要求：
  * `keep*1024 <= sndbuf_obs-65536`（sndbuf 来自 streamtest-r6.log 实测，≥16MiB）；
  * `A0_est >= A0_req`；
  * `skbuff_est=discard-330 >= max(target_skb, max(0,F_after_est-2*C_des+2048)+8192)`。
- memhold：日志含成功 `MEMHOLD pid=... free=... target=160000 held=... zone=DMA`；
  `pid` 存活（kill -0）；`/proc/<pid>/oom_score_adj == -1000`；
  `VmRSS >= 4*held - 4096` kB（约4KB/页，仅允许极小 slack；被 swap 超~1MB 即 fail）；
  无重复/旧 memhold 实例；memhold 二进制 sha 已在上一步核对。
- cgroup root memcg（`5:memory:/`）；wmem/rmem_max 可读；RLIMIT_NOFILE>=4096
  （设备 32768）、RLIMIT_MEMLOCK>=64KiB（设备 64MB）；`/proc/swaps` 若 EACCES 记录，
  同时记录 `/proc/meminfo` SwapTotal/SwapFree（设备有 zram swap）；streamtest
  实测 sndbuf≥16MiB；RLIMIT_MEMLOCK/ mlock VmLck 期望 ≥36 kB（10 pages=40960B）。
- 不满足任何一项 → 停，不启动 gl；按上方调整/等待/重启（仅新 fresh-boot 预检），
  不硬跑。

## 1/2. 启动 host 实时捕获与 READY 握手

```bash
python3 scripts/device-capture.py HJS5T18A24021273 \
  /data/local/tmp/gl-full-r6.log \
  work/logs/dev-v8-full-r6.raw \
  work/logs/dev-v8-full-r6.log \
  --timeout 14400 \
  > work/logs/dev-v8-full-r6.capture.out 2>&1 &
echo "CAPTURE_PID=$!"
sleep 1
head -3 work/logs/dev-v8-full-r6.log
timeout 8 adb -s HJS5T18A24021273 shell 'echo "[host] CAPTURE-READY $(date +%s)" >> /data/local/tmp/gl-full-r6.log'
for i in $(seq 1 50); do grep -aq "CAPTURE-READY" work/logs/dev-v8-full-r6.raw && break; sleep 0.1; done
head -1 work/logs/dev-v8-full-r6.raw | grep -q "CAPTURE-READY" && echo READY_OK || echo READY_MISSING
```

`READY_MISSING` ⇒ 不启动 gl；停 capture，排查后重来。

### 2.5 启动 gl 前最后一次只读复核（capture 已 READY；仍不得启动 gl 之后发命令）

```bash
# MH_PID 取自 memhold-r6.log 的 MEMHOLD pid=<N>（宿主解析并填字面值）
timeout 8 adb -s HJS5T18A24021273 shell 'kill -0 <MH_PID> && echo MH_ALIVE || echo MH_DEAD; cat /proc/<MH_PID>/oom_score_adj 2>&1; grep VmRSS /proc/<MH_PID>/status 2>&1; grep -m1 "pages free" /proc/zoneinfo; grep -m1 "nr_free_cma" /proc/zoneinfo; grep -m1 "nr_highatomic" /proc/zoneinfo; cat /proc/uptime'
# 要求 MH_ALIVE、oom_score_adj==-1000、VmRSS>=4*held-4096 kB、free_p∈[130000,210000]、
# cma<=8192、hh=0；否则停 capture，不启动 gl。
```

## 3. 启动 gl（运行期最后一条设备命令）

```bash
date -Is
timeout 8 adb -s HJS5T18A24021273 shell 'cd /data/local/tmp || exit 1; setsid ./gl 0xffffffc000000000 0xffffffc080000000 </dev/null >>/data/local/tmp/gl-full-r6.log 2>&1 & echo LAUNCHED'
echo "LAUNCH_RC=$?"
date -Is
sleep 3; tail -20 work/logs/dev-v8-full-r6.log
```

- 之后到结束前**不发任何 adb shell/ps/cat/stat**；只看 host 日志。
- 新流程日志顺序（R6）：
  `[reclaim] r6-early: hh0=... floor=... batch=... high=...` → `[groom] burn` →
  `[groom] align...` → `[gl] live child: start...` → `[groom] burst ... OK` →
  `[leak] ...` → `r6 compact page S=...` → `r6-guards: A memfd=... refs=70 ballast=16`
  → (K2/reset/seed/prewarm/drain/confirm 静默) → 成功/失败终态时打印
  `[reclaim] r6-prep/r6-prewarm/r6-drain/r6-params/r6-post` →
  `[probe] write rc=...` → `[capture] r6 stream: ...` → `HKIP-PID0-VERIFY` →
  `write2/3` → `B_PROOF_MARKER`。
- 期间任何 `ABORT-CAPTURE-PREP`/`ABORT-DRAIN`/`ABORT-DRAIN-AMBIG`/`ABORT-CAPTURE-SEND`/
  `ABORT-CAPTURE-VERIFY`/`ABORT-NO-DISCARD`/panic 行出现即终止判定并停 capture。

## 4. 运行期间监控（只看主机）

```bash
grep -aE "r6-early|r6-guards|r6-prep|r6-prewarm|r6-drain|r6-params|r6-post|r6 stream|ABORT-|Kernel panic|BUG:|\[probe\]|HKIP-PID0|B_PROOF_MARKER|write2/3|SLIDE-CHAIN" work/logs/dev-v8-full-r6.log | tail -60
```

- 任一终态后立即停 host capture；不轮询设备 `/proc`、不新开 adb shell。

## 5. 结束判定与收尾

### 成功
host 日志同时出现：
- `HKIP-PID0-VERIFY ... PASS`
- `write2/3 rc=0/0`
- `B_PROOF_MARKER stage=1 uid=0 euid=0`
- `r6-post: ... skbuff_delta=(0,0) dma4k_delta=(G+1,8*G+1) f4k_delta=1 tpl_groups=G tpl_msgs=8*G+1 ... guard=ok`
  （R7：dma4k 精确计数为诊断/保守门，不是 S 身份证明；见新残余签署）
- memhold 仍是运行中进程（PID 记录于 `memhold-r6.log`）；成功即停时**不 kill B/父，
  也不强制 kill memhold**（保持原样；记录其 PID 供后续）。
- `[capture] r6 stream: mode=dgram_tpl msgs=... scan_idx=... len=3776 peek=3776 valid=1 slide=... 2MB_aligned=1`
- 以及 `r6-drain: confirmed_empty=1`（Phase 2a 与 final 两行）与 `seeded=8`
- 无 panic/重启/ADB 断连
⇒ **立即停止**：不 kill B/父、不 reboot、不清 boot-once、不重跑同 boot；只停 host
capture；记录证据、更新 EVIDENCE/CURRENT-STATE/handoff；每节点先 commit 后继续。

缺失 marker 但前两项存在只记“gate 未验证”，不判成功。

### Clean failure / ABORT
- 记录日志最后阶段与 `ABORT-*` 原因；停止，不自动重试；不进入 walk 的失败安全。
- 拉起设备日志并比对 raw（同 R5），保留 r2-r5 日志；不要清 boot-once/proof。
- 若失败后设备正常且未进入成功链，可清理残留 gl 进程（`ps`/`kill -9`），不改系统。

### Panic / 设备重启（疑似）
- 立即停止；记录 boot_id/uptime/boot reason/resettype/proof/marker/gl/sha；等 USB
  重新枚举；pull 设备日志（可能全零）；**不自动重试**，先分析（记录主机日志最后行、
  r6-post/confirm 行、是否已进入 walk）。

## 6. 约束

- 不 remount、不 root、不刷机、不改系统分区；设备写仅限 `/data/local/tmp` 与既定
  临时标记清理。
- 保留旧 `/data/local/tmp/gl-full-r{2,3,4,5}.log` 及主机日志。
- 任何新方案/修复必须先经独立审查（两名审查员 ACCEPT）才能实施/上真机。
- 重建：`make -C exploit build/ghostlock-dev-unix-null`；QEMU 用
  `scripts/run-v14-qemu.sh`（顺序，勿并发）。更新 sha 后先审查再上真机。

## 7. 执行结果记录（2026-12-18）

- 本次真机 R7 预检 PASS（`work/tmp/r7-precheck-final.out`，gl `488646c9…`）。
- host 日志 `work/logs/dev-v8-full-r7.log`：`r6-post ... dma4k_delta=(2,9)
  f4k_delta=1 tpl_groups=1 tpl_msgs=9 pcp0=336->pcp1=336 hh=0->0 A=23444
  free=23450->23450 guard=ok`。
- 随后进入首轮 walk：`carrier landed on tid 15750; triggering walk`，host capture
  在 `+213.926s` EOF，无 sched_setattr、无 `r6 stream: mode=dgram_tpl`、无 probe
  write rc、无 HKIP-PID0-VERIFY/marker。
- 设备重启：新 boot_id `e0704b29-34ae-469c-9a36-086036a6902d`，uptime35.98s，
  `sys.boot.reason=kernel_panic,fatal_exception`，
  `sys.resettype=abnormal:AP_S_PANIC`，history 首项
  `kernel_panic,fatal_exception,1797594202`；无残留 marker/proof/进程；设备日志
  6420B pull 到 `work/tmp/devpull/full-v8-r7.devicefile`。
- 结论：R7 仍首轮 walk panic；**停止，不自动重试**。先根因分析，再经两名独立审查
  ACCEPT 后才可设计下一次真机执行。
