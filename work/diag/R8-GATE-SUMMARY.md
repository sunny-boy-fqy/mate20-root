# R8 门禁与真机成功汇总（2026-12-19）

## 1. 结果

**2026-12-19 13:14，HMA-AL00 真机 R8 首次全链成功：uid 2000 → uid 0。**
七次 PI walk 全部 `waiter-armed guard=ok` / `sched_setattr=0 waiter_guard=…guard=ok`
/ `walk completed`，随后 `HKIP-PID0-VERIFY PASS`、`write2/3 rc=0/0`、
`B_PROOF_MARKER stage=1 uid=0 euid=0`、子进程 `Uid: 0 0`、
`CapEff=0000007fffffffff`、`CLEANUP(bootid-restore) rc=0`；无 panic/ABORT/guard=fail。
详见 `notes/EVIDENCE.md` §九·三十五。

## 2. 代码/静态门

| 项 | 结果 | 证据 |
|---|---|---|
| R8 实现代码审查（独立审查员 #1） | **ACCEPT**，无 blocking | per-slot/CPU/信号/nice-policy/cmp_done/guard/pair-reuse/设备隔离逐项核对 |
| R8 就绪性审查（独立审查员 #2） | REJECT（流程/证据项）→ 本文件与 RUNBOOK/precheck/日志已补齐；代码本身被判定 sound | — |
| `scripts/verify-offsets.py` | 121/121 PASS | — |
| `scripts/check-device-waiter-geometry.py` | **RESULT: PASS**（Image-hma 两处 `bl core_ctl_spread_affinity.cfi` @0x81e3600/0x81e3640；futex/do_futex/mcast 帧深；do_notify_resume+__schedule 覆盖；设备 Makefile 无 delay/test hooks；device binary 无 test-hook 字符串） | `work/logs/r8-static-checker.out`（2026-12-19 由当前 checker 重新生成） |

## 3. QEMU 回归（rev5 源码）

| 门 | 结果 | 日志 |
|---|---|---|
| non-AQ basic | **SUCCESS / check-v14 PASS** | `work/logs/v14-r8-final-basic.log` |
| HM4 basic | **SUCCESS / check-v14 PASS** | `work/logs/v14-r8-final-hm4.log` |
| stress+noise | 22:06 **SUCCESS**（pre-rev5 二进制）；rev5 重跑 `v14-r8-final-stress-noise.log` 在 Ksnitch 阶段被超时终止，未完成 | — |
| pre-CARRIER abort | pre-rev5 `v14-r8-abort.log` 按预期 `timeout-ok rc=-2/ECANCELED`；rev5 重跑 `v14-r8-abort-v5.log` 未到达测试（Ksnitch 停滞） | — |
| RT preempt 强制负向 | pre-rev5 `v14-r8-rtpreempt2.log` 按预期 `waiter-guard FAIL … guard=fail`、不 walk；`v14-r8-rtpreempt.log` 有 soft lockup，不用 | — |
| policy 3→0 分支 | 设备 `waiterprecheck` 实测 `sleep_policy=0->3->0`、`running_policy=0->3->0` | `waiterprecheck-r8.log` |

说明：rev5 相对 pre-rev5 的差异集中在 core_ctl exact-singleton CPU 选择；QEMU 无
core_ctl 扩张，rev5 basic/HM4 已实际走该选择路径（waiter=7/park=6）并全链成功。
真机 run 是最强证据。

## 4. 设备预检（`work/tmp/r8-precheck-final.out`）

- fresh boot：boot_id `4f05f298-d1c9-4926-9a4e-255776d8dd10`，`normal:COLDBOOT`。
- `am kill-all` → `r6fill 370000`（pid 7020，free 369946，held 109640，oom=-1000）
  → `memhold 160000`（pid 7041，free 159970，held 208865，VmRSS 835776kB）。
- zone：`free=159410 cma=26 hh=0`；A0_est 99262 ≥ A0_req 59255；F4k=0。
- waiterprecheck：`ok=1 rlimit_nice=40/40 cpus=8 affinity_sel main_cpu=2
  waiter_cpu=5 park_cpu=4 masks=main:exact,waiter:exact,park:exact`。
- gl sha `b88910f0…`、waiterprecheck `383b4c46…`、memhold `e2a28d82…`、
  r6fill `864af886…`、streamtest 16MiB/36544/dgram 3776、opathtest same=1。
- **RESULT: PASS**；无 `.gl-boot-once`/proof/残留进程。

## 5. 真机 run 证据

- 二进制 `b88910f0…`（R8 设备目标，无 delay、无 test hooks）。
- host：`work/logs/dev-v8-full-r8.raw`
  sha256 `6727da4f0710d1c0b803828d65972dbffb0cc96d6dc75243860b7ad056a5b8b6`；
  `work/logs/dev-v8-full-r8.log` sha256 `ddd81f5cde8ec4e29eaf45b4e62b3d338fa2be8133621d5d790d57657963a3ee`。
- 设备：`work/logs/dev-v8-full-r8.devicefile`（12892B）
  sha256 `c5d4f2b6380d8b44baeff564ca94748ad7bbbe71536e3cd4a93fe80a4cffd205`。
- 关键行：`MM_LEAKED=0xffffffef74fb2a00`、`S=0xffffffef74fb0000`、
  `r6-post … guard=ok`、`WRITE-LANDED`、`slide=0x147fa00000 2MB_aligned=1`、
  `HKIP-PID0-VERIFY … PASS`、`write2/3 rc=0/0`、`B_PROOF_MARKER stage=1 uid=0 euid=0`。
- 设备未 panic：运行后 `sys.boot.reason=reboot,adb`、boot_id 未变；未清理
  B/父/memhold/r6fill、未 reboot、未清 boot-once、未重跑同 boot。

## 6. 残余（不因单次成功而消除）

R8-R1..R8-R8 仍按 `work/diag/DEVICE-FIX-PLAN-R8.md` §3/§8.4 记录：FIQ/EL1 IRQ/
`prev==next` 等无计数覆盖、capture 物理归属、memhold/zram 漂移、core_ctl
依赖 readback（不可得即 fail-closed）。本次为一次成功，未做重复统计。
