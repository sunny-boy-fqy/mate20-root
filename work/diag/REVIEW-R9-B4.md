VERDICT: REJECT

# Review B (round 4) — R9 implementation (same-boot supervisor + two-phase flags)

Reviewed as independent adversarial Reviewer B. Scope: `work/tmp/r9/review.diff` and the
current worktree (which drifted slightly after the snapshot: `GL_R9_SUPERVISOR_R9Q` was
removed from `R9_QEMU_FLAGS`, `scripts/r6-device-precheck.py` was pinned to the R9 sha,
`handoff/RUNBOOK-R9.md` was added, and the pause note in the plan was updated; I reviewed
the current files and re-ran every gate against them).

## Blockers

### B1 — Supervisor's nice +19 is inherited by the whole attempt (R8 verified scheduling path changed)

`exploit/tools/ghostlock.c:4477` calls `setpriority(PRIO_PROCESS, 0, 19)` on the supervisor
**before** the `fork()` at `ghostlock.c:4486`. The forked attempt branch
(`ghostlock.c:4487-4498`) never restores the nice value, and nothing later in the main body
does either (the only other `setpriority` calls are on the glstage waiter tid). Linux
inherits nice across fork (`sched_fork`, `build/Code_Opensource/kernel/kernel/sched/core.c:3141`:
`p->prio = current->normal_prio`; `p->static_prio` keeps the parent's nice), and all
pthread/child processes the attempt creates inherit nice 19 as well: the R6 groom main
thread, its `fork_sleeper` children, the `cpu_occupier` threads, and the 1024 KernelSnitch
pile threads.

Concrete failure scenario: in the R8 device success run the exploit process ran at nice 0
(uid 2000, RLIMIT_NICE=40). Under R9 every attempt runs the whole groom, the KernelSnitch
pile timing channel, the 2 s waiter-ready / 400 ms futex / 3 s carrier busy-waits, and
every forked groom child at nice 19 while Android background tasks are at nice 0. Those
tasks can now preempt the groom/main and the pile threads far more readily, which changes
the R8-validated timing geometry and can turn what would have been a successful groom/walk
into an `ABORT-WAITER-SETUP` / `ABORT-BASELINE` / capture miss. Because `gl_glstage_entered`
is already set at that point these failures park (non-retryable) rather than retrying, so
this silently converts success into a stuck run. QEMU does not expose it (idle guest, no
competing nice-0 tasks; retry/abort logs still show `made=1024 ... guard=ok`).

This also contradicts the plan's own invariants: §1 ("R9 不改 R8 的已验证路径（成功 run
行为不变）") and §2.5 ("attempt 从 supervisor 的干净 main 初始态 fork ... 等价于新进程第一次
运行"). The pseudocode in §2.3 only says the *supervisor* is nice 19; the inherited value
in the attempt is unimplemented/undocumented. Fix: capture the original nice before the
supervisor raises it and restore it in the attempt child after fork (e.g.
`setpriority(PRIO_PROCESS, 0, saved)` — allowed on device with RLIMIT_NICE=40), or raise
the supervisor's nice only in the parent after each fork, and re-run the QEMU targets.

### B2 — QEMU gate never exercises the actual R9 cleanup (killpg + ESRCH with live attempt descendants); abort hook is not placed as plan §2.8 requires

Plan §2.8 requires `GL_R9_TEST_ABORT` to fire "在 R6 早期（如 `r6_early_init` 之后/place）
调用 `r6_abortf(5, ...)`". The implementation puts all R9 test hooks at
`ghostlock.c:4640-4664`, immediately after the supervisor dispatch and **before** the R8
body / `r6_early_init` / any `fork_sleeper` or KernelSnitch child. Consequently, in both
the retry log (`work/logs/v14-r9-retry.log:989-993`) and the abort log
(`work/logs/v14-r9-abort.log:989-993`), attempt 1 exits 42 at the dispatch point with
**zero child processes and zero threads**. The central new safety mechanism —
`kill(-pid, SIGKILL)` at `ghostlock.c:4551`, the ESRCH polling loop at `4552-4560`, and the
`killpg-timeout` diagnostic (which is explicitly "diagnostic only; continue" in the plan)
— therefore runs only against an already-empty process group and returns ESRCH immediately.

Concrete risk left unverified: every real pre-walk 42 that matters happens *after* the R6
groom has forked hundreds of `fork_sleeper` children, the KernelSnitch/leaker child (which
itself has 1024 pile threads), and `b_proc`/leaker processes. If any of those is not in
`attempt_pid`'s pgid, or if the ESRCH loop exits early / times out while a descendant
survives, attempt 2 starts while old children still hold mm_struct references, sockets and
RAM — exactly the layout/perturbation condition R9 must avoid — and no QEMU log can show
it. Additionally the `GL_R9_TEST_SETPGIDFAIL` hook (`ghostlock.c:4659-4662`) merely
prints and `exit(43)` after `setpgid(0,0)` already succeeded; it never exercises the
child `_exit(43)` path, the parent `getpgid(pid) != pid` / `setpgid-unverified` branch
(`4506-4513`), or the "must never killpg on unverified pgid" invariant; the checker only
asserts `exit=43 -> stop`.

Required before device run: move the abort hook after `r6_early_init` (or after the first
groom children exist, e.g. after `occ_start`/a `start_sleeper`) so attempt 1 aborts with
live children and occ threads, assert in the log that `[r9] killpg-timeout` is absent, that
attempt 2 succeeds, and that no stale gl/ksnitch children remain; and add a real
setpgid-failure injection (child skips `setpgid(0,0)` or parent's `setpgid` is made to
fail) so the `setpgid-unverified` path is exercised.

## Verification performed

- Static: `python3 scripts/check-device-waiter-geometry.py` -> RESULT: PASS (all R9 checks,
  device markers, no R9-TEST hooks); `python3 scripts/verify-offsets.py` -> 121/121.
- Device binary `exploit/build/ghostlock-dev-unix-null` sha256 =
  `58de9285f8ed964e34bf29906a168bd73a089f5fc8c9003ddf0936d674c1149b` (matches task/precheck).
  Rebuilt with the exact Makefile target (`make OUT=/tmp/... ghostlock-dev-unix-null`) and
  reproduced the same sha256.
- Non-R9 `.text` equivalence: rebuilt `ghostlock-scap-null` from tag
  `r8-first-device-success` (HEAD) and from current tree with the Makefile flags; both
  `.text` sha256 `84ee723234804a79e249dac7d87472d8778c8a4859be1ead9b85d74f98cf89e8` (identical).
- R9 QEMU binaries (`scap-null-r9`, `-r9abort`, `-r9nonretry`, `-r9pgfail`) rebuilt from
  current source: `.text` identical to the checked-in binaries.
- `check-v14-log.py`: `v14-r9-retry --expect-r9-retry` PASS, `v14-r9-abort --expect-r9-abort`
  PASS, `v14-r9-nonretry --expect-r9-nonretry` PASS, `v14-r9-pgfail --expect-r9-pgfail`
  PASS, `v14-r9-baseline` PASS, `v14-r9-r8-nosuper` PASS (no `[r9]` lines in the last two).
  Logs contain B_PROOF_MARKER/HKIP/waiter guards where required; 0 panic/BUG.
- Code audit of the 42 boundary:
  - `g_glstage_entered` (`glstage.c:676`) is after the pair-reuse guard and before
    `gl_select_main_cpu`, slot setup and every `pthread_create` (`741`, `815`, plus QEMU-only
    `796`); `g_cmp_started` (`glstage.c:963`) is immediately before `FUTEX_CMP_REQUEUE_PI`
    (`966`), after the pre-CMP abort gate. All 42 sites (`r6_abortf` at <=7880,
    `r9_retry_exit(5)` at 5330/5544/6827/6867, `r9_retry_exit(3)` at 8744, early returns at
    4792/4856/4866/4898) and all 33 `goto fail_*` origins (max 6001) are before the first
    device-`gl_write` probe at 8799; the 3 fail-label tail returns (9730/9769/9783) are
    reachable only via those pre-probe gotos. `return burst_sends == SPRAY_SOCKS ? 0 : 1;`
    (9662) is intentionally unconverted. `r6_abortf` codes are only 5/6 (169×5, 10×6).
    `r9_retry_code` parks if either flag is set; `gl_carrier_only`/`--s2`/gdb/offline/helper
    are excluded from the supervisor. No pre-walk 42 path can have hardened B (harden_req
    at 9085), written boot-once (9027) or issued a CMP/walk.
  - Pre-walk failure side effects before the `exit(3)` site (mknod `/dev/ashmem`, staging
    `/tmp/h`) are idempotent; no sockets are bound to fixed ports pre-walk; shm is anonymous
    MAP_SHARED between attempt children and dies with the process group; the pre-probe
    leaker/KernelSnitch children do not `setsid` (only `ksnitch.c` harden at ghostlock.c:3812
    after the probe does).
  - Dispatch/sentinel: helper, `--s2`, `--carrier-only`, gdb/offline, `argc<3` and
    `--no-supervisor`/`GL_SUP=0` are evaluated before `r9_supervisor_main`; parent never
    returns `R9_ATTEMPT_CONTINUE` (-12345); attempt inherits the already-blocked signal mask.
  - `r9_retry_code` returns original code when `g_r9_enabled==0`; non-R9 macros expand to the
    R8 originals.

## Non-blocking notes

1. **Pre-walk 42 paths can have live pthreads (plan §1.1 wording is false).** `occ_start()`
   (`ghostlock.c:6195-6201`) creates 8 `cpu_occupier` pthreads before the R6 block; the R6
   abort sites at 6647-6859 (including the `post-A-churn` monitor exit at 6827) return 42
   before those threads are joined at 6862-6864. They are plain sched_yield/usleep threads
   with no PI futex state, so `exit_group` from `r9_retry_exit` is safe (R8 also exited with
   `exit(5)` at 6827), and the runtime flags correctly guard only glstage/CMP. But the plan
   §1.1 claim "42 时 attempt 是单线程主线程" (and the checker's claim that the invariant is
   "no threads") is inaccurate; the accurate invariant is "no glstage W/O threads and no
   CMP_REQUEUE_PI". Please correct the plan text/checker comment.
2. **PDEATHSIG can be cleared by the uid drop at ghostlock.c:8713-8714.** The attempt sets
   `PR_SET_PDEATHSIG=SIGKILL` at 4490, but `commit_creds` clears `pdeath_signal`
   (`build/Code_Opensource/kernel/kernel/cred.c:636`) whenever euid/egid/fsuid/fsgid or the
   capability set changes. On device launched from `adb shell` the process is already
   uid/gid 2000, so the creds are unchanged and the signal survives (device log confirms
   uid=2000); in QEMU root->2000 it is lost (not visible in tests). If the device launch
   context ever differs (gid/uid not 2000), supervisor death would orphan the attempt after
   line 8713. Re-arm PDEATHSIG after `setresuid`/`setresgid` (and re-check `getppid()==sup`)
   for robustness.
3. **Non-42 stop path does `kill(-pid, SIGKILL)` (ghostlock.c:4544-4547) and returns without
   ESRCH poll; the comment says "direct-pid kill only after getpgid was verified" while the
   code is a group kill.** pgid was verified at 4506, so this cannot hit the supervisor's
   own group; a post-reap PID/pgid reuse race is theoretical, and the supervisor exits
   immediately leaving descendants to die asynchronously. Consider using `kill(pid, ...)` or
   polling ESRCH here too, and fix the misleading comment.
4. **ESRCH poll relies on init reaping killed orphans.** Zombies remain pgrp members, so
   `kill(-pid, 0)` can keep returning 0 until PID 1 reaps them; on timeout (`!gone`) the
   supervisor prints `killpg-timeout` and proceeds to the next attempt while an old
   descendant could theoretically still exist (D-state / slow init). Plan §2.4 accepts
   diagnostic-only continue; note it as a residual, and the new abort test above should at
   least show no timeout on the normal path.
5. **Static-checker assertions are weaker than plan §2.8/§2.2.** `r9_two_phase_flags_in_glstage`
   (`scripts/check-device-waiter-geometry.py:310-313`) only checks that the two store
   substrings appear and are ordered relative to each other; it does not assert the
   `g_glstage_entered` store precedes the first `pthread_create` or that `g_cmp_started`
   precedes the CMP call (I verified these by reading `glstage.c`). There is no pause-site
   classification assertion despite plan §2.1 ("checker 断言 24 处均有分类"); the current tree
   actually has 25 `pause()` sites (R8's plus the new `r9_retry_code` park at 4418), and the
   plan table row "(R8 树 3657 等行号为 R8 树)" is still a placeholder. Also `run-v14-qemu.sh`
   has no R9-specific targets/commands; the four R9 logs were evidently produced manually.
6. **Compile-guard nesting / checker string list.** In `ghostlock.c:39-47` the
   `GL_R9_TEST_* forbidden in device builds` `#error` is inside `#ifdef GL_R9_SUPERVISOR`;
   a device build with `GL_R9_TEST_*` but without `GL_R9_SUPERVISOR` would not trip the
   #error (though the hooks themselves are also inside `GL_R9_SUPERVISOR` so nothing would
   compile in). The binary scan bans `R9-TEST-RETRY/ABORT/NONRETRY/SETPGIDFAIL` and
   `GL_R9_TEST_RETRY/ABORT`, but not the macro names `GL_R9_TEST_NONRETRY` /
   `GL_R9_TEST_SETPGIDFAIL`. Minor hardening.
7. **`GL_R9_BOARD_GATE` is tested with `getenv()` presence** (`ghostlock.c:4566`), so
   `GL_R9_BOARD_GATE=0` also enables the gate even though the plan says `=1`. Optional
   env-only path, fail-closed on unreadable zoneinfo; no device default impact.
8. **Baseline log timestamp.** `work/logs/v14-r9-baseline.log` was created at 15:51, before
   the R9 source/test-binary timestamps (16:46-17:21); `v14-r9-r8-nosuper.log` (17:21) and
   my independent R8-vs-current `.text` comparison cover the non-R9 invariance. Regenerate
   baseline with the pinned scap-null binary if the log is cited as an R9 gate artifact.
9. **`work/diag/stackcalc/_d.bin`** is an unrelated binary fixture change in the review
   diff (192 -> 144 bytes); confirm it is intentional before committing the R9 change set.
10. **QEMU retry/abort heartbeat/output confirms no `killpg-timeout`** in the exercised
    paths; `v14-r9-pgfail` log shows `pgid_ok=1` (so, as noted in B2, the "unverified" branch
    was not the path taken).

## Summary

The two-phase glstage/CMP flags, 42-path classification, dispatch sentinel, non-R9 `.text`
equivalence, device binary sha/static checks and the six QEMU log checks otherwise match
the rev4 plan. However B1 (attempt inherits supervisor nice +19, changing the R8-verified
scheduling priority of the whole exploit and KernelSnitch timing channel) is a concrete
behavioral regression that can convert a valid run into a parked (non-retryable) failure,
and B2 leaves the core killpg/ESRCH cleanup and setpgid-verification paths untested by the
QEMU evidence, with the abort hook not at the plan's R6-early location. Fix both and
re-run the gates before a device run.
