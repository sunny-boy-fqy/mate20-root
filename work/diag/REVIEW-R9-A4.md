VERDICT: ACCEPT

# Review A (round 4) — R9 implementation (supervisor + two-phase flags)

Scope: uncommitted diff `work/tmp/r9/review.diff` vs plan `work/diag/DEVICE-FIX-PLAN-R9.md` rev4.
Reviewed as an independent, adversarial reviewer (project rule: two ACCEPTs before any device run).

## Blockers

None.

## Verification performed

- Plan vs code: dispatch sentinel (`exploit/tools/ghostlock.c:4622-4666`) is after the
  `sigprocmask`, glargs, `h` helper, `--s2`, `--carrier-only`, gdb/offline and `argc<3` checks
  (4581-4620). Parent returns anything but `R9_ATTEMPT_CONTINUE`; only the forked attempt child
  returns the sentinel (-12345, not representable as an exit code) and falls into the unchanged
  R8 body. `execl("/proc/self/exe", ... "--s2")` (ghostlock.c:406) re-enters with `g_s2_mode=1`
  before dispatch, so the s2 grandchild never spawns a supervisor.
- Two-phase flags: `g_glstage_entered` store is after the R8 pair-reuse guard and before
  `gl_select_main_cpu`/slot/thread work and before the first `pthread_create` (glstage.c:675, first
  create at 741); `g_cmp_started` store is after the pre-CMP abort gate and immediately before the
  `FUTEX_CMP_REQUEUE_PI` syscall (glstage.c:962-967). Both under `#ifdef GL_R9_SUPERVISOR`; header
  declarations likewise. `r9_retry_code` (ghostlock.c:4407) parks (`[r9] WALK-STARTED-ABORT`) if
  either flag is set, then maps only {1,3,5,6} to 42.
- Exit-site classification: `r6_abortf` -> `r9_retry_exit(code)` (1419; only 5/6 call it),
  `exit(5)` x4 -> `r9_retry_exit(5)` (5330/5544/6827/6867), `exit(3)` -> `r9_retry_exit(3)` (8744),
  early `return 1` x4 -> `r9_retry_code(1)` (4792/4856/4866/4898), three fail-label tail returns
  (9730/9769/9783) -> `r9_retry_code(1)`. All 33 `goto fail_*` are pre-probe (max 6001 vs probe
  8799); tail label returns have no fall-through (`fail_grooming:` has no trailing return and only
  flows into `fail_before_leak:`). `return burst_sends == SPRAY_SOCKS ? 0 : 1;` untouched. None of
  the 24/25 `pause()` sites converted.
- Compile guard: `#error "GL_R9_TEST_* hooks are forbidden in device builds"` (ghostlock.c:39-47).
  Device target has `-DGL_R9_SUPERVISOR`; statically, the four `ghostlock-scap-null-r9*` QEMU
  targets are the only rules that define a `GL_R9_TEST_*` macro (the device Makefile line does not).
- Process-group mechanics: child `setpgid(0,0)` -> `PR_SET_PDEATHSIG(SIGKILL)` -> `getppid()!=sup`
  check; parent `setpgid(pid,pid)` then `getpgid(pid)==pid` authoritative; on failure only
  `kill(pid,SIGKILL)`+blocking `waitpid` -> return 43, never killpg. On 42: leader already reaped by
  `waitpid(WNOHANG)`, `kill(-pid,SIGKILL)`, poll `kill(-pid,0)` to ESRCH with 10 s cap
  (diagnostic-only), then backoff; no second blocking waitpid. `setpriority(0,19)`, 1 s poll, 60 s
  heartbeat, `r9_env_clamp` for 3/1000 (1..10 / 0..60000), markers == plan §2.7.
- Non-R9 build unchanged: rebuilt `ghostlock-scap-null` from `r8-first-device-success`
  (tag == HEAD) and from the current tree; `.text` sha256 identical
  (`84ee723234804a79e249dac7d87472d8778c8a4859be1ead9b85d74f98cf89e8`). Plan §2.8 .text gate met.
- Evidence: `check-device-waiter-geometry.py` RESULT: PASS (incl. `r9_goto_fail_pre_probe`,
  `r9_retry_sites_pre_probe`, `r9_label_tail_returns`, `r9_normal_return_not_converted`,
  device binary markers/no-R9-TEST). `verify-offsets.py` 121/121. Device binary sha256 =
  `58de9285…c1149b` (matches task). `check-v14-log.py` PASS for retry (`--expect-r9-retry`),
  abort (`--expect-r9-abort`, exactly one R9-TEST-ABORT + one retry), nonretry
  (`--expect-r9-nonretry`, exit=1 -> stop, no attempt 2), pgfail (`--expect-r9-pgfail`,
  exit=43 -> stop), baseline and r8-nosuper (default; no `[r9]` lines).

## Safety reasoning on the specific questions

- Race parent `setpgid` vs child exec/exit: whichever side wins, `getpgid(pid)==pid` is checked in
  the parent after reaping may not yet have happened; a child that exits quickly becomes a zombie
  whose pgid is still readable, so the check sees the real pgid. If the child died before
  `setpgid(0,0)` ran, parent `setpgid(pid,pid)` succeeds (pgid still the supervisor's pgid, child
  is child of supervisor) and no killpg occurs; if it fails, getpgid detects it -> direct kill.
- ESRCH semantics: leader is reaped before `kill(-pid,...)`; a live empty group returns 0 (not
  ESRCH), so the poll only ends when every group member is gone. Timeout is diagnostic-only; a
  presumably-empty group being reused by a new attempt has no observable consequence (no group
  member remains).
- fd/state leakage across attempts: fork occurs before any attempt work; the supervisor holds no
  attempt fds; globals remain at static initial values. killpg SIGKILLs any pre-walk descendants
  (no setsid/setpgid before harden at >8826); nothing is un-reaped except via init.
  /dev/ashmem (mknod) and xattr files are idempotent (`O_CREAT`, existing `O_EXCL` collisions
  ignored); no pre-walk bind/listen ports; pipes/fds die with the group.
- Could any path that touched glstage/threads/CMP return 42? No. Pre-walk 42 paths are all before
  the probe `gl_write` (8799) and before the main-thread `cpu_occupier` threads (6195, which are
  joined at 8398 before probe). The only pre-42 site that could invoke `gl_write` is
  `--carrier-only` (4824), excluded from the supervisor by mode check; for all other 42 paths
  neither flag can be set, so the theoretical S2 grandchild path cannot be reached with 42.
  Conversely, once `g_glstage_entered` is set any retryable code parks instead of exiting 42.

## Non-blocking notes (please address or explicitly accept before the device run)

1. **Missing RUNBOOK-R9.** Plan §2.7/§2.8 require `handoff/RUNBOOK-R9.md` (contract, R8 constraints,
   operator cleanup `kill -9 -<attempt_pid>`, signed policy change to "pre-walk 42 auto-retry").
   Only RUNBOOK-R2..R8 exist. Also `handoff/README.md` still states precheck is "locked to R8".
   This is a required artifact, not a code defect.
2. **Supervisor is a new `[r9]` stdout writer.** On the device the supervisor lives for the whole
   run and prints a heartbeat every 60 s. `setvbuf(stdout,NULL,_IONBF,0)` also applies to it, and
   its ~60-char heartbeat and 1 s `waitpid` wakeups are additional CFS-task activity during the
   walk window (plan R9-R9; nice 19 + 1 s/60 s keeps it low). Worth verifying on the first device
   run that `sched_setattr`/guard lines still show `guard=ok`.
3. Plan §2.1 says "24 pause() sites"; current tree has 25. The extra is the
   `#ifdef GL_CHAIN_CRED` proof-child park (~3669, post-walk proof child: parent children and it
   never re-execs). This is uncounted in the checker, which only checks the R9 invariants, so
   it is benign, but the count should be corrected so the evidence stays honest.
4. `-DGL_R9_SUPERVISOR_R9Q` in `R9_QEMU_FLAGS` (Makefile:174) is defined but referenced nowhere. Remove
   it or wire it up; it makes the QEMU build flags look intentional when they are not.
5. `run-v14-qemu.sh` has no R9-specific targets/commands and its early-stop regex relies on the
   `R9-TEST-ABORT` tag avoiding `ABORT-CAPTURE-PREP` (it does). The four QEMU runs were evidently
   driven manually. Recommended: add a one-line `run-v14-qemu.sh` invocation note to the runbook.
6. `r9_board_gate_would_give_up()` runs in the supervisor at nice +19 and reads
   `/proc/zoneinfo`; when `GL_R9_BOARD_GATE` is unset (default) this code is inert. Fine for
   default runs; note that on the device the supervisor can read `/proc` as uid 2000. Fail-closed
   on unreadable is correct.
7. `gl_glstage_entered()`/`gl_cmp_started()` are non-static (rtld exported); harmless for a static
   binary. Consider `static inline`/`hidden` for the device build to keep the export surface small.
8. The core size / coredump-on-SIGKILL concern is not relevant: attempt paths never raise a signal
   that dumps core before exit 42 (explicit exits/returns only), and SIGKILL is not dumpable.
9. `work/diag/stackcalc/_d.bin` change in the diff is unrelated to R9 (binary fixture); please confirm it
   is intended to be part of the same commit and not a stray edit.

## Conclusion

The implementation faithfully implements rev4, the R8 path is byte-identical in non-R9 builds, all
static checks and QEMU evidence pass, and the runtime flags close the "42 only pre-glstage" claim.
Items 1 (RUNBOOK-R9) is required deliverable before the device run; the rest are notes.
**VERDICT: ACCEPT**
