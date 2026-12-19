VERDICT: ACCEPT

# Review B (round 5) — R9 implementation (same-boot supervisor + two-phase flags), plan rev5

Reviewed as independent adversarial Reviewer B, against plan `work/diag/DEVICE-FIX-PLAN-R9.md`
rev5 and the exact current worktree (`git diff` == `work/tmp/r9/review.diff`, byte-identical,
1152 lines; files: `exploit/Makefile`, `exploit/include/glstage.h`, `exploit/src/glstage.c`,
`exploit/tools/ghostlock.c`, `scripts/check-device-waiter-geometry.py`,
`scripts/check-v14-log.py`, `scripts/run-v14-qemu.sh`, `scripts/r6-device-precheck.py`,
`handoff/RUNBOOK-R9.md`, `handoff/RUNBOOK-R8.md`, `handoff/README.md`,
`work/diag/DEVICE-FIX-PLAN-R9.md`). Review B round 4 (`work/diag/REVIEW-R9-B4.md`) was
REJECT; this round verifies the rev5 fixes.

## Blockers

None. Both round-4 blockers (B1 nice inheritance, B2 untested killpg/setpgid branches) are
closed in code and in evidence.

## Blockers from round 4 — verification

- **B1 (nice +19 inherited by attempt) — closed.** `exploit/tools/ghostlock.c:4476-4485`
  captures `saved_nice = getpriority(PRIO_PROCESS, 0)` (clamped -20..19, errno-checked) before
  `setpriority(PRIO_PROCESS, 0, 19)` at 4496; the attempt branch restores it at
  `4523 setpriority(PRIO_PROCESS, 0, saved_nice)` after `setpgid`/`PR_SET_PDEATHSIG`/`getppid`
  checks and before printing `[r9] attempt %d/%d child nice=%d`, then returns
  `R9_ATTEMPT_CONTINUE` into the unchanged R8 body. No other code changes the main thread's
  nice before the R8 body (the only other `setpriority` calls in the tree are on the glstage
  waiter tid, `glstage.c:565/880`). Permission: `can_nice` (`kernel/sched/core.c:4898`,
  `nice_to_rlimit(nice) <= RLIMIT_NICE`) — device/ QEMU `RLIMIT_NICE=40` (R8 device log
  `RLIMIT_NICE cur=40 max=40`; QEMU log same), restoring 19 -> 0 needs `nice_to_rlimit(0)=20 <= 40`;
  and the supervisor's own raise to 19 is always permitted. Logs confirm `saved_nice=0`,
  `child nice=0`, and attempt 2 hits all 7 `waiter-armed ... guard=ok` /
  `sched_setattr ... guard=ok` lines at `nice=-20` (`v14-r9-retry.log:1142-1250`).
- **B2a (`GL_R9_TEST_ABORT` at dispatch, no children) — closed.** Hook is now at
  `ghostlock.c:4985-4998`, after `r6_early_init` (4952) and the burn-groom loop that forks
  `GL_BURN`=720 `fork_sleeper` children (4968-4983), calling the real
  `r6_abortf(5, "R9-TEST-ABORT", ...)` -> `r9_retry_exit` -> 42. Evidence in
  `work/logs/v14-r9-abort.log`: `[groom] burn: 720 mm(s)` -> `[r9] R9-TEST-ABORT attempt=1
  (burn children live)` -> `[reclaim] R9-TEST-ABORT: forced pre-walk abort` -> `[r9] attempt
  1/3 exit=42 -> retry` -> `[r9] killpg-clean pid=209 reaped=720 gone=1` (no
  `killpg-timeout`), attempt 2 pid=930 `child nice=0`, full success (7 walks guard=ok,
  HKIP-PID0-VERIFY PASS, write2/3 rc=0/0, B_PROOF_MARKER stage=1 uid=0 euid=0), 0 panic/BUG.
- **B2b (`GL_R9_TEST_SETPGIDFAIL` was only an `exit(43)` print) — closed.** Real injection:
  attempt 1 child skips `setpgid(0,0)` (4509-4516), parent skips `setpgid(pid,pid)`
  (4540-4545) -> `getpgid(pid) != pid` -> `[r9] setpgid-unverified pid=208 errno=0` ->
  `kill(pid, SIGKILL)` + blocking `waitpid` -> `[r9] attempt 1/3 exit=43 -> stop`, return 43
  (4551-4556), never killpg. `v14-r9-pgfail.log:989-991` shows exactly this, no attempt 2,
  no `killpg-timeout`, harness exit status 11008 (= 43<<8). Static check required.
- **B4 non-blocking items** all addressed: subreaper + `waitpid(-1, WNOHANG)` reap inside the
  ESRCH poll and a final reap pass (4486-4492, 4600-4623); stop-path comment now matches the
  code (4588-4594); PDEATHSIG re-arm + `getppid() != g_r9_sup_pid -> _exit(43)` after the uid
  drop and before the probe (8792-8807); plan worded to "no glstage W/O threads / no CMP /
  no walk" (§1.1/§2.1); compile guard moved to top level and unconditional for all four
  `GL_R9_TEST_*` macros (39-43), confirmed by direct compile attempt (`#error` fires);
  `GL_R9_BOARD_GATE` exact `"1"` (4635-4636); `stackcalc/_d.bin` restored (192 B, clean);
  baseline/nosuper logs regenerated 19:03/19:08 after the 18:51 binaries.

## Verification performed (all on the FINAL binaries/sources)

- `sha256sum exploit/build/ghostlock-dev-unix-null` = `c77b8ce23e4457faedf7a57cef5e438bc7e06893e7dd3d10eebbbd5e93c246e7`
  (matches task and `scripts/r6-device-precheck.py` `EXPECTED_GL_SHA`). Rebuilt in place with
  the Makefile rule (`make -C exploit -B OUT=build build/ghostlock-dev-unix-null`): identical
  sha256. Device binary contains the `[r9]` markers and `r9_retry_code/r9_retry_exit/
  gl_glstage_entered/gl_cmp_started` symbols; contains zero `R9-TEST`/`GL_R9_TEST` strings.
- `python3 scripts/check-device-waiter-geometry.py` -> `RESULT: PASS` (all R9 checks:
  `r9_two_phase_flags_in_glstage: entered_store=676 first_thread=741 cmp_store=963
  cmp_call=966`, `r9_goto_fail_pre_probe: probe=8889 max_goto=6075 n=33`,
  `r9_retry_sites_pre_probe`, `r9_label_tail_returns: [4852,4916,4926,4958,9820,9859,9873]`,
  `r9_pause_site_count_25: count=25`, `r9_supervisor_nice_restore_subreaper`,
  `r9_normal_return_not_converted`, device binary markers / no test hooks).
- `python3 scripts/verify-offsets.py` -> `121/121 checks passed`.
- `check-v14-log.py`: `v14-r9-retry --expect-r9-retry` PASS (R9-TEST-RETRY=1, retry=1,
  child nice=0 x2, 7 waiter-armed guards); `v14-r9-abort --expect-r9-abort` PASS (one
  R9-TEST-ABORT, one `killpg-clean pid=209 reaped=720 gone=1`, one retry, child nice=0 x2,
  success gates); `v14-r9-nonretry --expect-r9-nonretry` PASS (exit=1 -> stop, no attempt 2,
  child nice=0 x1); `v14-r9-pgfail --expect-r9-pgfail` PASS (one setpgid-unverified, exit=43
  -> stop, no attempt 2); `v14-r9-r8-nosuper` PASS (0 `[r9]` lines); `v14-r9-baseline` PASS
  (0 `[r9]` lines). No `Kernel panic`/`BUG:` in any log; no `[r9] WARN`, `killpg-timeout`,
  `attempts exhausted` or `WALK-STARTED-ABORT` in any log.
- QEMU initramfs contents: extracted `work/tmp/r9/{r9-retry,r9-abort,r9-nonretry,r9-pgfail,
  r8-nosuper,r8-basic}.cpio.gz`; the embedded `exploit` binaries are byte-identical to the
  checked-in `exploit/build/ghostlock-scap-null-r9*`, `ghostlock-scap-null`; rebuilt from
  current source -> `.text` identical for all four R9 test builds and both non-R9 builds.
- Non-R9 build equivalence: built `ghostlock-scap-null` from tag `r8-first-device-success`
  (git archive) and from the current worktree with the Makefile flags; `.text` sha256 for
  all three (R8 tag build, current build, checked-in binary) =
  `84ee723234804a79e249dac7d87472d8778c8a4859be1ead9b85d74f98cf89e8` (identical). Non-R9
  binary has no R9 symbols/strings.
- Note: rebuilding outside the checkout path changes only DWARF (absolute source path in
  `.debug_str`); the entire ELF up to `.debug_info` (`.text`, `.rodata`, `.data`, `.got`
  etc.) is byte-identical to the checked-in device binary.

## Adversarial safety reasoning (new code)

- **42 boundary / glstage+CMP flags.** `g_glstage_entered` is stored in `gl_write_common`
  after the pair-reuse guard and before `gl_select_main_cpu`/slot setup and the first
  `pthread_create` (`glstage.c:676` vs 741); `g_cmp_started` immediately before the single
  `FUTEX_CMP_REQUEUE_PI` call (`963/966`). `r9_retry_code` (4404-4422) parks when
  `!g_r9_enabled` is false and either flag is set; otherwise maps only {1,3,5,6} to 42.
  Post-probe paths never reach a 42 site (the only post-probe exits are `gl_park_safe` parks
  and the final non-42 `return burst_sends...`; `exit(3)` at 8834 and the three tail labels
  are pre-probe/reachable only via pre-probe gotos). B's `setsid`/PDEATHSIG=0 harden happens
  post-probe (3800-3824), so on the stop path `kill(-pid, SIGKILL)` cannot hit a hardened B.
- **Subreaper + `waitpid(-1)`.** `kill(-pid, SIGKILL)` and the ESRCH loop run only after the
  leader was already reaped by the specific `waitpid(pid, &st, WNOHANG)` poll; every remaining
  child of the supervisor at that point is an orphaned descendant of the just-killed attempt
  (no double-fork exists pre-probe; all forks are direct children of the attempt), and the
  next attempt is forked only after the reap passes, so `waitpid(-1)` cannot steal a future
  attempt's status. `waitpid(-1)` returning -1/ECHILD just breaks the loop; `kill(-pid,0)==0`
  (live group or zombie member) keeps polling; only ESRCH sets `gone=1`.
- **PDEATHSIG + subreaper.** `fork_sleeper` children check `getppid()==1` to self-exit when
  reparented to init; under the supervisor subreaper they are reparented to the supervisor
  (not 1) and would park, but they also have `PR_SET_PDEATHSIG=SIGKILL`, so attempt exit
  kills them; the supervisor's killpg + reap covers the rest (abort test: reaped=720).
- **setpgid race.** Child `setpgid(0,0)` and parent `setpgid(pid,pid)` are interchangeable
  (no exec); `getpgid(pid)` on a zombie still returns the real pgid; if the child died before
  `setpgid(0,0)` the parent's `setpgid(pid,pid)` still succeeds (child not exec'd), and if it
  fails the direct-`kill(pid)` + `waitpid` -> 43 branch runs, never killpg.
- **Stop path leaves no children behind** conceptually: `kill(-pid, SIGKILL)` then the
  supervisor exits immediately; subreaper orphans are reparented to init on exit.
  `killpg-timeout` remains a diagnostic-only residual as the plan states (R9-R11/R9-R4).
- **Dispatch/sentinel.** Modes `h`, `--s2`, `--carrier-only`, `gdb`, `offline`, `argc<3` are
  evaluated before `r9_supervisor_main` (4660-4691); parent never returns
  `R9_ATTEMPT_CONTINUE` (-12345); attempt inherits the already-blocked SIGHUP/INT/TERM/PIPE
  mask; the supervisor only forks, polls and prints (no exploit state, no fds).

## Non-blocking notes

1. **RUNBOOK-R9 prerequisite is stale (must fix before the device run).**
   `handoff/RUNBOOK-R9.md:8-9` says the plan is "rev4" and lists `REVIEW-R9-B4.md` as one of
   the two ACCEPT reviews — B4 is a **REJECT** and the plan is now rev5. The operator gate is
   fail-closed as written (an operator checking B4 would stop), but the runbook must be
   updated to cite rev5 and the round-5 reviews (`REVIEW-R9-A5.md`, `REVIEW-R9-B5.md`) once A5
   exists. Also `handoff/README.md` §0 "当前产物" still lists the R8 binary `b88910f0…` and
   "EXPECTED_GL_SHA 已锁 R8" (precheck is now locked to R9 `c77b8ce2…`), and the plan header
   still says "QEMU 门待重跑" although the six logs were produced 18:55-19:08.
2. **Runbook rollback claim.** RUNBOOK-R9 says "二进制 `b88910f0…` 保留可回滚", but no
   `b88910f0…` binary exists on disk in the tree; only tag `r8-first-device-success` source
   exists (non-R9 builds are `.text`-reproducible from it). Adjust the wording or store the
   R8 binary.
3. **RUNBOOK order nit.** §R9 关键行为 lists `child nice=N` before `pid=A pgid_ok=1`; in the
   QEMU logs the parent's pid line usually precedes the child's nice line (racy). Harmless,
   but the runbook should not imply a strict order.
4. **`setpgid-unverified errno=0`** in `v14-r9-pgfail.log`: `getpgid(pid)` succeeded (returned
   the supervisor's pgid) so `errno` is stale zero; the printed `errno=0` is cosmetic.
5. **Checker source assertions are substring-based.** `r9_supervisor_nice_restore_subreaper`
   only checks that the literal `setpriority(PRIO_PROCESS, 0, saved_nice)` exists and that
   the comment text `PDEATHSIG re-arm` appears; it does not structurally assert the re-arm
   call/`getppid` check. Acceptable given the build/log evidence, but could be tightened.
6. **Stop-path group kill without ESRCH poll** (4594) and **diagnostic-only `killpg-timeout`**
   remain as the plan accepts; the comment now matches the code.

## Conclusion

rev5 closes B4-B1 and B4-B2 (both code and QEMU evidence with live children, 720 reaped,
`gone=1`, no timeout; real `setpgid` failure injection to the unverified branch), all
non-blocking items from round 4 are addressed, the R8 non-supervisor path is `.text`-identical
to the R8 tag, the device binary matches the pinned sha and contains no test hooks, and all
static and QEMU gates pass on the final artifacts. **VERDICT: ACCEPT** (subject only to the
documentation fixes in note 1 before the device run).
