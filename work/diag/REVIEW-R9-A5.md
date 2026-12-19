VERDICT: ACCEPT

# Review A (round 5) — R9 implementation (rev5: nice restore, subreaper, real abort/pgfail hooks)

Reviewed as independent adversarial Reviewer A. Scope: `work/tmp/r9/review.diff` vs
`work/diag/DEVICE-FIX-PLAN-R9.md` rev5 and the two blockers in `work/diag/REVIEW-R9-B4.md`
(B1 nice inheritance, B2 untested killpg / setpgid-unverified branches). The worktree diff is
byte-identical to `work/tmp/r9/review.diff` (verified with `git diff` on the 11 tracked files;
`handoff/RUNBOOK-R9.md`, `work/diag/R9-GATE-SUMMARY.md`, `REVIEW-R9-A4/B4.md` are untracked).

## Blockers

None.

## B4 blocker closure

- **B4-B1 (nice +19 leaked into attempt) — fixed.** `r9_supervisor_main` captures
  `saved_nice = getpriority(PRIO_PROCESS, 0)` at `exploit/tools/ghostlock.c:4477` (with
  `errno=0` guard and clamp −20..19) **before** `setpriority(PRIO_PROCESS, 0, 19)` at `4496`;
  the attempt child runs `setpriority(PRIO_PROCESS, 0, saved_nice)` at `4523` after
  `setpgid(0,0)` / `PR_SET_PDEATHSIG` / `getppid()==sup`, before any exploit work, and prints
  `[r9] attempt %d/%d child nice=%d` (`4526`). Device precheck requires RLIMIT_NICE cur ≥ 40
  (`scripts/r6-device-precheck.py:429,498`; QEMU log `RLIMIT_NICE cur=40 max=40`), so the
  19→saved_nice restore is permitted for uid 2000. QEMU evidence: both attempts print
  `child nice=0`, and attempt 2's `/proc/self/stat` proof line in `v14-r9-retry.log:1188`
  (`Pid=1099 ... ppid 210 ... priority 20 nice 0`) confirms the attempt really runs at nice 0
  (and its ppid is the supervisor 210). Supervisor remains nice 19, 1 s poll, 60 s heartbeat.
- **B4-B2a (abort hook with live descendants) — fixed.** `GL_R9_TEST_ABORT` hook is now at
  `ghostlock.c:4985-4998`, after `r6_early_init()` (4952) and the `GL_FIXED_GEOM` burn loop
  (`start_sleeper_nofd` × 720, 4968-4983), and calls the real `r6_abortf(5,"R9-TEST-ABORT",...)`
  → `r9_retry_exit(5)` → `r9_retry_code(5)` → 42. `v14-r9-abort.log`: attempt 1 pid 209
  `[groom] burn: 720 mm(s)` → `[r9] R9-TEST-ABORT attempt=1 (burn children live)` →
  `[reclaim] R9-TEST-ABORT: forced pre-walk abort` → `attempt 1/3 exit=42 -> retry` →
  `[r9] killpg-clean pid=209 reaped=720 gone=1` → attempt 2 (pid 930) full success
  (`B_PROOF_MARKER stage=1`, `HKIP-PID0-VERIFY PASS`, `write2/3 rc=0/0`, `r6-post guard=ok`,
  `r6 stream valid=1`, 6 walks). 0 `killpg-timeout` in all six logs. Tag `R9-TEST-ABORT` does
  not match the `run-v14-qemu.sh:31` early-stop regex (`ABORT-CAPTURE-PREP` etc.), and
  `check-v14-log.py --expect-r9-abort` accepts exactly one `[reclaim] R9-TEST-ABORT` plus the
  hook line while still enforcing all success gates.
- **B4-B2b (setpgid-unverified branch) — fixed.** `GL_R9_TEST_SETPGIDFAIL` is a real injection:
  attempt 1 child skips `setpgid(0,0)` (`4509-4516`), parent skips `setpgid(pid,pid)` for n==1
  (`4540-4545`); `getpgid(pid) != pid` (`4546`) → `setpgid-unverified` → `kill(pid, SIGKILL)` +
  blocking `waitpid(pid)` (direct pid only; never killpg) → `exit=43 -> stop`, return 43;
  for n != 1 the injection is inactive so the normal path is unaffected.
  `v14-r9-pgfail.log:989-991`: `supervisor ... saved_nice=0`, `[r9] setpgid-unverified pid=208
  errno=0`, `[r9] attempt 1/3 exit=43 -> stop`, no attempt 2, no killpg-timeout,
  `--expect-r9-pgfail` PASS.
- **Subreaper + reap loop.** `prctl(PR_SET_CHILD_SUBREAPER, 1, ...)` best-effort at `4490`
  (kernel `sys.c:2545` has no capability check → works for uid 2000); the ESRCH poll
  (`4602-4616`) reaps `waitpid(-1, NULL, WNOHANG)` before every `kill(-pid, 0)` and does a final
  reap pass (`4618-4623`). The reap loop runs only after the attempt leader has been reaped by
  the named `waitpid(pid, ..., WNOHANG)` at `4564` and before the next `fork()` (`4506`), so it
  cannot reap the current attempt or a future attempt; the supervisor has no other children
  except reparented attempt orphans (`waitpid(-1)` appears nowhere else in the tree).
- **PDEATHSIG re-arm** after `setresgid/setresuid(2000)` at `8792-8806`, guarded by
  `g_r9_enabled`; kernel `cred.c:636` clears `pdeath_signal` only when euid/egid/fsuid/fsgid or
  caps change (QEMU root→2000; device already 2000 → untouched), and the `getppid() !=
  g_r9_sup_pid` check `_exit(43)`s if the supervisor died. Point is pre-probe and single-threaded
  (occ threads joined at `8472`; no `pthread_create` between 8472 and 8792).
- **Board gate exact `"1"`** (`4636` `strcmp(bg,"1")==0`), **top-level compile guard**
  (`ghostlock.c:39-43` outside any `#ifdef GL_R9_SUPERVISOR`; verified it trips:
  `-DGL_DEVICE_BUILD -DGL_R9_TEST_ABORT` → `#error`), **non-42 stop comment** corrected
  (`4588-4593`), **pause count 25** documented in plan and asserted in checker.

## New-bug scan (no blocker found)

- `-Wformat=2` compile of the R9/device build: no format/argument mismatches; manual check of
  every new `[r9]` printf (supervisor line 5 args, WARN restore 2, child nice 3, unverified 2,
  exit-43 3, pid_ok 3, waitpid errno 1, heartbeat 2, stop 3, killpg-clean 3, timeout 1,
  board-gate 1, park 1) matches its arguments.
- errno: `getpriority` uses errno=0 pre-check and treats only `-1 && errno` as error;
  `getpgid` errno saved before printf; `waitpid` loop ignores EINTR only; `kill(-pid,0)` treats
  only ESRCH as gone.
- No pre-walk descendant can escape the attempt process group: `setsid` exists only at
  `ghostlock.c:3808` behind `harden_req` (raised just before write1, post-probe); no
  setpgid/setsid in `ksnitch.c`. All 33 `goto fail_` and all converted `r9_retry_exit(3)`/`(5)`
  sites are before the probe `gl_write` (`8889`); two-phase flags in `glstage.c` at 676 (before
  first `pthread_create(&` 741) and 963 (before `fx(... FUTEX_CMP_REQUEUE_PI)` 966) remain
  correct. Pre-walk 42 at `6901` can still have the 8 plain `cpu_occupier` threads alive
  (joined at 6938); exit_group is safe (no PI state), as documented in rev5.
- Subreaper on device: only affects reparenting of attempt orphans to the supervisor; on the
  non-42 stop path the supervisor does `kill(-pid, SIGKILL)` then exits (orphans reparent to
  init); on success the attempt parks forever (no orphans). Not unsafe.
- Device binary: `exploit/build/ghostlock-dev-unix-null` sha256 =
  `c77b8ce23e4457faedf7a57cef5e438bc7e06893e7dd3d10eebbbd5e93c246e7` (matches task, RUNBOOK-R9,
  `r6-device-precheck.py:19`); out-of-tree rebuild reproduces it byte-identically; contains
  the `[r9]` supervisor/attempt/heartbeat strings, no `R9-TEST-*`, no `killpg-clean`, no
  `GL_R9_TEST_*`; supervisor markers absent from `ghostlock-scap-null` (0 matches).
- Non-R9 invariance: rebuilt `ghostlock-scap-null` from tag `r8-first-device-success` and from
  the current tree: `.text` sha256 identical
  `84ee723234804a79e249dac7d87472d8778c8a4859be1ead9b85d74f98cf89e8`; all R9 QEMU binaries
  reproduce byte-identically from current source; each final initramfs (`work/tmp/r9/*.cpio.gz`)
  embeds the exact final binary (sha256 compared, all 6 match).

## Evidence re-run (final binaries)

- `python3 scripts/check-device-waiter-geometry.py` → `RESULT: PASS` (all `r9_*` checks:
  entered_store=676 < first_thread=741; cmp_store=963 < cmp_call=966; probe=8889 max_goto=6075;
  pause count 25; device markers/no-test-hooks; nice-restore/subreaper/PDEATHSIG strings).
- `python3 scripts/verify-offsets.py` → `121/121 checks passed`.
- `check-v14-log.py`:
  - `v14-r9-retry --expect-r9-retry` PASS: attempt 1 exit=42 → retry, attempt 2 `child nice=0`,
    full success markers, 0 panic/BUG/ABORT.
  - `v14-r9-abort --expect-r9-abort` PASS: one R9-TEST-ABORT, `reaped=720 gone=1`, no
    killpg-timeout, attempt 2 full success, both `child nice=0`.
  - `v14-r9-nonretry --expect-r9-nonretry` PASS: `attempt 1/3 exit=1 -> stop`, no attempt 2.
  - `v14-r9-pgfail --expect-r9-pgfail` PASS: `setpgid-unverified` once, `exit=43 -> stop`,
    no attempt 2.
  - `v14-r9-r8-nosuper` PASS: 0 `[r9]` lines, full success chain.
  - `v14-r9-baseline` PASS: 0 `[r9]` lines, full success chain.
  (Note logs are CRLF; grep without `-a` sees them as binary — tooling used `grep -a`.)

## Non-blocking notes (correct before the device run where indicated)

1. **RUNBOOK-R9 precondition block is stale and cites a REJECT as an ACCEPT.**
   `handoff/RUNBOOK-R9.md:3,8-9` says "两名独立审查 ACCEPT（REVIEW-R9-A4.md、REVIEW-R9-B4.md）"
   and plan "rev4"; `REVIEW-R9-B4.md` is `VERDICT: REJECT` and rev5 is the current plan.
   Must be updated to plan rev5 and this round's A5/B5 ACCEPTs before relying on the runbook
   precondition. (Also `R9-GATE-SUMMARY.md:17-18` has A5/B5 "待附" — expected until this round
   closes.)
2. **Plan doc leftovers.** `DEVICE-FIX-PLAN-R9.md:25` cites residual "R9-R11" for
   killpg-timeout but §3 lists only R9-R1..R9-R10; §2.1 trailing note (line 181) still says
   "checker 断言 24 处均有分类" (checker asserts count==25, not classification); pause-table
   line numbers are R8-tree numbers while text says "以当前树为准"; `ghostlock.c:4396` comment
   still says "plan (rev4)". Cosmetic.
3. **`child nice` log line is optimistic.** At `4523-4527` the WARN is printed if
   `setpriority` fails but `child nice=%d` still prints `saved_nice`. With precheck
   RLIMIT_NICE=40 the restore succeeds (QEMU self-stat confirms nice 0); consider printing
   `getpriority()` after the call or failing hard on restore failure.
4. **PID/pgid reuse race on `kill(-pid, SIGKILL)`** after the attempt was reaped: if the group
   has already become empty, the numeric pid/pgid could in theory be reused before the kill.
   Pre-existing (rev4), tiny window, note as accepted residual.
5. **pgfail injection child is not stopped after skipping `setpgid`.** It proceeds into the
   normal child code; the parent's `kill(pid, SIGKILL)` races it (QEMU log shows the parent won;
   no `child nice` line from attempt 1). QEMU-only; consider `_exit(43)` in the child after the
   `getppid` check when `skip_setpgid` is set for determinism.
6. **PDEATHSIG re-arm is code-verified, not log-verified:** no marker confirms it in QEMU logs
   (only WARN on failure). Optional diagnostic.
7. **`check-v14-log.py` relies on logs being readable** (`decode("utf-8","replace")` is fine),
   but shell greps need `-a` for the CRLF logs; not a code issue.
8. `diag1-gdbout.txt` (untracked, 19:xx) is unrelated to R9; confirm it is not part of the R9
   commit set (not in `review.diff`).

## Summary

Rev5 closes both B4 blockers with real code and real QEMU evidence: nice is captured before
`setpriority(19)` and restored (and independently confirmed by the attempt's `/proc/self/stat`
nice=0), the abort hook now fires after 720 live burn children through the real
`r6_abortf`→42 path with subreaper reap (`reaped=720 gone=1`, no timeout, attempt 2 success),
and the setpgid failure injects the actual parent `getpgid-unverified` branch using direct
`kill(pid)` only (`exit=43 -> stop`). Static gates PASS, offsets 121/121, all six final logs
pass, non-R9 `.text` is byte-identical to the R8 build, and the device binary sha matches the
precheck pin. No functional or safety blocker found. The only precondition-sensitive item is
documentation: RUNBOOK-R9 must cite rev5 and the A5/B5 ACCEPTs (not B4, which is a REJECT)
before the device run.

**VERDICT: ACCEPT**
