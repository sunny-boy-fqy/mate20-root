#!/usr/bin/env python3
"""Parse a QEMU v14 R6 basic-run log and check the rev5.4 gate lines."""
import re
import sys

def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: check-v14-log.py <log> [--expect-abort] "
                         "[--expect-r9-retry] [--expect-r9-abort] "
                         "[--expect-r9-nonretry] [--expect-r9-pgfail]")
    log = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
    expect_abort = "--expect-abort" in sys.argv
    expect_r9_retry = "--expect-r9-retry" in sys.argv
    expect_r9_abort = "--expect-r9-abort" in sys.argv
    expect_r9_nonretry = "--expect-r9-nonretry" in sys.argv
    expect_r9_pgfail = "--expect-r9-pgfail" in sys.argv
    r9_mode = (expect_r9_retry or expect_r9_abort or expect_r9_nonretry or
               expect_r9_pgfail)
    fails = []
    if "Kernel panic" in log or "Internal error" in log or "BUG: " in log:
        fails.append("kernel panic/BUG present")
    aborts = re.findall(r"ABORT-[A-Z0-9-]+[^\n]*", log)
    r9_test_aborts = re.findall(r"\[reclaim\] R9-TEST-ABORT[^\n]*", log)
    if expect_abort:
        if not aborts:
            fails.append("expected ABORT line not found")
    elif r9_mode:
        # R9 QEMU tests: only the deliberate R9-TEST-ABORT tag may appear.
        if expect_r9_abort:
            if len(r9_test_aborts) != 1:
                fails.append(f"expected exactly one R9-TEST-ABORT, got {len(r9_test_aborts)}")
            other = [a for a in aborts if "R9-TEST-ABORT" not in a]
            if other:
                fails.append(f"unexpected ABORT: {other[0]}")
        elif aborts:
            fails.append(f"unexpected ABORT: {aborts[0]}")
    else:
        if aborts:
            fails.append(f"unexpected ABORT: {aborts[0]}")
    if r9_mode:
        print("[r9] supervisor/attempt lines:")
        for l in [x for x in log.splitlines() if "[r9]" in x][:40]:
            print("  " + l.strip())
        sup = re.findall(r"\[r9\] supervisor pid=\d+ pgid=\d+ max_attempts=(\d+) "
                         r"backoff_ms=\d+ saved_nice=(-?\d+)", log)
        if not sup:
            fails.append("missing [r9] supervisor line")
        else:
            if int(sup[0][1]) != 0:
                fails.append(f"supervisor saved_nice={sup[0][1]} != 0 (attempt would inherit wrong nice)")
        nice0 = len(re.findall(r"\[r9\] attempt \d+/\d+ child nice=0", log))
        if "killpg-timeout" in log:
            fails.append("killpg-timeout present (group not reaped within 10s)")
        if expect_r9_retry:
            ntr = len(re.findall(r"\[r9\] R9-TEST-RETRY attempt=1", log))
            nrt = len(re.findall(r"\[r9\] attempt \d+/\d+ exit=42 -> retry", log))
            if ntr != 1 or nrt != 1:
                fails.append(f"retry test: R9-TEST-RETRY={ntr} retry_lines={nrt} want 1/1")
            if nice0 != 2:
                fails.append(f"retry test: child nice=0 lines={nice0} want 2")
        if expect_r9_abort:
            nrt = len(re.findall(r"\[r9\] attempt \d+/\d+ exit=42 -> retry", log))
            if nrt != 1:
                fails.append(f"abort test: retry_lines={nrt} want 1")
            if "R9-TEST-ABORT attempt=1 (burn children live)" not in log:
                fails.append("abort test: hook did not fire after burn groom children")
            kc = re.findall(r"\[r9\] killpg-clean pid=\d+ reaped=(\d+) gone=1", log)
            if len(kc) != 1 or int(kc[0]) < 1:
                fails.append(f"abort test: killpg-clean/reaped lines={kc} want one with reaped>=1")
            if nice0 != 2:
                fails.append(f"abort test: child nice=0 lines={nice0} want 2")
        if expect_r9_nonretry:
            nstop = len(re.findall(r"\[r9\] attempt 1/\d+ exit=1 -> stop", log))
            n2 = len(re.findall(r"\[r9\] attempt 2/\d+", log))
            if nstop != 1 or n2 != 0:
                fails.append(f"nonretry test: stop={nstop} attempt2={n2} want 1/0")
            if nice0 != 1:
                fails.append(f"nonretry test: child nice=0 lines={nice0} want 1")
        if expect_r9_pgfail:
            nstop = len(re.findall(r"\[r9\] attempt 1/\d+ exit=43 -> stop", log))
            n2 = len(re.findall(r"\[r9\] attempt 2/\d+", log))
            nunv = len(re.findall(r"\[r9\] setpgid-unverified pid=\d+", log))
            if nstop != 1 or n2 != 0:
                fails.append(f"pgfail test: stop43={nstop} attempt2={n2} want 1/0")
            if nunv != 1:
                fails.append(f"pgfail test: setpgid-unverified lines={nunv} want 1")
    if expect_r9_nonretry or expect_r9_pgfail:
        # The supervisor stops before any R6/chain work: success gates are not
        # expected in these two negative tests.
        print("[r9] negative test: skipping success-gate checks")
        print("\nRESULT:", "PASS" if not fails else "FAIL")
        for f in fails:
            print("  FAIL:", f)
        return 1 if fails else 0
    for key in ("r6-early", "r6-prep", "r6-prewarm", "r6-drain",
                "r6-post", "r6 stream"):
        lines = [l for l in log.splitlines() if key in l]
        print(f"[{key}]")
        for l in lines[-4:]:
            print("  " + l.strip())
        if not lines:
            fails.append(f"missing {key} log")
    if not expect_abort:
        reqs = {
            "HKIP-PID0-VERIFY PASS": r"HKIP-PID0-VERIFY:.*PASS",
            "write2/3 rc=0/0": r"write2/3 rc=0/0",
            "B_PROOF_MARKER stage=1 uid=0 euid=0": r"B_PROOF_MARKER stage=1 uid=0 euid=0",
            "r6 stream valid=1": r"r6 stream:.*valid=1",
            "r6-post guard=ok": r"r6-post:.*guard=ok",
        }
        if re.search(r"tight spray|order3 spray|fixed window", log):
            fails.append("old spray/second-burst path present in R6 log")
        # R8 waiter guard markers.  Old R7 logs have no "waiter-armed" line and
        # are intentionally left accepted unchanged.
        if "waiter-armed:" in log:
            arms = re.findall(r"\[gl\] waiter-armed:[^\n]*", log)
            if not arms:
                fails.append("R8 waiter-armed marker missing")
            if any("guard=ok" not in a for a in arms):
                fails.append("R8 waiter-armed guard not ok")
            if "guard=fail" in log:
                fails.append("R8 guard=fail present in success log")
            if "PAIR-REUSE" in log or "ABORT-PAIR-REUSE" in log:
                fails.append("R8 pair reuse in success log")
            if not re.search(r"waiter_guard=.*guard=ok", log):
                fails.append("R8 post sched_setattr waiter_guard not ok")
            lines = log.splitlines()
            arm_seen = 0
            for i, ln in enumerate(lines):
                if "waiter-armed:" in ln and "guard=ok" in ln:
                    arm_seen += 1
                if "sched_setattr(tid" in ln:
                    if arm_seen == 0:
                        fails.append("R8 sched_setattr without preceding waiter-armed guard=ok")
                    if "waiter_guard=" not in ln or "guard=ok" not in ln:
                        fails.append("R8 sched_setattr line missing waiter_guard guard=ok")
        r7 = "mode=dgram_tpl" in log
        if r7:
            if not re.search(r"r6 stream: mode=dgram_tpl .*valid=1", log):
                fails.append("missing R7 dgram capture valid=1")
            pm = re.search(r"r6-post:.*?dma4k_delta=\((\d+),(\d+)\)\s+"
                           r"f4k_delta=(\d+)\s+tpl_groups=(\d+)\s+tpl_msgs=(\d+)",
                           log)
            if not pm:
                fails.append("missing R7 r6-post measured tpl fields")
            else:
                ds, dn, df, g, msgs = map(int, pm.groups())
                if g < 1 or ds != g + 1 or dn != 8 * g + 1 or df != 1:
                    fails.append(f"R7 tpl delta mismatch g={g} ds={ds} dn={dn} df={df}")
                if msgs != 8 * g + 1:
                    fails.append(f"R7 tpl msgs={msgs} != 8*g+1={8*g+1}")
            if not re.search(r"r6-post:.*guard=ok", log):
                fails.append("R7 post guard not ok")
        for name, pat in reqs.items():
            if not re.search(pat, log):
                fails.append(f"missing required: {name}")
    print("\nRESULT:", "PASS" if not fails else "FAIL")
    for f in fails:
        print("  FAIL:", f)
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
