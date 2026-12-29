#!/usr/bin/env python3
"""Check a Route A + A2 (forged policydb.permissive_map) QEMU log.

Same gates as check-routeA-log.py, plus the A2 write pair and the walk /
sink-lock counts: Route A alone does 9 walks, A2 adds 2 (pairs 7 and 8) => 11.
QEMU cannot validate the SELinux effect (ss_initialized=0 => security_compute_av
takes the `goto allow` path and never reads permissive_map); this only proves
the two writes land without a panic and the rest of the chain is unchanged.
"""
import re
import sys

FORBIDDEN = ("Kernel panic", "Unable to handle", "Internal error",
             "BUG: ", "UID root escalation", "GID root escalation",
             "ABORT-", "PAIR-REUSE", "glmatch: ABORT", "glshape: ABORT")

EXPECT_WALKS = 11


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: check-routeA-perm-log.py <log>")
    log = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
    fails = []
    for bad in FORBIDDEN:
        if bad in log:
            fails.append(f"unexpected '{bad}' present")
    reqs = {
        "resolve paths": r"\[shizuku\] resolve: apk=\S+ \(R_OK=0\) bin=\S+ \(X_OK=0\) log=\S+ \(ok=1\)",
        "HKIP pid zero PASS": r"HKIP-PID0-VERIFY:.*PASS",
        "route-a oracle cred": r"\[route-a\] oracle task->cred rc=0 .*cred=0x[0-9a-f]+",
        "route-a zero8 ok": r"\[route-a\] cred zero8 uid\+gid=0 sgid\+euid=0 egid\+fsuid=0",
        "route-a-perm W1/W2 ok": r"\[route-a-perm\] pdb=0x[0-9a-f]+ node=0x[0-9a-f]+ value=0x[0-9a-f]+ startbit=\d+ maps1=0x[0-9a-f]+ W1=0 W2=0",
        "route-a-perm W1 begin": r"\[route-a-perm\] W1 begin target=0x[0-9a-f]+ value=0x[0-9a-f]+",
        "route-a-perm W2 begin": r"\[route-a-perm\] W2 begin target=0x[0-9a-f]+ value=0x[0-9a-f]+",
        "B_PROOF_MARKER": r"B_PROOF_MARKER stage=1 uid=0 euid=0",
        "B status Uid": r"child status: Uid:\s+0\s+0\s+2000\s+0",
        "B status Gid": r"child status: Gid:\s+0\s+0\s+0\s+2000",
        "proof file read": r"\[gl\] PROOF: MARK_UID0 uid=0 euid=0",
        "starter fd1 log": r"info: inherited fd1=/data/local/tmp/gl-shizuku\.log",
        "B spawn": r"\[shizuku\] B: cloned child pid=\d+",
        "B reaped starter": r"\[shizuku\] B: starter reaped status=(0x0|0) exited=1 code=0",
        "starter begin": r"info: starter begin",
        "starter creds": r"info: uid=0 euid=0 gid=0 egid=0",
        "starter resuid": r"info: getresuid=0,0,0",
        "starter resgid": r"info: getresgid=0,0,0",
        "starter hkip open": r"info: hkip-open /exploit -> \d+ errno=0",
        "starter starting server": r"info: starting server\.\.\.",
        "starter server pid": r"info: shizuku_server pid is \d+",
        "starter exit 0": r"info: shizuku_starter exit with 0",
        "SERVER alive": r"SERVER: alive after HKIP checks",
        "SERVER creds": r"SERVER: pid=\d+ ppid=\d+ uid=0 euid=0 gid=0 egid=0",
        "SERVER status Uid": r"SERVER: Uid:\s+0\s+0\s+0\s+0",
        "SERVER status Gid": r"SERVER: Gid:\s+0\s+0\s+0\s+0",
        "SERVER hkip open": r"SERVER: hkip-open /init -> \d+ errno=0",
        "bootid cleanup": r"CLEANUP\(bootid-restore\)",
    }
    for name, pat in reqs.items():
        if not re.search(pat, log):
            fails.append(f"missing: {name} ({pat})")

    counts = {}
    for name, pat in (("walk completed", r"walk completed"),
                      ("sink-lock", r"sink-lock"),
                      ("sched_setattr", r"sched_setattr\(tid"),
                      ("waiter-armed", r"waiter-armed")):
        counts[name] = len(re.findall(pat, log))
        if counts[name] != EXPECT_WALKS:
            fails.append(f"{name} count = {counts[name]}, expected {EXPECT_WALKS}")

    print("--- key lines ---")
    keep = re.compile(
        r"\[shizuku\]|\[route-a\]|\[route-a-perm\]|HKIP-PID0|B_PROOF_MARKER|"
        r"child status:|\[gl\] PROOF:|MARK_UID0|\[proof\]|info: |SERVER:|"
        r"CLEANUP\(|Kernel panic|ABORT-|PAIR-REUSE")
    for line in log.splitlines():
        if keep.search(line):
            print("  " + line.strip()[:400])
    print("\n[info] counts:", counts)
    print("\nRESULT:", "PASS" if not fails else "FAIL")
    for f in fails:
        print("  FAIL:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())