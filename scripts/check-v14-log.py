#!/usr/bin/env python3
"""Parse a QEMU v14 R6 basic-run log and check the rev5.4 gate lines."""
import re
import sys

def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: check-v14-log.py <log> [--expect-abort]")
    log = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
    expect_abort = "--expect-abort" in sys.argv
    fails = []
    if "Kernel panic" in log or "Internal error" in log or "BUG: " in log:
        fails.append("kernel panic/BUG present")
    aborts = re.findall(r"ABORT-[A-Z0-9-]+[^\n]*", log)
    if expect_abort:
        if not aborts:
            fails.append("expected ABORT line not found")
    else:
        if aborts:
            fails.append(f"unexpected ABORT: {aborts[0]}")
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
