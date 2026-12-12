#!/usr/bin/env python3
"""Detect CVE-2026-43499 (futex-PI / rtmutex) exploitation attempts in kernel logs.

Every rule below was calibrated against real crash output captured in this
repository, not invented. The signatures come from two distinct failure modes
of the same bug (see notes/SECURITY-IMPACT.md section 3):

  A. The walk dereferences an attacker-influenced pointer:
        PC is at _raw_spin_trylock+0x1c/0x50
        LR is at rt_mutex_adjust_prio_chain+0x88/0x5a0
        Unable to handle kernel paging request at virtual address <X>
     where <X> is whatever the attacker wrote into waiter->lock.

  B. The walk hits the integrity assertion in rt_mutex_top_waiter():
        Internal error: Oops - BUG: 0 [#1] PREEMPT SMP
        PC is at rt_mutex_adjust_prio_chain+0x4d8/0x5a0
     i.e. BUG_ON(w->lock != lock) at kernel/locking/rtmutex_common.h:69.

A third, weaker indicator is the kernel printing a *real* task and kernel-stack
address while handling an ordinary user-space fault:

        task: ffffffdab79a3f00 task.stack: ffffffdab7784000

That only happens with print-fatal-signals / exception-trace enabled, which is
off by default, so on a production device this is itself anomalous and is a
known prerequisite for some of the information-gathering steps.

Usage:
    scripts/detect-ghostlock.py LOG [LOG ...]
    scripts/detect-ghostlock.py --quiet work/logs/*.log     # one line per file

Exit code: 0 if nothing found, 1 if at least one log scored as a hit.
"""

import argparse
import os
import re
import sys

# "[    0.000000s][1970:01:01 00:00:04][pid:207,cpu0,exploit,4]" prefix that this
# vendor kernel prepends to every printk line.
PREFIX = re.compile(r"^\[[^\]]*\]\[[^\]]*\]\[[^\]]*\]")

RE_PC = re.compile(r"PC is at ([A-Za-z_][A-Za-z0-9_.]*)\+0x([0-9a-f]+)/(0x[0-9a-f]+)")
RE_LR = re.compile(r"LR is at ([A-Za-z_][A-Za-z0-9_.]*)\+0x([0-9a-f]+)/(0x[0-9a-f]+)")
RE_PAGING = re.compile(r"Unable to handle kernel (paging request|write|read) at virtual address ([0-9a-f]+)")
RE_OOPS_BUG = re.compile(r"Internal error: Oops - BUG")
RE_TASKSTACK = re.compile(r"task: ([0-9a-f]+) task\.stack: ([0-9a-f]+)")

# rt_mutex_adjust_prio_chain+0x4d8 on this build is the brk #0x800 emitted for
# BUG_ON(w->lock != lock).  Recorded so the report can say *why* it fired.
ASSERT_OFF = 0x4D8


def strip(line):
    return PREFIX.sub("", line).rstrip("\n")


def scan(path):
    """Return a dict describing what this log shows."""
    r = {
        "pc": None, "lr": None, "paging": [], "oops_bug": False,
        "taskstack": [], "trace_hits": [], "lines": {},
    }
    try:
        with open(path, "r", errors="replace") as f:
            for raw in f:
                line = strip(raw)
                if "rt_mutex" in line or "spin_trylock" in line:
                    r["trace_hits"].append(line)
                m = RE_PC.search(line)
                if m and r["pc"] is None:
                    r["pc"] = (m.group(1), int(m.group(2), 16))
                    r["lines"]["pc"] = line
                m = RE_LR.search(line)
                if m and r["lr"] is None:
                    r["lr"] = (m.group(1), int(m.group(2), 16))
                    r["lines"]["lr"] = line
                m = RE_PAGING.search(line)
                if m:
                    r["paging"].append(int(m.group(2), 16))
                    r["lines"].setdefault("paging", line)
                if RE_OOPS_BUG.search(line):
                    r["oops_bug"] = True
                    r["lines"]["oops_bug"] = line
                m = RE_TASKSTACK.search(line)
                if m:
                    r["taskstack"].append((m.group(1), m.group(2)))
                    r["lines"].setdefault("taskstack", line)
    except OSError as e:
        r["error"] = str(e)
    return r


def classify(r):
    """Score the log.  Returns (severity, [reason, ...]).

    Severity: HIGH  -> the walk provably reached rtmutex internals with a bad
                       pointer; this is exploitation, not a random crash.
              MEDIUM-> rtmutex frames present but the crash landed elsewhere.
              LOW   -> only the address-disclosure combination.
              none  -> nothing.
    """
    why = []
    high = False
    medium = False
    low = False

    pc, lr = r["pc"], r["lr"]

    # B: the integrity assertion in rt_mutex_top_waiter().
    if r["oops_bug"] and pc and pc[0] == "rt_mutex_adjust_prio_chain" and pc[1] == ASSERT_OFF:
        high = True
        why.append("BUG_ON(w->lock != lock) at rt_mutex_adjust_prio_chain+0x4d8 "
                   "(rtmutex_common.h:69) -- forged waiter reached the walk")

    # A: dangling-waiter dereference inside the rtmutex chain walk.
    if pc and pc[0] == "_raw_spin_trylock" and lr and lr[0] == "rt_mutex_adjust_prio_chain":
        high = True
        why.append("PC %s+0x%x with LR %s+0x%x -- waiter->lock dereference"
                   % (pc[0], pc[1], lr[0], lr[1]))
    elif pc and pc[0] == "rt_mutex_adjust_prio_chain":
        medium = True
        why.append("crash inside rt_mutex_adjust_prio_chain+0x%x" % pc[1])

    # Any rtmutex frame at all is worth noting.
    if not (high or medium):
        syms = [s for s in r["trace_hits"] if "rt_mutex" in s]
        if syms:
            medium = True
            why.append("rt_mutex frame present in crash output")

    # Faulting address that looks attacker-chosen rather than a wild kernel
    # pointer: small, or a recognisable poison value.
    for a in r["paging"]:
        if a < 0x10000 or (a >> 32) == 0xDEAD or a == 0 or a & 0xFFFFFFFF == 0xDEAD0000:
            why.append("faulting address %#x looks attacker-supplied" % a)
            medium = medium or high
            break

    # Address disclosure while handling a user fault.
    if r["taskstack"]:
        low = True
        why.append("prints task/stack kernel addresses during a user fault "
                   "(print-fatal-signals / exception-trace enabled)")

    sev = "HIGH" if high else ("MEDIUM" if medium else ("LOW" if low else None))
    return sev, why


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--quiet", action="store_true",
                    help="print only the verdict line per file")
    ap.add_argument("--min", choices=["LOW", "MEDIUM", "HIGH"], default="MEDIUM",
                    help="minimum severity to report (default MEDIUM)")
    args = ap.parse_args()

    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    floor = order[args.min]
    hits = 0
    for path in args.logs:
        if not os.path.isfile(path):
            continue
        r = scan(path)
        if "error" in r:
            print("%s: cannot read (%s)" % (path, r["error"]))
            continue
        sev, why = classify(r)
        if sev is None:
            if not args.quiet:
                print("%-40s clean" % os.path.basename(path))
            continue
        if order[sev] < floor:
            continue
        hits += 1
        print("%-40s %s" % (os.path.basename(path), sev))
        if not args.quiet:
            for w in why:
                print("    - %s" % w)
            for k in ("pc", "lr", "oops_bug", "paging", "taskstack"):
                if k in r["lines"]:
                    print("      %s" % r["lines"][k])
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
