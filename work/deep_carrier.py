#!/usr/bin/env python3
"""Multi-level scan: find any copy_from_user reaching stack depth ~0x300.

Round 11 scanned only one call level deep.  A deeper callee can easily add the
missing 0x100..0x300 of frame, so this walks the call graph to depth 4.

depth(site) = sum(frames of callers) + frame(containing fn) - sp_offset
"""
import re, subprocess, sys
from functools import lru_cache

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb-objdump"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"
SYSMAP = f"{ROOT}/build/System.map"
TARGET = 0x2d0
TOL = 0x20
MAXDEPTH = 4

sym = {}
for line in open(SYSMAP, errors="replace"):
    p = line.split()
    if len(p) >= 3:
        sym.setdefault(p[2], int(p[0], 16))
addrs = sorted(set(sym.values()))

def next_addr(a):
    lo, hi = 0, len(addrs) - 1
    r = a + 0x2000
    while lo <= hi:
        m = (lo + hi) // 2
        if addrs[m] <= a: lo = m + 1
        else: r = addrs[m]; hi = m - 1
    return r

FRAME = re.compile(r"stp\s+x29, x30, \[sp, #-(0x[0-9a-f]+|\d+)\]")
SUBSP = re.compile(r"sub\s+sp, sp, #(0x[0-9a-f]+|\d+)")
BL = re.compile(r"\sbl\s+[0-9a-f]+ <([^>]+)>")
ADDX0 = re.compile(r"add\s+x0, sp, #(0x[0-9a-f]+|\d+)")

@lru_cache(maxsize=None)
def body(a):
    return subprocess.run([OD, "-d", f"--start-address={a}", f"--stop-address={next_addr(a)}", VMLINUX],
                          capture_output=True, text=True).stdout

@lru_cache(maxsize=None)
def frame(a):
    t = body(a)
    m = FRAME.search(t) or SUBSP.search(t)
    return int(m.group(1), 0) if m else 0

@lru_cache(maxsize=None)
def sites(a):
    """(copy_depth_self, callee_name) list for function at a."""
    t = body(a)
    f = frame(a)
    out = []
    last = None
    calls = []
    for ln in t.splitlines():
        m = ADDX0.search(ln)
        if m: last = int(m.group(1), 0)
        if "__arch_copy_from_user" in ln and "bl" in ln and last is not None:
            out.append(("SELF", f - last))
        b = BL.search(ln)
        if b:
            calls.append(b.group(1))
    return out, calls, f

def walk(a, depth, accum, seen, path):
    if depth > MAXDEPTH or a in seen:
        return
    seen = seen | {a}
    selfs, calls, f = sites(a)
    for kind, d in selfs:
        total = accum + d
        if abs(total - TARGET) <= TOL:
            print(f"  depth=0x{total:03x}  via {' > '.join(path)}")
    if depth == MAXDEPTH:
        return
    for cn in calls:
        ca = sym.get(cn)
        if not ca or cn.startswith("__arch") or "copy_" in cn:
            continue
        walk(ca, depth + 1, accum + f, seen, path + [cn])

print(f"multi-level scan, target depth 0x{TARGET:x} +/- 0x{TOL:x}, max depth {MAXDEPTH}")
print("(only SyS_ entry points that reach __arch_copy_from_user)\n")

syscalls = [(n, a) for n, a in sym.items() if n.startswith("SyS_")]
found = 0
for n, a in syscalls:
    selfs, _, _ = sites(a)
    if not selfs:
        # still could reach via callee; do a cheap probe
        pass
    before = 0
    walk(a, 0, 0, frozenset(), [n])
print("\ndone")
