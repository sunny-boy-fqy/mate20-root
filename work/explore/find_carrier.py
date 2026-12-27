#!/usr/bin/env python3
"""Find a syscall whose copy_from_user reaches stack depth ~0x300 below entry.

We need dest_address == E - 0x300 (the rt_mutex_waiter offset measured by gdb).
For a two-level path  SyS_x -> callee,  depth = frame(SyS_x) + frame(callee)
- dest_offset, all relative to the syscall's entry SP.

Scans every SyS_* in System.map, one level of direct calls deep.
"""
import re, subprocess, sys

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"
SYSMAP = f"{ROOT}/build/System.map"
TARGET = 0x300          # depth we must reach
TOL = 0x400

sym = {}
for line in open(SYSMAP, errors="replace"):
    p = line.split()
    if len(p) >= 3:
        sym.setdefault(p[2], int(p[0], 16))
addrs = sorted(sym.values())

def next_addr(a):
    lo, hi = 0, len(addrs)-1
    while lo <= hi:
        m = (lo+hi)//2
        if addrs[m] <= a: lo = m+1
        else: hi = m-1
    return addrs[lo] if lo < len(addrs) else a + 0x2000

def dis(a, b):
    return subprocess.run([OD, "-d", f"--start-address={a}", f"--stop-address={b}", VMLINUX],
                          capture_output=True, text=True).stdout

FRAME = re.compile(r"stp\s+x29, x30, \[sp, #-(0x[0-9a-f]+|\d+)\]")
SUBSP = re.compile(r"sub\s+sp, sp, #(0x[0-9a-f]+|\d+)")
frame_cache = {}

def frame(a):
    if a in frame_cache: return frame_cache[a]
    t = dis(a, next_addr(a))
    m = FRAME.search(t) or SUBSP.search(t)
    f = int(m.group(1), 0) if m else 0
    frame_cache[a] = f
    return f

def analyze(a, budget=1):
    """Return list of (depth, dest_off, callee_name) for copy_from_user sites."""
    t = dis(a, next_addr(a))
    lines = t.splitlines()
    f = frame(a)
    out = []
    last_add = None
    for i, ln in enumerate(lines):
        m = re.search(r"add\s+x0, sp, #(0x[0-9a-f]+|\d+)", ln)
        if m: last_add = int(m.group(1), 0)
        if "__arch_copy_from_user" in ln and "bl" in ln and last_add is not None:
            out.append((f - last_add, last_add, None))
        if budget > 0 and re.search(r"\sbl\s+[0-9a-f]+ <", ln):
            tm = re.search(r"bl\s+[0-9a-f]+ <([^>]+)>", ln)
            if tm:
                cn = tm.group(1)
                ca = sym.get(cn)
                if ca and not cn.startswith("__arch") and "copy" not in cn:
                    cf = frame(ca)
                    ct = dis(ca, next_addr(ca))
                    cl = ct.splitlines()
                    ladd = None
                    for cl_ln in cl:
                        mm = re.search(r"add\s+x0, sp, #(0x[0-9a-f]+|\d+)", cl_ln)
                        if mm: ladd = int(mm.group(1), 0)
                        if "__arch_copy_from_user" in cl_ln and "bl" in cl_ln and ladd is not None:
                            out.append((f + cf - ladd, ladd, cn))
    return out

hits = []
syscalls = [(n, a) for n, a in sym.items() if n.startswith("SyS_") or n.startswith("sys_")]
for n, a in syscalls:
    try:
        for depth, off, cn in analyze(a, 1):
            if depth >= 0x100:
                hits.append((n, depth, off, cn))
    except Exception:
        pass

hits.sort(key=lambda x: abs(x[1] - TARGET))
print(f"target depth 0x{TARGET:x} (waiter), tolerance 0x{TOL:x}")
print(f"scanned {len(syscalls)} syscalls, {len(hits)} candidates\n")
for n, d, o, cn in hits[:25]:
    print(f"  {n:34s} depth=0x{d:03x} dest=sp+0x{o:x} via {cn or "(self)"}")
