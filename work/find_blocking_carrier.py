#!/usr/bin/env python3
"""Find syscall paths that copy user bytes onto the stack AND THEN BLOCK.

Round 19 established the requirement: a usable carrier must
  (a) copy_from_user into a stack buffer at depth ~0x2d0 from the syscall entry,
  (b) keep that frame ALIVE until the walk runs, i.e. block after the copy.

ppoll satisfies (b) not (a); erecovery satisfies (a) not (b).
This scores every sycall entry on both.

Depth is entry-relative: sum of frames along the direct call chain.
"""
import re, subprocess
from functools import lru_cache

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"
TARGET = 0x2d0
MAXDEPTH = 5

sym = {}
for line in open(f"{ROOT}/build/System.map", errors="replace"):
    p = line.split()
    if len(p) >= 3:
        sym.setdefault(p[2], int(p[0], 16))
addrs = sorted(set(sym.values()))

def nxt(a):
    lo, hi = 0, len(addrs) - 1
    r = a + 0x3000
    while lo <= hi:
        m = (lo + hi) // 2
        if addrs[m] <= a: lo = m + 1
        else: r = addrs[m]; hi = m - 1
    return r

FRAME = re.compile(r"stp\s+x29, x30, \[sp, #-(0x[0-9a-f]+|\d+)\]")
SUBSP = re.compile(r"sub\s+sp, sp, #(0x[0-9a-f]+|\d+)")
BL = re.compile(r"bl\s+[0-9a-f]+ <([^>]+)>")
ADDX0 = re.compile(r"add\s+x0, sp, #(0x[0-9a-f]+|\d+)")
MOVX0 = re.compile(r"mov\s+x0, (x\d+)")
ADDR = re.compile(r"add\s+(x\d+), sp, #(0x[0-9a-f]+|\d+)")

BLOCKERS = ("mutex_lock", "wait_event", "wait_for_completion", "schedule",
            "down_read", "down_write", "sock_lock", "lock_sock", "msleep",
            "rt_mutex_lock", "mutex_lock_interruptible", "wait_woken",
            "schedule_timeout", "io_schedule", "sync_inode", "__wait_on_bit")

@lru_cache(maxsize=None)
def body(a):
    return subprocess.run([OD, "-d", "--no-show-raw-insn",
                           f"--start-address={a}", f"--stop-address={nxt(a)}", VMLINUX],
                          capture_output=True, text=True).stdout

@lru_cache(maxsize=None)
def frame(a):
    t = body(a)
    m = FRAME.search(t) or SUBSP.search(t)
    return int(m.group(1), 0) if m else 0

@lru_cache(maxsize=None)
def info(a):
    """(copy_offsets:set, callees:tuple, has_block_after_copy:bool)"""
    t = body(a)
    regs, offs, callees = {}, set(), []
    copy_seen = False
    blocks_after = False
    for ln in t.splitlines():
        am = ADDR.search(ln)
        if am: regs[am.group(1)] = int(am.group(2), 0)
        mm = MOVX0.search(ln)
        if mm and regs.get(mm.group(1)) is not None:
            regs["x0"] = regs[mm.group(1)]
        b = BL.search(ln)
        if b:
            name = b.group(1)
            callees.append(name)
            if copy_seen and any(k in name for k in BLOCKERS):
                blocks_after = True
        if "__arch_copy_from_user" in ln:
            copy_seen = True
            o = regs.get("x0")
            if o is not None:
                offs.add(o)
    return frozenset(offs), tuple(callees), blocks_after

def walk(a, depth, accum, seen, path, out):
    if depth > MAXDEPTH:
        return
    offs, callees, blocks = info(a)
    f = frame(a)
    for o in offs:
        d = accum + f - o
        # a 1288-byte-ish buffer can reach back 0x500, so accept a window
        if 0x1d0 <= d <= 0x800:
            out.append((d, blocks, " > ".join(path)))
    if blocks and offs:
        return
    for cn in callees:
        ca = sym.get(cn)
        if not ca or cn.startswith("__arch") or "copy" in cn:
            continue
        walk(ca, depth + 1, accum + f, seen | {a}, path + [cn], out)

rows = []
for n, a in sym.items():
    if not n.startswith("SyS_"):
        continue
    out = []
    walk(a, 0, 0, frozenset(), [n], out)
    for d, blocks, path in out:
        rows.append((abs(d - TARGET), d, blocks, path))

rows.sort()
print(f"candidates with a stack copy at depth 0x1d0..0x800 from a SyS_ entry:")
print(f"{'dist':>6s} {'depth':>7s} blocks {'path'}")
seen = set()
for dist, d, blocks, path in rows[:40]:
    k = (path, d)
    if k in seen: continue
    seen.add(k)
    mark = "YES  " if blocks else "no   "
    print(f"0x{dist:04x} 0x{d:05x} {mark} {path[:100]}")
