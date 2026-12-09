#!/usr/bin/env python3
"""Enumerate driver copy sites reachable via file_operations / ioctl tables.

Direct `bl` walking cannot see ioctl handlers (reached through a struct of
function pointers).  This builds the set of functions referenced from
fops/ioctl-ish data, then reports each function's own stack-copy depth and
whether it blocks after the copy.  Entry depth is then
    (SyS_ioctl 0x40) + (do_vfs_ioctl 0x90) + (handler frames)
which for a single-level ioctl is 0xd0 + handler_own_depth.
"""
import re, subprocess, sys

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"
TARGET = 0x2d0
IOCTL_PREFIX = 0xd0          # SyS_ioctl + do_vfs_ioctl

sym, rev = {}, {}
for line in open(f"{ROOT}/build/System.map", errors="replace"):
    p = line.split()
    if len(p) >= 3:
        sym.setdefault(p[2], int(p[0], 16))

p = subprocess.run([OD, "-d", "--no-show-raw-insn", VMLINUX],
                   capture_output=True, text=True)
cur, frame = None, 0
regs, offs, blockers = {}, [], []
rows = []
after_copy = False
for ln in p.stdout.splitlines():
    m = re.match(r"^([0-9a-f]+) <([^>]+)>:", ln)
    if m:
        if cur and offs:
            rows.append((cur, frame, tuple(sorted(set(offs))), tuple(sorted(set(blockers))), after_copy))
        cur, frame, regs, offs, blockers, after_copy = m.group(2), 0, {}, [], [], False
        continue
    if cur is None: continue
    fm = re.search(r"stp\s+x29, x30, \[sp, #-(0x[0-9a-f]+|\d+)\]", ln)
    if fm and frame == 0:
        frame = int(fm.group(1), 0); continue
    sm = re.search(r"sub\s+sp, sp, #(0x[0-9a-f]+|\d+)", ln)
    if sm and frame == 0:
        frame = int(sm.group(1), 0); continue
    am = re.search(r"add\s+(x\d+), sp, #(0x[0-9a-f]+|\d+)", ln)
    if am:
        regs[am.group(1)] = int(am.group(2), 0); continue
    mm = re.search(r"mov\s+x0, (x\d+)", ln)
    if mm and regs.get(mm.group(1)) is not None:
        regs["x0"] = regs[mm.group(1)]
    if "__arch_copy_from_user" in ln:
        o = regs.get("x0")
        if o is not None: offs.append(o)
        after_copy = True
        continue
    b = re.search(r"bl\s+[0-9a-f]+ <([^>]+)>", ln)
    if b and after_copy:
        blockers.append(b.group(1))
if cur and offs:
    rows.append((cur, frame, tuple(sorted(set(offs))), tuple(sorted(set(blockers))), after_copy))

# functions whose name looks ioctl/write/procfs-handler-ish are likely fops targets
CAND = re.compile(r"(ioctl|_write$|_show$|_store$|compat)")
print(f"{'function':44s} {'frame':>6s} {'own':>6s} {'entry(d0+own)':>14s} {'blocks after copy'}")
print("-"*110)
out = []
for fn, fr, offs, bl, ac in rows:
    if not CAND.search(fn): continue
    for o in offs:
        own = fr - o
        entry = IOCTL_PREFIX + own
        # coverage: buffer spans [entry-L, entry]; we do not know L, so report
        # whether its START is below the waiter (needed) and its reach upward
        if entry >= TARGET:
            out.append((abs(entry - TARGET), fn, fr, own, entry, bl))
out.sort()
for dist, fn, fr, own, entry, bl in out[:30]:
    mark = "YES " + ",".join(bl[:2]) if bl else "no"
    print(f"{fn:44s} 0x{fr:03x} 0x{own:03x} 0x{entry:06x}      {mark[:60]}")
