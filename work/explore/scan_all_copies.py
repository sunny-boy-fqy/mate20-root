#!/usr/bin/env python3
"""Find EVERY function that copies user data into a deep stack buffer.

The earlier scanners had two blind spots:
  1. they only matched `add x0, sp, #N` immediately before the call, missing
     `mov x0, x19` where x19 was loaded from sp;
  2. they followed only direct `bl` calls, so driver ioctl handlers reached
     through function pointers were never seen.

This scans the whole kernel: for each function, work out the deepest stack
buffer that is passed to __arch_copy_from_user, as (frame - sp_offset).
A function with a large frame and a copy near the bottom of that frame can
reach depth 0x2d0 even with shallow callers.
"""
import re, subprocess, sys, os

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"
TARGET = 0x2d0
TOL = 0x40

def main():
    # one big disassembly, parsed in a single pass (much faster than per-symbol)
    p = subprocess.run([OD, "-d", "--no-show-raw-insn", VMLINUX],
                       capture_output=True, text=True)
    cur = None
    frame = 0
    sp_regs = {}       # reg -> offset from sp (None if not sp-derived)
    hits = []
    for ln in p.stdout.splitlines():
        m = re.match(r"^([0-9a-f]+) <([^>]+)>:", ln)
        if m:
            cur = m.group(2)
            frame = 0
            sp_regs = {}
            continue
        if cur is None:
            continue
        fm = re.search(r"stp\s+x29, x30, \[sp, #-(0x[0-9a-f]+|\d+)\]", ln)
        if fm and frame == 0:
            frame = int(fm.group(1), 0); continue
        sm = re.search(r"sub\s+sp, sp, #(0x[0-9a-f]+|\d+)", ln)
        if sm and frame == 0:
            frame = int(sm.group(1), 0); continue
        am = re.search(r"add\s+(x\d+), sp, #(0x[0-9a-f]+|\d+)", ln)
        if am:
            sp_regs[am.group(1)] = int(am.group(2), 0); continue
        mm = re.search(r"mov\s+(x\d+), (x\d+)", ln)
        if mm:
            sp_regs[mm.group(1)] = sp_regs.get(mm.group(2))
            continue
        # `mov x0, xN` and the call are on separate lines, so keep the last
        # value written into x0 and use it when the call appears.
        if re.search(r"^(add|mov)\s+x0,", ln) or re.search(r"\b(add|mov)\s+x0,", ln):
            pass
        if "__arch_copy_from_user" in ln:
            off = sp_regs.get("x0")
            if off is not None:
                hits.append((cur, frame, off, frame - off))

    # A buffer at sp+off in a frame of size `fr` starts at depth
    # (fr-off) below entry and extends UP over smaller depths.
    # The waiter is at depth 0x2d0, so any buffer with
    # fr-off >= 0x2d0 is a candidate (its length decides the reach).
    # IMPORTANT: fr-off is the depth *relative to the function*, not to the
    # syscall entry.  Without the caller chain it says nothing.  Report the
    # raw numbers only; use deep_carrier.py for real entry-relative depths.
    pot = sorted({(fn, fr, off, fr - off) for fn, fr, off, d in hits
                 if fr - off >= TARGET}, key=lambda x: x[3])
    print(f"scanned kernel, {len(hits)} stack-buffer copy sites total")
    print(f"functions whose OWN buffer starts >= 0x{TARGET:x} below their sp: {len(pot)}")
    print("NOTE: these are function-relative; add caller frames for entry depth.")
    print("      deep_carrier.py is the authoritative entry-relative scan.\n")
    for fn, fr, off, d in pot[:25]:
        print(f"  {fn:40s} frame=0x{fr:03x} buf=sp+0x{off:x} own_depth=0x{d:03x}")
    deep = sorted({(fn, fr, off, d) for fn, fr, off, d in hits if d >= 0x180},
                  key=lambda x: -x[3])[:20]
    print(f"\n--- deepest self-depths overall (top 20) ---")
    for fn, fr, off, d in deep:
        print(f"  {fn:40s} frame=0x{fr:03x} buf=sp+0x{off:x} self_depth=0x{d:03x}")

main()
