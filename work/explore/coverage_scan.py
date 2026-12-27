#!/usr/bin/env python3
"""Find copy sites that actually COVER the waiter at entry-depth 0x2d0.

Correct coverage condition, for a buffer starting at address A with length L
and the syscall entry at address E (waiter at E-0x2d0):

    A <= E-0x2d0 < A+L
<=> depth_start >= 0x2d0  AND  depth_start - L < 0x2d0

Earlier scans only checked the first half, so long buffers starting *shallower*
than the waiter were never considered.  This one evaluates both halves using
the immediate copy length when the compiler emitted one.
"""
import re, subprocess

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"
TARGET = 0x2d0

def main():
    p = subprocess.run([OD, "-d", "--no-show-raw-insn", VMLINUX],
                       capture_output=True, text=True)
    cur, frame = None, 0
    regs = {}          # reg -> sp offset
    length = None      # last immediate written to x2
    hits = []
    for ln in p.stdout.splitlines():
        m = re.match(r"^([0-9a-f]+) <([^>]+)>:", ln)
        if m:
            cur, frame, regs, length = m.group(2), 0, {}, None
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
            regs[am.group(1)] = int(am.group(2), 0); continue
        mm = re.search(r"mov\s+(x\d+), (x\d+)\s*$", ln)
        if mm:
            regs[mm.group(1)] = regs.get(mm.group(2)); continue
        lm = re.search(r"mov\s+x2, #(0x[0-9a-f]+|\d+)", ln)
        if lm:
            length = int(lm.group(1), 0); continue
        if "__arch_copy_from_user" in ln:
            off = regs.get("x0")
            if off is not None and length is not None and frame:
                hits.append((cur, frame, off, length))
            length = None

    print(f"copy sites with BOTH sp-dest and immediate length: {len(hits)}")
    # own-relative coverage: does [frame-off-L, frame-off] contain 0x2d0 - caller?
    best = []
    for fn, fr, off, L in hits:
        depth = fr - off
        # if this function is called directly by a SyS_ with frame F, entry depth
        # is F + depth.  Report the caller-frame budget it would need.
        need = TARGET - depth          # caller frames required
        if -L < need <= 0:
            best.append((fn, fr, off, L, depth, need))
    best.sort(key=lambda x: -x[5])
    print(f"sites that cover 0x2d0 when called with 0 <= caller_frames <= {0}: {len(best)}\n")
    for fn, fr, off, L, d, need in best[:20]:
        print(f"  {fn:38s} frame=0x{fr:03x} sp+0x{off:x} L=0x{L:03x} "
              f"own_depth=0x{d:03x} needs caller=0x{-need:03x}")

    # relax: allow a caller frame window
    print("\n--- with caller-frame budget up to 0x120 (realistic SyS_ + one level) ---")
    loose = []
    for fn, fr, off, L in hits:
        depth = fr - off
        need = TARGET - depth
        if -L < need <= 0 and -need <= 0x120:
            loose.append((fn, fr, off, L, depth, need))
    loose.sort(key=lambda x: -x[5])
    for fn, fr, off, L, d, need in loose[:20]:
        print(f"  {fn:38s} frame=0x{fr:03x} sp+0x{off:x} L=0x{L:03x} "
              f"own_depth=0x{d:03x} needs caller=0x{-need:03x}")

main()
