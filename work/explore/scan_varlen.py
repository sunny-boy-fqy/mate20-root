#!/usr/bin/env python3
"""Find stack buffers copied into from user with a VARIABLE length.

The earlier scans required an immediate in x2, so every `copy_from_user(buf,
arg, user_len)` site was silently discarded -- exactly the shape that makes a
useful carrier (attacker chooses the length, so the copy can span any span we
need).  This reports those instead.
"""
import re, subprocess

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
OD = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-objdump"

def main():
    p = subprocess.run([OD, "-d", "--no-show-raw-insn", VMLINUX],
                       capture_output=True, text=True)
    cur, frame = None, 0
    regs, x2src = {}, None
    hits = []
    for ln in p.stdout.splitlines():
        m = re.match(r"^([0-9a-f]+) <([^>]+)>:", ln)
        if m:
            cur, frame, regs, x2src = m.group(2), 0, {}, None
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
        lm = re.search(r"mov\s+x2, #", ln)
        if lm:
            x2src = "imm"; continue
        vm = re.search(r"(mov|ldr|ldp)\s+x2,", ln)
        if vm:
            x2src = "var"; continue
        if "__arch_copy_from_user" in ln:
            off = regs.get("x0")
            if off is not None and x2src == "var" and frame:
                hits.append((cur, frame, off, frame - off))
            x2src = None

    hits.sort(key=lambda x: -x[3])
    print(f"stack-dest copies with VARIABLE length: {len(hits)}\n")
    print("depth>=0x2d0 means the buffer can extend up over the waiter:")
    print(f"{'function':42s} {'frame':>6s} {'buf':>8s} {'own_depth':>10s}")
    for fn, fr, off, d in hits:
        if d >= 0x100:
            print(f"{fn:42s} 0x{fr:03x} sp+0x{off:03x} 0x{d:03x}")

main()
