#!/usr/bin/env python3
"""Host-side GDB helper for R6 QEMU forced fail-closed tests.

Usage: r6-forced-gdb.py <log> <action>
  action: H | ISO | PCPHIGH | FREEAREA
Waits for the exploit's [r6-test] point marker in <log>, parses the runtime
KASLR slide from the boot "Virtual kernel memory layout" .text line, then
attaches to QEMU's gdbstub (:1247) and performs the requested kernel-memory
inspection/modification.  QEMU must have been started with QEMU_DEBUG=1.
"""
import os
import re
import subprocess
import sys
import time

ROOT = "/home/fangqiyu/projects/mate20-root"
GDB = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
SYSMAP = f"{ROOT}/build/System.map"


def sym(name):
    with open(SYSMAP) as f:
        for line in f:
            p = line.split()
            if len(p) >= 3 and p[2] == name:
                return int(p[0], 16)
    raise SystemExit(f"symbol {name} missing from System.map")


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("H", "ISO", "PCPHIGH", "FREEAREA", "FRAGFALLBACK"):
        raise SystemExit(__doc__)
    log, action = sys.argv[1], sys.argv[2]
    marker = None
    text = None
    early = None
    deadline = time.time() + 2400
    while time.time() < deadline:
        try:
            data = open(log, "rb").read().decode("utf-8", "replace")
        except FileNotFoundError:
            data = ""
        m = re.search(r"\[r6-test\] point=(\S+) mode=(\S+) S=(0x[0-9a-fA-F]+)", data)
        if m:
            marker = m
        t = re.search(r"\.text\s*:\s*(0x[0-9a-fA-F]+)", data)
        if t:
            text = int(t.group(1), 16)
        e = re.search(r"r6-early:.*?\bhigh=(\d+)", data)
        if e:
            early = int(e.group(1))
        if marker and text:
            break
        time.sleep(2)
    if not marker or not text:
        raise SystemExit("timeout waiting for marker/.text in log")
    point, mode, S = marker.group(1), marker.group(2), int(marker.group(3), 16)
    link_text = sym("_text")
    slide = text - link_text
    memstart = sym("memstart_addr") + slide
    mem_section = sym("mem_section") + slide
    contig = sym("contig_page_data") + slide
    peroff = sym("__per_cpu_offset") + slide
    PAGE_OFFSET = 0xffffffc000000000
    cmds = [
        "set pagination off",
        "set confirm off",
        "set height 0",
        "target remote :1247",
        f"set $slide = {slide:#x}",
        f"set $S = {S:#x}",
    ]
    if action in ("H", "ISO"):
        mt = 4 if action == "H" else 5
        cmds += [
            f"set $ms = *(unsigned long long*)({memstart:#x})",
            f"set $phys = (($S & ~{PAGE_OFFSET:#x}ULL) + $ms)",
            "set $pfn = $phys >> 12",
            "set $sec = $pfn >> 18",
            "set $idx = $pfn & 0x3ffff",
            "set $bitidx = (($idx >> 10) * 4)",
            "set $wordidx = $bitidx >> 6",
            "set $wbit = $bitidx & 63",
            f"set $msec = *(unsigned long long*)({mem_section:#x})",
            "set $root = *(unsigned long long*)($msec + ($sec >> 8)*8)",
            "set $sens = $root + ($sec & 255)*16",
            "set $pbf = *(unsigned long long*)($sens + 8)",
            "set $word = *(unsigned long long*)($pbf + $wordidx*8)",
            "set $shift = 63 - ($wbit + 2)",
            "set $mask = 7ULL << $shift",
            "set $oldmt = ($word >> $shift) & 7",
            f"set $new = ($word & ~$mask) | ({mt}ULL << $shift)",
            "set *(unsigned long long*)($pbf + $wordidx*8) = $new",
            "printf \"[gdb-force] S=%#lx memstart=%#lx pfn=%#lx sec=%#lx "
            "pbf=%#lx wordidx=%ld wbit=%ld oldmt=%ld newmt=%ld\\n\", "
            f"$S, $ms, $pfn, $sec, $pbf, $wordidx, $wbit, $oldmt, {mt}",
        ]
        cmds.append(f"set $zone = {contig:#x}")
        cmds.append("printf \"[gdb-force] zone=%#lx highatomic=%lu\\n\", "
                    "$zone, *(unsigned long long*)($zone + 0x18)")
        for o in range(3, 11):
            base = 0x80 + o * 0x68
            cmds.append(
                f"printf \"[gdb-force] fa[{o}] empty U=%d M=%d R=%d H=%d "
                "C=%d I=%d nr_free=%lu\\n\", "
                f"*(unsigned long long*)($zone+{base}+0*16) == "
                f"(unsigned long long)($zone+{base}+0*16), "
                f"*(unsigned long long*)($zone+{base}+1*16) == "
                f"(unsigned long long)($zone+{base}+1*16), "
                f"*(unsigned long long*)($zone+{base}+2*16) == "
                f"(unsigned long long)($zone+{base}+2*16), "
                f"*(unsigned long long*)($zone+{base}+4*16) == "
                f"(unsigned long long)($zone+{base}+4*16), "
                f"*(unsigned long long*)($zone+{base}+3*16) == "
                f"(unsigned long long)($zone+{base}+3*16), "
                f"*(unsigned long long*)($zone+{base}+5*16) == "
                f"(unsigned long long)($zone+{base}+5*16), "
                f"*(unsigned long long*)($zone+{base}+0x60)"
            )
    elif action == "PCPHIGH":
        want = early if early is not None else 0
        cmds += [
            f"set $zone = {contig:#x}",
            "set $pageset = *(unsigned long long*)($zone + 64)",
            f"set $per2 = *(unsigned long long*)({peroff:#x} + 2*8)",
            "set $pcp2 = $pageset + $per2",
            "printf \"[gdb-force] zone=%#lx pageset=%#lx per2=%#lx pcp2=%#lx "
            "count=%d high=%d batch=%d\\n\", $zone, $pageset, $per2, $pcp2, "
            "*(int*)$pcp2, *(int*)($pcp2+4), *(int*)($pcp2+8)",
            "set $hi = *(int*)($pcp2+4)",
            f"printf \"[gdb-force] log_high=%d\\n\", {want}",
            "set *(int*)$pcp2 = $hi - 1",
            "printf \"[gdb-force] pcp2 count set to high-1=%d\\n\", $hi - 1",
        ]
    elif action == "FRAGFALLBACK":
        apn = sym("__alloc_pages_nodemask") + slide
        # Stop in the sleeping exploit's preclose pause, arm a hardware
        # breakpoint for the capture frag order-3 alloc, force it to return
        # NULL (leaving the 8x order-0 fallback to run), then let the guest
        # proceed until the post-send PCP delta check aborts.
        cmds += [
            f"hbreak *{apn:#x} if $w1 == 3",
            "commands",
            "silent",
            "printf \"[gdb-force] FRAGFALLBACK intercepted order-3 "
            "__alloc_pages_nodemask -> forcing NULL\\n\"",
            "set $x0 = 0",
            "set $pc = $x30",
            "continue",
            "end",
            "continue",
        ]
        # do not detach here; connection drops when QEMU is stopped on abort
        cmds += []
    else:  # FREEAREA
        cmds += [
            f"set $zone = {contig:#x}",
            "printf \"[gdb-force] zone=%#lx highatomic=%lu\\n\", $zone, "
            "*(unsigned long long*)($zone + 0x18)",
        ]
        for o in range(3, 11):
            base = 0x80 + o * 0x68
            cmds.append(
                f"printf \"[gdb-force] fa[{o}] empty U=%d M=%d R=%d H=%d "
                "C=%d I=%d nr_free=%lu\\n\", "
                f"*(unsigned long long*)($zone+{base}+0*16) == "
                f"(unsigned long long)($zone+{base}+0*16), "
                f"*(unsigned long long*)($zone+{base}+1*16) == "
                f"(unsigned long long)($zone+{base}+1*16), "
                f"*(unsigned long long*)($zone+{base}+2*16) == "
                f"(unsigned long long)($zone+{base}+2*16), "
                f"*(unsigned long long*)($zone+{base}+4*16) == "
                f"(unsigned long long)($zone+{base}+4*16), "
                f"*(unsigned long long*)($zone+{base}+3*16) == "
                f"(unsigned long long)($zone+{base}+3*16), "
                f"*(unsigned long long*)($zone+{base}+5*16) == "
                f"(unsigned long long)($zone+{base}+5*16), "
                f"*(unsigned long long*)($zone+{base}+0x60)"
            )
    if action != "FRAGFALLBACK":
        cmds += ["detach", "quit"]
    cmd_path = "/tmp/r6-forced.gdb"
    open(cmd_path, "w").write("\n".join(cmds) + "\n")
    print(f"[*] marker point={point} mode={mode} S={S:#x} slide={slide:#x} action={action}")
    r = subprocess.run([GDB, "-batch", "-x", cmd_path],
                       capture_output=True, text=True, timeout=120)
    print(r.stdout)
    if r.stderr:
        print(r.stderr, file=sys.stderr)
    if r.returncode != 0:
        raise SystemExit(r.returncode)


if __name__ == "__main__":
    main()
