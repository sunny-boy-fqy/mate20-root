#!/usr/bin/env python3
"""Offline cross-check of leaked 'mm' pointers against each boot's own
kernel-printed virtual memory layout (work/logs/*.log).

Reads ONLY host-side log files; no device, no QEMU.

For every log it extracts:
  * the kernel's "Virtual kernel memory layout" block (direct map base, vmalloc,
    prmem, vmemmap, .text ...)  -- printed by the guest kernel itself at boot
  * every leaked kernel pointer candidate ([ks] MM_LEAKED, [gl] live child mm,
    [leak] mm/S, [gl] page S)
and classifies each candidate: which mapping region contains it, and (if in the
direct map) the physical address it aliases.
"""
import glob
import re
import sys

PAGE_OFFSET = 0xFFFFFFC000000000
VMEMMAP_START = PAGE_OFFSET - (1 << 32)  # VMEMMAP_SIZE = 1<<32 for VA_BITS=39
RAM_BASE_GUESS = 0x40000000

RANGE = r"0x([0-9a-fA-F]+) - 0x([0-9a-fA-F]+)"


def parse_ranges(text):
    out = {}
    for key, pat in [
        ("modules", r"modules\s*:\s*" + RANGE),
        ("vmalloc", r"vmalloc\s*:\s*" + RANGE),
        ("prmem", r"prmem\s*:\s*" + RANGE),
        ("fixed", r"fixed\s*:\s*" + RANGE),
        ("pci", r"PCI I/O\s*:\s*" + RANGE),
        ("memory", r"memory\s*:\s*" + RANGE),
        ("text", r"\.text\s*:\s*" + RANGE),
        ("rodata", r"\.rodata\s*:\s*" + RANGE),
        ("init", r"\.init\s*:\s*" + RANGE),
        ("data", r"\.data\s*:\s*" + RANGE),
        ("bss", r"\.bss\s*:\s*" + RANGE),
    ]:
        m = re.search(pat, text)
        if m:
            out[key] = (int(m.group(1), 16), int(m.group(2), 16))
    m = re.search(r"(\d+)\s*:\s*" + RANGE + r"\s*\(\s*\d+ MB actual\)", text)
    m = re.search(RANGE + r"\s*\(\s*\d+ MB actual\)", text)
    if m:
        out["vmemmap_actual"] = (int(m.group(1), 16), int(m.group(2), 16))
    return out


CAND_PATTERNS = [
    ("MM_LEAKED", r"\[ks\] MM_LEAKED=0x([0-9a-fA-F]+)"),
    ("live_mm", r"\[gl\] live child mm=0x([0-9a-fA-F]+)"),
    ("leak_mm", r"\[leak\] mm=0x([0-9a-fA-F]+)"),
    ("leak_S", r"\[leak\] S=0x([0-9a-fA-F]+)"),
    ("gl_page", r"\[gl\] page S=0x([0-9a-fA-F]+)"),
]


def classify(c, lay):
    hits = []
    if "text" in lay and lay["text"][0] <= c < lay["text"][1]:
        hits.append(".text(kernel image)")
    for k in ("rodata", "init", "data", "bss"):
        if k in lay and lay[k][0] <= c < lay[k][1]:
            hits.append("." + k + "(kernel image)")
    if "memory" in lay and lay["memory"][0] <= c < lay["memory"][1]:
        hits.append("DIRECT-MAP")
    if "vmemmap_actual" in lay and lay["vmemmap_actual"][0] <= c < lay["vmemmap_actual"][1]:
        hits.append("vmemmap")
    if "vmalloc" in lay and lay["vmalloc"][0] <= c < lay["vmalloc"][1]:
        hits.append("vmalloc")
    if "prmem" in lay and lay["prmem"][0] <= c < lay["prmem"][1]:
        hits.append("prmem")
    if "fixed" in lay and lay["fixed"][0] <= c < lay["fixed"][1]:
        hits.append("fixed")
    if "pci" in lay and lay["pci"][0] <= c < lay["pci"][1]:
        hits.append("pci-io")
    if "modules" in lay and lay["modules"][0] <= c < lay["modules"][1]:
        hits.append("modules")
    if c >= PAGE_OFFSET and not hits:
        hits.append("linear-half-but-unmapped-hole")
    return hits or ["user-or-other"]


def main():
    files = sys.argv[1:]
    if not files:
        files = sorted(glob.glob("work/logs/gl-cred-r3*.log")) + [
            "work/logs/gl-probeq-r3.log",
            "work/logs/gl-probeq-r10.log",
            "work/logs/gl-unixprobeq-r1.log",
        ]
    print("%-26s %-18s %-18s %-6s %-18s %-10s %-18s %s" % (
        "log", "mem_base", "delta=base-PO", "Gs", "cand", "run", "offset", "region / phys"))
    print("-" * 160)
    for fn in files:
        try:
            text = open(fn, "r", errors="replace").read()
        except OSError:
            continue
        lay = parse_ranges(text)
        base = lay.get("memory", (0, 0))[0]
        delta = base - PAGE_OFFSET if base else None
        vdelta = None
        if "vmemmap_actual" in lay:
            vdelta = (lay["vmemmap_actual"][0] - VMEMMAP_START) << 6
        for label, pat in CAND_PATTERNS:
            for m in re.finditer(pat, text):
                c = int(m.group(1), 16)
                hits = classify(c, lay)
                where = ",".join(hits)
                if "DIRECT-MAP" in hits:
                    off = c - base
                    phys = RAM_BASE_GUESS + off
                    where += " phys=0x%x" % phys
                print("%-26s 0x%-16x 0x%-16s %-6s 0x%-16x %-10s 0x%-16s %s" % (
                    fn.split("/")[-1],
                    base,
                    ("0x%x" % delta) if delta is not None else "?",
                    ("%d" % (delta >> 30)) if delta is not None else "?",
                    c, label,
                    ("0x%x" % (c - base)) if base else "?",
                    where))
        print("  %-24s vmemmap_delta_check=%s  %s" % (
            fn.split("/")[-1],
            ("0x%x" % vdelta) if vdelta is not None else "?",
            "MATCH" if (vdelta is not None and vdelta == delta) else "MISMATCH"))


if __name__ == "__main__":
    main()
