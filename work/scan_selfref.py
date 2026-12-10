#!/usr/bin/env python3
"""Find static kernel objects whose contents form a usable two-level chain.

We need, for some A inside a section we know the address of:

    P = *(u64 *)(A + 0x10)        must be a mapped kernel address
    Q = *(u64 *)(P + 0x38)        must be a mapped kernel address

and ideally P or Q equals A (self-reference), because then the chain closes on
data we can reason about without knowing any runtime address.

This scans .data/.bss for self-referential pairs specifically, which the earlier
scanner (work/scan_deref.py, which required BOTH hops to be valid kernel
pointers AND [Q] readable) reported zero of.  Here we relax to: P must be
inside the same section (so we can read it), and report whether Q lands in a
known section too.
"""
import struct
import subprocess
import sys

VMLINUX = "build/kout-arm64/vmlinux"


def sections():
    out = subprocess.run(["readelf", "-SW", VMLINUX],
                         capture_output=True, text=True).stdout
    secs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 7 or not parts[0].startswith("["):
            continue
        try:
            if parts[1].startswith("]"):
                name, addr, off, size = parts[2], parts[4], parts[5], parts[6]
            else:
                name, addr, off, size = parts[1], parts[3], parts[4], parts[5]
            secs.append((name, int(addr, 16), int(off, 16), int(size, 16)))
        except (ValueError, IndexError):
            continue
    return secs


def main():
    secs = sections()
    data = open(VMLINUX, "rb").read()

    def v2o(va):
        for name, addr, off, size in secs:
            if addr and size and addr <= va < addr + size:
                return off + (va - addr)
        return None

    def sec_of(va):
        for name, addr, off, size in secs:
            if addr and addr <= va < addr + size:
                return name
        return None

    targets = [s for s in secs if s[0] in (".data", ".bss", ".rodata")]
    found = []
    selfref = []

    for name, addr, off, size in targets:
        for delta in range(0, max(0, size - 0x18), 8):
            a = addr + delta
            o = v2o(a + 0x10)
            if o is None or o + 8 > len(data):
                continue
            p = struct.unpack_from("<Q", data, o)[0]
            ps = sec_of(p)
            if ps is None:
                continue
            # hop 2
            o2 = v2o(p + 0x38)
            if o2 is None or o2 + 8 > len(data):
                continue
            q = struct.unpack_from("<Q", data, o2)[0]
            qs = sec_of(q)
            if qs is None:
                continue
            found.append((a, name, p, ps, q, qs))
            if p == a or q == a or p == q:
                selfref.append((a, name, p, ps, q, qs))

    print("usable two-level chains in static data: %d" % len(found))
    for a, an, p, ps, q, qs in found[:20]:
        print("  A=%#x (%s) P=%#x (%s) Q=%#x (%s)" % (a, an, p, ps, q, qs))

    print()
    print("of which self-referential: %d" % len(selfref))
    for a, an, p, ps, q, qs in selfref[:20]:
        print("  A=%#x (%s) P=%#x (%s) Q=%#x (%s)" % (a, an, p, ps, q, qs))


if __name__ == "__main__":
    sys.exit(main())
