#!/usr/bin/env python3
"""Disassemble a VA range of the HMA-AL00 kernel Image (raw arm64 Image,
file offset 0 == link-time _text 0xffffff8008080000) with kallsyms annotations.

Usage: devdis.py <hex_va> [hex_len] [--start-va X] [--n]
"""
import re, subprocess, sys

BASE = 0xffffff8008080000
IMG = 'work/ota/Image-hma'
KS = 'work/ota/Image-hma.kallsyms'
OBJ = '/usr/bin/aarch64-linux-gnu-objdump'
OUT = 'work/diag/stackcalc/_d.bin'


def load_ks():
    m = {}
    for line in open(KS, errors='replace'):
        p = line.split()
        if len(p) >= 3:
            try:
                m[int(p[0], 16)] = p[2]
            except ValueError:
                pass
    return m


def sym(m, a):
    return m.get(a, '')


def dis(va, length):
    off = va - BASE
    if off < 0:
        raise SystemExit('VA below _text')
    with open(IMG, 'rb') as f:
        f.seek(off)
        d = f.read(length)
    open(OUT, 'wb').write(d)
    out = subprocess.run([OBJ, '-D', '-b', 'binary', '-m', 'aarch64',
                          '-M', 'no-aliases', '--adjust-vma=%#x' % va, OUT],
                         capture_output=True, text=True).stdout
    lines = []
    for l in out.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$', l)
        if m:
            lines.append((int(m.group(1), 16), m.group(2).strip(), m.group(3)))
    return lines


def main():
    va = int(sys.argv[1], 16)
    ln = int(sys.argv[2], 16) if len(sys.argv) > 2 and not sys.argv[2].startswith('-') else 0x100
    m = load_ks()
    for a, raw, txt in dis(va, ln):
        extra = ''
        mm = re.search(r'\b(b|bl|b\.eq|b\.ne|b\.hi|b\.ls|b\.cs|b\.cc|b\.mi|b\.pl|b\.vs|b\.vc|b\.gt|b\.le|cbz|cbnz|tbz|tbnz)\s+([0-9a-fx]+)', txt)
        if mm:
            t = mm.group(2)
            try:
                tv = int(t, 16)
                if sym(m, tv):
                    extra = '  ; -> ' + sym(m, tv)
            except ValueError:
                pass
        print('%09x  %-22s %s%s' % (a, raw, txt, extra))


if __name__ == '__main__':
    main()
