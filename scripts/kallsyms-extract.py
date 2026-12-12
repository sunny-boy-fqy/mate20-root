#!/usr/bin/env python3
"""Recover the compressed kallsyms table from a Linux 4.14 arm64 kernel Image.

    python3 scripts/kallsyms-extract.py <Image> [--text-base 0xffffff8008080000]

Writes `<Image>.kallsyms` in the same "addr type name" shape as System.map, so
the result can be fed straight to scripts/device-run.sh / nm-style tooling.

Why this exists: on the device /proc/kallsyms is denied to uid 2000, and the
only other source of the link-time symbol layout is the kernel image itself.
sesame's tools/extract_rs (ghostlock-extract) implements exactly this idea but
targets the 4.20+/GKI layout, so it refuses this 4.14 image
("no kallsyms table found").  The 4.14 layout is:

    kallsyms_offsets[]      s32 per symbol, relative to kallsyms_relative_base
    kallsyms_relative_base  u64
    kallsyms_num_syms       u32
    kallsyms_names[]        u8 length + 1-byte token indices, per symbol
    kallsyms_markers[]      offset of every 256th name
    kallsyms_token_table[]  256 NUL-terminated fragments
    kallsyms_token_index[]  256 u16 offsets into the token table

Everything is found by structure, not by address, so the same code works on any
4.14 arm64 build (including the vendor one).
"""
import struct
import sys

SYMBOL_TYPES = set("aAbBcCdDeEfFgGiInNpPrRsStTuUvVwW?-_")
ALIGN = 8


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def i32(d, o):
    return struct.unpack_from("<i", d, o)[0]


def u64(d, o):
    return struct.unpack_from("<Q", d, o)[0]


def find_token_tables(d):
    """Yield (table_start, index_start, tokens)."""
    n = len(d)
    q = 0
    while q + 512 <= n:
        if u16(d, q) == 0:
            # cheap monotonic pre-check on the index array
            ok = True
            prev = 0
            for i in range(1, 8):
                v = u16(d, q + 2 * i)
                if v <= prev or v > 0x8000:
                    ok = False
                    break
                prev = v
            if ok:
                idx = [u16(d, q + 2 * i) for i in range(256)]
                if all(idx[i] < idx[i + 1] for i in range(255)):
                    last = idx[255]
                    # the table ends at q; token 255 starts at last, so the
                    # table length is last + len(token255) + 1
                    for extra in range(1, 260):
                        start = q - last - extra
                        if start < 0 or start % ALIGN:
                            continue
                        toks, end = try_parse_tokens(d, start, q)
                        # the table is followed by padding, so allow a small gap
                        if toks is not None and 0 <= q - end <= 256:
                            yield start, q, toks
                            break
        q += ALIGN


def try_parse_tokens(d, start, limit):
    toks = []
    p = start
    for _ in range(256):
        e = d.find(b"\0", p, limit)
        if e < 0 or e - p > 300:
            return None, None
        seg = d[p:e]
        if not seg:
            return None, None
        toks.append(seg.decode("latin1"))
        p = e + 1
    joined = "".join(toks)
    if "_" not in joined:
        return None, None
    return toks, p


def find_markers(d, before):
    """kallsyms_markers: u64 (this build) or u32, non-decreasing, first is 0."""
    for width, fmt in ((8, "<Q"), (4, "<I")):
        for start in range(0, before, ALIGN):
            pass
    # scan backwards in a bounded window: markers sit just below the token table
    best = None
    for start in range(max(0, before - 0x800000), before, ALIGN):
        if u64(d, start) != 0:
            continue
        vals = []
        p = start
        while p + 8 <= before and len(vals) < 4096:
            v = u64(d, p)
            if vals and v < vals[-1]:
                break
            if not vals and v != 0:
                break
            if v > 0x8000000:
                break
            vals.append(v)
            p += 8
        run_end = start + 8 * len(vals)
        # the array ends right before the token table, and its second entry is
        # the byte length of the first 256 names (so it must be nonzero)
        if (len(vals) >= 8 and vals[1] > 0 and before - run_end <= 1024
                and (best is None or len(vals) > len(best[1]))):
            best = (start, vals)
    return best


def decode_names(d, names_start, count, tokens):
    out = []
    p = names_start
    for _ in range(count):
        if p >= len(d):
            return None
        ln = d[p]
        p += 1
        if ln == 0 or p + ln > len(d):
            return None
        s = "".join(tokens[b] for b in d[p:p + ln])
        p += ln
        out.append(s)
    return out, p


def find_names_start(d, markers, tokens, markers_start):
    """The first 256 names must occupy exactly markers[1] bytes."""
    first_len = markers[1] if len(markers) > 1 else None
    if not first_len:
        return None
    for start in range(max(0, markers_start - 0x800000), markers_start):
        if start % 0x100:
            continue
        r = decode_names(d, start, 256, tokens)
        if not r:
            continue
        names, end = r
        if end - start == first_len and names[0][:1] in SYMBOL_TYPES:
            return start
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    text_base = 0xFFFFFF8008080000
    if "--text-base" in sys.argv:
        text_base = int(sys.argv[sys.argv.index("--text-base") + 1], 0)
    d = open(path, "rb").read()
    print(f"[*] image {path} size={len(d):#x} text_base={text_base:#x}")

    tables = list(find_token_tables(d))
    print(f"[*] {len(tables)} token-table candidate(s)")
    for tt, ti, tokens in tables[:8]:
        print(f"[*] candidate token_table={tt:#x} index={ti:#x}")
        mk = find_markers(d, tt)
        if not mk:
            continue
        markers_start, markers = mk
        if len(markers) < 8:
            continue
        print(f"    markers={markers_start:#x} entries={len(markers)} "
              f"first={markers[:3]}")
        names_start = find_names_start(d, markers, tokens, markers_start)
        if names_start is None:
            continue
        num = u32(d, names_start - 0x100)
        if not (1000 < num < 2_000_000):
            continue
        r = decode_names(d, names_start, min(num, 64), tokens)
        if not r or not any(n[1:] in ("_text", "_stext", "start_kernel")
                            for n in r[0]):
            continue
        print(f"[*] accepted: names={names_start:#x} num_syms={num}")
        globals()["_ACCEPTED"] = (tokens, markers, markers_start, names_start, num)
        break
    acc = globals().get("_ACCEPTED")
    if not acc:
        print("[!] no consistent kallsyms chain found")
        return 2
    tokens, markers, markers_start, names_start, num_syms = acc
    tt = None

    num_syms_off = names_start - 0x100
    r = decode_names(d, names_start, num_syms, tokens)
    if not r:
        print("[!] name stream did not decode")
        return 5
    names, end = r
    print(f"[*] decoded {len(names)} names, stream ends {end - names_start:#x} "
          f"bytes, first={names[:3]}")

    # addresses: s32 offsets relative to the link base, ending just before
    # kallsyms_relative_base (num_syms_off - 0x100).
    offs_end = num_syms_off - 0x100
    # The offsets array is padded up to kallsyms_relative_base, so its start is
    # not simply offs_end - 4*num_syms.  Entry 0 holds the lowest address, i.e.
    # offset 0, and the array starts on a 0x100 boundary -- search for it.
    offs_start = None
    for k in range(num_syms, num_syms + 1024):
        cand = offs_end - 4 * k
        if cand < 0 or cand % 0x100:
            continue
        if i32(d, cand) == 0:
            offs_start = cand
            break
    if offs_start is None:
        print("[!] offsets array start not found")
        return 7
    if offs_start < 0:
        print("[!] offsets array would start before the image")
        return 6
    out = open(path + ".kallsyms", "w")
    for i in range(num_syms):
        name = names[i]
        typ, sym = name[0], name[1:]
        addr = (text_base + i32(d, offs_start + 4 * i)) & 0xFFFFFFFFFFFFFFFF
        out.write(f"{addr:016x} {typ} {sym}\n")
    out.close()
    print(f"[*] wrote {path}.kallsyms ({num_syms} symbols)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
