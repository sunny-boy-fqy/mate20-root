#!/usr/bin/env python3
"""Map a linear-map address to its struct page, using the base the kernel booted with.

vmemmap relocates together with the linear map (VMEMMAP_START = PAGE_OFFSET -
VMEMMAP_SIZE), so the base has to be read from the kernel's own "memory  :" line.
Deriving it from the address by masking does NOT work: candidates 1 GiB apart
both pass range checks and both yield plausible PFNs.
"""
import re
import sys

va = int(sys.argv[1], 16)
txt = open(sys.argv[2], "rb").read().decode("utf-8", "replace")
m = re.search(r"memory  : (0x[0-9a-f]+)", txt)
if not m:
    sys.exit("no 'memory  :' line in the log")
linear_base = int(m.group(1), 16)
vmemmap_base = linear_base - 0x100000000          # VMEMMAP_SIZE = 4 GiB
off = va - linear_base
if off < 0 or off >= 0x80000000:
    sys.exit("address outside the 2 GiB linear window")
pfn = off >> 12
print(hex(vmemmap_base + pfn * 0x40), hex(pfn))
