#!/usr/bin/env python3
"""Refresh the generated symbol table in exploit/include/target_hma_al00.h.

The struct offsets in that header are device facts checked by
scripts/verify-offsets.py; the *symbol* offsets come from build/System.map and
must be regenerated after every kernel rebuild.

Usage: scripts/gen-target.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path("/home/fangqiyu/projects/mate20-root")
BASE = 0xffffff8008080000
HEADER = ROOT / "exploit/include/target_hma_al00.h"

SYMS = {
    "SYM_INIT_TASK": "init_task",
    "SYM_INIT_CRED": "init_cred",
    "SYM_INIT_USER_NS": "init_user_ns",
    "SYM_INIT_GROUPS": "init_groups",
    "SYM_COMMIT_CREDS": "commit_creds",
    "SYM_PREPARE_KERNEL_CRED": "prepare_kernel_cred",
    "SYM_REMOVE_WAITER": "remove_waiter",
    "SYM_ADJUST_PRIO_CHAIN": "rt_mutex_adjust_prio_chain",
    "SYM_RT_SCHED_CLASS": "rt_sched_class",
    "SYM_FAIR_SCHED_CLASS": "fair_sched_class",
    "SYM_ASHMEM_FOPS": "ashmem_fops",
    "SYM_ASHMEM_MISC": "ashmem_misc",
    "SYM_NOOP_LLSEEK": "noop_llseek",
    "SYM_CONFIGFS_READ_FILE": "configfs_read_file",
    "SYM_CONFIGFS_WRITE_BIN": "configfs_write_bin_file",
    "SYM_CONFIGFS_WRITE": "configfs_write_file",
    "SYM_GENERIC_SPLICE_READ": "generic_file_splice_read",
    "SYM_KMALLOC_CACHES": "kmalloc_caches",
    "SYM_SECURITY_HOOK_HEADS": "security_hook_heads",
    "SYM_ANON_PIPE_BUF_OPS": "anon_pipe_buf_ops",
    "SYM_POLICYDB": "policydb",
    "SYM_SELINUX_ENABLED": "selinux_enabled",
    "SYM_EMPTY_ZERO_PAGE": "empty_zero_page",
    "SYM_ROOT_TASK_GROUP": "root_task_group",
    "SYM_SYSCTL_BOOTID": "sysctl_bootid",
    "SYM_LOGGERS": "loggers",
    "SYM_HKIP_UID_ROOT_BITS": "hkip_uid_root_bits",
}


def main():
    smap = {}
    for line in open(ROOT / "build/System.map", errors="replace"):
        p = line.split()
        if len(p) >= 3:
            smap.setdefault(p[2], int(p[0], 16))

    missing = [s for s in SYMS.values() if s not in smap]
    if missing:
        print("missing symbols:", " ".join(missing), file=sys.stderr)
        return 1

    # SAFETY: HEADER is the DEVICE header (exploit/include/target_hma_al00.h).
    # The symbol values below come from build/System.map, i.e. our REBUILT
    # kernel — writing them into the device header silently turns QEMU addresses
    # into "device facts" (the project already shipped that mistake once).
    if "hma" in HEADER.name and "--allow-overwrite-device" not in sys.argv:
        print(f"refusing to overwrite device header {HEADER} with values derived "
              f"from {SYSMAP} (rebuilt kernel).",
              file=sys.stderr)
        print("pass --allow-overwrite-device only if you really mean it.",
              file=sys.stderr)
        return 2

    text = HEADER.read_text()
    for macro, sym in SYMS.items():
        val = f"0x{smap[sym] - BASE:x}ULL"
        text = re.sub(rf"(#define {macro})\s+0x[0-9a-f]+ULL",
                      lambda m: m.group(1).ljust(30) + " " + val, text)
    HEADER.write_text(text)
    print(f"refreshed {len(SYMS)} symbol offsets in {HEADER.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
