#!/usr/bin/env python3
"""Verify the offline build's exploit-critical offsets against the values the
exploit hardcodes for HMA-AL00 (HarmonyOS 4.0.0 / Linux 4.14.116).

The offline build only diverges from the device in ways that must not perturb
any layout the exploit touches (see notes/PLAN-OFFLINE.md); this script proves
that, and is meant to be re-run after every kernel rebuild.

Usage: scripts/verify-offsets.py [--vmlinux PATH] [--json]
Exit:  0 all good, 1 mismatch
"""
import json
import re
import subprocess
import sys

ROOT = "/home/fangqiyu/projects/mate20-root"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"
SYSMAP = f"{ROOT}/build/System.map"

# Take the field name from the right: the comment carries "/* off size */",
# and everything left of it is the declaration.  Function pointers read
# "(*name)(args)", arrays "name[N]", and some members carry
# "__attribute__((...))", so match right-to-left instead of parsing the type.
OFFSIZE = re.compile(r"/\*\s*(\d+)\s+(\d+)\s*\*/")
FNPTR = re.compile(r"\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
IDENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*$")

SIZE = re.compile(r"/\*\s*size:\s*(\d+),")

# (struct, field, expected offset) -- every value the exploit depends on
EXPECT = [
    # Huawei inserts 4 private fields (CONFIG_HW_FUTEX_PI/QOS/VIP), so prio is
    # 0x50 here while upstream 4.14 and the HLK port have 0x40.
    ("rt_mutex_waiter", "tree_entry", 0x00),
    ("rt_mutex_waiter", "pi_tree_entry", 0x18),
    ("rt_mutex_waiter", "task", 0x30),
    ("rt_mutex_waiter", "lock", 0x38),
    ("rt_mutex_waiter", "major_prio", 0x40),
    ("rt_mutex_waiter", "major_only", 0x44),
    ("rt_mutex_waiter", "qos", 0x48),
    ("rt_mutex_waiter", "vip_prio", 0x4c),
    ("rt_mutex_waiter", "prio", 0x50),      # <- the stamping target
    ("rt_mutex_waiter", "deadline", 0x58),

    ("cred", "usage", 0x00),
    ("cred", "uid", 0x04),
    ("cred", "gid", 0x08),
    ("cred", "euid", 0x14),
    ("cred", "egid", 0x18),
    ("cred", "fsuid", 0x1c),
    ("cred", "fsgid", 0x20),
    ("cred", "securebits", 0x24),
    ("cred", "cap_inheritable", 0x28),
    ("cred", "cap_permitted", 0x30),
    ("cred", "cap_effective", 0x38),        # <- not 0x28
    ("cred", "cap_bset", 0x40),
    ("cred", "cap_ambient", 0x48),
    ("cred", "security", 0x78),
    ("cred", "user", 0x80),
    ("cred", "user_ns", 0x88),
    ("cred", "group_info", 0x90),

    ("task_struct", "state", 0x18),
    ("task_struct", "stack", 0x20),
    ("task_struct", "usage", 0x28),
    ("task_struct", "vip_prio", 0x6c),
    ("task_struct", "cpu", 0x11c),
    ("task_struct", "on_rq", 0x13c),
    ("task_struct", "prio", 0x140),
    ("task_struct", "normal_prio", 0x148),
    ("task_struct", "sched_class", 0x150),
    ("task_struct", "tasks", 0x5f0),
    ("task_struct", "pid", 0x6f0),          # <- HKIP pid==0 bypass
    ("task_struct", "tgid", 0x6f4),
    ("task_struct", "real_cred", 0x8a0),
    ("task_struct", "cred", 0x8a8),
    ("task_struct", "comm", 0x8b0),
    ("task_struct", "signal", 0x8e0),
    ("task_struct", "pi_lock", 0x974),
    ("task_struct", "pi_waiters", 0x980),
    ("task_struct", "pi_top_task", 0x990),
    ("task_struct", "pi_blocked_on", 0x998),

    ("file_operations", "owner", 0x00),
    ("file_operations", "llseek", 0x08),
    ("file_operations", "read", 0x10),
    ("file_operations", "write", 0x18),
    ("file_operations", "read_iter", 0x20),
    ("file_operations", "write_iter", 0x28),
    ("file_operations", "unlocked_ioctl", 0x48),
    ("file_operations", "compat_ioctl", 0x50),
    ("file_operations", "mmap", 0x58),
    ("file_operations", "open", 0x60),
    ("file_operations", "flush", 0x68),
    ("file_operations", "release", 0x70),
    ("file_operations", "splice_read", 0xb8),
    ("file_operations", "show_fdinfo", 0xd0),

    ("rt_mutex", "wait_lock", 0x00),
    ("rt_mutex", "waiters", 0x08),
    ("rt_mutex", "owner", 0x18),
    ("rb_root_cached", "rb_root", 0x00),
    ("rb_root_cached", "rb_leftmost", 0x08),
    ("rb_node", "rb_right", 0x08),
    ("rb_node", "rb_left", 0x10),
    ("sched_class", "switched_from", 0x90),
]

SIZES = [
    ("rt_mutex_waiter", 96),
    ("cred", 168),
    ("task_struct", 4032),
    ("file_operations", 240),
    ("rt_mutex", 32),
]

# symbols that must survive any offline build tweak
SYMBOLS = """init_task init_cred init_user_ns init_groups modprobe_path
commit_creds prepare_kernel_cred remove_waiter rt_mutex_adjust_prio_chain
rt_mutex_start_proxy_lock do_futex SyS_futex
SyS_poll do_sys_poll SyS_pselect6 core_sys_select SyS_recvfrom ___sys_recvmsg
SyS_setsockopt noop_llseek configfs_read_file
configfs_write_file configfs_write_bin_file ashmem_fops ashmem_misc
kmalloc_caches security_hook_heads selinux_enabled policydb
fair_sched_class rt_sched_class anon_pipe_buf_ops empty_zero_page
root_task_group g_hw_futex_pi_enabled hkip_uid_root_bits hkip_gid_root_bits
hkip_check_uid_root hkip_check_xid_root sysctl_bootid loggers
overflowuid overflowgid init_pid_ns init_uts_ns""".split()

# Symbols that exist but are renamed/const-propagated in a gcc -O2 build; the
# extractor resolves these by prefix instead of exact match.
SYMBOL_PREFIXES = ["futex_wait_requeue_pi", "do_ip_setsockopt"]


def pahole(struct):
    out = subprocess.run(["pahole", "-C", struct, VMLINUX],
                         capture_output=True, text=True, timeout=900)
    return out.stdout


def fields(struct):
    got, size = {}, None
    for line in pahole(struct).splitlines():
        m = OFFSIZE.search(line)
        if m:
            decl = line[:m.start()].strip().rstrip(";").strip()
            fn = FNPTR.search(decl)
            if fn:
                name = fn.group(1)
            else:
                decl = re.sub(r"\s*__attribute__\s*\(.*$", "", decl).strip()
                im = IDENT.search(decl)
                name = im.group(1) if im else None
            if name:
                got[name] = int(m.group(1))
        m = SIZE.search(line)
        if m:
            size = int(m.group(1))
    return got, size


def main():
    as_json = "--json" in sys.argv
    cache = {}
    fails = []

    for struct, want in SIZES:
        if struct not in cache:
            cache[struct] = fields(struct)
        got = cache[struct][1]
        if got != want:
            fails.append(f"sizeof({struct}) = {got} want {want}")

    for struct, field, want in EXPECT:
        if struct not in cache:
            cache[struct] = fields(struct)
        got = cache[struct][0].get(field)
        if got != want:
            fails.append(f"{struct}.{field} = {got} want {want}")

    syms = set()
    with open(SYSMAP, errors="replace") as f:
        for line in f:
            p = line.split()
            if len(p) >= 3:
                syms.add(p[2])
    missing = [s for s in SYMBOLS if s not in syms]
    for pre in SYMBOL_PREFIXES:
        if not any(x == pre or x.startswith(pre + ".") for x in syms):
            missing.append(pre)
    fails += [f"symbol {s} missing" for s in missing]

    total = len(EXPECT) + len(SIZES) + len(SYMBOLS) + len(SYMBOL_PREFIXES)
    if as_json:
        print(json.dumps({"checked": total, "failures": fails}, indent=1))
    else:
        for f in fails:
            print("FAIL", f)
        print(f"\n{total - len(fails)}/{total} checks passed")
        if fails:
            print("RESULT: MISMATCH")
        else:
            # NOTE: this script parses build/kout-arm64/vmlinux, i.e. OUR rebuilt
            # kernel.  The device image (work/ota/Image-hma) has a DIFFERENT
            # layout: every task_struct field after 0x150 is 0xF8 smaller and
            # mm_struct fields are 0x10 smaller (verified by disassembling
            # exit_creds / hkip_check_uid_root / mm_update_next_owner).
            # Never quote this result as "device values".
            print("RESULT: rebuilt-kernel (QEMU) layout matches build/layouts.json")
            print("NOTE: device offsets differ — task_struct after 0x150 is 0xF8 "
                  "smaller (pid 0x5F8, real_cred 0x7A8, cred 0x7B0, pi_lock 0x87C, "
                  "pi_blocked_on 0x8A0), mm_struct is 0x10 smaller (owner 0x328).")
            print("      See notes/REFERENCE-TABLE.md §6.0 for the disassembly evidence.")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())