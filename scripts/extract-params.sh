#!/bin/bash
# Regenerate build/layouts.json + build/symbols.json + target header from the
# current vmlinux / System.map.  Run after any kernel rebuild.
#
# Usage: scripts/extract-params.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VMLINUX="${VMLINUX:-$ROOT/build/kout-arm64/vmlinux}"
SYSMAP="${SYSMAP:-$ROOT/build/System.map}"
OUT="$ROOT/build"
TC="$ROOT/toolchain/aarch64--glibc--stable-2020.02-2/bin"

[ -f "$VMLINUX" ] || { echo "no vmlinux: $VMLINUX"; exit 1; }
[ -f "$SYSMAP" ]  || { echo "no System.map: $SYSMAP"; exit 1; }

echo "[*] KIMAGE_TEXT_BASE"
BASE=$("$TC/aarch64-linux-readelf" -h "$VMLINUX" | awk '/Entry point/{print $4}')
echo "    $BASE"

echo "[*] struct layouts (pahole)"
python3 - "$VMLINUX" "$OUT/layouts.json" <<'PY'
import json, re, subprocess, sys
vmlinux, out = sys.argv[1], sys.argv[2]
STRUCTS = ["rt_mutex_waiter", "cred", "task_struct", "file_operations",
           "rt_mutex", "mm_struct", "sighand_struct", "signal_struct",
           "ebitmap_node", "policydb"]
FIELD = re.compile(r"^\s+\S.*?([A-Za-z_][A-Za-z0-9_]*)\s*;\s*/\*\s*(\d+)\s+(\d+)\s*\*/")
SIZE  = re.compile(r"/\*\s*size:\s*(\d+),")
res = {}
for s in STRUCTS:
    try:
        txt = subprocess.run(["pahole", "-C", s, vmlinux],
                             capture_output=True, text=True, timeout=600).stdout
    except subprocess.TimeoutExpired:
        continue
    if not txt.strip():
        continue
    fields, size = [], None
    for line in txt.splitlines():
        m = FIELD.match(line)
        if m:
            fields.append({"name": m.group(1), "off": int(m.group(2)),
                           "size": int(m.group(3))})
        m = SIZE.search(line)
        if m:
            size = int(m.group(1))
    if size is None and fields:
        f = fields[-1]
        size = f["off"] + f["size"]
    res[s] = {"size": size, "fields": fields}
    print(f"    {s}: size={size} fields={len(fields)}")
json.dump(res, open(out, "w"), indent=1)
PY

echo "[*] symbols"
python3 - "$SYSMAP" "$BASE" "$OUT/symbols.json" <<'PY'
import json, sys
sysmap, base, out = sys.argv[1], int(sys.argv[2], 16), sys.argv[3]
WANT = """init_task init_cred init_user_ns init_groups modprobe_path
commit_creds prepare_kernel_cred remove_waiter do_futex SyS_futex
rt_mutex_start_proxy_lock rt_mutex_adjust_prio_chain rt_mutex_setprio
futex_wait_requeue_pi futex_requeue_pi
SyS_poll do_sys_poll SyS_pselect6 core_sys_select SyS_recvfrom ___sys_recvmsg
SyS_setsockopt ip_setsockopt do_ip_setsockopt
noop_llseek do_select generic_file_splice_read
configfs_read_file configfs_write_file configfs_write_bin_file
ashmem_fops ashmem_misc ashmem_ioctl ashmem_compat_ioctl ashmem_mmap
ashmem_open ashmem_release ashmem_read_iter ashmem_llseek ashmem_show_fdinfo
kmalloc_caches security_hook_heads selinux_enabled policydb selinux_state
fair_sched_class rt_sched_class dl_sched_class idle_sched_class
anon_pipe_buf_ops anon_pipe_buf_nomerge_ops
empty_zero_page root_task_group kptr_restrict
g_hw_futex_pi_enabled hkip_uid_root_bits hkip_gid_root_bits
hkip_check_uid_root hkip_check_xid_root hkip_compute_uid_root
random_boot_id_data sysctl_bootid
overflowuid overflowgid
init_pid_ns init_uts_ns
__cfi_check
""".split()
syms, seen = {}, set()
for line in open(sysmap, errors="replace"):
    p = line.split()
    if len(p) < 3:
        continue
    addr, typ, name = int(p[0], 16), p[1], p[2]
    if name in seen or name not in WANT:
        continue
    seen.add(name)
    syms[name] = {"addr": addr, "type": typ, "off": addr - base}
missing = sorted(set(WANT) - seen)
json.dump({"base": base, "symbols": syms, "missing": missing}, open(out, "w"), indent=1)
print(f"    {len(syms)} found, {len(missing)} missing")
if missing:
    print("    missing:", " ".join(missing))
PY

echo "[*] done -> $OUT/layouts.json $OUT/symbols.json"