#!/usr/bin/env python3
"""Read-only device precheck for R6 (HMA-AL00, USB serial HJS5T18A24021273).

Runs one adb shell command that only reads /proc, /data/local/tmp metadata and
sysfs properties (no writes, no exploit launch).  Parses slabinfo/zoneinfo and
prints the R6 gates:
  - unique populated zone DMA, pageset batch>8/high present, cma<=8192
  - dma-kmalloc-4k F4k==0, skbuff/dma4k/mm rows present
  - A0 >= A0_req (computed with runtime A_FLOOR/hh0/cma)
  - RLIMIT_NOFILE>=4096, RLIMIT_MEMLOCK>=64KiB, cgroup root
  - wmem_max/rmem_max readable
  - no proof/marker/gl process, /data/local/tmp/gl sha
"""
import re
import subprocess
import sys

SERIAL = "HJS5T18A24021273"


def run_shell(cmd, timeout=20):
    r = subprocess.run(["adb", "-s", SERIAL, "shell", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def main():
    cmd = r"""
id; date; cat /proc/uptime; cat /proc/sys/kernel/random/boot_id;
uname -a; cat /proc/sys/kernel/pid_max;
grep -E 'MemFree|MemAvailable|MemTotal' /proc/meminfo;
cat /proc/self/limits;
echo CGROUP_BEGIN; cat /proc/self/cgroup; echo CGROUP_END;
echo WMEM_BEGIN; cat /proc/sys/net/core/wmem_max 2>&1; cat /proc/sys/net/core/rmem_max 2>&1; echo WMEM_END;
echo SLAB_BEGIN; cat /proc/slabinfo; echo SLAB_END;
echo ZONE_BEGIN; cat /proc/zoneinfo; echo ZONE_END;
echo GL_BEGIN; sha256sum /data/local/tmp/gl 2>&1; ls -l /data/local/tmp/gl 2>&1;
ls -l /data/local/tmp/.gl-boot-once /tmp/.gl-boot-once /tmp/proof-uid0.txt /proof-uid0.txt 2>&1;
ps -A 2>/dev/null | grep -E ' gl$| order3_probe' | grep -v grep | head -5; echo GL_END;
getprop persist.sys.boot.reason.history 2>&1
"""
    rc, out, err = run_shell(cmd, timeout=30)
    print(out, end="")
    if err:
        print(err, file=sys.stderr)
    fails = []

    # cgroup
    m = re.search(r"CGROUP_BEGIN\n(.*?)CGROUP_END", out, re.S)
    if m:
        cg = m.group(1)
        if "memory:" in cg:
            for line in cg.splitlines():
                if "memory:" in line:
                    path = line.split("memory:", 1)[1].strip()
                    if path != "/":
                        fails.append(f"cgroup memory path not root: {line}")
        print("[precheck] cgroup root:", "OK")
    else:
        fails.append("cgroup output missing")

    # wmem/rmem readable
    m = re.search(r"WMEM_BEGIN\n(.*?)WMEM_END", out, re.S)
    if m:
        vals = [x.strip() for x in m.group(1).strip().splitlines()]
        print("[precheck] wmem/rmem:", vals)
        if len(vals) < 2 or any(not re.match(r"^\d+$", v) for v in vals[:2]):
            fails.append(f"wmem_max/rmem_max unreadable: {vals}")
    else:
        fails.append("wmem/rmem output missing")

    # limits
    nofile = re.search(r"Max open files\s+(\S+)\s+(\S+)", out)
    memlock = re.search(r"Max locked memory\s+(\d+)\s+(\d+)", out)
    if nofile:
        cur = nofile.group(1)
        ok = cur == "unlimited" or int(cur) >= 4096
        print("[precheck] RLIMIT_NOFILE:", nofile.groups(), "OK" if ok else "FAIL")
        if not ok:
            fails.append(f"RLIMIT_NOFILE {nofile.groups()} < 4096")
    else:
        fails.append("limits: Max open files missing")
    if memlock:
        ok = int(memlock.group(1)) >= 65536
        print("[precheck] RLIMIT_MEMLOCK:", memlock.groups(), "OK" if ok else "FAIL")
        if not ok:
            fails.append(f"RLIMIT_MEMLOCK {memlock.groups()} < 65536")
    else:
        fails.append("limits: Max locked memory missing")

    # slabinfo
    m = re.search(r"SLAB_BEGIN\n(.*?)SLAB_END", out, re.S)
    if not m:
        fails.append("slabinfo missing")
    else:
        slab = {}
        for line in m.group(1).splitlines():
            p = line.split()
            if len(p) >= 8 and p[0] in ("mm_struct", "skbuff_head_cache",
                                        "dma-kmalloc-4k", "dma-kmalloc-8k"):
                try:
                    active, num = int(p[1]), int(p[2])
                    objsize, objper, pagesper = int(p[3]), int(p[4]), int(p[5])
                    sd = line.split(": slabdata ")
                    if len(sd) < 2:
                        continue
                    q = sd[1].split()
                    ns = int(q[1])
                    slab[p[0]] = dict(active=active, num=num,
                                      objsize=objsize, objper=objper,
                                      pagesper=pagesper, ns=ns)
                except Exception:
                    pass
        print("[precheck] slab rows:", slab)
        for name in ("mm_struct", "skbuff_head_cache", "dma-kmalloc-4k"):
            if name not in slab:
                fails.append(f"slabinfo row missing: {name}")
        if "dma-kmalloc-4k" in slab:
            d = slab["dma-kmalloc-4k"]
            diff = 8 * d["ns"] - d["num"]
            if diff < 0 or diff % 7 != 0 or diff // 7 != 0:
                fails.append(f"dma-kmalloc-4k initial F4k !=0 (8*ns-num={diff}, ns={d['ns']}, num={d['num']})")
            else:
                print("[precheck] dma-kmalloc-4k F4k=0 OK")
            if d["objper"] != 8 or d["pagesper"] != 8:
                fails.append(f"dma-kmalloc-4k geometry {d}")

    # zoneinfo
    m = re.search(r"ZONE_BEGIN\n(.*?)ZONE_END", out, re.S)
    if not m:
        fails.append("zoneinfo missing")
    else:
        zones = []
        cur = None
        cpu = -1
        for line in m.group(1).splitlines():
            ln = line.strip()
            if ln.startswith("Node "):
                if cur is not None:
                    zones.append(cur)
                mm = re.search(r"zone\s+(\S+)", ln)
                cur = dict(name=mm.group(1) if mm else "?", free=-1, min=-1,
                           low=-1, high=-1, managed=-1, hh=-1, cma=-1,
                           prot=[], pcp={})
                cpu = -1
                continue
            if cur is None:
                continue
            if ln.startswith("pages free"):
                cur["free"] = int(ln.split()[2])
            elif ln.startswith("min "):
                cur["min"] = int(ln.split()[1])
            elif ln.startswith("low "):
                cur["low"] = int(ln.split()[1])
            elif ln.startswith("high "):
                cur["high"] = int(ln.split()[1])
            elif ln.startswith("managed "):
                cur["managed"] = int(ln.split()[1])
            elif ln.startswith("nr_highatomic "):
                cur["hh"] = int(ln.split()[1])
            elif ln.startswith("nr_free_cma "):
                cur["cma"] = int(ln.split()[1])
            elif ln.startswith("protection:"):
                cur["prot"] = [int(x) for x in re.findall(r"-?\d+", ln)]
            elif ln.startswith("cpu:"):
                cpu = int(ln.split()[1])
                cur["pcp"][cpu] = {}
            elif cpu >= 0:
                for key in ("count", "high", "batch"):
                    if ln.startswith(key + ":"):
                        cur["pcp"][cpu][key] = int(ln.split()[1])
        if cur is not None:
            zones.append(cur)
        pop = [z for z in zones if z["managed"] > 0]
        print("[precheck] zones:", [(z["name"], z["managed"], z["free"]) for z in zones])
        if len(pop) != 1 or pop[0]["name"] != "DMA":
            fails.append(f"populated zone check failed: {[(z['name'], z['managed']) for z in zones]}")
        else:
            z = pop[0]
            pcp2 = z["pcp"].get(2, {})
            print("[precheck] zone DMA:", {k: z[k] for k in
                  ("free", "min", "low", "high", "managed", "hh", "cma")},
                  "reserve", max(z["prot"]) if z["prot"] else None, "pcp2", pcp2)
            if pcp2.get("batch", 0) <= 8:
                fails.append(f"CPU2 pageset batch={pcp2.get('batch')} <=8")
            if pcp2.get("high", 0) <= 0 or "count" not in pcp2:
                fails.append(f"CPU2 pageset count/high missing: {pcp2}")
            if z["cma"] > 8192:
                fails.append(f"nr_free_cma={z['cma']} >8192")
            reserve = max(z["prot"]) if z["prot"] else 0
            a_floor = max(z["low"] + reserve + 1024,
                          z["high"] + reserve + 8) + 2048
            A = z["free"] - z["cma"] - z["hh"]
            c_des = a_floor + z["hh"] + z["cma"] + 4096
            scratch = 2 * c_des
            a0_req = 2 * c_des + a_floor + 8192
            print(f"[precheck] hh0={z['hh']} A={A} A_FLOOR={a_floor} "
                  f"C_des={c_des} scratch={scratch} A0_req={a0_req}")
            if A < a0_req:
                fails.append(f"A={A} < A0_req={a0_req}")
            if A < a_floor:
                fails.append(f"A={A} < A_FLOOR={a_floor}")

    # gl/markers
    m = re.search(r"GL_BEGIN\n(.*?)GL_END", out, re.S)
    if m:
        body = m.group(1)
        if re.search(r"gl-full-r5|\.gl-boot-once|proof-uid0", body):
            # listing includes "No such file" lines; only fail if a real listing line exists
            for line in body.splitlines():
                if line.startswith("-") and any(x in line for x in
                        (".gl-boot-once", "proof-uid0")):
                    fails.append(f"residual marker/proof: {line}")
        print("[precheck] gl/markers block:\n" + body.strip())
    else:
        fails.append("gl block missing")

    print("\n[precheck] RESULT:", "PASS" if not fails else "FAIL")
    for f in fails:
        print("  FAIL:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
