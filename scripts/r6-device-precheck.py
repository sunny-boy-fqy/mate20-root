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
EXPECTED_GL_SHA = "b88910f0b38ea17271c29dc804e7286d2dbe4403fb80be976f0b26be539cc938"
EXPECTED_WAITERPRECHECK_SHA = "383b4c4630ba5a4785ee1ea3cdfbdb9390aced389f0f2f47e77199d88c60a33f"
EXPECTED_R6FILL_SHA = "864af88668094a40d3162f9b1ca3472bbd832b295d693b07a83dba715ad220d7"


def run_shell(cmd, timeout=20):
    r = subprocess.run(["adb", "-s", SERIAL, "shell", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def main():
    cmd = r"""
id; date; cat /proc/uptime; cat /proc/sys/kernel/random/boot_id;
uname -a; cat /proc/sys/kernel/pid_max;
grep -E 'MemFree|MemAvailable|MemTotal|SwapTotal|SwapFree' /proc/meminfo;
cat /proc/swaps 2>&1;
cat /proc/self/limits;
grep -E 'Cpus_allowed_list' /proc/self/status 2>&1;
echo CGROUP_BEGIN; cat /proc/self/cgroup; echo CGROUP_END;
echo WMEM_BEGIN; cat /proc/sys/net/core/wmem_max 2>&1; cat /proc/sys/net/core/rmem_max 2>&1; echo WMEM_END;
echo SLAB_BEGIN; cat /proc/slabinfo; echo SLAB_END;
echo ZONE_BEGIN; cat /proc/zoneinfo; echo ZONE_END;
echo WAITER_BEGIN; cat /data/local/tmp/waiterprecheck-r8.log 2>&1; echo WAITER_END;
echo WAITER_SHA; sha256sum /data/local/tmp/waiterprecheck 2>&1; echo WAITER_SHA_END;
echo STREAM_BEGIN; cat /data/local/tmp/streamtest-r6.log 2>&1; echo STREAM_END;
echo MEMHOLD_BEGIN; cat /data/local/tmp/memhold-r6.log 2>&1; echo MEMHOLD_END;
echo MEMHOLD_SHA; sha256sum /data/local/tmp/memhold 2>&1; echo MEMHOLD_SHA_END;
echo R6FILL_BEGIN; cat /data/local/tmp/r6fill-r6.log 2>&1; echo R6FILL_END;
echo R6FILL_SHA; sha256sum /data/local/tmp/r6fill 2>&1; echo R6FILL_SHA_END;
echo PS_BEGIN; ps -A 2>/dev/null | grep -E '[m]emhold|[r]6fill|[s]treamtest|[o]pathtest'; echo PS_END;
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

    # streamtest observed sndbuf
    sndbuf_obs = None
    m = re.search(r"STREAM_BEGIN\n(.*?)STREAM_END", out, re.S)
    if m:
        sm = re.search(r"sndbuf=(\d+)", m.group(1))
        if sm:
            sndbuf_obs = int(sm.group(1))
        print("[precheck] streamtest log:", m.group(1).strip().splitlines()[:4])
    if sndbuf_obs is None:
        fails.append("streamtest-r6.log missing/unparseable sndbuf (run RUNBOOK 0.2 first)")
    elif sndbuf_obs < 16 * 1024 * 1024:
        fails.append(f"streamtest observed sndbuf={sndbuf_obs} < 16MiB")
    m = re.search(r"STREAM_BEGIN\n(.*?)STREAM_END", out, re.S)
    if m:
        dm = re.search(r"dgram sndbuf=(\d+) send=(\d+) peek2=(-?\d+) "
                       r"match2=(\d+) peek1=(-?\d+) match1=(\d+) "
                       r"queue_ok=(\d+)", m.group(1))
        if not dm:
            fails.append("streamtest missing R7 dgram SO_PEEK_OFF line")
        else:
            dg = [int(x) for x in dm.groups()]
            if dg[0] < 16 * 1024 * 1024 or dg[1] != 3 or dg[2] != 3776 or \
               dg[3] != 1 or dg[4] != 3776 or dg[5] != 1 or dg[6] != 1:
                fails.append(f"R7 dgram preflight bad: {dg}")

    # memhold log + live pid checks
    memhold = None
    m = re.search(r"MEMHOLD_BEGIN\n(.*?)MEMHOLD_END", out, re.S)
    if m:
        lines = [ln for ln in m.group(1).splitlines() if ln.strip()]
        for ln in reversed(lines):
            mm = re.search(r"MEMHOLD pid=(\d+) free=(\d+) target=(\d+) "
                           r"held=(\d+) zone=DMA", ln)
            if mm:
                memhold = tuple(int(x) for x in mm.groups())
                break
        print("[precheck] memhold block:", lines[-4:])
    if memhold is None:
        fails.append("memhold-r6.log missing successful MEMHOLD line (RUNBOOK 0.4)")
    else:
        mpid, mfree, mtgt, mheld = memhold
        if not (130000 <= mtgt <= 210000):
            fails.append(f"memhold target={mtgt} outside [130000,210000]")
        if not (150000 <= mheld <= 230000):
            fails.append(f"memhold held={mheld} outside expected [150000,230000]")
        print(f"[precheck] memhold pid={mpid} logged_free={mfree} "
              f"target={mtgt} held={mheld}")
        rc2, out2, err2 = run_shell(
            f"kill -0 {mpid} 2>/dev/null && echo MH_ALIVE || echo MH_DEAD; "
            f"cat /proc/{mpid}/oom_score_adj 2>&1; "
            f"grep VmRSS /proc/{mpid}/status 2>&1")
        print("[precheck] memhold runtime:\n" + out2.strip())
        if "MH_ALIVE" not in out2:
            fails.append(f"memhold pid {mpid} not alive before launch")
        adj = re.search(r"(-?\d+)\s*$", out2.splitlines()[1] if len(out2.splitlines()) > 1 else "")
        if not adj or int(adj.group(1)) != -1000:
            fails.append(f"memhold oom_score_adj != -1000 ({out2.strip()})")
        rss = re.search(r"VmRSS:\s+(\d+)\s+kB", out2)
        if not rss:
            fails.append("memhold VmRSS unreadable")
        else:
            rss_kb = int(rss.group(1))
            need_rss = 4 * mheld - 4096
            print(f"[precheck] memhold VmRSS={rss_kb} kB (require >= {need_rss} kB)")
            if rss_kb < need_rss:
                fails.append(f"memhold VmRSS={rss_kb} kB < 4*held-4096={need_rss} kB")
    m = re.search(r"PS_BEGIN\n(.*?)PS_END", out, re.S)
    if m:
        pids = re.findall(r"^\S+\s+(\d+)\b.*memhold", m.group(1), re.M)
        print("[precheck] ps memhold lines:", m.group(1).strip().splitlines())
        if memhold is not None:
            other = [x for x in pids if int(x) != memhold[0]]
            if other:
                fails.append(f"duplicate/old memhold instances: {other}")

    # optional r6fill companion checks (user-directed prehold shaper)
    m = re.search(r"R6FILL_BEGIN\n(.*?)R6FILL_END", out, re.S)
    if m:
        flines = [ln for ln in m.group(1).splitlines() if ln.strip()]
        if any("R6FILL FAIL" in ln for ln in flines):
            fails.append(f"r6fill-FAIL: {flines[-2:]}")
        rfill = None
        for ln in reversed(flines):
            mm = re.search(r"R6FILL pid=(\d+) free=(\d+) target=(\d+) "
                           r"held=(\d+) zone=DMA", ln)
            if mm:
                rfill = tuple(int(x) for x in mm.groups()); break
        if rfill is not None:
            fpid, ffree, ftgt, fheld = rfill
            print(f"[precheck] r6fill pid={fpid} free={ffree} target={ftgt} "
                  f"held={fheld}")
            if not (300000 <= ftgt <= 450000):
                fails.append(f"r6fill target={ftgt} outside [300000,450000]")
            rc3, out3, _ = run_shell(
                f"kill -0 {fpid} 2>/dev/null && echo FILL_ALIVE || echo FILL_DEAD; "
                f"cat /proc/{fpid}/oom_score_adj 2>&1; "
                f"grep VmRSS /proc/{fpid}/status 2>&1")
            print("[precheck] r6fill runtime:\n" + out3.strip())
            if "FILL_ALIVE" not in out3:
                fails.append(f"r6fill pid {fpid} not alive")
            adj3 = re.search(r"(-?\d+)\s*$", out3.splitlines()[1] if len(out3.splitlines()) > 1 else "")
            if not adj3 or int(adj3.group(1)) != -1000:
                fails.append(f"r6fill oom_score_adj != -1000 ({out3.strip()})")
            rss3 = re.search(r"VmRSS:\s+(\d+)\s+kB", out3)
            if not rss3 or int(rss3.group(1)) < 4 * fheld - 4096:
                fails.append(f"r6fill VmRSS too low/unreadable ({out3.strip()})")
            msh = re.search(r"R6FILL_SHA_BEGIN?\n(.*?)R6FILL_SHA_END",
                            out, re.S)
            # R6FILL_SHA block is "R6FILL_SHA\n<line>\nR6FILL_SHA_END"
            msh = re.search(r"R6FILL_SHA\n(.*?)R6FILL_SHA_END", out, re.S)
            if not msh or EXPECTED_R6FILL_SHA not in msh.group(1):
                fails.append("r6fill sha mismatch")
            mps = re.search(r"PS_BEGIN\n(.*?)PS_END", out, re.S)
            if mps:
                fpids = re.findall(r"^\S+\s+(\d+)\b.*r6fill", mps.group(1), re.M)
                if [x for x in fpids if int(x) != fpid]:
                    fails.append(f"duplicate r6fill instances: {fpids}")

    swt = re.search(r"SwapTotal:\s+(\d+)", out)
    swf = re.search(r"SwapFree:\s+(\d+)", out)
    if swt and swf:
        print(f"[precheck] swap: SwapTotal={swt.group(1)} kB "
              f"SwapFree={swf.group(1)} kB")
    else:
        fails.append("SwapTotal/SwapFree missing from /proc/meminfo")

    # memhold sha
    m = re.search(r"MEMHOLD_SHA\n(.*?)MEMHOLD_SHA_END", out, re.S)
    if m:
        sm = re.search(r"\b([0-9a-f]{64})\b", m.group(1))
        print("[precheck] memhold sha:", sm.group(1) if sm else m.group(1).strip())
        if not sm or sm.group(1) != "e2a28d82151008e27b7b1fe785bd7d0909d267a27893e79c870a4a065eefa6ec":
            fails.append("memhold sha256 mismatch / unreadable")
    else:
        fails.append("memhold sha block missing")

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
                                        "dma-kmalloc-4k", "dma-kmalloc-8k",
                                        "dma-kmalloc-512"):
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
        for name in ("skbuff_head_cache", "dma-kmalloc-512"):
            if name not in slab:
                fails.append(f"slabinfo row missing: {name} (needed for geometry estimate)")
            else:
                g = slab[name]
                if g["objper"] <= 0 or g["pagesper"] <= 0:
                    fails.append(f"{name} geometry invalid: {g}")
        if "mm_struct" in slab and (slab["mm_struct"]["objper"] != 36 or
                                    slab["mm_struct"]["pagesper"] != 8):
            fails.append(f"mm_struct geometry unexpected: {slab['mm_struct']}")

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
            if z["hh"] != 0:
                fails.append(f"hh={z['hh']} != 0 (memhold target window assumes hh0=0)")
            if not (130000 <= z["free"] <= 210000):
                fails.append(f"free_p={z['free']} outside [130000,210000] (run memhold/wait)")
            if sndbuf_obs:
                # Precheck estimate using rev5.4 §5.2 formula and observed QEMU
                # setup drop ~42000 pages (runtime checks remain authoritative).
                setup_drop = 42000
                c_est = a_floor + z["hh"] + z["cma"] + 4096
                f_init_est = max(0, z["free"] - setup_drop)
                X = max(0, f_init_est - 2 * c_est + 16384)
                target_skb = (X * 10 + 12) // 13
                N = (target_skb * 8 + 6) // 7 + 4096
                keep = (N - 1) // 8 + 1
                discard = N - keep
                if "skbuff_head_cache" in slab and "dma-kmalloc-512" in slab:
                    sk_objs = slab["skbuff_head_cache"]["objper"]
                    sk_pages = slab["skbuff_head_cache"]["pagesper"]
                    d512_objs = slab["dma-kmalloc-512"]["objper"]
                    d512_pages = slab["dma-kmalloc-512"]["pagesper"]
                    prewarm_pages = (((N + sk_objs - 1) // sk_objs) * sk_pages +
                                     ((N + d512_objs - 1) // d512_objs) * d512_pages)
                else:
                    prewarm_pages = 0
                f_after_est = max(0, f_init_est - prewarm_pages)
                a0_est = f_after_est - z["cma"] - z["hh"]
                need2 = max(0, f_after_est - 2 * c_des + 2048) + 8192
                skb_est = discard - 330
                print(f"[precheck] est: F_init={f_init_est} C_est={c_est} "
                      f"target={target_skb} N={N} keep={keep} discard={discard} "
                      f"prewarm_pages={prewarm_pages} F_after={f_after_est} "
                      f"A0_est={a0_est} skbuff_need2={need2} skbuff_est={skb_est} "
                      f"sndbuf_obs={sndbuf_obs}")
                if keep * 1024 > sndbuf_obs - 65536:
                    fails.append(f"prewarm keep*1024={keep*1024} > "
                                 f"sndbuf_obs-65536={sndbuf_obs-65536} "
                                 f"(free too high; shape with memhold target)")
                if a0_est < a0_req:
                    fails.append(f"A0_est={a0_est} < A0_req={a0_req}")
                if skb_est < max(target_skb, need2):
                    fails.append(f"skbuff_est={skb_est} < max(target={target_skb}, "
                                 f"need2={need2})")

    # R8 waiterprecheck helper gate (device uid2000 real path, no walk)
    m = re.search(r"WAITER_BEGIN\n(.*?)WAITER_END", out, re.S)
    if not m:
        fails.append("waiterprecheck log block missing")
    else:
        wlog = m.group(1)
        if "WAITERPRECHECK ok=0" in wlog:
            mm = re.search(r"WAITERPRECHECK ok=0[^\n]*", wlog)
            fails.append(f"waiterprecheck failed: {mm.group(0) if mm else wlog[-200:]}")
        wm = re.search(
            r"WAITERPRECHECK ok=1 rlimit_nice=(\d+)/(\d+) cpus=(\d+) "
            r"main_cpu=(\d+) waiter_cpu=(\d+) park_cpu=(\d+) "
            r"sleep_policy=(\d+)->(\d+)->(\d+) sleep_nice=-20 "
            r"running_policy=(\d+)->(\d+)->(\d+)", wlog)
        if not wm:
            fails.append("waiterprecheck ok=1 summary missing/unparseable")
        else:
            vals = [int(x) for x in wm.groups()]
            rcur, rmax, ncpu, mc, wc, pc, sp0, sp1, sp2, rp0, rp1, rp2 = vals
            print(f"[precheck] waiterprecheck: rlimit_nice={rcur}/{rmax} "
                  f"cpus={ncpu} cpu={mc}/{wc}/{pc} sleep_policy="
                  f"{sp0}->{sp1}->{sp2} running_policy={rp0}->{rp1}->{rp2}")
            if rcur < 40:
                fails.append(f"waiterprecheck RLIMIT_NICE cur={rcur} < 40")
            if ncpu < 3:
                fails.append(f"waiterprecheck cpus={ncpu} < 3")
            if len({mc, wc, pc}) != 3:
                fails.append(f"waiterprecheck CPUs not distinct: {mc}/{wc}/{pc}")
            if not (sp0 != sp1 and sp0 == sp2 and sp0 in (0, 3) and sp1 in (0, 3)):
                fails.append(f"waiterprecheck sleeping policy toggle bad: "
                             f"{sp0}->{sp1}->{sp2}")
            if not (rp0 != rp1 and rp0 == rp2 and rp0 in (0, 3) and rp1 in (0, 3)):
                fails.append(f"waiterprecheck running policy toggle bad: "
                             f"{rp0}->{rp1}->{rp2}")
        if not re.search(r"WAITERPRECHECK sleep: state=S sigpnd=0 shdpnd=0 "
                         r"vol=\d+ nv=\d+ policy=\d+->\d+->\d+ nice=-20 "
                         r"affinity=ok status_pread=ok status_seek=ok", wlog):
            fails.append("waiterprecheck sleep/status line missing or bad")
        if not re.search(r"WAITERPRECHECK running: cpu=\d+ "
                         r"policy=\d+->\d+->\d+ nice=0 remote_ok=1", wlog):
            fails.append("waiterprecheck running-spinner line missing or bad")
        am = re.search(r"WAITERPRECHECK affinity_sel: main_cpu=(\d+) "
                       r"main_mask=exact waiter_cpu=(\d+) park_cpu=(\d+) "
                       r"waiter_mask=exact park_mask=exact", wlog)
        if not am:
            fails.append("waiterprecheck affinity_sel exact-singleton line missing/bad "
                         "(core_ctl 6/7 expansion not escaped?)")
        else:
            print(f"[precheck] waiterprecheck affinity_sel: main={am.group(1)} "
                  f"waiter={am.group(2)} park={am.group(3)} masks=exact")
            if wm and tuple(int(x) for x in (am.group(1), am.group(2), am.group(3))) != (mc, wc, pc):
                fails.append(f"waiterprecheck affinity_sel CPUs {am.groups()} != summary {(mc,wc,pc)}")
        if "masks=main:exact,waiter:exact,park:exact" not in wlog:
            fails.append("waiterprecheck masks=...exact summary token missing")
    m = re.search(r"WAITER_SHA\n(.*?)WAITER_SHA_END", out, re.S)
    if m:
        sm = re.search(r"\b([0-9a-f]{64})\b", m.group(1))
        print("[precheck] waiterprecheck sha:", sm.group(1) if sm else m.group(1).strip())
        if not sm or sm.group(1) != EXPECTED_WAITERPRECHECK_SHA:
            fails.append("waiterprecheck sha256 mismatch / unreadable")
    else:
        fails.append("waiterprecheck sha block missing")

    # R8: allowed cpuset must contain >=3 CPUs (helper pins main to CPU2, so
    # read the shell's /proc/self/status Cpus_allowed_list).
    m = re.search(r"Cpus_allowed_list:\s*([0-9,-]+)", out)
    if m:
        plist = m.group(1)
        cpus = set()
        okfmt = True
        for part in plist.split(","):
            if "-" in part:
                a, b = part.split("-", 1)
                if a.isdigit() and b.isdigit() and int(a) <= int(b):
                    cpus.update(range(int(a), int(b) + 1))
                else:
                    okfmt = False
            elif part.isdigit():
                cpus.add(int(part))
            else:
                okfmt = False
        print(f"[precheck] Cpus_allowed_list={plist} count={len(cpus)}")
        if not okfmt or len(cpus) < 3:
            fails.append(f"Cpus_allowed_list {plist!r} has <3 CPUs / bad format")
    else:
        fails.append("Cpus_allowed_list missing from /proc/self/status")

    # R8: RLIMIT_NICE must already permit nice -20 (40) for uid2000
    mn = re.search(r"Max nice priority\s+(\d+)\s+(\d+)", out)
    if mn:
        print("[precheck] RLIMIT_NICE limits:", mn.groups())
        if int(mn.group(1)) < 40:
            fails.append(f"Max nice priority cur={mn.group(1)} < 40")
    else:
        fails.append("limits: Max nice priority missing")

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
        gsha = re.search(r"([0-9a-f]{64})\s+/data/local/tmp/gl", body)
        if not gsha:
            fails.append("gl sha256 unreadable")
        elif gsha.group(1) != EXPECTED_GL_SHA:
            fails.append(f"gl sha mismatch: {gsha.group(1)} != R8 {EXPECTED_GL_SHA}")
        else:
            print(f"[precheck] gl sha OK ({EXPECTED_GL_SHA})")
    else:
        fails.append("gl block missing")

    print("\n[precheck] RESULT:", "PASS" if not fails else "FAIL")
    for f in fails:
        print("  FAIL:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
