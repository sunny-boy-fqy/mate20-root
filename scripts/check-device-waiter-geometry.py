#!/usr/bin/env python3
"""R8 static safety checker: device Image-hma stack geometry, carrier geometry,
scheduler policy-switch path, template pair invariant, and device test-hook
isolation.  Exits nonzero on any failed assertion."""
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMG = ROOT / "work/ota/Image-hma"
KSYM = ROOT / "work/ota/Image-hma.kallsyms"
BASE = 0xFFFFFF8008080000
OBJDUMP = "aarch64-linux-gnu-objdump"

fails = []

def ok(name, cond, detail=""):
    if cond:
        print(f"PASS {name}" + (f": {detail}" if detail else ""))
    else:
        print(f"FAIL {name}: {detail}")
        fails.append(f"{name}: {detail}")

def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr[:300]}")
    return r.stdout

def disasm_bin(start, stop):
    out = run([OBJDUMP, "-D", "-b", "binary", "-m", "aarch64",
               f"--adjust-vma={hex(BASE)}",
               f"--start-address={hex(start)}",
               f"--stop-address={hex(stop)}", str(IMG)])
    insns = {}
    for line in out.splitlines():
        m = re.match(r"^([0-9a-f]+):\s+[0-9a-f]+\s+(.*)$", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        txt = m.group(2).split("//")[0].strip()
        txt = re.sub(r"\s+", " ", txt)
        insns[addr] = txt
    return insns

def insn(insns, addr, expect=None, name=None):
    got = insns.get(addr, "").replace(" ", "")
    exp = (expect or "").replace(" ", "")
    ok(name or f"insn@{hex(addr)}", bool(got) and (expect is None or got == exp),
       f"got={insns.get(addr)!r} expect={expect!r}")

# ---- symbols from Image-hma.kallsyms ----
ksyms = {}
if KSYM.exists():
    for line in KSYM.read_text(errors="replace").splitlines():
        p = line.split()
        if len(p) >= 3:
            try:
                ksyms[p[2]] = int(p[0], 16)
            except ValueError:
                pass
ok("kallsyms_file", bool(ksyms), str(KSYM))
want_syms = {
    "SyS_futex.cfi": 0xFFFFFF80082B1320,
    "do_futex.cfi": 0xFFFFFF80082AAF7C,
    "rt_mutex_wait_proxy_lock.cfi": 0xFFFFFF80082450C4,
    "do_notify_resume.cfi": 0xFFFFFF800815B87C,
    "__schedule": 0xFFFFFF800A32D170,
    "get_signal.cfi": 0xFFFFFF800819C46C,
    "__sched_setscheduler": 0xFFFFFF80081D93A0,
    "rt_mutex_adjust_pi.cfi": 0xFFFFFF8008244B38,
    "SyS_setsockopt.cfi": 0xFFFFFF8009F58A54,
    "sock_common_setsockopt.cfi": 0xFFFFFF8009F5E86C,
    "udp_setsockopt.cfi": 0xFFFFFF800A0ACC68,
    "do_ip_setsockopt": 0xFFFFFF800A06CD44,
}
for sym, addr in want_syms.items():
    ok(f"sym:{sym}", ksyms.get(sym) == addr,
       f"kallsyms={ksyms.get(sym)} expected={hex(addr)}")

# ---- futex waiter geometry on Image-hma ----
i_sysfut = disasm_bin(0xFFFFFF80082B1320, 0xFFFFFF80082B1340)
insn(i_sysfut, 0xFFFFFF80082B1320, "sub sp, sp, #0xa0", "SyS_futex frame 0xa0")
i_dofut = disasm_bin(0xFFFFFF80082AAF7C, 0xFFFFFF80082AB000)
insn(i_dofut, 0xFFFFFF80082AAF7C, "stp x28, x27, [sp, #-96]!", "do_futex pre-index 0x60")
insn(i_dofut, 0xFFFFFF80082AAF98, "sub sp, sp, #0x1c0", "do_futex sub 0x1c0")
i_copy = disasm_bin(0xFFFFFF80082AC1F8, 0xFFFFFF80082AC218)
insn(i_copy, 0xFFFFFF80082AC204, "add x2, sp, #0xd0", "do_futex waiter at sp+0xd0")
insn(i_copy, 0xFFFFFF80082AC210, "bl 0xffffff80082450c4",
     "do_futex bl rt_mutex_wait_proxy_lock.cfi")
WAITER_DEPTH = 0xA0 + (0x60 + 0x1C0) - 0xD0
ok("waiter_depth_P-0x1f0", WAITER_DEPTH == 0x1F0, hex(WAITER_DEPTH))

# ---- do_notify_resume / __schedule / get_signal overlap ----
i_dnr = disasm_bin(0xFFFFFF800815B87C, 0xFFFFFF800815BB20)
insn(i_dnr, 0xFFFFFF800815B87C, "sub sp, sp, #0x160", "do_notify_resume frame 0x160")
insn(i_dnr, 0xFFFFFF800815BAA4, "bl 0xffffff800a32d170",
     "do_notify_resume bl __schedule at 0x815baa4")
insn(i_dnr, 0xFFFFFF800815BAD0, "bl 0xffffff800819c46c",
     "do_notify_resume bl get_signal.cfi at 0x815bad0")
i_gs = disasm_bin(0xFFFFFF800819C46C, 0xFFFFFF800819C490)
insn(i_gs, 0xFFFFFF800819C46C, "sub sp, sp, #0x150", "get_signal frame 0x150")
i_sched = disasm_bin(0xFFFFFF800A32D170, 0xFFFFFF800A32D310)
insn(i_sched, 0xFFFFFF800A32D170, "sub sp, sp, #0xd0", "__schedule frame 0xd0")
insn(i_sched, 0xFFFFFF800A32D1A0, "stur x8, [x29, #-88]",
     "__schedule canary x29-88 = P-0x1c8 (waiter+0x28)")
insn(i_sched, 0xFFFFFF800A32D1E0, "str w0, [sp, #76]",
     "__schedule str w0,[sp,#76] = waiter+0xc")
insn(i_sched, 0xFFFFFF800A32D2D0, "str w8, [sp, #80]",
     "__schedule str w8,[sp,#80] = waiter+0x10")
insn(i_sched, 0xFFFFFF800A32D2F0, "str x24, [sp, #64]",
     "__schedule str x24,[sp,#64] = waiter+0x0")
insn(i_sched, 0xFFFFFF800A32D174, "stp x28, x27, [sp, #112]",
     "__schedule stp x28,x27,[sp,#112] covers waiter+0x30/+0x38")
SCHED_SP = 0x160 + 0xD0  # P-0x230
ok("notify_sched_overlap", SCHED_SP >= WAITER_DEPTH and SCHED_SP <= WAITER_DEPTH + 0x60,
   f"sched sp depth={hex(SCHED_SP)} waiter=[{hex(WAITER_DEPTH-0x60)},{hex(WAITER_DEPTH)}]")
ok("get_signal_overlap", 0x160 + 0x150 >= WAITER_DEPTH,
   f"get_signal deepest=P-{hex(0x160+0x150)}")

# ---- carrier geometry ----
i_c1 = disasm_bin(0xFFFFFF8009F58A54, 0xFFFFFF8009F58A58)
insn(i_c1, 0xFFFFFF8009F58A54, "stp x28, x27, [sp, #-96]!", "SyS_setsockopt frame 0x60")
i_c2 = disasm_bin(0xFFFFFF8009F5E86C, 0xFFFFFF8009F5E870)
insn(i_c2, 0xFFFFFF8009F5E86C, "sub sp, sp, #0x40", "sock_common_setsockopt frame 0x40")
i_c3 = disasm_bin(0xFFFFFF800A0ACC68, 0xFFFFFF800A0ACC6C)
insn(i_c3, 0xFFFFFF800A0ACC68, "stp x22, x21, [sp, #-48]!", "udp_setsockopt frame 0x30")
i_c4 = disasm_bin(0xFFFFFF800A06CD44, 0xFFFFFF800A06CFF8)
insn(i_c4, 0xFFFFFF800A06CD44, "sub sp, sp, #0x1b0", "do_ip_setsockopt frame 0x1b0")
insn(i_c4, 0xFFFFFF800A06CFE8, "add x0, sp, #0x38", "do_ip_setsockopt copy buf sp+0x38")
insn(i_c4, 0xFFFFFF800A06CFEC, "mov w2, #0x108", "do_ip_setsockopt copy len 0x108")
insn(i_c4, 0xFFFFFF800A06CFF0, "bl 0xffffff800a324a40",
     "do_ip_setsockopt copy_from_user call")
D_C = 0x60 + 0x40 + 0x30 + 0x1B0 - 0x38
W_OFF = D_C - WAITER_DEPTH
ok("carrier_waiter_off_0x58", W_OFF == 0x58, hex(W_OFF))
mk = (ROOT / "exploit/Makefile").read_text()
dev_rule = re.search(r"\$\(OUT\)/ghostlock-dev-unix-null:.*?(?:\n\n|\Z)", mk, re.S)
ok("device_makefile_rule", bool(dev_rule), "")
dev_txt = dev_rule.group(0) if dev_rule else ""
ok("device_makefile_waiter_off", "-DGL_WAITER_OFF=0x58" in dev_txt, "")
ok("device_makefile_carrier_len", "-DGL_CARRIER_LEN=0x108" in dev_txt, "")
ok("device_makefile_no_prewalk_delay", "GL_PREWALK_DELAY_MS" not in dev_txt,
   "device target must not define GL_PREWALK_DELAY_MS")
ok("device_makefile_no_test_macros",
   "GL_TEST_PRE_CARRIER_ABORT" not in dev_txt and
   "GL_TEST_RT_PREEMPT" not in dev_txt, "")

# ---- QEMU gcc frames are too shallow (why QEMU cannot reproduce clobber) ----
qv = ROOT / "build/kout-arm64/vmlinux"
if qv.exists():
    def qframe(fn):
        out = run([OBJDUMP, "-d", f"--disassemble={fn}", str(qv)])
        for line in out.splitlines():
            m = re.match(r"^[0-9a-f]+:\s+[0-9a-f]+\s+(.*)$", line)
            if not m:
                continue
            t = re.sub(r"\s+", " ", m.group(1).split("//")[0]).strip()
            mm = re.match(r"stp x29, x30, \[sp, #-(\d+)\]!", t)
            if mm:
                return int(mm.group(1))
            mm = re.match(r"sub sp, sp, #(\d+)", t)
            if mm:
                return int(mm.group(1))
            break
        return None
    f_dnr, f_sch, f_sched = qframe("do_notify_resume"), qframe("schedule"), qframe("__schedule")
    ok("qemu_gcc_frames_shallow",
       f_dnr is not None and f_sch is not None and f_sched is not None and
       f_dnr + f_sch + f_sched < WAITER_DEPTH,
       f"do_notify={f_dnr} schedule={f_sch} __schedule={f_sched} sum={None if None in (f_dnr,f_sch,f_sched) else f_dnr+f_sch+f_sched} < {hex(WAITER_DEPTH)}")
else:
    ok("qemu_gcc_frames_shallow", False, "missing build/kout-arm64/vmlinux")

# ---- scheduler path + HRTICK ----
i_ss = disasm_bin(0xFFFFFF80081DA1C0, 0xFFFFFF80081DA1D8)
insn(i_ss, 0xFFFFFF80081DA1D0, "bl 0xffffff8008244b38",
     "__sched_setscheduler bl rt_mutex_adjust_pi.cfi at 0x81da1d0")
feat_addr = ksyms.get("sysctl_sched_features")
feat_val = None
if feat_addr is not None and IMG.exists():
    off = feat_addr - BASE
    if 0 <= off <= IMG.stat().st_size - 4:
        feat_val = struct.unpack_from("<I", IMG.read_bytes(), off)[0]
ok("image_sched_features_hrtick_off",
   feat_val is not None and (feat_val & (1 << 6)) == 0,
   f"sysctl_sched_features={None if feat_val is None else hex(feat_val)} bit6 clear")
src = ROOT / "build/Code_Opensource/kernel/kernel/sched"
feat_src = (src / "features.h").read_text()
ok("source_hrtick_default_false",
   "SCHED_FEAT(HRTICK, false)" in feat_src, "features.h")
schedh = (src / "sched.h").read_text()
ok("source_hrtick_enabled_requires_feat",
   "if (!sched_feat(HRTICK))" in schedh and "return 0;" in schedh, "sched.h")
core = (src / "core.c").read_text()
ok("source_check_class_changed_oldprio",
   "else if (oldprio != p->prio || dl_task(p))" in core and
   "p->sched_class->prio_changed(rq, p, oldprio);" in core, "core.c")
ok("source_setsched_pi_adjust",
   "if (pi)\n\t\trt_mutex_adjust_pi(p);" in core or
   "if (pi)\r\n\t\trt_mutex_adjust_pi(p);" in core, "core.c")
ok("source_setsched_same_nice_static_prio",
   "p->static_prio = NICE_TO_PRIO(attr->sched_nice);" in core and
   "p->prio = normal_prio(p);" in core, "core.c")

# ---- device core_ctl_spread_affinity widening (rev5 discovery) ----
glc = (ROOT / "exploit/src/glstage.c").read_text()
ok("core_ctl_spread_affinity_sym",
   ksyms.get("core_ctl_spread_affinity") == 0xFFFFFF800A2F5444,
   str(ksyms.get("core_ctl_spread_affinity")))
i_sa = disasm_bin(0xFFFFFF80081E3188, 0xFFFFFF80081E38BC)
insn(i_sa, 0xFFFFFF80081E3600, "bl 0xffffff800822ec08",
     "sched_setaffinity.cfi calls core_ctl_spread_affinity.cfi at 0x81e3600")
insn(i_sa, 0xFFFFFF80081E3640, "bl 0xffffff800822ec08",
     "sched_setaffinity.cfi calls core_ctl_spread_affinity.cfi at 0x81e3640")
cfg = (ROOT / "work/dev/device-info/config.txt")
cfg_txt = cfg.read_text(errors="replace") if cfg.exists() else ""
ok("device_config_core_ctl",
   "CONFIG_CORE_CTRL=y" in cfg_txt and "CONFIG_CPU_ISOLATION_OPT=y" in cfg_txt,
   "config.txt")
cctl = ROOT / "build/Code_Opensource/kernel/kernel/sched/core_ctl.c"
cctl_txt = cctl.read_text() if cctl.exists() else ""
ok("core_ctl_spread_logic",
   "cpumask_subset(allowed_mask, &cluster->cpu_mask)" in cctl_txt and
   "cpumask_or(allowed_mask, allowed_mask, &cluster->cpu_mask);" in cctl_txt and
   "if (capable(CAP_SYS_ADMIN))" in cctl_txt, "core_ctl.c")
ok("glstage_exact_singleton_selection",
   "gl_affinity_exact_singleton" in glc and "gl_pick_exact_cpus" in glc and
   "CPU_COUNT(&back) != 1" in glc, "glstage.c")

# ---- compact template pair owner invariant + 7 unique pairs ----
hdr = (ROOT / "exploit/include/glstage.h").read_text()
glc = (ROOT / "exploit/src/glstage.c").read_text()
gh = (ROOT / "exploit/tools/ghostlock.c").read_text()
ok("capture_pair_10", re.search(r"#define\s+GL_CAPTURE_PAIR\s+10\b", hdr) is not None, "")
ok("static_assert_capture_pair_10",
   re.search(r"_Static_assert\(GL_CAPTURE_PAIR\s*==\s*10", glc) is not None, "")
ok("template_only_pair10_owner_S",
   "(i == GL_CAPTURE_PAIR) ? S : 0" in glc, "r6_compact_tpl_init owner expression")
pairs = {}
for m in re.finditer(r"#define\s+(GL_PAIR_[A-Z0-9_]+)\s+(\d+|GL_PAIR_[A-Z0-9_]+)", gh):
    pairs[m.group(1)] = m.group(2)
ok("pair_oracle_is_6",
   pairs.get("GL_PAIR_S2_PROBE") == "6" and
   pairs.get("GL_PAIR_ORACLE") == "GL_PAIR_S2_PROBE", str(pairs.get("GL_PAIR_S2_PROBE")))
chain = {
    "PROBE": pairs.get("GL_PAIR_PROBE"),
    "WRITE1": pairs.get("GL_PAIR_WRITE1"),
    "ORACLE": pairs.get("GL_PAIR_S2_PROBE"),
    "HKIP_UID": pairs.get("GL_PAIR_HKIP_UID"),
    "WRITE2": pairs.get("GL_PAIR_WRITE2"),
    "WRITE3": pairs.get("GL_PAIR_WRITE3"),
    "CLEANUP": pairs.get("GL_PAIR_CLEANUP"),
}
vals = list(chain.values())
ok("seven_unique_device_pairs",
   all(v is not None and v.isdigit() for v in vals) and
   len(set(vals)) == 7 and len(vals) == 7, str(chain))

# ---- R8 fail-closed source invariants ----
ok("glstage_global_pair_reuse_guard",
   "gl_pair_reused() || fake_lock == 0 || fake_task == 0" in glc and
   "gl_note_pair_reuse" in glc, "glstage.c")
ok("ghostlock_s1_pair_fail_closed",
   "gl_note_pair_reuse();" in gh and "FAIL-CLOSED: no further walk" in gh and
   "gl_pair_reused()" in gh, "ghostlock.c")
ok("glstage_cmp_done_handshake",
   "s->cmp_done" in glc and "cmp_done = 1" in glc.replace("__atomic_store_n(&s->cmp_done, 1", "cmp_done = 1") or
   "__atomic_store_n(&s->cmp_done, 1, __ATOMIC_RELEASE)" in glc,
   "glstage.c cmp_done")
ok("glstage_pre_cmp_abort_gate",
   "PRE-CARRIER-ABORT: skipping CMP_REQUEUE_PI" in glc and
   "__atomic_load_n(&s->abort, __ATOMIC_ACQUIRE) ||\n\t    __atomic_load_n(&s->carrier_done, __ATOMIC_ACQUIRE)" in glc,
   "glstage.c")
ok("device_compile_guards",
   'GL_TEST_* hooks are forbidden in device builds' in glc and
   'GL_PREWALK_DELAY_MS is unsafe on device' in glc and
   'GL_TEST_* hooks are forbidden in device builds' in gh, "both sources")

# ---- device binary must not contain QEMU test-hook markers ----
devbin = ROOT / "exploit/build/ghostlock-dev-unix-null"
if devbin.exists():
    data = devbin.read_bytes()
    banned = [b"GL_TEST_PRE_CARRIER_ABORT", b"GL_TEST_RT_PREEMPT",
              b"TEST_PRE_CARRIER_ABORT", b"RT-PREEMPT TEST DONE",
              b"PRE-CARRIER-ABORT TEST DONE", b"RT-PREEMPT unavailable"]
    found = [b.decode() for b in banned if b in data]
    ok("device_binary_no_test_hooks", not found, f"found={found}")
else:
    ok("device_binary_no_test_hooks", False, f"missing {devbin}")

print("\nRESULT:", "PASS" if not fails else "FAIL")
for f in fails:
    print("  FAIL:", f)
sys.exit(1 if fails else 0)
