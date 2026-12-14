#!/bin/bash
# One-glance project status: what is proven, what is not.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== kernel build ==="
if [ -f build/kout-arm64/arch/arm64/boot/Image ]; then
    echo "  Image : $(date -r build/kout-arm64/arch/arm64/boot/Image '+%Y-%m-%d %H:%M')"
else
    echo "  Image : MISSING"
fi

echo
echo "=== offset regression (must be 110/110) ==="
python3 scripts/verify-offsets.py 2>&1 | tail -2 | sed 's/^/  /'

echo
echo "=== boot baseline ==="
if [ -f work/baseline/qemu-boot-ok.log ]; then
    if grep -q "READY - entering exploit harness" work/baseline/qemu-boot-ok.log; then
        echo "  userspace boot: OK  (work/baseline/qemu-boot-ok.log)"
    else
        echo "  userspace boot: baseline has no READY marker"
    fi
    grep -A1 'hw_futex_pi_enabled' work/baseline/qemu-boot-ok.log \
        | tail -1 | sed 's/^/  /'
else
    echo "  no baseline captured"
fi

echo
echo "=== exploit ==="
ls -1 exploit/build/* 2>/dev/null | sed 's/^/  /' || echo "  nothing built"
echo
echo "  STATUS (authoritative: notes/CURRENT-STATE.md)"
cat <<'TXT'
    -- proven, with evidence --
      EDEADLK rollback + dangling pi_blocked_on          3/3
      kernel walks the dangling pointer                  work/baseline/proof-edeadlk.log
      1288-byte kernel-stack overwrite hits the waiter   proof-stamp-landed.log
      KASLR slide readable as ordinary user              /proc/kallsyms
      KernelSnitch recovers an mm_struct address         21/21, 19/19, 17/17
      core_pattern turns a normal-user crash into uid 0  work/logs/cp-probe-r2.log
      write primitive = pointer write, one BUG_ON        notes/EVIDENCE.md section 4
    -- current state (2026-12-14) --
      QEMU: zero-symbol uid 0 DONE (no /syms.txt, no kallsyms)
        slide from the fake-task sched_class capture, 6/6 derived addresses
        verified: work/logs/scapq-nosym-r2.log, scap-drain-r3.log
      -- the remaining blocker is DEVICE side --
      G1 carrier: erec payload is 0x30 short of the waiter on the device;
        mcast carrier integrated (GL_WAITER_OFF=0x98, margin only 0x10)
      B: two-groom S2 placement + bytezero integration still in flight
        see work/diag/DEVICE-RUN-PLAN-A.md
TXT
