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
    -- the single blocker --
      the leaked mm_struct is never released
        (mm_users=0 but mm_count=8 -> one active_mm grab per vCPU;
         the churn lowers it to 1, the last reference does not go away)
        see notes/OPEN-PROBLEMS.md section 1
    -- not done --
      reclaim of the order-3 slab, fake page, pointer write, end to end
TXT
