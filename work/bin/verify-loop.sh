#!/bin/bash
# Retry the whole reclaim until it lands on a boot where the target slab is the
# LOWER half of its 64 KiB region (bit15 == 0), which is the only case where the
# order-3 buddy sits above it and the merge can be made deterministic.
#
# Each attempt is a full boot, so this is slow; it stops at the first
# MARKER PRESENT.
set -u
cd "$(dirname "$0")/../.." || exit 1
ATTEMPTS="${1:-6}"
for i in $(seq 1 "$ATTEMPTS"); do
    # Timestamped names: reusing loop-$i meant a rerun overwrote the log while
    # a previous attempt's values were still being read, which produced
    # mismatched page addresses in the verdict.
    name="loop-$(date +%H%M%S)-$i"
    echo "===== attempt $i/$ATTEMPTS ($name) ====="
    out=$(bash work/bin/verify-marker.sh "$name" 2>&1)
    echo "$out" | grep -aE "upper half|RESULT|page\[0\]|armed|order3 spray|mm slabs" | tail -6
    if echo "$out" | grep -q "MARKER PRESENT"; then
        echo "*** SUCCESS on attempt $i ***"
        exit 0
    fi
done
echo "no success in $ATTEMPTS attempts"
exit 1
