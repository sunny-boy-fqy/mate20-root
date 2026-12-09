#!/bin/bash
# Read mm_cachep->node[0].nr_partial directly from the guest kernel.
#
# This is the condition that gates slab discarding:
#     if (!new.inuse && n->nr_partial >= s->min_partial)  -> discard
# and /proc/slabinfo does not expose it, so GDB is the only way to see whether
# the seed slabs really are holding nr_partial above min_partial (5).
#
# Offsets on this build: CONFIG_DEBUG_SPINLOCK is off so spinlock_t is 4 bytes
# and kmem_cache_node.nr_partial sits at +8; CONFIG_SLUB_DEBUG puts nr_slabs
# after it.  struct kmem_cache.node[] is at the offset GDB computes from DWARF.
set -u
cd "$(dirname "$0")/../.." || exit 1
NAME="${1:-nrpartial}"
LOG="work/logs/$NAME.log"
rm -f "$LOG"
# 90s gives us time to attach during the post-reclaim hold while the seed
# processes are still alive and holding the partial list up.
QEMU_DEBUG=1 bash scripts/run-exploit.sh exploit/build/mm_reclaim_probe "$NAME" 900 \
    0xffffffc000000000,0xffffffc080000000 >work/logs/$NAME.out 2>&1 &
QP=$!
# Stop as soon as the probe holds OR the half-alignment gate rejected this boot
# (in which case there will never be a hold and waiting the full timeout is
# pointless).
for i in $(seq 1 300); do
    if grep -aq "RECLAIM_HOLD\|upper half of its 64K" "$LOG" 2>/dev/null; then break; fi
    kill -0 $QP 2>/dev/null || break
    sleep 2
done

if grep -aq "upper half of its 64K" "$LOG" 2>/dev/null; then
    echo "[np] this boot landed on the upper half; rerun for a lower-half one"
    kill $QP 2>/dev/null
    exit 2
fi
grep -aE "groom\]|mm slabs|order3 spray|RECLAIM_HOLD" "$LOG" | tail -6
TEXT=$(grep -a "\.text :" "$LOG" | sed -n 's/.*\.text : \(0x[0-9a-f]*\).*/\1/p')
if [ -z "$TEXT" ]; then echo "[np] no text base"; kill $QP 2>/dev/null; exit 1; fi
SLIDE=$(python3 -c "print(hex(int('$TEXT',16)-0xffffff8008080000))")
echo "[np] slide=$SLIDE"
# Read mm_cachep by ABSOLUTE address, computed here, because symbol lookups
# inside gdb keep resolving to the pre-KASLR static addresses: `file vmlinux`
# already defines them, so add-symbol-file only creates a shadowed second copy.
MCP=$(python3 -c "print(hex(0xffffff800a805a30+int('$SLIDE',16)))")
echo "[np] mm_cachep @ $MCP"
cat > /tmp/np.gdb <<GEOF
set pagination off
set confirm off
set remotetimeout 60
target remote :1247
printf "=== mm_cachep slot @ %#lx ===\n", $MCP
x/1gx $MCP
set \$cp = *(unsigned long *)$MCP
printf "mm_cachep = %#lx\n", \$cp
printf "\n--- kmem_cache fields (offsets from this build's DWARF) ---\n"
printf "\n--- mm_cache geometry ---\n"
printf "size(0x18)=%u object_size(0x1c)=%u\n", *(unsigned int *)(\$cp+0x18), *(unsigned int *)(\$cp+0x1c)
printf "min_partial(0x10)=%lu cpu_partial(0x24)=%u\n", *(unsigned long *)(\$cp+0x10), *(unsigned int *)(\$cp+0x24)
set \$node = *(unsigned long *)(\$cp+0x160)
printf "node[0]=%#lx\n", \$node
printf "  nr_partial(+0x8) = %lu\n", *(unsigned long *)(\$node+0x8)
printf "  partial.next(+0x10) = %#lx\n", *(unsigned long *)(\$node+0x10)
printf "  partial.prev(+0x18) = %#lx\n", *(unsigned long *)(\$node+0x18)
detach
quit
GEOF
GDB=./toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb
for attempt in 1 2 3; do
    echo "[np] gdb attempt $attempt"
    out=$(timeout 240 "$GDB" -q -batch -x /tmp/np.gdb 2>&1)
    echo "$out" | tail -24
    echo "$out" | grep -q "nr_partial" && break
    sleep 10
done
kill $QP 2>/dev/null
