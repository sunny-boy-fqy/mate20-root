#!/bin/bash
# Sweep the payload index where the poison 0xdead0000dead0000 is written, and
# report the fault address the kernel produced.  A correct index shows up as a
# fault at 0xdead0000dead0000; anything else panics or survives.
ROOT=/home/fangqiyu/projects/mate20-root
for idx in "$@"; do
  fakeroot -- bash $ROOT/scripts/mk-initramfs.sh $ROOT/exploit/build/stamp_scan >/dev/null 2>&1
  out=$ROOT/work/logs/scan_$idx.log
  TIMEOUT=120 timeout 130 ~/qemu-arm64/root/usr/bin/qemu-system-aarch64 -machine virt \
    -cpu cortex-a76 -smp 8 -m 2048 -kernel $ROOT/build/kout-arm64/arch/arm64/boot/Image \
    -initrd $ROOT/build/initramfs.cpio.gz \
    -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false glargs=$idx" \
    -nographic -no-reboot > "$out" 2>&1
  addr=$(grep -oE "virtual address [0-9a-f]+" "$out" | head -1 | awk '{print $3}')
  verdict=$(grep -c "NO CRASH" "$out")
  printf 'index %-6s fault=%-20s %s\n' "$idx" "${addr:-none}" \
     "$([ "$addr" = "dead0000dead0000" ] && echo '<<< LOCK FIELD' || ([ "$verdict" -gt 0 ] && echo 'no landing' || echo 'other'))"
done
