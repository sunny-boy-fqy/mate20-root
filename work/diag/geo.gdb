set pagination off
set confirm off
set height 0
set width 0
set non-stop off
set target-async off
set mi-async off
target remote :1247
hbreak *0xffffff8008157a50
hbreak *0xffffff80092c560c
continue
printf "HIT1 pc=%#lx x26=%#lx sp=%#lx stack=%#lx\n", $pc, $x26, $sp, ($sp & ~0x3fff)
continue
printf "HIT2 pc=%#lx x26=%#lx sp=%#lx stack=%#lx buf=%#lx\n", $pc, $x26, $sp, ($sp & ~0x3fff), ($sp + 0x30)
continue
printf "HIT3 pc=%#lx x26=%#lx sp=%#lx stack=%#lx buf=%#lx\n", $pc, $x26, $sp, ($sp & ~0x3fff), ($sp + 0x30)
detach
quit
