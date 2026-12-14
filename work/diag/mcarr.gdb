set pagination off
set confirm off
set height 0
target remote :1247
break *0xffffff80095886c0 if $x2 == 0x108
continue
printf "HIT dst=%#lx len=%#lx src=%#lx\n", $x0, $x2, $x1
set $stack = ((unsigned long long)$sp) & ~0x3fff
set $E = $stack + 0x3ec0
printf "STACK=%#lx E=%#lx D_c=%#lx (static prediction 0x220)\n", $stack, $E, $E - (unsigned long long)$x0
detach
quit
