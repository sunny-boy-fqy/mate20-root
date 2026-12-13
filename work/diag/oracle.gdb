set pagination off
set confirm off
set height 0
target remote :1247
printf "S = %#lx\n", $ts
detach
quit
