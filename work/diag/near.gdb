set pagination off
set confirm off
set height 0
target remote :1247
printf "S=%#lx\n", $s
find $s - 0x40000, $s + 0x40000, (unsigned long long)0x4d4d5245434c3031
printf "exact S: %#lx\n", *(unsigned long long *)$s
detach
quit
