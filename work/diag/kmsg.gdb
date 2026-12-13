set pagination off
set confirm off
set height 0
target remote :1247
set $buf = 0xffffff800a823480
find $buf, $buf + 0x100000, (unsigned long long)0x4147454b4d53474d
find $buf, $buf + 0x100000, (unsigned long long)0x4741544d534d4b
printf "buf[0..7]=%#lx %#lx\n", *(unsigned long long *)$buf, *(unsigned long long *)($buf+8)
detach
quit
