set pagination off
set confirm off
set height 0
target remote :1247
set $pr = $pipe_read_link + $slide
printf "SLIDE=%#lx PIPE_READ_RT=%#lx\n", $slide, $pr
break *$pr
continue
set $pipe = (struct pipe_inode_info *)((struct file *)((struct kiocb *)$x0)->ki_filp)->private_data
printf "PIPE=%#lx buffers=%u nrbufs=%u\n", (unsigned long)$pipe, (unsigned int)$pipe->buffers, (unsigned int)$pipe->nrbufs
set $b = (unsigned long)$pipe->bufs
printf "BUFS=%#lx page0=%#lx off0=%u len0=%u ops0=%#lx\n", $b, *(unsigned long *)$b, *(unsigned int *)($b+8), *(unsigned int *)($b+12), *(unsigned long *)($b+16)
set $S = $b & ~0x7fffull
set $pg = (0xffffffb000000000 | (($S - 0xffffffc000000000) >> 6))
set $off = $b & 0xfffull
printf "S=%#lx PG=%#lx OFF=%#lx\n", $S, $pg, $off
set *(unsigned long *)$b = $pg
set *(unsigned int *)($b + 8) = (unsigned int)$off
printf "POKED page=%#lx off=%u len=%u\n", *(unsigned long *)$b, *(unsigned int *)($b+8), *(unsigned int *)($b+12)
detach
quit
