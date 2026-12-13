set pagination off
set confirm off
set height 0
target remote :1247
printf "MM=%#lx PAGE=%#lx\n", $mm, $page
printf "mm: mm_users=%u mm_count=%u\n", *(unsigned int *)($mm+0x48), *(unsigned int *)($mm+0x4c)
# Walk the 36 slots the slab would have (object stride 896) and count how many
# still look like an mm_struct: task_size is always BITS_PER_LONG/2 = 0x8000000000.
set $i = 0
set $n = 0
while $i < 36
  set $ts = *(unsigned long long *)($page + $i*896 + 0x30)
  if $ts == 0x8000000000
    set $n = $n + 1
  end
  set $i = $i + 1
end
printf "slots with task_size=0x8000000000: %d / 36\n", $n
printf "first 4 slots task_size: %#lx %#lx %#lx %#lx\n", *(unsigned long long *)($page+0x30), *(unsigned long long *)($page+0x30+896), *(unsigned long long *)($page+0x30+1792), *(unsigned long long *)($page+0x30+2688)
printf "neighbour lower half %#lx first words: %#lx %#lx\n", $page-0x8000, *(unsigned long long *)($page-0x8000), *(unsigned long long *)($page-0x8000+8)
printf "neighbour upper half %#lx first words: %#lx %#lx\n", $page+0x8000, *(unsigned long long *)($page+0x8000), *(unsigned long long *)($page+0x8000+8)
detach
quit
