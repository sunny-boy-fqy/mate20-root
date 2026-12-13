set pagination off
set confirm off
set height 0
target remote :1247
set $head = (unsigned long long)(0xffffff800a3f32c0 + 0x5f0)
set $n = *(unsigned long long *)$head
set $i = 0
while $i < 200
  set $t = (unsigned long long)$n - 0x5f0
  set $mm = *(unsigned long long *)($t + 0x640)
  set $st = *(unsigned long long *)($t + 0x20)
  printf "T %#lx pid=%d mm=%#lx stack=%#lx pibo=%#lx comm=", $t, *(int *)($t + 0x6f0), $mm, $st, *(unsigned long long *)($t + 0x998)
  x/s ($t + 0x8b0)
  if ($mm != 0)
    find $st, $st + 0x4000, (unsigned long long)0x4141414141414141
  end
  set $n = *(unsigned long long *)$n
  if ($n == $head)
    set $i = 200
  end
  set $i = $i + 1
end
detach
quit
