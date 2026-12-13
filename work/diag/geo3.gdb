set pagination off
set confirm off
set height 0
target remote :1247
set $head = (unsigned long long)(0xffffff800a3f32c0 + 0x5f0)
set $n = *(unsigned long long *)$head
set $i = 0
set $p = 0
while $i < 400
  set $t = (unsigned long long)$n - 0x5f0
  set $mm = *(unsigned long long *)($t + 0x640)
  set $pid = *(int *)($t + 0x6f0)
  if ($mm != 0 && $pid > 100)
    set $p = $t
  end
  set $n = *(unsigned long long *)$n
  if ($n == $head)
    set $i = 400
  end
  set $i = $i + 1
end
printf "LEADER=%#lx\n", $p
set $lstk = *(unsigned long long *)($p + 0x20)
printf "LEADER stack=%#lx pibo=%#lx\n", $lstk, *(unsigned long long *)($p + 0x998)
set $g = $p + 0x7a0
set $q = *(unsigned long long *)$g
set $j = 0
while $j < 8
  set $th = (unsigned long long)$q - 0x7a0
  set $st = *(unsigned long long *)($th + 0x20)
  set $pb = *(unsigned long long *)($th + 0x998)
  printf "THREAD %#lx tid=%d stack=%#lx pibo=%#lx\n", $th, *(int *)($th + 0x6f0), $st, $pb
  if ($st != $lstk && $pb == 0)
    find $st, $st + 0x4000, (unsigned long long)0x4141414141414141
  end
  set $q = *(unsigned long long *)$q
  if ($q == $g)
    set $j = 8
  end
  set $j = $j + 1
end
detach
quit
