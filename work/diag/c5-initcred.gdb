set pagination off
set confirm off
set height 0
target remote :1247
# QEMU build, nokaslr: link-time address of init_cred (same value the binary
# prints as link+slide).  Dump the first 0x40 bytes: usage at +0, then the
# uid/gid fields.  C5 asks whether the rb_erase collateral write lands at
# init_cred+8 or +0x10 (both are inside the object here, unlike sysctl_bootid).
set $ic = 0xffffff800a4030c0
printf "init_cred[0..7] = %#lx %#lx %#lx %#lx %#lx %#lx %#lx %#lx\n", \
  *(unsigned long long*)($ic+0x00), *(unsigned long long*)($ic+0x08), \
  *(unsigned long long*)($ic+0x10), *(unsigned long long*)($ic+0x18), \
  *(unsigned long long*)($ic+0x20), *(unsigned long long*)($ic+0x28), \
  *(unsigned long long*)($ic+0x30), *(unsigned long long*)($ic+0x38)
printf "init_cred[8..15]= %#lx %#lx %#lx %#lx %#lx %#lx %#lx %#lx\n", \
  *(unsigned long long*)($ic+0x40), *(unsigned long long*)($ic+0x48), \
  *(unsigned long long*)($ic+0x50), *(unsigned long long*)($ic+0x58), \
  *(unsigned long long*)($ic+0x60), *(unsigned long long*)($ic+0x68), \
  *(unsigned long long*)($ic+0x70), *(unsigned long long*)($ic+0x78)
detach
quit
