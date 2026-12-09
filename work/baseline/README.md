# Proven-good baseline

| file | what it proves |
|---|---|
| `qemu-boot-ok.log` | vendor kernel reaches userspace; `hw_futex_pi_enabled=1`; 8 CPUs |
| `proof-edeadlk.log` | the GhostLock `-EDEADLK` rollback reproduces (3/3 runs) |
| `proof-timeout-unblock.log` | a futex **timeout** returns the waiter to userspace (signals do not) |
| `proof-stamp-landed.log` | the MCAST stamp overwrites `waiter->lock`; kernel faults in `_raw_spin_trylock` from `rt_mutex_adjust_prio_chain` |
| `kernel.config`, `System.map`, `carriers.h` | exact build these were measured on |
| `SHA256SUMS` | digests |

Rebuild / re-measure with:
```
python3 scripts/verify-offsets.py     # 110/110
python3 scripts/measure-carriers.py --write
python3 scripts/gen-target.py
```
