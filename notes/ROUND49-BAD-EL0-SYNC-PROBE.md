# Round 49: EL0 synchronous exception probe

## Goal

Test whether user-mode HVC or SMC reaches `bad_el0_sync()` in the HMA-AL00
vendor kernel running under QEMU. That handler calls `__show_regs()` and then
delivers SIGILL, which could expose the current task's kernel stack while
allowing a signal handler to resume the same process.

## Probe

`exploit/tools/probe_bad_el0_sync.c` drops to UID/GID 2000, installs a SIGILL
handler that advances the saved PC by one AArch64 instruction, then executes
HVC, SMC, WFI and WFE. Each operation is followed by a userspace status line.

Build and run:

```sh
toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc \
  -static -O2 -Wall -Wextra exploit/tools/probe_bad_el0_sync.c \
  -o exploit/build/probe_bad_el0_sync
TIMEOUT=240 bash scripts/run-exploit.sh \
  exploit/build/probe_bad_el0_sync codex-bad-el0-sync-r2 240
```

Log: `work/logs/codex-bad-el0-sync-r2.log`.

## Result

The payload ran as UID 2000 and completed successfully:

```text
[bad-el0] uid=2000
[bad-el0] hvc signals=1 si_code=1
[bad-el0] smc signals=2 si_code=1
[bad-el0] wfi signals=2 si_code=1
[bad-el0] wfe signals=2 si_code=1
```

The serial log contains no `Bad EL0 synchronous exception` or `task.stack`
line. In `entry.S`, exception class `ESR_ELx_EC_UNKNOWN` is routed to
`el0_undef`, which calls `do_undefinstr()` and injects `ILL_ILLOPC`. HVC and
SMC from this EL0 context therefore take the ordinary undefined-instruction
path in this run. WFI and WFE return without a signal. The candidate does not
provide the proposed recoverable stack disclosure in this QEMU configuration.

Source inspection also narrows the original debug-exception hypothesis.
`el0_dbg` sends classes with bit 0 clear to `do_debug_exception()` and classes
with bit 0 set to `bad_el0_sync()`. Lower-EL breakpoint, software-step and
watchpoint classes are the even-numbered forms, while their odd forms denote
current-EL exceptions. A normal EL0 debug event therefore follows the debug
handler path. `SCTLR_EL1_SET` also sets `SCTLR_EL1_NTWI` and `SCTLR_EL1_NTWE`,
consistent with WFI and WFE not trapping here.

The QEMU harness PID 1 remains root by design. Only the payload's printed UID
establishes the privilege level for this probe.

## Status

This does not change the root-exploit status. The self-referential write
primitive remains distinct from an arbitrary-value write, and the end-to-end
UID 2000 to UID 0 path has not been demonstrated.
