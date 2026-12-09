# Offline-build kernel patches

These let the HMA-AL00 vendor kernel reach user space on a generic aarch64
machine. Every one of them replaces a *device-specific assumption* with that
code's own "hardware absent" error path. None changes a layout, a CONFIG, or
any code path the exploit uses — `scripts/verify-offsets.py` re-proves that
(110/110 checks) after any rebuild.

| # | file | change | why it is needed off-device |
|---|---|---|---|
| 1 | `drivers/block/loop.c` | `nr = 0` instead of `CONFIG_BLK_DEV_LOOP_MIN_COUNT` when `max_loop` is unset | `block/mas_blk_*.S` ships as pre-generated assembly from a different source revision than the packaged headers, so any `request_queue` they touch uses stale offsets and oopses. The loop driver is unused here. |
| 2 | `drivers/block/brd.c` | `rd_nr` defaults to 0 | same `mas_blk` queue-creation crash |
| 3 | `drivers/hisi/tzdriver/core/tc_client_driver.c` | init `g_tc_ns_dev_list` before the early-return paths | list head was initialised only at the end of the function; no `trusted_core` DT node ⇒ early return ⇒ NULL list |
| 4 | `drivers/hisi/tzdriver/core/tc_client_driver.c` | `tc_ns_client_open()` refuses with `-ENODEV` when `g_dev_node == NULL` | single gate that makes every in-kernel TEE client take its error path instead of walking uninitialised state |
| 5 | `drivers/hisi/tzdriver/core/session_manager.c` | `g_service_list` statically initialised | same class of bug |
| 6 | `drivers/hisi/tzdriver/core/tz_spi_notify.c` | `g_ta_callback_func_list` statically initialised | same class of bug |
| 7 | `drivers/hisi/tzdriver/ion/dynamic_ion_mem.c` | `g_dynamic_mem_list` statically initialised | same class of bug |
| 8 | `drivers/staging/android/ion/mm/ion_tee_op.c` | `open_ion_sessions()` returns early when there is no `trusted_core` node | secmem sessions are optional; the initcall has no failure path |
| 9 | `drivers/scsi/ufs/ufs-kirin.c` | `uie_open_session_late()` reports the error instead of `BUG()` | it is a `late_initcall`, so the BUG kills every boot without secure world |
| 10 | `drivers/tty/serial/amba-pl011.c` | pinctrl lookup failure is non-fatal (clear `pinctrl`/`pins_*`, guard the three `pinctrl_select_state` call sites with `IS_ERR_OR_NULL`) | a generic machine has no pinmux node; failing the probe leaves the kernel with no tty at all, and the leftover `ERR_PTR` oopses in `register_console()` |

Boot command line adds `hhee_enable=false`: HKIP then uses its software bitmap
instead of trapping into a non-existent EL2 monitor.

CPU model must be `cortex-a76`: the vendor's `has_ssbd_mitigation()` executes
an unguarded `hvc` unless the CPU advertises SSBS.
