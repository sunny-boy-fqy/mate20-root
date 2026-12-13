# 设备侧读回介质候选：32 KiB BPF array map（kmalloc-32k = order-3）

## 机制

`bpf_map_area_alloc()`（`kernel/bpf/syscall.c:111`）：

```c
if (size <= (PAGE_SIZE << PAGE_ALLOC_COSTLY_ORDER))   /* ≤ 32 KiB */
    area = kmalloc_node(size, GFP_USER | __GFP_ZERO, numa_node);
else
    return __vmalloc(...);
```

`array_map_alloc()` 里 `array_size = sizeof(struct bpf_array) + round_up(value_size,8) * max_entries`，
而 `sizeof(struct bpf_array) = 192`（`pahole build/kout-arm64/vmlinux`）。

⇒ **`value_size = 32576`、`max_entries = 1`** 时 `array_size = 192 + 32576 = 32768`
正好命中 kmalloc-32k（order-3、1 对象），可以从 buddy 抢到刚被 `discard_slab()`
归还的那块 32 KiB `mm_struct` slab 页。

value 区从 `S+0xC0` 起、到 `S+0x7FC0`，覆盖
- pair0 假锁 `S+0x400`
- fake task 的 `sched_class` `S+0x1550`
两处都在 value 区里 ⇒ walk 写完后用 `BPF_MAP_LOOKUP_ELEM` 就能读回。

## QEMU 实测

| 运行 | 结论 |
|---|---|
| `work/logs/bpf-r1.log` | `BPF_MAP_CREATE -> 3 errno=0`、`BPF_MAP_LOOKUP_ELEM -> 0`、`BPF-READBACK-CHANNEL AVAILABLE` |
| `work/logs/bpf-r2.log` | **`setuid(2000)` 后仍 `BPF_MAP_CREATE -> 3 errno=0`、`LOOKUP -> 0`** ⇒ `UNPRIV-BPF-MAP AVAILABLE`；但 `value_size=32704` 时 `array_size=32896 > 32768` 走了 **vmalloc**（slabinfo 差分只看到 `kmalloc-128 +32`，没有 kmalloc-32k） |
| `work/logs/bpf-r3.log` | 待填：`value_size=32576` 应看到 `kmalloc-32k` 的 active/slabs 变化 |

## 设备上的未知

只有一条：`/proc/sys/kernel/unprivileged_bpf_disabled`（真机上该文件 **Permission denied**，
读不到）。若为 0 ⇒ 这条读回介质在设备上可用；若为 1 ⇒ 只有 root 能建 map，不可用。
可用只读探测间接确认（例如 `bpf(BPF_MAP_CREATE)` 的 errno 是 `EPERM` 还是别的）。

## 与路线 B（管道）的比较

| | BPF map | 管道 bufs |
|---|---|---|
| 载体 size | 32768 → kmalloc-32k（order-3，1 对象） | 10240 → kmalloc-16k（order-3，**2** 对象） |
| 需要几块被丢弃的页 | **1** | **2**（S2+0 与 S2+0x4000） |
| 需要额外权限 | 无（若 unpriv bpf 允许） | 设备上**无** `CAP_SYS_RESOURCE` ⇒ 只能 1 MB pipe（10240B） |
| 读回方式 | `BPF_MAP_LOOKUP_ELEM` | `read()` |
| 设备未知 | `unprivileged_bpf_disabled` | 两块 slab 同次 discard 的概率（≈0.5） |

## 设备实测结论（2026-12-13，`work/diag/bpf_dev_probe.c`）

```
uid=2000 BPF_MAP_CREATE(32576) -> -1 errno=13 (Permission denied)
DEV-BPF-READBACK UNAVAILABLE
```

⇒ **BPF map 介质在真机上不可用**（SELinux 或 `unprivileged_bpf_disabled=1`）。
本候选**否决**，设备侧读回交给管道方案。

## 管道方案的前提在真机成立（`work/diag/pipe_dev_probe.c`）

```
uid=2000 F_SETPIPE_SZ(1048576) -> 1048576 errno=0 (Success)   slots=256, bufs_bytes=10240
uid=2000 F_SETPIPE_SZ(524288)  -> 524288  errno=0 (Success)   slots=128, bufs_bytes=5120
uid=2000 F_SETPIPE_SZ(262144)  -> 262144  errno=0 (Success)   slots=64,  bufs_bytes=2560
```

⇒ uid 2000 无需 `CAP_SYS_RESOURCE` 就能把 pipe 调到 1 MB；`kcalloc(256,40)=10240B`
落 **kmalloc-16k = order-3 slab、2 个 16 KiB 对象**（`S+0` 与 `S+0x4000`）。
**这是设备侧读回的唯一可行介质**（`piperead` 路线）。
