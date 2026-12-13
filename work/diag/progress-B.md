# 路线 B 进度（管道内核页读通道）

每行：`HH:MM 结论 日志名`

## 环境事实（先记下来，两条路线共用）

- 22:10 **`/tmp` 在 DSH 的 bash 沙箱里是每次调用新建的私有 tmpfs**（`bwrap --tmpfs /tmp`）。
  ⇒ `flock /tmp/gl-qemu.lock` 在两次 bash 调用之间**无法互斥**（每次 /tmp 都是空的，锁文件不存在）。
  用 workspace 里的锁（`work/diag/qemu.lock`）才有意义；仍需 lead 通知 capture 一起改。
- 22:10 QEMU 内核 `# CONFIG_TRANSPARENT_HUGEPAGE is not set`，`# CONFIG_DEVMEM is not set`，
  `# CONFIG_PROC_KCORE is not set`，`CONFIG_SLAB_FREELIST_RANDOM=y`，`CONFIG_MEMCG=y`（无 kmalloc-cg 缓存）。
- 22:10 计划 §3.2 的第二个 groom 不是唯一路：QEMU 里 `AF_PACKET` RX_RING 的
  `alloc_one_pg_vec_page()` 是 `__get_free_pages(order=3)`（32 KiB、线性映射、可被 pagemap 读出 PFN），
  `close(socket)` 时 `free_pages(...,3)` 直接把这块还给 buddy 的 order-3 链表头；
  而 `KALLOC 32k` 缓存是 order-3/1 对象（slab_order(32768)=3），
  所以 `F_SETPIPE_SZ(2 MiB)` 的 `kcalloc(512,40)=20480B` 会**确定性地**落在这块上，
  `pipe->bufs` 就等于我们已知的 KVA。⇒ 不需要 KernelSnitch/groom 就能拿到"已知地址的 pipe_buffer"。
  这条只在 QEMU root（CAP_NET_RAW + pagemap CAP_SYS_ADMIN + /dev/kmsg）下成立，设备上不可用。
