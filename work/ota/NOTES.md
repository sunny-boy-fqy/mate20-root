# HMA-AL00 HarmonyOS 4.0.0.121 OTA → 设备内核符号表

包：`update_full_base.zip`（4.94 GB，SignApk 签名）
- `VERSION.mbn` = `HMA-LGRP1-CHN 104.0.0.121`
- 设备 `ro.build.description` = `HMA-AL00-user 104.0.0 HUAWEIHMA-AL00 121-CHN-LGRP1 release-keys` ⇒ 同一构建
- `UPDATE.APP`（5.90 GB）→ 内含 boot.img（`ANDROID!`，page=2048，kernel=gzip，22,505,149 字节，
  kernel_addr=0x80000）→ 解压得 `Image-hma`（0x37f280c 字节）
- banner 与设备 `/proc/version` **逐字节一致**：
  `Linux version 4.14.116 (HarmonyOS@localhost) (Android (5484270 based on r353983c) clang version 9.0.3 ...) #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024`
- `python3 scripts/kallsyms-extract.py work/ota/Image-hma` → `Image-hma.kallsyms`（205184 个符号）

关键符号（链接时地址）：

| 符号 | 地址 |
|---|---|
| `_text` | `0xffffff8008080000` |
| `empty_zero_page` | `0xffffff800b873000` |
| `init_cred` | `0xffffff800b3d4060` |
| `random_table` | `0xffffff800b662220` |
| `hkip_uid_root_bits` | `0xffffff800ba71000` |
| `hkip_gid_root_bits` | `0xffffff800ba72000` |
| `fair_sched_class` | `0xffffff800a35af30` |
| `init_task` | `0xffffff800b3c3200` |

`work/ota/syms-hma.txt` 是 `ghostlock-dsym` 需要的 `/syms.txt` 格式。
