# 需要哪些构建常量（精确清单）

> 目标构建：HMA-AL00 / HarmonyOS 4.0.0 / `Linux version 4.14.116 #1 SMP PREEMPT Wed Jan 24 01:16:33 CST 2024`（`/proc/version` 实测）。
> 来源源码：`HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz`（工作区根目录，592 MB）。
> 设备 config：`recon/kernel_config.txt`（从设备 `/proc/config.gz` 取出，`CONFIG_KALLSYMS_ALL=y`）。

---

## 一、最好的输入：这个构建的 `System.map`

有它就不需要任何别的东西。五个符号即可：

| 符号 | 用途 | 现在的用法 |
|---|---|---|
| `random_table` | 读回一个内核指针的 oracle | 写 `&random_table[5].data`，使它指向目标地址，再读 `/proc/sys/kernel/random/boot_id` 取回该处 16 字节。`+0x148` 由 `sizeof(struct ctl_table)=0x40` 与 `data` 在 `+0x8`、`boot_id` 是第 6 项推出（`drivers/char/random.c:2177` 起） |
| `empty_zero_page` | 写原语的“安全值” | HKIP 置位那两笔写的值，副作用落在该页上无害 |
| `init_cred` | 提权目标 | 写 `task->real_cred` 与 `task->cred` 指向它 |
| `hkip_uid_root_bits` | 绕过 HKIP 的 UID 检查 | `hkip_get_bit()` = `bits[pid/8]>>(pid%8)`，把本 pid 的位用一笔指针写置上 |
| `hkip_gid_root_bits` | 绕过 HKIP 的 GID 检查 | 同上 |

可选（若改用优先级 oracle 取 slide，见第三节）：`fair_sched_class`。

提取命令（在拿到 `System.map` 后）：

```bash
grep -E " (random_table|empty_zero_page|init_cred|hkip_uid_root_bits|hkip_gid_root_bits|fair_sched_class)$" System.map
```

我已写好 `scripts/device-run.sh`：给它 `System.map` 和一个运行时地址（或 `--slide`），
它会换算出这五个地址、生成 `/syms.txt`，并可 `--push` 到设备执行。

---

## 二、结构体偏移：需要“同配置”的构建才能核对

这些不是符号，是 `struct` 字段偏移。下面是我们用**设备 config** + 本包源码
（gcc 构建）得到的值，`pahole` 可直接复核：

| 结构.字段 | 偏移 | 用在哪 |
|---|---|---|
| `task_struct.pid` | `0x6f0` | HKIP 的 `pid==0` 放行（备选路线） |
| `task_struct.real_cred` | `0x8a0` | 提权第 1 笔 |
| `task_struct.cred` | `0x8a8` | 提权第 2 笔 |
| `task_struct.prio` | `0x140` | 优先级 oracle 读回值 |
| `task_struct.normal_prio` | `0x148` | 优先级 oracle 的上界 |
| `task_struct.sched_class` | `0x150` | 优先级 oracle 的取值处 |
| `task_struct.mm` | `0x640` | 泄漏到的 mm 校验 |
| `task_struct.pi_blocked_on` | `0x998` | GhostLock 的悬空指针 |
| `task_struct.stack` | `0x20` | 载体落点计算 |
| `mm_struct.owner` | `0x318` | oracle 读回的 task 指针 |
| `mm_struct.exe_file` | `0x328` | 备选读路径 |
| `cred.security` | `0x78` | SELinux permissive（若走那条） |
| `cred.fsuid` | `0x1c` | HKIP 的 fsuid 判定 |
| `sizeof(struct ctl_table)` | `0x40`（`data` 在 +8） | `random_table+0x148` |
| `sizeof(struct rt_mutex_waiter)` | `0x60` | 假 waiter 构造 |
| `mm_struct` 对象尺寸 / 每 slab 对象 | `0x380` / 36 | groom（真机 `/sys/kernel/slab/mm_struct -> :A-0000896` 已印证 896） |

**风险点**：这些偏移只与 `struct` 定义和 `CONFIG_*` 有关，与 LTO/CFI 无关，
所以只要设备是用这份源码 + 这份 config 编的，就应该一致。若你有设备的
`vmlinux`（带 DWARF），`pahole -C task_struct vmlinux` 一次就能核对。

---

## 三、若还想要“不依赖任何数据段符号”的 slide 取法

参考 `refs/ghostlock-hlk-al00`（HONOR 9X，同为 Kirin 980 / 4.14.116）的做法：
`rt_mutex_setprio()` 里 `prio = min(p->normal_prio, pi_task->prio)`，把
`pi_task` 指到 `G+0x10`，于是 `pi_task->prio` 落在 `G->sched_class`（本构建 `0x150`），
`G->prio` 就被写成 `fair_sched_class` 运行时地址的低 32 位；再从
`/proc/self/task/<tid>/stat` 第 18 字段（`task_prio()` = `prio-100`）读回，
`slide = 值 + 100 - fair_sched_class 链接低 32 位`。

这条只需要**一个**符号：`fair_sched_class`（`.rodata`，不是数据段）。它比现有的
`random_table` oracle 更省事，但同样需要一个构建常量。

---

## 四、如果拿不到 `System.map`

两个替代，按代价排序：

1. **设备的 `vmlinux`（带符号或 DWARF）** —— 直接 `pahole` + `nm`，最省事。
2. **`boot.img` / `kernel` 分区镜像** —— 我可以从里面按字符串/结构定位
   （例如按 `random_table` 里 `"boot_id"` 字符串反查表项），再配合 arm64 `Image`
   头的 `text_offset` 推算链接时地址；但如果 KASLR 在实际启动时生效，
   还需要一个运行时值来确定 slide（见第五节）。
3. **用 clang 9 + LTO + CFI 复现构建** —— 我有源码和 config，缺的是
   Android prebuilt clang 9.0.3（`r353983c`，约 500 MB）与一次数小时的构建；
   且构建结果的布局是否与华为官方一致**无法离线验证**，只能在真机上试。

---

## 五、运行时值与构建常量的关系

- 构建常量（链接时地址）只与构建有关，每次启动不变；
- KASLR slide 每次启动都可能不同；
- 现有链路需要的是 `常量 + slide`，两者都拿到才能落到绝对地址。

如果设备的启动参数带 `nokaslr`（`/proc/cmdline` 对 shell 被拒，`/proc/device-tree/chosen/bootargs`
也被 SELinux 拒），那么 slide = 0，**只要 `System.map` 就够了**——这也是我最想要的输入。

否则还需要一个运行时值：优先级 oracle 在真机上跑一次就能给出
`fair_sched_class + slide` 的低 32 位；连跑两次（两次启动）若数值相同即说明没有 KASLR。

---

## 六、可以从 Image 里自己解出符号表（已在本机构建上验证可行）

sesame 的 `tools/extract_rs`（Rust，`ghostlock-extract`）声称能从 boot.img / Image /
payload.bin / OTA 里还原 kallsyms。我在工作区内装好 Rust 并编出了它
（`refs/gh/sesame-root/build/extract/release/ghostlock-extract`），但它对**本机 4.14
Image 解析失败**：

```
error: kallsyms recovery failed: no kallsyms table found in the kernel image
       (0 token tables, 0 name blocks, image_size=0x2e0d000)
```

它要求 `REQUIRED_SYMBOLS = ["_text","_end","load_module"]`、4.20+ 的 uleb128 名字编码等，
对我们这棵 4.14 的布局不适用。

不过**数据本身完全可解**。用本机 System.map 定位后手工验证：

| 项 | 本机构建（`build/System.map`） | Image 内偏移 |
|---|---|---|
| `kallsyms_token_table` | `0xffffff8009aec900` | `0x1a6c900` |
| `kallsyms_token_index` | `0xffffff8009aecd00` | `0x1a6cd00`（256 个 u16，单调递增 ✓） |
| `kallsyms_markers` | `0xffffff8009aeb400` | u64 数组：0, 2863, 6526, 9551 … |
| `kallsyms_num_syms` | `0xffffff80098dce00` | 164866 |
| `kallsyms_names` | `0xffffff80098dcf00` | 名字流起点 |

按 `token_index` 解第一段名字流得到：

```
t_head, T_protect_start, T_text, Tdo_undefinstr, T_stext
```

与 `System.map` 头部完全一致 ⇒ **4.14 的压缩 kallsyms 表可以被离线解析**：
找 token table（256 个 NUL 结尾片段 + 256 个 u16 单调索引）→ 由 markers 定位 names
起点 → 顺序解码 → 用 offsets 数组还原地址。

所以我们并不需要华为的 `System.map`，**只要拿到这个设备的 Image（boot.img / OTA 里的
kernel）**，就能自己把全部符号（`init_cred`、`random_table`、`hkip_*_root_bits`、
`fair_sched_class` …）解出来。下一步是把这个解析器写成脚本并用本机构建做逐符号比对。

### 6.1 解析器已实现并逐符号验证（`scripts/kallsyms-extract.py`）

在本机构建上跑通：

```
[*] token_table=0x1a6c900 index=0x1a6cd00
    markers=0x1a6b400 entries=645 first=[0, 2863, 6526]
[*] accepted: names=0x185cf00 num_syms=164866
[*] decoded 164866 names, stream ends 0x20e4b8 bytes, first=['t_head','T_protect_start','T_text']
[*] wrote Image.kallsyms (164866 symbols)
```

与 `build/System.map` 逐符号核对（排除 `A` 类型的绝对符号，kallsyms 不含它们）：

| 符号 | System.map | 从 Image 解出 |
|---|---|---|
| `init_cred` | `ffffff800a4030c0` | **一致** |
| `random_table` | `ffffff800a66e670` | **一致** |
| `hkip_uid_root_bits` | `ffffff800aa0c000` | **一致** |
| `hkip_gid_root_bits` | `ffffff800aa0b000` | **一致** |
| `fair_sched_class` | `ffffff80095cdba8` | **一致** |
| `empty_zero_page` | `ffffff800a804000` | **一致** |
| `init_task` | `ffffff800a3f32c0` | **一致** |

排序后仅剩 673 行差异，全部是本地符号的命名/类型差异（例如 kallsyms 收录了
`bLength_show` 这类 System.map 里名字不同的 local 符号），**地址无一处不符**。

⇒ 只要拿到 HMA-AL00 的 boot.img / OTA 里的 kernel Image，这条脚本就能直接产出
全部偏移，不再需要任何官方符号表。
