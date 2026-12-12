# f.md 逐题答案

本树取自当前目录的 `HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz`。源码路径以包内 `Code_Opensource/kernel/` 为根。版本为 **4.14.116**（`Makefile:9–11`），上游对照取自本机的 `linux-4.14.116.tar.xz`（`Makefile:2–4`）。

## A. 指针格式化

### 1. `pointer()` 有 `case 'x'` 吗？

**否。** `lib/vsprintf.c:1771–1868` 是完整的外层 `switch (*fmt)`。非空指针遇到 `%px` 时没有匹配项，执行 `switch` 后的 `1869–1876`。这些行设置小写十六进制，并将 `(unsigned long)ptr` 交给 `number()`。按题中未指定宽度的写法，arm64 上输出 16 位，左侧补零，无 `0x` 前缀（默认宽度见 `1759`）。`vsnprintf()` 在 `2195–2199` 消耗后缀，所以输出末尾没有字符 `x`。若指针为空，`1761–1768` 提前用 `string()` 输出按字段宽度排版的 `(null)`。

### 2. 无修饰的 `%p` 会输出非空指针的原值吗？

**是。** `lib/vsprintf.c:2013–2015` 解码 `p` 后把格式串位置移到下一个字符，`2195–2197` 把这个位置和指针传给 `pointer()`。若格式串在 `%p` 处结束，`1771` 的 `switch` 看到的是字符串终止符。若后面是空格等分隔符，同样没有匹配项。`1874` 设定十六进制，`1876` 直接传入 `(unsigned long)ptr`。`1872` 的 `ZEROPAD` 只在文本左侧补字符 `0`，指针值保持原样。

### 3. 本树有格式化指针用的哈希函数吗？

**否。** 在源码包的 C、头文件及汇编等源文件中均未找到 `ptr_to_id` 或 `ptr_to_id_skip_func`。就题中的输出行为，`lib/vsprintf.c:1771–1876` 的分派和末尾的 `number()` 也没有把指针映射成哈希标识。树里确有通用函数 `hash_ptr()`，它对转为 `unsigned long` 的指针调用 `hash_long()`（`include/linux/hash.h:88–91`）。`pointer()` 的这些格式均未用它生成指针文本。

第 1–3 题在上游 4.14.116 的结论相同。上游 `lib/vsprintf.c:1720–1857` 同样没有 `case 'x'`，`1858–1865` 直接格式化指针，`2184–2188` 消耗后缀。

### 4. `%pK` 和 `%p` 都读取 `kptr_restrict` 吗？

**否。每格式化一个 `%pK` 读取 1 次，每格式化一个无修饰 `%p` 读取 0 次。** 本树 `lib/vsprintf.c:1842–1843` 把 `K` 交给 `restricted_pointer()`，唯一取值表达式在 `1359` 的 `switch (kptr_restrict)`。`1346` 是变量定义，`1367` 是注释。无修饰的非空 `%p` 走 `1869–1876`。空指针的普通格式走 `1761–1768`，该判断也明确让 `K` 继续分派。

| `kptr_restrict` | 本树的 `%pK` 输出 | 依据（`lib/vsprintf.c`） |
| --- | --- | --- |
| 0 | 用传入指针的数值调用 `number()`。 | `1360–1362`、`1396` |
| 1 | 硬中断、正在处理软中断或 NMI 中输出 `pK-error`。其余上下文要求当前进程有 `CAP_SYSLOG`、有效 UID 等于实际 UID、有效 GID 等于实际 GID。三项都满足时格式化原值，否则将指针置空后格式化数值零。 | `1370–1371`、`1382–1387`、`1396` |
| 2 或其他值 | 将指针置空，格式化数值零。 | `1389–1396` |

上游 4.14.116 在 `lib/vsprintf.c:1791–1831` 的 `case 'K'` 内直接作判断，同样只在 `1792` 读取一次，数值输出共用 `1858–1865`。本树将判断和数值格式设置移入 `1349–1396` 的辅助函数，取值规则相同。

## B. hwlogger 条目

本节单独给出的行号均属 `drivers/staging/android/hwlogger/hw_logger.c`。上游 4.14.116 源码包没有 `drivers/staging/android/hwlogger/` 这个驱动目录。

### 5. `r_all` 有其他赋值点吗？三个判断分别影响什么？

**否。** 第 `122` 行声明字段，唯一赋值在 `logger_open():648–649`，取打开时的 `in_egroup_p(inode->i_gid) || capable(CAP_SYSLOG)`。三个判断的主体都调用 `get_next_entry_by_uid()` 并更新 `r_off`。当 `r_all` 为真时，三个调用均跳过。

| 位置 | 跳过 UID 筛选后做什么 |
| --- | --- |
| `logger_read():370–372` | 用当前 `r_off` 检查队列是否为空，然后计算并读取当前条目（`375–389`）。 |
| `logger_poll():711–713` | 直接比较 `w_off` 和 `r_off`，两者不同就同时置位 `POLLIN` 和 `POLLRDNORM`（`715–716`）。 |
| `LOGGER_GET_NEXT_ENTRY_LEN:765、772–774` | 直接按当前条目计算用户头长加消息长，队列为空则返回 0（`776–780`）。 |

### 6. 条目头的 `euid` 取自写入者的有效 UID 吗？

**用户写入路径是。** `hw_logger_write_iter()` 在第 `528` 行声明 `struct logger_entry header`，第 **`564`** 行执行 `header.euid = current_euid()`，第 `583` 行写入整个头。`current_euid()` 展开得到 `current_cred()->euid`，即执行写入的当前任务的有效用户 ID（`include/linux/cred.h:140、469–476`）。

**内核的 `write_log_to_exception()` 使用固定值 0。** 第 `1166` 行声明 `kuid_t euid = {0}`，第 **`1189`** 行将它赋给 `header.euid`，第 `1210` 行写入头。

### 7. `r_all` 为真时，UID 不同会让这条记录被跳过吗？

**否。** 实际读路径的第 `370–372` 行只有在 `!reader->r_all` 时才调用 `get_next_entry_by_uid()`。题设下直接使用现有的 `r_off`。若它正指向这条仍在队列中的记录，读取就使用该条目（`375–382、389`）。

辅助函数自身只接收 `log`、`off` 和 `euid`（`286–287`）。若单独用它查找有效 UID 为 2000 的记录，在能区分 0 和 2000 的多用户配置下，`296–297` 比较失败，`299–300` 跨过 UID 为 0 的记录。此后返回第一条 UID 相等记录的偏移，或到达写端时返回 `w_off`（`289、303`）。UID 的比较定义见 `include/linux/uidgid.h:33–37、61–64`。

### 8. 刚打开就能读到先前写入的条目吗？

**可以，前提是条目仍然保留，且对这个读者可见。** `logger_open()` 在锁内执行 `reader->r_off = log->head`（`653–656`）。`head` 是新读者的起点，`w_off` 是当前写入位置（`83–85`）。两者不同就有积存记录，读路径从起点按第 `370–375` 行的规则处理。写入覆盖旧条目会推进起点（`459–470`），清空日志会让 `head = w_off`（`792–795`）。打开时已经移出保留区间的条目不在此次可读范围内。

### 9. 读出的字节数一定等于写入头中的 `entry->len` 吗？

**消息正文是，整条记录否。** 两个写入路径分别在 `565–566` 和 `1190` 设置 `header.len`，在 `583` 和 `1210` 把头写进环。对成功读取的同一条完整记录，第 `195–196` 行从环中的头直接返回 `entry->len`。第 `381–389` 行用 `get_user_hdr_len(reader->r_ver) + get_entry_msg_len(log, reader->r_off)` 算出本次总长度，用户给的 `count` 只用来检查空间是否够。

`do_read_log_to_user()` 在 `250–257` 先拷贝头并扣掉用户头长，再从环内的正文起点拷贝。第一段为 `min(count, log->size - msg_start)`，跨环尾时第二段为 `count - len`（`264–274`）。两段正文合计恰好是 `entry->len`。第 `279` 行返回正文长加用户头长，多出的字节来自本条记录的用户 ABI 头。第 `186` 行的注释称辅助函数返回值含头，实际返回表达式见第 `196` 行。

本驱动对 `r_ver` 的唯一赋值是在打开时设为 1（`647`）。版本 1 在 `214–222、228` 逐字段构造、拷贝兼容头，含显式置零的 `__pad`。头长为 **20 字节**，算式是 `2 + 2 + 4×4`。辅助函数还定义了版本 ≥2 的分支（`199–205、223–228`），按环内条目头的布局拷贝。若头本身跨环尾，则其来源是 `170–174` 拼好的 `scratch`。该头多一个 4 字节的 `kuid_t`，共 **24 字节**。两个结构的字段和零长 `msg[0]` 见 `include/chipset_common/hwlogger/hw_logger.h:38–46、63–72`。`kuid_t` 包含一个 `uid_t`（`include/linux/uidgid.h:21–23`），后者的 32 位类型见 `include/linux/types.h:36`、`include/uapi/asm-generic/posix_types.h:48–49`。

## C. procfs 中的格式串

### 10. 按题中排除条件，还有符合的调用点吗？

**有 1 处，其中无修饰的 `%p` 有 0 处。** 在 `fs/proc/` 的源码格式串中排除题目列出的输出回调，再排除 `K/x/S/B` 后，唯一命中是 **`fs/proc/proc_sysctl.c:1082–1083`** 的 `pr_err()`。转换符是 `%pV`，对应实参是 **`&vaf`**。同一调用中的 `path` 和 `table->procname` 分别对应前两个 `%s`。目录内的裸 `%p` 出现在已排除的 `seq_printf()` 中。

`fs/proc/proc_sysctl.c:1075–1080` 将格式串和变参列表放进 `vaf`。`lib/vsprintf.c:1832–1840` 的 `V` 分支取出二者并调用 `vsnprintf()`，输出嵌套的错误消息。上游 4.14.116 的同一调用在 `fs/proc/proc_sysctl.c:1077–1078`，表达式相同。

### 11. 第 10 题的调用点有对应的 `open` 或 `show` 可见性判断吗？

**否。** `fs/proc/proc_sysctl.c:1082–1083` 的消息由 `sysctl_err()` 写入内核日志。调用方是表项校验代码（`1093–1096、1105–1131`），校验入口在注册函数的 `1315–1316`。这一调用的触发条件是注册时表项校验失败。

同一文件中，普通 `/proc/sys` 表项自身的可见性和访问条件如下。行号均属 `fs/proc/proc_sysctl.c`。

- **名称可见性。** 缓存目录项的比较在 `914–915` 调用 `sysctl_is_seen()`。正在注销的表不可见，其他表由可选的 `set->is_seen(set)` 决定，缺省为可见（`883–895`）。解析 sysctl 链接时，`355–360、1052–1065` 选择当前表集并检查目标条目存在且可用。
- **打开。** `.open` 绑定在 `845`。它在 `622–627` 获取表头并检查错误。表正在注销时，`252–255、335–342、519–524` 使获取失败，返回 `-ENOENT`。
- **权限和读取。** inode 的 `.permission` 绑定在 `859、866`。普通文件禁止执行，全局根目录禁止写，其余表项检查模式位（`791–803`）。模式取自 `root->permissions()` 或 `table->mode`，并按当前有效 UID、组和请求的权限位检查（`435–456`）。`.read` 经 `847、608–611` 进入处理函数，该函数在 `581–595` 再查表头、读权限和 `proc_handler`。

上游 4.14.116 有相同的读权限和表集可见性判断（上游同文件 `584、878–890`）。创建 inode 时，本树在缺少所有者回调时显式设置根 UID/GID（本树 `500–505`，上游 `499–500`）。注册时，本树在通用表项校验之前增加了 `kshield_chk_sysctl(table)`（本树 `1310–1316`，上游通用校验在 `1307`）。

## D. hwerecovery 事件

本节读写函数的行号均属 `drivers/hwerecovery/erecovery_transtation.c`。上游 4.14.116 源码包没有 `drivers/hwerecovery/` 及此事件的头文件。

### 12. `sizeof(we)` 等于 `sizeof(struct erecovery_write_event)` 吗？

**是，arm64 内核侧为 1288 字节。** 第 `155` 行直接声明 `struct erecovery_write_event we`，第 `161` 行将 `sizeof(we)` 作为第三个实参。

- 内层 `erecovery_eventobj` 有 6 个 `long` 和 4 个字符数组，字段顺序见 `include/chipset_common/hwerecovery/erecovery.h:50–61`，数组长度见 `28–31`。arm64 的 `long` 为 8 字节（`arch/arm64/include/uapi/asm/bitsperlong.h:20`）。前三个 `long` 与其后两个数组共 `3×8 + 128 + 16 = 168` 字节，下一项 `long time` 已按 8 字节对齐。内层总大小为 `6×8 + 128 + 16 + 64 + 1024 = 1280` 字节。
- 外层字段是 `uint32_t magic` 和 `struct erecovery_eventobj ere_obj`（同一头文件 `63–66`）。`uint32_t` 的定义见 `include/linux/types.h:113`。按 arm64 自然对齐，`magic` 占 4 字节，随后补齐 4 字节，`ere_obj` 从偏移 8 开始。合计 **`4 + 4 + 1280 = 1288`**，末尾已是 8 的倍数。

### 13. 读一个事件的拷贝长度等于写入时的 `sizeof(*we)` 吗？

**是，一次成功读取合计 1288 字节。** 第 `41` 行用 `#define ERECOVERY_EVENT_SIZE sizeof(struct erecovery_write_event)` 定义固定事件大小。写侧的 `we` 是指向该结构的指针（`126、132`），第 `140` 行传给写入函数的长度正是 `sizeof(*we)`。

读侧第 `107–108` 行先拷贝 `part_len = min(ERECOVERY_EVENT_SIZE, (size_t)(ERECOVERY_RING_BUF_SIZE_MAX - erecovery_pos->r))` 字节。若跨过环尾，第 `113–114` 行从环首再拷贝 `ERECOVERY_EVENT_SIZE - part_len` 字节。两段合计始终是一个事件大小。第 `108–119` 行在任一拷贝失败时返回 `-1`，只有整条拷贝成功才把读位置推进一个事件。

### 14. `vmalloc()` 后是否清零？第一次读空环会怎样？

**是，整个分配区都清零。** 第 `202` 行调用 `vmalloc(ERECOVERY_TOTAL_BUF_SIZE)`，检查成功后，第 **`208`** 行执行 `memset(erecovery_trans_buf, 0, ERECOVERY_TOTAL_BUF_SIZE)`。第 `209–211` 行把含 `w、r` 的结构（`44–47`）放在这块缓冲区末尾，所以初始读写位置都是 0。

空环满足 `w == r`（`93–96`）。直接进入 `erecovery_read_one_event()` 会在 `102–105` 返回 `-1`，尚未拷贝任何字节。对外的 `erecovery_read_event()` 在空环时先等待，重新加锁后才调用该辅助函数（`179–191`）。正常写入在拷入一条事件后才推进 `w`（`140–146`），因此刚分配、尚未写入事件的空间不会作为首条记录返回。
