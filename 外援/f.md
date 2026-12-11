# 以下几处代码的具体语义确认

对象：一个 Linux 4.14 衍生 arm64 内核（vsprintf、hwlogger、procfs、hwerecovery）。
下文每条都给出一段源码，并只问这段代码本身：哪个分支会走到、字段在哪里被写、
取值是多少。请按“是/否 + 依据的行”回答；若与上游 4.14 有差异，请指出差异处在哪。

提问方手里只有内核源码；以下问题都只依赖源码本身，不依赖任何构建产物
（不使用 `System.map`、`vmlinux`、DWARF 或运行时测量）。
若某个答案需要结构大小，请按源码字段推算并指出依据的声明。

---

## A. `lib/vsprintf.c`：`pointer()` 对 `%p` 系列的处理

```c
	case 'K':
		return restricted_pointer(buf, end, ptr, spec);
	case 'N':
		return netdev_bits(buf, end, ptr, fmt);
	case 'a':
		return address_val(buf, end, ptr, fmt);
	case 'd':
		return dentry_name(buf, end, ptr, spec);
	case 'C':
```

1. 该 `pointer()` 里是否存在 `case 'x'`？若不存在，`%px` 落到哪个分支，最终由哪个
   函数输出、输出什么？
2. 无修饰的 `%p`（指针非空）落到哪个分支？输出的是传入指针的原始十六进制，
   还是经过某个哈希/清零函数？给出决定这一行为的行。
3. 本树是否存在 `ptr_to_id()`、`ptr_to_id_skip_func()` 或等价的指针哈希函数？
   若有，它被哪些格式使用？
4. `%pK` 与无修饰 `%p` 的差别体现在哪几行？`kptr_restrict` 的取值在该差别里
   被读取了几次、分别在哪一行？

## B. `drivers/staging/android/hwlogger/hw_logger.c`：条目的可见性与拷贝长度

```c
	if (file->f_mode & FMODE_READ) {
		struct logger_reader *reader = kmalloc(sizeof(*reader), GFP_KERNEL);

		if (!reader)
			return -ENOMEM;

		reader->log = log;
		reader->r_ver = 1;
		reader->r_all = in_egroup_p(inode->i_gid) ||
		    capable(CAP_SYSLOG);
```

```c
static size_t get_next_entry_by_uid(struct logger_log *log,
				    size_t off, kuid_t euid)
{
	while (off != log->w_off) {
		struct logger_entry *entry = NULL;
		struct logger_entry scratch;
		size_t next_len;

		entry = get_entry_header(log, off, &scratch);

		if (uid_eq(entry->euid, euid))
			return off;

		next_len = sizeof(struct logger_entry) + entry->len;
		off = logger_offset(log, off + next_len);
	}

	return off;
}
```

5. `reader->r_all` 除了 `logger_open()` 第 648 行这一处，还在哪些地方被写？
   第 370、711、772 行的 `if (!reader->r_all)` 在 `r_all` 为真时分别跳过什么？
6. `struct logger_entry` 的 `euid` 字段在写入路径的哪一行被赋值？该表达式取自
   调用者的哪个标识？
7. 若某条目的 `euid` 为 0，而读取者的 `euid` 为 2000 且 `r_all` 为真，
   `get_next_entry_by_uid()` 会返回该条目的偏移还是跳过它？给出依据的行。
8. `reader->r_off` 在 `logger_open()` 里被初始化成什么？这决定了打开后能读到
   打开之前写入的条目吗？
9. `logger_read()` 从 `log->buffer` 拷贝到用户缓冲的长度取自哪个表达式？
   它与该条目写入时的 `entry->len` 是否一定相等？若不等，多出来的字节来自哪里？

## C. `fs/proc/`：把内核指针交给 `%p` 的调用点

10. `fs/proc/` 目录下所有格式化调用（`seq_printf`、`seq_puts`、`proc_dointvec`
    之类的输出回调除外）中，格式串含 `%p` 且**不带** `K`/`x`/`S`/`B` 修饰的调用点，
    请全部列出：文件 + 行 + 被格式化的实参表达式。
11. 这些调用点所在文件的 `open`/`show` 路径里，除了 `ptrace_may_access()` 或
    `proc_pid_permission()` 之外，还有哪些可见性判定？给出判定所在的行。

## D. `drivers/hwerecovery/`：读回路径的拷贝长度与未初始化区域

```c
long erecovery_write_event_user(const void __user *argp)
{
	struct erecovery_write_event we = {0};

	if (!argp) {
		ERECOVERY_ERROR("null param");
		return -1;
	}
	if (copy_from_user((void *)&we, argp, sizeof(we))) {
		ERECOVERY_ERROR("copy_from_user failed\n");
		return -1;
	}
	return erecovery_write_event_internal((void *)&we);
}
```

12. `copy_from_user()` 的第三个实参 `sizeof(we)` 按源码字段推算是多少字节？
    它是否等于 `sizeof(struct erecovery_write_event)`？请写出算式。
13. `erecovery_read_one_event()` 从环形缓冲拷贝到用户空间的长度取自哪个表达式？
    它与写入时的 `sizeof(*we)` 是否一定相等？
14. `erecovery_trans_init()` 里 `vmalloc()` 之后是否对该缓冲做了清零？若没有，
    一个从未被写过的区域第一次被 `erecovery_read_one_event()` 读到时会怎样？
