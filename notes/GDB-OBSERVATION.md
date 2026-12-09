# 用 gdb 直接观测内核（第 8 轮尝试）

## 已确认可行的部分

1. **`nokaslr` 生效，且 `kallsyms` 仍给符号**
   ```
   [kr] slide = 0  (2MB-aligned: yes)
   [kr] init_cred  computed=0xffffff800a4030c0 kallsyms=... MATCH
   ```
   这意味着**离线调试可以用 vmlinux 的绝对符号地址**，不需要每次算 slide。

2. **qemu gdb stub 可连接**
   ```
   gdbstub: REACHABLE
   ```

3. **gdb 能正确解析内核符号与断点**
   ```
   $1 = ... 0xffffff800811e3b0 <rt_mutex_adjust_prio_chain>
   Breakpoint 1 at 0xffffff800811e3b0
   ```

## 卡住的地方

- 用 `-S` 冻结启动 + `target remote` + `continue` 时，gdb 一直阻塞在
  `continue`，断点**不命中**（等价于内核没有跑到那里或 stub 未上报事件）。
- 用 `-s`（不冻结）后台启动 qemu 时，**后台进程被当前会话的作业控制回收**
  （`[killed by signal: SIGTERM]`），无法在后续调用中 attach。

## 为什么这仍然有价值

`work/gdbwatch.py` 已经写好：它冻结启动、加载 vmlinux、在
`rt_mutex_adjust_prio_chain` 下断点、命中后打印

```
pi_blocked_on = <指针>
x/12gx $w          <- waiter 的 12 个 8 字节字
lock / prio / task
```

这正是前七轮缺的**直接观测**。只要有一个能长期存活的后台进程环境
（或手动 `qemu -s -S` + 另开 gdb），就能一次看清
`pi_blocked_on` 到底指向什么、我们盖的字节有没有被读到。

## 复现方式（需要手动/持久环境）

```bash
# 终端 1：冻结启动
qemu-system-aarch64 -machine virt -cpu cortex-a76 -smp 8 -m 2048 \
  -kernel build/kout-arm64/arch/arm64/boot/Image \
  -initrd build/initramfs.cpio.gz \
  -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false nokaslr" \
  -nographic -no-reboot -s -S

# 终端 2：
toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb \
  -ex "file build/kout-arm64/vmlinux" \
  -ex "target remote :1234" \
  -ex "hbreak rt_mutex_adjust_prio_chain" \
  -ex "continue" \
  -ex "p ((struct task_struct*)\$x0)->pi_blocked_on" \
  -ex "x/12gx \$x1"
```
