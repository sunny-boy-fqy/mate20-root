# 第 31 轮：PAN 堵死"用户空间 fake rt_mutex"，但它给出了新的读能力

## 一、为什么先试这条路

前几轮把四类内核对象都排除了（栈地址不可知、`add_key` 地址不可知、
`unix_sock` 内容不可控、静态数据无两级链）。剩下唯一同时满足
"地址已知 ∩ 内容可控"的候选是**用户空间内存**：

- 地址已知：`mmap` 指定地址即可（`MAP_FIXED`）
- 内容可控：我们自己的页，随便写

如果内核走 `waiter->lock` 的两级解引用时能读用户内存，
就可以把 fake `rt_mutex` 整个放在用户态，**完全不需要栈地址**。

## 二、实测：内核确实去解引用了，但被 PAN 拦下

`exploit/tools/pan_test.c`：把 `waiter->lock` 直接设成一个用户态地址
`0x20001000`，并在该页里填好两级链所需的互指结构。

结果（`work/logs/pt-test.log`）：

```
Unable to handle kernel read from unreadable memory at virtual address 20001000
Mem abort info:
  Exception class = DABT (current EL), IL = 32 bits
  EA = 0, S1PTW = 0
Data abort info:
  ISV = 0, ISS = 0x0000000f
  CM = 0, WnR = 0
user pgtable: 4k pages, 39-bit VAs, pgd = fffffff3f76e7000
[0000000020001000] *pgd=00000000b76ed003, *pud=...003, *pmd=...003,
                   *pte=00e8000042036f53
Internal error: Oops: 9600000f [#1] PREEMPT SMP
```

三条信息合起来说明：

1. 故障地址 **`0x20001000` 正是我们填的值** —— 内核确实拿
   `waiter->lock` 去解引用了
2. 报的是 **`read from unreadable memory`**（不是 `paging request`），
   且 `ISS = 0xf` → DFSC = `0b001111` = **permission fault**
3. PTE `00e8000042036f53` 的 bit0 = 1，**页是有效的**，只是 AP 位不允许 EL1 访问

即：**PAN（Privileged Access Never）拦住了它**。

## 三、为什么绕不过去

```
CONFIG_ARM64_PAN=y
CONFIG_ARM64_SW_TTBR0_PAN is not set     → PAN 由硬件 PSTATE.PAN 实现
CONFIG_ARM64_UAO is not set              → 没有 UAO 可用来抵消
```

`set_fs(KERNEL_DS)` 也帮不上：翻 `arch/arm64/include/asm/uaccess.h`
可以看到它只切换 **UAO**，而 UAO 根本没编译进来；

```c
if (IS_ENABLED(CONFIG_ARM64_UAO) && fs == KERNEL_DS)
        asm(ALTERNATIVE("nop", SET_PSTATE_UAO(1), ARM64_HAS_UAO));
else
        asm(ALTERNATIVE("nop", SET_PSTATE_UAO(0), ...));
```

且 `rt_mutex_adjust_prio_chain()` 的调用路径上没有任何
`uaccess_enable` / `__uaccess_enable` —— 内核在这里不会为了我们
临时打开用户访问。

**结论：用户空间 fake `rt_mutex` 这条路不通。**

（附带一提：`set_fs()` 里还有 `hkip_set_fs(fs)`，
`CONFIG_HKIP_ADDR_LIMIT_PROTECTION` 编译进来的话连 `addr_limit`
都由 HKIP 看守，这又多加一层。）

## 四、意外收获：这条路径是一个**确凿的**读预言确认

这次实验同时把"内核解引用我们给的任意 64 位值"这件事**证到了最硬的程度**：

- 之前的证据是"崩溃地址等于填入值"，但那可能是内核留下的垃圾
- 这次的故障地址 `0x20001000` 是一个**只有我们知道**的、`mmap` 出来的
  用户地址，内核不可能自己产生它
- 且故障类型（permission fault）与"该页确实有效"（PTE 有效）
  同时成立，排除了"地址只是碰巧一样"的可能

也就是说 `waiter->lock` 是**完全可控的任意 64 位解引用起点**，这一点
现在没有疑问了。

## 五、对整体路线的影响

"用户空间 fake mutex"被排除后，回到栈上的方案，而栈地址只能从
OOPS 日志拿（第 30 轮已证）。于是路线固定为：

```
1. panic_on_oops = 0
2. 触发一次 OOPS 拿到栈地址
3. 在栈上（载体覆盖区 0x380 偏移）构造自洽 fake rt_mutex
4. 让两级解引用干净走完，落到受限写
```

其中第 3 步需要知道**目标线程自己的**栈地址，而 OOPS 会杀死泄露者。
这正是第 30 轮末尾留下的唯一待验证项：OOPS 之后新建线程的栈是否
按固定步长排列。
