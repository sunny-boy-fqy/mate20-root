# 第 36 轮（重要修正）：那条写链其实是**自引用写**，不是"写 A"

## 一、上一轮写错了

第 32/33/34 轮我一直写这条链是：

```
*( *(A+0x10) + 0x18 ) = waiter->lock        /* 即 = A */
```

第 35 轮末尾把"写入值是否可能与 A 分离"列为待查问题。本轮把它查清了，
结论是**上一轮那个表达式本身就是错的**。

## 二、反汇编的真面目

`rt_mutex_adjust_prio_chain+0x4a8..0x4d8`：

```asm
+0x4a8  ldr  x0,  [x27, #24]      ; x0  = *(x27 + 0x18)
+0x4ac  add  x24, x27, #0x18      ; x24 = x27 + 0x18        <-- 覆盖 x24！
+0x4b0  cmp  x0,  x24             ; *(x27+0x18) == x27+0x18 ?
+0x4b4  b.eq +1372                 ; 相等 -> 跳过整个块
+0x4b8  mov  x0,  x24
+0x4bc  add  x1,  x19, #0x980
+0x4c0  bl   rb_erase_cached       ; rb_erase_cached(x27+0x18, ...)
+0x4c4  str  x24, [x27, #24]       ; *(x27 + 0x18) = x27 + 0x18
```

关键在于 **`+0x4ac: add x24, x27, #0x18`** —— `x24` 在被存储之前
**已经被覆盖成 `x27 + 0x18`**。之前从 `+0x7e8` 那个 `ldr x24, [x0, #56]`
读到的 `waiter->lock` 早就被冲掉了。

所以真实的写是：

```
P = *(A + 0x10) + 0x18
*(P) = P
```

**这是一个自引用写：把地址 P 写进 P 自己。** 与 `list_head` 的
`INIT_LIST_HEAD` 形状一致（`head.next = head`、`head.prev = head`）。

## 三、这个修正推翻了什么

| 之前的说法 | 实际 |
|---|---|
| 写入值 = `A`（我们填的 `waiter->lock`） | 写入值 = `x27 + 0x18`，`x27 = *(A+0x10)` |
| 可以"写任意值到任意地址" | **只能把 P 写到 P 自己** |
| 第 34 轮 `selfmutex` 证明了任意写 | 它证明的是自引用写（看到了 `*(target)=target` 才对，而我当时以为是 `=A`） |

第 34 轮"不崩模式"的设计恰好没受影响：那里靠 `*(target+0x20) == A` 满足
断言，而写入目标是 `target = x27+0x18` —— 与自引用写的目标一致，
所以实验现象对得上，只是**对写入值的解释错了**。

## 四、由此得到的两个真实能力

### 4.1 破坏性自引用写

若 `A` 处内容可控，则 `P = *(A+0x10)+0x18` 也是我们选的。于是可以：

```
把任意内核地址 P 的 8 字节写成 P 本身
```

用途有限（只能写成自己），但**确定性极强**：目标地址精确、
写入值精确、且不受"写入值与 A 绑定"的限制（P 由 `*(A+0x10)` 决定，
而那是我们写的）。

### 4.2 一个**无损的单比特探测**（本轮新发现）

`+0x4b0/+0x4b4` 那对 `cmp`/`b.eq` 意味着：

- 若 `*(P) == P`，**跳过** `rb_erase_cached` 与 `str`，直接走 `+1372`
  → `rt_mutex_enqueue_pi` → `rt_mutex_setprio`，正常路径
- 若 `*(P) != P`，执行写入，然后 `+0x4d8` 的断言大概率失败 → `brk`

也就是说：**"目标处 8 字节是否恰好等于 P"这个判断，可以无副作用地做出来**
（前一种情况什么都不写）。这是一条内核内存的 1-bit 读取原语。

对随机数据这几乎总是 false，所以单靠它读不出内容；但如果待探测的值
**本身就是某个已知地址**（比如链表指针、`self` 指针），它就能直接用。

## 五、对整体路线的影响

原本指望"任意写"去改 `erecovery_trans_buf`（拿任意读）或
`task->cred`（直接提权），现在知道那条链**写不了任意值**，只能写
自引用。所以：

1. **不能**用这条链把 `erecovery_trans_buf` 改成任意指针
2. **不能**用这条链把 `task->cred` 改成 `init_cred`
3. **可以**用它把某处的链表/树节点"重置成自引用"
   （这可能把某个内核结构弄成"空链表"状态，从而绕过某些检查 —— 值得想想）
4. **可以**用它做 1-bit 探测

于是"任意写"这个能力仍然缺。要重新找。

## 六、还有一个此前没注意的分支

`+0x558`（`b.eq` 的目标，即 `+1372`）：

```asm
+0x1372  mov x27, x21
+0x1376  b   +1288          ; rt_mutex_enqueue_pi
```

而 `+0x1288` 之后是 `rt_mutex_enqueue_pi` / `rt_mutex_setprio`，
然后 `+0x1380` 处再取一次 `x28+0x10` 与 `+0x38` 做比较，
不相等则跳回 `+0x1240`（`brk`）。

也就是说：**即使跳过了写入，后面还有一次断言**。
这条路径能不能干净走完，取决于 `x28`/`x0` 的关系。
第 34 轮那次"不崩"说明在某些构造下确实能走完，值得把条件再核实一遍。

---

## 七、实测确认：写块可以被跳过，而且不崩

把 `*(x27+0x18)` **预先设成 `x27+0x18`** 本身，让 `+0x4b0` 的 `cmp` 命中、
走 `b.eq` 跳过整个 `rb_erase_cached` + `str` 块。

`work/logs/sf2.log`：

```
[sf] alias=0xffffffe8c2315000 x27=0xffffffe8c2315100
[sf] before: *(x27+0x18)=0xffffffe8c2315118  *(x27+0x38)=0xffffffe8c2315000
[sf] after:  *(x27+0x18)=0xffffffe8c2315118
[sf] SKIPPED as expected (cmp matched, nothing written)
[sf] done
```

**零 OOPS、走完、什么都没写。** 这确认了 `b.eq` 那条路是干净且无副作用的。

### 反面对照：不匹配时会崩在哪里

把同一个位置填成标记值 `0xdeadbeefcafe`（`work/logs/sf-test.log`）：

```
Unable to handle kernel paging request at virtual address deadbeefcb0c
PC is at rb_erase_cached+0xf0/0x3e0
LR is at rt_mutex_adjust_prio_chain+0x504/0x5a0
ISV = 0, ISS = 0x00000004      (translation fault)
```

`deadbeefcb0c = 0xdeadbeefcafe + 0xe`。也就是说 `rb_erase_cached` 把
`*(x27+0x18)` 当成 rb_node 地址、并按红黑树规则去解引用它的字段
（`+16` 读 `rb_right` 等），于是崩在 `marker + 一个小偏移`。

这条对照很重要：它说明**写入块不是"只要执行就写"** ——
执行前 `rb_erase_cached` 会先把 `*(x27+0x18)` 当作合法 rb_node 遍历一遍。

## 八、由此确定的 1-bit 探测原语

把上面两个实测合起来，就得到一个**无损的 1 bit 内核读**：

```
前置：A 可控（我们写在载体里的 waiter->lock），P 可控（由 *(A+0x10) 决定），
      且 *(P+0x20) == A （预置，满足 +0x4d4 的断言）

判定：*(P) == P ?
  是 -> 走 b.eq 跳过，不写、不崩
  否 -> rb_erase_cached(*(P)) 把 *(P) 当指针解引用，大概率 translation fault
```

判据就是"这次 walk 崩不崩"。

### 它的价值与限制

- **不需要** pagemap、`/dev/kmsg`、`panic_on_oops` —— 只依赖载体 + futex，
  uid 2000 下都可用
- 但**需要知道 P 的地址**才能探测它（`P` 从 `*(A+0x10)` 来，而那个位置在
  我们可控的内存里，所以 P 是我们自己填的确定值）
- 也就是说：**能探测"任意已知地址处的 8 字节是否等于某个已知值"**
- 对随机数据几乎总是"否"，所以它不是任意读；但如果待探测的值本身是
  某个已知地址（链表 `next`/`prev`、`self` 指针、`rb_parent_color`），
  它就是**直接可用的**

### 一个具体的用法

`task_struct.tasks` 是任务链表里的 `list_head`。如果某个任务的
`tasks.next` 指向它自己，说明它是链表里唯一的元素。
用这个探测可以**验证"某个地址处存的是不是某个已知指针"** ——
在已经知道一批候选地址时，这就是一个确认器。

## 九、这一轮真正推进了什么

1. **纠正了一个延续三轮的错误结论**（写链到底写什么）
2. 把写链的真实形态钉死：`*(P) = P`，并说明它执行前会先把 `*(P)`
   当 rb_node 遍历
3. **实测确认 `b.eq` 跳过分支干净无副作用**（零 OOPS）
4. 由此得到一个**新的、uid 2000 可用的 1-bit 探测原语** ——
   这是第一次出现"不依赖 root、能对内核内存做出判断"的能力

第 4 条是本轮的实质收获。它还很弱（1 bit、且要知道地址），
但它是目前唯一一个 uid 2000 下能"问内核问题"的通道，
值得沿这个方向继续想：**能否把 1 bit 变成多 bit**
（例如让判据从"崩不崩"细化成"崩在哪个地址"，后者能携带更多信息）。

---

## 十、多-bit 读的钥匙：崩溃地址本身携带 `*(P)` 的值

前面已经实测：把 `*(x27+0x18)` 填成一个非自引用的值时，`rb_erase_cached`
会把它当 rb_node 去解引用，崩在 `marker + 0xe`：

```
Unable to handle kernel paging request at virtual address deadbeefcb0c
PC  = rb_erase_cached+0xf0
LR  = rt_mutex_adjust_prio_chain+0x504
```

**这个现象反过来就是一个读原语：**

```
设 *(A+0x10) = P - 0x18        （A 可控 → P 可控）
则 walk 执行 rb_erase_cached(*(P))
崩溃地址 ≈ *(P) + off          （off 是固定的一个小偏移）
于是 *(P) = 崩溃地址 - off
```

sf-test 那次 `marker=0xdeadbeefcafe`、`fault=0xdeadbeefcb0c`，
`off = 0xe` —— 偏移确实是固定的小常数，可以从一次已知实例标定出来。

**所以"1 bit 探测"其实可以升级成"读任意已知地址的 8 字节"**，
代价是每次读都要崩一次、并**把崩溃地址读回来**。

## 十一、卡点：谁来读回崩溃地址

崩一次之后，崩溃信息只在内核日志/控制台上。uid 2000 下：

| 通道 | 状态 |
|---|---|
| `/dev/kmsg` | **EPERM**（第 34 轮实测） |
| `/dev/console` | `open` **成功**，`read` 返回 `EAGAIN` |
| `/dev/ttyAMA0` | `open` **成功**，`read` 返回 `EAGAIN` |

`work/logs/cr-test.log`：

```
[cr] open(/dev/console, O_RDONLY) = 3 (ok)
[cr]   poll -> 0 revents=0
[cr]   read -> -1 (Resource temporarily unavailable)
[cr] open(/dev/ttyAMA0, O_RDONLY) = 3 (ok)
[cr]   read -> -1 (Resource temporarily unavailable)
[cr] open(/dev/kmsg, O_RDONLY) = -1 (Operation not permitted)
```

也就是说：**设备能打开，但没有数据可读**。这有两种可能：

1. 内核控制台输出不会回流到 tty 的**输入**队列（tty 的 read 端只拿键盘/串口
   收到的字符，不拿自己写出去的）—— 这是通常情况，很可能就是它
2. 有数据但要等（poll 显示 `revents=0`，说明当前没有）

第一次探测（`c2` 那次）没有真正触发 OOPS，所以还不能断言"读不到 OOPS 文本"。
**下一轮应当带着一个真正的故障去试**：子进程制造 OOPS，父进程同时 poll
`/dev/ttyAMA0`，看崩溃横幅会不会出现在输入队列里。

如果是 1（不会出现），那"崩溃地址读回"这条路对 uid 2000 就断了，
多-bit 读也就不可用，只能保留那个 1-bit 探测。

## 十二、第 36 轮净结论

| 项 | 结果 |
|---|---|
| 写链真实语义 | ✅ 钉死为 `*(P) = P`，`P = *(A+0x10)+0x18` |
| 写入前的行为 | ✅ 实测：`*(P)==P` 则整体跳过（零 OOPS）；否则先 `rb_erase_cached(*(P))` |
| 1-bit 无损探测 | ✅ 实测可用（`sf2.log`，零 OOPS） |
| 多-bit 读的条件 | ✅ 崩溃地址 = `*(P) + 常数偏移`，可反解 `*(P)` |
| 读回崩溃地址 | ❌ uid 2000 下 `/dev/kmsg` EPERM；console/tty 可开但无数据（待用真故障复测） |

本轮把"写链到底能干什么"这件事从错误的认知纠正过来了，并第一次把
"读内核内存"拆成了两个可以分别验证的部分：**泄露机制（已证实）** 和
**回读通道（未证实）**。下一步就是把回读通道这一件事确认掉。
