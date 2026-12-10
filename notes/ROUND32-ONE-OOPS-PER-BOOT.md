# 第 32 轮：一次 boot 只能承受一次 OOPS —— "小窗口搜索"这条路封死

## 一、要验证什么

第 31 轮把三条载体路线都证伪之后，剩下唯一还站得住的想法是
"盲猜 + 小窗口搜索"：栈地址虽然不可预测，但如果能在**同一次 boot** 里
连续试几个候选，命中率高一点也许就够用了。

这个想法能不能成立，完全取决于一件事：
**同一次 boot 里能不能承受多次 OOPS。**

## 二、实测：不能

`exploit/tools/multi_oops.c`：`panic_on_oops=0`，然后连续 fork 子进程，
每个子进程跑一次已验证的故障路径（伪 `rt_mutex_waiter` + 野生 `->lock`
+ `sched_setattr`），父进程每轮之后报告自己是否还活着。

结果（`work/logs/mo-test.log`）：

```
[mo] panic_on_oops=0 rounds=3
Unable to handle kernel paging request at virtual address dead0000dead0000
Internal error: Oops: 96000004 [#1] PREEMPT SMP
（父进程此后再无任何输出）

INFO: rcu_preempt detected stalls on CPUs/tasks:
        Tasks blocked on level-0 rcu_node (CPUs 0-7): P207
INFO: rcu_preempt detected stalls on CPUs/tasks:
Call trace:
[<ffffff8440e86530>] __switch_to+0xe0/0x130
qemu-system-aarch64: terminating on signal 15 (timeout)
```

**第一轮就卡住了。** 父进程连 `after round 1` 都没打印出来，
500 秒后 QEMU 被外部超时杀掉。

（注意日志里的 OOPS 计数是 2，那是同一个 OOPS 的两行
"Unable to handle ..." + "Internal error: Oops ..." 被分别计数，
不是两次故障。）

## 三、为什么

OEPS 之后那个任务的 `rt_mutex_adjust_prio_chain` walk 是**在持锁状态下
被打断的**，它留下的 `percpu_rwsem` / `rq->lock` 不会被释放。
`rcu_preempt` 需要拿到这些锁才能推进 grace period，于是立刻 stall：

```
Tasks blocked on level-0 rcu_node (CPUs 0-7): P207
```

而 stall 的检测线程本身跑在同一个 RCU 语境里，
它一卡，整机的调度与系统调用都会陆续失效。父进程的 `waitpid`／`printf`
自然也就再也返回不了。

换句话说：**OOPS 不是"杀掉一个任务"，而是"把整台机器往死里推一步"。**
`panic_on_oops=0` 只是让这一步不死透而已，但它同样不可逆。

## 四、这条约束排除了什么

| 想法 | 结论 |
|---|---|
| 盲猜栈地址 + 同 boot 多次试错 | ❌ 一次 boot 只能一次 OOPS |
| 用 OOPS 泄露栈地址后在同 boot 内使用 | ❌ 泄露者自己就被 do_exit（第 31 轮） |
| 用 OOPS 泄露后换另一个任务使用 | ❌ 泄露出来的地址属于死掉的任务 |
| 小窗口搜索（哪怕只有 3 个候选） | ❌ 第一个不中就废掉整个 boot |

也就是说，凡是"需要多次崩溃才能收敛"的方案，在**这个配置下**都不成立。
（真机上 `panic_on_oops` 若为 1，连一次都承受不起，只会更差。）

## 五、剩下的可能性收窄到两种

既然"试错"这条路没了，就只剩**一次命中**的方案：

1. **让栈地址在同一次内核路径里先泄露、后使用。**
   即：内核在 `rt_mutex_adjust_prio_chain` 里解引用 `waiter->lock` 之前，
   先把 `task.stack` 写进某个我们随后能读的地方 —— 这需要我们在
   walk 的**前半段**就能影响控制流，目前没有这样的点。

2. **放弃栈方案，找一个"地址已知"的内核对象做载体。**
   静态区已离线排除（0 处两级链）。但**动态分配的内核对象**没扫过：
   它们的地址虽然每次 boot 不同，却可以通过 KernelSnitch（mm 泄漏那套
   侧信道）或其它泄漏面测出来。
   如果某个对象的内容里有"指向自身的指针"（链表节点、自引用的
   `rb_node`/`list_head`），它天然满足
   `*(A+0x10) = T` 且 `*(T+0x38) = A` 的形状。

## 六、下一步的具体动作

按第 5 条第 2 点做：**在内核里找自引用的链表/树节点**。

具体地，我们要找一种对象，满足：

```
A 处有指针 P，且 *(P + 0x38) 也能读，最好等于 A 或某个已知值
```

`list_head` 的自引用（空链表）是最典型的形状：`head.next = head`。
只要让 `waiter->lock` 指向某个空链表的 `list_head` 减去 `0x10`，
`*(A+0x10)` 就会读回 `head` 本身，随后 `*(head+0x38)` 落在链表节点附近。

这条路需要先枚举"哪些内核对象含自引用链表、且地址可测"。
