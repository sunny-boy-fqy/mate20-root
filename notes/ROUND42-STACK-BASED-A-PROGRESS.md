# 第 42 轮：试图把 `A` 从别名页换成栈地址

## 一、本轮要解决的问题

此前所有成功的写测试都用 `A = 我们自己页的内核线性别名`，而那需要
`pagemap` 的真实 PFN（`CAP_SYS_ADMIN`）。uid 2000 路径必须改成
**`A = 载体缓冲区在自己内核栈里的地址 = stack + 0x3870`**。

**这一条从来没有验证过。** 本轮就是来验证它。

## 二、踩到的两个真实设计错误（有价值，记下来）

### 错误 1：泄漏的栈和走 walk 的线程必须同一个

第一版 `stack_A_write` 泄漏了子进程 C1 的栈 `s1`，然后 fork C2 让 C2 的
**pthread** 走 walk。这是错的：

- 每个线程有独立的 `task_struct` 和独立内核栈
- pthread 的栈是新分配的，**不等于 `s1`**
- 而 walk 解引用的是**被 walk 那个任务**的 `pi_blocked_on`，
  所以 `A` 必须指向**那个任务的栈**

### 错误 2：`sched_setattr` 只能对自己用

第二版 `stack_A_v2` 让父进程调用 `sched_setattr(c2_pid)` 去走 walk。
实测返回 0，但**没有触发 walk**：

```
[v2] sched_setattr on C2 (pid 209)
[v2] sched_setattr -> 0 errno=35
[v2] panic(after)=1  expected low32=0xdb9fb3a4
（零 OOPS）
```

原因：没有 `CAP_SYS_NICE` 时 `sched_setscheduler` 只能改**自己**。
所以**被 walk 的任务必须自己调用 `sched_setattr`**。

### 修正后的正确形状（v3）

```
C1 段错误 -> 泄漏 C1 的栈 s1 -> C1 死，栈还回 thread_stack 缓存
C2 fork（栈很可能是 s1）
C2 主线程：
  1. 锁住 inner
  2. 在 park 上 WAIT_REQUEUE_PI，目标是 target
  3. C2 的 helper 线程锁住 target，然后去锁 inner -> 与主线程死锁
  4. 父进程 CMP_REQUEUE_PI -> -EDEADLK 回滚 -> C2 主线程的 pi_blocked_on 悬空
  5. C2 主线程 ioctl(0xad01) 写载体（A = s1 + 0x3870）
  6. C2 主线程 sched_setattr(0, ...) 触发 walk
```

### 顺带修掉的一个真实 bug

`owner_thread` 原本用 `pthread_create(&h, NULL, owner_thread, (void *)(u32+2))`
然后内部用 `base` 和 `base+1` 取两个 futex，但 `inner` 在 `u32[0]`、
`target` 在 `u32[2]`，**并不相邻**。于是 helper 实际去锁了 `u32[3]`，
`target` 从未被持有，`CMP_REQUEUE_PI` 直接返回 `ESRCH`。

改成显式传两个指针 `struct owner_args { target, inner }` 后，
`-EDEADLK` 回滚正常触发：

```
[v3] C2 owns inner, A=0xffffffc4b76cf870, now waiting on park
[v3] parent CMP_REQUEUE_PI -> -1 errno=35 (Resource deadlock avoided)
```

## 三、当前卡在哪

`-EDEADLK` 已确认触发（`errno=35`），`A=0xffffffc4b76cf870` 也确实等于
`泄漏栈 0xffffffc4b76cc000 + 0x3870`（泄漏日志同时出现在同一份文件里：

```
task: ffffffc4b764de80 task.stack: ffffffc4b76cc000
```

）。但 **C2 在 `park` 上阻塞之后没有继续往下走**：它的
`[v3] C2 park wait -> ...` 那行始终没有打印。

也就是说 C2 的主线程还留在 `futex6(WAIT_REQUEUE_PI)` 里面。
父进程的 `CMP_REQUEUE_PI` 虽然返回了 `-EDEADLK`，但那只是**父进程这一侧**
的返回；C2 的 waiter 是否被摘除、它的 `pi_blocked_on` 是否真的悬空、
以及它是否被唤醒继续执行，都还没有确认。

这是下一轮要查清的第一个点：**`-EDEADLK` 回滚之后，被阻塞的那个线程
（C2）是被唤醒继续跑，还是留在原地？** 如果它留在原地，那么
"载体写入 + sched_setattr" 这两步根本不会执行，需要换一种唤醒方式
（比如让 helper 释放 `inner` 从而解开死锁）。

## 四、本轮的实际收获

| 项 | 结果 |
|---|---|
| 确认 `A` 必须指向被 walk 任务的栈 | ✅ 两个反例都实测了 |
| 确认 `sched_setattr` 只能对自己 | ✅ 实测返回 0 但不触发 walk |
| 修掉 owner_thread 的 futex 地址错位 | ✅ `-EDEADLK` 从 `ESRCH` 变成正常触发 |
| `A = stack + 0x3870` 的地址算术 | ✅ 日志里泄漏栈与 A 精确对应 |
| 让 walk 真正跑起来 | ❌ C2 卡在 `park`，后续步骤没执行 |

**一个重要的方法论提醒**：第 41 轮的泄漏日志证明了
`task.stack` 与 `stack + 0x3870` 的对应关系是对的；
本轮证明了 `-EDEADLK` 能被我们自己构造出来。
两者都成立，但**中间还差"回滚后被阻塞线程如何继续"这一环**。
