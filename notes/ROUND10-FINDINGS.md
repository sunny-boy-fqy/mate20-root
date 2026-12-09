# 第 10 轮：用 gdb 把"为什么写不进去"查到了底

## 修正第 9 轮的错误结论

第 9 轮我写"`pi_blocked_on` 指向别的线程的栈"。**错的**。
用 gdb 直接读 `task_struct`：

```
task->pid     = 208 (exploit)
task->stack   = 0xffffffc075728000
pi_blocked_on = 0xffffffc07572bbf0
offset        = 0x3bf0      inside own stack (16K) = 1
```

`pi_blocked_on` **就在 task 自己的栈里**，偏移 `0x3bf0`。
第 9 轮我拿 `orig_waiter` 与 `pi_blocked_on` 比，那不是同一个对象，
属误判。（两者相差 0x4000 只是因为 orig_waiter 属于**另一个线程**的 waiter。）

## 真正的三个卡点（本轮逐个定位）

### 卡点 1：glibc 的 `poll()` 走的是 `ppoll`

```
SyS_poll  帧 0x50 -> do_sys_poll 栈数组 0x3b28..0x3c18  ✅ 覆盖 waiter 0x3bf0
SyS_ppoll 帧 0x90 -> do_sys_poll 栈数组 0x3ae8..0x3bd8  ❌ 差 0x18
```

glibc 的 `poll()` 在 aarch64 上以 `ppoll` 实现，所以**之前所有 "poll" 实验
实际用的都是 ppoll，落点比 waiter 浅 0x18**，永远盖不到。

### 卡点 2：`__NR_poll`（1068）在这份内核上是 ENOSYS

```
[ws] raw poll returned -1 errno=38
```

所以不能靠"直接调 poll 系统调用"来拿到那个 0x50 的帧。

### 卡点 3：ppoll 带零超时会立即返回

`tv = {0,0}` 让 `ppoll` 不阻塞，帧瞬间弹出，标记随之消失。

## 因此下一步很明确

要同时满足：**用 ppoll 的调用号** + **帧要比 ppoll 浅 0x40** + **必须真的阻塞**。
目前已知的手段都不满足，需要：

- 找一个 `SyS_*` 帧 ≈ 0x50 且最终进入 `do_sys_poll` 的入口（`__NR_poll` 不可用）；
- 或者接受 ppoll 的 0x3ae8 落点，把**目标字段换到 `waiter+0x00` 之前的
  那块内存**（不可行，waiter 起点就是数组上沿）；
- 或者改用**别的承载 syscall**：其栈数组必须落在 `waiter+0x00` 以下 0x108 内。

## 本轮新增的可复用基础设施

| 工具 | 作用 |
|---|---|
| `work/gdbwatch2.py` | 单次调用内启动 qemu+gdb，断点处 dump waiter |
| `work/gdbinject.py` | 断点处**改写** waiter 字段，做因果实验（`noop` vs `lockzero`） |
| `-smp 1` 模式 | 消除多核下 gdb 断点不可靠的问题 |
| `nokaslr` | slide=0，vmlinux 符号直接用 |

`gdbinject.py` 的因果实验已经证明：
**把 `waiter->lock` 改成 NULL，walk 立刻死亡；不改则继续** —— 说明内核确实
解引用 `pi_blocked_on->lock`，这是可靠的、不依赖载体的验证手段。
