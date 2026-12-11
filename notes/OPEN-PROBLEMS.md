# 未解问题

> 状态见 [CURRENT-STATE.md](CURRENT-STATE.md)，证据见 [EVIDENCE.md](EVIDENCE.md)。
> 本文只写"还不知道什么"和"怎么验"。源码根：`build/Code_Opensource/kernel/`。

---

## 1. ★ 完整流水线里无法无特权丢弃目标 slab

### 已知

- 机制在独立探针里成立：`work/logs/groom2-r5.log`，`42 slabs → 41`、
  `1512 → 1476`（正好 36 个对象），全程无 `shrink`。
  配方四步：冻结 → 24 块对齐满 slab 各释放一个对象（第 15 次插入触发 drain，
  此时目标页仍非空，被 `add_partial` 到 node 链表）→ 立刻放空目标页 →
  `__slab_free` 走 `!new.inuse && n->nr_partial >= s->min_partial` → `discard_slab()`。
- 在完整流水线里 61 块中有 52 块被丢，但目标块从不被丢：
  `work/diag/near-r1.txt`（`S±0x40000` 内找不到 marker）、
  `work/diag/mmref-r4.txt`、`r5.txt`（`36/36` 个槽位的 `task_size` 完好）。
- 四次机制性修正均零效果：leaker 退出前 re-pin、对齐 seed 波、
  drain 后立刻放空、波次释放挪到 spray 之前。

### 当前假设（未验证）

冻结页压在 per-CPU partial 链**链头**：

```c
/* include/linux/slub_def.h:61-67 */
#define slub_percpu_partial(c)          ((c)->partial)
#define slub_set_percpu_partial(c, p)   ({ slub_percpu_partial(c) = (p)->next; })
```

所以"冻结之后、drain 之前"只要还发生**一次同 cache 分配**：

```c
/* mm/slub.c:2828-2832 */
if (slub_percpu_partial(c)) {
        page = c->page = slub_percpu_partial(c);   /* 从链头摘走 */
        slub_set_percpu_partial(c, page);
        goto redo;
}
/* get_freelist(): new.inuse = page->objects; new.frozen = freelist != NULL; */
```

它就被摘走当 `c->page`，`get_freelist()` 取走最后一个空闲对象的同时把
`frozen` 清 0 —— 变成"真满、不在任何链上"，drain 再也看不到。
之后它再变 partial 时 `prior == NULL`，又被重新冻结，如此循环。

这正解释"独立探针（冻结后不做分配）成功、完整流水线（fork/wave/子进程
一直在分配）永远失败"的分界。

### 怎么验（P0，3 分钟）

`exploit/tools/groom_probe2.c` 加开关 `G2_STEAL_ALLOC`：冻结之后、drain 之前
插 1 次 mm 分配（`fork()` 到分配完即停）。判据：目标块是否还丢。

- 若"不再丢" → 假设成立 → P1：把 exploit 的"冻结→drain"改成零分配。
- 若"照旧丢" → 假设错 → 转 P2（[OPEN-PROBLEMS §2](#2-bss-路线第一笔写的前置条件未解决)）。

---

## 2. `.bss` 路线：第一笔写的前置条件未解决

### 已知

`rt_mutex_adjust_prio_chain()` 在 dequeue 之前**无条件**取队首：

```c
/* kernel/locking/rtmutex.c:678-681 */
prerequeue_top_waiter = rt_mutex_top_waiter(lock);
/* [7] Requeue the waiter in the lock waiter tree. */
rt_mutex_dequeue(lock, waiter);
```

而 `rt_mutex_top_waiter()`（`kernel/locking/rtmutex_common.h:62-70`）读的是
`lock->waiters.rb_leftmost`，`rb_entry()` 的成员是偏移 0 的 `tree_entry`：

```c
w = rb_entry(lock->waiters.rb_leftmost, struct rt_mutex_waiter, tree_entry);
BUG_ON(w->lock != lock);
```

⇒ 把一个 `rb_leftmost == NULL` 的全零页当 `lock` 用，会在 `:678` 直接读
`0x38` 崩掉。**"零页 + 一次平写"不成立。**

### 要解决的设计问题

第一笔写必须在一个已经满足
`lock->rb_leftmost == &waiter->tree_entry && waiter->lock == lock`
的锁上完成。可选方向：

1. 第一笔骑在我们自己 futex 的**真锁**上（地址未知，需要泄漏或推出来）；
2. 用某次写同时建立这一对关系（参考实现的两段式 stamp：一个 slot 内做两笔写，
   `STAMP_TWO_PHASE`，见 `refs/ghostlock-414-arm64/src/rootchain.c`）；
3. 找一处静态数据，其现存字节天然满足这一对关系。

### 怎么验

先读 `refs/ghostlock-414-arm64/src/rootchain.c` 的 `stamp_prepare()` 与
`stamp_once()`，把两段式的顺序抄成注释，再在 QEMU 里只验"零 groom 的一笔指针写"
（`T = &random_table[5].data`、`pc = empty_zero_page` → boot_id 变全零）。

---

## 3. 真机符号地址

整条链需要 `_text`、`random_table`、`empty_zero_page`、`init_cred`
（若走 cred 路线还要 `mm->owner`）的运行时地址。

- 靶场：`kptr_restrict=0`，`/proc/kallsyms` 直接可读。
- 真机：未知。`kernel/kallsyms.c` 的 `s_show()` 用 `%pK`，
  `kptr_restrict==1` 需要 `CAP_SYSLOG` + `euid==ruid` + `egid==rgid`；
  本树还启用了 `CONFIG_HUAWEI_HIDESYMS`（命中隐藏规则整行跳过）。
- 备选：KASLR slide 只影响整体平移，`.bss`/`.data` 与 `_text` 的链接时差值固定
  （`arch/arm64/kernel/vmlinux.lds.S`），但**真机的链接时偏移我们手上没有**
  （没有真机 `System.map`/`Image`）。

⇒ 这一条**在设备接上之前无法推进**。

---

## 4. 设备连接（硬阻塞）

`adb devices` 自始至终为空。真机上的一切（`/proc/config.gz` 之外的运行时事实、
符号可读性、SELinux 限制、CFI 下的实际行为）都还没验证过。

---

## 5. 已关闭的问题（不要重复尝试）

| 曾考虑 | 结论 | 依据 |
|---|---|---|
| `/dev/kmsg` 写不受限流就能当"已知地址 + 可控内容" | **死路**。`devkmsg_write()` 开头 `if (!user \|\| len > LOG_LINE_MAX) return -EINVAL;`，而 `devkmsg_open()` 对 `O_WRONLY` 直接返回 0、不建 `private_data` ⇒ `user` 恒为 NULL。uid=0 跑也是 `EINVAL` | `work/logs/kmsg-r1.log` |
| 放宽 `/dev/kmsg` 限流 | `printk_devkmsg` 是 `.mode=0644`，改不了；且默认 `interval=5 jiffies / burst=100`，限流本来就不是瓶颈 | B/C 轮外援答复 |
| 打 CFI 影子表 | 本树没有 `__cfi_shadow` 符号；`cfi_shadow` 是运行期按页分配、RCU 发布的指针 | 外援 D 轮答复 |
| 用 `.data` 里的静态指针当落点 | 文件里这些槽是 0，真值由 `R_AARCH64_RELATIVE` 在启动时填（addend + 位移） | EVIDENCE §3.3 |
| `/proc/self/pagemap` 拿物理页 | 4.14 起需要 `CAP_SYS_ADMIN` | EVIDENCE §六 |
| 写字符串（如 `core_pattern` 内容） | 写原语只能写指针或 NULL | EVIDENCE §四 |
