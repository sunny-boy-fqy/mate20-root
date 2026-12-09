# 第 18 轮：堆侧的 size-class 分析（把"能不能接上"变成可计算的问题）

## 目标回顾

堆路线需要同一对象同时具备：**已知地址** + **可控内容**。
前几轮已知：

- `/proc/net/unix` → `sk`（`struct unix_sock *`）**地址**，uid 2000 可读；
- `add_key` payload → **完全可控内容**，但拿不到地址。

本轮检查：两者能否落在**同一个 SLUB 缓存**，从而用 `sk` 地址圈定 payload 位置。

## 实测：两者的 size class

| 对象 | 大小 | 分配路径 | SLUB class |
|---|---|---|---|
| `struct unix_sock` | **1152** (pahole) | `unix_proto.slab == NULL` → `kmalloc(prot->obj_size)` | **kmalloc-2048** |
| `user_key_payload` | `24 + datalen` | `kmalloc(sizeof(*upayload) + datalen)` | 取决于 datalen |

`sk_alloc()` 源码（`net/core/sock.c:1531`）：

```c
slab = prot->slab;
if (slab != NULL) { sk = kmem_cache_alloc(slab, ...); }
else               sk = kmalloc(prot->obj_size, priority);
```

`unix_proto`（`net/unix/af_unix.c:778`）**没有设置 `.slab`**，所以走 `kmalloc`。
1152 字节 → `kmalloc-2048`。

## 因此：用 2024 字节的 payload 可以同 cache

`2048 - 24 = 2024`，所以 `add_key(..., 2024, ...)` 的 payload 落在 **kmalloc-2048**，
与 `unix_sock` **同一个 kmem_cache**，共享同一批 slab 页。

实测 `add_key(2024)` 在 uid 2000 下成功：

```
[bk] add_key(big0,2024) -> 43240297 errno=0
... 6 个全部成功
```

## 但这还不足以定位

同一个 kmalloc-2048 slab 页里有多个对象。已知 `sk` 地址只能确定**页面**，
不知道我们的 payload 落在该页的哪个对象槽。要利用还需要：

1. 让某个 slab 页里**只有**我们的对象（喷射 + 驱逐），或
2. 找到能直接读出 payload 地址的泄露面。

本轮实测：`/proc/keys` 只打印 key 序列号（`seq_printf(m, "%08x ...")`），
**不打印任何内核指针**。

## 这轮确认的、可复用的结论

| 结论 | 依据 |
|---|---|
| `unix_sock` 走 `kmalloc-2048`，不是专用 cache | `unix_proto.slab == NULL` + pahole 1152 |
| `add_key(2024)` 与 `unix_sock` 同 cache | 2048-24=2024 计算 + 实测分配成功 |
| `/proc/net/unix` 的 `sk` 是真实堆地址（`%pK`） | 多轮实测，uid 2000 可读 |
| `/proc/keys` 不泄露地址 | 源码 `seq_printf` 只有序列号 |

这比"缺一个原语"更具体：**现在缺的是"同 slab 内对象槽定位"**，
这是一个有明确解法方向（喷射/驱逐）的问题，而不是无从下手的空白。

---

## 实测：布局不可预测，这条路也堵死

### 两次独立运行的页内偏移

| 运行 | 页内偏移（低 12 位） |
|---|---|
| spray（16 轮交替 socket+key） | `0x080 0x180 0x480 0x580 0x680 0x780 0x900 0x980 0xa80 0xc80 0xe80` |
| pair（6 轮 socket+key） | `0x600 0x780 0x980 0xc00 0xd80 0xf00` |

**偏移以 `0x80` 为粒度遍布整个页，两次运行没有任何稳定的相对关系。**

早先我以为存在 `page+0x180 / page+0xa80` 的固定二对象布局（那只是一次运行的
巧合），用第二次运行一测就推翻了。

### 原因就是这几个配置

```
CONFIG_SLAB_FREELIST_RANDOM=y       <- 关键：打乱 freelist 顺序
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_SLAB_MERGE_DEFAULT=y
CONFIG_SLUB_DEBUG=y
```

`FREELIST_RANDOM` 让同一 cache 内的对象分配顺序随机化，所以：

```
已知 sk 地址  ->  只知道 slab 页
              不知道我们的 payload 在该页的哪个 0x80 对齐槽位
```

要构造 fake waiter 需要 `lock`/`prio`/`task` 落在精确偏移，猜中概率约 **1/32**，
而且猜错就是内核崩溃（`CONFIG_PANIC_ON_OOPS=y` → 变砖风险）。

## 这条路为什么不可行（定量）

| 环节 | 状态 |
|---|---|
| 拿到堆地址 | ✅ `/proc/net/unix` 的 `%pK`，uid 2000 可读 |
| 拿到可控内容 | ✅ `add_key` 2048 字节 payload |
| 两者同 cache | ✅ 都是 kmalloc-2048（1152 与 2024 都落入） |
| **同页内定位** | ❌ freelist 随机化，1/32 概率，且失败即 panic |

前三项都成立，卡在最后一步。**这不是"还没找对方法"，是随机化在数学上挡住了。**

## 18 轮后的诚实结论

两条路都已被**实测排除**，而不是推测排除：

1. **栈上盖章**：全内核 808 个完整拷贝点扫完，按正确覆盖判据只有 7 个能覆盖
   `0x2d0`，全部不可达（`__NR_poll`=ENOSYS / `ppoll` 差 `0x2f8` /
   `prctl` EPERM / 触摸屏驱动设备不存在）。
2. **堆上伪造 waiter**：地址、内容、同 cache 三件都齐，
   但 `CONFIG_SLAB_FREELIST_RANDOM=y` 使页内定位无法预测，猜错即 panic。

在 `CONFIG_PANIC_ON_OOPS=y` 的真机上，第 2 条的"猜 1/32"直接违反
"不会变砖"的要求，不能作为交付方案。

## 剩余可能性（未验证，需真机信息）

- 真机上 `CONFIG_SLAB_FREELIST_RANDOM` 是否真的开启（本机是 QEMU 复刻配置，
  真机可能不同）；
- 是否有本内核特有的 `%pK` 泄露面能给出 **payload 自身**的地址（未找到）；
- 页回收路线能否把整页变成可控内容（需要 order-3 slab 回收 + 重占，
  本机 `CONFIG_SLAB_MERGE_DEFAULT=y` 使跨 cache 不可预测，同样受阻）。
