# 参考实现规格 → HMA-AL00 的移植差异（`ref-spec` 子代理产出 + 校对）

> 来源：`refs/ghostlock-hlk-al00/exploit/ghost1.c`（HLK-AL00，4.14.116，真机可用）
> 目的：记录**哪些能抄、哪些绝对不能抄**。

---

## 一、必须抄对的前提：futex 哈希键顺序是厂商改过的

上游 4.14.116 `include/linux/futex.h`：

```c
struct { unsigned long word; void *ptr; int offset; } both;   /* 哈希 [addr, mm] */
```

而厂商树（`build/Code_Opensource/kernel/include/linux/futex.h`）把顺序换成了
`{ u64 ptr; unsigned long word; unsigned int offset; }`，于是 `hash_futex()` 哈希的是
`[mm_lo, mm_hi, addr_lo, addr_hi]`。

用第 26 轮的 gdb 实测值（`mm=0xffffffc075ba0e00`、`addr=0x4859ea`、`hashsize=0x400`、
内核真实桶 **630**）交叉验证：

| 排布 | 桶 |
|---|---|
| 厂商序 `[mm, addr]`（= 本项目 `ks_hash`） | **630 ✓** |
| 上游序 `[addr, mm]` | 200 ✗ |

**结论：本项目的 `ks_hash` 对 HMA-AL00 是正确的**（21/21 约束实测也印证）。
若移植到上游排布的内核，必须交换两组字，否则爆破收敛到垃圾。

---

## 二、★ 不能整段抄的原因：我们的 waiter 有 4 个华为字段

参考实现把 `prio` 打在 `waiter+0x40`（`build_stamp_v2`：`*(u32*)(w+0x40)`，
`MCAST_WAITER_OFF 0x78`），说明**它目标的内核没有 `CONFIG_HW_FUTEX_PI`**。

本工作区用 `pahole` 读华为构建产物（`CONFIG_HW_FUTEX_PI=y`、`CONFIG_HW_QOS_THREAD=y`、
`CONFIG_HUAWEI_SCHED_VIP=y`）：

```
struct rt_mutex_waiter {
  struct rb_node tree_entry;      /*  0, 24 */
  struct rb_node pi_tree_entry;   /* 24, 24 */
  struct task_struct *task;       /* 48 */
  struct rt_mutex *lock;          /* 56 */
  unsigned int major_prio;        /* 64 */
  int          major_only;        /* 68 */
  int          qos;               /* 72 */
  unsigned int vip_prio;          /* 76 */
  int          prio;              /* 80 = 0x50   <-- 不是 0x40 */
  u64          deadline;          /* 88 */
};
```

后果有两层，第二层更致命：

1. **偏移不同**：盖章必须打 `waiter+0x50`（本项目 `target_hma_al00.h` 已正确记为 0x50）。
2. **语义不同**：`hw_pi.h` 里 `waiter_less()` 依次比较 `qos` → `vip_prio` → `prio`，
   `can_all_pi()` 要求 `!major_only`，而 `rt_mutex_waiter_equal()` 也把这三个字段算进去。
   参考实现只调 `prio` 就能改变排序；在 HMA-AL00 上**必须同时把
   `major_prio/major_only/qos/vip_prio` 设成一致的值**，否则：
   - `rt_mutex_waiter_equal()` 为真 → 走"prio 相同"的短路分支，**walk 直接退出**；
   - 或 `major_only != 0` → `can_all_pi()` 为假，行为不可控。

**所以参考实现的 fake page 布局与 stamp 参数不能照抄，必须按本内核重新推导。**
这一条是最容易"看起来编译通过、实际永远不触发"的坑。

---

## 三、可直接沿用的部分

| 项 | 内容 |
|---|---|
| **S 的算法** | `page_base = mm & ~(SLAB_BYTES-1)`，`SLAB_BYTES=0x8000`。buddy order-3 块天然 32KB 对齐，**对象在块内的下标从来不需要** |
| **回收粒度** | 整个 32KB 块被当作一个单位释放、重占；不针对单个对象 |
| **验收门槛** | `slow: ns1 > 50µs`；`ncons >= 5`；`best_cnt >= 4`；模型预测 `>=90%` |
| **三阶段判别** | 慢 → 拆 pile 后快 → 重建 pile 后再慢。系统级共享桶也可能慢，但**不会跟着我们的 pile 生灭振荡** |

参考实现的爆破网格是 `0x3c0`（960B）步长、34 对象/slab —— 那是 HLK 的 `mm_struct`。
**本项目实测是 896B / 36 对象**（`ksnitch` 运行时从 `/proc/slabinfo` 读出），
所以网格参数用本项目的，不要用参考的。

---

## 四、仍未解的问题

1. **回收顺序**：参考实现有一套可用顺序，但本项目按 LIO 的"先 close 后 drain"改完
   仍是 `mm slabs 22→22→22`（`discard_slab` 未触发）。这是当前唯一硬门。
2. **fake page 在 HW_FUTEX_PI 布局下的完整字段表**：`ref-spec` 在途中耗尽额度，
   这一节（原第 1、2、5 项）没有交回完整答案，需要重新推导。
