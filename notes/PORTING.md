# 参考实现的移植差异

> 上游参考：`refs/ghostlock-hlk-al00/exploit/ghost1.c`（HONOR HLK-AL00，Linux 4.14.116，
> 真机验证可用）。同厂商、同内核版本，是最接近的参考，但**不能整段照抄**。

---

## 1. futex 哈希键顺序：厂商改过（本项目的实现已匹配）

上游 4.14.116 `include/linux/futex.h`：

```c
struct { unsigned long word; void *ptr; int offset; } both;   /* 哈希 [addr, mm] */
```

厂商树（`build/Code_Opensource/kernel/include/linux/futex.h`）：

```c
struct { u64 ptr; unsigned long word; unsigned int offset; } both;  /* 哈希 [mm, addr] */
```

用第 26 轮 gdb 真值交叉验证（`mm=0xffffffc075ba0e00`、`addr=0x4859ea`、
`hashsize=0x400`、内核真实桶 **630**）：

| 排布 | 桶 |
|---|---|
| 厂商序 `[mm, addr]`（= 本项目 `ks_hash`） | **630 ✓** |
| 上游序 `[addr, mm]` | 200 ✗ |

⇒ 本项目的 `ks_hash` 对本目标正确。移植到上游排布的内核时必须交换两组字。

---

## 2. ★ `CONFIG_HW_FUTEX_PI`：参考实现的目标内核没有，本目标有

参考实现把 `prio` 打在 `waiter+0x40`（`build_stamp_v2`、`MCAST_WAITER_OFF 0x78`），
说明其目标内核是**上游布局**。

本目标（`CONFIG_HW_FUTEX_PI=y`、`CONFIG_HW_QOS_THREAD=y`、`CONFIG_HUAWEI_SCHED_VIP=y`）：

```
struct rt_mutex_waiter {
  struct rb_node tree_entry;      /*  0 */
  struct rb_node pi_tree_entry;   /* 24 */
  struct task_struct *task;       /* 48 */
  struct rt_mutex *lock;          /* 56 */
  unsigned int major_prio;        /* 64 */
  int          major_only;        /* 68 */
  int          qos;               /* 72 */
  unsigned int vip_prio;          /* 76 */
  int          prio;              /* 80 = 0x50  ← 不是 0x40 */
  u64          deadline;          /* 88 */
};
```

后果两层，第二层更关键：

1. **偏移不同**：盖章必须打 `waiter+0x50`；
2. **语义不同**：`hw_pi.h` 的 `waiter_less()` 依次比较 `qos → vip_prio → prio`，
   `rt_mutex_waiter_equal()` 把这些字段都算进去，`can_all_pi()` 要求 `!major_only`。
   只改 `prio` 会让 `rt_mutex_waiter_equal()` 为真、**walk 直接短路退出**。

⇒ 参考实现的 fake page 布局与 stamp 参数必须按本内核重推。

---

## 3. 可以直接沿用的部分

| 项 | 内容 |
|---|---|
| slab 基址算法 | `S = mm & ~(0x8000 - 1)`；order-3 块天然 32 KiB 对齐，**块内对象下标从不需要** |
| 回收粒度 | 整个 32 KiB 块作为一个单位释放、重占 |
| 泄漏验收门槛 | 慢 > 50 µs；确认冲突数 ≥ 5；爆破命中 ≥ 4；模型预测 ≥ 90% |
| 三阶段判别 | 慢 → 拆 pile 后快 → 重建后再慢（系统级共享桶不会跟着我们的 pile 生灭振荡） |

参考实现的爆破网格是 960 B 步长 / 34 对象每 slab，那是 HLK 的 `mm_struct`；
**本目标实测 896 B / 36 对象**，参数用本项目的（`ksnitch` 运行时读出）。

---

## 4. 其它可参考但需重新核对的文档

- `refs/ghostlock-hlk-al00/docs/`（架构、构建、操作）
- `refs/ghostlock-414-arm64/src/rootchain.c`（另一条 4.14 写法）
- `LIO-AL00-Proot/`（Kirin 990 / 5.10.43 的同漏洞实现，含 fops 劫持与 permissive 伪装；
  内核版本不同，只作思路对照）
