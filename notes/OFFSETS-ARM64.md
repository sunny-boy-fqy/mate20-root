<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> 本文是**手算预留**，其中 `rt_mutex_waiter` 的 0x50/0x58 **已被 pahole 证实正确**，
> 其余偏移以 `build/layouts.json` 为准。


---

# 关键结构体 offset 推算（arm64 / 华为 4.14.116）

> 前提：`CONFIG_RANDSTRUCT` 未启用（已从 /proc/config.gz 确认）
> => 字段顺序为标准布局，可用源码精确推算

## struct sigqueue = 160 字节 → kmalloc-192

```
struct sigqueue {
    struct list_head list;      // offset 0x00, size 16
    int flags;                  // offset 0x10, size 4
                                // pad 0x14..0x17
    siginfo_t info;             // offset 0x18, size 128
    struct user_struct *user;   // offset 0x98, size 8
};                              // total 0xA0 = 160
```

### siginfo_t 精确推导（arm64）
```
__ARCH_SI_PREAMBLE_SIZE = 4 * sizeof(int) = 16   // arm64 专有
SI_MAX_SIZE = 128
SI_PAD_SIZE = (128 - 16) / sizeof(int) = 28

typedef struct siginfo {
    int si_signo;      // 0x00
    int si_errno;      // 0x04
    int si_code;       // 0x08
    // pad              // 0x0C
    union { int _pad[28]; ... } _sifields;  // 0x10, size 112
};                     // total 128 = 0x80
```
注意：x86_64 上 `__ARCH_SI_PREAMBLE_SIZE` 同为 16，
所以 siginfo_t 两边都是 128 字节 —— 这个字段跨架构一致。

## 对 chronomaly 移植的影响

PoC 中所有与 sigqueue 相关的偏移需按 160 字节 / kmalloc-192 重算：
- `sigqueue_crosscache_preallocs()` 的页内对象数
- UAF 对象在 slab 页内的位置
- pipe_buffer 跨 cache 目标页的 order

## 待办
- [ ] 从 vmlinux 用 pahole 交叉验证（需编译）
- [ ] 确认 kmalloc-192 在 arm64 4.14 的 slab order
- [ ] 确认 pipe_buffer 大小与 pipe_ring 参数
