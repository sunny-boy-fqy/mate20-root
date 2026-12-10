# 第 48 轮：`/dev/hisi_perf_ctrl` 在 uid 2000 下**确实可达**，无驱动级权限检查

## 一、从"节点不存在"到"节点存在但模式不同"

第 47 轮说本环境没有 `/dev/hisi_perf_ctrl` 节点。本轮进一步发现：
**驱动其实注册成功了**，只是 initramfs 没有挂 devtmpfs、也没有建节点。

证据：`/proc/misc` 里列出了它：

```
[pm] /proc/misc:
110 hisi_perf_ctrl
```

于是可以手动 `mknod` 出节点来实测。**但关键发现是节点模式**：

```
[dq] /dev     minor 110  mode=644
```

我在 `/dev` 里用 `mknod(..., 0666, ...)` 创建，但 devtmpfs 用**设备注册时的
模式**覆盖，实际是 **0644**，不是第 47 轮推测的 0666。

所以：

| 项 | 第 47 轮 | 第 48 轮实测 |
|---|---|---|
| 设备是否注册 | 未确认 | ✅ `/proc/misc` 有，minor 110 |
| 节点模式 | 推测 0666 | ❌ **实测 0644** |
| uid 2000 能否打开 | — | ✅ **O_RDONLY 可以**（0644 对 others 开放读） |

## 二、用精确 ioctl 编码实测

第 47 轮用的 `_IOC(_IOC_NONE, ...)` 全部落 `default`。原因是 dispatcher
的门禁只看 `_IOC_TYPE`/`_IOC_NR`，但 **switch 匹配的是完整 cmd 值**，
方向位和大小位必须与 case 常量一致。改用头文件里的精确宏后：

```
[px] GET_DEV_CAP            cmd=0xffffffff80087818 -> 0 errno=0(ok) out=0000000000000007 ...
[px] SET_VIP_PRIO           cmd=0x40087819 -> 0 errno=0(ok)
[px] GET_GPU_BUFFER_SIZE    cmd=0xffffffff8004781d -> 0 errno=0(ok)
[px] GET_SCHED_STAT         cmd=... -> -1 errno=22 (default)
```

- **`GET_DEV_CAP` 返回了真实内核数据 `0x7`**（`CAP_AI_SCHED_COMM_CMD|CAP_RTG_CMD|
  CAP_RENDER_RT_CMD`）。这是一次**无权限的内核数据回读**。
- `GET_GPU_BUFFER_SIZE` 也返回 0。
- `GET_SCHED_STAT` 落 default，是因为我算错了 `struct sched_stat` 大小
  （`pid_t`+`2*ull`+`u32`，对齐后是 **32** 不是 24）。

## 三、SET_VIP_PRIO 的效果未能确认

```
[pv] vip_prio before = 0
[pv] ioctl SET_VIP_PRIO(pid=206, val=0x5a5a) -> 0 errno=0 (ok)
[pv] vip_prio after  = 0
[pv] SET_VIP_PRIO(pid=1, val=0x11) -> 0 errno=0 (Success)
```

ioctl 对**自己的 pid** 和 **pid=1** 都返回 0，但通过
`/proc/self/hisi_vip_prio` 回读仍是 0。`CONFIG_HUAWEI_SCHED_VIP=y` 已确认，
所以 handler 是真实存在的。可能原因：运行内核里该 handler 的实现与提取源码
不完全一致，或 `set_vip_prio()` 之后有别的路径把它重置了。
**诚实结论：写路径返回成功，但效果未证实。**

## 四、这一轮的净收获与局限

**已证实：**

1. `/dev/hisi_perf_ctrl` 存在且注册在内核里（minor 110）
2. 节点模式 0644，uid 2000 **可以 O_RDONLY 打开**
3. 驱动层**完全没有权限检查**（第 47 轮已确认，本轮实测确认可达）
4. `GET_DEV_CAP` 等读类 handler **确实回读内核数据**（返回 0x7）
5. ioctl 的完整 cmd 编码必须与 case 常量一致，否则落 default

**局限：**

- 节点是 **0644 不是 0666**，所以**只能读、不能写**（O_RDWR 被拒）
- 读类 handler 返回的是**固定的能力掩码 / 统计值**，**不是任意内核内存**
- `SET_VIP_PRIO` 效果未证实，且即使证实也只是写 `task->vip_prio` 这一个字段
- **没有提供项目最缺的"任意内核内存读"原语**

所以第 47 轮把这条线列为"高价值真机待验"，本轮把它**降格**了：
本环境里它确实可达、确实无权限检查，但**能力有限，不足以解决读原语问题**。
真机上值得做的只有一项：确认真机节点模式（若真机是 0666，则写类 handler
可能真的可用，价值会显著上升）。

## 五、第 48 轮的意义

把一个**看起来是巨大突破口**的接口，用实测压缩成了**能力有限的读接口**。
这避免了后续在错误的方向上继续投入。同时也确认了一条方法论：
**vendor 接口必须实测，不能只读源码就下结论** —— 第 47 轮的 0666 推测
就被实测推翻成了 0644。
