<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> 阻塞项「拿到内核镜像」**已解除** —— vmlinux 已于 2026-12-08 22:21 编译完成。
> 剩余工作全部需要真机，见 `notes/REPORT.md` §9。


---

# 下一步待办

## 阻塞项：拿到内核镜像
没有 Image 就无法确定偏移/符号/HKIP 是否编译，一切优化都是空谈。

三条获取途径：
1. 华为开源中心 GPL 源码（Kirin 980 / android_kernel_huawei_kirin980）
   - 注意：社区有 4.14.357-openeia 的 kirin980 源码树（LineageOS 24 项目）
2. EMUI 14 完整包 (HMA-AL00 10.1.0.163) 提取 kernel 分区
3. 设备上 /dev/block/sdd40 —— shell 无权读，需先有 root（鸡生蛋）

## 拿到镜像后的第一件事
strings Image | grep "UID root escalation!"
- 有 -> HKIP uid 检查已编译，需要绕过
- 无 -> 省一大块工作量

## 然后
- 提取 kallsyms / 结构体偏移（task_struct, cred, rt_mutex_waiter）
- 适配 MRX-W09 或 HLK-AL00 的利用链
- QEMU 离线验证

## 风险
- GhostLock 是概率性利用，失败会 panic 重启
- HKIP_ATKINFO=y 会记录攻击尝试
- 会反复重启，建议先备份数据

## 重要发现：Kirin 980 开源内核树存在
MediaPad M6 (SCM-W09, 同为 Kirin 980) 的 LineageOS 24 项目使用:
  android_kernel_huawei_kirin980
  Kernel version 4.14.357-openeia
=> 同 SoC 的 4.14 源码树可获取，含华为 HKIP 驱动源码
=> 比逆汇编省数周工作量
