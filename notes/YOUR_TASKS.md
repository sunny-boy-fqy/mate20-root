<!-- STATUS: ARCHIVED 2026-12-08 -->
> ⚠️ **本文档为历史存档，部分内容已被 `notes/REPORT.md` 与
> `notes/GHOSTLOCK-PARAM-TABLE.md` 的实测结果取代。**
> 最新结论请以 `notes/REPORT.md` 为准。

> 本文列出的待办已基本完成；最新待办见 `notes/REPORT.md` §9。


---

# 你需要做的事（按优先级）

## 任务 1（最高优先）：拿到内核源码或镜像

### 途径 A：华为开源中心（推荐，最快）
1. 打开 https://consumer.huawei.com/en/opensource/
2. 点 "Mobile Phone" → "Smartphones"
3. 搜索框输入 **HMA-AL00** 或 **Mate 20**
4. 找到对应版本（越接近 10.1.0.163 越好），下载 zip
5. 解压后确认有 `kernel/` 目录，里面有 `arch/arm64/configs/` 和 `drivers/`

> 如果搜不到，发邮件到 mobile@huawei.com，标题写
> "Open Source Codes Issue"，正文说明机型 HMA-AL00、
> 版本 10.1.0.163(C00E160R1P8)，索要 GPL 内核源码。
> 华为有法定义务提供。

### 途径 B：社区已镜像的 Kirin 980 源码（备选）
MediaPad M6 (SCM-W09) 同为 Kirin 980，LineageOS 24 项目维护了源码树：
- 搜索 GitHub: `android_kernel_huawei_kirin980`
- 版本 4.14.357-openeia

> 注意：这是 Kirin 980 通用树，不一定完全匹配 Mate 20，
> 但 HKIP / binder / futex 等核心代码应该一致，可用于交叉验证。

### 途径 C：完整固件包（如果只要 Image 不要源码）
已知可下载 HMA-AL00 10.1.0.163 完整包的站点：
- https://firmwaredrive.com/index.php?a=downloads&b=folder&id=9650
  文件名: Huawei_Mate_20_HMA-AL00_10.1.0.163_C00E160R3P8_Firmware_EMUI10.1.0_05015TED_Dload.zip (4.90 GB)
- https://downloadgsm.com/index.php?a=downloads&b=folder&id=11137
- https://gsmmunna.com/index.php?a=downloads&b=folder&id=1358

> 这些是第三方站点，下载前自行判断安全性。
> 拿到 update.app 后用 Huawei Update Extractor 提取 KERNEL 分区。

---

## 任务 2：备份数据（动手前必须做）
- 照片/联系人/微信记录 导出
- 记下华为账号密码（可能需要重新登录）
- 确认知道锁屏密码（panic 重启后可能需要）

## 任务 3：确认风险接受度
- 利用失败会 kernel panic 并自动重启，可能反复多次
- 极小概率卡在 bootloop（eRecovery 可救，但要会操作）
- 保修失效
- HKIP_ATKINFO=y 会记录攻击尝试

## 任务 4（可选）：提供以下信息帮我精确定位
在手机上执行并把输出贴给我：
```
adb shell getprop ro.build.version.incremental
adb shell getprop ro.boot.huawei_vbmeta.digest
adb shell getprop ro.boot.vercnt1
adb shell cat /proc/version
```
- `vercnt1` 是防回滚计数器，决定能不能降级
- vbmeta digest 确认固件未被改过
