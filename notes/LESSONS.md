# 教训记录（Lessons learned）

| 日期 | 教训 | 来源/后果 | 预防 |
|---|---|---|---|
| 2026-12-19 | **fresh boot 前必须清理陈旧 `/data/local/tmp/.gl-boot-once`**（以及 `/tmp/.gl-boot-once`）；仅 reboot 不会清除 `/data/local/tmp` 下的 userdata 文件。 | R9 首次真机 run（boot_id `217c31ef…`）：干净执行完整 R8 链到 `WRITE-LANDED`/`SLIDE-CHAIN` 后，`/data/local/tmp/.gl-boot-once`（13:14 上次 R8 成功遗留）触发 `[gl] REFUSE: a credential swap was already attempted in this boot (marker exists)`，attempt park、无 proof（无效 run，未 panic）。 | RUNBOOK 预检前执行 `adb shell rm -f /data/local/tmp/.gl-boot-once /tmp/.gl-boot-once`（需获批），并确认 precheck 无 `residual marker/proof`；run 前再次确认 `ls /data/local/tmp/.gl-boot-once` 不存在。 |
| 2026-12-19 | precheck 的日志名约定：`r6-device-precheck.py` 读取 `memhold-r6.log`/`r6fill-r6.log`/`waiterprecheck-r8.log`/`streamtest-r6.log`，若以其他名字（如 `-r9.log`）写入会被视为缺失。 | 同上 run 预检首跑 FAIL 仅因日志名（+旧 marker）。 | 按 RUNBOOK 写固定日志名，或写完后复制到上述文件名。 |
