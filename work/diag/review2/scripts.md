# 第二轮只读审查：`scripts/` + `exploit/Makefile` + `exploit/include/target_hma_al00.h`

审查者：scripts（subagent）｜ 时间：2026-12-14 19:0x ｜ 方式：**纯只读**
（read/grep/glob/python3 纯计算/`git show`；`check-docs.sh`、`gen-target.py`、`measure-carriers.py`（不带 `--write`）只跑无副作用分支；
**没有执行** run-exploit / run-qemu / boot-offline / device-* / probe-device-leaks，也没有跑 make）

结论一句话：**H7 / H8 / H9 都没有真正修完，H12 修好了门禁但留了新坑；另外新发现两个会让"设备链路"直接炸的问题**
（`measure-carriers.py` 漏加一个栈帧导致 reach 假阳性；Makefile 两个"设备目标"缺设备 cred 偏移）。

---

## 0. 先给"已修"核对表

| 旧编号 | commit 声称 | 实测结论 | 关键证据 |
|---|---|---|---|
| H7（verify-offsets 宣称 device） | 5b22f31 修了脚本措辞 | **脚本修好、头文件没修好**：脚本成功时已打印"这是 QEMU 重建布局"，但 `target_hma_al00.h` 仍把同一批 QEMU 数字标成 `[D]` 设备事实 | `scripts/verify-offsets.py:199-203` vs `exploit/include/target_hma_al00.h:6-11,88,90-91` |
| H8（gen-target 覆盖设备头） | 5b22f31 加了拒绝门 | **门本身是坏的**：拒绝分支引用未定义变量 `SYSMAP`，一触发就 `NameError` 崩栈；`--allow-overwrite-device` 仍会把 QEMU 值写进设备头 | `scripts/gen-target.py:65-71`（实跑：`NameError: name 'SYSMAP' is not defined`，exit 1） |
| H9（carriers 深度方向） | ffecc8d 修了方向 | **只修了 print，没修生成器**：`--write` 仍用旧公式写 `carriers.h`；现网 `carriers.h` 还是旧的 0x40/0x58/0x60 | `scripts/measure-carriers.py:196,203-205` vs `:160,174-176`；`exploit/include/carriers.h:35-37` |
| H12（device-run 门禁/argv） | ffecc8d 重写 | **门禁确实生效**（必须同时 `--push` + `--i-have-permission`，argv 也改成两个独立参数），但残留 mktemp 泄漏、dry-run 也建临时文件、不区分 QEMU/设备二进制 | `scripts/device-run.sh:68,83-93` |

---

## 1. 致命（会让设备链路直接 panic / 让工具链静默给出错答案）

### S1｜致命｜`gen-target.py` 的"安全门"是死代码，脚本完全不可用
- 事实：`scripts/gen-target.py:65-71`
  ```python
  if "hma" in HEADER.name and "--allow-overwrite-device" not in sys.argv:
      print(f"refusing to overwrite device header {HEADER} with values derived "
            f"from {SYSMAP} (rebuilt kernel).", ...)   # ← SYSMAP 从未定义
  ```
  文件里只有 `ROOT/BASE/HEADER/SYMS`，**没有 `SYSMAP`**（`BASE` 在第 15 行）。
  实跑 `python3 scripts/gen-target.py` → `NameError: name 'SYSMAP' is not defined`，exit 1（未写文件，属"意外 fail-closed"）。
- 后果：① README §三「改内核后必须重跑三件套 verify → measure-carriers --write → **gen-target.py**」中的第三步根本跑不通；
  ② 一旦有人"顺手把 SYSMAP 补上"，门就变真门，但 `--allow-overwrite-device` 依然会把 `build/System.map`（QEMU）的 27 个符号写进**设备头**，
  这正是 H8 描述的原始事故；③ 门判据是文件名含 `hma`（`"hma" in HEADER.name`），换个 `cp` 就绕过。
- 建议修法：把 `SYSMAP = ROOT/"build/System.map"` 与 `DMAP = ROOT/"work/ota/Image-hma.kallsyms"` 都定义；
  **默认数据源改成设备 kallsyms**，`build/System.map` 只允许写 `*_qemu.h`；判据改成"目标路径 == 设备头"的白名单常量比较，而不是子串匹配；
  写前保存 `.bak` 并打印 diff 数量。

### S2｜致命｜设备头 `target_hma_al00.h` 的 `task_struct` 偏移全是 QEMU 值，却标成 `[D]` 设备事实（H7 未修完）
- 事实：`exploit/include/target_hma_al00.h:6`（"Everything marked [D] was read out of the device"）、`:11`（"verify-offsets.py re-checks all of them (110/110)"）、
  `:88` `TASK_PID_OFF 0x6f0`、`:90` `TASK_REAL_CRED_OFF 0x8a0`、`:91` `TASK_CRED_OFF 0x8a8`、`:94` `TASK_PI_LOCK_OFF 0x974`、`:97` `TASK_PI_BLOCKED_ON_OFF 0x998`、
  `:80`（`task_struct size 4032 [D]`）。
- 交叉验证（我用 `build/System.map` 与 `work/ota/Image-hma.kallsyms` 双向比对，27 个 `SYM_*` 全中 QEMU）：
  ```
  SYM_INIT_CRED      hdr 0x23830c0 = QEMU 0x23830c0 ≠ 设备 0x3354060
  SYM_RT_SCHED_CLASS hdr 0x154dca0 = QEMU 0x154dca0 ≠ 设备 0x22db430
  ... 27/27 全部是 QEMU 值
  ```
  设备真值（`notes/REFERENCE-TABLE.md:684-692`，反汇编定死）：`pid 0x5F8 / real_cred 0x7A8 / cred 0x7B0 / comm 0x7B8 / pi_* 0x87C~0x8A0`；
  规律是 **0x150 之后整体 -0xF8**。
- 后果：任何包含此头并用 `TASK_PID_OFF/TASK_REAL_CRED_OFF/TASK_CRED_OFF/TASK_PI_*` 的**设备**构建会把 `init_cred` 写到 `pi_blocked_on`：
  不提权，且下一次 PI 操作把它当 `rt_mutex_waiter` 解引用 → oops → `PANIC_ON_OOPS=y` 5 秒重启
  （`notes/REFERENCE-TABLE.md:705-710` 已写死这个后果）。
  当前直接受害的是 `exploit/tools/credpwn.c:88-89,112-113`、`src/geom.c`、`src/stamp.c`、`tools/stamp_scan.c` 一类工具；
  `ghostlock.c` 因为有 `-D` 覆盖层暂时没中招（见 S3），但头文件是下一次事故的引信。
- 建议修法：头文件拆两段并改名，`target_hma_al00.h` 只留**设备**值（`[D]` 只标真有反汇编证据的行），
  QEMU 值搬到 `target_qemu_rebuilt.h`；`verify-offsets.py` 的 110 项改成读头文件宏而不是自带 `EXPECT` 表，
  这样"脚本说 QEMU / 头文件说设备"的矛盾在同一处暴露。
- 附注（公平起见）：`cred`（size 168、`security 0x78`）、`file_operations`、`rt_mutex_waiter` 三组经 `notes/EVIDENCE.md:1134-1140` 反汇编确认**设备与重建一致**，
  头文件里这部分 `[D]` 大致成立；**错的只有 task_struct 0x150 之后 + `task_struct` 的 size**。

### S3｜致命｜`Makefile` 两个"设备目标"缺设备 cred 偏移，混进了 QEMU 值
- 事实：默认值在源码里是 QEMU 的 —— `exploit/tools/ghostlock.c:85-92,98-99`
  ```c
  #define GL_OFF_REAL_CRED 0x8A0u
  #define GL_OFF_CRED      0x8A8u
  #define GL_OFF_MM_OWNER  0x318u
  #define GL_OFF_MM_TOTAL_VM 0xB8u
  ```
  - `ghostlock-dev`（`exploit/Makefile:253`）与 `ghostlock-dsym`（`exploit/Makefile:246`）：**传了设备符号地址**
    （`-DGL_LINK_SYSCTL_BOOTID=0xffffff800ba01174` = `Image-hma.kallsyms` 真值），
    却**没有** `-DGL_OFF_REAL_CRED/-DGL_OFF_CRED/-DGL_OFF_MM_OWNER` → 落回 0x8A0/0x8A8/0x318。
  - 对照：`ghostlock-dev-nosym`（:216）与 `ghostlock-dev-unix-nosym`（:215）两个目标传齐了 `0x7a8/0x7b0/0x328`。
- 后果：这是"半台设备半台 QEMU"的构建——`ghostlock-dev` 正是 `notes/CURRENT-STATE.md` 与 README 口径里的**设备目标**。
  真机上 0x8A0 是 `pi_blocked_on`，写 `init_cred` 进去 → 不提权 + `PANIC_ON_OOPS` 重启；`mm+0x318` 是 `ioctx_table`（NULL）→ boot_id 读到随机 UUID（`REFERENCE-TABLE.md:709`）。
  也就是说"四个设备目标"里有两个是**不能上真机**的。
- 建议修法：把设备偏移收成一条公共变量（`DEV_DEFS := -DGL_OFF_REAL_CRED=0x7a8 -DGL_OFF_CRED=0x7b0 -DGL_OFF_MM_OWNER=0x328 -DGL_OFF_MM_TOTAL_VM=0xC8 -DGL_TASK_HKIP_INDEX_OFF=0x5f8`），
  四个设备目标统一 `$(DEV_DEFS)`；再加一条编译期保险：
  ```make
  # 设备目标必须同时定义，否则 #error
  -DGL_DEVICE=1
  ```
  并在 `ghostlock.c` 里 `#if defined(GL_DEVICE) && (GL_OFF_REAL_CRED != 0x7a8) → #error "device build with QEMU cred offsets"`。
  同理 `GL_OFF_MM_TOTAL_VM` 默认 0xB8 也是 QEMU 值（设备 0xC8，见 `work/diag/DEVICE-RUN-PLAN-A.md:14`）。

### S4｜致命（新发现）｜`measure-carriers.py` 算 waiter 深度时漏加 `futex_wait_requeue_pi` 自己的栈帧 → reach 判据假阳性
- 事实：`scripts/measure-carriers.py:109-111`
  ```python
  # SP inside fwrp is E - (frames above it); the waiter sits waiter_in_frame ABOVE that SP
  waiter_depth = (f_sysf + f_dof) - waiter_in_frame
  ```
  `waiter_in_frame` 是从 **fwrp 的 disasm** 里解析出的 `add x0, sp, #0x90`（`:85-105`），所以它是 **fwrp 帧内偏移**，
  而 `f_fwrp`（`:75`、print 在 `:156-157`）**算出来了却没被加进去**。
  实跑（只读，不带 `--write`）：
  ```
  futex frames : SyS_futex=0x80 do_futex=0x120 fwrp=0x1c0 waiter@sp+0x90
  rt_waiter    : E-0x110      ← 0x80+0x120-0x90 = 0x110，少了 0x1c0
  ```
  正确值应是 `0x80+0x120+0x1c0-0x90 = 0x2d0`，与 `notes/REFERENCE-TABLE.md:575-583`（"实测"）**逐字节吻合**：
  ```
  rt_waiter_depth = 0x80 + 0x120 + 0x1c0 − 0x90 = 0x2d0
  ⇒ 差值 = 0x1c0 − 0x2d0 = −0x110
  ```
  注意 `0x110` 恰好等于文档里那个负差值的绝对值——很可能是当初为了"让 reach 成立"而把符号搬到了公式里。
- 后果：waiter 深度被低估 0x1c0（一个完整 fwrp 帧），于是 `reach = mcast_hi <= waiter_depth-0x58 && waiter_depth <= mcast_lo`
  （`:168`）对 QEMU 判成 **YES**，并给出 `prio offset = 0xe0`；
  而 `notes/REFERENCE-TABLE.md:583` 的结论是 **"MCAST 拷贝区比 rt_waiter 浅 0x110，根本够不到，MCAST 载体在本机不成立"**。
  两者直接冲突，且脚本这一侧是错的 ⇒ 任何人按 `measure-carriers.py` 的输出调 carrier 偏移都会把 fake waiter 放在错误深度，第一次写就 panic。
  顺带：`--write` 会把 `CAR_WAITER_DEPTH 0x110`（错）与 `CAR_WAITER_PRIO_DEPTH 0x160`（错）写进头文件，`exploit/include/carriers.h:27-28` 现状正是这两个值。
- 建议修法：
  ```python
  waiter_depth = (f_sysf + f_dof + f_fwrp) - waiter_in_frame
  ```
  并加一条自检：`assert waiter_depth > f_sysf + f_dof`，以及把 `notes/REFERENCE-TABLE.md §4.3` 的 0x2d0/0x1c0 写成脚本内的 `EXPECT` 回归断言（对不上就 `SystemExit`）。

### S5｜高｜H9 只修了打印，`--write` 仍按旧公式生成 `carriers.h`
- 事实：`scripts/measure-carriers.py:160,174-176` 用新方向（`waiter_depth-0x50`、`mcast_lo-waiter_depth+0x50`），
  但生成器 `:195-205` 还是旧的：
  ```python
  #define CAR_WAITER_PRIO_DEPTH  {waiter_depth+0x50:#x}                 # :196
  #define CAR_MCAST_PRIO_OFF     {mcast_lo-(waiter_depth+0x50):#x}      # :203
  #define CAR_MCAST_LOCK_OFF     {mcast_lo-(waiter_depth+0x38):#x}      # :204
  #define CAR_MCAST_TASK_OFF     {mcast_lo-(waiter_depth+0x30):#x}      # :205
  ```
  用本次实跑数（`waiter_depth=0x110, mcast_lo=0x1a0`）：打印说 `prio=0xe0`，生成器会写 `0x1a0-0x160 = 0x40` ——
  **正好是 `exploit/include/carriers.h:35-37` 里的旧值 0x40/0x58/0x60**。
- 后果：① README §三 明确要求改内核后跑 `measure-carriers.py --write`，一跑就把 `carriers.h` 顶部那段
  "H9 … DO NOT USE THIS HEADER"（`:1-16`）的人工修正**覆盖回错误值**，且新的 H9 警告头也会丢；
  ② `make all` 的 `TOOLS` 含 `stamp_chain`（`exploit/Makefile:29-30`），`stamp_chain.c:121-124` 直接用 `CAR_MCAST_PRIO_OFF`，
  所以"默认构建出来的 stamp_chain"用的仍是反方向常量。
- 建议修法：生成器改成与打印同源的三个表达式（`mcast_lo - (waiter_depth - 0x50)` 等），
  并把 H9 警告头写进模板；`--write` 前 `assert reach`，`reach` 为假时**拒绝写**（宁可留旧值也不要写错方向）。

---

## 2. 中危

### S6｜中｜`kallsyms-extract.py` 直接覆盖设备派生的 `.kallsyms`，无备份、无地址合理性校验
- 事实：`scripts/kallsyms-extract.py:233` `out = open(path + ".kallsyms", "w")`（无 `--backup`、无 `-f` 检查），
  `:219-229` 的 `offs_start` 只用"0x100 对齐 + 首元素 == 0"猜起点，命中即用；`:237` 直接 `text_base + i32(...)`。
- 后果：对 `work/ota/Image-hma` 重跑会**原地覆盖 205184 条设备符号表**（`work/ota/Image-hma.kallsyms` 是设备同源唯一凭据，
  一旦覆盖错，后续所有设备地址都跟着错，且 git 里没有它——`build/`、`work/ota/` 大件不入库）。
  另外若 `offs_start` 猜错，脚本仍打印 "wrote … symbols" 成功，产物是垃圾地址但不报错。
- 建议修法：输出默认 `<Image>.kallsyms.new`（已存在则拒绝），加 `--force`/`--output`；
  写完自检：地址递增、`_text == text_base`、`_stext > _text`、`init_task` 落在 `.data` 且 `0xffffff80...` 段内，
  任一不满足 → 删产物 + exit 非 0。
- 附注：`tt = None`（`:202`）是死赋值；`for tt, ti, tokens in tables[:8]` 的 `tt` 被覆盖，容易误读。`find_markers` 的 `for…pass` 空转已删干净（H 旧-L 已修 ✓）。

### S7｜中｜`mk-initramfs.sh` 的 `rm -rf "$OUT"` 没有路径校验
- 事实：`scripts/mk-initramfs.sh:16,25-26`
  ```bash
  OUT="${INITRAMFS_DIR:-$ROOT/build/initramfs}"
  rm -rf "$OUT"
  ```
- 后果：`INITRAMFS_DIR=$HOME` 或 `INITRAMFS_DIR=/data` 一行环境变量就删掉任意目录；这是全仓库唯一一处 `rm -rf` 变量目标
  （`exploit/Makefile:59-60` `clean: rm -rf $(OUT)` 同类，且**未加引号**）。
- 建议修法：`case "$OUT" in "$ROOT"/build/*) ;; *) echo "refuse: OUT=$OUT" >&2; exit 1;; esac`；Makefile 的 clean 用 `rm -rf -- "$(OUT)"` 并同样加前缀校验。

### S8｜中｜`run-qemu.sh` 在 `set -e` 下 `rc=$?` 分支永远不可达
- 事实：`scripts/run-qemu.sh:9` `set -euo pipefail`；`:30-40` 的 `timeout …` 是普通命令，`:41` `rc=$?`。
- 后果：QEMU 一旦非 0 退出（超时 124 是**常态**），脚本在 `timeout` 处直接退出，
  `:42-44` 的 `qemu exited rc=…` 与 `exit $rc` 永不执行——"看起来什么都没发生就返回了"，正是排查时最容易误判的形态。
  （`run-exploit.sh` 因为没有 `-e`，同样的写法反而是对的。）
- 建议修法：`rc=0; timeout … || rc=$?`（或 `if ! timeout …; then rc=$?; fi`）。

### S9｜中｜`status.sh` 的 `tail -2` 把"110/110"吞掉，与它自己的标题矛盾
- 事实：`scripts/status.sh:15-16`
  ```bash
  echo "=== offset regression (must be 110/110) ==="
  python3 scripts/verify-offsets.py 2>&1 | tail -2 | sed 's/^/  /'
  ```
  而 `verify-offsets.py` 成功时的尾部输出是 4 行（`:188-203`）：`110/110 checks passed` / `RESULT: rebuilt-kernel (QEMU)…` / `NOTE: device offsets differ…` / `      See notes/…`。
- 后果：`status.sh` 号称展示 110/110，实际只显示两条 NOTE；失败时也只显示 `RESULT: MISMATCH` 与其后一行，**看不到是第几项 FAIL**。
  同时 `status.sh` 会顺手跑 5 次 `pahole`（`verify-offsets.py:126`，每次 `timeout=900`），"一眼看状态"可能卡几分钟。
- 建议修法：`grep -E "checks passed|FAIL|MISMATCH"`；pahole 结果做 `build/layouts.json` 缓存，或加 `--quick` 跳过 pahole 只查符号。

### S10｜中｜`device-run.sh`：临时文件泄漏、dry-run 也建文件、不区分 QEMU/设备二进制
- 事实：`scripts/device-run.sh:68` `SYMS=$(mktemp)`，全文无 `trap … EXIT` 清理；
  `:83-93` 的 dry-run 分支在 `:62-79` **之后**才判断，所以"什么都不做"的 dry run 也会在 `/tmp` 留下 `syms.txt` 临时文件；
  `:53` 默认 `BIN=exploit/build/ghostlock-dev-unix-nosym`，但 `:38-45` 允许任意可执行文件 —— 传 `exploit/build/ghostlock`（QEMU 构建、
  带 QEMU 偏移与 kallsyms 路径）也能通过全部检查并在两句旗标齐全时直接推到真机执行。
- 后果：① 临时文件在多次调用后堆在 /tmp（小坑，但 `mktemp` 语义就是"用完删"）；
  ② 真正的风险是②：门禁只保证"人说了可以"，不保证"推上去的是设备构建"，`exploit/build/` 里 180+ 个二进制没有 Makefile 规则
  （我数了：`exploit/build/` 下 181 个可执行文件在 Makefile 里找不到规则），误选概率不低。
- 建议修法：`trap 'rm -f "$SYMS"' EXIT`；把 dry-run 判断提到最前面（先算 `RUN_CMD` 再决定要不要建 syms 文件）；
  在设备构建里塞一个可 grep 的构建标签（如 `static const char GL_BUILD_TAG[] = "DEV-hma-al00";`），
  `device-run.sh` 用 `strings | grep -q '^DEV-hma-al00$'` 硬门禁，非设备构建直接 `exit 1`。
- 已确认修好的部分（H12 阳性项）：`:83` 必须 `PUSH==1 && PERM==1` 双条件；`:81` 的 `gl $RANGE_START $RANGE_END` 是**两个独立 argv**（`ghostlock.c:2306-2322` 要求 `argc>=3`）；`:30-32` 未知旗标直接退出；`:102` 打印"user approved"。

### S11｜中｜`detect-ghostlock.py`：一条判据恒不生效 + 文件不可执行
- 事实：`scripts/detect-ghostlock.py:120-125`
  ```python
  for a in r["paging"]:
      if a < 0x10000 or ...:
          why.append(...)
          medium = medium or high      # ← high 此时为 False，medium 保持 False
  ```
- 后果：文档 `:24-36` 承诺"可疑 faulting 地址 → MEDIUM"，实际只有已经 HIGH 时才走到这里，判据形同虚设；
  一个"只有 paging address 可疑、没有 rtmutex 帧"的日志会被判 `None/clean`。
  另外该文件权限 `-rw-------`（`ls -l scripts/detect-ghostlock.py`），没有任何执行位，
  而 docstring 的用法是 `scripts/detect-ghostlock.py LOG`（`:39-41`）→ `Permission denied`。同类：`qemu-init.c` 也是 600（当前由 `mk-initramfs.sh:23` 用编译器读，无所谓）。
- 建议修法：`medium = True`（并把 `break` 保留在第一处命中）；`chmod +x`，或把用法改成 `python3 scripts/detect-ghostlock.py`。

---

## 3. 低危 / 卫生

### S12｜低｜`Makefile` 里两个宏是纯装饰（定义但代码从不引用）
- 事实：我用 AST/正则统计 `exploit/Makefile` 里全部 `-DGL_*` 在 `exploit/**/*.[ch]` 中的出现次数：
  `GL_CAPTURE_MODE` = **0** 次、`GL_HKIP_ONE_WRITE` = **0** 次，其余 45 个宏均 ≥1。
  `GL_HKIP_ONE_WRITE` 只出现在 `exploit/Makefile:223`（`ghostlock-scapq-hkip1`，注释在 :217-221），
  而该目标的注释（`:219-222`）声称"the two hkip_*_root_bits bitmap writes are replaced by one write" ——**这句是假的**，
  代码里没有这个分支，实测 `strings exploit/build/ghostlock-scapq-hkip1 | grep -c HKIP_ONE_WRITE` = 0，
  与 `ghostlock-scapq` 的反汇编文本相比只差 80 条指令（113859 vs 113779），差异来自 `GL_NO_KALLSYMS`/kallsyms 分支，不是"一笔写"。
- 后果：`ghostlock-scapq-hkip1` 是一个**名不符实**的 A/B 目标；任何拿它做的"H5/HKIP 一笔写"结论都不成立。
- 建议修法：删掉 `GL_HKIP_ONE_WRITE` 与 `GL_CAPTURE_MODE`（`REVIEW-FIXES-A.md` 的"部分修了"应改成"未修"），或把注释改成"reserved, no effect"。

### S13｜低｜`GADGET_STORE_OFF` 只在 QEMU 有效，但没有任何标注/门禁；`ghostlock-probe` 有重复 `-D`
- 事实：`exploit/tools/ghostlock.c:31-35`
  ```c
  /* offset of str x1, [x2] ; ret from _text, found by scanning .text of this build. */
  #define GADGET_STORE_OFF 0xdcecu
  ```
  它是"扫本 build 的 .text"得到的常量，**设备内核是 clang9+LTO+CFI**，偏移必然不同，且 CFI 下经 fops 的间接调用会先走 `__cfi_check`，
  裸 `str x1,[x2];ret` gadget 未必可直达。使用点 `:3275-3276`（`gl_ksym("_text") + GADGET_STORE_OFF`）与 `:4908`（唯一 escape 调用）。
  好消息：`:4906` `#if !defined(GL_CHAIN_CRED) && !defined(GL_CHAIN_ORACLE)` 把 escape 路径在设备构建里编译掉了，
  所以四个设备目标（都有 `GL_CHAIN_CRED`）不会用到它；但**没有任何注释或 `#error` 说明"此宏仅 QEMU"**，Makefile 里也查不到。
  另：`exploit/Makefile:239` `ghostlock-probe` 一行里 `-DGL_NO_KALLSYMS=1`、`-DGL_FIXED_GEOM=1`、`-DGL_FIXED_OBJS=36`、`-DGL_FIXED_OBJ_SIZE=896` 各出现两次（无害，但说明这一行是手改堆出来的，容易再拼错）。
- 建议修法：`#if defined(GL_DEVICE) → #error "GADGET_STORE_OFF is QEMU-only"`；注释加 `[QEMU-scan]` 标记；顺手去重。

### S14｜低｜`KS_THREADS/KS_SCAN` 这两个"调参旋钮"对绝大多数目标无效
- 事实：`exploit/Makefile:24-31` 用一整段注释解释 `KS_THREADS ?= 1024 / KS_SCAN ?= 32768` 的来历（"线程数是成功率的主导变量"），
  但只有 `$(OUT)/ksnitch`（`:80-81`）真正用 `-DKS_THREADS=$(KS_THREADS) -DKS_SCAN=$(KS_SCAN)`；
  其余 20 多个 ghostlock 目标在 recipe 里**硬编码** `-DKS_THREADS=1024 -DKS_SCAN=32768`。
- 后果：`make KS_SCAN=4096 ghostlock-scapq` 会静默无视，得出"改小没用"的错误结论（而注释正文恰好讲的就是"4096 太小"）。
- 建议修法：把 `$(KS_THREADS)/$(KS_SCAN)` 抽成 `KS_DEFS` 变量，全目标引用。

### S15｜低｜`run-exploit.sh` 注释与代码不一致（gdbstub 端口）
- 事实：`scripts/run-exploit.sh:34` 注释写 "gdbstub on :1236"，`:37` 实际 `-gdb tcp::1247`；README §三 也写 1247。
- 后果：照注释连 1236 会一直连不上。另 `:36-39` 的 `GDB_ARGS=()` 空数组在 `bash < 4.4` + `set -u` 下 `"${GDB_ARGS[@]}"` 会报 unbound variable（本机 bash 版本较新，暂未触发，属可移植性隐患）。

### S16｜低｜`qemu-serial.sh` 的"二次自保"是 TOCTOU；`boot-offline.sh` 有未引用变量；`device-sweep.sh` 会截掉结束标记
- `scripts/qemu-serial.sh:13-23`：拿到 flock 后用 `pgrep` 等 20 分钟，但两个并发调用者在锁交接瞬间可能都通过 `pgrep`（另一个还没起 QEMU）。
  另外它把 range 作为 `"$RANGE"`（逗号串）交给 `run-exploit.sh` 当 `glargs=`，再由 `qemu-init.c:126-162` 按逗号切开——这条链路是通的 ✓。
- `scripts/boot-offline.sh:25`：`fakeroot -- bash "$ROOT/scripts/mk-initramfs.sh" $EXPLOIT` —— `$EXPLOIT` **未加引号**，路径含空格即裂开（`:18` 已 `${1:-}` 有默认，`set -u` 下安全）。
- `scripts/device-sweep.sh:38`：`… | tail -40`，命中较多时会把 `SWEEP-DONE`（`:37`）截掉，脚本"看起来没跑完"。

### S17｜低｜`verify-offsets.py` 的 110 项覆盖不全（数量对，覆盖面不足）
- 事实：实际统计 `EXPECT` 58 + `SIZES` 5 + `SYMBOLS` 45 + `SYMBOL_PREFIXES` 2 = **110**（`:183`），
  与 README:67 / `notes/CURRENT-STATE.md:31` 的 "110/110" **数量一致 ✓**（这条是旧审查最容易被误报的点，已独立核对）。
  但下列头文件里存在、脚本却不检查的常量：`TASK_STATIC_PRIO_OFF/TASK_NORMAL_PRIO_OFF`（`:84-85`）、
  `CRED_SUID_OFF/CRED_SGID_OFF`（`:61-62`）、`WAITER_SIZE`（`:36`）、以及**整个 `mm_struct`（脚本 `STRUCTS` 里根本没有 mm_struct，`mm->owner` 0x318/0x328 无从校验）**。
- 后果：S3 那类"mm 偏移混用 QEMU 值"的问题，脚本永远发现不了。
- 建议修法：`SIZES` 里加 `mm_struct`；`EXPECT` 补上上述 5 个字段；最好再加一项"`target_hma_al00.h` 里每个 `TASK_*` 宏与 `build/layouts.json` 一致"的宏-表对账。

---

## 4. 与文档/CURRENT-STATE 的矛盾（一并列出，供 lead 改口径）

1. `README.md:21` 写 "文档 `notes/`（共 10 份）"，`check-docs.sh` 实跑 `INFO notes/ 文档数: 13`（`notes/INDEX.md` 已在 ffecc8d 改为"以 ls 为准"，README 这行漏改）。
2. `scripts/measure-carriers.py:4` docstring 说 "Every number in **notes/CARRIER-GEOMETRY.md** comes from here"，该文件**不存在**（`ls notes/CARRIER-GEOMETRY.md` → No such file），现役文档是 `notes/REFERENCE-TABLE.md §4.3`。
3. `exploit/Makefile:1-5` 注释 "make -> build/geomtest；make all -> build/geomtest build/gl"，实际第一个目标是 `all`（`:32`），且 `TOOLS` 里**没有 `gl`**、`$(OUT)/gl` 也没有规则 → `make all` 不会产出 `build/gl`，而 README:74 让你跑 `exploit/build/ghostlock`。
4. `notes/CURRENT-STATE.md:31` 把 "110 项结构体偏移回归 ✅ / scripts/verify-offsets.py" 当成设备事实的证据，但脚本自己在 `:199-203` 声明这是 **QEMU 重建布局**（H7 的实质）。
5. `scripts/status.sh:47-49` 的 "QEMU: zero-symbol uid 0 DONE … verified: scapq-nosym-r2.log, scap-drain-r3.log" —— 两个日志都在（`work/logs/`，88128/103753 字节 ✓），这条**属实**。
6. `scripts/check-docs.sh` 实跑 exit 0，但打印 `WARN 文档又变多了`（13 > 12 阈值，`:30-34`）——阈值与"13 份是当前基线"冲突，建议阈值提到 14 或按 INDEX 清单核对。

---

## 5. 我**没能**验证的（需要 lead 补一手，别当成"已排除"）

1. `verify-offsets.py` 的 110 项是否**真的 pass**：需要 `pahole build/kout-arm64/vmlinux`（本会话按规矩没跑构建/重命令，`vmlinux` 存在但我没跑 pahole）。
   我只验证了"检查项数 = 110"和"符号表交叉比对逻辑正确"。
2. `measure-carriers.py` 的 `waiter_in_frame` 是否真是 fwrp 帧内偏移：我是从代码语义 + 与 `REFERENCE-TABLE.md:575-583` 的数值吻合（0x110+0x1c0=0x2d0）反推的，没用 objdump 复核 fwrp 的 `add x0, sp, #0x90` 与 `rt_mutex_init_waiter` 调用点。
3. `--write` 的实际覆盖行为：我**故意没跑** `--write`（会改写 `exploit/include/carriers.h`，属写操作），S5 的结论来自读 `:195-205` 的 f-string 与实跑 print 的数值比对。
4. `device-run.sh` 的 `adb` 分支（H12 阳性部分）只做了静态阅读，没连设备。
