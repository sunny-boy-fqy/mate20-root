#!/usr/bin/env bash
# 文档/仓库自检：源码树在位、INDEX 与 notes 一致、链接与路径可解析、
# 没有浅层搜索残留、git 内没有白名单外的大文件/ELF。
#
#   bash scripts/check-docs.sh
#
# 退出码 0 = 全部通过。
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
fail=0

# 1. 完整源码树必须在位（它被 .gitignore 排除，只在磁盘上）
src="$root/build/Code_Opensource/kernel"
for f in kernel/locking/rtmutex.c lib/rbtree.c mm/slub.c \
         include/linux/slub_def.h include/linux/rbtree_augmented.h \
         kernel/printk/printk.c kernel/fork.c; do
	if [ ! -f "$src/$f" ]; then
		echo "FAIL 源码树缺文件: build/Code_Opensource/kernel/$f"
		fail=1
	fi
done
if [ -d "$src" ]; then
	echo "OK   源码树在位: build/Code_Opensource/kernel ($(find "$src" -type f 2>/dev/null | wc -l) 个文件)"
else
	echo "FAIL 源码树不在: build/Code_Opensource/kernel"
	echo "     从 HMA-AL00-TL00_HormonyOS4.0.0_opensource.tar.gz 解出 Code_Opensource/kernel/"
	fail=1
fi

# 2-6. 文档/路径/仓库卫生（Python 实现，动态校验，不写死文档数量）
python3 - "$root" <<'PY' || fail=1
import glob
import os
import re
import subprocess
import sys

root = sys.argv[1]
bad = []

# ---- 2. INDEX.md 与 notes/*.md 动态一致 ----
notes_dir = os.path.join(root, 'notes')
actual = sorted(os.path.basename(p) for p in glob.glob(os.path.join(notes_dir, '*.md')))
index_path = os.path.join(notes_dir, 'INDEX.md')
index_text = open(index_path, encoding='utf-8').read()
linked = set()
for m in re.finditer(r'\[[^\]]*\]\(([^)]+)\)', index_text):
    t = m.group(1).split('#')[0]
    p = os.path.normpath(os.path.join(notes_dir, t))
    if os.path.dirname(p) == notes_dir and p.endswith('.md'):
        linked.add(os.path.basename(p))
expected = set(actual) - {'INDEX.md'}
missing = sorted(expected - linked)
if missing:
    bad.append('notes/ 有文档未登记到 INDEX.md: ' + ', '.join(missing))
print(f'OK   notes/ 文档数: {len(actual)}（INDEX 登记 {len(linked)} 份）')

# ---- 3. EVIDENCE 末节号自动解析，CURRENT-STATE/INDEX 必须引用 ----
ev = open(os.path.join(notes_dir, 'EVIDENCE.md'), encoding='utf-8').read()
secs = re.findall(r'^## (九·[0-9一二三四五六七八九十百零〇]+)、', ev, re.M)
if not secs:
    bad.append('EVIDENCE.md 未找到“## 九·N、”格式的章节标题')
else:
    last = secs[-1]
    for name in ('CURRENT-STATE.md', 'INDEX.md'):
        txt = open(os.path.join(notes_dir, name), encoding='utf-8').read()
        if f'§{last}' not in txt:
            bad.append(f'{name} 未引用 EVIDENCE 最新节 §{last}')
    print(f'OK   EVIDENCE 最新节: §{last}')

# ---- 4. 文档链接 ----
files = glob.glob(os.path.join(notes_dir, '*.md')) + [
    os.path.join(root, 'README.md'), os.path.join(root, 'REFS.md'),
]
bad_links = []
for f in files:
    s = open(f, encoding='utf-8').read()
    for m in re.finditer(r'\[([^\]]*)\]\(([^)]+)\)', s):
        t = m.group(2).split('#')[0]
        if not t or t.startswith('http'):
            continue
        p = os.path.normpath(os.path.join(os.path.dirname(f), t))
        if not os.path.exists(p):
            bad_links.append((os.path.relpath(f, root), t))
if bad_links:
    bad.append('断链: ' + '; '.join(f'{f} -> {t}' for f, t in bad_links))
else:
    print(f'OK   文档链接全部可解析（{len(files)} 份）')

# ---- 5. 不许再出现“在子集里找源码”的痕迹 ----
hits = []
for pat in ('huawei-src/Code_Opensource',):
    for f in [os.path.join(root, 'README.md')] + glob.glob(os.path.join(notes_dir, '*.md')):
        for i, line in enumerate(open(f, encoding='utf-8'), 1):
            if pat in line and not any(k in line for k in ('已删除', '之前仓库里', '不许用')):
                hits.append(f'{os.path.relpath(f, root)}:{i}')
if hits:
    bad.append('文档里仍有子集路径残留: ' + ', '.join(hits))
else:
    print('OK   没有子集路径残留')

# ---- 6. 路径完整性：README/RUNBOOK-R9/REFS 提到的路径要么存在，要么显式标注 ----
path_re = re.compile(r'`((?:build|work|exploit|scripts|notes|handoff|refs|toolchain|recon|外援|LIO-AL00-Proot)/[^`\s]+|HMA-AL00-TL00_HormonyOS4\.0\.0_opensource\.tar\.gz|update_full_base\.zip)`')
markers = ('外置', '待重建', '可重建', '重建', '不入库', '已删除', '历史', '忽略',
           '隔离', 'quarantine', '重新下载', '示例', '例如', '由 ', '→', '不在',
           '移出', '归档', '生成', '输出', '覆盖', 'git 历史', '如 ', '模板', '命名')
missing_paths = []
for rel in ('README.md', 'handoff/RUNBOOK-R9.md', 'REFS.md'):
    f = os.path.join(root, rel)
    section_has_marker = False
    for i, line in enumerate(open(f, encoding='utf-8'), 1):
        if line.startswith('## '):
            section_has_marker = False
        if any(k in line for k in markers):
            section_has_marker = True
        for m in path_re.finditer(line):
            p = m.group(1).rstrip('.,;:）)')
            if any(ch in p for ch in '*?<>{}…') or re.search(r'rN\b|N\.', p):
                continue
            if os.path.exists(os.path.join(root, p)):
                continue
            if any(k in line for k in markers) or section_has_marker:
                continue
            missing_paths.append(f'{rel}:{i} -> {p}')
if missing_paths:
    bad.append('文档提到的路径不存在且未标注外置/待重建: ' + '; '.join(missing_paths))
else:
    print('OK   路径完整性（README / RUNBOOK-R9 / REFS）')

# ---- 7. git 内 ELF / 大文件审计（白名单外不得入库）----
large_ok = {
    'work/diag/review/gl-dev-unix-nosym.dis':
        '3.8MB 文本反汇编审查证据（输入二进制可由 exploit/Makefile 重建）',
}
elf_ok = {
    'work/tmp/memhold': 'RUNBOOK-R9 固定 sha 的设备端 helper（<1MB）',
    'work/tmp/r6fill': 'RUNBOOK-R9 固定 sha 的设备端 helper（<1MB）',
    'work/tmp/streamtest': 'RUNBOOK-R9 固定 sha 的设备端 helper（<1MB）',
    'work/tmp/waiterprecheck': 'RUNBOOK-R9 固定 sha 的设备端 helper（<1MB）',
}
tracked = subprocess.run(['git', '-C', root, 'ls-files', '-z'],
                         capture_output=True, check=True).stdout.split(b'\0')
tracked = [x.decode('utf-8', 'replace') for x in tracked if x]
elf_bad, large_bad = [], []
for p in tracked:
    fp = os.path.join(root, p)
    if not os.path.isfile(fp):
        continue
    size = os.path.getsize(fp)
    with open(fp, 'rb') as fh:
        magic = fh.read(4)
    if magic == b'\x7fELF' and p not in elf_ok:
        elf_bad.append(p)
    if size > 1024 * 1024 and p not in large_ok:
        large_bad.append(f'{p} ({size // 1024}KB)')
if elf_bad:
    bad.append('git 跟踪了白名单外的 ELF: ' + ', '.join(elf_bad[:20]) +
               (f' 等 {len(elf_bad)} 个' if len(elf_bad) > 20 else ''))
if large_bad:
    bad.append('git 跟踪了白名单外的 >1MB 文件: ' + ', '.join(large_bad[:20]))
if not elf_bad and not large_bad:
    print(f'OK   git 内无白名单外 ELF / >1MB 文件（跟踪 {len(tracked)} 个文件）')

if bad:
    for b in bad:
        print('FAIL ' + b)
    sys.exit(1)
PY

exit "$fail"
