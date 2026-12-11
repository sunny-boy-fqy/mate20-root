#!/usr/bin/env bash
# 文档自检：确保"本地源码树在哪"这件事不会再被搞错，且文档链接不断。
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

# 2. 文档规模（超过 12 份就该重新收敛）
n=$(ls "$root"/notes/*.md 2>/dev/null | wc -l)
echo "INFO notes/ 文档数: $n"
if [ "$n" -gt 12 ]; then
	echo "WARN 文档又变多了，见 notes/INDEX.md 的收敛原则"
fi

# 3. 断链
python3 - "$root" <<'PY' || fail=1
import os, re, sys, glob
root = sys.argv[1]
files = glob.glob(os.path.join(root, 'notes', '*.md')) + \
        [os.path.join(root, 'README.md'), os.path.join(root, 'REFS.md')]
bad = []
for f in files:
    s = open(f, encoding='utf-8').read()
    for m in re.finditer(r'\[([^\]]*)\]\(([^)]+)\)', s):
        t = m.group(2).split('#')[0]
        if not t or t.startswith('http'):
            continue
        p = os.path.normpath(os.path.join(os.path.dirname(f), t))
        if not os.path.exists(p):
            bad.append((os.path.relpath(f, root), t))
if bad:
    print('FAIL 断链:')
    for f, t in bad:
        print(f'      {f} -> {t}')
    sys.exit(1)
print(f'OK   文档链接全部可解析（{len(files)} 份）')
PY

# 4. 不许再出现"在子集里找源码"的痕迹
hits=$(grep -rn --include=*.md -e 'huawei-src/Code_Opensource' -e 'maxdepth [0-9] .*-name' \
       "$root/README.md" "$root/notes" 2>/dev/null \
       | grep -v '已删除' | grep -v '之前仓库里' | grep -v '不许用')
if [ -n "$hits" ]; then
	echo "FAIL 文档里仍在用子集路径/浅层搜索（见下），改成 build/Code_Opensource/kernel/:"
	echo "$hits"
	fail=1
else
	echo "OK   没有子集路径、没有浅层 find 的残留用法"
fi

exit "$fail"
