#!/bin/bash
# 真机运行封装。
#
# 两条用法（都不做任何未获批准的动作）：
#
#   # 1) 默认设备路径（零符号构建，不需要 /syms.txt）
#   bash scripts/device-run.sh exploit/build/ghostlock-dev-unix-nosym --push --i-have-permission
#
#   # 2) 旧路径（符号表构建，需要 slide）：用 <name>=<runtime_addr> 反算 slide
#   bash scripts/device-run.sh <System.map> do_exit=0xffffff9876543210 [--push --i-have-permission]
#
# 安全规则：
#   * 只有显式给出 --i-have-permission 才会 push/执行；否则只打印将要执行的命令。
#   * 参数必须作为**两个独立 argv** 传（exploit 的 main 要求 argc>=3）；
#     以前这里传的是 "0x...,0x..." 一个参数，`ghostlock` 会因 argc<3 直接 usage 退出。
#   * 真机执行内核写操作必须逐次获得用户批准；本脚本不会绕过这条。
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RANGE_START=${GL_RANGE_START:-0xffffffc000000000}
RANGE_END=${GL_RANGE_END:-0xffffffc080000000}

PERM=0
PUSH=0
BIN=""
LEGACY_MAP=""
LEGACY_PAIR=""
for a in "$@"; do
  case "$a" in
    --i-have-permission) PERM=1 ;;
    --push)              PUSH=1 ;;
    --*)                 echo "unknown flag: $a" >&2; exit 1 ;;
    *)
      if [ "${a#*=0x}" != "$a" ]; then
        # name=0xADDR  -> legacy slide source
        [ -n "$LEGACY_PAIR" ] && { echo "duplicate name=addr argument" >&2; exit 1; }
        LEGACY_PAIR="$a"
      elif [ -f "$ROOT/$a" ] || [ -f "$a" ]; then
        if [ -z "$BIN" ] && { [ -x "$ROOT/$a" ] || [ -x "$a" ]; }; then
          BIN="$a"
        elif [ -z "$LEGACY_MAP" ]; then
          LEGACY_MAP="$a"
        else
          echo "unrecognised argument: $a" >&2; exit 1
        fi
      else
        echo "unrecognised argument: $a" >&2; exit 1
      fi
      ;;
  esac
done

[ -n "$BIN" ] || BIN="exploit/build/ghostlock-dev-unix-nosym"
case "$BIN" in /*) BINPATH="$BIN" ;; *) BINPATH="$ROOT/$BIN" ;; esac
[ -f "$BINPATH" ] || { echo "binary not found: $BINPATH" >&2; exit 1; }
echo "[*] binary : $BINPATH"
sha256sum "$BINPATH" | awk '{print "[*] sha256 : "$1}'
echo -n "[*] syms   : "
if strings -a "$BINPATH" | grep -qE '^/syms\.txt$'; then echo "build reads /syms.txt"; else echo "none (zero-symbol build)"; fi

PUSH_FILES=("$BINPATH:/data/local/tmp/gl")
if [ -n "$LEGACY_MAP" ] && [ -n "$LEGACY_PAIR" ]; then
  NAME=${LEGACY_PAIR%%=*}; RT=${LEGACY_PAIR#*=}
  LT=$(awk -v n="$NAME" '$3==n {print $1; exit}' "$LEGACY_MAP")
  [ -n "$LT" ] || { echo "symbol $NAME not found in $LEGACY_MAP" >&2; exit 1; }
  SLIDE=$(python3 -c "import sys;print(hex(int(sys.argv[2],16)-int(sys.argv[1],16)))" "$LT" "$RT")
  echo "[*] $NAME link=$LT runtime=$RT slide=$SLIDE"
  SYMS=$(mktemp)
  : > "$SYMS"
  for s in random_table empty_zero_page init_cred hkip_uid_root_bits hkip_gid_root_bits; do
    a=$(awk -v n="$s" '$3==n {print $1; exit}' "$LEGACY_MAP")
    [ -n "$a" ] || { echo "[!] $s missing from $LEGACY_MAP" >&2; exit 1; }
    python3 -c 'import sys;print("%016x T %s" % ((int(sys.argv[1],16)+int(sys.argv[2],16)) & 0xffffffffffffffff, sys.argv[3]))' "$a" "$SLIDE" "$s" >> "$SYMS"
  done
  PUSH_FILES+=("$SYMS:/data/local/tmp/syms.txt")
  GL_RUN_ENV="GL_SYMS_FILE=/data/local/tmp/syms.txt"
else
  GL_RUN_ENV=""
fi

RUN_CMD="cd /data/local/tmp && ${GL_RUN_ENV:+$GL_RUN_ENV }./gl $RANGE_START $RANGE_END"

if [ "$PUSH" != 1 ] || [ "$PERM" != 1 ]; then
  echo
  echo "[*] dry run (nothing pushed, nothing executed)."
  echo "    To execute on the phone you must pass BOTH --push and --i-have-permission."
  echo "    The command that would run:"
  echo "        adb push $(printf '%s ' "${PUSH_FILES[@]%%:*}")/data/local/tmp/"
  echo "        adb shell '$RUN_CMD'"
  [ "$PUSH" = 1 ] && echo
  [ "$PUSH" = 1 ] && echo "[!] --push was given but --i-have-permission was not: refusing to execute." >&2
  exit 0
fi

command -v adb >/dev/null || { echo "adb not found" >&2; exit 1; }
[ -n "$(adb devices | sed -n 2p)" ] || { echo "no device" >&2; exit 1; }
for pair in "${PUSH_FILES[@]}"; do
  src=${pair%%:*}; dst=${pair#*:}
  adb push "$src" "$dst" >/dev/null || exit 1
done
adb shell 'chmod 755 /data/local/tmp/gl'
echo "[*] executing on device — kernel writes will follow (user approved this run)"
adb shell "$RUN_CMD"
