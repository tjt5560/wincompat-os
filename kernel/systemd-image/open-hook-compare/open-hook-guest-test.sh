#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Boots the Wine image and compares app start times with no check, FAN_OPEN_EXEC_PERM and FAN_OPEN_PERM.
# Needs a QEMU slot; not part of smoke. Usage: open-hook-guest-test.sh IMAGE OUTDIR   (never writes to IMAGE)
# Set CHILD_START_ROOT to a prepared child-start stage to run that check in the same boot.
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  local sed_bin="" tr_bin=""
  local dec="" dec_out="" pct_matched=0
  sed_bin="$(command -v sed 2>/dev/null || true)"
  if [ -z "$sed_bin" ] && [ -x /usr/bin/sed ]; then sed_bin=/usr/bin/sed; fi
  if [ -z "$sed_bin" ] && [ -x /bin/sed ]; then sed_bin=/bin/sed; fi
  tr_bin="$(command -v tr 2>/dev/null || true)"
  if [ -z "$tr_bin" ] && [ -x /usr/bin/tr ]; then tr_bin=/usr/bin/tr; fi
  if [ -z "$tr_bin" ] && [ -x /bin/tr ]; then tr_bin=/bin/tr; fi
  if [ -n "$sed_bin" ]; then
    pct_matched=0
    case "$s" in
      *%*|*\&*)
        dec="$(printf '%s' "$s" | "$sed_bin" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$dec" != "$s" ]; then
          dec_out="$(printf '%s' "$dec" | "$sed_bin" -E \
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local probe="$p"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    local next_p
    next_p="$(dirname -- "$probe")"
    if [ "$next_p" = "$probe" ]; then
      break
    fi
    probe="$next_p"
  done
  if [ -L "$probe" ] || [ ! -d "$probe" ]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$probe" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode):
    sys.exit(0)
if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
    sys.exit(1)
try:
    stv = os.statvfs(p)
    fl = getattr(stv, "f_flag", None)
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    if isinstance(fl, int) and (fl & st_rdonly) != 0:
        sys.exit(1)
except OSError:
    pass
sys.exit(0)
PY
    then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  else
    local mode
    mode="$(stat -c '%a' "$probe" 2>/dev/null || true)"
    if [ -n "$mode" ] && (( (8#$mode & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -w "$probe" ]; then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  [ -e "$p" ] || return 0
  if [ ! -r "$p" ]; then
    echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$p" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISREG(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o444) == 0:
    sys.exit(1)
sys.exit(0)
PY
    then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  local sp
  sp="$(_scrub_path "$p")"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  local norm_p="${p//\\/\/}"
  case "$norm_p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$norm_p"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $sp" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
    echo "error: refusing special file in ${label}: $sp" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "error: refusing non-directory ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $(_scrub_path "$rp")" >&2
        exit 2
        ;;
    esac
  fi
}
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: $0 IMAGE OUTDIR"
  exit 0
fi
[ $# -eq 2 ] || { echo "usage: $0 IMAGE OUTDIR" >&2; exit 2; }
if [[ "$1" == -* ]]; then
  echo "error: unknown option: $(_scrub_path "$1")" >&2
  exit 2
fi
_reject_unsafe_path "IMAGE" "$1"
if [ -L "$1" ] || [ -p "$1" ] || [ -d "$1" ] || [ ! -f "$1" ]; then
  echo "error: IMAGE must be an existing regular file: $(_scrub_path "$1")" >&2; exit 2
fi
_reject_unreadable_file "IMAGE" "$1"
_reject_unsafe_path "OUTDIR" "$2"
if [ -L "$2" ] || [ -p "$2" ] || { [ -e "$2" ] && [ ! -d "$2" ]; }; then
  echo "error: OUTDIR must be a regular directory path: $(_scrub_path "$2")" >&2; exit 2
fi
_reject_readonly_dir "OUTDIR" "$2"
if [ -n "${CHILD_START_ROOT+x}" ]; then
  _reject_unsafe_path "CHILD_START_ROOT" "$CHILD_START_ROOT"
  if [ -L "$CHILD_START_ROOT" ] || [ ! -d "$CHILD_START_ROOT" ]; then
    echo "error: CHILD_START_ROOT must be an existing regular directory: $(_scrub_path "$CHILD_START_ROOT")" >&2; exit 2
  fi
fi
if [ -n "${QEMU_TIMEOUT+x}" ] && [ -z "$QEMU_TIMEOUT" ]; then
  echo "error: QEMU_TIMEOUT must not be empty" >&2; exit 2
fi
if ! [[ "${QEMU_TIMEOUT:-5400}" =~ ^[1-9][0-9]*$ ]] || [ "${QEMU_TIMEOUT:-5400}" -gt 86400 ]; then
  echo "error: QEMU_TIMEOUT must be an integer 1..86400 (got '$(_scrub_path "${QEMU_TIMEOUT:-}")')" >&2; exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
IMG="$(realpath "$1")"; mkdir -p "$2"; OUT="$(realpath "$2")"; _reject_unsafe_path "serial.log" "$OUT/serial.log"; _reject_unsafe_path "guest.log" "$OUT/guest.log"
STAGE="$(mktemp -d "$OUT/stage.XXXXXX")"
chmod 700 "$STAGE" 2>/dev/null || true
trap 'rm -rf "$STAGE"' EXIT INT TERM
B="$STAGE/opt/wcos-open-hook"
cp -r "$HERE/guest-root/." "$STAGE/"
[ -z "${CHILD_START_ROOT:-}" ] || cp -r "$CHILD_START_ROOT/." "$STAGE/"
mkdir -p "$B"
gcc -static -O2 -Wall -Wextra -Werror -o "$B/open_hook" "$HERE/open_hook.c"
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp -o "$B/ticker.exe" "$HERE/ticker.c"
make -s -C "$ROOT/compat/launcher/guest/child-start" OUT="$B"
chmod -R u=rwX,go=rX "$STAGE" 2>/dev/null || true; chmod 0755 "$B"/*.exe 2>/dev/null || true
rc=0; QEMU_LOG="$OUT/serial.log" QEMU_TIMEOUT="${QEMU_TIMEOUT:-5400}" "$HERE/../run-uefi-qemu.sh" --extra-units "$STAGE" "$IMG" || rc=$?
head -c 16777216 "$OUT/serial.log" | tr -d '\r' | grep -a -o "OPENHOOK: .*\|CHILDSTART-GUEST: .*" | tee "$OUT/guest.log" || true
[ "$rc" = 0 ] && grep -qx "OPENHOOK: RESULT DONE" "$OUT/guest.log" || { echo "open-hook: FAIL (boot exit $rc)"; exit 1; }
echo "open-hook: measured"
