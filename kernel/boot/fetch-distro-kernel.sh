#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Fallback kernel for the boot smoke test: extract Debian's prebuilt
# linux-image-amd64 (no build needed). Output: kernel/boot/work/vmlinuz-distro
# plus binfmt_misc.ko (it is a module in Debian's config, built-in in ours).
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  if command -v sed >/dev/null 2>&1; then
    s="$(printf '%s' "$s" | sed -E 's#/home/[^/[:space:]:'\''"]+#/<user-dir>#g; s#/Users/[^/[:space:]:'\''"]+#/<user-dir>#g; s#/root(/[^[:space:]:'\''"]*)?#/<user-dir>\1#g')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local probe="$p"
  while [ ! -e "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname -- "$probe")"
  done
  [ -d "$probe" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$probe" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.stat(p)
except OSError:
    sys.exit(1)
if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
    sys.exit(1)
try:
    stv = os.statvfs(p)
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    if (stv.f_flag & st_rdonly) != 0:
        sys.exit(1)
except OSError:
    pass
sys.exit(0)
PY
    then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  elif [ ! -w "$probe" ]; then
    echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
    exit 2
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
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  case "$p" in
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
if [ "$#" -gt 0 ]; then
  echo "usage: fetch-distro-kernel.sh" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${OUT_DIR:-$HERE/work}"
WORK="${WORK:-$OUT_DIR/distro}"
_reject_unsafe_path "OUT_DIR" "$OUT_DIR"
_reject_unsafe_path "WORK" "$WORK"
_reject_unsafe_path "vmlinuz-distro" "$OUT_DIR/vmlinuz-distro"
_reject_unsafe_path "binfmt_misc.ko" "$OUT_DIR/binfmt_misc.ko"
for out_target in "$OUT_DIR/vmlinuz-distro" "$OUT_DIR/binfmt_misc.ko"; do
  if [ -L "$out_target" ] || [ -p "$out_target" ] || [ -d "$out_target" ]; then
    echo "error: refusing non-regular output target: $(_scrub_path "$out_target")" >&2
    exit 2
  fi
done
_reject_readonly_dir "OUT_DIR" "$OUT_DIR"
_reject_readonly_dir "WORK" "$WORK"
mkdir -p "$WORK"; cd "$WORK"
ROOT_TMP="$(mktemp -d "$WORK/root.XXXXXX")"
chmod 700 "$ROOT_TMP"
trap 'rm -rf "$ROOT_TMP"' EXIT INT TERM
PKG="$(apt-cache depends linux-image-amd64 | awk '/Depends: linux-image-[0-9]/{print $2; exit}')"
[ -n "$PKG" ] || { echo "cannot resolve linux-image-amd64"; exit 1; }
ls "$PKG"_*.deb >/dev/null 2>&1 || apt-get download "$PKG"
dpkg-deb -x "$PKG"_*.deb "$ROOT_TMP"
cp "$ROOT_TMP"/boot/vmlinuz-* "$OUT_DIR/vmlinuz-distro"
KO="$(find "$ROOT_TMP/lib/modules" "$ROOT_TMP/usr/lib/modules" -name 'binfmt_misc.ko*' 2>/dev/null | head -1 || true)"
case "$KO" in
  *.xz) xz -dc "$KO" > "$OUT_DIR/binfmt_misc.ko" ;;
  *.zst) zstd -dc "$KO" > "$OUT_DIR/binfmt_misc.ko" ;;
  *.ko) cp "$KO" "$OUT_DIR/binfmt_misc.ko" ;;
  *) echo "binfmt_misc module not found (may be built-in)";;
esac
echo "distro kernel: $PKG -> $OUT_DIR/vmlinuz-distro"
