#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Fallback kernel for the boot smoke test: extract Debian's prebuilt
# linux-image-amd64 (no build needed). Output: kernel/boot/work/vmlinuz-distro
# plus binfmt_misc.ko (it is a module in Debian's config, built-in in ours).
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $p" >&2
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
          echo "error: refusing '..' traversal in ${label}: $p" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $p" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $parent" >&2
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
        echo "error: refusing resolved virtual system path in ${label}: $rp" >&2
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
WORK="$HERE/work/distro"
_reject_unsafe_path "WORK" "$WORK"
_reject_unsafe_path "vmlinuz-distro" "$HERE/work/vmlinuz-distro"
_reject_unsafe_path "binfmt_misc.ko" "$HERE/work/binfmt_misc.ko"
for out_target in "$HERE/work/vmlinuz-distro" "$HERE/work/binfmt_misc.ko"; do
  if [ -L "$out_target" ] || [ -p "$out_target" ] || [ -d "$out_target" ]; then
    echo "error: refusing non-regular output target: $out_target" >&2
    exit 2
  fi
done
mkdir -p "$WORK"; cd "$WORK"
ROOT_TMP="$(mktemp -d "$WORK/root.XXXXXX")"
chmod 700 "$ROOT_TMP"
trap 'rm -rf "$ROOT_TMP"' EXIT INT TERM
PKG="$(apt-cache depends linux-image-amd64 | awk '/Depends: linux-image-[0-9]/{print $2; exit}')"
[ -n "$PKG" ] || { echo "cannot resolve linux-image-amd64"; exit 1; }
ls "$PKG"_*.deb >/dev/null 2>&1 || apt-get download "$PKG"
dpkg-deb -x "$PKG"_*.deb "$ROOT_TMP"
cp "$ROOT_TMP"/boot/vmlinuz-* "$HERE/work/vmlinuz-distro"
KO="$(find "$ROOT_TMP/lib/modules" "$ROOT_TMP/usr/lib/modules" -name 'binfmt_misc.ko*' 2>/dev/null | head -1 || true)"
case "$KO" in
  *.xz) xz -dc "$KO" > "$HERE/work/binfmt_misc.ko" ;;
  *.zst) zstd -dc "$KO" > "$HERE/work/binfmt_misc.ko" ;;
  *.ko) cp "$KO" "$HERE/work/binfmt_misc.ko" ;;
  *) echo "binfmt_misc module not found (may be built-in)";;
esac
echo "distro kernel: $PKG -> $HERE/work/vmlinuz-distro"
