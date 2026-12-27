#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS M0 initramfs: static busybox + static wcos-peload + PE fixtures.
# /init registers a binfmt_misc handler for MZ files so Windows .exe files can
# be executed directly, runs them, prints markers, and powers off.
# Output: kernel/boot/work/initramfs.cpio.gz (no modules) and, when the Debian test kernel and its
# matching binfmt_misc.ko are present, kernel/boot/work/initramfs-distro.cpio.gz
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
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local cur="$p"
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    cur="$parent"
  done
  if [ ! -L "$cur" ] && [ -e "$cur" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$cur" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -r "$p" ]; then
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
  local p_norm="${p//\\//}"
  case "$p_norm" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p_norm; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$p_norm"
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
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; }; then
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
  echo "usage: build-initramfs.sh" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then
  echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2
  exit 2
fi
_reject_readonly_dir "WORK" "$WORK"
_reject_unsafe_path "initramfs" "$WORK/initramfs.cpio.gz"
_reject_unsafe_path "initramfs-distro" "$WORK/initramfs-distro.cpio.gz"
if [ -d "$WORK/initramfs.cpio.gz" ] || [ -d "$WORK/initramfs-distro.cpio.gz" ]; then
  echo "error: refusing directory at initramfs output path" >&2
  exit 2
fi
_reject_unsafe_path "init" "$HERE/init"
[ -f "$HERE/init" ] || { echo "error: missing init script: $(_scrub_path "$HERE/init")" >&2; exit 2; }
_reject_unreadable_file "init" "$HERE/init"

mkdir -p "$WORK"
STAGE="$(mktemp -d "$WORK/initramfs-root.XXXXXX")"
TMP_OUT=""
chmod 700 "$STAGE" 2>/dev/null || true
_cleanup() {
  [ -z "${TMP_OUT:-}" ] || rm -f -- "$TMP_OUT"
  [ -z "${STAGE:-}" ] || rm -rf -- "$STAGE"
}
trap _cleanup EXIT INT TERM
mkdir -p "$STAGE"/{bin,sbin,proc,sys,dev,tmp,opt/wcos}
BB="$(command -v busybox)"; file -L "$BB" | grep -q "statically linked" || { echo "need static busybox (apt install busybox-static)" >&2; exit 1; }
cp -- "$BB" "$STAGE/bin/busybox"
make -s -C "$ROOT/compat/peloader" static
cp -- "$ROOT/compat/peloader/build/wcos-peload.static" "$STAGE/bin/wcos-peload"
ln -s wcos-peload "$STAGE/bin/wcos-binfmt"
for _pe in "$ROOT/compat/peloader/fixtures/bin/hello_min.exe" "$ROOT/compat/peloader/fixtures/bin/msgbox.exe"; do
  _reject_unsafe_path "pe-fixture" "$_pe"
  [ -f "$_pe" ] || { echo "error: missing PE fixture: $(_scrub_path "$_pe")" >&2; exit 2; }
  _reject_unreadable_file "pe-fixture" "$_pe"
done
cp -- "$ROOT"/compat/peloader/fixtures/bin/{hello_min,msgbox}.exe "$STAGE/opt/wcos/"
cp "$HERE/init" "$STAGE/init"; chmod +x "$STAGE/init" 2>/dev/null || true
# WCOS image: no kernel modules at all (binfmt_misc is built in; a foreign .ko only prints
# "section size must match" into the console).
TMP_OUT="$(mktemp "$WORK/.initramfs.cpio.gz.tmp.XXXXXX")"
(cd "$STAGE" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9) > "$TMP_OUT"
mv -f -- "$TMP_OUT" "$WORK/initramfs.cpio.gz"
TMP_OUT=""
echo "initramfs: $(_scrub_path "$WORK/initramfs.cpio.gz") ($(du -h "$WORK/initramfs.cpio.gz" | cut -f1)) sha256 $(sha256sum "$WORK/initramfs.cpio.gz" | cut -c1-16)"
# Distro image, used only by boot.qemu.distro-kernel: same files plus the Debian kernel's own
# binfmt_misc.ko under lib/modules/<uname -r>/, built only when the module's vermagic matches that kernel.
rm -f "$WORK/initramfs-distro.cpio.gz"
if [ ! -L "$WORK/binfmt_misc.ko" ] && [ ! -p "$WORK/binfmt_misc.ko" ] && [ -f "$WORK/binfmt_misc.ko" ] && [ ! -L "$WORK/vmlinuz-distro" ] && [ ! -p "$WORK/vmlinuz-distro" ] && [ -f "$WORK/vmlinuz-distro" ]; then
  _reject_unreadable_file "binfmt_misc.ko" "$WORK/binfmt_misc.ko"
  _reject_unreadable_file "vmlinuz-distro" "$WORK/vmlinuz-distro"
  MV="$(head -c 4194304 "$WORK/binfmt_misc.ko" | strings | sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -1)"
  KV="$(file -bL -- "$WORK/vmlinuz-distro" | sed -n 's/.*, version \([^ ]*\) .*/\1/p')"
  if [ -n "$MV" ] && [ "$MV" = "$KV" ]; then
    mkdir -p "$STAGE/lib/modules/$KV"; cp -- "$WORK/binfmt_misc.ko" "$STAGE/lib/modules/$KV/"
    TMP_OUT="$(mktemp "$WORK/.initramfs-distro.cpio.gz.tmp.XXXXXX")"
    (cd "$STAGE" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9) > "$TMP_OUT"
    mv -f -- "$TMP_OUT" "$WORK/initramfs-distro.cpio.gz"
    TMP_OUT=""
    rm -rf "${STAGE:?}/lib"
    echo "initramfs: $(_scrub_path "$WORK/initramfs-distro.cpio.gz") (binfmt_misc.ko for $KV) sha256 $(sha256sum "$WORK/initramfs-distro.cpio.gz" | cut -c1-16)"
  else
    echo "initramfs: binfmt_misc.ko vermagic '${MV:-none}' != vmlinuz-distro '${KV:-unknown}', distro image NOT built" >&2
  fi
fi
