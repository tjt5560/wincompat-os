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
if [ "$#" -gt 0 ]; then
  echo "usage: fetch-distro-kernel.sh" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ "${OUT_DIR+set}" = set ] && [ -z "${OUT_DIR//[[:space:]]/}" ]; then
  echo "error: OUT_DIR must not be empty" >&2
  exit 2
fi
if [ "${WORK+set}" = set ] && [ -z "${WORK//[[:space:]]/}" ]; then
  echo "error: WORK must not be empty" >&2
  exit 2
fi
OUT_DIR="${OUT_DIR:-$HERE/work}"
WORK="${WORK:-$OUT_DIR/distro}"
_reject_unsafe_path "OUT_DIR" "$OUT_DIR"
_reject_unsafe_path "WORK" "$WORK"
for dir_pair in "OUT_DIR:$OUT_DIR" "WORK:$WORK"; do
  d_label="${dir_pair%%:*}"
  d_val="${dir_pair#*:}"
  d_rp="$(realpath -m -- "$d_val" 2>/dev/null || true)"
  if [ "$d_val" = "/" ] || [ "$d_rp" = "/" ] || { [ -e "$d_val" ] && [ ! -d "$d_val" ]; }; then
    echo "error: ${d_label} must be a non-root directory path: $(_scrub_path "$d_val")" >&2
    exit 2
  fi
done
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
MISSING_TOOLS=()
for t in apt-cache apt-get dpkg-deb awk; do
  command -v "$t" >/dev/null 2>&1 || MISSING_TOOLS+=("$t")
done
if [ "${#MISSING_TOOLS[@]}" -gt 0 ]; then
  echo "error: missing required tools: $(IFS=' '; echo "${MISSING_TOOLS[*]}")" >&2
  exit 1
fi
mkdir -p "$WORK"; cd "$WORK"
ROOT_TMP="$(mktemp -d "$WORK/root.XXXXXX")"
chmod 700 "$ROOT_TMP" 2>/dev/null || true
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
echo "distro kernel: $PKG -> $(_scrub_path "$OUT_DIR/vmlinuz-distro")"
