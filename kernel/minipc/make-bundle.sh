#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS mini PC transfer bundle in kernel/minipc/work/bundle/ (git-ignored).
# Contents: bzImage-wcos (real file, not the symlink), initramfs.cpio.gz,
# rootfs-wine.ext4.zst (zstd -T0 -10), blank 64 MiB results.tar, SHA256SUMS (compressed and
# uncompressed files), MANIFEST.txt, README.md and the Linux/WSL2 runner run-wcos.sh. (run-wcos.ps1 and setup-check.ps1 are ON HOLD and are
# not put in the bundle.)
# Reads kernel/boot/work/ only; never runs QEMU; never modifies the boot artifacts.
# Env: BUNDLE_COMPRESS_LEVEL (default 10)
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
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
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
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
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
      echo "make-bundle: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "make-bundle: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    elif [ ! -w "$cur" ]; then
      echo "make-bundle: refusing non-writable ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  local mode_oct=""
  mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
  if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
    echo "make-bundle: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -r "$p" ]; then
    echo "make-bundle: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} path must not be empty or whitespace" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2
    exit 2
  fi
  local norm_p="${p//\\/\/}"
  case "$norm_p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $(_scrub_path "$p")" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="${p//\\//}"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $(_scrub_path "$p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $(_scrub_path "$p")" >&2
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
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
BOOT="$ROOT/kernel/boot/work"; OUT="$HERE/work/bundle"
if [ "$#" -gt 0 ]; then
  case "$1" in
    -h|--help) echo "Usage: make-bundle.sh (env: BUNDLE_COMPRESS_LEVEL=1..19)"; exit 0 ;;
    *) echo "make-bundle: unexpected argument: $(_scrub_path "$1")" >&2; exit 2 ;;
  esac
fi
if [ -n "${BUNDLE_COMPRESS_LEVEL+x}" ] && [ -z "$BUNDLE_COMPRESS_LEVEL" ]; then
  echo "make-bundle: BUNDLE_COMPRESS_LEVEL must not be empty" >&2
  exit 2
fi
LEVEL="${BUNDLE_COMPRESS_LEVEL:-10}"

die() { echo "make-bundle: $(_scrub_path "$*")" >&2; exit 1; }

if ! [[ "$LEVEL" =~ ^[1-9][0-9]*$ ]] || [ "$LEVEL" -gt 19 ]; then
  echo "make-bundle: BUNDLE_COMPRESS_LEVEL must be an integer 1..19 (got '$(_scrub_path "$LEVEL")')" >&2
  exit 2
fi
_reject_unsafe_path "BOOT" "$BOOT"
_reject_unsafe_path "OUT" "$OUT"
_reject_readonly_dir "OUT" "$(dirname -- "$OUT")"
if [ -e "$OUT" ]; then
  _reject_readonly_dir "OUT" "$OUT"
fi

K="$BOOT/bzImage-wcos"
[ -e "$K" ] || die "no kernel at $K"
if [ -p "$K" ] || [ -S "$K" ] || [ -b "$K" ] || [ -c "$K" ]; then
  echo "error: refusing special file in kernel: $(_scrub_path "$K")" >&2
  exit 2
fi
KREAL="$(readlink -f -- "$K")"
_reject_unsafe_path "kernel" "$KREAL"
[ ! -p "$KREAL" ] && [ -f "$KREAL" ] || die "kernel is not a regular file: $KREAL"
_reject_unreadable_file "kernel" "$KREAL"
for _art in "$BOOT/initramfs.cpio.gz" "$BOOT/rootfs-wine.ext4"; do
  _reject_unsafe_path "artifact" "$_art"
  [ ! -L "$_art" ] && [ ! -p "$_art" ] && [ -f "$_art" ] || die "missing or non-regular artifact: $_art"
  _reject_unreadable_file "artifact" "$_art"
done
for _bf in run-wcos.sh README.md; do
  _reject_unsafe_path "bundle-file" "$HERE/$_bf"
  [ ! -L "$HERE/$_bf" ] && [ ! -p "$HERE/$_bf" ] && [ -f "$HERE/$_bf" ] || die "missing or non-regular bundle file: $HERE/$_bf"
  _reject_unreadable_file "bundle-file" "$HERE/$_bf"
done
command -v zstd >/dev/null || die "zstd not installed (apt-get install zstd), or use xz"

# Record source mtimes/sizes so we can tell if another job rebuilt an artifact while we copied it.
src_state() { stat -c '%n %s %Y' "$KREAL" "$BOOT/initramfs.cpio.gz" "$BOOT/rootfs-wine.ext4"; }
before="$(src_state)"

mkdir -p "$(dirname -- "$OUT")"
STAGE="$(mktemp -d "$(dirname -- "$OUT")/.bundle-stage.XXXXXX")"
chmod 700 "$STAGE" 2>/dev/null || true
trap '[ -n "${STAGE:-}" ] && rm -rf -- "$STAGE"' EXIT INT TERM
OUT_FINAL="$OUT"
OUT="$STAGE"
cp --dereference -- "$K" "$OUT/bzImage-wcos"
[ ! -L "$OUT/bzImage-wcos" ] || die "bzImage-wcos copy is a symlink"
cp -- "$BOOT/initramfs.cpio.gz" "$OUT/initramfs.cpio.gz"

# Blank results disk, same as wine-boot-test.sh: truncate -s 0; truncate -s 64M
truncate -s 0 "$OUT/results.tar"; truncate -s 64M "$OUT/results.tar"

rootfs_apparent=$(stat -c %s "$BOOT/rootfs-wine.ext4")
rootfs_used=$(du -B1 "$BOOT/rootfs-wine.ext4" | cut -f1)
need=$(( rootfs_used / 2 + 1024*1024*1024 ))
avail=$(df -B1 --output=avail "$HERE" | tail -1)
[ "$avail" -gt "$need" ] || die "low disk: $avail bytes free, want > $need"

echo "compressing rootfs-wine.ext4 ($rootfs_apparent bytes apparent, $rootfs_used used) with zstd -T0 -$LEVEL"
start=$(date +%s)
sha_rootfs_uncompressed=$(sha256sum "$BOOT/rootfs-wine.ext4" | cut -d' ' -f1)
zstd -T0 -"$LEVEL" -q -f "$BOOT/rootfs-wine.ext4" -o "$OUT/rootfs-wine.ext4.zst"
zstd -t -q "$OUT/rootfs-wine.ext4.zst" || die "zstd integrity check failed"
# uncompressed hash must match what the .zst decompresses to
sha_roundtrip=$(zstd -d -c -q "$OUT/rootfs-wine.ext4.zst" | sha256sum | cut -d' ' -f1)
[ "$sha_roundtrip" = "$sha_rootfs_uncompressed" ] || die "rootfs changed during compression or round trip mismatch"
echo "compressed in $(( $(date +%s) - start ))s"

for f in run-wcos.sh README.md; do cp -- "$HERE/$f" "$OUT/$f"; done
chmod +x "$OUT/run-wcos.sh" 2>/dev/null || true

[ "$before" = "$(src_state)" ] || die "a boot artifact changed while bundling; rerun"

cd "$OUT"
{
  sha256sum bzImage-wcos initramfs.cpio.gz rootfs-wine.ext4.zst results.tar
  echo "$sha_rootfs_uncompressed  rootfs-wine.ext4"
} > SHA256SUMS

kver="unknown"
if [ ! -L "$BOOT/VERSION" ] && [ ! -p "$BOOT/VERSION" ] && [ -f "$BOOT/VERSION" ]; then
  kver="$(head -c 256 -- "$BOOT/VERSION" 2>/dev/null | tr -d '\000-\037\177' || true)"
  [ -n "$kver" ] || kver="unknown"
fi
kbuild=$(strings bzImage-wcos | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+-wcos \(.*?\) #[0-9]+ .*' || true)
{
  echo "WCOS mini PC transfer bundle"
  echo "created:        $(date '+%Y-%m-%d %H:%M:%S %Z') (America/Toronto)"
  echo "git HEAD:       $(git -C "$ROOT" rev-parse HEAD) ($(git -C "$ROOT" log -1 --format=%s | cut -c1-80))"
  echo "kernel VERSION: $kver"
  echo "kernel build:   ${kbuild:-unknown}"
  echo "kernel source:  $(_scrub_path "$KREAL") (copied, symlink dereferenced)"
  echo "compression:    zstd $(zstd --version | grep -oE 'v[0-9.]+' | head -1) -$LEVEL, rootfs-wine.ext4 -> rootfs-wine.ext4.zst"
  echo "rootfs source:  $rootfs_apparent bytes apparent, $rootfs_used bytes allocated (sparse ext4)"
  echo
  echo "files (bytes, sha256):"
  for f in bzImage-wcos initramfs.cpio.gz rootfs-wine.ext4.zst results.tar run-wcos.sh README.md; do
    printf '  %-24s %12s  %s\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
  done
  printf '  %-24s %12s  %s\n' "rootfs-wine.ext4 (unpacked)" "$rootfs_apparent" "$sha_rootfs_uncompressed"
  echo
  printf '%s\n' "verify:            sha256sum -c SHA256SUMS --ignore-missing"
  printf '%s\n' "unpack rootfs:     zstd -d rootfs-wine.ext4.zst   (run-wcos.sh --test wine does this itself if needed)"
  printf '%s\n' "run (Linux/WSL2):  ./run-wcos.sh --test boot   and   ./run-wcos.sh --test wine"
} > MANIFEST.txt

sha256sum -c SHA256SUMS --ignore-missing
cat MANIFEST.txt
cd "$HERE"
_reject_unsafe_path "OUT" "$OUT_FINAL"
rm -rf -- "$OUT_FINAL"
mv -- "$STAGE" "$OUT_FINAL"
STAGE=""
OUT="$OUT_FINAL"
echo "bundle: $(_scrub_path "$OUT") ($(du -sh "$OUT" | cut -f1) on disk)"
