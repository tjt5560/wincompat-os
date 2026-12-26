#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the firewall guest initramfs: $WORK/initramfs-fw.cpio.gz (git-ignored; never touches kernel/boot/work).
# Contents: busybox, nft + its shared libs, a static /bin/fwprobe (fwprobe.c), /init, /fw/*.nft.
# busybox and nft come from the host (with their ldd libraries), or from a prepared tree via WCOS_FW_STAGE=<dir>
# (needs bin/busybox and usr/sbin/nft, plus lib/ and lib64/ with nft's libraries).
# Exit 77 (skip) if busybox, nft, cpio or a static gcc is not available; any other nonzero exit is a real failure.
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "build.sh: unexpected arguments" >&2
  exit 2
fi
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
skip() { echo "build.sh: SKIP: $(_fw_scrub_path "$*")" >&2; exit 77; }
for t in gcc cpio gzip python3; do command -v "$t" >/dev/null || skip "$t not found"; done

STAGE=$WORK/stage
_fw_reject_readonly_dir "$WORK" "WCOS_FW_WORK"
_fw_reject_unsafe_path "$STAGE" "stage dir"
_fw_reject_unsafe_path "$WORK/fwprobe" "fwprobe output"
_fw_reject_unsafe_path "$WORK/gcc.err" "gcc.err"
_fw_reject_unsafe_path "$WORK/initramfs-fw.cpio.gz" "initramfs output"
if [ "${WCOS_FW_STAGE+x}" = "x" ]; then
  _fw_reject_unsafe_path "$WCOS_FW_STAGE" "WCOS_FW_STAGE"
  if [ -e "$WCOS_FW_STAGE" ] && [ ! -d "$WCOS_FW_STAGE" ]; then
    echo "build.sh: WCOS_FW_STAGE is not a directory: $(_fw_scrub_path "$WCOS_FW_STAGE")" >&2
    exit 2
  fi
  if [ -d "$WCOS_FW_STAGE" ] && [ ! -r "$WCOS_FW_STAGE" ]; then
    echo "build.sh: WCOS_FW_STAGE is unreadable: $(_fw_scrub_path "$WCOS_FW_STAGE")" >&2
    exit 2
  fi
fi
_fw_reject_unreadable_file "$HERE/fwprobe.c" "fwprobe.c"
_fw_reject_unreadable_file "$HERE/init" "init"

TMP_IMG=""
cleanup() {
  [ -n "$TMP_IMG" ] && rm -f -- "$TMP_IMG" || true
}
trap cleanup EXIT INT TERM

mkdir -p "$WORK"
chmod 700 "$WORK" 2>/dev/null || true
bash "$HERE/gen.sh" >/dev/null || { rc=$?; [ "$rc" -eq 77 ] && exit 77; echo "build.sh: gen.sh failed (rc=$rc)" >&2; exit "$rc"; }
rm -rf -- "$STAGE"
mkdir -p "$STAGE"/{bin,usr/sbin,lib,lib64,dev,proc,sys,tmp,sbin,fw}
chmod 700 "$STAGE" 2>/dev/null || true

copy_with_libs() {   # copy_with_libs <binary> <dest-inside-stage>; also copies the ldd-resolved libraries at their own paths
  local bin=$1 dest=$2 l
  _fw_reject_unreadable_file "$bin" "binary"
  cp -L -- "$bin" "$STAGE/$dest"
  { ldd "$bin" 2>/dev/null || true; } | head -c 1048576 | awk '$2 == "=>" && $3 ~ /^\// { print $3; next } $1 ~ /^\// { print $1 }' | while read -r l; do
    if [ -f "$l" ] && [ -r "$l" ] && [ ! -p "$l" ]; then cp -L --parents -- "$l" "$STAGE"; fi
  done
  return 0
}

if [ -n "${WCOS_FW_STAGE:-}" ]; then
  S=$WCOS_FW_STAGE
  [ -d "$S" ] || skip "WCOS_FW_STAGE=$S is not a directory"
  [ -x "$S/bin/busybox" ] || skip "WCOS_FW_STAGE has no executable bin/busybox"
  NFTSRC=
  for c in "$S/usr/sbin/nft" "$S/sbin/nft"; do if [ -x "$c" ]; then NFTSRC=$c; break; fi; done
  [ -n "$NFTSRC" ] || skip "WCOS_FW_STAGE has no executable usr/sbin/nft"
  _fw_reject_unreadable_file "$S/bin/busybox" "busybox"
  _fw_reject_unreadable_file "$NFTSRC" "nft"
  cp -L -- "$S/bin/busybox" "$STAGE/bin/busybox"
  cp -L -- "$NFTSRC" "$STAGE/usr/sbin/nft"
  for d in lib lib64 usr/lib; do if [ -d "$S/$d" ]; then mkdir -p "$STAGE/$d"; cp -a -- "$S/$d/." "$STAGE/$d/"; fi; done
  rm -rf -- "$STAGE/lib/modules"
  SRC="WCOS_FW_STAGE=$(_fw_scrub_path "$S")"
else
  BB=$(command -v busybox || true); if [ -z "$BB" ]; then for c in /usr/bin/busybox /bin/busybox; do if [ -x "$c" ]; then BB=$c; break; fi; done; fi
  [ -n "$BB" ] || skip "busybox not found on the host (install busybox-static or set WCOS_FW_STAGE)"
  NFTSRC=$(command -v nft || true); if [ -z "$NFTSRC" ]; then for c in /usr/sbin/nft /sbin/nft /usr/bin/nft; do if [ -x "$c" ]; then NFTSRC=$c; break; fi; done; fi
  [ -n "$NFTSRC" ] || skip "nft not found on the host (install nftables or set WCOS_FW_STAGE)"
  copy_with_libs "$BB" bin/busybox
  copy_with_libs "$NFTSRC" usr/sbin/nft
  SRC="host busybox=$(_fw_scrub_path "$BB") nft=$(_fw_scrub_path "$NFTSRC")"
fi
chmod +x "$STAGE/bin/busybox" "$STAGE/usr/sbin/nft" 2>/dev/null || true

if ! gcc -static -std=c11 -O2 -Wall -Wextra -Werror -o "$WORK/fwprobe" "$HERE/fwprobe.c" 2>"$WORK/gcc.err"; then
  head -c 65536 -- "$WORK/gcc.err" | sed 's/^/  gcc: /' | head -n 5 >&2
  skip "gcc -static failed (static libc missing?)"
fi
cp -- "$WORK/fwprobe" "$STAGE/bin/fwprobe"; chmod +x "$STAGE/bin/fwprobe" 2>/dev/null || true
cp -- "$WORK"/rules/*.nft "$STAGE/fw/"
cp -- "$HERE/init" "$STAGE/init"; chmod +x "$STAGE/init" 2>/dev/null || true
TMP_IMG=$(mktemp "$WORK/.initramfs-fw.XXXXXX")
chmod 600 "$TMP_IMG" 2>/dev/null || true
(cd "$STAGE" && find . -print0 | cpio --null -o -H newc -R 0:0 --quiet | gzip -9n) > "$TMP_IMG"
mv -f -- "$TMP_IMG" "$WORK/initramfs-fw.cpio.gz"
TMP_IMG=""
echo "build.sh: stage from $SRC"
_fw_scrub_path "$(ls -la "$WORK/initramfs-fw.cpio.gz")"; printf "\n"
