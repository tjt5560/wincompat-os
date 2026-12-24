#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the firewall guest initramfs: $WORK/initramfs-fw.cpio.gz (git-ignored; never touches kernel/boot/work).
# Contents: busybox, nft + its shared libs, a static /bin/fwprobe (fwprobe.c), /init, /fw/*.nft.
# busybox and nft come from the host (with their ldd libraries), or from a prepared tree via WCOS_FW_STAGE=<dir>
# (needs bin/busybox and usr/sbin/nft, plus lib/ and lib64/ with nft's libraries).
# Exit 77 (skip) if busybox, nft, cpio or a static gcc is not available; any other nonzero exit is a real failure.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
skip() { echo "build.sh: SKIP: $*" >&2; exit 77; }
for t in gcc cpio gzip python3; do command -v "$t" >/dev/null || skip "$t not found"; done

STAGE=$WORK/stage
mkdir -p "$WORK"
bash "$HERE/gen.sh" >/dev/null || { rc=$?; [ "$rc" -eq 77 ] && exit 77; echo "build.sh: gen.sh failed (rc=$rc)" >&2; exit "$rc"; }
rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,usr/sbin,lib,lib64,dev,proc,sys,tmp,sbin,fw}

copy_with_libs() {   # copy_with_libs <binary> <dest-inside-stage>; also copies the ldd-resolved libraries at their own paths
  local bin=$1 dest=$2 l
  cp -L "$bin" "$STAGE/$dest"
  { ldd "$bin" 2>/dev/null || true; } | awk '$2 == "=>" && $3 ~ /^\// { print $3; next } $1 ~ /^\// { print $1 }' | while read -r l; do
    [ -e "$l" ] && cp -L --parents "$l" "$STAGE"
  done
  return 0
}

if [ -n "${WCOS_FW_STAGE:-}" ]; then
  S=$WCOS_FW_STAGE
  [ -d "$S" ] || skip "WCOS_FW_STAGE=$S is not a directory"
  [ -x "$S/bin/busybox" ] || skip "WCOS_FW_STAGE has no executable bin/busybox"
  NFTSRC=
  for c in "$S/usr/sbin/nft" "$S/sbin/nft"; do [ -x "$c" ] && NFTSRC=$c && break; done
  [ -n "$NFTSRC" ] || skip "WCOS_FW_STAGE has no executable usr/sbin/nft"
  cp -L "$S/bin/busybox" "$STAGE/bin/busybox"
  cp -L "$NFTSRC" "$STAGE/usr/sbin/nft"
  for d in lib lib64 usr/lib; do [ -d "$S/$d" ] && { mkdir -p "$STAGE/$d"; cp -a "$S/$d/." "$STAGE/$d/"; }; done
  rm -rf "$STAGE/lib/modules"
  SRC="WCOS_FW_STAGE=$S"
else
  BB=$(command -v busybox || true); [ -n "$BB" ] || for c in /usr/bin/busybox /bin/busybox; do [ -x "$c" ] && BB=$c && break; done
  [ -n "$BB" ] || skip "busybox not found on the host (install busybox-static or set WCOS_FW_STAGE)"
  NFTSRC=$(command -v nft || true); [ -n "$NFTSRC" ] || for c in /usr/sbin/nft /sbin/nft /usr/bin/nft; do [ -x "$c" ] && NFTSRC=$c && break; done
  [ -n "$NFTSRC" ] || skip "nft not found on the host (install nftables or set WCOS_FW_STAGE)"
  copy_with_libs "$BB" bin/busybox
  copy_with_libs "$NFTSRC" usr/sbin/nft
  SRC="host busybox=$BB nft=$NFTSRC"
fi
chmod +x "$STAGE/bin/busybox" "$STAGE/usr/sbin/nft"

if ! gcc -static -O2 -Wall -o "$WORK/fwprobe" "$HERE/fwprobe.c" 2>"$WORK/gcc.err"; then
  sed 's/^/  gcc: /' "$WORK/gcc.err" | head -n 5 >&2
  skip "gcc -static failed (static libc missing?)"
fi
cp "$WORK/fwprobe" "$STAGE/bin/fwprobe"; chmod +x "$STAGE/bin/fwprobe"
cp "$WORK"/rules/*.nft "$STAGE/fw/"
cp "$HERE/init" "$STAGE/init"; chmod +x "$STAGE/init"
(cd "$STAGE" && find . -print0 | cpio --null -o -H newc -R 0:0 --quiet | gzip -9n) > "$WORK/initramfs-fw.cpio.gz"
echo "build.sh: stage from $SRC"
ls -la "$WORK/initramfs-fw.cpio.gz"
