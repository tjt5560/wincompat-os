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
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
BOOT="$ROOT/kernel/boot/work"; OUT="$HERE/work/bundle"
LEVEL="${BUNDLE_COMPRESS_LEVEL:-10}"

die() { echo "make-bundle: $*" >&2; exit 1; }

K="$BOOT/bzImage-wcos"
[ -e "$K" ] || die "no kernel at $K"
KREAL="$(readlink -f "$K")"
[ -f "$BOOT/initramfs.cpio.gz" ] || die "no $BOOT/initramfs.cpio.gz (run kernel/boot/build-initramfs.sh)"
[ -f "$BOOT/rootfs-wine.ext4" ] || die "no $BOOT/rootfs-wine.ext4 (run kernel/boot/build-rootfs.sh)"
command -v zstd >/dev/null || die "zstd not installed (apt-get install zstd), or use xz"

# Record source mtimes/sizes so we can tell if another job rebuilt an artifact while we copied it.
src_state() { stat -c '%n %s %Y' "$KREAL" "$BOOT/initramfs.cpio.gz" "$BOOT/rootfs-wine.ext4"; }
before="$(src_state)"

rm -rf "$OUT"; mkdir -p "$OUT"
cp --dereference "$K" "$OUT/bzImage-wcos"
[ ! -L "$OUT/bzImage-wcos" ] || die "bzImage-wcos copy is a symlink"
cp "$BOOT/initramfs.cpio.gz" "$OUT/initramfs.cpio.gz"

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

for f in run-wcos.sh README.md; do cp "$HERE/$f" "$OUT/$f"; done
chmod +x "$OUT/run-wcos.sh"

[ "$before" = "$(src_state)" ] || die "a boot artifact changed while bundling; rerun"

cd "$OUT"
{
  sha256sum bzImage-wcos initramfs.cpio.gz rootfs-wine.ext4.zst results.tar
  echo "$sha_rootfs_uncompressed  rootfs-wine.ext4"
} > SHA256SUMS

kver=$(cat "$BOOT/VERSION" 2>/dev/null || echo unknown)
kbuild=$(strings bzImage-wcos | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+-wcos \(.*?\) #[0-9]+ .*' || true)
{
  echo "WCOS mini PC transfer bundle"
  echo "created:        $(date '+%Y-%m-%d %H:%M:%S %Z') (America/Toronto)"
  echo "git HEAD:       $(git -C "$ROOT" rev-parse HEAD) ($(git -C "$ROOT" log -1 --format=%s | cut -c1-80))"
  echo "kernel VERSION: $kver"
  echo "kernel build:   ${kbuild:-unknown}"
  echo "kernel source:  $KREAL (copied, symlink dereferenced)"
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
echo "bundle: $OUT ($(du -sh "$OUT" | cut -f1) on disk)"
