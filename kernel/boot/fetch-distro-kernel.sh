#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Fallback kernel for the boot smoke test: extract Debian's prebuilt
# linux-image-amd64 (no build needed). Output: kernel/boot/work/vmlinuz-distro
# plus binfmt_misc.ko (it is a module in Debian's config, built-in in ours).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$HERE/work/distro"; mkdir -p "$WORK"; cd "$WORK"
PKG="$(apt-cache depends linux-image-amd64 | awk '/Depends: linux-image-[0-9]/{print $2; exit}')"
[ -n "$PKG" ] || { echo "cannot resolve linux-image-amd64"; exit 1; }
ls "$PKG"_*.deb >/dev/null 2>&1 || apt-get download "$PKG"
rm -rf root && mkdir root && dpkg-deb -x "$PKG"_*.deb root
cp root/boot/vmlinuz-* "$HERE/work/vmlinuz-distro"
KO="$(find root/lib/modules root/usr/lib/modules -name 'binfmt_misc.ko*' 2>/dev/null | head -1 || true)"
case "$KO" in
  *.xz) xz -dc "$KO" > "$HERE/work/binfmt_misc.ko" ;;
  *.zst) zstd -dc "$KO" > "$HERE/work/binfmt_misc.ko" ;;
  *.ko) cp "$KO" "$HERE/work/binfmt_misc.ko" ;;
  *) echo "binfmt_misc module not found (may be built-in)";;
esac
echo "distro kernel: $PKG -> $HERE/work/vmlinuz-distro"
