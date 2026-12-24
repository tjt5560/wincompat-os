#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS M0 initramfs: static busybox + static wcos-peload + PE fixtures.
# /init registers a binfmt_misc handler for MZ files so Windows .exe files can
# be executed directly, runs them, prints markers, and powers off.
# Output: kernel/boot/work/initramfs.cpio.gz (no modules) and, when the Debian test kernel and its
# matching binfmt_misc.ko are present, kernel/boot/work/initramfs-distro.cpio.gz
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; STAGE="$WORK/initramfs-root"
mkdir -p "$WORK"; rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,sbin,proc,sys,dev,tmp,opt/wcos}
BB="$(command -v busybox)"; file -L "$BB" | grep -q "statically linked" || { echo "need static busybox (apt install busybox-static)"; exit 1; }
cp "$BB" "$STAGE/bin/busybox"
make -s -C "$ROOT/compat/peloader" static
cp "$ROOT/compat/peloader/build/wcos-peload.static" "$STAGE/bin/wcos-peload"
ln -s wcos-peload "$STAGE/bin/wcos-binfmt"
cp "$ROOT"/compat/peloader/fixtures/bin/{hello_min,msgbox}.exe "$STAGE/opt/wcos/"
cp "$HERE/init" "$STAGE/init"; chmod +x "$STAGE/init"
# WCOS image: no kernel modules at all (binfmt_misc is built in; a foreign .ko only prints
# "section size must match" into the console).
(cd "$STAGE" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9) > "$WORK/initramfs.cpio.gz"
echo "initramfs: $WORK/initramfs.cpio.gz ($(du -h "$WORK/initramfs.cpio.gz" | cut -f1)) sha256 $(sha256sum "$WORK/initramfs.cpio.gz" | cut -c1-16)"
# Distro image, used only by boot.qemu.distro-kernel: same files plus the Debian kernel's own
# binfmt_misc.ko under lib/modules/<uname -r>/, built only when the module's vermagic matches that kernel.
rm -f "$WORK/initramfs-distro.cpio.gz"
if [ -f "$WORK/binfmt_misc.ko" ] && [ -f "$WORK/vmlinuz-distro" ]; then
  MV="$(strings "$WORK/binfmt_misc.ko" | sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -1)"
  KV="$(file -bL "$WORK/vmlinuz-distro" | sed -n 's/.*, version \([^ ]*\) .*/\1/p')"
  if [ -n "$MV" ] && [ "$MV" = "$KV" ]; then
    mkdir -p "$STAGE/lib/modules/$KV"; cp "$WORK/binfmt_misc.ko" "$STAGE/lib/modules/$KV/"
    (cd "$STAGE" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9) > "$WORK/initramfs-distro.cpio.gz"
    rm -rf "${STAGE:?}/lib"
    echo "initramfs: $WORK/initramfs-distro.cpio.gz (binfmt_misc.ko for $KV) sha256 $(sha256sum "$WORK/initramfs-distro.cpio.gz" | cut -c1-16)"
  else
    echo "initramfs: binfmt_misc.ko vermagic '${MV:-none}' != vmlinuz-distro '${KV:-unknown}', distro image NOT built" >&2
  fi
fi
