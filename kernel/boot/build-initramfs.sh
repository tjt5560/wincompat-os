#!/usr/bin/env bash
# Build the WCOS M0 initramfs: static busybox + static wcos-peload + PE fixtures.
# /init registers a binfmt_misc handler for MZ files so Windows .exe files can
# be executed directly, runs them, prints markers, and powers off.
# Output: kernel/boot/work/initramfs.cpio.gz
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
# binfmt_misc is built into the WCOS kernel. For the Debian test kernel, ship its module only under
# lib/modules/<vermagic version>/ so init loads it on that kernel alone (never on WCOS: "section size must match").
if [ -f "$WORK/binfmt_misc.ko" ]; then
  KV="$(strings "$WORK/binfmt_misc.ko" | sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -1)"
  [ -n "$KV" ] && mkdir -p "$STAGE/lib/modules/$KV" && cp "$WORK/binfmt_misc.ko" "$STAGE/lib/modules/$KV/"
fi
cp "$HERE/init" "$STAGE/init"; chmod +x "$STAGE/init"
(cd "$STAGE" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9) > "$WORK/initramfs.cpio.gz"
echo "initramfs: $WORK/initramfs.cpio.gz ($(du -h "$WORK/initramfs.cpio.gz" | cut -f1))"
