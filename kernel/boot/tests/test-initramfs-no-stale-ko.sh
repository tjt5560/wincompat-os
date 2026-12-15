#!/usr/bin/env bash
# No-QEMU regression test: the WCOS initramfs must carry no kernel modules (binfmt_misc is built into
# the WCOS kernel; a stale Debian binfmt_misc.ko printed "module binfmt_misc: .gnu.linkonce.this_module
# section size must match ..." into the serial console and split other lines), and kernel/boot/init
# must never load a module (insmod/modprobe).
# Usage: test-initramfs-no-stale-ko.sh [initramfs.cpio.gz]   (default: kernel/boot/work/initramfs.cpio.gz)
# Exit: 0 pass, 1 fail, 77 skipped (initramfs not built).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
INIT="$HERE/../init"
CPIO="${1:-$HERE/../work/initramfs.cpio.gz}"
pass=0; failn=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { failn=$((failn+1)); echo "  FAIL $1"; }

# the detector, also used on a synthetic archive below as a negative control
ko_list() { gzip -dc "$1" 2>/dev/null | cpio -t 2>/dev/null | grep -E '\.ko(\.[a-z0-9]+)?$' || true; }

if [ -f "$INIT" ] && ! grep -Eq '(^|[^[:alnum:]_])(insmod|modprobe)([^[:alnum:]_]|$)' "$INIT"; then
  ok "kernel/boot/init has no insmod/modprobe"
else bad "kernel/boot/init contains insmod/modprobe (or is missing)"; fi
if grep -q 'mount -t binfmt_misc' "$INIT"; then ok "kernel/boot/init mounts binfmt_misc (built in)"; else bad "kernel/boot/init does not mount binfmt_misc"; fi

# negative control: a synthetic archive with a .ko must be flagged
N="$(mktemp -d)"; trap 'rm -rf "$N"' EXIT
mkdir -p "$N/root/lib/modules"; : > "$N/root/lib/modules/binfmt_misc.ko"
(cd "$N/root" && find . | cpio -o -H newc --quiet | gzip) > "$N/bad.cpio.gz"
if [ -n "$(ko_list "$N/bad.cpio.gz")" ]; then ok "detector flags a synthetic initramfs holding binfmt_misc.ko"; else bad "detector missed a synthetic .ko"; fi

if [ ! -f "$CPIO" ]; then
  echo "SKIP: $CPIO not built (run kernel/boot/build-initramfs.sh)"
  echo "test-initramfs-no-stale-ko: $pass passed, $failn failed (initramfs not checked)"
  [ "$failn" -eq 0 ] && exit 77 || exit 1
fi
KOS="$(ko_list "$CPIO")"
if [ -z "$KOS" ]; then ok "built initramfs ($(basename "$CPIO")) contains no *.ko"; else bad "built initramfs contains: $KOS"; fi
if gzip -dc "$CPIO" | cpio -t 2>/dev/null | grep -q '^init$'; then ok "initramfs has /init"; else bad "initramfs has no /init"; fi
echo "test-initramfs-no-stale-ko: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
