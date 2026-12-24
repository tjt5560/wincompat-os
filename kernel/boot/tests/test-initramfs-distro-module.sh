#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU test: initramfs-distro.cpio.gz (used only by boot.qemu.distro-kernel) carries exactly one
# binfmt_misc.ko, under lib/modules/<V>/, where V == the module's vermagic == vmlinuz-distro's version.
# Fails on any version mismatch. Exit: 0 pass, 1 fail, 77 skipped (distro kernel or image not built).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/../work"
CPIO="${1:-$WORK/initramfs-distro.cpio.gz}"; KERN="${2:-$WORK/vmlinuz-distro}"
pass=0; failn=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { failn=$((failn+1)); echo "  FAIL $1"; }
kver() { file -bL "$1" | sed -n 's/.*, version \([^ ]*\) .*/\1/p'; }
# check <cpio> <kernel-version>: prints nothing when OK, else the problem
check() {
  local d; d="$(mktemp -d)"; (cd "$d" && gzip -dc "$1" | cpio -id --quiet 2>/dev/null)
  local kos; kos="$(cd "$d" && find . -name '*.ko*' | sed 's|^\./||')"
  if [ "$(printf '%s\n' "$kos" | grep -c .)" -ne 1 ]; then echo "expected exactly one .ko, found: ${kos:-none}"
  else
    local mv; mv="$(strings "$d/$kos" | sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -1)"
    [ "$kos" = "lib/modules/$2/binfmt_misc.ko" ] || echo "module at $kos, want lib/modules/$2/binfmt_misc.ko"
    [ "$mv" = "$2" ] || echo "module vermagic '${mv:-none}' != kernel '$2'"
  fi
  rm -rf "$d"
}
# negative control: a module whose vermagic doesn't match must be flagged
N="$(mktemp -d)"; trap 'rm -rf "$N"' EXIT
mkdir -p "$N/r/lib/modules/6.12.121+deb13-amd64"
printf 'vermagic=6.12.99+deb13-amd64 SMP\0' > "$N/r/lib/modules/6.12.121+deb13-amd64/binfmt_misc.ko"
(cd "$N/r" && find . | cpio -o -H newc --quiet | gzip) > "$N/bad.cpio.gz"
if [ -n "$(check "$N/bad.cpio.gz" 6.12.121+deb13-amd64)" ]; then ok "detector flags a vermagic/kernel mismatch"; else bad "detector missed a mismatch"; fi
if [ ! -f "$CPIO" ] || [ ! -f "$KERN" ]; then
  echo "SKIP: $CPIO or $KERN missing (run fetch-distro-kernel.sh, build-initramfs.sh)"
  echo "test-initramfs-distro-module: $pass passed, $failn failed (image not checked)"
  [ "$failn" -eq 0 ] && exit 77 || exit 1
fi
KV="$(kver "$KERN")"
[ -n "$KV" ] && ok "vmlinuz-distro version $KV" || bad "cannot read vmlinuz-distro version"
P="$(check "$CPIO" "$KV")"
[ -z "$P" ] && ok "initramfs-distro: lib/modules/$KV/binfmt_misc.ko, vermagic matches" || bad "initramfs-distro: $P"
echo "test-initramfs-distro-module: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
