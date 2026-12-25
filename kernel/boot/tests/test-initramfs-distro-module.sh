#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU test: initramfs-distro.cpio.gz (used only by boot.qemu.distro-kernel) carries exactly one
# binfmt_misc.ko, under lib/modules/<V>/, where V == the module's vermagic == vmlinuz-distro's version.
# Fails on any version mismatch. Exit: 0 pass, 1 fail, 2 bad CLI/env, 77 skipped (distro kernel or image not built).
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} must not be empty or whitespace" >&2; exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2; exit 2
  fi
  if [[ "$p" == *".."* ]]; then
    echo "error: refusing parent traversal in ${label}: $p" >&2; exit 2
  fi
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing pseudo-filesystem path in ${label}: $p" >&2; exit 2 ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2; exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2; exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname "$cur")"
    if [ -L "$cur" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $cur" >&2; exit 2
    fi
  done
}

if [ "$#" -gt 2 ]; then
  echo "error: expected at most 2 arguments ([initramfs-distro.cpio.gz [vmlinuz-distro]])" >&2
  exit 2
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi
if [ "$#" -ge 1 ]; then
  _reject_unsafe_path "initramfs" "$1"
fi
if [ "$#" -ge 2 ]; then
  _reject_unsafe_path "kernel" "$2"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$HERE/../work"
CPIO="${1:-$WORK/initramfs-distro.cpio.gz}"
KERN="${2:-$WORK/vmlinuz-distro}"
pass=0; failn=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { failn=$((failn+1)); echo "  FAIL $1"; }
kver() { file -bL "$1" | sed -n 's/.*, version \([^ ]*\) .*/\1/p'; }
# check <cpio> <kernel-version>: prints nothing when OK, else the problem
check() {
  local d; d="$(mktemp -d)"
  (cd "$d" && gzip -dc "$1" | cpio -id --quiet 2>/dev/null)
  local kos; kos="$(cd "$d" && find . -name '*.ko*' | sed 's|^\./||')"
  local cnt; cnt="$(printf '%s\n' "$kos" | grep -c . || true)"
  if [ "$cnt" -ne 1 ]; then
    echo "expected exactly one .ko, found: ${kos:-none}"
  else
    local mv; mv="$({ strings "$d/$kos" || true; } | sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -1)"
    [ "$kos" = "lib/modules/$2/binfmt_misc.ko" ] || echo "module at $kos, want lib/modules/$2/binfmt_misc.ko"
    [ "$mv" = "$2" ] || echo "module vermagic '${mv:-none}' != kernel '$2'"
  fi
  rm -rf "$d"
}
# negative control: a module whose vermagic doesn't match must be flagged
N="$(mktemp -d)"
trap 'rm -rf "$N"' EXIT INT TERM
mkdir -p "$N/r/lib/modules/6.12.121+deb13-amd64"
printf 'vermagic=6.12.99+deb13-amd64 SMP\0' > "$N/r/lib/modules/6.12.121+deb13-amd64/binfmt_misc.ko"
(cd "$N/r" && find . | cpio -o -H newc --quiet | gzip) > "$N/bad.cpio.gz"
NEG="$(check "$N/bad.cpio.gz" 6.12.121+deb13-amd64 || true)"
if [ -n "$NEG" ]; then ok "detector flags a vermagic/kernel mismatch"; else bad "detector missed a mismatch"; fi
if [ ! -f "$CPIO" ] || [ ! -f "$KERN" ]; then
  echo "SKIP: $CPIO or $KERN missing (run fetch-distro-kernel.sh, build-initramfs.sh)"
  echo "test-initramfs-distro-module: $pass passed, $failn failed (image not checked)"
  [ "$failn" -eq 0 ] && exit 77 || exit 1
fi
KV="$(kver "$KERN" || true)"
[ -n "$KV" ] && ok "vmlinuz-distro version $KV" || bad "cannot read vmlinuz-distro version"
P="$(check "$CPIO" "$KV" || true)"
[ -z "$P" ] && ok "initramfs-distro: lib/modules/$KV/binfmt_misc.ko, vermagic matches" || bad "initramfs-distro: $P"
echo "test-initramfs-distro-module: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
