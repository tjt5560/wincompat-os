#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU regression test: the initramfs must never load a kernel module built for a different kernel.
# A Debian binfmt_misc.ko loaded on the WCOS kernel printed "module binfmt_misc: .gnu.linkonce.this_module
# section size must match ..." into the serial console and split other lines. The Debian test kernel still
# needs that module, so it ships only in initramfs-distro.cpio.gz (see test-initramfs-distro-module.sh);
# the WCOS initramfs carries none, and init may load modules only from /lib/modules/$(uname -r)/.
# Usage: test-initramfs-no-stale-ko.sh [initramfs.cpio.gz]   (default: kernel/boot/work/initramfs.cpio.gz)
# Exit: 0 pass, 1 fail, 2 bad CLI/env, 77 skipped (initramfs not built).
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

if [ "$#" -gt 1 ]; then
  echo "error: expected at most 1 argument ([initramfs.cpio.gz])" >&2
  exit 2
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi
if [ "$#" -ge 1 ]; then
  _reject_unsafe_path "initramfs" "$1"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
INIT="$HERE/../init"
CPIO="${1:-$HERE/../work/initramfs.cpio.gz}"
pass=0; failn=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { failn=$((failn+1)); echo "  FAIL $1"; }

# init: no modprobe; every insmod argument is a path under /lib/modules/$(uname -r)/
ins_ok() {
  ! grep -Eq '(^|[^[:alnum:]_])modprobe([^[:alnum:]_]|$)' "$1" || return 1
  { grep -Eo 'insmod[[:space:]]+[^ ;&|)]+' "$1" || true; } | awk '{print $2}' | while read -r a; do
    case "$a" in '"$KO"'|'$KO') grep -q 'KO="/lib/modules/$(uname -r)/' "$1" || exit 1 ;;
      '/lib/modules/$(uname -r)/'*) ;; *) exit 1 ;; esac
  done
}
if [ -f "$INIT" ] && ins_ok "$INIT"; then ok "kernel/boot/init loads modules only from /lib/modules/\$(uname -r)/"
else bad "kernel/boot/init loads a module from a kernel-independent path (or uses modprobe, or is missing)"; fi
if grep -q 'mount -t binfmt_misc' "$INIT"; then ok "kernel/boot/init mounts binfmt_misc"; else bad "kernel/boot/init does not mount binfmt_misc"; fi

# detector: prints every .ko that is not under lib/modules/<V>/ with vermagic V
stale_kos() {
  local d; d="$(mktemp -d)"
  (cd "$d" && gzip -dc "$1" 2>/dev/null | cpio -id --quiet 2>/dev/null)
  find "$d" -name '*.ko*' | while read -r k; do
    rel="${k#"$d"/}"
    v="$({ strings "$k" 2>/dev/null || true; } | sed -n 's/^vermagic=\([^ ]*\).*/\1/p' | head -1)"
    case "$rel" in "lib/modules/$v/"*) [ -n "$v" ] || echo "$rel" ;; *) echo "$rel (vermagic ${v:-none})" ;; esac
  done
  rm -rf "$d"
}
if ! command -v cpio >/dev/null 2>&1; then
  echo "SKIP: cpio not installed (init checks passed)"
  echo "test-initramfs-no-stale-ko: $pass passed, $failn failed (cpio not installed)"
  [ "$failn" -eq 0 ] && exit 77 || exit 1
fi
# negative control: the old layout (flat lib/modules/binfmt_misc.ko) must be flagged
N="$(mktemp -d)"
trap 'rm -rf "$N"' EXIT INT TERM
mkdir -p "$N/root/lib/modules"; printf 'vermagic=6.12.121+deb13-amd64 SMP\0' > "$N/root/lib/modules/binfmt_misc.ko"
(cd "$N/root" && find . | cpio -o -H newc --quiet | gzip) > "$N/bad.cpio.gz"
NEG="$(stale_kos "$N/bad.cpio.gz" || true)"
if [ -n "$NEG" ]; then ok "detector flags the old flat lib/modules/binfmt_misc.ko layout"; else bad "detector missed the flat .ko"; fi

if [ ! -f "$CPIO" ]; then
  echo "SKIP: $CPIO not built (run kernel/boot/build-initramfs.sh)"
  echo "test-initramfs-no-stale-ko: $pass passed, $failn failed (initramfs not checked)"
  [ "$failn" -eq 0 ] && exit 77 || exit 1
fi
KOS="$({ gzip -dc "$CPIO" | cpio -t 2>/dev/null || true; } | grep -E '\.ko(\.[a-z0-9]+)?$' || true)"
if [ -z "$KOS" ]; then ok "WCOS initramfs ($(basename "$CPIO")) contains no *.ko"; else bad "WCOS initramfs contains: $KOS"; fi
if { gzip -dc "$CPIO" | cpio -t 2>/dev/null || true; } | grep -q '^init$'; then ok "initramfs has /init"; else bad "initramfs has no /init"; fi
echo "test-initramfs-no-stale-ko: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
