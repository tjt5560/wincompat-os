#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU test for boot-test.sh's console regression check (stale binfmt_misc.ko messages).
# Copies boot-test.sh into a temp dir with fake build-initramfs.sh and run-qemu.sh.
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

if [ "$#" -gt 0 ]; then
  echo "error: unexpected CLI argument(s): $*" >&2
  exit 2
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi

SRC="$(cd "$(dirname "$0")/.." && pwd)/boot-test.sh"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0
ok() { pass=$((pass+1)); echo "ok   $1"; }
bad() { fail=$((fail+1)); echo "FAIL $1"; }
mk() { # $1 = dir, $2 = 1 to inject the kernel message
  mkdir -p "$1/work"; cp "$SRC" "$1/boot-test.sh"; : > "$1/work/bzImage-wcos"
  printf '#!/bin/sh\nexit 0\n' > "$1/build-initramfs.sh"
  cat > "$1/run-qemu.sh" <<EOS
#!/bin/sh
echo "WCOS-INIT: started on kernel 7.3.9"
echo "WCOS-INIT: cpus 4"
[ "$2" = 1 ] && echo "[    0.646134] module binfmt_misc: .gnu.linkonce.this_module section size must match the kernel's built struct module size at run time"
echo "Hello from a Windows PE executable, loaded by wcos-peload!"
echo "WCOS-INIT: hello_min.exe exit=42 (via binfmt_misc)"
echo "WCOS-BOOT-OK"
EOS
  chmod u+x "$1"/*.sh
}
mk "$T/clean" 0; rc=0; out=$(QEMU_SMP=4 "$T/clean/boot-test.sh") || rc=$?
[ "$rc" -eq 0 ] && ok "clean console: exit 0" || bad "clean console: exit $rc"
grep -q "boot-test: 5 passed, 0 failed" <<<"$out" && ok "clean console: summary 5 passed, 0 failed (count unchanged)" || bad "clean summary"
grep -q "ok   console free of stale-module messages" <<<"$out" && ok "clean console: ok line printed" || bad "clean ok line"
mk "$T/noisy" 1; rc=0; out=$(QEMU_SMP=4 "$T/noisy/boot-test.sh") || rc=$?
[ "$rc" -ne 0 ] && ok "noisy console: non-zero exit" || bad "noisy console: exit 0"
grep -q "boot-test: 5 passed, 1 failed" <<<"$out" && ok "noisy console: summary 5 passed, 1 failed" || bad "noisy summary"
grep -q "FAIL console has stale-module kernel messages" <<<"$out" && ok "noisy console: FAIL line printed" || bad "noisy FAIL line"
bash -n "$SRC" && ok "bash -n boot-test.sh" || bad "bash -n"
echo "test-boot-test-console: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
