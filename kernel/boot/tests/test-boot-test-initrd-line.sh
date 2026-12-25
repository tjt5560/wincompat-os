#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU test: boot-test.sh echoes run-qemu.sh's 'initrd <path> sha256 <sha>' line (stderr, captured in
# the log) to stdout, so smoke.py can record which initramfs was booted.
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
[ "$2" = 1 ] && echo "initrd /x/work/initramfs-distro.cpio.gz sha256 $(printf %064d 7)" >&2
echo "WCOS-INIT: started on kernel 7.3.9"
echo "WCOS-INIT: cpus 4"
[ "$2" = 2 ] && echo "[    0.646134] module binfmt_misc: .gnu.linkonce.this_module section size must match the kernel's built struct module size at run time"
echo "Hello from a Windows PE executable, loaded by wcos-peload!"
echo "WCOS-INIT: hello_min.exe exit=42 (via binfmt_misc)"
echo "WCOS-BOOT-OK"
EOS
  chmod u+x "$1"/*.sh
}
mk "$T/with" 1; rc=0; out=$(QEMU_SMP=4 "$T/with/boot-test.sh") || rc=$?
[ "$rc" -eq 0 ] && ok "boot still passes (exit 0)" || bad "exit $rc"
grep -qx "initrd /x/work/initramfs-distro.cpio.gz sha256 $(printf %064d 7)" <<<"$out" && ok "initrd line echoed to stdout" || bad "initrd line missing from stdout"
grep -q "boot-test: 5 passed, 0 failed" <<<"$out" && ok "summary unchanged" || bad "summary changed"
mk "$T/without" 0; rc=0; out=$(QEMU_SMP=4 "$T/without/boot-test.sh") || rc=$?
grep -q "initrd: (no initrd line in log)" <<<"$out" && ok "missing initrd line is reported" || bad "missing line not reported"
bash -n "$SRC" && ok "bash -n boot-test.sh" || bad "bash -n"
echo "test-boot-test-initrd-line: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
