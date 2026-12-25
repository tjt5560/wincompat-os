#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Checks run before a guest boot. Exit 0 = ok to boot, 2 = unsafe path/args,
# 3 = a qemu-system process is running (refuse), 77 = cannot run here (no kernel
# image, no qemu, no pgrep/python3). Kept separate from boot.sh so the exit codes
# can be tested without ever starting QEMU (tests/test_guest_build.sh).
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "preflight: unexpected arguments" >&2
  exit 2
fi
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

_reject_unsafe_path() {
  local p="$1" label="$2" cur="" part="" realp=""
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "preflight: empty $label path" >&2
    return 1
  fi
  case "$p" in
    *[[:cntrl:]]*) echo "preflight: control character in $label path" >&2; return 1 ;;
  esac
  case "/$p/" in
    */../*) echo "preflight: refusing '..' traversal in $label: $p" >&2; return 1 ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "preflight: refusing system path in $label: $p" >&2; return 1 ;;
  esac
  if [ -L "$p" ]; then
    echo "preflight: refusing symlink in $label: $p" >&2; return 1
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "preflight: refusing special file in $label: $p" >&2; return 1
  fi
  # Check ancestor components for symlinks.
  if [[ "$p" == /* ]]; then
    cur=""
    local IFS='/'
    for part in $p; do
      [ -z "$part" ] && continue
      cur="$cur/$part"
      if [ -L "$cur" ]; then
        echo "preflight: refusing symlink component in $label: $cur" >&2
        return 1
      fi
    done
  fi
  realp=$(readlink -m -- "$p" 2>/dev/null || true)
  case "$realp" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "preflight: refusing resolved system path in $label: $realp" >&2; return 1 ;;
  esac
  return 0
}

_reject_unsafe_path "$KERNEL" "kernel" || exit 2

command -v pgrep >/dev/null || { echo "preflight: SKIP: pgrep not found, cannot check for a running QEMU" >&2; exit 77; }
# decide by what pgrep prints, not by its exit code: any output means some qemu-system is running
running=$(pgrep -a qemu-system 2>/dev/null || true)
if [ -n "$running" ]; then
  echo "preflight: another qemu-system is running; not booting:" >&2
  echo "$running" >&2
  exit 3
fi
[ -f "$KERNEL" ] || { echo "preflight: SKIP: kernel image not found: $KERNEL (build kernel/boot/work/bzImage-wcos or set WCOS_KERNEL)" >&2; exit 77; }
command -v qemu-system-x86_64 >/dev/null || { echo "preflight: SKIP: qemu-system-x86_64 not found" >&2; exit 77; }
command -v python3 >/dev/null || { echo "preflight: SKIP: python3 not found (host UDP sender)" >&2; exit 77; }
echo "preflight: ok (kernel $KERNEL)"
exit 0
