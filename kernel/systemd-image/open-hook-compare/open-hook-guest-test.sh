#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Boots the Wine image and compares app start times with no check, FAN_OPEN_EXEC_PERM and FAN_OPEN_PERM.
# Needs a QEMU slot; not part of smoke. Usage: open-hook-guest-test.sh IMAGE OUTDIR   (never writes to IMAGE)
# Set CHILD_START_ROOT to a prepared child-start stage to run that check in the same boot.
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} path must not be empty or whitespace" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2
    exit 2
  fi
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $p" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $p" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $parent" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $rp" >&2
        exit 2
        ;;
    esac
  fi
}
[ $# -eq 2 ] || { echo "usage: $0 IMAGE OUTDIR" >&2; exit 2; }
_reject_unsafe_path "IMAGE" "$1"
if [ -L "$1" ] || [ -p "$1" ] || [ -d "$1" ] || [ ! -f "$1" ]; then
  echo "error: IMAGE must be an existing regular file: $1" >&2; exit 2
fi
_reject_unsafe_path "OUTDIR" "$2"
if [ -L "$2" ] || [ -p "$2" ] || { [ -e "$2" ] && [ ! -d "$2" ]; }; then
  echo "error: OUTDIR must be a regular directory path: $2" >&2; exit 2
fi
if [ -n "${CHILD_START_ROOT+x}" ]; then
  _reject_unsafe_path "CHILD_START_ROOT" "$CHILD_START_ROOT"
  if [ -L "$CHILD_START_ROOT" ] || [ ! -d "$CHILD_START_ROOT" ]; then
    echo "error: CHILD_START_ROOT must be an existing regular directory: $CHILD_START_ROOT" >&2; exit 2
  fi
fi
if [ -n "${QEMU_TIMEOUT+x}" ] && [ -z "$QEMU_TIMEOUT" ]; then
  echo "error: QEMU_TIMEOUT must not be empty" >&2; exit 2
fi
if ! [[ "${QEMU_TIMEOUT:-5400}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: QEMU_TIMEOUT must be a positive integer (got '${QEMU_TIMEOUT:-}')" >&2; exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
IMG="$(realpath "$1")"; mkdir -p "$2"; OUT="$(realpath "$2")"
STAGE="$(mktemp -d "$OUT/stage.XXXXXX")"
chmod 700 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT INT TERM
B="$STAGE/opt/wcos-open-hook"
cp -r "$HERE/guest-root/." "$STAGE/"
[ -z "${CHILD_START_ROOT:-}" ] || cp -r "$CHILD_START_ROOT/." "$STAGE/"
mkdir -p "$B"
gcc -static -O2 -Wall -Wextra -Werror -o "$B/open_hook" "$HERE/open_hook.c"
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp -o "$B/ticker.exe" "$HERE/ticker.c"
make -s -C "$ROOT/compat/launcher/guest/child-start" OUT="$B"
chmod -R u=rwX,go=rX "$STAGE"; chmod 0755 "$B"/*.exe
rc=0; QEMU_LOG="$OUT/serial.log" QEMU_TIMEOUT="${QEMU_TIMEOUT:-5400}" "$HERE/../run-uefi-qemu.sh" --extra-units "$STAGE" "$IMG" || rc=$?
head -c 16777216 "$OUT/serial.log" | tr -d '\r' | grep -a -o "OPENHOOK: .*\|CHILDSTART-GUEST: .*" | tee "$OUT/guest.log" || true
[ "$rc" = 0 ] && grep -qx "OPENHOOK: RESULT DONE" "$OUT/guest.log" || { echo "open-hook: FAIL (boot exit $rc)"; exit 1; }
echo "open-hook: measured"
