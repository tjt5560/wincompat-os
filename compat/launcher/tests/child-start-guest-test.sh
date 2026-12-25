#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Boots an image that has Wine and the launcher, and runs guest/child-start in it. Not part of smoke: needs a QEMU slot.
#   child-start-guest-test.sh IMAGE BOOT_SCRIPT OUTDIR
# BOOT_SCRIPT is kernel/systemd-image/run-uefi-qemu.sh or a copy. It never writes to IMAGE.
# Uses the launcher that is in the image, not this checkout's. Exit 0 pass, 1 fail.
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2" cur=""
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]] || [[ "$p" =~ [[:cntrl:]] ]]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  case "$p" in
    ..|../*|*/..|*/../*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe $label path" >&2; exit 2 ;;
  esac
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  cur="${p%/}"
  while [[ "$cur" == */* ]]; do
    cur="${cur%/*}"
    [ -z "$cur" ] && cur="/"
    if [ -L "$cur" ] || [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      echo "error: unsafe $label path" >&2; exit 2
    fi
    [ "$cur" = "/" ] && break
  done
}

[ $# -eq 3 ] || { echo "usage: $0 IMAGE BOOT_SCRIPT OUTDIR" >&2; exit 2; }
_reject_unsafe_path "IMAGE" "$1"
_reject_unsafe_path "BOOT_SCRIPT" "$2"
_reject_unsafe_path "OUTDIR" "$3"
if [ -n "${QEMU_TIMEOUT+x}" ] && ! [[ "${QEMU_TIMEOUT}" =~ ^[0-9]+$ ]]; then
  echo "error: invalid QEMU_TIMEOUT" >&2; exit 2
fi
SRC="$(cd "$(dirname "$0")/../guest/child-start" && pwd)"
IMG="$(realpath "$1")"; BOOT="$(realpath "$2")"; mkdir -p "$3"; OUT="$(realpath "$3")"
rm -rf "$OUT/stage"; cp -r "$SRC/guest-root" "$OUT/stage"
mkdir -p "$OUT/stage/opt/wcos-child-start"
make -s -C "$SRC" OUT="$OUT/stage/opt/wcos-child-start"
cp "$SRC/watch_opens.py" "$OUT/stage/opt/wcos-child-start/"
chmod -R u=rwX,go=rX "$OUT/stage"; chmod 0755 "$OUT/stage/opt/wcos-child-start/"*.exe
before="$(sha256sum < "$IMG")"
rc=0; QEMU_LOG="$OUT/serial.log" QEMU_TIMEOUT="${QEMU_TIMEOUT:-2400}" "$BOOT" --extra-units "$OUT/stage" "$IMG" || rc=$?
tr -d '\r' < "$OUT/serial.log" | grep -a "CHILDSTART-GUEST" | sed 's/.*CHILDSTART-GUEST/CHILDSTART-GUEST/' > "$OUT/guest.log" || true
cat "$OUT/guest.log"
echo "image sha256 ${before%% *}"
[ "$before" = "$(sha256sum < "$IMG")" ] || { echo "CHILDSTART: FAIL (image changed)"; exit 1; }
if [ "$rc" = 0 ] && grep -qx "CHILDSTART-GUEST: RESULT PASS" "$OUT/guest.log"; then echo "CHILDSTART: PASS"; else
  echo "CHILDSTART: FAIL (boot exit $rc)"; exit 1; fi
