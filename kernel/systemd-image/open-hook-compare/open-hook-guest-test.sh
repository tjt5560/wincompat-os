#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Boots the Wine image and compares app start times with no check, FAN_OPEN_EXEC_PERM and FAN_OPEN_PERM.
# Needs a QEMU slot; not part of smoke. Usage: open-hook-guest-test.sh IMAGE OUTDIR   (never writes to IMAGE)
# Set CHILD_START_ROOT to a prepared child-start stage to run that check in the same boot.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 IMAGE OUTDIR" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
IMG="$(realpath "$1")"; mkdir -p "$2"; OUT="$(realpath "$2")"; STAGE="$OUT/stage"; B="$STAGE/opt/wcos-open-hook"
rm -rf "$STAGE"; cp -r "$HERE/guest-root" "$STAGE"
[ -z "${CHILD_START_ROOT:-}" ] || cp -r "$CHILD_START_ROOT/." "$STAGE/"
mkdir -p "$B"
gcc -static -O2 -Wall -Wextra -Werror -o "$B/open_hook" "$HERE/open_hook.c"
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp -o "$B/ticker.exe" "$HERE/ticker.c"
make -s -C "$ROOT/compat/launcher/guest/child-start" OUT="$B"
chmod -R u=rwX,go=rX "$STAGE"; chmod 0755 "$B"/*.exe
rc=0; QEMU_LOG="$OUT/serial.log" QEMU_TIMEOUT="${QEMU_TIMEOUT:-5400}" "$HERE/../run-uefi-qemu.sh" --extra-units "$STAGE" "$IMG" || rc=$?
tr -d '\r' < "$OUT/serial.log" | grep -a -o "OPENHOOK: .*\|CHILDSTART-GUEST: .*" | tee "$OUT/guest.log" || true
[ "$rc" = 0 ] && grep -qx "OPENHOOK: RESULT DONE" "$OUT/guest.log" || { echo "open-hook: FAIL (boot exit $rc)"; exit 1; }
echo "open-hook: measured"
