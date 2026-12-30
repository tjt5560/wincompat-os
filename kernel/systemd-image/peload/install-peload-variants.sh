#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build Compat's PE loader twice from compat/peloader/src (sources unchanged) and install both into a rootfs:
#   /usr/lib/wcos/peload/wcos-peload-ungated   developer build, no gate (the default)
#   /usr/lib/wcos/peload/wcos-peload-gated     -DWCOS_PE_GATE_PATH=/usr/lib/wcos/security/pe_prerun_gate.py
#   /usr/lib/wcos/peload/wcos-binfmt           relative symlink to the selected variant (ungated by default)
#   /usr/lib/wcos/peload/wcos-peload-select    root-only switch between the two, no rebuild
# Nothing is registered with binfmt_misc here: wcos-run stays the only MZ handler in the image.
# peload_variants_check.py verifies the result; the build stops if it fails.
# Usage: install-peload-variants.sh ROOTFS
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
[ $# -eq 1 ] || { echo "usage: install-peload-variants.sh ROOTFS" >&2; exit 2; }
D="$1"
if [ -L "$D" ] || [ ! -d "$D" ] || [ "$(realpath -m -- "$D")" = / ]; then
  echo "install-peload-variants: ROOTFS must be an existing non-root directory" >&2; exit 2
fi
GATE=/usr/lib/wcos/security/pe_prerun_gate.py
SRC="$ROOT/compat/peloader/src"
CC="${CC:-gcc}"
CFLAGS=(-O2 -g -std=c11 -Wall -Wextra -Wno-unused-parameter -static)
T="$(mktemp -d)"; trap 'rm -rf -- "$T"' EXIT
"$CC" "${CFLAGS[@]}" -o "$T/wcos-peload-ungated" "$SRC/pe.c" "$SRC/loader.c" "$SRC/win32.c" "$SRC/main.c"
"$CC" "${CFLAGS[@]}" "-DWCOS_PE_GATE_PATH=\"$GATE\"" -o "$T/wcos-peload-gated" \
  "$SRC/pe.c" "$SRC/loader.c" "$SRC/win32.c" "$SRC/main.c"
P="$D/usr/lib/wcos/peload"
sudo install -d -o root -g root -m 0755 "$P"
sudo install -o root -g root -m 0755 "$T/wcos-peload-ungated" "$T/wcos-peload-gated" "$P/"
sudo install -o root -g root -m 0755 "$HERE/wcos-peload-select" "$P/wcos-peload-select"
sudo ln -sfn wcos-peload-ungated "$P/wcos-binfmt"
sudo python3 -B -I "$HERE/peload_variants_check.py" "$D"
