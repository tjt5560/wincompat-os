#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# ADR-0003 follow-up, step 1: build the Rust rewrite of the GTK 4 spike prototype (gtk-rs),
# then run gates G1-G6 and final-quality measurements for gtk-rs and gtk in the same session.
#
# Run ONLY when the box heavy-job slot belongs to the Shell team:
#     setsid nohup sh shell/spike/gtk-rs/run-checks.sh > shell/spike/results/gtk-rs-checks.log 2>&1 &
#
# Needs network-free crates (already fetched) and the Debian GTK development packages.
# It refuses to start if another heavy job or build is running, and the harness marks the
# run non-final if one appears during it. Exit codes: 0 ok, 1 a step failed, 2 refused.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SPIKE=$(dirname "$HERE")
ROOT=$(dirname "$(dirname "$SPIKE")")
OUT="$SPIKE/results/gtk-rs-checks-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
cd "$ROOT" || exit 1

echo "run-checks start $(date '+%Y-%m-%d %H:%M:%S %Z') load $(cut -d' ' -f1 /proc/loadavg)"
busy=$(ps -eo pid,args | grep -E 'qemu-system|make (smoke-all|test-ci|kernel|check)|cargo (build|test|check|clippy)|smoke\.py|(^|[\/ ])(rustc|cc1|cc1plus)( |$)|(^|[\/ ])(cc|gcc|clang|cmake|ninja)( |$)' | grep -v grep | grep -v run-checks)
if [ -n "$busy" ]; then
    echo "refused: another heavy job or build is running:"
    echo "$busy"
    exit 2
fi

echo "== build gtk (C)"
if ! make -C shell/spike/gtk > "$OUT/build-gtk.log" 2>&1; then
    echo "gtk build failed, see $OUT/build-gtk.log"; exit 1
fi

echo "== build gtk-rs (Rust, locked, offline)"
if ! (cd shell/spike/gtk-rs && cargo build --release --locked --offline --target-dir gtk-rs-build) > "$OUT/build-gtk-rs.log" 2>&1; then
    echo "gtk-rs build failed, see $OUT/build-gtk-rs.log"; exit 1
fi

echo "== linked libraries (must be the shared Debian GTK libraries)"
BIN=shell/spike/gtk-rs/gtk-rs-build/release/spike-gtk-rs
ldd "$BIN" > "$OUT/gtk-rs-ldd.txt" 2>&1
grep -E 'libgtk-4|libgtk4-layer-shell|libglib-2' "$OUT/gtk-rs-ldd.txt" || echo "warning: GTK libraries not listed by ldd"
if ldd "$BIN" | grep -q 'not found'; then
    echo "a shared library is missing"; exit 1
fi

echo "== gates G6 (four edges), gtk and gtk-rs"
python3 shell/spike/harness/spike_harness.py --candidates gtk,gtk-rs --edges --out "$OUT/edges" || exit 1
if grep -q '"ok": false' "$OUT"/edges/*-edges.json; then
    echo "G6 failed on at least one edge; not measuring"; exit 1
fi

echo "== final-quality measurements, gtk and gtk-rs"
python3 shell/spike/harness/spike_harness.py --candidates gtk,gtk-rs --startup-runs 20 --repeats 5 --idle-seconds 30 --out "$OUT/final" || exit 1

for c in gtk gtk-rs; do
    if grep -q '"non_final": true' "$OUT/final/$c.json" 2>/dev/null; then
        echo "$c: NON-FINAL (a heavy job was seen); rerun when the box is quiet"
    fi
done
echo "results: $OUT"
echo "run-checks end $(date '+%Y-%m-%d %H:%M:%S %Z')"
