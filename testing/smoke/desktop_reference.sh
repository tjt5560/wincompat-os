#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Phase 3 desktop tests on the 60 fps reference: the test PC, with the desktop image in a virtual machine using hardware
# virtualisation. Claim a slot in docs/pc-runner/QUEUE.md first. Run it from a checkout of the commit under test:
#     testing/smoke/desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]
# An image too big to copy in one piece: zstd it, split -b 90M, and on the other side: cat parts* | zstd -d > IMAGE
# Each test's output is saved as it goes, and everything is packed into one archive to copy back, pass or fail.
# To try accelerated graphics: WCOS_TEST_DISPLAY="-vga none -device virtio-gpu-gl-pci -display egl-headless"
set -uo pipefail
CALLER_PWD=$PWD
RAW_IMAGE=${1:?usage: desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]}
WANT=${2:?the image\'s SHA-256 is missing}
RAW_OUT=${3:-}
REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd) || exit 2

resolve_from_caller() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *)  printf '%s/%s\n' "$CALLER_PWD" "$1" ;;
  esac
}

IMAGE=$(resolve_from_caller "$RAW_IMAGE")
if [ -n "$RAW_OUT" ]; then
  OUT=$(resolve_from_caller "$RAW_OUT")
else
  OUT="$REPO_ROOT/testing/results/desktop-reference/$(date +%Y%m%d-%H%M%S)"
fi

cd "$REPO_ROOT" || exit 2

KVM_DEV=${WCOS_KVM_DEVICE:-/dev/kvm}
PYTHON_BIN=${WCOS_PYTHON:-python3}

if [ ! -r "$KVM_DEV" ] || [ ! -w "$KVM_DEV" ]; then
  echo "DESKTOP-REFERENCE: FAIL ($KVM_DEV isn't usable)"
  exit 1
fi
if [[ ! "$WANT" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "DESKTOP-REFERENCE: FAIL (invalid SHA-256 argument)"
  exit 1
fi
if [ ! -f "$IMAGE" ]; then
  echo "DESKTOP-REFERENCE: FAIL (image not found: $IMAGE)"
  exit 1
fi
echo "$WANT  $IMAGE" | sha256sum -c --quiet || { echo "DESKTOP-REFERENCE: FAIL (wrong image)"; exit 1; }

mkdir -p "$OUT" testing/results
DISPLAY_CFG=${WCOS_TEST_DISPLAY:-"-vga none -device virtio-gpu-pci (default)"}
{
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "changed files: $(git status --porcelain --untracked-files=no 2>/dev/null | wc -l)"
  echo "image: $WANT"
  echo "accel: kvm"
  echo "display: $DISPLAY_CFG"
  echo "kernel: $(uname -r)"
  qemu-system-x86_64 --version 2>/dev/null | head -1 || echo "qemu: unknown"
  grep -m1 'model name' /proc/cpuinfo 2>/dev/null || true
  echo "cpus: $(nproc)"
  grep -m1 MemTotal /proc/meminfo 2>/dev/null || true
  echo "render nodes: $(find /dev/dri -name 'renderD*' 2>/dev/null | tr '\n' ' ' || true)"
} > "$OUT/machine.txt"

touch "$OUT/.start"
export QEMU_ACCEL=kvm
failed=
run() {
  name=$1; shift
  "$@" 2>&1 | tee "$OUT/$name.log"
  rc=${PIPESTATUS[0]}
  echo "$name exit=$rc" | tee -a "$OUT/summary.txt"
  [ "$rc" = 0 ] || failed="$failed $name"
}

run picture "$PYTHON_BIN" testing/smoke/desktop_screenshot.py --image "$IMAGE"
for i in 1 2 3; do
  run "themes-scroll-$i" "$PYTHON_BIN" testing/smoke/shell_live.py --image "$IMAGE" --reference
done
run window "$PYTHON_BIN" testing/smoke/desktop_window.py --image "$IMAGE"

if [ -n "$failed" ]; then
  echo "DESKTOP-REFERENCE: FAIL ($failed )"
else
  echo "DESKTOP-REFERENCE: PASS"
fi | tee -a "$OUT/summary.txt"

out_logs=()
for f in machine.txt summary.txt picture.log themes-scroll-1.log themes-scroll-2.log themes-scroll-3.log window.log; do
  [ -f "$OUT/$f" ] && out_logs+=("$f")
done

# Collect any new result files under testing/results (excluding .ppm and desktop-reference itself),
# plus machine.txt, summary.txt, and per-step .log files from $OUT.
find testing/results -newer "$OUT/.start" -type f ! -name '*.ppm' ! -path "*/desktop-reference/*" -print0 |
  tar -czf "$OUT/results.tgz" --null -T - -C "$OUT" "${out_logs[@]}"
echo "copy back: $OUT/results.tgz"
[ -z "$failed" ]
