#!/usr/bin/env bash
# Phase 3 desktop tests on the 60 fps reference: the test PC, with the desktop image in a virtual machine using hardware
# virtualisation. Claim a slot in docs/pc-runner/QUEUE.md first. Run it from a checkout of the commit under test:
#     testing/smoke/desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]
# An image too big to copy in one piece: zstd it, split -b 90M, and on the other side: cat parts* | zstd -d > IMAGE
# Each test's output is saved as it goes, and everything is packed into one archive to copy back, pass or fail.
# To try accelerated graphics: WCOS_TEST_DISPLAY="-vga none -device virtio-gpu-gl-pci -display egl-headless"
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
IMAGE=${1:?usage: desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]} WANT=${2:?the image\'s SHA-256 is missing}
OUT=${3:-$PWD/testing/results/desktop-reference/$(date +%Y%m%d-%H%M%S)}
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then echo "DESKTOP-REFERENCE: FAIL (/dev/kvm isn't usable)"; exit 1; fi
echo "$WANT  $IMAGE" | sha256sum -c --quiet || { echo "DESKTOP-REFERENCE: FAIL (wrong image)"; exit 1; }
mkdir -p "$OUT"
{
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "changed files: $(git status --porcelain --untracked-files=no 2>/dev/null | wc -l)"
  echo "image: $WANT"; echo "kernel: $(uname -r)"; qemu-system-x86_64 --version | head -1
  grep -m1 'model name' /proc/cpuinfo; echo "cpus: $(nproc)"; grep MemTotal /proc/meminfo
  echo "render nodes: $(find /dev/dri -name 'renderD*' 2>/dev/null | tr '\n' ' ')"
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
run picture python3 testing/smoke/desktop_screenshot.py --image "$IMAGE"
for i in 1 2 3; do run "themes-scroll-$i" python3 testing/smoke/shell_live.py --image "$IMAGE" --reference; done
run window python3 testing/smoke/desktop_window.py --image "$IMAGE"
if [ -n "$failed" ]; then echo "DESKTOP-REFERENCE: FAIL ($failed )"; else echo "DESKTOP-REFERENCE: PASS"; fi | tee -a "$OUT/summary.txt"
find testing/results -newer "$OUT/.start" -type f ! -name '*.ppm' ! -path "*/desktop-reference/*" -print0 |
  tar -czf "$OUT/results.tgz" --null -T - -C "$OUT" machine.txt summary.txt
echo "copy back: $OUT/results.tgz"
[ -z "$failed" ]
