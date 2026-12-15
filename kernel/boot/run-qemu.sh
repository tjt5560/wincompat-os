#!/usr/bin/env bash
# Boot a kernel + the WCOS initramfs in QEMU, serial console on stdio.
# Usage: run-qemu.sh [kernel-image]   (default: work/bzImage-wcos, else work/vmlinuz-distro)
# Env: QEMU_TIMEOUT (seconds, default 300), QEMU_MEM (default 512M), QEMU_SMP (vCPUs, default 4:
#      boots are always multi-CPU so SMP/locking bugs show up in smoke, not later)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
K="${1:-}"
if [ -z "$K" ]; then
  if [ -e "$WORK/bzImage-wcos" ]; then K="$WORK/bzImage-wcos"; else K="$WORK/vmlinuz-distro"; fi
fi
[ -e "$K" ] || { echo "no kernel image (run build-kernel.sh or fetch-distro-kernel.sh)"; exit 1; }
ACCEL="tcg"; [ -w /dev/kvm ] && ACCEL="kvm"
echo "booting $K with accel=$ACCEL" >&2
exec timeout "${QEMU_TIMEOUT:-300}" qemu-system-x86_64 -machine q35,accel=$ACCEL -cpu max -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-512M}" \
  -nographic -no-reboot -kernel "$K" -initrd "$WORK/initramfs.cpio.gz" \
  -append "console=ttyS0 panic=-1 loglevel=4"
