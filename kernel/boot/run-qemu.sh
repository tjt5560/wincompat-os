#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot a kernel + the WCOS initramfs in QEMU, serial console on stdio.
# Usage: run-qemu.sh [kernel-image]   (default: work/bzImage-wcos, else work/vmlinuz-distro)
# Env: INITRD (default work/initramfs.cpio.gz; work/initramfs-distro.cpio.gz for vmlinuz-distro),
#      QEMU_TIMEOUT (seconds, default 300), QEMU_MEM (default 512M), QEMU_ACCEL (default: kvm if /dev/kvm writable else tcg),
#      QEMU_SMP (vCPUs, default 4:
#      boots are always multi-CPU so SMP/locking bugs show up in smoke, not later)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
K="${1:-}"
if [ -z "$K" ]; then
  if [ -e "$WORK/bzImage-wcos" ]; then K="$WORK/bzImage-wcos"; else K="$WORK/vmlinuz-distro"; fi
fi
[ -e "$K" ] || { echo "no kernel image (run build-kernel.sh or fetch-distro-kernel.sh)"; exit 1; }
# initrd: INITRD overrides; the Debian test kernel gets its own image (with its matched binfmt_misc.ko)
if [ -z "${INITRD:-}" ]; then
  INITRD="$WORK/initramfs.cpio.gz"
  [ "$(basename "$K")" = vmlinuz-distro ] && INITRD="$WORK/initramfs-distro.cpio.gz"
fi
[ -e "$INITRD" ] || { echo "no initramfs $INITRD (run build-initramfs.sh)"; exit 1; }
echo "initrd $INITRD sha256 $(sha256sum "$INITRD" | cut -d' ' -f1)" >&2
if [ -n "${QEMU_ACCEL:-}" ]; then ACCEL="$QEMU_ACCEL"; else ACCEL="tcg"; [ -w /dev/kvm ] && ACCEL="kvm"; fi
echo "booting $K with accel=$ACCEL" >&2
exec timeout "${QEMU_TIMEOUT:-300}" qemu-system-x86_64 -machine q35,accel="$ACCEL" -cpu max -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-512M}" \
  -nographic -no-reboot -kernel "$K" -initrd "$INITRD" \
  -append "console=ttyS0 panic=-1 loglevel=4"
