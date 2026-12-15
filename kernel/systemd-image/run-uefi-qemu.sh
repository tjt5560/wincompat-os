#!/usr/bin/env bash
# Boot the systemd UEFI guest image in QEMU: q35, TCG, OVMF (pflash), systemd-boot, i6300esb.
# Test runs never modify the base image: each run gets a qcow2 overlay and its own OVMF_VARS copy
# in work/run-*/ (deleted afterwards unless KEEP_RUN=1). Serial console goes to QEMU_LOG.
# Usage: run-uefi-qemu.sh [image]   (default work/wcos-systemd.img)
# Env: QEMU_LOG (default work/serial.log), QEMU_TIMEOUT (s, default 900), QEMU_SMP (default 4),
#      QEMU_MEM (default 2G; the ramoops address assumes 2G), QEMU_REBOOT=1 keeps a guest reboot
#      inside the same QEMU process (pstore test), QEMU_EXTRA (extra args), QEMU_ACCEL (default tcg)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
IMG="$(realpath "${1:-$WORK/wcos-systemd.img}")"
[ -e "$IMG" ] || { echo "no image at $IMG (run build-image.sh)"; exit 1; }
LOG="${QEMU_LOG:-$WORK/serial.log}"
CODE=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
RUN="$WORK/run-$(date +%Y%m%d-%H%M%S)-$$"; mkdir -p "$RUN"
[ "${KEEP_RUN:-0}" = 1 ] || trap 'rm -rf "$RUN"' EXIT
cp "$VARS" "$RUN/OVMF_VARS_4M.fd"
qemu-img create -q -f qcow2 -b "$IMG" -F raw "$RUN/overlay.qcow2"
NOREBOOT="-no-reboot"; [ "${QEMU_REBOOT:-0}" = 1 ] && NOREBOOT=""
: > "$LOG"
echo "booting $IMG (UEFI, accel=${QEMU_ACCEL:-tcg}, smp=${QEMU_SMP:-4}), serial log: $LOG" >&2
# shellcheck disable=SC2086
timeout "${QEMU_TIMEOUT:-900}" qemu-system-x86_64 \
  -machine q35,accel="${QEMU_ACCEL:-tcg}" -cpu max -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-2G}" \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$CODE" \
  -drive if=pflash,format=raw,unit=1,file="$RUN/OVMF_VARS_4M.fd" \
  -drive file="$RUN/overlay.qcow2",if=virtio,format=qcow2 \
  -device i6300esb -nic none \
  -nographic -monitor none -serial file:"$LOG" $NOREBOOT ${QEMU_EXTRA:-} < /dev/null
