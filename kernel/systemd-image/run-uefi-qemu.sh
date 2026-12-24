#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot the systemd UEFI guest image in QEMU: q35, TCG, OVMF (pflash), systemd-boot, i6300esb.
# Test runs never modify the base image: each run gets a qcow2 overlay and its own OVMF_VARS copy
# in work/run-*/ (deleted afterwards unless KEEP_RUN=1). Serial console goes to QEMU_LOG.
# Usage: run-uefi-qemu.sh [--extra-units DIR] [image]   (default image work/wcos-systemd.img)
# --extra-units DIR (or WCOS_EXTRA_UNITS=DIR): test-only guest-unit injection for this boot only.
#   DIR is laid out like the guest root (e.g. usr/local/sbin/mytest, etc/systemd/system/mytest.service).
#   It is packed into a small ext4 disk in the run dir and attached as a read-only virtio disk with
#   serial "wcosextra"; the guest helper wcos-extra-units.service copies it in and starts the units.
#   Without the option no disk is attached and the helper is a no-op. The base image is never modified.
# Env: QEMU_LOG (default work/serial.log), QEMU_TIMEOUT (s, default 900), QEMU_SMP (default 4),
#      QEMU_MEM (default 2G; the ramoops address assumes 2G), QEMU_REBOOT=1 keeps a guest reboot
#      inside the same QEMU process (pstore test), QEMU_EXTRA (extra args), QEMU_ACCEL (default tcg)
#      QEMU_STALL_SECS=N (default 0 = off): if the serial log has not grown for N s, dump the CPU
#      state to "$QEMU_LOG.stall" via a private HMP socket and send system_reset (at most
#      QEMU_STALL_MAX times, default 3). Added after one rare post-watchdog-reset boot stall under TCG.
# Every run also writes "$QEMU_LOG.host" if the host paused, or the serial log was quiet for 15 s (host-watch.py).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
EXTRA_UNITS="${WCOS_EXTRA_UNITS:-}"
if [ "${1:-}" = --extra-units ]; then
  [ $# -ge 2 ] || { echo "--extra-units needs a directory"; exit 2; }
  EXTRA_UNITS="$2"; shift 2
fi
IMG="$(realpath "${1:-$WORK/wcos-systemd.img}")"
[ -e "$IMG" ] || { echo "no image at $IMG (run build-image.sh)"; exit 1; }
LOG="${QEMU_LOG:-$WORK/serial.log}"
mkdir -p "$(dirname "$LOG")"
if [ "${WCOS_LOG_LOCKED:-0}" != 1 ] && command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $LOG.lock..." >&2; flock 9; }
fi
CODE=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
RUN="$WORK/run-$(date +%Y%m%d-%H%M%S)-$$"; mkdir -p "$RUN"
WATCHER=""; HOSTWATCH=""
cleanup() { [ -z "$WATCHER" ] || kill "$WATCHER" 2>/dev/null || true; [ -z "$HOSTWATCH" ] || kill "$HOSTWATCH" 2>/dev/null || true; [ "${KEEP_RUN:-0}" = 1 ] || rm -rf "$RUN"; }
trap cleanup EXIT
cp "$VARS" "$RUN/OVMF_VARS_4M.fd"
qemu-img create -q -f qcow2 -b "$IMG" -F raw "$RUN/overlay.qcow2"
EXTRADRIVE=""
if [ -n "$EXTRA_UNITS" ]; then
  [ -d "$EXTRA_UNITS" ] || { echo "--extra-units: not a directory: $EXTRA_UNITS"; exit 2; }
  # reject paths the guest helper would refuse, and links pointing outside DIR
  if (cd "$EXTRA_UNITS" && find . -mindepth 1 | grep -Eq '(^|/)\.\.(/|$)'); then echo "bad path"; exit 2; fi
  kb=$(du -sk "$EXTRA_UNITS" | cut -f1); mb=$(( kb / 1024 + 8 )); [ $mb -ge 8 ] || mb=8
  truncate -s "${mb}M" "$RUN/extra-units.img"
  /sbin/mkfs.ext4 -q -F -L WCOSEXTRA -d "$EXTRA_UNITS" "$RUN/extra-units.img"
  EXTRADRIVE="-drive file=$RUN/extra-units.img,if=none,id=wcosextra,format=raw,readonly=on -device virtio-blk-pci,drive=wcosextra,serial=wcosextra"
  echo "extra units from $EXTRA_UNITS (${mb}M disk, serial wcosextra)" >&2
fi
NOREBOOT="-no-reboot"; [ "${QEMU_REBOOT:-0}" = 1 ] && NOREBOOT=""
STALL="${QEMU_STALL_SECS:-0}"; MON="-monitor none"
[ "$STALL" -gt 0 ] && MON="-monitor unix:$RUN/mon.sock,server,nowait"
: > "$LOG"
echo "booting $IMG (UEFI, accel=${QEMU_ACCEL:-tcg}, smp=${QEMU_SMP:-4}), serial log: $LOG" >&2
if [ "$STALL" -gt 0 ]; then
  rm -f "$LOG.stall"
  python3 "$HERE/stall-watch.py" "$RUN/mon.sock" "$LOG" "$STALL" "${QEMU_STALL_MAX:-3}" "$LOG.stall" &
  WATCHER=$!
fi
# Host-side record of odd moments (machine paused, QEMU blocked or spinning), so a guest stall can be explained.
rm -f "$LOG.host"; SOCK=""; [ "$STALL" -gt 0 ] && SOCK="$RUN/mon.sock"
python3 "$HERE/host-watch.py" "$RUN/overlay.qcow2" "$LOG" "$LOG.host" ${SOCK:+"$SOCK"} &
HOSTWATCH=$!
# shellcheck disable=SC2086
timeout "${QEMU_TIMEOUT:-900}" qemu-system-x86_64 \
  -machine q35,accel="${QEMU_ACCEL:-tcg}" -cpu max -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-2G}" \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$CODE" \
  -drive if=pflash,format=raw,unit=1,file="$RUN/OVMF_VARS_4M.fd" \
  -drive file="$RUN/overlay.qcow2",if=virtio,format=qcow2 \
  -device i6300esb -nic none \
  $EXTRADRIVE \
  -nographic $MON -serial file:"$LOG" $NOREBOOT ${QEMU_EXTRA:-} < /dev/null
