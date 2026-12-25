#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot ONE guest for the firewall check. Needs the box QEMU slot (docs/WORKBOARD.md); refuses if any qemu-system runs.
# QEMU user-mode networking gives the guest eth0 (10.0.2.15, gateway 10.0.2.2); host UDP 127.0.0.1:47123 is
# forwarded to guest port 6000 so a real unsolicited inbound datagram reaches the input hook.
# QEMU_ACCEL picks the accelerator (default tcg), like kernel/systemd-image/run-uefi-qemu.sh.
# Exit: 0 pass, 1 failed or incomplete, 2 unsafe args, 3 another qemu-system is running, 77 cannot run here (see README.md).
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "boot.sh: unexpected arguments" >&2
  exit 2
fi
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

ACCEL=${QEMU_ACCEL:-tcg}
case "$ACCEL" in
  tcg|kvm) ;;
  *)
    echo "boot.sh: invalid QEMU_ACCEL (expected tcg or kvm)" >&2
    exit 2
    ;;
esac

if [ "${WCOS_KERNEL+x}" = "x" ]; then
  _fw_reject_unsafe_path "$WCOS_KERNEL" "WCOS_KERNEL"
else
  _fw_reject_unsafe_path "$KERNEL" "KERNEL" 1
fi
_fw_reject_unsafe_path "$WORK/bzImage.copy" "bzImage.copy"
_fw_reject_unsafe_path "$WORK/initramfs-fw.cpio.gz" "initramfs-fw.cpio.gz"
_fw_reject_unsafe_path "$WORK/qemu-fw.log" "qemu-fw.log"

SENDER=""
cleanup() {
  if [ -n "$SENDER" ]; then
    kill "$SENDER" 2>/dev/null || true
    wait "$SENDER" 2>/dev/null || true
    SENDER=""
  fi
}
trap cleanup EXIT INT TERM

bash "$HERE/preflight.sh" || exit $?
bash "$HERE/build.sh" || exit $?
if [ ! -f "$KERNEL" ] || [ -p "$KERNEL" ] || [ -S "$KERNEL" ] || [ -b "$KERNEL" ] || [ -c "$KERNEL" ]; then
  echo "boot.sh: kernel is not a regular file: $KERNEL" >&2
  exit 2
fi
mkdir -p "$WORK"
chmod 700 "$WORK"
cp -L -- "$KERNEL" "$WORK/bzImage.copy"        # the kernel is copied; nothing under kernel/ is touched
chmod 600 "$WORK/bzImage.copy"
echo "kernel: $KERNEL"
echo "kernel sha256:    $(sha256sum "$WORK/bzImage.copy" | cut -d' ' -f1)"
echo "initramfs sha256: $(sha256sum "$WORK/initramfs-fw.cpio.gz" | cut -d' ' -f1)"
python3 - <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + 150
while time.time() < end:
    s.sendto(b"wcos-fw-inbound-probe", ("127.0.0.1", 47123)); time.sleep(0.5)
PY
SENDER=$!
date
echo "booting $WORK/bzImage.copy + initramfs-fw.cpio.gz (direct kernel, accel=${ACCEL}, smp=4)"
qemu_rc=0
timeout 400 qemu-system-x86_64 -machine q35,accel="${ACCEL}" -cpu max -smp 4 -m 512M -nographic -no-reboot \
  -kernel "$WORK/bzImage.copy" -initrd "$WORK/initramfs-fw.cpio.gz" \
  -netdev user,id=n0,hostfwd=udp:127.0.0.1:47123-:6000 -device virtio-net-pci,netdev=n0 \
  -append 'console=ttyS0 panic=-1 loglevel=4' > "$WORK/qemu-fw.log" 2>&1 < /dev/null || qemu_rc=$?
echo "qemu rc=$qemu_rc"; date
cleanup
head -c 16777216 -- "$WORK/qemu-fw.log" | tr -d '\r' | grep -a -E 'FWCHECK|^    ' || true
bash "$HERE/parse-result.sh" "$WORK/qemu-fw.log"
