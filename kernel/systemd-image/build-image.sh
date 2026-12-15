#!/usr/bin/env bash
# Build the WCOS systemd UEFI guest image: Debian (official mirror) + systemd/udev as PID 1,
# systemd-boot on a GPT ESP, our own kernel (kernel/boot/work/bzImage-wcos, built-in drivers,
# no initramfs, no modules), i6300esb hardware watchdog via systemd, ramoops/pstore, two
# test units (wcos-heartbeat.service, wcos-selftest.service), the app slice wcos.slice and the
# wcos-app account (uid 1001), the boot firewall unit (wcos-firewall.service, Security's wcos_fw
# and policy from security/firewall/) and Security's scan broker files.
# Output: work/wcos-systemd.img (raw GPT, sparse). Needs sudo (mmdebstrap --mode=root, mkfs -d).
# Env: KERNEL (bzImage), DEBIAN_SUITE (default trixie = current Debian stable), MIRROR,
#      ESP_MB (default 128), ROOT_MB (default 1536), REBUILD_ROOTFS=1 to rerun mmdebstrap,
#      KEEP_ROOTFS=0 to delete the unpacked rootfs dir after the image is made (default: keep),
#      FW_POLICY (default security/firewall/examples/default-allow.toml).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; DIR="$WORK/rootfs"; CACHE="$WORK/apt-cache"; IMG="$WORK/wcos-systemd.img"
KERNEL="${KERNEL:-$ROOT/kernel/boot/work/bzImage-wcos}"
SUITE="${DEBIAN_SUITE:-trixie}"; MIRROR="${MIRROR:-http://deb.debian.org/debian}"
ESP_MB="${ESP_MB:-128}"; ROOT_MB="${ROOT_MB:-1536}"
# Fixed GPT partition UUIDs: the loader entry uses root=PARTUUID=, fstab uses both.
ESP_UUID="c12a7328-0000-4000-8000-00000000e5b0"
ROOT_UUID="4f68bce3-0000-4000-8000-0000000000a1"
# ramoops: 1 MiB reserved at 1.5 GiB (inside q35's low RAM with -m 2G, clear of OVMF's
# allocations near the top of low RAM). Keep in sync with README.md.
RAMOOPS_ADDR="0x60000000"; RAMOOPS_SIZE="0x100000"
CMDLINE="console=ttyS0,115200 root=PARTUUID=$ROOT_UUID rootfstype=ext4 rw rootwait panic=5 loglevel=4 memmap=1M\$$RAMOOPS_ADDR ramoops.mem_address=$RAMOOPS_ADDR ramoops.mem_size=$RAMOOPS_SIZE ramoops.record_size=0x20000 ramoops.ecc=1 pstore.backend=ramoops"
TOTAL_MB=$(( 1 + ESP_MB + ROOT_MB + 1 ))
[ "$TOTAL_MB" -le 3072 ] || { echo "image would be ${TOTAL_MB} MB (> 3 GB limit)"; exit 1; }
[ -e "$KERNEL" ] || { echo "no kernel at $KERNEL (run kernel/boot/build-kernel.sh)"; exit 1; }
PKGS="systemd,systemd-sysv,udev,systemd-boot-efi,dbus,util-linux,mount,procps,kmod,iproute2,e2fsprogs,fdisk,dosfstools,mtools,nftables,python3,python3-dbus-next,dbus-daemon"
mkdir -p "$WORK" "$CACHE"
start=$(date +%s)

# 1) rootfs (cached; downloaded .debs cached in work/apt-cache so rebuilds don't refetch)
# The package list is recorded in .complete; a changed list reruns mmdebstrap.
if [ "${REBUILD_ROOTFS:-0}" = 1 ] || [ ! -f "$DIR/.complete" ] || [ "$(sudo cat "$DIR/.complete")" != "$PKGS" ]; then
  sudo rm -rf "$DIR"
  sudo mmdebstrap --mode=root --variant=apt --include="$PKGS" \
    --aptopt='APT::Install-Recommends "false"' \
    --skip=download/empty --skip=essential/unlink \
    --setup-hook='mkdir -p "$1"/var/cache/apt/archives/' \
    --setup-hook="sync-in $CACHE /var/cache/apt/archives/" \
    --customize-hook="sync-out /var/cache/apt/archives $CACHE" \
    --customize-hook='rm -f "$1"/var/cache/apt/archives/*.deb "$1"/var/cache/apt/*.bin; rm -rf "$1"/var/lib/apt/lists/*' \
    "$SUITE" "$DIR" "$MIRROR"
  echo "$PKGS" | sudo tee "$DIR/.complete" >/dev/null
fi
echo "rootfs ready in $(( $(date +%s) - start ))s ($(sudo du -sm "$DIR" | cut -f1) MB)"

# 2) guest configuration (idempotent)
S="$HERE/guest"
sudo install -d "$DIR/efi" "$DIR/var/lib/wcos" "$DIR/etc/systemd/system.conf.d"
echo wcos | sudo tee "$DIR/etc/hostname" >/dev/null
sudo tee "$DIR/etc/fstab" >/dev/null <<EOF
PARTUUID=$ROOT_UUID / ext4 rw,errors=remount-ro 0 1
PARTUUID=$ESP_UUID /efi vfat umask=0077,nofail 0 2
EOF
sudo install -m 0644 "$S/10-wcos-watchdog.conf" "$DIR/etc/systemd/system.conf.d/"
sudo install -m 0644 "$S/wcos-heartbeat.service" "$S/wcos-selftest.service" "$DIR/etc/systemd/system/"
sudo install -m 0755 "$S/wcos-selftest" "$DIR/usr/local/sbin/wcos-selftest"
# app slice, app account, boot firewall (Phase 1 exits 2-4)
sudo install -d "$DIR/usr/libexec/wcos" "$DIR/usr/lib/wcos" "$DIR/etc/wcos" \
  "$DIR/etc/systemd/system/systemd-networkd.service.d"
sudo install -m 0644 "$S/wcos.slice" "$S/wcos-firewall.service" "$DIR/etc/systemd/system/"
sudo install -m 0644 "$S/10-wcos-firewall-required.conf" "$DIR/etc/systemd/system/systemd-networkd.service.d/"
sudo install -m 0644 "$S/wcos-app.sysusers.conf" "$DIR/usr/lib/sysusers.d/wcos-app.conf"
sudo install -m 0644 "$S/wcos.tmpfiles.conf" "$DIR/usr/lib/tmpfiles.d/wcos.conf"
sudo install -m 0644 "$S/firewall-last-resort.nft" "$DIR/usr/lib/wcos/"
sudo install -m 0755 "$S/wcos-firewall-boot" "$DIR/usr/libexec/wcos/"
# Security's firewall tool and policy, copied unchanged (owned by Security, security/firewall/)
sudo install -m 0755 "$ROOT/security/firewall/wcos_fw.py" "$DIR/usr/libexec/wcos/"
sudo install -m 0644 "$ROOT/security/firewall/fw_policy.py" "$DIR/usr/libexec/wcos/"
sudo install -m 0644 "${FW_POLICY:-$ROOT/security/firewall/examples/default-allow.toml}" "$DIR/etc/wcos/firewall.toml"
# Security's scan broker (bus-activated, so the unit is not enabled), copied unchanged
"$ROOT/kernel/boot/install-security.sh" "$DIR"
sudo chroot "$DIR" systemd-sysusers
sudo chroot "$DIR" systemctl enable wcos-heartbeat.service wcos-selftest.service wcos-firewall.service
sudo chroot "$DIR" systemctl mask apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
sudo rm -f "$DIR/etc/machine-id"; sudo touch "$DIR/etc/machine-id"   # fresh id on each boot of the base image

# 3) ESP (vfat) with systemd-boot as the removable-media loader, the kernel and a
#    boot-counting loader entry (wcos+3.conf: 3 tries, for ADR-0004 A/B rollback later)
T="$DIR/tmp/wcos-esp"; sudo rm -rf "$T"; sudo install -d "$T"
sudo cp -L "$KERNEL" "$T/bzImage-wcos"
SDBOOT=/usr/lib/systemd/boot/efi/systemd-bootx64.efi
printf 'default wcos*\ntimeout 0\neditor no\n' | sudo tee "$T/loader.conf" >/dev/null
sudo tee "$T/wcos+3.conf" >/dev/null <<EOF
title   WCOS (Linux $(cat "$ROOT/kernel/boot/work/VERSION" 2>/dev/null || echo 7.3.9) + systemd)
version wcos
linux   /EFI/wcos/bzImage-wcos
options $CMDLINE
EOF
sudo truncate -s "${ESP_MB}M" "$T/esp.img"
sudo chroot "$DIR" sh -euc '
  cd /tmp/wcos-esp
  mkfs.vfat -F 32 -n ESP esp.img >/dev/null
  export MTOOLS_SKIP_CHECK=1
  mmd -i esp.img ::/EFI ::/EFI/BOOT ::/EFI/systemd ::/EFI/wcos ::/loader ::/loader/entries
  mcopy -i esp.img '"$SDBOOT"' ::/EFI/BOOT/BOOTX64.EFI
  mcopy -i esp.img '"$SDBOOT"' ::/EFI/systemd/systemd-bootx64.efi
  mcopy -i esp.img bzImage-wcos ::/EFI/wcos/bzImage-wcos
  mcopy -i esp.img loader.conf ::/loader/loader.conf
  mcopy -i esp.img "wcos+3.conf" "::/loader/entries/wcos+3.conf"
  mdir -i esp.img -/ ::'
sudo mv "$T/esp.img" "$WORK/esp.part"; sudo rm -rf "$T"

# 4) root ext4 from the rootfs dir
sudo rm -f "$WORK/root.part"; sudo truncate -s "${ROOT_MB}M" "$WORK/root.part"
sudo mkfs.ext4 -q -F -L wcosroot -d "$DIR" "$WORK/root.part"

# 5) GPT disk: 1 MiB, ESP, root (x86-64 root type from the discoverable partitions spec), 1 MiB.
#    sfdisk comes from the guest rootfs (the host has no partitioning tools).
rm -f "$IMG"; truncate -s "${TOTAL_MB}M" "$IMG"
sudo mkdir -p "$DIR/tmp/wcos-gpt"; sudo mv "$IMG" "$DIR/tmp/wcos-gpt/disk.img"
sudo chroot "$DIR" sfdisk -q /tmp/wcos-gpt/disk.img <<EOF
label: gpt
unit: sectors
first-lba: 2048
start=2048, size=$((ESP_MB*2048)), type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=$ESP_UUID, name="ESP"
start=$((2048+ESP_MB*2048)), size=$((ROOT_MB*2048)), type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, uuid=$ROOT_UUID, name="root-x86-64"
EOF
sudo chroot "$DIR" sfdisk -l /tmp/wcos-gpt/disk.img | sed 's/^/  /'
sudo mv "$DIR/tmp/wcos-gpt/disk.img" "$IMG"; sudo rmdir "$DIR/tmp/wcos-gpt"
sudo dd if="$WORK/esp.part" of="$IMG" bs=1M seek=1 conv=notrunc,sparse status=none
sudo dd if="$WORK/root.part" of="$IMG" bs=1M seek=$((1+ESP_MB)) conv=notrunc,sparse status=none
sudo rm -f "$WORK/esp.part" "$WORK/root.part"
sudo chown "$(id -u):$(id -g)" "$IMG"
if [ "${KEEP_ROOTFS:-1}" != 1 ]; then sudo rm -rf "$DIR"; fi
echo "image: $IMG (${TOTAL_MB} MB apparent, $(du -sm "$IMG" | cut -f1) MB on disk), work/ total $(sudo du -sm "$WORK" | cut -f1) MB, built in $(( $(date +%s) - start ))s"
echo "cmdline: $CMDLINE"
