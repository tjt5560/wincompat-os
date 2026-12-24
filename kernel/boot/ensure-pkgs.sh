#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Install packages missing from an existing rootfs tree (idempotent). build-rootfs.sh keeps a cached
# tree (marked .complete) and skips mmdebstrap, so packages added to PKGS later are installed here.
# Usage: ensure-pkgs.sh ROOTFS_DIR "pkg1,pkg2,..."   (Debian names, arch qualifiers allowed). Needs sudo.
set -euo pipefail
D="${1:?usage: ensure-pkgs.sh ROOTFS_DIR PKGS}"; PKGS="${2:?usage: ensure-pkgs.sh ROOTFS_DIR PKGS}"
missing=""
for p in ${PKGS//,/ }; do
  st=$(sudo chroot "$D" dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null || true)
  [ "$st" = installed ] || missing="$missing $p"
done
if [ -z "$missing" ]; then echo "ensure-pkgs: all packages present"; exit 0; fi
echo "ensure-pkgs: installing:$missing"
cleanup() {
  sudo rm -f "$D/usr/sbin/policy-rc.d"
  if [ -e "$D/etc/resolv.conf.wcos-saved" ]; then sudo mv -f "$D/etc/resolv.conf.wcos-saved" "$D/etc/resolv.conf"; else sudo rm -f "$D/etc/resolv.conf"; fi
  sudo umount "$D/proc" 2>/dev/null || true
}
trap cleanup EXIT
sudo mount -t proc proc "$D/proc"
# no daemons start inside the chroot; host DNS only for the duration of the install
printf '#!/bin/sh\nexit 101\n' | sudo tee "$D/usr/sbin/policy-rc.d" >/dev/null; sudo chmod 0755 "$D/usr/sbin/policy-rc.d"
if [ -e "$D/etc/resolv.conf" ] || [ -L "$D/etc/resolv.conf" ]; then sudo mv -f "$D/etc/resolv.conf" "$D/etc/resolv.conf.wcos-saved"; fi
sudo cp -L /etc/resolv.conf "$D/etc/resolv.conf"
sudo chroot "$D" apt-get -q update
# shellcheck disable=SC2086
sudo chroot "$D" env DEBIAN_FRONTEND=noninteractive apt-get -q install -y --no-install-recommends $missing
sudo chroot "$D" apt-get clean
sudo rm -rf "$D"/var/lib/apt/lists/* "$D"/var/cache/apt/*.bin
echo "ensure-pkgs: done"
