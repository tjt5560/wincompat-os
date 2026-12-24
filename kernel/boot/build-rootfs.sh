#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS Wine guest root filesystem: Debian trixie (amd64 + i386 multiarch) with the
# distribution's Wine 10 packages, Xvfb and screenshot tools, plus the WCOS guest test init.
# The Wine checks run as the unprivileged account wcos-app (uid 1001), see install-guest.sh.
# Output: kernel/boot/work/rootfs-wine.ext4 (git-ignored). Needs sudo (mmdebstrap --mode=root).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; DIR="$WORK/rootfs-wine"; IMG="$WORK/rootfs-wine.ext4"
"$ROOT/compat/apps/fetch-apps.sh"
# python3-dbus-next + dbus-daemon/dbus-system-bus-common: Security's org.wcos.Security1 broker (scan hook)
PKGS="mount,util-linux,wine,wine64,wine32:i386,xvfb,x11-apps,x11-utils,netpbm,procps,kmod,psmisc,coreutils,ca-certificates,fonts-dejavu-core,python3-dbus-next,dbus-daemon,dbus-system-bus-common"
start=$(date +%s)
if [ ! -f "$DIR/.complete" ]; then
  sudo rm -rf "$DIR"
  sudo mmdebstrap --mode=root --variant=apt --architectures=amd64,i386 \
    --include="$PKGS" --aptopt='APT::Install-Recommends "false"' \
    --customize-hook='rm -rf "$1"/var/cache/apt/archives/*.deb "$1"/var/lib/apt/lists/*' \
    trixie "$DIR" http://deb.debian.org/debian
  sudo touch "$DIR/.complete"
fi
"$HERE/ensure-pkgs.sh" "$DIR" "$PKGS"   # packages added since the cached tree was made
WORK="$WORK" "$HERE/install-guest.sh" "$DIR"   # guest init, tests, apps, wcos-app account (uid 1001)
[ "${WCOS_SKIP_WINE_TEMPLATE:-0}" = 1 ] || "$HERE/build-wine-prefix-template.sh" "$DIR"
# sparse image: fixed headroom for the Wine prefix, installs and test data
SIZE_MB=$(( $(sudo du -sm "$DIR" | cut -f1) + ${ROOTFS_HEADROOM_MB:-6144} ))
rm -f "$IMG"
truncate -s "${SIZE_MB}M" "$IMG"
sudo mkfs.ext4 -q -F -L wcosroot -d "$DIR" "$IMG"
sudo chown "$(id -u):$(id -g)" "$IMG"
echo "rootfs: $IMG (${SIZE_MB} MB, wine $(sudo chroot "$DIR" wine --version 2>/dev/null || echo '?')) in $(( $(date +%s) - start ))s"
