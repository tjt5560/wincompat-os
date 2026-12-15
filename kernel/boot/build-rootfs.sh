#!/usr/bin/env bash
# Build the WCOS Wine guest root filesystem: Debian trixie (amd64 + i386 multiarch) with the
# distribution's Wine 10 packages, Xvfb and screenshot tools, plus the WCOS guest test init.
# Output: kernel/boot/work/rootfs-wine.ext4 (git-ignored). Needs sudo (mmdebstrap --mode=root).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; DIR="$WORK/rootfs-wine"; IMG="$WORK/rootfs-wine.ext4"
"$ROOT/compat/apps/fetch-apps.sh"
PKGS="mount,util-linux,wine,wine64,wine32:i386,xvfb,x11-apps,x11-utils,netpbm,procps,kmod,psmisc,coreutils,ca-certificates,fonts-dejavu-core"
start=$(date +%s)
if [ ! -f "$DIR/.complete" ]; then
  sudo rm -rf "$DIR"
  sudo mmdebstrap --mode=root --variant=apt --architectures=amd64,i386 \
    --include="$PKGS" --aptopt='APT::Install-Recommends "false"' \
    --customize-hook='rm -rf "$1"/var/cache/apt/archives/*.deb "$1"/var/lib/apt/lists/*' \
    trixie "$DIR" http://deb.debian.org/debian
  sudo touch "$DIR/.complete"
fi
sudo install -d "$DIR/opt/wcos/apps" "$DIR/results"
sudo install -m 0644 "$WORK"/apps/*.exe "$DIR/opt/wcos/apps/"
sudo install -m 0755 "$HERE/guest/wcos-guest-init" "$DIR/sbin/wcos-guest-init"
sudo install -m 0755 "$HERE/guest/wcos-wine-tests.sh" "$HERE/guest/wcos-diag.sh" "$DIR/opt/wcos/"
# Pinned app folders (portable apps unpacked by compat/apps/fetch-apps.sh into $WORK/app-cache/appdirs)
if [ -d "$WORK/app-cache/appdirs" ]; then
  sudo install -d "$DIR/opt/wcos/appdirs"
  for d in "$WORK"/app-cache/appdirs/*/; do
    case "$d" in *.part/) continue;; esac
    sudo cp -a "$d" "$DIR/opt/wcos/appdirs/"
  done
  sudo chmod -R a+rwX "$DIR/opt/wcos/appdirs"   # test image only: root runs Wine here; the systemd image keeps appdirs root-owned read-only
fi
# sparse image: fixed headroom for the Wine prefix, installs and test data
SIZE_MB=$(( $(sudo du -sm "$DIR" | cut -f1) + ${ROOTFS_HEADROOM_MB:-6144} ))
rm -f "$IMG"
truncate -s "${SIZE_MB}M" "$IMG"
sudo mkfs.ext4 -q -F -L wcosroot -d "$DIR" "$IMG"
sudo chown "$(id -u):$(id -g)" "$IMG"
echo "rootfs: $IMG (${SIZE_MB} MB, wine $(sudo chroot "$DIR" wine --version 2>/dev/null || echo '?')) in $(( $(date +%s) - start ))s"
