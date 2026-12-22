#!/usr/bin/env bash
# Adds the testing-only desktop session to a prepared Wine rootfs (docs/design-notes/DN-0002-desktop-image.md).
# Called by build-image.sh when WCOS_DESKTOP=1, after the accounts exist.
# Usage: install-desktop.sh --packages     print the extra Debian packages, comma-separated
#        install-desktop.sh ROOTFS         install, enable and check
# Env: WCOS_SHELL_BIN=<path> is installed as wcos-shell. Default: wcos-shell-placeholder, which only fills the
# screen with colours so that a screenshot test can tell a drawn screen from a blank one.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
PKGS="libpam-systemd,dbus-user-session,labwc,libegl1,libgles2,libgl1-mesa-dri,libgtk-4-1,libgtk4-layer-shell0,at-spi2-core,fonts-inter"
if [ "${1:-}" = --packages ]; then echo "$PKGS"; exit 0; fi
DIR="${1:?usage: install-desktop.sh --packages | ROOTFS}"
die() { echo "install-desktop: $*" >&2; exit 1; }
S="$ROOT/shell/session"; SHELL_BIN="${WCOS_SHELL_BIN:-$HERE/wcos-shell-placeholder}"
for f in "$S/wcos-desktop-session" "$S/labwc/rc.xml" "$S/labwc/menu.xml" "$SHELL_BIN"; do
  [ -f "$f" ] || die "missing $f"
done
put() { sudo install -D -o root -g root -m "$1" "$2" "$DIR$3"; }
put 0755 "$S/wcos-desktop-session" /usr/libexec/wcos/wcos-desktop-session
put 0644 "$S/labwc/rc.xml" /usr/share/wcos/labwc/rc.xml
put 0644 "$S/labwc/menu.xml" /usr/share/wcos/labwc/menu.xml
put 0755 "$SHELL_BIN" /usr/libexec/wcos/wcos-shell
put 0755 "$HERE/wcos-app-display" /usr/libexec/wcos/wcos-app-display
put 0644 "$HERE/wcos-app-display.tmpfiles.conf" /usr/lib/tmpfiles.d/wcos-app-display.conf
put 0644 "$HERE/wcos-desktop.service" /etc/systemd/system/wcos-desktop.service
put 0644 "$HERE/wcos-desktop.pam" /etc/pam.d/wcos-desktop
put 0644 "$HERE/launcher.conf" /etc/wcos/launcher.conf
sudo chroot "$DIR" systemctl mask getty@tty1.service
sudo chroot "$DIR" systemctl enable wcos-desktop.service
sudo chroot "$DIR" systemctl set-default graphical.target

for p in ${PKGS//,/ } fonts-dejavu-core; do
  sudo chroot "$DIR" dpkg-query -W -f '${db:Status-Status}\n' "$p" 2>/dev/null | grep -qx installed || die "package $p isn't installed"
done
sudo chroot "$DIR" test -e "/usr/lib/x86_64-linux-gnu/security/pam_systemd.so" || die "pam_systemd.so is missing"
if sudo chroot "$DIR" id -nG wcos-user | tr ' ' '\n' | grep -qxE 'video|input|render|seat'; then
  die "wcos-user must not be in a device group; logind hands over the devices"
fi
python3 "$ROOT/compat/apps/wayland_readiness.py" --rootfs "$DIR" --require-wayland-ready || die "Wine isn't ready for Wayland in this rootfs"
echo "install-desktop: ok, shell=$(basename "$SHELL_BIN")"
