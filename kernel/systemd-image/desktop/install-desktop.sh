#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Adds the testing-only desktop session to a prepared Wine rootfs (docs/design-notes/DN-0002-desktop-image.md).
# Called by build-image.sh when WCOS_DESKTOP=1, after the accounts exist.
# Usage: install-desktop.sh --packages     print the extra Debian packages, comma-separated
#        install-desktop.sh --check        only check and build the files it needs; changes nothing
#        install-desktop.sh ROOTFS         install, enable and check
# Env: WCOS_SHELL_BIN=<path> is installed as wcos-shell. Default: wcos-shell-placeholder, which only fills the
# screen with colours so that a screenshot test can tell a drawn screen from a blank one.
#      WCOS_EXPLORER_BIN=<path> (optional) is installed as /usr/bin/wcos-explorer alongside
# /usr/share/applications/wcos-explorer.desktop.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
PKGS="libpam-systemd,dbus-user-session,labwc,libegl1,libgles2,libgl1-mesa-dri,libgtk-4-1,libgtk4-layer-shell0,at-spi2-core,fonts-inter,fonts-wine"
if [ "${1:-}" = --packages ]; then echo "$PKGS"; exit 0; fi
DIR="${1:?usage: install-desktop.sh --packages | --check | ROOTFS}"
die() { echo "install-desktop: $*" >&2; exit 1; }
S="$ROOT/shell/session"; L="$ROOT/compat/launcher"; SHELL_BIN="${WCOS_SHELL_BIN:-$HERE/wcos-shell-placeholder}"
EXPLORER_BIN="${WCOS_EXPLORER_BIN:-}"
EXPLORER_DESKTOP="$S/applications/wcos-explorer.desktop"
for f in "$S/wcos-desktop-session" "$S/labwc/rc.xml" "$S/labwc/menu.xml" "$EXPLORER_DESKTOP" "$SHELL_BIN" "$L/wcos-open" "$L/hung/wcos-hung.c"; do
  [ -f "$f" ] || die "missing $f"
done
if [ -n "$EXPLORER_BIN" ]; then
  [ -f "$EXPLORER_BIN" ] || die "missing WCOS_EXPLORER_BIN: $EXPLORER_BIN"
fi
grep -q 'key="W-e"' "$S/labwc/rc.xml" || die "shell/session/labwc/rc.xml is missing the Win+E (W-e) keybind"
grep -q '/usr/bin/wcos-explorer' "$S/labwc/rc.xml" || die "shell/session/labwc/rc.xml does not launch /usr/bin/wcos-explorer"
grep -q '^Exec=/usr/bin/wcos-explorer' "$EXPLORER_DESKTOP" || die "wcos-explorer.desktop Exec does not point to /usr/bin/wcos-explorer"
# The desktop asks wcos-open whether an app responds with SIGUSR1, which would end an older wcos-open.
grep -q 'signal.signal(signal.SIGUSR1' "$L/wcos-open" || die "compat/launcher/wcos-open is too old: it doesn't handle SIGUSR1"
# gtk4-layer-shell interposes libwayland-client symbols at load time: if libgtk4-layer-shell
# appears after libwayland-client in DT_NEEDED, wcos-shell fails to create its layer surface
# and crash-loops wcos-desktop.service.
if command -v readelf >/dev/null 2>&1 && head -c 4 "$SHELL_BIN" | grep -q $'^\x7fELF'; then
  needed=$(readelf -d "$SHELL_BIN" 2>/dev/null | awk '/\(NEEDED\)/ { print $NF }')
  ls_line=$(printf '%s\n' "$needed" | grep -n 'libgtk4-layer-shell\.so' | head -n1 | cut -d: -f1 || true)
  wl_line=$(printf '%s\n' "$needed" | grep -n 'libwayland-client\.so' | head -n1 | cut -d: -f1 || true)
  if [ -n "$ls_line" ] && [ -n "$wl_line" ] && [ "$ls_line" -gt "$wl_line" ]; then
    die "$SHELL_BIN links libgtk4-layer-shell after libwayland-client (DT_NEEDED #$ls_line > #$wl_line); rebuild with gtk4-layer-shell linked first"
  fi
fi
HUNG="$(mktemp -d)"; trap 'rm -rf "$HUNG"' EXIT
make -s -C "$L/hung" OUT="$HUNG" || die "wcos-hung.exe doesn't build"
[ -s "$HUNG/wcos-hung.exe" ] || die "wcos-hung.exe wasn't built"
if [ "$DIR" = --check ]; then echo "install-desktop: files ok"; exit 0; fi
put() { sudo install -D -o root -g root -m "$1" "$2" "$DIR$3"; }
put 0755 "$S/wcos-desktop-session" /usr/libexec/wcos/wcos-desktop-session
put 0644 "$S/labwc/rc.xml" /usr/share/wcos/labwc/rc.xml
put 0644 "$S/labwc/menu.xml" /usr/share/wcos/labwc/menu.xml
put 0755 "$SHELL_BIN" /usr/libexec/wcos/wcos-shell
if [ -n "$EXPLORER_BIN" ]; then
  put 0755 "$EXPLORER_BIN" /usr/bin/wcos-explorer
  put 0644 "$EXPLORER_DESKTOP" /usr/share/applications/wcos-explorer.desktop
else
  sudo rm -f "$DIR/usr/bin/wcos-explorer" "$DIR/usr/share/applications/wcos-explorer.desktop"
fi
put 0644 "$HUNG/wcos-hung.exe" /usr/lib/wcos/wcos-hung.exe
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
cmp -s "$L/wcos-open" "$DIR/usr/bin/wcos-open" || die "the image has a different wcos-open"
echo "install-desktop: ok, shell=$(basename "$SHELL_BIN"), explorer=${EXPLORER_BIN:+$(basename "$EXPLORER_BIN")}, wcos-hung.exe sha256 $(sha256sum "$DIR/usr/lib/wcos/wcos-hung.exe" | cut -d' ' -f1)"
