#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Install Security's scan broker files into a guest rootfs tree, copied unchanged from
# security/scanner-proto/ (owned by Security; never edited here). Used by kernel/boot/install-guest.sh
# (rootfs-wine) and kernel/systemd-image/build-image.sh. Idempotent. Needs sudo.
# Usage: install-security.sh ROOTFS_DIR
#   *.py modules + rules/       -> /usr/lib/wcos/security/
#   dbus/broker.guest.json      -> /etc/wcos/security/broker.json (root:root 0644)
#   systemd/wcos-security-broker.service -> /usr/lib/systemd/system/ (not enabled: bus-activated)
#   dbus/org.wcos.Security1.service      -> /usr/share/dbus-1/system-services/
#   dbus/org.wcos.Security1.conf         -> /usr/share/dbus-1/system.d/
# Every source path is checked before anything is installed.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
D="${1:?usage: install-security.sh ROOTFS_DIR}"
SP="$ROOT/security/scanner-proto"
MODS="wcos_dbus wcos_broker wcos_scan engine_worker ipc sandbox archive_scan quarantine definitions crash_rollback amsi_stub behavioural_rules behavioural_cli wcos_update_check"
need=("$SP/rules" "$SP/dbus/broker.guest.json" "$SP/systemd/wcos-security-broker.service"
      "$SP/dbus/org.wcos.Security1.service" "$SP/dbus/org.wcos.Security1.conf")
for m in $MODS; do need+=("$SP/$m.py"); done
miss=0
for p in "${need[@]}"; do [ -e "$p" ] || { echo "install-security: missing ${p#"$ROOT"/}"; miss=1; }; done
[ "$(find "$SP/rules" -type f | wc -l)" -gt 0 ] || { echo "install-security: security/scanner-proto/rules is empty"; miss=1; }
[ $miss = 0 ] || exit 1
L="$D/usr/lib/wcos/security"
sudo install -d -m 0755 "$L" "$D/etc/wcos/security" "$D/usr/lib/systemd/system" \
  "$D/usr/share/dbus-1/system-services" "$D/usr/share/dbus-1/system.d"
for m in $MODS; do sudo install -o root -g root -m 0644 "$SP/$m.py" "$L/"; done
sudo rm -rf "$L/rules"
(cd "$SP" && find rules -type d) | while read -r d; do sudo install -d -o root -g root -m 0755 "$L/$d"; done
(cd "$SP" && find rules -type f) | while read -r f; do sudo install -o root -g root -m 0644 "$SP/$f" "$L/$f"; done
sudo install -o root -g root -m 0644 "$SP/dbus/broker.guest.json" "$D/etc/wcos/security/broker.json"
sudo install -o root -g root -m 0644 "$SP/systemd/wcos-security-broker.service" "$D/usr/lib/systemd/system/"
sudo install -o root -g root -m 0644 "$SP/dbus/org.wcos.Security1.service" "$D/usr/share/dbus-1/system-services/"
sudo install -o root -g root -m 0644 "$SP/dbus/org.wcos.Security1.conf" "$D/usr/share/dbus-1/system.d/"
echo "install-security: broker files installed into $D"
