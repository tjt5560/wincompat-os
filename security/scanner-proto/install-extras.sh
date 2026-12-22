#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Stage Security's extra units and programs into a guest rootfs tree, copied unchanged from
# security/scanner-proto/ (owned by Security). Idempotent.
#
# Usage:
#   install-extras.sh ROOTFS_DIR [--with-open-gate]
#
# Always stages the definition-update installer (wcos_update_install.py, wcos-update-install.service,
# wcos-update-install.path, wcos-update-check.path). With --with-open-gate, also stages the DN-0005
# scan-on-open gate (wcos_open_gate.py, /etc/wcos/security/open-gate.json with enabled=false, and
# wcos-open-gate.service), ALWAYS kept disabled by default (never creates .wants symlinks for it).
#
# Enabling the update .path units is left to build-image.sh's `systemctl enable` step:
#   wcos-update-check.path wcos-update-install.path
set -euo pipefail

SP="$(cd "$(dirname "$0")" && pwd)"
D="${1:?usage: install-extras.sh ROOTFS_DIR [--with-open-gate]}"
shift
WITH_GATE=0
for arg in "$@"; do
  case "$arg" in
    --with-open-gate) WITH_GATE=1 ;;
    *) echo "install-extras: unknown option: $arg" >&2; exit 2 ;;
  esac
done

need=(
  "$SP/wcos_update_install.py"
  "$SP/systemd/wcos-update-install.service"
  "$SP/systemd/wcos-update-install.path"
  "$SP/systemd/wcos-update-check.path"
)
if [ "$WITH_GATE" = 1 ]; then
  need+=(
    "$SP/wcos_open_gate.py"
    "$SP/dbus/open-gate.json"
    "$SP/systemd/wcos-open-gate.service"
  )
fi

miss=0
for p in "${need[@]}"; do
  [ -f "$p" ] || { echo "install-extras: missing $p" >&2; miss=1; }
done
[ "$miss" = 0 ] || exit 1

if [ "$WITH_GATE" = 1 ]; then
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); assert d.get("enabled") is False, "open-gate.json must ship disabled"' "$SP/dbus/open-gate.json"
fi

INSTALL=(install)
if [ "$(id -u)" -eq 0 ]; then
  INSTALL=(install -o root -g root)
fi

"${INSTALL[@]}" -d -m 0755 \
  "$D/usr/lib/wcos/security" \
  "$D/usr/lib/systemd/system"

"${INSTALL[@]}" -m 0644 "$SP/wcos_update_install.py" "$D/usr/lib/wcos/security/"
"${INSTALL[@]}" -m 0644 \
  "$SP/systemd/wcos-update-install.service" \
  "$SP/systemd/wcos-update-install.path" \
  "$SP/systemd/wcos-update-check.path" \
  "$D/usr/lib/systemd/system/"

if [ "$WITH_GATE" = 1 ]; then
  "${INSTALL[@]}" -d -m 0755 "$D/etc/wcos/security"
  "${INSTALL[@]}" -m 0644 "$SP/wcos_open_gate.py" "$D/usr/lib/wcos/security/"
  "${INSTALL[@]}" -m 0644 "$SP/dbus/open-gate.json" "$D/etc/wcos/security/open-gate.json"
  "${INSTALL[@]}" -m 0644 "$SP/systemd/wcos-open-gate.service" "$D/usr/lib/systemd/system/"
fi

echo "install-extras: staged update_installer$([ "$WITH_GATE" = 1 ] && echo " + open_gate (disabled)") into $D"
