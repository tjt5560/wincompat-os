#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Install the WCOS guest pieces into a Wine rootfs tree (idempotent). Called by build-rootfs.sh on
# kernel/boot/work/rootfs-wine; tests run it on a separate scratch copy. Needs sudo.
# Usage: install-guest.sh ROOTFS_DIR   (env WORK: dir holding apps/ and app-cache/, default kernel/boot/work)
# App account (Phase 1 non-root): wcos-app, uid/gid 1001, home /var/lib/wcos-app (0700, owned by
# the account), WINEPREFIX /var/lib/wcos-app/.wine, shell /usr/sbin/nologin (/bin/false if absent). The systemd image
# creates the same account (kernel/systemd-image/guest/wcos-app.sysusers.conf); keep them in sync.
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $p" >&2
      exit 2
      ;;
  esac
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $p" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $p" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $parent" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $rp" >&2
        exit 2
        ;;
    esac
  fi
}

STAGE_TMP=""
_cleanup_stage_tmp() { [ -z "$STAGE_TMP" ] || rm -rf "$STAGE_TMP"; }
trap _cleanup_stage_tmp EXIT INT TERM
if [ "$#" -ne 1 ]; then
  echo "usage: install-guest.sh ROOTFS_DIR" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
D="$1"; WORK="${WORK:-$HERE/work}"
_reject_unsafe_path "ROOTFS_DIR" "$D"
_reject_unsafe_path "WORK" "$WORK"
if [ "$D" = "/" ] || [ -L "$D" ] || [ -p "$D" ] || [ ! -d "$D" ]; then
  echo "error: ROOTFS_DIR must be an existing non-root directory: $D" >&2
  exit 2
fi
if [ -e "$WORK" ] && { [ -L "$WORK" ] || [ -p "$WORK" ] || [ ! -d "$WORK" ]; }; then
  echo "error: WORK must be a regular directory: $WORK" >&2
  exit 2
fi
APP_USER=wcos-app; APP_ID=1001; APP_HOME=/var/lib/wcos-app
[ -d "$D/etc" ] || { echo "install-guest: $D is not a rootfs tree" >&2; exit 2; }
sudo install -d "$D/opt/wcos/apps" "$D/results"
sudo install -m 0644 "$WORK"/apps/*.exe "$D/opt/wcos/apps/"
sudo install -m 0755 "$HERE/guest/wcos-guest-init" "$D/sbin/wcos-guest-init"
sudo install -m 0755 "$HERE/guest/wcos-wine-tests.sh" "$HERE/guest/wcos-diag.sh" "$D/opt/wcos/"
# Security's scan broker (modules, rules, config, unit, bus activation and policy), copied unchanged
"$HERE/install-security.sh" "$D"
# Compat's launcher scan-hook client, next to where wcos-run-helper goes (copied unchanged)
SCANC="$ROOT/compat/launcher/wcos_scan.py"
[ -f "$SCANC" ] || { echo "install-guest: missing compat/launcher/wcos_scan.py"; exit 1; }
sudo install -D -o root -g root -m 0644 "$SCANC" "$D/usr/libexec/wcos/wcos_scan.py"
# Pinned app folders (portable apps unpacked by compat/apps/fetch-apps.sh into $WORK/app-cache/appdirs)
if [ -d "$WORK/app-cache/appdirs" ]; then
  sudo install -d "$D/opt/wcos/appdirs"
  for d in "$WORK"/app-cache/appdirs/*/; do
    case "$d" in *.part/) continue;; esac
    sudo cp -a "$d" "$D/opt/wcos/appdirs/"
  done
  sudo chmod -R a+rwX "$D/opt/wcos/appdirs"   # test image only: some apps write next to their exe; the systemd image keeps appdirs root-owned read-only
fi
# App account, written directly (the apt variant has no useradd). Refuse a uid/gid clash.
for f in passwd group; do
  if ! sudo grep -q "^$APP_USER:" "$D/etc/$f" && sudo awk -F: -v id=$APP_ID '$3==id{found=1} END{exit !found}' "$D/etc/$f"; then
    echo "install-guest: id $APP_ID already used in /etc/$f"; exit 1
  fi
done
sudo grep -q "^$APP_USER:" "$D/etc/group"  || echo "$APP_USER:x:$APP_ID:" | sudo tee -a "$D/etc/group" >/dev/null
APP_SHELL=/usr/sbin/nologin; [ -x "$D$APP_SHELL" ] || APP_SHELL=/bin/false   # no login package in the test image
sudo grep -q "^$APP_USER:" "$D/etc/passwd" || echo "$APP_USER:x:$APP_ID:$APP_ID:WCOS app account:$APP_HOME:$APP_SHELL" | sudo tee -a "$D/etc/passwd" >/dev/null
# shadow files only if the tree has them (the apt variant without the passwd package does not)
if [ -f "$D/etc/shadow" ]; then sudo grep -q "^$APP_USER:" "$D/etc/shadow" || echo "$APP_USER:!*:::::::" | sudo tee -a "$D/etc/shadow" >/dev/null; fi
if [ -f "$D/etc/gshadow" ]; then sudo grep -q "^$APP_USER:" "$D/etc/gshadow" || echo "$APP_USER:!::" | sudo tee -a "$D/etc/gshadow" >/dev/null; fi
sudo install -d -o $APP_ID -g $APP_ID -m 0700 "$D$APP_HOME" "$D$APP_HOME/.wine"
sudo chown $APP_ID:$APP_ID "$D/results"
