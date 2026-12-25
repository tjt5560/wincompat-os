#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Install packages missing from an existing rootfs tree (idempotent). build-rootfs.sh keeps a cached
# tree (marked .complete) and skips mmdebstrap, so packages added to PKGS later are installed here.
# Usage: ensure-pkgs.sh ROOTFS_DIR "pkg1,pkg2,..."   (Debian names, arch qualifiers allowed). Needs sudo.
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
if [ "$#" -ne 2 ]; then
  echo "usage: ensure-pkgs.sh ROOTFS_DIR PKGS" >&2
  exit 2
fi
D="$1"; PKGS="$2"
_reject_unsafe_path "ROOTFS_DIR" "$D"
if [ "$D" = "/" ] || [ -L "$D" ] || [ -p "$D" ] || [ ! -d "$D" ]; then
  echo "error: ROOTFS_DIR must be an existing non-root directory: $D" >&2
  exit 2
fi
if [ -z "$PKGS" ]; then
  echo "error: PKGS must not be empty" >&2
  exit 2
fi
OLD_IFS="$IFS"; IFS=','
for pkg_tok in $PKGS; do
  if ! [[ "$pkg_tok" =~ ^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$ ]]; then
    IFS="$OLD_IFS"
    echo "error: invalid Debian package name: $pkg_tok" >&2
    exit 2
  fi
done
IFS="$OLD_IFS"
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
trap cleanup EXIT INT TERM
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
