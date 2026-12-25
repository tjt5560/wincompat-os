#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS Wine guest root filesystem: Debian trixie (amd64 + i386 multiarch) with the
# distribution's Wine 10 packages, Xvfb and screenshot tools, plus the WCOS guest test init.
# The Wine checks run as the unprivileged account wcos-app (uid 1001), see install-guest.sh.
# Output: kernel/boot/work/rootfs-wine.ext4 (git-ignored). Needs sudo (mmdebstrap --mode=root).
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
if [ "$#" -gt 0 ]; then
  echo "usage: build-rootfs.sh" >&2
  exit 2
fi
case "${WCOS_SKIP_WINE_TEMPLATE:-0}" in
  0|1) ;;
  *) echo "error: WCOS_SKIP_WINE_TEMPLATE must be 0 or 1" >&2; exit 2 ;;
esac
HEADROOM_MB="${ROOTFS_HEADROOM_MB:-6144}"
if ! [[ "$HEADROOM_MB" =~ ^[1-9][0-9]*$ ]] || [ "$HEADROOM_MB" -gt 65536 ]; then
  echo "error: ROOTFS_HEADROOM_MB must be an integer 1..65536 (got '$HEADROOM_MB')" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; DIR="$WORK/rootfs-wine"; IMG="$WORK/rootfs-wine.ext4"
_reject_unsafe_path "WORK" "$WORK"
_reject_unsafe_path "DIR" "$DIR"
_reject_unsafe_path "IMG" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "error: refusing non-regular IMG target: $IMG" >&2
  exit 2
fi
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
SIZE_MB=$(( $(sudo du -sm "$DIR" | cut -f1) + HEADROOM_MB ))
rm -f "$IMG"
truncate -s "${SIZE_MB}M" "$IMG"
sudo mkfs.ext4 -q -F -L wcosroot -d "$DIR" "$IMG"
sudo chown "$(id -u):$(id -g)" "$IMG"
echo "rootfs: $IMG (${SIZE_MB} MB, wine $(sudo chroot "$DIR" wine --version 2>/dev/null || echo '?')) in $(( $(date +%s) - start ))s"
