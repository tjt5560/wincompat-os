#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS Wine guest root filesystem: Debian trixie (amd64 + i386 multiarch) with the
# distribution's Wine 10 packages, Xvfb and screenshot tools, plus the WCOS guest test init.
# The Wine checks run as the unprivileged account wcos-app (uid 1001), see install-guest.sh.
# Output: kernel/boot/work/rootfs-wine.ext4 (git-ignored). Needs sudo (mmdebstrap --mode=root).
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  local sed_bin="" tr_bin=""
  local dec="" dec_out="" pct_matched=0
  sed_bin="$(command -v sed 2>/dev/null || true)"
  if [ -z "$sed_bin" ] && [ -x /usr/bin/sed ]; then sed_bin=/usr/bin/sed; fi
  if [ -z "$sed_bin" ] && [ -x /bin/sed ]; then sed_bin=/bin/sed; fi
  tr_bin="$(command -v tr 2>/dev/null || true)"
  if [ -z "$tr_bin" ] && [ -x /usr/bin/tr ]; then tr_bin=/usr/bin/tr; fi
  if [ -z "$tr_bin" ] && [ -x /bin/tr ]; then tr_bin=/bin/tr; fi
  if [ -n "$sed_bin" ]; then
    pct_matched=0
    case "$s" in
      *%*|*\&*)
        dec="$(printf '%s' "$s" | "$sed_bin" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$dec" != "$s" ]; then
          dec_out="$(printf '%s' "$dec" | "$sed_bin" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local cur="$p"
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    cur="$parent"
  done
  if [ ! -L "$cur" ] && [ -e "$cur" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$cur" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -r "$p" ]; then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  local sp
  sp="$(_scrub_path "$p")"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  local p_norm="${p//\\//}"
  case "$p_norm" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p_norm; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$p_norm"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $sp" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; }; then
    echo "error: refusing special file in ${label}: $sp" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $(_scrub_path "$parent")" >&2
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
        echo "error: refusing resolved virtual system path in ${label}: $(_scrub_path "$rp")" >&2
        exit 2
        ;;
    esac
  fi
}

STAGE_TMP=""
IMG_TMP=""
_cleanup_stage_tmp() {
  [ -z "${IMG_TMP:-}" ] || rm -f -- "$IMG_TMP"
  [ -z "${STAGE_TMP:-}" ] || rm -rf -- "$STAGE_TMP"
}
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
  echo "error: ROOTFS_HEADROOM_MB must be an integer 1..65536 (got '$(_scrub_path "$HEADROOM_MB")')" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; DIR="$WORK/rootfs-wine"; IMG="$WORK/rootfs-wine.ext4"
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then
  echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2
  exit 2
fi
_reject_readonly_dir "WORK" "$WORK"
_reject_unsafe_path "DIR" "$DIR"
_reject_unsafe_path "IMG" "$IMG"
if [ -e "$DIR" ] && [ ! -d "$DIR" ]; then
  echo "error: refusing non-directory DIR target: $(_scrub_path "$DIR")" >&2
  exit 2
fi
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "error: refusing non-regular IMG target: $(_scrub_path "$IMG")" >&2
  exit 2
fi
"$ROOT/compat/apps/fetch-apps.sh"
# python3-dbus-next + dbus-daemon/dbus-system-bus-common: Security's org.wcos.Security1 broker (scan hook)
PKGS="mount,util-linux,wine,wine64,wine32:i386,xvfb,x11-apps,x11-utils,netpbm,procps,kmod,psmisc,coreutils,ca-certificates,fonts-dejavu-core,python3-dbus-next,dbus-daemon,dbus-system-bus-common"
start=$(date +%s)
if [ ! -f "$DIR/.complete" ]; then
  sudo rm -rf -- "$DIR"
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
IMG_TMP="$(mktemp "$WORK/.rootfs-wine.ext4.tmp.XXXXXX")"
truncate -s "${SIZE_MB}M" -- "$IMG_TMP"
sudo mkfs.ext4 -q -F -L wcosroot -d "$DIR" "$IMG_TMP"
sudo chown "$(id -u):$(id -g)" "$IMG_TMP"
mv -f -- "$IMG_TMP" "$IMG"
IMG_TMP=""
echo "rootfs: $(_scrub_path "$IMG") (${SIZE_MB} MB, wine $(sudo chroot "$DIR" wine --version 2>/dev/null || echo '?')) in $(( $(date +%s) - start ))s"
