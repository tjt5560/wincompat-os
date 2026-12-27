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
_cleanup_stage_tmp() { [ -z "${STAGE_TMP:-}" ] || rm -rf -- "$STAGE_TMP"; }
trap _cleanup_stage_tmp EXIT INT TERM
if [ "$#" -ne 1 ]; then
  echo "usage: install-guest.sh ROOTFS_DIR" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
D="$1"
if [ "${WORK+set}" != "set" ]; then
  WORK="$HERE/work"
fi
_reject_unsafe_path "ROOTFS_DIR" "$D"
_reject_unsafe_path "WORK" "$WORK"
D_RP="$(realpath -m -- "$D" 2>/dev/null || printf '%s' "$D")"
if [ "$D" = "/" ] || [ "$D_RP" = "/" ] || [ -L "$D" ] || [ -p "$D" ] || [ ! -d "$D" ]; then
  echo "error: ROOTFS_DIR must be an existing non-root directory: $(_scrub_path "$D")" >&2
  exit 2
fi
_reject_readonly_dir "ROOTFS_DIR" "$D"
if [ -e "$WORK" ] && { [ -L "$WORK" ] || [ -p "$WORK" ] || [ ! -d "$WORK" ]; }; then
  echo "error: WORK must be a regular directory: $(_scrub_path "$WORK")" >&2
  exit 2
fi
APP_USER=wcos-app; APP_ID=1001; APP_HOME=/var/lib/wcos-app
if [ -L "$D/etc" ] || [ ! -d "$D/etc" ]; then
  echo "install-guest: $(_scrub_path "$D") is not a rootfs tree" >&2
  exit 2
fi
_reject_readonly_dir "ROOTFS_DIR/etc" "$D/etc"
for _src in "$HERE/guest/wcos-guest-init" "$HERE/guest/wcos-wine-tests.sh" "$HERE/guest/wcos-diag.sh" "$ROOT/compat/launcher/wcos_scan.py"; do
  _reject_unsafe_path "guest-source" "$_src"
  [ -f "$_src" ] || { echo "install-guest: missing $(_scrub_path "$_src")" >&2; exit 1; }
  _reject_unreadable_file "guest-source" "$_src"
done
sudo install -d "$D/opt/wcos/apps" "$D/results"
sudo install -m 0644 "$WORK"/apps/*.exe "$D/opt/wcos/apps/"
sudo install -m 0755 "$HERE/guest/wcos-guest-init" "$D/sbin/wcos-guest-init"
sudo install -m 0755 "$HERE/guest/wcos-wine-tests.sh" "$HERE/guest/wcos-diag.sh" "$D/opt/wcos/"
# Security's scan broker (modules, rules, config, unit, bus activation and policy), copied unchanged
"$HERE/install-security.sh" "$D"
# Compat's launcher scan-hook client, next to where wcos-run-helper goes (copied unchanged)
SCANC="$ROOT/compat/launcher/wcos_scan.py"
[ -f "$SCANC" ] || { echo "install-guest: missing compat/launcher/wcos_scan.py" >&2; exit 1; }
sudo install -D -o root -g root -m 0644 "$SCANC" "$D/usr/libexec/wcos/wcos_scan.py"
# Pinned app folders (portable apps unpacked by compat/apps/fetch-apps.sh into $WORK/app-cache/appdirs)
if [ ! -L "$WORK/app-cache/appdirs" ] && [ -d "$WORK/app-cache/appdirs" ]; then
  sudo install -d "$D/opt/wcos/appdirs"
  for d in "$WORK"/app-cache/appdirs/*/; do
    [ -d "$d" ] || continue
    case "$d" in *.part/) continue;; esac
    sudo cp -a -- "$d" "$D/opt/wcos/appdirs/"
  done
  sudo chmod -R a+rwX "$D/opt/wcos/appdirs"   # test image only: some apps write next to their exe; the systemd image keeps appdirs root-owned read-only
fi
# App account, written directly (the apt variant has no useradd). Refuse a uid/gid clash.
for f in passwd group; do
  _reject_unsafe_path "etc/$f" "$D/etc/$f"
  if [ -f "$D/etc/$f" ]; then
    _reject_unreadable_file "etc/$f" "$D/etc/$f"
  fi
  if ! sudo grep -q "^$APP_USER:" "$D/etc/$f" && sudo awk -F: -v id=$APP_ID '$3==id{found=1} END{exit !found}' "$D/etc/$f"; then
    echo "install-guest: id $APP_ID already used in /etc/$f" >&2; exit 1
  fi
done
sudo grep -q "^$APP_USER:" "$D/etc/group"  || echo "$APP_USER:x:$APP_ID:" | sudo tee -a "$D/etc/group" >/dev/null
APP_SHELL=/usr/sbin/nologin; [ -x "$D$APP_SHELL" ] || APP_SHELL=/bin/false   # no login package in the test image
sudo grep -q "^$APP_USER:" "$D/etc/passwd" || echo "$APP_USER:x:$APP_ID:$APP_ID:WCOS app account:$APP_HOME:$APP_SHELL" | sudo tee -a "$D/etc/passwd" >/dev/null
# shadow files only if the tree has them (the apt variant without the passwd package does not)
if [ ! -L "$D/etc/shadow" ] && [ -f "$D/etc/shadow" ]; then sudo grep -q "^$APP_USER:" "$D/etc/shadow" || echo "$APP_USER:!*:::::::" | sudo tee -a "$D/etc/shadow" >/dev/null; fi
if [ ! -L "$D/etc/gshadow" ] && [ -f "$D/etc/gshadow" ]; then sudo grep -q "^$APP_USER:" "$D/etc/gshadow" || echo "$APP_USER:!::" | sudo tee -a "$D/etc/gshadow" >/dev/null; fi
sudo install -d -o $APP_ID -g $APP_ID -m 0700 "$D$APP_HOME" "$D$APP_HOME/.wine"
sudo chown $APP_ID:$APP_ID "$D/results"
