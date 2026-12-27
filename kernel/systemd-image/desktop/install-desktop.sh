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
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local probe="$p"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    local next_p
    next_p="$(dirname -- "$probe")"
    if [ "$next_p" = "$probe" ]; then
      break
    fi
    probe="$next_p"
  done
  if [ -L "$probe" ] || [ ! -d "$probe" ]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$probe" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode):
    sys.exit(0)
if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
    sys.exit(1)
try:
    stv = os.statvfs(p)
    fl = getattr(stv, "f_flag", None)
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    if isinstance(fl, int) and (fl & st_rdonly) != 0:
        sys.exit(1)
except OSError:
    pass
sys.exit(0)
PY
    then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  else
    local mode
    mode="$(stat -c '%a' "$probe" 2>/dev/null || true)"
    if [ -n "$mode" ] && (( (8#$mode & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -w "$probe" ]; then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  [ -e "$p" ] || return 0
  if [ ! -r "$p" ]; then
    echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$p" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISREG(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o444) == 0:
    sys.exit(1)
sys.exit(0)
PY
    then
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
  local norm_p="${p//\\/\/}"
  case "$norm_p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$norm_p"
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
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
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
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "error: refusing non-directory ancestor in ${label}: $(_scrub_path "$parent")" >&2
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
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
PKGS="libpam-systemd,dbus-user-session,labwc,libegl1,libgles2,libgl1-mesa-dri,libgtk-4-1,libgtk4-layer-shell0,at-spi2-core,fonts-inter,fonts-wine"
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: install-desktop.sh --packages | --check | ROOTFS"
  exit 0
fi
if [ "$#" -ne 1 ]; then
  echo "usage: install-desktop.sh --packages | --check | ROOTFS" >&2
  exit 2
fi
if [ "$1" = --packages ]; then echo "$PKGS"; exit 0; fi
if [ "$1" != --check ] && [[ "$1" == -* ]]; then
  echo "install-desktop: unknown option: $(_scrub_path "$1")" >&2
  exit 2
fi
DIR="$1"
die() { echo "install-desktop: $(_scrub_path "$*")" >&2; exit 1; }
S="$ROOT/shell/session"; L="$ROOT/compat/launcher"; SHELL_BIN="${WCOS_SHELL_BIN:-$HERE/wcos-shell-placeholder}"
EXPLORER_BIN="${WCOS_EXPLORER_BIN:-}"
if [ -n "${WCOS_SHELL_BIN:-}" ]; then
  _reject_unsafe_path "WCOS_SHELL_BIN" "$WCOS_SHELL_BIN"
  if [ -p "$WCOS_SHELL_BIN" ] || [ -d "$WCOS_SHELL_BIN" ]; then
    echo "install-desktop: refusing non-regular WCOS_SHELL_BIN: $(_scrub_path "$WCOS_SHELL_BIN")" >&2; exit 2
  fi
  _reject_unreadable_file "WCOS_SHELL_BIN" "$WCOS_SHELL_BIN"
fi
if [ -n "$EXPLORER_BIN" ]; then
  _reject_unsafe_path "WCOS_EXPLORER_BIN" "$EXPLORER_BIN"
  if [ -p "$EXPLORER_BIN" ] || [ -d "$EXPLORER_BIN" ]; then
    echo "install-desktop: refusing non-regular WCOS_EXPLORER_BIN: $(_scrub_path "$EXPLORER_BIN")" >&2; exit 2
  fi
  _reject_unreadable_file "WCOS_EXPLORER_BIN" "$EXPLORER_BIN"
fi
if [ "$DIR" != --check ]; then
  _reject_unsafe_path "ROOTFS" "$DIR"
  DIR_RP="$(realpath -m -- "$DIR" 2>/dev/null || printf '%s' "$DIR")"
  if [ "$DIR" = "/" ] || [ "$DIR_RP" = "/" ] || [ -L "$DIR" ] || [ -p "$DIR" ] || [ ! -d "$DIR" ]; then
    echo "install-desktop: ROOTFS must be an existing non-root regular directory: $(_scrub_path "$DIR")" >&2; exit 2
  fi
  _reject_readonly_dir "ROOTFS" "$DIR"
fi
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
_reject_readonly_dir "TMPDIR" "${TMPDIR:-/tmp}"
HUNG="$(mktemp -d)"; chmod 700 "$HUNG" 2>/dev/null || true; trap 'rm -rf "$HUNG"' EXIT INT TERM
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
# Archive inspection and scan-before-extraction for the file manager.
sudo python3 -B "$HERE/stage_archive_hook.py" --root-owner "$DIR" || die "archive scan hook could not be installed"
sudo python3 -B "$HERE/stage_security_status.py" --root-owner "$DIR" || die "Security Center status could not be installed"
sudo chroot "$DIR" systemctl mask getty@tty1.service
sudo chroot "$DIR" systemctl enable wcos-desktop.service
sudo chroot "$DIR" systemctl set-default graphical.target

IFS=',' read -r -a _check_pkgs <<< "${PKGS},fonts-dejavu-core"
for p in "${_check_pkgs[@]}"; do
  sudo chroot "$DIR" dpkg-query -W -f '${db:Status-Status}\n' "$p" 2>/dev/null | grep -qx installed || die "package $p isn't installed"
done
sudo chroot "$DIR" test -e "/usr/lib/x86_64-linux-gnu/security/pam_systemd.so" || die "pam_systemd.so is missing"
if sudo chroot "$DIR" id -nG wcos-user | tr ' ' '\n' | grep -qxE 'video|input|render|seat'; then
  die "wcos-user must not be in a device group; logind hands over the devices"
fi
python3 "$ROOT/compat/apps/wayland_readiness.py" --rootfs "$DIR" --require-wayland-ready || die "Wine isn't ready for Wayland in this rootfs"
cmp -s "$L/wcos-open" "$DIR/usr/bin/wcos-open" || die "the image has a different wcos-open"
echo "install-desktop: ok, shell=$(basename "$SHELL_BIN"), explorer=${EXPLORER_BIN:+$(basename "$EXPLORER_BIN")}, wcos-hung.exe sha256 $(sha256sum "$DIR/usr/lib/wcos/wcos-hung.exe" | cut -d' ' -f1)"
