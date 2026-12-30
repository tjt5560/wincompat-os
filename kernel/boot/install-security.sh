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

STAGE_TMP=""
_cleanup_stage_tmp() { [ -z "${STAGE_TMP:-}" ] || rm -rf -- "$STAGE_TMP"; }
trap _cleanup_stage_tmp EXIT INT TERM
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: install-security.sh ROOTFS_DIR"
  exit 0
fi
if [ "$#" -ne 1 ]; then
  echo "usage: install-security.sh ROOTFS_DIR" >&2
  exit 2
fi
if [[ "$1" == -* ]]; then
  echo "error: unknown option: $(_scrub_path "$1")" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
D="$1"
_reject_unsafe_path "ROOTFS_DIR" "$D"
D_RP="$(realpath -m -- "$D" 2>/dev/null || printf '%s' "$D")"
if [ "$D" = "/" ] || [ "$D_RP" = "/" ] || [ -L "$D" ] || [ -p "$D" ] || [ ! -d "$D" ]; then
  echo "error: ROOTFS_DIR must be an existing non-root directory: $(_scrub_path "$D")" >&2
  exit 2
fi
_reject_readonly_dir "ROOTFS_DIR" "$D"
SP="$ROOT/security/scanner-proto"
MODS="wcos_dbus wcos_broker wcos_scan engine_worker ipc sandbox archive_scan quarantine definitions crash_rollback amsi_stub behavioural_rules behavioural_cli wcos_update_check security_center_status app_permissions app_receipts"
IFS=' ' read -r -a MODS_ARR <<< "$MODS"
# Security's PE pre-run gate and local scan service: staged next to wcos_scan.py but disabled by default.
# No unit starts them and nothing sets WCOS_PE_GATE_PATH; pe_gate_stage_check.py enforces both.
PE_GATE_MODS="pe_prerun_gate pe_scan_service pe_scan_client archive_scan_hook"
IFS=' ' read -r -a PE_GATE_MODS_ARR <<< "$PE_GATE_MODS"
need=("$SP/rules" "$SP/dbus/broker.guest.json" "$SP/systemd/wcos-security-broker.service"
      "$SP/dbus/org.wcos.Security1.service" "$SP/dbus/org.wcos.Security1.conf")
for m in "${MODS_ARR[@]}"; do need+=("$SP/$m.py"); done
for m in "${PE_GATE_MODS_ARR[@]}"; do need+=("$SP/$m.py"); done
miss=0
for p in "${need[@]}"; do
  _reject_unsafe_path "security-source" "$p"
  if [ ! -e "$p" ]; then
    echo "install-security: missing ${p#"$ROOT"/}" >&2
    miss=1
  elif [ -f "$p" ]; then
    _reject_unreadable_file "security-source" "$p"
  fi
done
if [ ! -d "$SP/rules" ] || [ "$(find "$SP/rules" -maxdepth 4 -type f | wc -l)" -eq 0 ]; then
  echo "install-security: security/scanner-proto/rules is empty" >&2
  miss=1
else
  while IFS= read -r rf; do
    _reject_unsafe_path "security-rule" "$rf"
    if [ -f "$rf" ]; then
      _reject_unreadable_file "security-rule" "$rf"
    fi
  done < <(find "$SP/rules" -maxdepth 4 -mindepth 1)
fi
[ "$miss" = 0 ] || exit 1
L="$D/usr/lib/wcos/security"
sudo install -d -m 0755 "$L" "$D/etc/wcos/security" "$D/usr/lib/systemd/system" \
  "$D/usr/share/dbus-1/system-services" "$D/usr/share/dbus-1/system.d"
for m in "${MODS_ARR[@]}"; do sudo install -o root -g root -m 0644 "$SP/$m.py" "$L/"; done
for m in "${PE_GATE_MODS_ARR[@]}"; do sudo install -o root -g root -m 0644 "$SP/$m.py" "$L/"; done
sudo rm -rf -- "$L/rules"
(cd "$SP" && find rules -maxdepth 4 -type d) | while IFS= read -r d; do sudo install -d -o root -g root -m 0755 "$L/$d"; done
(cd "$SP" && find rules -maxdepth 4 -type f) | while IFS= read -r f; do sudo install -o root -g root -m 0644 "$SP/$f" "$L/$f"; done
sudo install -o root -g root -m 0644 "$SP/dbus/broker.guest.json" "$D/etc/wcos/security/broker.json"
sudo install -o root -g root -m 0644 "$SP/systemd/wcos-security-broker.service" "$D/usr/lib/systemd/system/"
sudo install -o root -g root -m 0644 "$SP/dbus/org.wcos.Security1.service" "$D/usr/share/dbus-1/system-services/"
sudo install -o root -g root -m 0644 "$SP/dbus/org.wcos.Security1.conf" "$D/usr/share/dbus-1/system.d/"
sudo python3 -B -I "$HERE/pe_gate_stage_check.py" "$D" || { echo "install-security: PE gate staging check failed" >&2; exit 1; }
echo "install-security: broker files installed into $(_scrub_path "$D")"
