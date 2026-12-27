#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Phase 1 exit 4 (two apps, two scopes): boot the systemd image with a test-only guest payload, launch two
# apps through the launcher's own plan and check that each one lands in its own scope below wcos.slice.
# Hook for testing/smoke/phase1/pending.sh "scopes" (suite entry phase1.launcher-scopes).
#
#   compat/launcher/tests/two-scope-test.sh                  boot the guest and judge (needs the QEMU slot)
#   compat/launcher/tests/two-scope-test.sh --verdict-only LOG   judge an existing serial log, no boot
#
# How it works
#   * Stages a copy of compat/launcher/guest/phase1-scopes-units plus the real launcher helper
#     (compat/launcher/wcos-run-helper, installed as /usr/libexec/wcos/wcos-run-helper, where wcos_scan.py
#     and fw_policy.py already are in the image) into a results folder, and boots
#     kernel/systemd-image/work/wcos-systemd.img through kernel/systemd-image/systemd-boot-test.sh
#     --extra-units <staged dir>. No image rebuild, no network, no root on the host.
#   * In the guest, wcos-phase1-scopes.service (compat/launcher/guest/.../wcos-phase1-scopes) asks the
#     helper for the plan of two stand-in exe files, runs the plan's systemd-run argv (uid 1001,
#     --scope --slice=wcos.slice --unit=app-<id>) and checks both apps while they run together.
#     The image has no Wine, so the "wine" in the test launcher config is a stand-in that sleeps.
#   * PASS needs ALL of: the guest verdict "RESULT 2 apps, 2 scopes PASS" and "DONE", no guest FAIL line,
#     WCOS-EXTRA started the unit, WCOS-BOOTCHECK OK, the boot test itself passing (exit 0, N passed, 0 failed),
#     and the image sha256 unchanged by the boot.
# Prints, on success, exactly "PHASE1-SCOPES: 2 apps, 2 scopes PASS" (exit 0). On failure
# "PHASE1-SCOPES: 2 apps, 2 scopes FAIL (reason; ...)" (exit 1). When the image, OVMF, QEMU or the boot
# script is missing it prints "PHASE1-SCOPES: SKIP <reason>" and exits 77; a problem inside the guest is
# always a FAIL. Environment: WCOS_SCOPES_BOOT_TIMEOUT (seconds for the boot, default 900),
# WCOS_SCOPES_OUT (results folder), WCOS_SCOPES_IMAGE (image path, test hook).
# Never run while another QEMU job holds the slot.
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2" cur=""
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]] || [[ "$p" =~ [[:cntrl:]] ]]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  case "$p" in
    ..|../*|*/..|*/../*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe $label path" >&2; exit 2 ;;
  esac
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  cur="${p%/}"
  while [[ "$cur" == */* ]]; do
    cur="${cur%/*}"
    [ -z "$cur" ] && cur="/"
    if [ -L "$cur" ] || [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      echo "error: unsafe $label path" >&2; exit 2
    fi
    if [ "$cur" = "/" ]; then break; fi
  done
  return 0
}

_scrub_path() {
  local s="${1:-}" _sed _expr
  _sed="$(command -v sed 2>/dev/null || { [ -x /usr/bin/sed ] && echo /usr/bin/sed || echo /bin/sed; })"
  _expr='s#[A-Za-z]:[/\\]+Users[/\\]+[^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root($|[^A-Za-z0-9_-])#/<user-dir>\1#gI'
  if [[ "$s" == *%* || "$s" == *"&"* ]]; then
    local out="" rest="$s" tok dec prev pass hex val ch scrubbed tmp i len tail
    local _re_u='^[uU]00([0-9A-Fa-f]{2})$'
    local _re_named='^&([Bb][Ss][Oo][Ll]|[Ss][Oo][Ll]);'
    local _re_dec='^&#([0-9]{1,7});'
    local _re_hex='^&#[xX]([0-9A-Fa-f]{1,6});'
    while [ -n "$rest" ]; do
      if [[ "$rest" =~ ^([[:space:]]+) ]]; then
        out+="${BASH_REMATCH[1]}"
        rest="${rest#"${BASH_REMATCH[1]}"}"
        continue
      fi
      if [[ "$rest" =~ ^([^[:space:]]+) ]]; then
        tok="${BASH_REMATCH[1]}"
        rest="${rest#"$tok"}"
      else
        break
      fi
      if [[ "$tok" == *%* || "$tok" == *"&"* ]]; then
        dec="$tok"
        for pass in 1 2 3; do
          prev="$dec"
          tmp=""
          i=0
          len=${#dec}
          while [ "$i" -lt "$len" ]; do
            if [ "${dec:i:1}" = "%" ]; then
              if [ $((i + 5)) -lt "$len" ] && [[ "${dec:i+1:5}" =~ $_re_u ]]; then
                hex="${BASH_REMATCH[1]}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 6))
                  continue
                fi
              elif [ $((i + 2)) -lt "$len" ] && [[ "${dec:i+1:2}" =~ ^[0-9A-Fa-f]{2}$ ]]; then
                hex="${dec:i+1:2}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 3))
                  continue
                fi
              fi
            elif [ "${dec:i:1}" = "&" ]; then
              tail="${dec:i}"
              if [[ "$tail" =~ $_re_named ]]; then
                if [[ "${BASH_REMATCH[1]}" == [Bb]* ]]; then
                  tmp+='\'
                else
                  tmp+='/'
                fi
                i=$((i + ${#BASH_REMATCH[0]}))
                continue
              elif [[ "$tail" =~ $_re_dec ]]; then
                val=$((10#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              elif [[ "$tail" =~ $_re_hex ]]; then
                val=$((16#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              fi
            fi
            tmp+="${dec:i:1}"
            i=$((i + 1))
          done
          dec="$tmp"
          if [ "$dec" = "$prev" ]; then
            break
          fi
        done
        if [ "$dec" != "$tok" ]; then
          scrubbed="$(printf '%s' "$dec" | "$_sed" -E "$_expr")"
          if [ "$scrubbed" != "$dec" ]; then
            out+="$scrubbed"
            continue
          fi
        fi
      fi
      out+="$tok"
    done
    s="$out"
  fi
  printf '%s' "$s" | "$_sed" -E "$_expr"
}

_reject_readonly_dir() {
  local label="$1" p="$2" cur=""
  cur="${p%/}"
  [ -z "$cur" ] && cur="/"
  while [ ! -e "$cur" ] && [ "$cur" != "/" ]; do
    if [[ "$cur" == */* ]]; then
      cur="${cur%/*}"
      [ -z "$cur" ] && cur="/"
    else
      cur="."
      break
    fi
  done
  if [ -L "$cur" ] || [ ! -d "$cur" ]; then
    echo "error: unsafe $label directory: $(_scrub_path "$p")" >&2; exit 2
  fi
  if ! python3 - "$cur" <<'PYEOF'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
    sv = os.statvfs(p)
except OSError:
    sys.exit(1)
if not stat.S_ISDIR(st.st_mode):
    sys.exit(1)
if (st.st_mode & 0o222) == 0:
    sys.exit(1)
if sv.f_flag & getattr(os, "ST_RDONLY", 1):
    sys.exit(1)
sys.exit(0)
PYEOF
  then
    echo "error: read-only $label directory: $(_scrub_path "$p")" >&2; exit 2
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -L "$p" ] || [ -d "$p" ] || [ ! -f "$p" ]; then
    echo "error: unreadable $label file: $(_scrub_path "$p")" >&2; exit 2
  fi
  if ! python3 - "$p" <<'PYEOF'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
    sys.exit(1)
sys.exit(0)
PYEOF
  then
    echo "error: unreadable $label file: $(_scrub_path "$p")" >&2; exit 2
  fi
}

if [ -n "${WCOS_SCOPES_IMAGE+x}" ]; then _reject_unsafe_path "WCOS_SCOPES_IMAGE" "$WCOS_SCOPES_IMAGE"; fi
if [ -n "${WCOS_SCOPES_OUT+x}" ]; then _reject_unsafe_path "WCOS_SCOPES_OUT" "$WCOS_SCOPES_OUT"; fi
if [ -n "${WCOS_SCOPES_BOOT_TIMEOUT+x}" ] && { ! [[ "$WCOS_SCOPES_BOOT_TIMEOUT" =~ ^[0-9]+$ ]] || [ "$WCOS_SCOPES_BOOT_TIMEOUT" -lt 1 ] || [ "$WCOS_SCOPES_BOOT_TIMEOUT" -gt 86400 ]; }; then echo "error: invalid WCOS_SCOPES_BOOT_TIMEOUT" >&2; exit 2; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
cd "$ROOT" || exit 1
IMG="${WCOS_SCOPES_IMAGE:-kernel/systemd-image/work/wcos-systemd.img}"
BOOT=kernel/systemd-image/systemd-boot-test.sh
PAYLOAD=compat/launcher/guest/phase1-scopes-units
HELPER=compat/launcher/wcos-run-helper
BOOTLOG=kernel/systemd-image/work/systemd-boot-test.log

skip() { echo "PHASE1-SCOPES: SKIP $*"; exit 77; }

# judge LOGFILE BOOT_RC SHA_CHANGED -> prints the verdict line, returns 0 on PASS
judge() {
  local log="$1" boot_rc="$2" sha_changed="$3" why=()
  local clean; clean=$(head -c 16777216 -- "$log" 2>/dev/null | tr -d '\r' || true)
  has() { printf '%s\n' "$clean" | grep -aq -- "$1"; }
  if ! has "PHASE1-SCOPES-GUEST: RESULT 2 apps, 2 scopes PASS"; then
    local g; g=$(printf '%s\n' "$clean" | grep -a "PHASE1-SCOPES-GUEST: RESULT" | tail -n1 | sed 's/.*PHASE1-SCOPES-GUEST: //' || true)
    why+=("guest: ${g:-no RESULT line}")
  fi
  has "PHASE1-SCOPES-GUEST: DONE" || why+=("guest check did not finish")
  if printf '%s\n' "$clean" | grep -a "PHASE1-SCOPES-GUEST: " | grep -aq "FAIL"; then why+=("guest printed a FAIL line"); fi
  has "WCOS-EXTRA: started wcos-phase1-scopes.service" || why+=("payload unit was not started")
  has "WCOS-BOOTCHECK: OK" || why+=("no WCOS-BOOTCHECK OK")
  printf '%s\n' "$clean" | grep -aEq "systemd-boot-test: [0-9]+ passed, 0 failed|WCOS-SYSTEMD-OK" || why+=("boot test not green")
  [ "$boot_rc" = 0 ] || why+=("boot test exit $boot_rc")
  [ "$sha_changed" = 0 ] || why+=("image sha256 changed during the boot")
  if [ ${#why[@]} -eq 0 ]; then
    echo "PHASE1-SCOPES: 2 apps, 2 scopes PASS"; return 0
  fi
  local IFS=';'; echo "PHASE1-SCOPES: 2 apps, 2 scopes FAIL (${why[*]})"; return 1
}

if [ "${1:-}" = --verdict-only ]; then
  [ $# -eq 2 ] || { echo "usage: $0 [--verdict-only SERIAL_LOG]" >&2; exit 2; }
  _reject_unsafe_path "--verdict-only" "$2"
  [ -e "$2" ] || { echo "PHASE1-SCOPES: 2 apps, 2 scopes FAIL (no such log: $(_scrub_path "$2"))"; exit 1; }
  _reject_unreadable_file "--verdict-only" "$2"
  rc=0; judge "$2" 0 0 || rc=$?; exit "$rc"
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--verdict-only SERIAL_LOG]" >&2; exit 2
fi

[ -e "$IMG" ] || skip "$IMG missing (build it with kernel/systemd-image/build-image.sh)"
[ -r /usr/share/OVMF/OVMF_CODE_4M.fd ] && [ -r /usr/share/OVMF/OVMF_VARS_4M.fd ] || skip "OVMF firmware missing"
command -v qemu-system-x86_64 >/dev/null || skip "qemu-system-x86_64 missing"
[ -x "$BOOT" ] || skip "$BOOT missing"
for t in sha256sum timeout; do command -v "$t" >/dev/null || skip "$t missing"; done
# our own files are part of the repo: missing means a broken checkout, not a missing environment
[ -d "$PAYLOAD" ] && [ -f "$HELPER" ] || { echo "PHASE1-SCOPES: 2 apps, 2 scopes FAIL (payload $PAYLOAD or $HELPER missing)"; exit 1; }

OUTDIR="${WCOS_SCOPES_OUT:-testing/results/phase1-scopes-$(date +%Y%m%d-%H%M%S)}"
[ ! -e "$OUTDIR" ] || [ -d "$OUTDIR" ] || { echo "error: OUTDIR is not a directory: $(_scrub_path "$OUTDIR")" >&2; exit 2; }
_reject_readonly_dir "OUTDIR" "$OUTDIR"
STAGE="$OUTDIR/payload"
mkdir -p "$OUTDIR" && rm -rf "$STAGE" && cp -a "$PAYLOAD" "$STAGE" \
  && install -d -m 0755 "$STAGE/usr/libexec/wcos" && install -m 0755 "$HELPER" "$STAGE/usr/libexec/wcos/wcos-run-helper" \
  || { echo "PHASE1-SCOPES: 2 apps, 2 scopes FAIL (cannot stage the payload in $OUTDIR)"; exit 1; }
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
SHA_BEFORE=$(sha256sum "$IMG" | cut -d' ' -f1)
echo "PHASE1-SCOPES: image $IMG sha256 $SHA_BEFORE"
echo "PHASE1-SCOPES: payload staged in $STAGE (guest units + real wcos-run-helper)"

START=$(date +%s)
BOOT_RC=0; timeout "${WCOS_SCOPES_BOOT_TIMEOUT:-900}" "$BOOT" --extra-units "$STAGE" > "$OUTDIR/boot-test.out" 2>&1 || BOOT_RC=$?
echo "PHASE1-SCOPES: boot finished in $(( $(date +%s) - START ))s, boot test exit $BOOT_RC"
head -c 16777216 -- "$BOOTLOG" 2>/dev/null | tr -d '\r' > "$OUTDIR/serial.clean.log" || true
grep -a "PHASE1-SCOPES-GUEST\|WCOS-BOOTCHECK\|WCOS-EXTRA\|systemd-boot-test:" "$OUTDIR/boot-test.out" | sed 's/^/  | /' | head -80 || true
SHA_AFTER=$(sha256sum "$IMG" | cut -d' ' -f1)
CHANGED=0; [ "$SHA_BEFORE" = "$SHA_AFTER" ] || CHANGED=1
rc=0; judge "$OUTDIR/serial.clean.log" "$BOOT_RC" "$CHANGED" || rc=$?
echo "PHASE1-SCOPES: logs in $OUTDIR"
exit $rc
