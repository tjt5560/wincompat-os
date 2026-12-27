#!/usr/bin/env bash
# shellcheck disable=SC2015  # A && B || C is intended: C is the failure path
# SPDX-License-Identifier: MIT
# End-to-end launch scan check: boot the systemd image with a test-only guest payload that launches an app through the
# REAL launcher (wcos-run / wcos-run-helper) and asserts that the broker's journal line for the LAUNCH scan carries the
# derived app id ("wcos-broker: SCAN app_id=<id> reason=scope ..."), not "unknown". Also a blocked launch (EICAR built
# at run time): exit 126, the app never starts, outcome=malicious.
#
#   compat/launcher/tests/launch-scan-test.sh                       boot the guest, mode standin (needs the QEMU slot)
#   compat/launcher/tests/launch-scan-test.sh --mode 7zip           same, with real Wine running 7zr.exe (needs an image
#                                                                   with systemd + broker + Wine; WCOS_LAUNCHSCAN_IMAGE)
#   compat/launcher/tests/launch-scan-test.sh --verdict-only LOG [--mode M]   judge an existing serial log, no boot
#
# NOT part of smoke or smoke-all: it only runs when invoked by name, and it boots QEMU (one run per slot).
# Staged into the guest for one boot (no image rebuild, no root on the host): the guest check, a launcher config
# written by the check, stand-ins for wine/wineserver (standin mode), and COPIES of the launcher files from this
# checkout: wcos-run-helper, wcos-scan-step, wcos-gate, wcos_scan.py (replaces the image's copy for this boot) and wcos-run.
# PASS needs ALL of: the guest verdict "RESULT launch-scan <mode> ... PASS" and "DONE", no FAIL in a guest RESULT or stage
# line, WCOS-EXTRA started the unit, WCOS-BOOTCHECK OK, the boot test green, and the image sha256 unchanged.
# Prints "LAUNCHSCAN: <mode> PASS" (exit 0) or "LAUNCHSCAN: <mode> FAIL (reasons)" (exit 1); "LAUNCHSCAN: SKIP <why>" and
# exit 77 when the image, OVMF, QEMU or the boot script is missing. A problem inside the guest is always a FAIL.
# Environment: WCOS_LAUNCHSCAN_BOOT_TIMEOUT (default 1800 s), WCOS_LAUNCHSCAN_OUT, WCOS_LAUNCHSCAN_IMAGE.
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

if [ -n "${WCOS_LAUNCHSCAN_IMAGE+x}" ]; then _reject_unsafe_path "WCOS_LAUNCHSCAN_IMAGE" "$WCOS_LAUNCHSCAN_IMAGE"; fi
if [ -n "${WCOS_LAUNCHSCAN_OUT+x}" ]; then _reject_unsafe_path "WCOS_LAUNCHSCAN_OUT" "$WCOS_LAUNCHSCAN_OUT"; fi
if [ -n "${WCOS_LAUNCHSCAN_BOOT_TIMEOUT+x}" ] && { ! [[ "$WCOS_LAUNCHSCAN_BOOT_TIMEOUT" =~ ^[0-9]+$ ]] || [ "$WCOS_LAUNCHSCAN_BOOT_TIMEOUT" -lt 1 ] || [ "$WCOS_LAUNCHSCAN_BOOT_TIMEOUT" -gt 86400 ]; }; then echo "error: invalid WCOS_LAUNCHSCAN_BOOT_TIMEOUT" >&2; exit 2; fi
if [ -n "${WCOS_LAUNCHSCAN_FIRST_BUDGET+x}" ] && { ! [[ "$WCOS_LAUNCHSCAN_FIRST_BUDGET" =~ ^[0-9]+$ ]] || [ "$WCOS_LAUNCHSCAN_FIRST_BUDGET" -lt 1 ] || [ "$WCOS_LAUNCHSCAN_FIRST_BUDGET" -gt 86400 ]; }; then echo "error: invalid WCOS_LAUNCHSCAN_FIRST_BUDGET" >&2; exit 2; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
cd "$ROOT" || exit 1
IMG="${WCOS_LAUNCHSCAN_IMAGE:-}"
IMG_SET=0; [ -z "$IMG" ] || IMG_SET=1
WINE_IMG=kernel/systemd-image/work/wcos-systemd-wine.img
PLAIN_IMG=kernel/systemd-image/work/wcos-systemd.img
BOOT=kernel/systemd-image/systemd-boot-test.sh
PAYLOAD=compat/launcher/guest/launch-scan-units
L=compat/launcher
BOOTLOG=kernel/systemd-image/work/systemd-boot-test.log
MODE=standin; VERDICT_LOG=""; BLOCK_DEFS=auto; SEVENZR=""; USER_NAME=""; STAGE_ONLY=0
USAGE="usage: $0 [--mode standin|7zip] [--image IMG] [--block-defs hash|yara] [--7zr PATH] [--user NAME] [--verdict-only SERIAL_LOG] [--stage-only]"

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; MODE="$2"; shift 2 ;;
    --verdict-only) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; _reject_unsafe_path "--verdict-only" "$2"; VERDICT_LOG="$2"; shift 2 ;;
    --image) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; _reject_unsafe_path "--image" "$2"; IMG="$2"; IMG_SET=1; shift 2 ;;
    --block-defs) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; BLOCK_DEFS="$2"; shift 2 ;;
    --7zr) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; _reject_unsafe_path "--7zr" "$2"; SEVENZR="$2"; shift 2 ;;
    --user) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; if [ -z "$2" ] || [[ "$2" =~ ^[[:space:]]+$ ]] || [[ "$2" =~ [[:cntrl:]] ]]; then echo "error: unsafe --user" >&2; exit 2; fi; USER_NAME="$2"; shift 2 ;;
    --stage-only) STAGE_ONLY=1; shift ;;
    *) echo "$USAGE" >&2; exit 2 ;;
  esac
done
case "$MODE" in standin|7zip) ;; *) echo "$USAGE" >&2; exit 2 ;; esac
case "$BLOCK_DEFS" in auto|hash|yara) ;; *) echo "$USAGE" >&2; exit 2 ;; esac
# default image: the WINE=1 variant for --mode 7zip, the normal systemd image for standin
if [ "$IMG_SET" = 0 ]; then
  if [ "$MODE" = 7zip ]; then IMG="$WINE_IMG"; else IMG="$PLAIN_IMG"; fi
fi
[ "$BLOCK_DEFS" != auto ] || { if [ "$MODE" = 7zip ]; then BLOCK_DEFS="yara"; else BLOCK_DEFS="hash"; fi; }

skip() { echo "LAUNCHSCAN: SKIP $*"; exit 77; }

# judge LOGFILE BOOT_RC SHA_CHANGED -> prints the verdict line, returns 0 on PASS
judge() {
  local log="$1" boot_rc="$2" sha_changed="$3" why=()
  local clean; clean=$(head -c 16777216 -- "$log" 2>/dev/null | tr -d '\r' || true)
  has() { printf '%s\n' "$clean" | grep -aq -- "$1"; }
  if ! printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: RESULT launch-scan $MODE via=[a-z-]+ PASS"; then
    local g; g=$(printf '%s\n' "$clean" | grep -a "LAUNCHSCAN-GUEST: RESULT" | tail -n1 | sed 's/.*LAUNCHSCAN-GUEST: //' || true)
    why+=("guest: ${g:-no RESULT line}")
  fi
  has "LAUNCHSCAN-GUEST: DONE" || why+=("guest check did not finish")
  if [ "$MODE" = 7zip ] && printf '%s\n' "$clean" | grep -aq "LAUNCHSCAN-GUEST: TIMEOUT stage=first-launch" \
     && ! printf '%s\n' "$clean" | grep -aE "LAUNCHSCAN-GUEST: (RESULT|stage )" | grep -aq "FAIL"; then
    echo "LAUNCHSCAN: 7zip TIMEOUT stage=first-launch"; return 77
  fi
  if printf '%s\n' "$clean" | grep -aqi "AccessDenied"; then why+=("a Scan call was rejected with AccessDenied: the drop to wcos-app (uid 1001) did not happen"); fi
  if printf '%s\n' "$clean" | grep -aq "LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN .* uid=1002 "; then why+=("a SCAN line has uid=1002: the drop to wcos-app (uid 1001) did not happen"); fi
  if [ "$MODE" = 7zip ]; then
    # only when no guest launch went through sudo at all (a FAIL verdict carries no via=, the launch lines do)
    printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: (RESULT launch-scan 7zip via=sudo PASS|launch via=sudo )" \
      || why+=("7zip mode did not go through sudo (via=sudo)")
    has "LAUNCHSCAN-GUEST: stage roundtrip: PASS" || why+=("no passing 7zr add+extract round trip")
    printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: first-launch prefix_init_s=[0-9]" || why+=("no first-launch prefix_init_s line")
    printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: prefix dir: /var/lib/wcos-app/.wcos/prefix exists=" || why+=("no prefix dir check line")
    has "LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users" || why+=("no passing wcos-app group check")
    printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: wcos-run check: PASS sha256=[0-9a-f]{16}([[:space:]]|$)" \
      || why+=("no passing wcos-run check (image /usr/bin/wcos-run vs the checkout's sha256)")
    printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=[a-z0-9][a-z0-9_-]* reason=scope peer_pid=[0-9]+ uid=1001 " \
      || why+=("no SCAN line with a derived app_id, reason=scope and uid=1001")
    printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: 7zr pin: .* corpus pin=[0-9a-f]{64}" || why+=("no 7zr pin check")
  fi
  if [ "$BLOCK_DEFS" = yara ]; then
    has "LAUNCHSCAN-GUEST: broker engines=yara+sha256" || why+=("yara mode: broker engines are not yara+sha256")
    has "detected (yara:WCOS_EICAR_Test_File)" || why+=("yara mode: the blocked line does not name yara:WCOS_EICAR_Test_File")
  else
    printf '%s\n' "$clean" | grep -aq "LAUNCHSCAN-GUEST: hash defs: defs_version before=" || why+=("hash mode: no defs_version check line")
    if printf '%s\n' "$clean" | grep -aq "LAUNCHSCAN-GUEST: hash defs: .*MISMATCH"; then why+=("hash mode: defs_version did not return to its original value"); fi
    printf '%s\n' "$clean" | grep -aq "LAUNCHSCAN-GUEST: hash defs: bind mount removed" || why+=("hash mode: no cleanup line (bind mount removed)")
  fi
  if printf '%s\n' "$clean" | grep -aE "LAUNCHSCAN-GUEST: (RESULT|stage )" | grep -aq "FAIL"; then why+=("guest printed a FAIL line"); fi
  # the pass bar itself, read from the broker's own journal line as copied into the guest log
  printf '%s\n' "$clean" | grep -aEq "LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=[a-z0-9][a-z0-9_-]* reason=scope " \
    || why+=("no SCAN line with a derived app_id and reason=scope")
  if printf '%s\n' "$clean" | grep -aq "LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=unknown "; then why+=("a SCAN line has app_id=unknown"); fi
  has "WCOS-EXTRA: started wcos-launch-scan.service" || why+=("payload unit was not started")
  has "WCOS-BOOTCHECK: OK" || why+=("no WCOS-BOOTCHECK OK")
  printf '%s\n' "$clean" | grep -aEq "systemd-boot-test: [0-9]+ passed, 0 failed|WCOS-SYSTEMD-OK" || why+=("boot test not green")
  [ "$boot_rc" = 0 ] || why+=("boot test exit $boot_rc")
  [ "$sha_changed" = 0 ] || why+=("image sha256 changed during the boot")
  if [ ${#why[@]} -eq 0 ]; then
    echo "LAUNCHSCAN: $MODE PASS"; return 0
  fi
  local IFS=';'; echo "LAUNCHSCAN: $MODE FAIL (${why[*]})"; return 1
}

if [ -n "$VERDICT_LOG" ]; then
  [ -e "$VERDICT_LOG" ] || { echo "LAUNCHSCAN: $MODE FAIL (no such log: $(_scrub_path "$VERDICT_LOG"))"; exit 1; }
  _reject_unreadable_file "--verdict-only" "$VERDICT_LOG"
  judge "$VERDICT_LOG" 0 0; exit $?
fi

# --stage-only: build the payload in $OUTDIR/payload and stop (offline check of what would be injected; no boot)
if [ "$STAGE_ONLY" = 0 ]; then
[ -e "$IMG" ] || skip "$IMG missing (build it with kernel/systemd-image/build-image.sh)"
[ -r /usr/share/OVMF/OVMF_CODE_4M.fd ] && [ -r /usr/share/OVMF/OVMF_VARS_4M.fd ] || skip "OVMF firmware missing"
command -v qemu-system-x86_64 >/dev/null || skip "qemu-system-x86_64 missing"
[ -x "$BOOT" ] || skip "$BOOT missing"
for t in sha256sum timeout; do command -v "$t" >/dev/null || skip "$t missing"; done
# our own files are part of the repo: missing means a broken checkout, not a missing environment
fi
for f in "$PAYLOAD" "$L/wcos-run-helper" "$L/wcos-scan-step" "$L/wcos-gate" "$L/wcos_scan.py" "$L/wcos-run"; do
  [ -e "$f" ] || { echo "LAUNCHSCAN: $MODE FAIL ($f missing)"; exit 1; }
done

# wcos-run staging. standin: the checkout's wcos-run goes into the payload (the normal image has no launcher).
# 7zip: the WINE=1 image registers binfmt ":wcos-wine:M::MZ::/usr/bin/wcos-run:F"; the F flag keeps /usr/bin/wcos-run
# open, so cp cannot overwrite it ("Text file busy") and wcos-extra-units fails before the test unit starts. The image's
# copy is meant to be the checkout's file, so 7zip leaves it out of the payload and stages its sha256 instead; the guest
# check compares /usr/bin/wcos-run with it ("wcos-run check: PASS|FAIL").
stage_wcos_run() {
  if [ "$MODE" = 7zip ]; then
    rm -f "$STAGE/usr/bin/wcos-run" \
      && sha256sum "$L/wcos-run" | cut -d' ' -f1 > "$STAGE/etc/wcos-launch-scan.wcos-run-sha256"
  else
    install -m 0755 "$L/wcos-run" "$STAGE/usr/bin/wcos-run"
  fi
}

OUTDIR="${WCOS_LAUNCHSCAN_OUT:-testing/results/launch-scan-$(date +%Y%m%d-%H%M%S)}"
# this script's own output (LAUNCHSCAN lines, guest excerpt, verdict) is also kept in $OUTDIR/host.out
[ ! -e "$OUTDIR" ] || [ -d "$OUTDIR" ] || { echo "error: OUTDIR is not a directory: $(_scrub_path "$OUTDIR")" >&2; exit 2; }
_reject_readonly_dir "OUTDIR" "$OUTDIR"
_reject_unsafe_path "host.out" "$OUTDIR/host.out"
mkdir -p "$OUTDIR" || { echo "LAUNCHSCAN: $MODE FAIL (cannot create $(_scrub_path "$OUTDIR"))"; exit 1; }
exec > >(tee -a "$OUTDIR/host.out") 2>&1
HOST_TEE=$!
trap 'exec 1>&- 2>&-; wait "$HOST_TEE" 2>/dev/null' EXIT
STAGE="$OUTDIR/payload"
mkdir -p "$OUTDIR" && rm -rf "$STAGE" && cp -a "$PAYLOAD" "$STAGE" \
  && install -d -m 0755 "$STAGE/usr/libexec/wcos" "$STAGE/usr/bin" "$STAGE/etc" \
  && install -m 0755 "$L/wcos-run-helper" "$L/wcos-scan-step" "$L/wcos-gate" "$STAGE/usr/libexec/wcos/" \
  && install -m 0644 "$L/wcos_scan.py" "$STAGE/usr/libexec/wcos/wcos_scan.py" \
  && stage_wcos_run \
  && printf '%s\n' "$MODE" > "$STAGE/etc/wcos-launch-scan.mode" \
  && printf '%s\n' "$BLOCK_DEFS" > "$STAGE/etc/wcos-launch-scan.block-defs" \
  && { [ -z "$SEVENZR" ] || printf '%s\n' "$SEVENZR" > "$STAGE/etc/wcos-launch-scan.7zr"; } \
  && { [ -z "$USER_NAME" ] || printf '%s\n' "$USER_NAME" > "$STAGE/etc/wcos-launch-scan.user"; } \
  && printf '%s\n' "${WCOS_LAUNCHSCAN_FIRST_BUDGET:-600}" > "$STAGE/etc/wcos-launch-scan.first-budget" \
  && PIN7=$(python3 -c 'import sys,tomllib; print([a for a in tomllib.load(open(sys.argv[1],"rb"))["app"] if a["id"]=="7zip-7zr-26.06"][0]["sha256"])' compat/apps/corpus.toml) \
  && printf '%s\n' "$PIN7" > "$STAGE/etc/wcos-launch-scan.7zr-sha256" \
  || { echo "LAUNCHSCAN: $MODE FAIL (cannot stage the payload in $OUTDIR)"; exit 1; }
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
if [ "$STAGE_ONLY" = 1 ]; then
  echo "LAUNCHSCAN: staged $MODE payload in $STAGE: $(cd "$STAGE" && find . -type f | LC_ALL=C sort | tr '\n' ' ')"
  exit 0
fi
SHA_BEFORE=$(sha256sum "$IMG" | cut -d' ' -f1)
echo "LAUNCHSCAN: image $IMG sha256 $SHA_BEFORE"
echo "LAUNCHSCAN: payload staged in $STAGE (mode $MODE, block-defs $BLOCK_DEFS; guest check + launcher files from this checkout)"

START=$(date +%s)
if [ "$(realpath "$IMG")" = "$(realpath "$PLAIN_IMG")" ]; then
  BOOT_RC=0; timeout "${WCOS_LAUNCHSCAN_BOOT_TIMEOUT:-1800}" "$BOOT" --extra-units "$STAGE" > "$OUTDIR/boot-test.out" 2>&1 || BOOT_RC=$?
else
  # systemd-boot-test.sh always boots the normal image, so another image is booted with run-uefi-qemu.sh directly and
  # the same markers are checked here (boot-test.out gets a "systemd-boot-test: N passed, M failed" line).
  UEFI=kernel/systemd-image/run-uefi-qemu.sh
  [ -x "$UEFI" ] || skip "$UEFI missing"
  # the first 7zr launch may take up to the first-launch budget (600 s) on top of the boot; QEMU's own default is 900 s
  BOOT_RC=0; timeout "${WCOS_LAUNCHSCAN_BOOT_TIMEOUT:-2400}" env QEMU_TIMEOUT="${QEMU_TIMEOUT:-2400}" QEMU_LOG="$BOOTLOG" "$UEFI" --extra-units "$STAGE" "$IMG" > "$OUTDIR/qemu.out" 2>&1 || BOOT_RC=$?
  head -c 16777216 -- "$BOOTLOG" 2>/dev/null | tr -d '\r' > "$OUTDIR/serial.clean.log" || true
  bp=0; bf=0
  for pat in "WCOS-SELFTEST: loader=systemd-boot " "WCOS-SELFTEST: pid1=systemd" "WCOS-BOOTCHECK: OK" "(^|: )WCOS-SYSTEMD-OK$" "reboot: Power down"; do
    if grep -aEq "$pat" "$OUTDIR/serial.clean.log"; then bp=$((bp+1)); else bf=$((bf+1)); echo "  missing marker: $pat"; fi
  done
  { cat "$OUTDIR/qemu.out"; grep -a "WCOS-\|LAUNCHSCAN" "$OUTDIR/serial.clean.log"; echo "systemd-boot-test: $bp passed, $bf failed"; } > "$OUTDIR/boot-test.out"
  [ "$bf" = 0 ] || BOOT_RC=1
fi
echo "LAUNCHSCAN: boot finished in $(( $(date +%s) - START ))s, boot test exit $BOOT_RC"
head -c 16777216 -- "$BOOTLOG" 2>/dev/null | tr -d '\r' > "$OUTDIR/serial.clean.log"
# systemd-boot-test.sh only echoes WCOS- lines, so the guest check's lines are copied from the serial log itself;
# the suite entries require several LAUNCHSCAN-GUEST lines on this script's stdout.
# up to 400: a first-launch timeout adds at most 240 bounded 'diag:' lines
grep -a "LAUNCHSCAN-GUEST\|WCOS-BOOTCHECK\|WCOS-EXTRA" "$OUTDIR/serial.clean.log" | sed 's/^/  | /' | head -400 || true
grep -a "systemd-boot-test:" "$OUTDIR/boot-test.out" | sed 's/^/  | /' || true
SHA_AFTER=$(sha256sum "$IMG" | cut -d' ' -f1)
CHANGED=0; [ "$SHA_BEFORE" = "$SHA_AFTER" ] || CHANGED=1
{
  echo "image $IMG"
  echo "sha256 before $SHA_BEFORE"
  echo "sha256 after  $SHA_AFTER"
  echo "mode $MODE block-defs $BLOCK_DEFS"
} > "$OUTDIR/image-sha256.txt"
echo "LAUNCHSCAN: image sha256 after the boot $SHA_AFTER (recorded in $OUTDIR/image-sha256.txt)"
rc=0; judge "$OUTDIR/serial.clean.log" "$BOOT_RC" "$CHANGED" || rc=$?
echo "LAUNCHSCAN: logs in $OUTDIR"
exit $rc
