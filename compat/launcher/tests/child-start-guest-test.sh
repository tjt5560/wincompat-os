#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Boots an image that has Wine and the launcher, and runs guest/child-start in it. Not part of smoke: needs a QEMU slot.
#   child-start-guest-test.sh IMAGE BOOT_SCRIPT OUTDIR
# BOOT_SCRIPT is kernel/systemd-image/run-uefi-qemu.sh or a copy. It never writes to IMAGE.
# Uses the launcher that is in the image, not this checkout's. Exit 0 pass, 1 fail.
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

[ $# -eq 3 ] || { echo "usage: $0 IMAGE BOOT_SCRIPT OUTDIR" >&2; exit 2; }
_reject_unsafe_path "IMAGE" "$1"
_reject_unsafe_path "BOOT_SCRIPT" "$2"
_reject_unsafe_path "OUTDIR" "$3"
if [ -n "${QEMU_TIMEOUT+x}" ] && { ! [[ "${QEMU_TIMEOUT}" =~ ^[0-9]+$ ]] || [ "${QEMU_TIMEOUT}" -lt 1 ] || [ "${QEMU_TIMEOUT}" -gt 86400 ]; }; then
  echo "error: invalid QEMU_TIMEOUT" >&2; exit 2
fi
_reject_unreadable_file "IMAGE" "$1"
_reject_unreadable_file "BOOT_SCRIPT" "$2"
[ -x "$2" ] || { echo "error: BOOT_SCRIPT is not executable: $(_scrub_path "$2")" >&2; exit 2; }
[ ! -e "$3" ] || [ -d "$3" ] || { echo "error: OUTDIR is not a directory: $(_scrub_path "$3")" >&2; exit 2; }
_reject_readonly_dir "OUTDIR" "$3"
SRC="$(cd "$(dirname "$0")/../guest/child-start" && pwd)"
IMG="$(realpath "$1")"; BOOT="$(realpath "$2")"; mkdir -p "$3"; OUT="$(realpath "$3")"
rm -rf "$OUT/stage"; cp -r "$SRC/guest-root" "$OUT/stage"
mkdir -p "$OUT/stage/opt/wcos-child-start"
make -s -C "$SRC" OUT="$OUT/stage/opt/wcos-child-start"
cp "$SRC/watch_opens.py" "$OUT/stage/opt/wcos-child-start/"
chmod -R u=rwX,go=rX "$OUT/stage"; chmod 0755 "$OUT/stage/opt/wcos-child-start/"*.exe
before="$(sha256sum < "$IMG")"
rc=0; QEMU_LOG="$OUT/serial.log" QEMU_TIMEOUT="${QEMU_TIMEOUT:-2400}" "$BOOT" --extra-units "$OUT/stage" "$IMG" || rc=$?
head -c 16777216 -- "$OUT/serial.log" 2>/dev/null | tr -d '\r' | grep -a -- "CHILDSTART-GUEST" | sed 's/.*CHILDSTART-GUEST/CHILDSTART-GUEST/' > "$OUT/guest.log" || true
cat "$OUT/guest.log"
echo "image sha256 ${before%% *}"
[ "$before" = "$(sha256sum < "$IMG")" ] || { echo "CHILDSTART: FAIL (image changed)"; exit 1; }
if [ "$rc" = 0 ] && grep -qx "CHILDSTART-GUEST: RESULT PASS" "$OUT/guest.log"; then echo "CHILDSTART: PASS"; else
  echo "CHILDSTART: FAIL (boot exit $rc)"; exit 1; fi
