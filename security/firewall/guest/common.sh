# SPDX-License-Identifier: MPL-2.0
# shellcheck shell=bash
# shellcheck disable=SC2034
# Shared settings and path guards for the firewall guest probe scripts (sourced, not run).
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
FWDIR=$REPO/security/firewall
# build outputs go to a git-ignored folder (security/.gitignore); override for tests with WCOS_FW_WORK
WORK=${WCOS_FW_WORK-$HERE/work}
KERNEL=${WCOS_KERNEL-$REPO/kernel/boot/work/bzImage-wcos}
# number of PASS lines the guest prints when everything works (see README.md)
EXPECTED_PASSED=53

_fw_scrub_path() {
  local s=${1:-} sed_bin="" out
  sed_bin=$(command -v sed 2>/dev/null || true)
  if [ -z "$sed_bin" ]; then
    for cand in /usr/bin/sed /bin/sed; do
      if [ -x "$cand" ]; then
        sed_bin=$cand
        break
      fi
    done
  fi
  if [ -z "$sed_bin" ]; then
    printf '%s' "${s//[[:cntrl:]]/ }"
    return 0
  fi
  local sed_pii='s#[A-Za-z]:(\\{1,2}|/)Users(\\{1,2}|/)[^]\\/[:space:]'\''"`:;,)]+#/<user-dir>#gI; s#(/home|/Users|/run/media|/media|/mnt)/[^]/[:space:]'\''"`:;,)]+#/<user-dir>#gI; s#(^|[^A-Za-z0-9_.-]|file://localhost)/root([/\\][^]/\\[:space:]'\''"`:;,)]*)?($|[^A-Za-z0-9_-])#\1/<user-dir>\3#gI'
  local sed_expr="$sed_pii; s#[[:cntrl:]]# #g"
  out="$s"
  if [[ "$out" == *%* || "$out" == *\\* || "$out" == *\&* ]]; then
    local rest="$out" res="" tok dec sub hex val ch t
    while [ -n "$rest" ]; do
      if [[ "$rest" =~ ^([[:space:]]+)(.*)$ ]]; then
        res+="${BASH_REMATCH[1]}"
        rest="${BASH_REMATCH[2]}"
      elif [[ "$rest" =~ ^([^[:space:]]+)(.*)$ ]]; then
        tok="${BASH_REMATCH[1]}"
        rest="${BASH_REMATCH[2]}"
        if [[ "$tok" == *%* || "$tok" == *\\* || "$tok" == *\&* ]]; then
          dec="$tok"
          local _pass nxt
          for _pass in 1 2 3; do
            nxt=""
            t="$dec"
            while [[ "$t" =~ ^([^%]*)%([uU]00)?([0-9A-Fa-f]{2})(.*)$ ]]; do
              nxt+="${BASH_REMATCH[1]}"
              hex="${BASH_REMATCH[3]}"
              t="${BASH_REMATCH[4]}"
              val=$((16#$hex))
              if [ "$val" -ge 33 ] && [ "$val" -le 126 ]; then
                printf -v ch "\\x$hex"
                nxt+="$ch"
              else
                nxt+="%$hex"
              fi
            done
            nxt+="$t"
            if [[ "$nxt" == *\&* ]]; then
              nxt="$(printf '%s' "$nxt" | "$sed_bin" -E 's@&#(92|[xX]5[cC]);|&[bB][sS][oO][lL];@\\@g; s@&#(47|[xX]2[fF]);|&[sS][oO][lL];@/@g')"
            fi
            if [ "$nxt" = "$dec" ]; then
              break
            fi
            dec="$nxt"
          done
          sub=$(printf '%s' "$dec" | "$sed_bin" -E "$sed_pii")
          if [ "$sub" != "$dec" ]; then
            res+="$sub"
          elif [[ "$dec" == *\\* ]]; then
            local norm="${dec//\\//}" sub_norm
            sub_norm=$(printf '%s' "$norm" | "$sed_bin" -E "$sed_pii")
            if [ "$sub_norm" != "$norm" ]; then
              res+="$sub_norm"
            else
              res+="$tok"
            fi
          else
            res+="$tok"
          fi
        else
          res+="$tok"
        fi
      fi
    done
    out="$res"
  fi
  out=$(printf '%s' "$out" | "$sed_bin" -E "$sed_expr")
  printf '%s' "$out"
}

_fw_reject_unsafe_path() {
  local p=$1 label=${2:-path} allow_final_link=${3:-0} sp
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "firewall-guest: empty $label" >&2
    exit 2
  fi
  sp=$(_fw_scrub_path "$p")
  case "$p" in
    *[[:cntrl:]]*)
      echo "firewall-guest: control character in $label" >&2
      exit 2
      ;;
  esac
  local norm="${p//\\//}"
  case "/$norm/" in
    */../*)
      echo "firewall-guest: refusing '..' traversal in $label: $sp" >&2
      exit 2
      ;;
  esac
  local cand norm_lead="$norm"
  while [[ "$norm_lead" == //* ]]; do
    norm_lead="${norm_lead#/}"
  done
  for cand in "$p" "$norm_lead" "$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"; do
    case "$cand" in
      /|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "firewall-guest: refusing system path in $label: $(_fw_scrub_path "$cand")" >&2
        exit 2
        ;;
    esac
  done
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ "$allow_final_link" != "1" ] && [ -L "$p" ]; }; then
    echo "firewall-guest: refusing symlink or special file in $label: $sp" >&2
    exit 2
  fi
  local cur="$p"
  while :; do
    local parent
    parent=$(dirname -- "$cur")
    if [ "$parent" = "$cur" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "firewall-guest: refusing symlinked ancestor in $label: $(_fw_scrub_path "$parent")" >&2
      exit 2
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "firewall-guest: refusing non-directory ancestor in $label: $(_fw_scrub_path "$parent")" >&2
      exit 2
    fi
    cur="$parent"
  done
}

_fw_reject_readonly_dir() {
  local p=$1 label=${2:-directory} sp
  sp=$(_fw_scrub_path "$p")
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$p" <<'PY'
import os, stat, sys
cur = os.path.abspath(sys.argv[1])
seen = set()
while cur and cur not in seen:
    seen.add(cur)
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        parent = os.path.dirname(cur)
        if parent == cur:
            sys.exit(0)
        cur = parent
        continue
    except OSError:
        sys.exit(1)
    if not stat.S_ISDIR(st.st_mode):
        sys.exit(1)
    if (st.st_mode & 0o222) == 0:
        sys.exit(1)
    is_ro = False
    try:
        sv = os.statvfs(cur)
        fl = getattr(sv, "f_flag", None)
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            is_ro = True
    except OSError:
        pass
    if is_ro:
        sys.exit(1)
    sys.exit(0 if os.access(cur, os.W_OK | os.X_OK) else 1)
sys.exit(0)
PY
    then
      echo "firewall-guest: refusing read-only or unwritable $label: $sp" >&2
      exit 2
    fi
  else
    local cur="$p"
    while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
      local parent
      parent=$(dirname -- "$cur")
      if [ "$parent" = "$cur" ]; then break; fi
      cur="$parent"
    done
    if [ -L "$cur" ]; then
      echo "firewall-guest: refusing symlinked ancestor in $label: $(_fw_scrub_path "$cur")" >&2
      exit 2
    fi
    if [ -e "$cur" ]; then
      local mode=""
      if command -v stat >/dev/null 2>&1; then
        mode=$(stat -c '%a' -- "$cur" 2>/dev/null || true)
      fi
      if [ ! -d "$cur" ] || [ ! -w "$cur" ] || { [ -n "$mode" ] && [ "$((8#$mode & 8#222))" -eq 0 ]; }; then
        echo "firewall-guest: refusing read-only or unwritable $label: $sp" >&2
        exit 2
      fi
    fi
  fi
}

_fw_reject_unreadable_file() {
  local p=$1 label=${2:-file} sp
  sp=$(_fw_scrub_path "$p")
  if [ ! -f "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "firewall-guest: $label is not a regular file: $sp" >&2
    exit 2
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$p" <<'PY'
import os, stat, sys
try:
    st = os.stat(sys.argv[1])
except OSError:
    sys.exit(1)
if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or not os.access(sys.argv[1], os.R_OK):
    sys.exit(1)
sys.exit(0)
PY
    then
      echo "firewall-guest: $label is unreadable: $sp" >&2
      exit 2
    fi
  else
    local mode=""
    if command -v stat >/dev/null 2>&1; then
      mode=$(stat -c '%a' -- "$p" 2>/dev/null || true)
    fi
    if [ ! -r "$p" ] || { [ -n "$mode" ] && [ "$((8#$mode & 8#444))" -eq 0 ]; }; then
      echo "firewall-guest: $label is unreadable: $sp" >&2
      exit 2
    fi
  fi
}

_fw_reject_unsafe_path "$WORK" "WCOS_FW_WORK"
