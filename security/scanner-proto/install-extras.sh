#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Stage Security's extra units and programs into a guest rootfs tree, copied unchanged from
# security/scanner-proto/ (owned by Security). Idempotent.
#
# Usage:
#   install-extras.sh ROOTFS_DIR [--with-open-gate]
#
# Always stages the definition-update installer (wcos_update_install.py, wcos-update-install.service,
# wcos-update-install.path, wcos-update-check.path). With --with-open-gate, also stages the DN-0005
# scan-on-open gate (wcos_open_gate.py, /etc/wcos/security/open-gate.json with enabled=false, and
# wcos-open-gate.service), ALWAYS kept disabled by default (never creates .wants symlinks for it).
#
# Enabling the update .path units is left to build-image.sh's `systemctl enable` step:
#   wcos-update-check.path wcos-update-install.path
set -euo pipefail
IFS=$'\n\t'
umask 077

_cleanup() { :; }
trap _cleanup EXIT INT TERM

_find_sed() {
  if command -v sed >/dev/null 2>&1; then
    command -v sed
  elif [ -x /usr/bin/sed ]; then
    printf '%s' /usr/bin/sed
  elif [ -x /bin/sed ]; then
    printf '%s' /bin/sed
  fi
}

_find_python3() {
  if command -v python3 >/dev/null 2>&1; then
    command -v python3
  elif [ -x /usr/bin/python3 ]; then
    printf '%s' /usr/bin/python3
  elif [ -x /bin/python3 ]; then
    printf '%s' /bin/python3
  fi
}

_scrub_path_sed() {
  local s=${1:-} sed_bin=${2:-}
  printf '%s' "$s" | "$sed_bin" -E \
    -e 's#(/[Hh][Oo][Mm][Ee]|/[Uu][Ss][Ee][Rr][Ss]|/[Rr][Uu][Nn]/[Mm][Ee][Dd][Ii][Aa]|/[Mm][Ee][Dd][Ii][Aa]|/[Mm][Nn][Tt])/[^/\\[:space:]'\''"`:;,)]+#/<user-dir>#g' \
    -e 's#(^|[^A-Za-z0-9_.-]|[Ff][Ii][Ll][Ee]://[Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt])/[Rr][Oo][Oo][Tt]([/\\][^]/\\[:space:]'\''"`:;,)]+)?($|[^A-Za-z0-9_-])#\1/<user-dir>\3#g' \
    -e 's#[A-Za-z]:(\\{1,2}|/)[Uu][Ss][Ee][Rr][Ss](\\{1,2}|/)[^/\\[:space:]'\''"`:;,)]+#/<user-dir>#g'
}

_scrub_path() {
  local s=${1:-} sed_bin out
  sed_bin="$(_find_sed)"
  if [ -z "$sed_bin" ]; then
    printf '%s' "$s"
    return 0
  fi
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
          sub="$(_scrub_path_sed "$dec" "$sed_bin")"
          if [ "$sub" != "$dec" ]; then
            res+="$sub"
          elif [[ "$dec" == *\\* ]]; then
            local norm="${dec//\\//}" sub_norm
            sub_norm="$(_scrub_path_sed "$norm" "$sed_bin")"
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
  out="$(_scrub_path_sed "$out" "$sed_bin")"
  printf '%s' "$out"
}

_reject_unsafe_path() {
  local p="$1" label="${2:-path}" sp
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "install-extras: empty $label" >&2
    exit 2
  fi
  sp=$(_scrub_path "$p")
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "install-extras: refusing control characters in $label" >&2
    exit 2
  fi
  local p_bs="${p//\\//}"
  case "/$p_bs/" in
    */../*) echo "install-extras: refusing '..' traversal in $label: $sp" >&2; exit 2 ;;
  esac
  local p_slash="$p"
  if [[ "$p_slash" == /* ]]; then
    while [[ "$p_slash" == //* ]]; do
      p_slash="${p_slash#/}"
    done
  fi
  local norm
  norm="$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"
  for cand in "$p" "$p_slash" "$norm"; do
    case "$cand" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "install-extras: refusing system path in $label: $(_scrub_path "$cand")" >&2
        exit 2
        ;;
    esac
  done
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "install-extras: refusing symlink or special file in $label: $sp" >&2
    exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname -- "$cur")"
    if [ -L "$cur" ]; then
      echo "install-extras: refusing symlinked ancestor in $label: $(_scrub_path "$cur")" >&2
      exit 2
    fi
  done
}

_reject_readonly_dir() {
  local p="$1" label="${2:-directory}" sp py_bin
  sp=$(_scrub_path "$p")
  py_bin="$(_find_python3)"
  if [ -n "$py_bin" ]; then
    if ! "$py_bin" - "$p" <<'PY'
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
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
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
      echo "install-extras: refusing read-only or unwritable $label: $sp" >&2
      exit 2
    fi
  else
    local cur="$p"
    while [ ! -L "$cur" ] && [ ! -e "$cur" ]; do
      local parent
      parent=$(dirname -- "$cur")
      if [ "$parent" = "$cur" ]; then
        break
      fi
      cur="$parent"
    done
    if [ -L "$cur" ] || { [ -e "$cur" ] && { [ ! -d "$cur" ] || [ ! -w "$cur" ]; }; }; then
      echo "install-extras: refusing read-only or unwritable $label: $sp" >&2
      exit 2
    fi
  fi
}

SP="$(cd "$(dirname "$0")" && pwd)"
if [ "$#" -lt 1 ]; then
  echo "usage: install-extras.sh ROOTFS_DIR [--with-open-gate]" >&2
  exit 2
fi
D="$1"
shift
_reject_unsafe_path "$D" "ROOTFS_DIR"
if [ -e "$D" ] && [ ! -d "$D" ]; then
  echo "install-extras: ROOTFS_DIR is not a directory: $(_scrub_path "$D")" >&2
  exit 2
fi
_reject_readonly_dir "$D" "ROOTFS_DIR"
WITH_GATE=0
for arg in "$@"; do
  case "$arg" in
    --with-open-gate) WITH_GATE=1 ;;
    *) echo "install-extras: unknown option: $(_scrub_path "$arg")" >&2; exit 2 ;;
  esac
done

for sub in usr usr/lib usr/lib/wcos usr/lib/wcos/security usr/lib/systemd usr/lib/systemd/system; do
  if [ -e "$D/$sub" ] || [ -L "$D/$sub" ]; then
    _reject_unsafe_path "$D/$sub" "target subdir"
  fi
done
if [ "$WITH_GATE" = 1 ]; then
  for sub in etc etc/wcos etc/wcos/security; do
    if [ -e "$D/$sub" ] || [ -L "$D/$sub" ]; then
      _reject_unsafe_path "$D/$sub" "target subdir"
    fi
  done
fi

need=(
  "$SP/wcos_update_install.py"
  "$SP/systemd/wcos-update-install.service"
  "$SP/systemd/wcos-update-install.path"
  "$SP/systemd/wcos-update-check.path"
)
if [ "$WITH_GATE" = 1 ]; then
  need+=(
    "$SP/wcos_open_gate.py"
    "$SP/dbus/open-gate.json"
    "$SP/systemd/wcos-open-gate.service"
  )
fi

miss=0
_py_src="$(_find_python3)"
for p in "${need[@]}"; do
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || [ ! -f "$p" ] || [ ! -r "$p" ]; then
    echo "install-extras: missing or unsafe source file $(_scrub_path "$p")" >&2
    miss=1
  elif [ -n "$_py_src" ] && ! "$_py_src" -c 'import os, stat, sys; st = os.lstat(sys.argv[1]); sys.exit(0 if stat.S_ISREG(st.st_mode) and (st.st_mode & 0o444) != 0 else 1)' "$p" 2>/dev/null; then
    echo "install-extras: unreadable source file $(_scrub_path "$p")" >&2
    miss=1
  fi
done
[ "$miss" = 0 ] || exit 1

if [ "$WITH_GATE" = 1 ]; then
  python3 - "$SP/dbus/open-gate.json" <<'PYEOF'
import json, os, stat, sys
p = sys.argv[1]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
fd = os.open(p, flags)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or st.st_size > 65536:
        raise ValueError("open-gate.json must be a small readable regular file")
    fh = os.fdopen(fd, "rb")
    fd = -1
    with fh:
        raw = fh.read(65537)
finally:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
if len(raw) > 65536:
    raise ValueError("open-gate.json exceeds 64 KiB")
def no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key: {k!r}")
        out[k] = v
    return out
def no_const(tok):
    raise ValueError(f"non-finite JSON constant: {tok!r}")
d = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_const)
assert isinstance(d, dict) and d.get("enabled") is False, "open-gate.json must ship disabled"
PYEOF
fi

INSTALL=(install)
if [ "$(id -u)" -eq 0 ]; then
  INSTALL=(install -o root -g root)
fi

"${INSTALL[@]}" -d -m 0755 \
  "$D/usr/lib/wcos/security" \
  "$D/usr/lib/systemd/system"

"${INSTALL[@]}" -m 0644 "$SP/wcos_update_install.py" "$D/usr/lib/wcos/security/"
"${INSTALL[@]}" -m 0644 \
  "$SP/systemd/wcos-update-install.service" \
  "$SP/systemd/wcos-update-install.path" \
  "$SP/systemd/wcos-update-check.path" \
  "$D/usr/lib/systemd/system/"

if [ "$WITH_GATE" = 1 ]; then
  "${INSTALL[@]}" -d -m 0755 "$D/etc/wcos/security"
  "${INSTALL[@]}" -m 0644 "$SP/wcos_open_gate.py" "$D/usr/lib/wcos/security/"
  "${INSTALL[@]}" -m 0644 "$SP/dbus/open-gate.json" "$D/etc/wcos/security/open-gate.json"
  "${INSTALL[@]}" -m 0644 "$SP/systemd/wcos-open-gate.service" "$D/usr/lib/systemd/system/"
fi

echo "install-extras: staged update_installer$([ "$WITH_GATE" = 1 ] && echo " + open_gate (disabled)") into $(_scrub_path "$D")"
