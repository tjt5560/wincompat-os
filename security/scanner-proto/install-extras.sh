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

_reject_unsafe_path() {
  local p="$1" label="${2:-path}"
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "install-extras: empty $label" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "install-extras: refusing control characters in $label" >&2
    exit 2
  fi
  case "/$p/" in
    */../*) echo "install-extras: refusing '..' traversal in $label: $p" >&2; exit 2 ;;
  esac
  local norm
  norm="$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"
  for cand in "$p" "$norm"; do
    case "$cand" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "install-extras: refusing system path in $label: $cand" >&2
        exit 2
        ;;
    esac
  done
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "install-extras: refusing symlink or special file in $label: $p" >&2
    exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname -- "$cur")"
    if [ -L "$cur" ]; then
      echo "install-extras: refusing symlinked ancestor in $label: $cur" >&2
      exit 2
    fi
  done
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
  echo "install-extras: ROOTFS_DIR is not a directory: $D" >&2
  exit 2
fi
WITH_GATE=0
for arg in "$@"; do
  case "$arg" in
    --with-open-gate) WITH_GATE=1 ;;
    *) echo "install-extras: unknown option: $arg" >&2; exit 2 ;;
  esac
done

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
for p in "${need[@]}"; do
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || [ ! -f "$p" ]; then
    echo "install-extras: missing or unsafe source file $p" >&2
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
    if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
        raise ValueError("open-gate.json must be a small regular file")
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

echo "install-extras: staged update_installer$([ "$WITH_GATE" = 1 ] && echo " + open_gate (disabled)") into $D"
