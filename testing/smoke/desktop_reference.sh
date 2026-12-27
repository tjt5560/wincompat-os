#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Phase 3 desktop tests on the 60 fps reference: the test PC, with the desktop image in a virtual machine using hardware
# virtualisation. Claim a slot in docs/pc-runner/QUEUE.md first. Run it from a checkout of the commit under test:
#     testing/smoke/desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]
# An image too big to copy in one piece: zstd it, split -b 90M, and on the other side: cat parts* | zstd -d > IMAGE
# Each test's output is saved as it goes, and everything is packed into one archive to copy back, pass or fail.
# To try accelerated graphics: WCOS_TEST_DISPLAY="-vga none -device virtio-gpu-gl-pci -display egl-headless"
set -euo pipefail
IFS=$'\n\t'
umask 077
CALLER_PWD=$PWD

_scrub_pii() {
  local _sed="" _s="" _r=""
  if command -v sed >/dev/null 2>&1; then _sed="$(command -v sed)"
  elif [ -x /usr/bin/sed ]; then _sed=/usr/bin/sed
  elif [ -x /bin/sed ]; then _sed=/bin/sed
  fi
  if [ -n "$_sed" ]; then
    _s='(/|\\|%2[Ff]|%5[Cc]|%252[Ff]|%255[Cc]|%25252[Ff]|%25255[Cc]|%[Uu]002[Ff]|%[Uu]005[Cc]|&#0*47;|&#0*92;|&#[Xx]0*2[Ff];|&#[Xx]0*5[Cc];|&sol;|&bsol;)'
    _r='([Rr]|%72|%52|%2572|%2552|%252572|%252552)[Oo][Oo][Tt]'
    printf '%s' "$*" | "$_sed" -E \
      -e "s~[A-Za-z]:${_s}+Users${_s}+[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}(home|Users|run${_s}media|media|mnt)${_s}[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}${_r}${_s}[^[:space:]\"'):]+~/<user-dir>~g" \
      -e "s~${_s}${_r}([^A-Za-z0-9_-]|\$)~/<user-dir>\\3~g"
  else
    printf '%s' "$*"
  fi
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local probe="$p"
  while [ ! -e "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname -- "$probe")"
  done
  if [ -L "$probe" ]; then
    _die_usage "$label: symlinked ancestor directory is forbidden ($probe)"
  fi
  if [ ! -d "$probe" ]; then
    _die_usage "$label: ancestor is not a directory ($probe)"
  fi
  if [ ! -w "$probe" ]; then
    _die_usage "$label: read-only directory ($probe)"
  fi
  local mode=""
  mode="$(stat -c '%a' -- "$probe" 2>/dev/null || true)"
  if [ -n "$mode" ] && [ $(( 8#$mode & 8#222 )) -eq 0 ]; then
    _die_usage "$label: read-only directory mode 0$mode ($probe)"
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 -c 'import os, sys; v = os.statvfs(sys.argv[1]); sys.exit(1 if (hasattr(os, "ST_RDONLY") and isinstance(v.f_flag, int) and (v.f_flag & os.ST_RDONLY)) else 0)' "$probe" 2>/dev/null; then
      _die_usage "$label: read-only filesystem ($probe)"
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ ! -r "$p" ]; then
    _die_usage "$label: unreadable file ($p)"
  fi
  local mode=""
  mode="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
  if [ -n "$mode" ] && [ $(( 8#$mode & 8#444 )) -eq 0 ]; then
    _die_usage "$label: file has no read permission bits ($p)"
  fi
}

_die_usage() {
  echo "DESKTOP-REFERENCE: FAIL ($(_scrub_pii "$*"))" >&2
  exit 2
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  [ -n "$p" ] && [ -n "${p//[[:space:]]/}" ] || _die_usage "$label: empty path"
  case "$p" in
    *[[:cntrl:]]*) _die_usage "$label: control character in path" ;;
  esac
  local norm_p="${p//\\//}"
  local collapsed="$norm_p"
  while [[ "$collapsed" == //* ]]; do collapsed="/${collapsed#//}"; done
  case "$collapsed" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label: virtual filesystem path is forbidden; /dev, /proc, and /sys paths are refused ($p)" ;;
  esac
  case "/$norm_p/" in
    */../*) _die_usage "$label: parent traversal ('..') is forbidden" ;;
  esac
  local vfs_p="$norm_p"
  while [[ "$vfs_p" == //* ]]; do
    vfs_p="${vfs_p#/}"
  done
  case "$vfs_p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label: virtual filesystem path is forbidden" ;;
  esac
  local real_p=""
  if command -v realpath >/dev/null 2>&1; then
    real_p="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$real_p" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label: resolved virtual filesystem path is forbidden" ;;
    esac
  fi
  if [ -L "$p" ]; then
    _die_usage "$label: symlink is forbidden"
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    _die_usage "$label: special file is forbidden"
  fi
  local cur="$p"
  case "$cur" in
    /*) ;;
    *) cur="$CALLER_PWD/$cur" ;;
  esac
  local anc="$cur"
  while :; do
    anc="$(dirname -- "$anc")"
    [ "$anc" = "/" ] || [ "$anc" = "." ] && break
    if [ -p "$anc" ] || [ -S "$anc" ] || [ -b "$anc" ] || [ -c "$anc" ]; then
      _die_usage "$label: special file ancestor is forbidden ($anc)"
    fi
    if [ -L "$anc" ]; then
      case "$anc" in
        /bin|/sbin|/lib|/lib64) ;;
        *) _die_usage "$label: symlinked ancestor is forbidden ($anc)" ;;
      esac
    fi
  done
}

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  _die_usage "usage: desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]"
fi

RAW_IMAGE=$1
WANT=$2
RAW_OUT=${3:-}
[ -n "$RAW_IMAGE" ] || _die_usage "usage: desktop_reference.sh IMAGE IMAGE_SHA256 [OUT_FOLDER]"
[ -n "$WANT" ] || _die_usage "the image's SHA-256 is missing"
REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd) || exit 2

resolve_from_caller() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *)  printf '%s/%s\n' "$CALLER_PWD" "$1" ;;
  esac
}

_reject_unsafe_path "IMAGE" "$RAW_IMAGE"
IMAGE=$(resolve_from_caller "$RAW_IMAGE")
_reject_unsafe_path "IMAGE" "$IMAGE"
if [ -d "$IMAGE" ]; then
  _die_usage "IMAGE: expected a regular file, got directory"
fi
if [ -f "$IMAGE" ]; then
  _reject_unreadable_file "IMAGE" "$IMAGE"
fi

if [ -n "$RAW_OUT" ]; then
  _reject_unsafe_path "OUT_FOLDER" "$RAW_OUT"
  OUT=$(resolve_from_caller "$RAW_OUT")
  _reject_unsafe_path "OUT_FOLDER" "$OUT"
  if [ -e "$OUT" ] && [ ! -d "$OUT" ]; then
    _die_usage "OUT_FOLDER: exists and is not a directory"
  fi
else
  OUT="$REPO_ROOT/testing/results/desktop-reference/$(date +%Y%m%d-%H%M%S)"
fi

cd "$REPO_ROOT" || exit 2

KVM_DEV=${WCOS_KVM_DEVICE:-/dev/kvm}
PYTHON_BIN=${WCOS_PYTHON:-python3}

[ -n "$KVM_DEV" ] || _die_usage "WCOS_KVM_DEVICE: empty path"
case "$KVM_DEV" in
  *[[:cntrl:]]*) _die_usage "WCOS_KVM_DEVICE: control character in path" ;;
esac
case "/$KVM_DEV/" in
  */../*) _die_usage "WCOS_KVM_DEVICE: parent traversal ('..') is forbidden" ;;
esac
if [ -L "$KVM_DEV" ] || [ -p "$KVM_DEV" ] || [ -S "$KVM_DEV" ] || [ -d "$KVM_DEV" ]; then
  _die_usage "WCOS_KVM_DEVICE: symlink, FIFO, socket, or directory is forbidden"
fi

[ -n "$PYTHON_BIN" ] || _die_usage "WCOS_PYTHON: empty"
case "$PYTHON_BIN" in
  *[[:cntrl:]]*) _die_usage "WCOS_PYTHON: control character in path" ;;
esac
case "/$PYTHON_BIN/" in
  */../*) _die_usage "WCOS_PYTHON: parent traversal ('..') is forbidden" ;;
esac
if [ -L "$PYTHON_BIN" ] && [ "$(dirname -- "$PYTHON_BIN")" != "/usr/bin" ] && [ "$(dirname -- "$PYTHON_BIN")" != "/bin" ]; then
  _die_usage "WCOS_PYTHON: symlink is forbidden"
fi

if [ ! -r "$KVM_DEV" ] || [ ! -w "$KVM_DEV" ]; then
  echo "DESKTOP-REFERENCE: FAIL ($KVM_DEV isn't usable)"
  exit 1
fi
if [[ ! "$WANT" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "DESKTOP-REFERENCE: FAIL (invalid SHA-256 argument)"
  exit 1
fi
if [ ! -f "$IMAGE" ]; then
  echo "DESKTOP-REFERENCE: FAIL (image not found: $(_scrub_pii "$IMAGE"))"
  exit 1
fi
echo "$WANT  $IMAGE" | sha256sum -c --quiet || { echo "DESKTOP-REFERENCE: FAIL (wrong image)"; exit 1; }

umask 077
if [ -d "$OUT" ] && [ ! -w "$OUT" ]; then
  _die_usage "OUT_FOLDER: directory is read-only"
fi
_reject_readonly_dir "OUT_FOLDER" "$OUT"
_reject_readonly_dir "testing/results" "$REPO_ROOT/testing/results"
mkdir -p "$OUT" testing/results 2>/dev/null || _die_usage "OUT_FOLDER: cannot create writable output directory"
if [ ! -w "$OUT" ]; then
  _die_usage "OUT_FOLDER: directory is read-only"
fi
chmod 0700 "$OUT" 2>/dev/null || true

START_MARK=""
TMP_TGZ=""
_cleanup() {
  [ -n "$START_MARK" ] && rm -f -- "$START_MARK" 2>/dev/null || true
  [ -n "$TMP_TGZ" ] && rm -f -- "$TMP_TGZ" 2>/dev/null || true
}
trap _cleanup EXIT INT TERM

DISPLAY_CFG=${WCOS_TEST_DISPLAY:-"-vga none -device virtio-gpu-pci (default)"}
case "$DISPLAY_CFG" in
  *[[:cntrl:]]*) _die_usage "WCOS_TEST_DISPLAY: control character is forbidden" ;;
esac

{
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "changed files: $(git status --porcelain --untracked-files=no 2>/dev/null | wc -l)"
  echo "image: $WANT"
  echo "accel: kvm"
  echo "display: $DISPLAY_CFG"
  echo "kernel: $(uname -r)"
  qemu-system-x86_64 --version 2>/dev/null | head -1 || echo "qemu: unknown"
  grep -m1 'model name' /proc/cpuinfo 2>/dev/null || true
  echo "cpus: $(nproc)"
  grep -m1 MemTotal /proc/meminfo 2>/dev/null || true
  echo "render nodes: $(find /dev/dri -name 'renderD*' 2>/dev/null | tr '\n' ' ' || true)"
} > "$OUT/machine.txt"

START_MARK="$OUT/.start"
: > "$START_MARK"
export QEMU_ACCEL=kvm
failed=
run() {
  name=$1; shift
  rc=0
  "$@" 2>&1 | tee "$OUT/$name.log" || rc=${PIPESTATUS[0]}
  echo "$name exit=$rc" | tee -a "$OUT/summary.txt"
  [ "$rc" = 0 ] || failed="$failed $name"
}

run picture "$PYTHON_BIN" testing/smoke/desktop_screenshot.py --image "$IMAGE"
for i in 1 2 3; do
  run "themes-scroll-$i" "$PYTHON_BIN" testing/smoke/shell_live.py --image "$IMAGE" --reference
done
run window "$PYTHON_BIN" testing/smoke/desktop_window.py --image "$IMAGE"

if [ -n "$failed" ]; then
  echo "DESKTOP-REFERENCE: FAIL ($failed )"
else
  echo "DESKTOP-REFERENCE: PASS"
fi | tee -a "$OUT/summary.txt"

out_logs=()
for f in machine.txt summary.txt picture.log themes-scroll-1.log themes-scroll-2.log themes-scroll-3.log window.log; do
  if [ -f "$OUT/$f" ] && [ ! -L "$OUT/$f" ]; then
    out_logs+=("$f")
  fi
done

if [ -L "$OUT/results.tgz" ] || [ -p "$OUT/results.tgz" ] || [ -d "$OUT/results.tgz" ]; then
  _die_usage "results.tgz: unsafe existing target"
fi
TMP_TGZ="$(mktemp "$OUT/.results.tgz.XXXXXX")"
chmod 0600 "$TMP_TGZ" 2>/dev/null || true

# Collect any new result files under testing/results (excluding .ppm and desktop-reference itself),
# plus machine.txt, summary.txt, and per-step .log files from $OUT.
find testing/results -newer "$START_MARK" -type f ! -name '*.ppm' ! -path "*/desktop-reference/*" -print0 |
  tar -czf "$TMP_TGZ" --null -T - -C "$OUT" "${out_logs[@]}"
mv -f -- "$TMP_TGZ" "$OUT/results.tgz"
TMP_TGZ=""
echo "copy back: $OUT/results.tgz"
[ -z "$failed" ]
