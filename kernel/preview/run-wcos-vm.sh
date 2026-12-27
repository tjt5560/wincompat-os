#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot a packaged WCOS UEFI preview VM image in QEMU without root/sudo.
# Never modifies the base image: each run uses a per-run qcow2 overlay and a
# private copy of OVMF_VARS (unless --persist DIR is passed).
#
# Usage:
#   ./run-wcos-vm.sh [options] [image.qcow2|image.img]
#
# Options:
#   --check              Verify SHA256SUMS (if present), QEMU, and OVMF, then exit 0
#   --skip-verify        Skip SHA256SUMS verification on startup
#   --persist DIR        Keep overlay.qcow2 and OVMF_VARS in DIR across runs
#   --serial-log FILE    Write serial console to FILE instead of the terminal
#   --mem SIZE           Guest RAM (default: 2G; ramoops assumes >= 2G)
#   --smp N              Guest vCPUs (default: 4)
#   --timeout SECS       Optional timeout in seconds (0 = no timeout, default: 0)
#   --accel kvm|tcg      Force accelerator (default: kvm if /dev/kvm is writable else tcg)
#   --keep-reboot        Allow guest reboots inside the same QEMU process
#   --help               Show this help
#
# Env overrides: OVMF_CODE, OVMF_VARS, QEMU_ACCEL, QEMU_MEM, QEMU_SMP, QEMU_EXTRA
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
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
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
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ] && [ ! -d "$p" ]; then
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

_reject_readonly_dir() {
  local label="$1" dir="$2"
  local probe="$dir"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname -- "$probe")"
  done
  if [ ! -L "$probe" ] && [ -d "$probe" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$probe" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
    local ro_flag
    ro_flag="$(python3 - "$probe" <<'PYRO'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        print("rw")
        raise SystemExit(0)
    if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        print("ro")
        raise SystemExit(0)
except OSError:
    pass
try:
    sv = os.statvfs(p)
    fl = getattr(sv, "f_flag", None)
    if isinstance(fl, int) and bool(fl & getattr(os, "ST_RDONLY", 1)):
        print("ro")
        raise SystemExit(0)
except OSError:
    pass
if os.geteuid() != 0 and not os.access(p, os.W_OK):
    print("ro")
else:
    print("rw")
PYRO
    )"
    if [ "$ro_flag" = "ro" ]; then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
    elif [ ! -w "$probe" ]; then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} path must not be empty or whitespace" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2
    exit 2
  fi
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp norm_p="${p//\\//}"
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $(_scrub_path "$p")" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="${p//\\//}"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $(_scrub_path "$p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $(_scrub_path "$p")" >&2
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
HERE="$(cd "$(dirname "$0")" && pwd)"

CHECK_ONLY=0
SKIP_VERIFY=0
PERSIST_DIR=""
SERIAL_LOG=""
MEM="${QEMU_MEM:-}"
SMP="${QEMU_SMP:-4}"
TIMEOUT_SECS=0
ACCEL="${QEMU_ACCEL:-}"
KEEP_REBOOT=0
IMG=""

usage() {
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK_ONLY=1; shift ;;
    --skip-verify) SKIP_VERIFY=1; shift ;;
    --persist) [ $# -ge 2 ] || { echo "error: --persist needs a directory" >&2; exit 2; }; _reject_unsafe_path "--persist" "$2"; PERSIST_DIR="$2"; shift 2 ;;
    --serial-log) [ $# -ge 2 ] || { echo "error: --serial-log needs a file path" >&2; exit 2; }; _reject_unsafe_path "--serial-log" "$2"; SERIAL_LOG="$2"; shift 2 ;;
    --mem) [ $# -ge 2 ] || { echo "error: --mem needs a value" >&2; exit 2; }; [ -n "$2" ] || { echo "error: --mem must not be empty" >&2; exit 2; }; MEM="$2"; shift 2 ;;
    --smp) [ $# -ge 2 ] || { echo "error: --smp needs a value" >&2; exit 2; }; SMP="$2"; shift 2 ;;
    --timeout) [ $# -ge 2 ] || { echo "error: --timeout needs seconds" >&2; exit 2; }; TIMEOUT_SECS="$2"; shift 2 ;;
    --accel) [ $# -ge 2 ] || { echo "error: --accel needs kvm or tcg" >&2; exit 2; }; [ -n "$2" ] || { echo "error: --accel must not be empty" >&2; exit 2; }; ACCEL="$2"; shift 2 ;;
    --keep-reboot) KEEP_REBOOT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "error: unknown option: $1" >&2; exit 2 ;;
    *) _reject_unsafe_path "image" "$1"; IMG="$1"; shift ;;
  esac
done
if [ $# -gt 0 ] && [ -z "$IMG" ]; then
  _reject_unsafe_path "image" "$1"
  IMG="$1"
fi

# Validate numeric/format options and user-supplied paths
if ! [[ "$SMP" =~ ^[1-9][0-9]*$ ]] || [ "$SMP" -gt 128 ]; then
  echo "error: --smp must be an integer between 1 and 128 (got '$SMP')" >&2
  exit 2
fi
if ! [[ "$TIMEOUT_SECS" =~ ^[0-9]+$ ]]; then
  echo "error: --timeout must be a non-negative integer (got '$TIMEOUT_SECS')" >&2
  exit 2
fi
if [ -n "$MEM" ] && ! [[ "$MEM" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "error: --mem must be a positive size like 2G or 2048M (got '$MEM')" >&2
  exit 2
fi
if [ -n "$PERSIST_DIR" ]; then
  _reject_unsafe_path "--persist" "$PERSIST_DIR"
  if [ -e "$PERSIST_DIR" ] && [ ! -d "$PERSIST_DIR" ]; then
    echo "error: --persist target exists and is not a directory: $(_scrub_path "$PERSIST_DIR")" >&2
    exit 2
  fi
  _reject_readonly_dir "--persist" "$PERSIST_DIR"
fi
if [ -n "$SERIAL_LOG" ]; then
  _reject_unsafe_path "--serial-log" "$SERIAL_LOG"
  if [ -d "$SERIAL_LOG" ] || [ -p "$SERIAL_LOG" ]; then
    echo "error: refusing non-regular --serial-log target: $(_scrub_path "$SERIAL_LOG")" >&2
    exit 2
  fi
  _reject_readonly_dir "--serial-log" "$(dirname -- "$SERIAL_LOG")"
fi
if [ -n "$IMG" ]; then
  _reject_unsafe_path "image" "$IMG"
  _reject_unreadable_file "image" "$IMG"
  if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
    echo "error: refusing non-regular VM image: $IMG" >&2
    exit 2
  fi
fi
if [ -n "${OVMF_CODE+x}" ]; then
  _reject_unsafe_path "OVMF_CODE" "$OVMF_CODE"
  _reject_unreadable_file "OVMF_CODE" "$OVMF_CODE"
fi
if [ -n "${OVMF_VARS+x}" ]; then
  _reject_unsafe_path "OVMF_VARS" "$OVMF_VARS"
  _reject_unreadable_file "OVMF_VARS" "$OVMF_VARS"
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi

# Auto-detect packaged image next to this script when none was passed
if [ -z "$IMG" ]; then
  for cand in "$HERE"/wcos-*.qcow2 "$HERE"/wcos-*.img; do
    if [ -r "$cand" ]; then
      IMG="$cand"
      break
    fi
  done
fi
if [ -z "$IMG" ] || [ -L "$IMG" ] || [ ! -f "$IMG" ] || [ ! -r "$IMG" ]; then
  echo "error: no readable VM image found (pass path or place wcos-*.qcow2 next to run-wcos-vm.sh)" >&2
  exit 1
fi
IMG="$(realpath "$IMG")"
if [ -z "$MEM" ]; then
  case "$(basename "$IMG")" in
    *wine*) MEM="3G" ;;
    *) MEM="2G" ;;
  esac
fi

# Verify SHA256SUMS if present next to this script
if [ "$SKIP_VERIFY" = 0 ] && [ -e "$HERE/SHA256SUMS" ]; then
  if [ -L "$HERE/SHA256SUMS" ] || [ -p "$HERE/SHA256SUMS" ] || [ ! -f "$HERE/SHA256SUMS" ]; then
    echo "error: refusing non-regular SHA256SUMS in $(_scrub_path "$HERE")" >&2
    exit 2
  fi
  if [ "$(stat -c %s "$HERE/SHA256SUMS")" -gt 1048576 ]; then
    echo "error: SHA256SUMS exceeds 1 MiB cap in $(_scrub_path "$HERE")" >&2
    exit 2
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$HERE" && sha256sum -c --quiet SHA256SUMS) || {
      echo "error: SHA256SUMS verification failed in $(_scrub_path "$HERE")" >&2
      exit 1
    }
  fi
fi

# Required host tools
for tool in qemu-system-x86_64 qemu-img; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: missing required tool '$tool' (install QEMU for x86_64)" >&2
    exit 1
  }
done

# Locate OVMF firmware across common Linux distro paths
find_first() {
  for p in "$@"; do
    if [ -r "$p" ]; then printf '%s' "$p"; return 0; fi
  done
  return 1
}

CODE="${OVMF_CODE:-$(find_first \
  /usr/share/OVMF/OVMF_CODE_4M.fd \
  /usr/share/OVMF/OVMF_CODE.fd \
  /usr/share/edk2/ovmf/OVMF_CODE.fd \
  /usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd \
  /usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
  /usr/share/qemu/ovmf-x86_64-code.bin || true)}"

VARS="${OVMF_VARS:-$(find_first \
  /usr/share/OVMF/OVMF_VARS_4M.fd \
  /usr/share/OVMF/OVMF_VARS.fd \
  /usr/share/edk2/ovmf/OVMF_VARS.fd \
  /usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd \
  /usr/share/edk2-ovmf/x64/OVMF_VARS.fd \
  /usr/share/qemu/ovmf-x86_64-vars.bin || true)}"

if [ -z "$CODE" ] || [ ! -r "$CODE" ] || [ -z "$VARS" ] || [ ! -r "$VARS" ]; then
  echo "error: OVMF UEFI firmware not found (install 'ovmf' / 'edk2-ovmf', or set OVMF_CODE and OVMF_VARS)" >&2
  exit 1
fi

if [ -z "$ACCEL" ]; then
  if [ -w /dev/kvm ]; then ACCEL="kvm"; else ACCEL="tcg"; fi
fi
case "$ACCEL" in
  kvm|tcg) ;;
  *) echo "error: --accel must be kvm or tcg (got '$ACCEL')" >&2; exit 2 ;;
esac

# Detect base image format by extension (overrideable by qemu-img)
BASE_FMT="raw"
case "$IMG" in
  *.qcow2) BASE_FMT="qcow2" ;;
esac

if [ "$CHECK_ONLY" = 1 ]; then
  echo "wcos-vm-check: OK"
  echo "  image: $IMG ($BASE_FMT)"
  echo "  accel: $ACCEL"
  echo "  ovmf:  $CODE + $VARS"
  echo "  mem:   $MEM  smp: $SMP"
  exit 0
fi

# Prepare per-run overlay (ephemeral temp dir unless --persist DIR is set)
CLEANUP_RUN=0
if [ -n "$PERSIST_DIR" ]; then
  RUN="$PERSIST_DIR"
  mkdir -p "$RUN"
else
  RUN="$(mktemp -d "${TMPDIR:-/tmp}/wcos-vm-run.XXXXXX")"
  chmod 700 "$RUN" 2>/dev/null || true
  CLEANUP_RUN=1
fi
cleanup() {
  if [ "$CLEANUP_RUN" = 1 ]; then rm -rf "$RUN"; fi
}
trap cleanup EXIT INT TERM

if [ ! -f "$RUN/OVMF_VARS.fd" ]; then
  cp "$VARS" "$RUN/OVMF_VARS.fd"
fi
if [ ! -f "$RUN/overlay.qcow2" ]; then
  qemu-img create -q -f qcow2 -b "$IMG" -F "$BASE_FMT" "$RUN/overlay.qcow2"
fi

QEMU_ARGS=(
  -machine "q35,accel=$ACCEL"
  -cpu max
  -smp "$SMP"
  -m "$MEM"
  -drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE"
  -drive "if=pflash,format=raw,unit=1,file=$RUN/OVMF_VARS.fd"
  -drive "file=$RUN/overlay.qcow2,if=virtio,format=qcow2"
  -device i6300esb
  -nic none
  -nographic
)

if [ "$KEEP_REBOOT" = 0 ]; then
  QEMU_ARGS+=(-no-reboot)
fi

if [ -n "$SERIAL_LOG" ]; then
  _reject_readonly_dir "SERIAL_LOG" "$(dirname -- "$SERIAL_LOG")"
mkdir -p "$(dirname "$SERIAL_LOG")"
  : > "$SERIAL_LOG"
  QEMU_ARGS+=(-monitor none -serial "file:$SERIAL_LOG")
fi

if [ -n "${QEMU_EXTRA:-}" ]; then
  IFS=' ' read -r -a EXTRA_ARR <<< "$QEMU_EXTRA"
  QEMU_ARGS+=("${EXTRA_ARR[@]}")
fi

echo "booting $IMG (UEFI, accel=$ACCEL, smp=$SMP, mem=$MEM)" >&2
if [ "$TIMEOUT_SECS" -gt 0 ]; then
  if [ -n "$SERIAL_LOG" ]; then
    timeout "$TIMEOUT_SECS" qemu-system-x86_64 "${QEMU_ARGS[@]}" < /dev/null
  else
    timeout "$TIMEOUT_SECS" qemu-system-x86_64 "${QEMU_ARGS[@]}"
  fi
else
  if [ -n "$SERIAL_LOG" ]; then
    qemu-system-x86_64 "${QEMU_ARGS[@]}" < /dev/null
  else
    qemu-system-x86_64 "${QEMU_ARGS[@]}"
  fi
fi
