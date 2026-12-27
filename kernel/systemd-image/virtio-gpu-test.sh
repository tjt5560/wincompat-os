#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Zero-sudo headless virtio-gpu / DRM / KMS / evdev probe for WCOS systemd UEFI images.
#
# Boots a throwaway qcow2 overlay of wcos-systemd.img in QEMU with
#   -display none -vga none -device virtio-gpu-pci
#   -device virtio-keyboard-pci -device virtio-tablet-pci
# and injects wcos-graphics-probe.service via wcos-extra-units (a temporary
# read-only ext4 disk with serial "wcosextra"). Never modifies the base image
# and requires zero sudo.
#
# Inside the guest, wcos-graphics-probe.service verifies Phase 3 graphics-boot
# kernel readiness:
#   1. /dev/dri/card0 character device (major 226)
#   2. DRM / KMS sysfs under /sys/class/drm/card0 (virtio-gpu driver, connected
#      Virtual-* connector, non-empty KMS mode list)
#   3. evdev input nodes (/dev/input/event*, major 13) with QEMU Virtio input
#      devices (keyboard + tablet)
#   4. Running kernel /proc/config.gz has DRM, DRM_VIRTIO_GPU, DRM_VIRTIO_GPU_KMS,
#      INPUT_EVDEV, and VIRTIO_INPUT built in (=y)
#   5. DRM caps (timestamp_monotonic=1, dumb_buffer=1), vsync classification
#      (hw_vblank or software_paced), CLOCK_MONOTONIC + CONFIG_HIGH_RES_TIMERS=y,
#      and 60 Hz frame-pacing readiness via gpu_timing_probe.py
# Then wcos-selftest.service runs and verifies multi-user.target=active,
# failed-units=[], and WCOS-SYSTEMD-OK before powering off cleanly.
#
# Offline log verification mode (used by unit tests):
#   virtio-gpu-test.sh --check-logs SERIAL.log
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

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${IMG:-$HERE/work/wcos-systemd.img}"
ACCEL="${QEMU_ACCEL:-${WCOS_QEMU_ACCEL:-auto}}"
MEM="${QEMU_MEM:-2048}"
SMP="${QEMU_SMP:-4}"
TIMEOUT_S="${GRAPHICS_TIMEOUT:-180}"
LOG_DIR=""
FAIL_DIR="${GRAPHICS_FAIL_DIR:-$HERE/work/virtio-gpu-failures}"
CHECK_LOG=""

usage() {
  cat <<'USAGE'
Usage: virtio-gpu-test.sh [options]

Options:
  --image PATH              Base UEFI image (default: work/wcos-systemd.img)
  --accel auto|kvm|tcg      QEMU acceleration (default: auto)
  --mem MB                  Guest RAM in MiB (default: 2048)
  --smp N                   Guest vCPUs (default: 4; matches wcos-selftest nproc=4)
  --timeout SEC             Boot timeout in seconds (default: 180)
  --log-dir DIR             Copy serial.log and qemu.err into DIR
  --check-logs SERIAL.log   Offline mode: evaluate an existing serial log
  -h, --help                Show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image)      [ $# -ge 2 ] || { echo "virtio-gpu-test: --image needs a value" >&2; exit 2; }; _reject_unsafe_path "--image" "$2"; IMG="$2"; shift 2 ;;
    --accel)      [ $# -ge 2 ] || { echo "virtio-gpu-test: --accel needs a value" >&2; exit 2; }; ACCEL="$2"; shift 2 ;;
    --mem)        [ $# -ge 2 ] || { echo "virtio-gpu-test: --mem needs a value" >&2; exit 2; }; MEM="$2"; shift 2 ;;
    --smp)        [ $# -ge 2 ] || { echo "virtio-gpu-test: --smp needs a value" >&2; exit 2; }; SMP="$2"; shift 2 ;;
    --timeout)    [ $# -ge 2 ] || { echo "virtio-gpu-test: --timeout needs a value" >&2; exit 2; }; TIMEOUT_S="$2"; shift 2 ;;
    --log-dir)    [ $# -ge 2 ] || { echo "virtio-gpu-test: --log-dir needs a value" >&2; exit 2; }; _reject_unsafe_path "--log-dir" "$2"; LOG_DIR="$2"; shift 2 ;;
    --check-logs) [ $# -ge 2 ] || { echo "virtio-gpu-test: --check-logs needs a value" >&2; exit 2; }; _reject_unsafe_path "--check-logs" "$2"; CHECK_LOG="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "virtio-gpu-test: unknown option: $(_scrub_path "$1")" >&2; usage >&2; exit 2 ;;
  esac
done

case "$ACCEL" in
  auto|kvm|tcg) ;;
  *) echo "virtio-gpu-test: --accel must be auto, kvm, or tcg (got '$(_scrub_path "$ACCEL")')" >&2; exit 2 ;;
esac
if ! [[ "$MEM" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "virtio-gpu-test: --mem must be a positive integer/size (got '$(_scrub_path "$MEM")')" >&2; exit 2
fi
if ! [[ "$SMP" =~ ^[1-9][0-9]*$ ]] || [ "$SMP" -gt 128 ]; then
  echo "virtio-gpu-test: --smp must be an integer 1..128 (got '$(_scrub_path "$SMP")')" >&2; exit 2
fi
if ! [[ "$TIMEOUT_S" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_S" -gt 86400 ]; then
  echo "virtio-gpu-test: --timeout must be an integer 1..86400 (got '$(_scrub_path "$TIMEOUT_S")')" >&2; exit 2
fi
if [ -n "$LOG_DIR" ]; then
  _reject_unsafe_path "--log-dir" "$LOG_DIR"
  if [ -e "$LOG_DIR" ] && [ ! -d "$LOG_DIR" ]; then echo "virtio-gpu-test: --log-dir must be a directory: $(_scrub_path "$LOG_DIR")" >&2; exit 2; fi
  _reject_readonly_dir "--log-dir" "$LOG_DIR"
fi
_reject_unsafe_path "GRAPHICS_FAIL_DIR" "$FAIL_DIR"
if [ -e "$FAIL_DIR" ] && [ ! -d "$FAIL_DIR" ]; then echo "virtio-gpu-test: GRAPHICS_FAIL_DIR must be a directory: $(_scrub_path "$FAIL_DIR")" >&2; exit 2; fi
MAX_LOG_BYTES=16777216

PASS=0
FAIL=0
expect() {
  local desc="$1" pat="$2" file="$3"
  if grep -Eq "$pat" "$file"; then
    printf '  ok   %s\n' "$desc"
    PASS=$((PASS + 1))
  else
    printf '  FAIL %s (missing: %s)\n' "$desc" "$pat" >&2
    FAIL=$((FAIL + 1))
  fi
}

dump_failure_diagnostics() {
  local log="$1" err="$2"
  echo "--- virtio-gpu-test failure diagnostics ---" >&2
  if [ -f "$log" ]; then
    local bytes lines
    bytes="$(wc -c < "$log" | tr -d ' ')"
    lines="$(wc -l < "$log" | tr -d ' ')"
    echo "serial.log: ${bytes} bytes, ${lines} lines" >&2
    echo "WCOS-GRAPHICS / WCOS-SELFTEST lines:" >&2
    grep -E 'WCOS-(EXTRA|GRAPHICS|SELFTEST|SYSTEMD)' "$log" | tail -n 30 >&2 || true
    echo "Last 30 lines of serial.log:" >&2
    tail -n 30 "$log" >&2 || true
  else
    echo "serial.log: missing" >&2
  fi
  if [ -f "$err" ] && [ -s "$err" ]; then
    echo "qemu.err:" >&2
    tail -n 20 "$err" >&2 || true
  fi
  echo "--- end diagnostics ---" >&2
}

check_logs() {
  local raw="$1"
  _reject_readonly_dir "TMPDIR" "${TMPDIR:-/tmp}"
  local clean
  clean="$(mktemp "${TMPDIR:-/tmp}/wcos-virtio-gpu-clean.XXXXXX")"
  chmod 600 "$clean" 2>/dev/null || true
  head -c "$MAX_LOG_BYTES" "$raw" | tr -d '\r' > "$clean"

  expect "extra-units started graphics probe" \
    "WCOS-EXTRA: started wcos-graphics-probe\.service" "$clean"
  expect "DRM /dev/dri/card0 char device (major 226)" \
    "WCOS-GRAPHICS: drm_card=/dev/dri/card0 major=226 PASS" "$clean"
  expect "DRM card0 driver bound to virtio" \
    "WCOS-GRAPHICS: drm_driver=virtio" "$clean"
  expect "DRM KMS connector connected with modes" \
    "WCOS-GRAPHICS: drm_connector=card0-[^ ]+ status=connected modes=[1-9][0-9]* first_mode=[0-9]+x[0-9]+ PASS" "$clean"
  expect "evdev input devices present (major 13)" \
    "WCOS-GRAPHICS: evdev_nodes=[1-9][0-9]* virtio_input=[1-9][0-9]* PASS" "$clean"
  expect "kernel /proc/config.gz graphics+evdev options =y" \
    "WCOS-GRAPHICS: kconfig drm=y virtio_gpu=y virtio_gpu_kms=y evdev=y virtio_input=y PASS" "$clean"
  expect "DRM caps (monotonic timestamps + dumb buffer)" \
    "WCOS-GRAPHICS: drm_caps timestamp_monotonic=1 dumb_buffer=1 .* PASS" "$clean"
  expect "vsync capability classified (hw_vblank or software_paced)" \
    "WCOS-GRAPHICS: vsync mode=(hw_vblank|software_paced) driver=[^ ]+ hw_vblank=(yes|no).* PASS" "$clean"
  expect "monotonic timer + hrtimer readiness" \
    "WCOS-GRAPHICS: timer clock_res_ns=[1-9][0-9]* clocksource=[^ ]+ hrtimer=y PASS" "$clean"
  expect "60 Hz monotonic frame-pacing probe" \
    "WCOS-GRAPHICS: frame_pacing frames=[1-9][0-9]* target_fps=60\.0 fps=[0-9]+(\.[0-9]+)? median_ms=[0-9]+(\.[0-9]+)? p95_ms=[0-9]+(\.[0-9]+)? max_ms=[0-9]+(\.[0-9]+)? strict=(yes|no) PASS" "$clean"
  expect "graphics timing probe overall PASS" \
    "WCOS-GRAPHICS: timing_verdict=PASS" "$clean"
  expect "graphics probe overall PASS" \
    "WCOS-GRAPHICS: verdict=PASS" "$clean"
  expect "multi-user.target active" \
    "WCOS-SELFTEST: multi-user\.target=active" "$clean"
  expect "zero failed systemd units" \
    "WCOS-SELFTEST: failed-units=\[\]" "$clean"
  expect "WCOS-SYSTEMD-OK marker" \
    "(^|: )WCOS-SYSTEMD-OK$" "$clean"
  expect "clean guest poweroff" \
    "reboot: Power down" "$clean"

  rm -f "$clean"
}

if [ -n "$CHECK_LOG" ]; then
  _reject_unsafe_path "--check-logs" "$CHECK_LOG"
  if [ -L "$CHECK_LOG" ] || [ -p "$CHECK_LOG" ] || [ -d "$CHECK_LOG" ] || [ ! -f "$CHECK_LOG" ]; then
    echo "virtio-gpu-test: --check-logs file not found or non-regular: $(_scrub_path "$CHECK_LOG")" >&2; exit 2
  fi
  _reject_unreadable_file "--check-logs" "$CHECK_LOG"
  if [ "$(stat -c %s "$CHECK_LOG")" -gt "$MAX_LOG_BYTES" ]; then
    echo "virtio-gpu-test: --check-logs file exceeds ${MAX_LOG_BYTES} bytes: $(_scrub_path "$CHECK_LOG")" >&2; exit 2
  fi
  check_logs "$CHECK_LOG"
  if [ "$FAIL" -ne 0 ]; then
    dump_failure_diagnostics "$CHECK_LOG" ""
  fi
  echo "virtio-gpu-test: $PASS passed, $FAIL failed (offline log check)"
  [ "$FAIL" -eq 0 ]
  exit $?
fi

_reject_unsafe_path "--image" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "virtio-gpu-test: refusing non-regular --image: $(_scrub_path "$IMG")" >&2; exit 2
fi
_reject_unreadable_file "--image" "$IMG"
if [ ! -f "$IMG" ]; then
  echo "SKIP: systemd UEFI image not found at $(_scrub_path "$IMG") (build with kernel/systemd-image/build-image.sh)"
  exit 77
fi

for cmd in qemu-system-x86_64 qemu-img; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "virtio-gpu-test: missing required host tool: $cmd" >&2
    exit 1
  fi
done
MKFS_EXT4="$(command -v mkfs.ext4 || echo /sbin/mkfs.ext4)"
if [ ! -x "$MKFS_EXT4" ]; then
  echo "virtio-gpu-test: missing mkfs.ext4" >&2
  exit 1
fi

OVMF_CODE=""
OVMF_VARS=""
for pair in \
  "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
  "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd" \
  "/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"; do
  c="${pair%%:*}"
  v="${pair##*:}"
  if [ -r "$c" ] && [ -r "$v" ]; then
    OVMF_CODE="$c"
    OVMF_VARS="$v"
    break
  fi
done
if [ -z "$OVMF_CODE" ]; then
  echo "virtio-gpu-test: OVMF firmware not found" >&2
  exit 1
fi

if [ "$ACCEL" = "auto" ]; then
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    ACCEL="kvm"
  else
    ACCEL="tcg"
  fi
fi

IMG_ABS="$(realpath "$IMG")"
BASE_FMT="raw"
case "$IMG_ABS" in
  *.qcow2) BASE_FMT="qcow2" ;;
esac

_reject_readonly_dir "TMPDIR" "${TMPDIR:-/tmp}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcos-virtio-gpu.XXXXXX")"
chmod 700 "$TMP" 2>/dev/null || true
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

STAGE="$TMP/extra-units"
mkdir -p \
  "$STAGE/usr/local/sbin" \
  "$STAGE/etc/systemd/system" \
  "$STAGE/etc/systemd/system/wcos-selftest.service.d"

if [ ! -f "$HERE/gpu_timing_probe.py" ]; then
  echo "virtio-gpu-test: missing $HERE/gpu_timing_probe.py" >&2
  exit 1
fi
install -m 0755 "$HERE/gpu_timing_probe.py" "$STAGE/usr/local/sbin/wcos-gpu-timing-probe"

cat <<'PROBE' > "$STAGE/usr/local/sbin/wcos-graphics-probe"
#!/usr/bin/env bash
set -euo pipefail

say() { echo "WCOS-GRAPHICS: $*"; }
FAILS=0

# 1. /dev/dri/card0 character device (major 226)
if [ -c /dev/dri/card0 ]; then
  major="$(stat -c '%t' /dev/dri/card0)"
  major_dec=$((16#$major))
  if [ "$major_dec" -eq 226 ]; then
    say "drm_card=/dev/dri/card0 major=${major_dec} PASS"
  else
    say "drm_card=/dev/dri/card0 major=${major_dec} FAIL"
    FAILS=$((FAILS + 1))
  fi
else
  say "drm_card=missing FAIL"
  FAILS=$((FAILS + 1))
fi

# 2. /sys/class/drm/card0 driver & PCI/virtio binding
drv="unknown"
if [ -L /sys/class/drm/card0/device/driver ]; then
  drv="$(basename "$(readlink -f /sys/class/drm/card0/device/driver)")"
elif [ -r /sys/class/drm/card0/device/uevent ]; then
  drv="$(sed -n 's/^DRIVER=//p' /sys/class/drm/card0/device/uevent | head -n 1)"
fi
say "drm_driver=${drv}"
case "$drv" in
  virtio*) ;;
  *) FAILS=$((FAILS + 1)) ;;
esac

# 3. KMS connector & mode list under /sys/class/drm/card0-*
found_conn=""
found_modes=0
found_first=""
for cdir in /sys/class/drm/card0-*; do
  [ -d "$cdir" ] || continue
  # With CONFIG_DRM_FBDEV_EMULATION unset, trigger an explicit KMS connector
  # probe so the kernel populates status + modes via virtio-gpu display info.
  if [ -w "$cdir/status" ]; then
    echo detect > "$cdir/status" 2>/dev/null || true
  fi
  st="$(cat "$cdir/status" 2>/dev/null || echo unknown)"
  if [ "$st" = "connected" ] && [ -r "$cdir/modes" ]; then
    mcount="$(grep -cE '^[0-9]+x[0-9]+' "$cdir/modes" || true)"
    if [ "$mcount" -gt 0 ]; then
      found_conn="$(basename "$cdir")"
      found_modes="$mcount"
      found_first="$(grep -E '^[0-9]+x[0-9]+' "$cdir/modes" | head -n 1)"
      break
    fi
  fi
done
if [ -n "$found_conn" ]; then
  say "drm_connector=${found_conn} status=connected modes=${found_modes} first_mode=${found_first} PASS"
else
  say "drm_connector=none status=disconnected modes=0 sysfs=$(ls -1 /sys/class/drm 2>/dev/null | tr '
' ',') FAIL"
  FAILS=$((FAILS + 1))
fi

# 4. evdev input nodes (/dev/input/event*, major 13) & virtio-input devices
ev_count=0
virtio_in=0
for ev in /dev/input/event*; do
  [ -c "$ev" ] || continue
  mhex="$(stat -c '%t' "$ev")"
  if [ "$((16#$mhex))" -eq 13 ]; then
    ev_count=$((ev_count + 1))
  fi
done
for nd in /sys/class/input/event*/device/name; do
  [ -r "$nd" ] || continue
  nm="$(cat "$nd" 2>/dev/null || true)"
  if printf '%s' "$nm" | grep -qi 'virtio'; then
    virtio_in=$((virtio_in + 1))
  fi
done
if [ "$ev_count" -gt 0 ] && [ "$virtio_in" -gt 0 ]; then
  say "evdev_nodes=${ev_count} virtio_input=${virtio_in} PASS"
else
  say "evdev_nodes=${ev_count} virtio_input=${virtio_in} FAIL"
  FAILS=$((FAILS + 1))
fi

# 5. Kernel /proc/config.gz check
kcfg_val() {
  local sym="$1"
  if [ -r /proc/config.gz ] && zgrep -q "^${sym}=y$" /proc/config.gz 2>/dev/null; then
    echo "y"
  else
    echo "n"
  fi
}
k_drm="$(kcfg_val CONFIG_DRM)"
k_vgpu="$(kcfg_val CONFIG_DRM_VIRTIO_GPU)"
k_vkms="$(kcfg_val CONFIG_DRM_VIRTIO_GPU_KMS)"
k_ev="$(kcfg_val CONFIG_INPUT_EVDEV)"
k_vin="$(kcfg_val CONFIG_VIRTIO_INPUT)"
if [ "$k_drm" = "y" ] && [ "$k_vgpu" = "y" ] && [ "$k_vkms" = "y" ] && [ "$k_ev" = "y" ] && [ "$k_vin" = "y" ]; then
  say "kconfig drm=${k_drm} virtio_gpu=${k_vgpu} virtio_gpu_kms=${k_vkms} evdev=${k_ev} virtio_input=${k_vin} PASS"
else
  say "kconfig drm=${k_drm} virtio_gpu=${k_vgpu} virtio_gpu_kms=${k_vkms} evdev=${k_ev} virtio_input=${k_vin} FAIL"
  FAILS=$((FAILS + 1))
fi

# 6. DRM caps, vsync classification, hrtimer & 60 Hz frame-pacing readiness
if [ -x /usr/local/sbin/wcos-gpu-timing-probe ]; then
  if ! PYTHONUNBUFFERED=1 python3 -u /usr/local/sbin/wcos-gpu-timing-probe --card /dev/dri/card0 --driver "$drv"; then
    FAILS=$((FAILS + 1))
  fi
else
  say "timing_verdict=FAIL missing=/usr/local/sbin/wcos-gpu-timing-probe"
  FAILS=$((FAILS + 1))
fi

if [ "$FAILS" -eq 0 ]; then
  say "verdict=PASS"
else
  say "verdict=FAIL fails=${FAILS}"
  exit 1
fi
PROBE
chmod 0755 "$STAGE/usr/local/sbin/wcos-graphics-probe" 2>/dev/null || true

cat <<'PUNIT' > "$STAGE/etc/systemd/system/wcos-graphics-probe.service"
[Unit]
Description=WCOS headless virtio-gpu / DRM / KMS / evdev probe (Phase 3 exit #1)
After=multi-user.target
Before=wcos-selftest.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wcos-graphics-probe
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=30
PUNIT

cat <<'DROPIN' > "$STAGE/etc/systemd/system/wcos-selftest.service.d/10-after-graphics.conf"
[Unit]
After=wcos-graphics-probe.service
DROPIN

EXTRA_IMG="$TMP/extra-units.img"
truncate -s 8M "$EXTRA_IMG"
"$MKFS_EXT4" -q -F -L WCOSEXTRA -d "$STAGE" "$EXTRA_IMG"

OVERLAY="$TMP/overlay.qcow2"
VARS_COPY="$TMP/OVMF_VARS.fd"
SERIAL_LOG="$TMP/serial.log"
QEMU_ERR="$TMP/qemu.err"

qemu-img create -q -f qcow2 -F "$BASE_FMT" -b "$IMG_ABS" "$OVERLAY"
cp "$OVMF_VARS" "$VARS_COPY"

QEMU_CMD=(
  qemu-system-x86_64
  -machine q35
  -m "$MEM"
  -smp "$SMP"
  -display none
  -vga none
  -monitor none
  -no-reboot
  -nic none
  -device virtio-gpu-pci
  -device virtio-keyboard-pci
  -device virtio-tablet-pci
  -device "i6300esb,id=wdt0"
  -watchdog-action reset
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
  -drive "if=pflash,format=raw,file=$VARS_COPY"
  -drive "if=virtio,format=qcow2,cache=writethrough,file=$OVERLAY"
  -drive "file=$EXTRA_IMG,if=none,id=wcosextra,format=raw,readonly=on"
  -device "virtio-blk-pci,drive=wcosextra,serial=wcosextra"
)
if [ "$ACCEL" = "kvm" ]; then
  QEMU_CMD+=(-accel kvm -cpu host)
else
  QEMU_CMD+=(-accel tcg -cpu max)
fi

: > "$SERIAL_LOG"
: > "$QEMU_ERR"
QEMU_RC=0
timeout -k 5 "$TIMEOUT_S" "${QEMU_CMD[@]}" -serial "file:$SERIAL_LOG" </dev/null >/dev/null 2>"$QEMU_ERR" || QEMU_RC=$?
if [ "$QEMU_RC" -eq 124 ]; then
  echo "virtio-gpu-test: boot timed out after ${TIMEOUT_S}s (accel=$ACCEL, smp=$SMP)" >&2
fi

if [ -n "$LOG_DIR" ]; then
  mkdir -p "$LOG_DIR"
  cp "$SERIAL_LOG" "$LOG_DIR/serial.log"
  cp "$QEMU_ERR" "$LOG_DIR/qemu.err"
fi

check_logs "$SERIAL_LOG"

if [ "$FAIL" -ne 0 ]; then
  dump_failure_diagnostics "$SERIAL_LOG" "$QEMU_ERR"
  if [ -z "$LOG_DIR" ] && [ -n "$FAIL_DIR" ]; then
    SAVE_DIR="$FAIL_DIR/$(date +%Y%m%d-%H%M%S)-$$"
    if mkdir -p "$SAVE_DIR" 2>/dev/null; then
      cp "$SERIAL_LOG" "$SAVE_DIR/serial.log" 2>/dev/null || true
      cp "$QEMU_ERR" "$SAVE_DIR/qemu.err" 2>/dev/null || true
      echo "virtio-gpu-test: saved failure logs to $SAVE_DIR" >&2
    fi
  fi
fi

echo "virtio-gpu-test: $PASS passed, $FAIL failed (accel=$ACCEL, smp=$SMP)"
[ "$FAIL" -eq 0 ]
