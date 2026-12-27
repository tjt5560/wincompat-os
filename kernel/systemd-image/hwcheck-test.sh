#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Zero-sudo QEMU check for wcos-hwcheck.py on wcos-systemd.img.
#
# Injects wcos-hwcheck.py and wcos-hwcheck-probe.service via wcos-extra-units
# onto a throwaway qcow2 overlay of wcos-systemd.img with -device virtio-gpu-pci,
# -device virtio-keyboard-pci, and -device virtio-tablet-pci (never modifies
# the base image, needs zero sudo).
#
# Inside the guest, wcos-hwcheck-probe.service runs wcos-hwcheck.py in both
# human-readable and --json --strict modes (--vm-mode) and validates key fields:
#   - preflight_status == "pass"
#   - cpu.x86_64_v2 == true
#   - firmware.mode == "uefi"
#   - evdev.event_nodes > 0 and virtio_inputs > 0
#   - gpus.best_tier == "virtual-kms" with family == "virtio-gpu" and card0
#
# Offline log verification mode (used by unit tests):
#   hwcheck-test.sh --check-logs SERIAL.log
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
TIMEOUT_S="${HWCHECK_TIMEOUT:-180}"
LOG_DIR=""
FAIL_DIR="${HWCHECK_FAIL_DIR:-$HERE/work/hwcheck-failures}"
CHECK_LOG=""

usage() {
  cat <<'USAGE'
Usage: hwcheck-test.sh [options]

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
    --image)      [ $# -ge 2 ] || { echo "hwcheck-test: --image needs a value" >&2; exit 2; }; _reject_unsafe_path "--image" "$2"; IMG="$2"; shift 2 ;;
    --accel)      [ $# -ge 2 ] || { echo "hwcheck-test: --accel needs a value" >&2; exit 2; }; ACCEL="$2"; shift 2 ;;
    --mem)        [ $# -ge 2 ] || { echo "hwcheck-test: --mem needs a value" >&2; exit 2; }; MEM="$2"; shift 2 ;;
    --smp)        [ $# -ge 2 ] || { echo "hwcheck-test: --smp needs a value" >&2; exit 2; }; SMP="$2"; shift 2 ;;
    --timeout)    [ $# -ge 2 ] || { echo "hwcheck-test: --timeout needs a value" >&2; exit 2; }; TIMEOUT_S="$2"; shift 2 ;;
    --log-dir)    [ $# -ge 2 ] || { echo "hwcheck-test: --log-dir needs a value" >&2; exit 2; }; _reject_unsafe_path "--log-dir" "$2"; LOG_DIR="$2"; shift 2 ;;
    --check-logs) [ $# -ge 2 ] || { echo "hwcheck-test: --check-logs needs a value" >&2; exit 2; }; _reject_unsafe_path "--check-logs" "$2"; CHECK_LOG="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "hwcheck-test: unknown option: $(_scrub_path "$1")" >&2; usage >&2; exit 2 ;;
  esac
done

case "$ACCEL" in
  auto|kvm|tcg) ;;
  *) echo "hwcheck-test: --accel must be auto, kvm, or tcg (got '$(_scrub_path "$ACCEL")')" >&2; exit 2 ;;
esac
if ! [[ "$MEM" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "hwcheck-test: --mem must be a positive integer/size (got '$(_scrub_path "$MEM")')" >&2; exit 2
fi
if ! [[ "$SMP" =~ ^[1-9][0-9]*$ ]] || [ "$SMP" -gt 128 ]; then
  echo "hwcheck-test: --smp must be an integer 1..128 (got '$(_scrub_path "$SMP")')" >&2; exit 2
fi
if ! [[ "$TIMEOUT_S" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_S" -gt 86400 ]; then
  echo "hwcheck-test: --timeout must be an integer 1..86400 (got '$(_scrub_path "$TIMEOUT_S")')" >&2; exit 2
fi
if [ -n "$LOG_DIR" ]; then
  _reject_unsafe_path "--log-dir" "$LOG_DIR"
  if [ -e "$LOG_DIR" ] && [ ! -d "$LOG_DIR" ]; then
    echo "hwcheck-test: --log-dir must be a directory: $(_scrub_path "$LOG_DIR")" >&2
    exit 2
  fi
  _reject_readonly_dir "--log-dir" "$LOG_DIR"
fi
_reject_unsafe_path "HWCHECK_FAIL_DIR" "$FAIL_DIR"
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
  echo "--- hwcheck-test failure diagnostics ---" >&2
  if [ -f "$log" ]; then
    local bytes lines
    bytes="$(wc -c < "$log" | tr -d ' ')"
    lines="$(wc -l < "$log" | tr -d ' ')"
    echo "serial.log: ${bytes} bytes, ${lines} lines" >&2
    grep -E 'WCOS-(EXTRA|HWCHECK|SELFTEST|SYSTEMD)' "$log" | tail -n 30 >&2 || true
    tail -n 25 "$log" >&2 || true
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
  clean="$(mktemp "${TMPDIR:-/tmp}/wcos-hwcheck-clean.XXXXXX")"
  chmod 600 "$clean" 2>/dev/null || true
  head -c "$MAX_LOG_BYTES" "$raw" | tr -d '\r' > "$clean"

  expect "extra-units started hwcheck probe" \
    "WCOS-EXTRA: started wcos-hwcheck-probe\.service" "$clean"
  expect "human output reports PASS" \
    "WCOS-HWCHECK: status=PASS" "$clean"
  expect "JSON validation passed in guest" \
    "WCOS-HWCHECK-PROBE: json_ok=yes status=pass cpu_v2=True fw=uefi gpu_tier=virtual-kms gpu_family=virtio-gpu PASS" "$clean"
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
    echo "hwcheck-test: --check-logs file not found or non-regular: $(_scrub_path "$CHECK_LOG")" >&2
    exit 2
  fi
  _reject_unreadable_file "--check-logs" "$CHECK_LOG"
  if [ "$(stat -c %s "$CHECK_LOG")" -gt "$MAX_LOG_BYTES" ]; then
    echo "hwcheck-test: --check-logs file exceeds ${MAX_LOG_BYTES} bytes: $(_scrub_path "$CHECK_LOG")" >&2
    exit 2
  fi
  check_logs "$CHECK_LOG"
  if [ "$FAIL" -ne 0 ]; then
    dump_failure_diagnostics "$CHECK_LOG" ""
  fi
  echo "hwcheck-test: $PASS passed, $FAIL failed (offline log check)"
  [ "$FAIL" -eq 0 ]
  exit $?
fi

_reject_unsafe_path "--image" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "hwcheck-test: refusing non-regular --image: $(_scrub_path "$IMG")" >&2
  exit 2
fi
_reject_unreadable_file "--image" "$IMG"
if [ ! -f "$IMG" ]; then
  echo "SKIP: systemd UEFI image not found at $(_scrub_path "$IMG") (build with kernel/systemd-image/build-image.sh)"
  exit 77
fi

for cmd in qemu-system-x86_64 qemu-img; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "hwcheck-test: missing required host tool: $cmd" >&2
    exit 1
  fi
done
MKFS_EXT4="$(command -v mkfs.ext4 || echo /sbin/mkfs.ext4)"
if [ ! -x "$MKFS_EXT4" ]; then
  echo "hwcheck-test: missing mkfs.ext4" >&2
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
  echo "hwcheck-test: OVMF firmware not found" >&2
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
TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcos-hwcheck.XXXXXX")"
chmod 700 "$TMP" 2>/dev/null || true
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

STAGE="$TMP/extra-units"
mkdir -p \
  "$STAGE/usr/local/sbin" \
  "$STAGE/etc/systemd/system" \
  "$STAGE/etc/systemd/system/wcos-selftest.service.d"

cp "$HERE/wcos-hwcheck.py" "$STAGE/usr/local/sbin/wcos-hwcheck"
chmod 0755 "$STAGE/usr/local/sbin/wcos-hwcheck" 2>/dev/null || true

cat <<'PROBE' > "$STAGE/usr/local/sbin/wcos-hwcheck-probe"
#!/usr/bin/env bash
set -euo pipefail

# 1. Human-readable output
/usr/local/sbin/wcos-hwcheck --vm-mode --strict

# 2. JSON output validation
JSON_OUT="$(/usr/local/sbin/wcos-hwcheck --vm-mode --json --strict)"
python3 - "$JSON_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["preflight_status"] == "pass", d
assert d["cpu"]["x86_64_v2"] is True, d["cpu"]
assert d["firmware"]["mode"] == "uefi", d["firmware"]
assert d["evdev"]["event_nodes"] > 0 and d["evdev"]["virtio_inputs"] > 0, d["evdev"]
assert d["gpus"]["best_tier"] == "virtual-kms", d["gpus"]
assert any(g["family"] == "virtio-gpu" for g in d["gpus"]["devices"]), d["gpus"]
assert "card0" in d["gpus"]["drm_cards"], d["gpus"]
print(
    f"WCOS-HWCHECK-PROBE: json_ok=yes status={d['preflight_status']} "
    f"cpu_v2={d['cpu']['x86_64_v2']} fw={d['firmware']['mode']} "
    f"gpu_tier={d['gpus']['best_tier']} gpu_family={d['gpus']['devices'][0]['family']} PASS"
)
PY
PROBE
chmod 0755 "$STAGE/usr/local/sbin/wcos-hwcheck-probe" 2>/dev/null || true

cat <<'PUNIT' > "$STAGE/etc/systemd/system/wcos-hwcheck-probe.service"
[Unit]
Description=WCOS hardware preflight & GPU-tier classifier probe
After=multi-user.target
Before=wcos-selftest.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wcos-hwcheck-probe
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=30
PUNIT

cat <<'DROPIN' > "$STAGE/etc/systemd/system/wcos-selftest.service.d/10-after-hwcheck.conf"
[Unit]
After=wcos-hwcheck-probe.service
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
  echo "hwcheck-test: boot timed out after ${TIMEOUT_S}s (accel=$ACCEL, smp=$SMP)" >&2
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
      echo "hwcheck-test: saved failure logs to $(_scrub_path "$SAVE_DIR")" >&2
    fi
  fi
fi

echo "hwcheck-test: $PASS passed, $FAIL failed (accel=$ACCEL, smp=$SMP)"
[ "$FAIL" -eq 0 ]
