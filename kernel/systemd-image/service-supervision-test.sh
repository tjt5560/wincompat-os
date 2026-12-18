#!/usr/bin/env bash
# Zero-sudo supervised-service SIGKILL/restart reliability test for WCOS systemd UEFI images.
#
# Injects a clean-room supervised broker service (wcos-secd-broker.service) and
# an in-guest probe (wcos-supervision-probe.service) via wcos-extra-units (a
# temporary read-only ext4 disk with serial "wcosextra") onto a throwaway qcow2
# overlay of wcos-systemd.img (never modifies the base image, needs zero sudo).
#
# Inside the booted guest, wcos-supervision-probe.service:
#   1. Verifies wcos-secd-broker.service is active with a valid MainPID & ready file.
#   2. Sends SIGKILL (kill -9) twice in sequence, measuring each restart latency
#      until systemd brings a new MainPID active and the ready file updates.
#   3. Enforces the M2 reliability gate: each restart <= LIMIT_MS (default 2000 ms).
# Then wcos-selftest.service runs and verifies multi-user.target=active,
# failed-units=[], boot-complete=active, bless=good, firewall=active, and
# WCOS-SYSTEMD-OK before powering off cleanly.
#
# Offline log verification mode (used by unit tests):
#   service-supervision-test.sh --check-logs SERIAL.log [--limit-ms 2000]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${IMG:-$HERE/work/wcos-systemd.img}"
ACCEL="${QEMU_ACCEL:-${WCOS_QEMU_ACCEL:-auto}}"
MEM="${QEMU_MEM:-2048}"
SMP="${QEMU_SMP:-4}"
TIMEOUT_S="${SUPERVISION_TIMEOUT:-180}"
LIMIT_MS="${SUPERVISION_LIMIT_MS:-2000}"
LOG_DIR=""
FAIL_DIR="${SUPERVISION_FAIL_DIR:-$HERE/work/supervision-failures}"
CHECK_LOG=""

usage() {
  cat <<'USAGE'
Usage: service-supervision-test.sh [options]

Options:
  --image PATH              Base UEFI image (default: work/wcos-systemd.img)
  --accel auto|kvm|tcg      QEMU acceleration (default: auto)
  --mem MB                  Guest RAM in MiB (default: 2048)
  --smp N                   Guest vCPUs (default: 4; matches wcos-selftest nproc=4)
  --timeout SEC             Boot timeout in seconds (default: 180)
  --limit-ms MS             Max allowed restart latency in ms (default: 2000)
  --log-dir DIR             Copy serial.log and qemu.err into DIR
  --check-logs SERIAL.log   Offline mode: evaluate an existing serial log
  -h, --help                Show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image)      IMG="$2"; shift 2 ;;
    --accel)      ACCEL="$2"; shift 2 ;;
    --mem)        MEM="$2"; shift 2 ;;
    --smp)        SMP="$2"; shift 2 ;;
    --timeout)    TIMEOUT_S="$2"; shift 2 ;;
    --limit-ms)   LIMIT_MS="$2"; shift 2 ;;
    --log-dir)    LOG_DIR="$2"; shift 2 ;;
    --check-logs) CHECK_LOG="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "service-supervision-test: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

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
forbid() {
  local desc="$1" pat="$2" file="$3"
  if grep -Eq "$pat" "$file"; then
    printf '  FAIL %s (unexpected match: %s)\n' "$desc" "$pat" >&2
    FAIL=$((FAIL + 1))
  else
    printf '  ok   %s\n' "$desc"
    PASS=$((PASS + 1))
  fi
}

check_restart_latency() {
  local label="$1" tag="$2" file="$3"
  local line ms
  line="$(grep -E "WCOS-SUPERVISION: ${tag} .*restart_ms=[0-9]+ .*PASS" "$file" | tail -n 1 || true)"
  if [ -z "$line" ]; then
    printf '  FAIL %s (no PASS line for %s)\n' "$label" "$tag" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  ms="$(printf '%s\n' "$line" | sed -nE 's/.*restart_ms=([0-9]+).*/\1/p')"
  if [ -n "$ms" ] && [ "$ms" -le "$LIMIT_MS" ]; then
    printf '  ok   %s (restart_ms=%s <= %s)\n' "$label" "$ms" "$LIMIT_MS"
    PASS=$((PASS + 1))
  else
    printf '  FAIL %s (restart_ms=%s > limit %s)\n' "$label" "${ms:-missing}" "$LIMIT_MS" >&2
    FAIL=$((FAIL + 1))
  fi
}

dump_failure_diagnostics() {
  local log="$1" err="${2:-}"
  local bytes lines
  bytes="$(wc -c < "$log" 2>/dev/null || echo 0)"
  lines="$(wc -l < "$log" 2>/dev/null || echo 0)"
  {
    echo "--- service-supervision-test failure diagnostics ---"
    echo "serial.log: ${bytes} bytes, ${lines} lines (tail 40):"
    tail -n 40 "$log" 2>/dev/null || true
    if [ -n "$err" ] && [ -s "$err" ]; then
      echo "qemu.err (tail 20):"
      tail -n 20 "$err" 2>/dev/null || true
    fi
    echo "--- end service-supervision-test diagnostics ---"
  } >&2
}

check_logs() {
  local log="$1"
  expect "extra-units injected wcos-secd-broker.service" "WCOS-EXTRA: started wcos-secd-broker\.service" "$log"
  expect "wcos-secd-broker started and signaled ready" "WCOS-SECD-BROKER: ready pid=[0-9]+" "$log"
  check_restart_latency "SIGKILL #1 restarted wcos-secd-broker within ${LIMIT_MS}ms" "kill1" "$log"
  check_restart_latency "SIGKILL #2 restarted wcos-secd-broker within ${LIMIT_MS}ms" "kill2" "$log"
  expect "supervision probe verdict PASS" "WCOS-SUPERVISION: verdict=PASS service=wcos-secd-broker\.service" "$log"
  forbid "no supervision probe FAIL lines" "WCOS-SUPERVISION: .*FAIL" "$log"
  expect "guest reached multi-user.target" "WCOS-SELFTEST: multi-user\.target=active" "$log"
  expect "guest has zero failed systemd units" "WCOS-SELFTEST: failed-units=\[\]" "$log"
  expect "guest boot-complete and bless=good" "WCOS-SELFTEST: boot-assessment .*boot-complete=active.*bless=good" "$log"
  expect "guest firewall active and bless=good" "WCOS-SELFTEST: phase1-slot3 firewall=active .* bless=good" "$log"
  expect "guest self-test verdict OK" "WCOS-SYSTEMD-OK" "$log"
  expect "guest powered down cleanly" "reboot: Power down" "$log"
}

if [ -n "$CHECK_LOG" ]; then
  [ -r "$CHECK_LOG" ] || { echo "service-supervision-test: unreadable serial log: $CHECK_LOG" >&2; exit 2; }
  check_logs "$CHECK_LOG"
  if [ "$FAIL" -ne 0 ]; then
    dump_failure_diagnostics "$CHECK_LOG"
  fi
  echo "service-supervision-test: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ]
  exit $?
fi

if [ ! -r "$IMG" ]; then
  echo "SKIP: prebuilt systemd image not found or unreadable ($IMG)"
  exit 77
fi

command -v qemu-system-x86_64 >/dev/null 2>&1 || { echo "service-supervision-test: qemu-system-x86_64 not found" >&2; exit 1; }
command -v qemu-img >/dev/null 2>&1 || { echo "service-supervision-test: qemu-img not found" >&2; exit 1; }
MKFS_EXT4="$(command -v mkfs.ext4 || echo /sbin/mkfs.ext4)"
[ -x "$MKFS_EXT4" ] || { echo "service-supervision-test: mkfs.ext4 not found" >&2; exit 1; }

find_ovmf() {
  if [ -n "${OVMF_CODE:-}" ] && [ -n "${OVMF_VARS:-}" ] && [ -r "$OVMF_CODE" ] && [ -r "$OVMF_VARS" ]; then
    return 0
  fi
  local pair c v
  for pair in \
    "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
    "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd" \
    "/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd" \
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
    "/usr/share/ovmf/OVMF.fd:/usr/share/ovmf/OVMF_VARS.fd"; do
    c="${pair%%:*}"; v="${pair#*:}"
    if [ -r "$c" ] && [ -r "$v" ]; then
      OVMF_CODE="$c"; OVMF_VARS="$v"
      return 0
    fi
  done
  return 1
}
find_ovmf || { echo "service-supervision-test: OVMF firmware not found (install ovmf)" >&2; exit 1; }

if [ "$ACCEL" = "auto" ]; then
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="kvm"; else ACCEL="tcg"; fi
fi

IMG_ABS="$(realpath "$IMG")"
BASE_FMT="raw"
case "$IMG_ABS" in *.qcow2) BASE_FMT="qcow2" ;; esac

TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcos-supervision.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

STAGE="$TMP/extra"
mkdir -p "$STAGE/usr/local/sbin" \
         "$STAGE/etc/systemd/system" \
         "$STAGE/etc/systemd/system/wcos-selftest.service.d"

cat <<'BROKER' > "$STAGE/usr/local/sbin/wcos-secd-broker"
#!/bin/sh
set -eu
mkdir -p /run/wcos-secd
printf '%s\n' "$$" > /run/wcos-secd/ready.tmp
mv -f /run/wcos-secd/ready.tmp /run/wcos-secd/ready
echo "WCOS-SECD-BROKER: ready pid=$$"
while :; do sleep 60; done
BROKER
chmod 0755 "$STAGE/usr/local/sbin/wcos-secd-broker"

cat <<'UNIT' > "$STAGE/etc/systemd/system/wcos-secd-broker.service"
[Unit]
Description=WCOS supervised security broker daemon (supervision test)
After=local-fs.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/wcos-secd-broker
Restart=always
RestartSec=200ms
StartLimitIntervalSec=10
StartLimitBurst=5
RuntimeDirectory=wcos-secd
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
UNIT

cat <<PROBE > "$STAGE/usr/local/sbin/wcos-supervision-probe"
#!/bin/sh
set -eu
SVC="wcos-secd-broker.service"
LIMIT_MS="${LIMIT_MS}"
say() { echo "WCOS-SUPERVISION: \$*"; }

uptime_ms() {
  awk '{printf "%d", \$1 * 1000}' /proc/uptime
}

wait_ready() {
  local want_restarts="\$1" prev_pid="\$2" deadline="\$3"
  while :; do
    state=\$(systemctl show "\$SVC" -p ActiveState --value 2>/dev/null || echo unknown)
    pid=\$(systemctl show "\$SVC" -p MainPID --value 2>/dev/null || echo 0)
    restarts=\$(systemctl show "\$SVC" -p NRestarts --value 2>/dev/null || echo 0)
    ready_pid=\$(cat /run/wcos-secd/ready 2>/dev/null || echo "")
    if [ "\$state" = "active" ] && [ "\$pid" != "0" ] && [ "\$pid" != "\$prev_pid" ] \
       && [ "\$restarts" -ge "\$want_restarts" ] && [ "\$ready_pid" = "\$pid" ]; then
      printf '%s %s\n' "\$pid" "\$restarts"
      return 0
    fi
    now=\$(uptime_ms)
    if [ "\$now" -ge "\$deadline" ]; then
      return 1
    fi
    sleep 0.05
  done
}

# Wait up to 10s for initial startup
t_init=\$(uptime_ms)
if ! init_info=\$(wait_ready 0 0 \$((t_init + 10000))); then
  say "FAIL initial start of \$SVC timed out"
  exit 1
fi
cur_pid=\${init_info%% *}
cur_restarts=\${init_info##* }
say "initial service=\$SVC pid=\$cur_pid restarts=\$cur_restarts"

run_kill_cycle() {
  local tag="\$1" target_restarts="\$2"
  local t0 t1 dt new_info new_pid new_restarts
  t0=\$(uptime_ms)
  kill -9 "\$cur_pid"
  if ! new_info=\$(wait_ready "\$target_restarts" "\$cur_pid" \$((t0 + 10000))); then
    say "\$tag FAIL restart timed out after SIGKILL pid=\$cur_pid"
    exit 1
  fi
  t1=\$(uptime_ms)
  dt=\$((t1 - t0))
  new_pid=\${new_info%% *}
  new_restarts=\${new_info##* }
  if [ "\$dt" -le "\$LIMIT_MS" ]; then
    say "\$tag pid=\${cur_pid}->\${new_pid} restarts=\${cur_restarts}->\${new_restarts} restart_ms=\${dt} limit_ms=\${LIMIT_MS} PASS"
  else
    say "\$tag pid=\${cur_pid}->\${new_pid} restarts=\${cur_restarts}->\${new_restarts} restart_ms=\${dt} limit_ms=\${LIMIT_MS} FAIL"
    exit 1
  fi
  cur_pid="\$new_pid"
  cur_restarts="\$new_restarts"
}

run_kill_cycle "kill1" 1
run_kill_cycle "kill2" 2
say "verdict=PASS service=\$SVC"
PROBE
chmod 0755 "$STAGE/usr/local/sbin/wcos-supervision-probe"

cat <<'PUNIT' > "$STAGE/etc/systemd/system/wcos-supervision-probe.service"
[Unit]
Description=WCOS supervised-service SIGKILL/restart probe (M2 reliability gate)
After=multi-user.target wcos-secd-broker.service boot-complete.target systemd-bless-boot.service
Before=wcos-selftest.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wcos-supervision-probe
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=60
PUNIT

cat <<'DROPIN' > "$STAGE/etc/systemd/system/wcos-selftest.service.d/10-after-supervision.conf"
[Unit]
After=wcos-supervision-probe.service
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
  -nographic
  -no-reboot
  -nic none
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
  echo "service-supervision-test: boot timed out after ${TIMEOUT_S}s (accel=$ACCEL, smp=$SMP)" >&2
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
      echo "service-supervision-test: saved failure logs to $SAVE_DIR" >&2
    fi
  fi
fi

echo "service-supervision-test: $PASS passed, $FAIL failed (accel=$ACCEL, smp=$SMP, limit_ms=$LIMIT_MS)"
[ "$FAIL" -eq 0 ]
