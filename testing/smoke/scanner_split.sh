#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Split security scanner smoke tests. Security's original script still runs the complete suite.
# The EICAR file is generated from split pieces inside a temp dir and removed afterwards.
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 1 ]; then
  echo "scanner_split.sh: expected one part" >&2
  exit 2
fi
_reject_unsafe_path() {
  local p="$1" label="${2:-path}" allow_sys="${3:-0}"
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "error: empty $label" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control characters in $label" >&2
    exit 2
  fi
  case "/$p/" in
    */../*) echo "error: refusing '..' traversal in $label" >&2; exit 2 ;;
  esac
  if [ "$allow_sys" != "1" ]; then
    local norm cand
    norm="$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"
    for cand in "$p" "$norm"; do
      case "$cand" in
        /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
          echo "error: refusing virtual filesystem path in $label" >&2
          exit 2
          ;;
      esac
    done
  fi
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing symlink or special file in $label" >&2
    exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname -- "$cur")"
    if [ -L "$cur" ]; then
      echo "error: refusing symlinked ancestor in $label" >&2
      exit 2
    fi
  done
}
if [ "${TMPDIR+x}" = "x" ]; then _reject_unsafe_path "$TMPDIR" "TMPDIR"; fi
case "$1" in
fuzz-broker-config|dbus-broker|update-install|update-check|fuzz-manifest|eicar) ;;
*)
  echo "scanner_split.sh: unknown part" >&2
  exit 2
  ;;
esac
cd "$(dirname "$0")/../../security/scanner-proto"
# One unique marker per sub-suite, printed only if that sub-suite exited 0 (set -e).
case "$1" in
fuzz-broker-config)
python3 tests/test_scanner.py && echo "scanner_unit OK" || { rc=$?; exit "$rc"; }
python3 tests/test_broker.py && python3 tests/test_engine_load.py && python3 tests/test_not_inspected.py && echo "broker_engine OK" || { rc=$?; exit "$rc"; }
python3 tests/test_seccomp_filter.py && echo "seccomp_filter OK" || { rc=$?; exit "$rc"; }
python3 tests/test_broker_caps.py && echo "broker_caps OK" || { rc=$?; exit "$rc"; }
python3 tests/test_dbus_amsi.py && echo "dbus_amsi OK" || { rc=$?; exit "$rc"; }
python3 tests/test_offline_bundle.py && echo "offline_bundle OK" || { rc=$?; exit "$rc"; }
python3 tests/test_crash_rollback.py && echo "crash_rollback OK" || { rc=$?; exit "$rc"; }
python3 tests/test_app_id.py && echo "app_id_lookup OK" || { rc=$?; exit "$rc"; }
# Bus name claimed first, engine loaded in the background: NotReady (never a verdict) while it loads.
python3 tests/test_not_ready.py && echo "not_ready OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_rules.py && echo "fuzz_rules OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_broker_config.py && echo "fuzz_broker_config OK" || { rc=$?; exit "$rc"; }
;;
dbus-broker)
python3 tests/test_fault_injection.py && echo "fault_injection OK" || { rc=$?; exit "$rc"; }
# D-Bus front on a private dbus-daemon; skips (and still prints the marker) without dbus-daemon/python3-dbus-next.
python3 tests/test_dbus_broker.py && python3 tests/test_desktop_status.py && echo "dbus_broker OK" || { rc=$?; exit "$rc"; }
;;
update-install)
python3 tests/test_quarantine_hardening.py && echo "quarantine_hardening OK" || { rc=$?; exit "$rc"; }
python3 tests/test_archive.py && echo "archive_scan OK" || { rc=$?; exit "$rc"; }
python3 tests/test_guest_payload.py && echo "guest_payload OK" || { rc=$?; exit "$rc"; }
python3 tests/test_crash_rollback_integration.py && echo "crash_rollback_integration OK" || { rc=$?; exit "$rc"; }
python3 tests/test_behavioural_dbus_integration.py && echo "behavioural_dbus_integration OK" || { rc=$?; exit "$rc"; }
python3 tests/test_config_reload.py && echo "config_reload OK" || { rc=$?; exit "$rc"; }
python3 tests/test_update_install.py && echo "update_install OK" || { rc=$?; exit "$rc"; }
WCOS_VERIFY_NO_BUILD=1 python3 tests/test_rust_verifier_backend.py && echo "rust_verifier_backend OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_amsi_stub.py && echo "fuzz_amsi_stub OK" || { rc=$?; exit "$rc"; }
;;
update-check)
python3 tests/test_sandbox_drop.py && echo "sandbox_drop OK" || { rc=$?; exit "$rc"; }
python3 tests/test_behavioural_rules.py && echo "behavioural_rules OK" || { rc=$?; exit "$rc"; }
python3 tests/test_behavioural_cli.py && echo "behavioural_cli OK" || { rc=$?; exit "$rc"; }
python3 tests/test_event_consumer.py && echo "event_consumer OK" || { rc=$?; exit "$rc"; }
python3 tests/test_fake_broker.py && echo "dbus_fake_broker OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_ipc.py && echo "fuzz_ipc OK" || { rc=$?; exit "$rc"; }
python3 tests/test_definitions.py && echo "definitions_update OK" || { rc=$?; exit "$rc"; }
# Anonymous update check against a stand-in HTTPS server on 127.0.0.1; contacts no other host.
python3 tests/test_update_check.py && echo "update_check OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_event_consumer.py && echo "fuzz_event_consumer OK" || { rc=$?; exit "$rc"; }
python3 ../firewall/tests/test_firewall.py && echo "firewall_unit OK" || { rc=$?; exit "$rc"; }
;;
fuzz-manifest)
python3 tests/test_verdict_cache_and_exclusions.py && echo "verdict_cache_exclusions OK" || { rc=$?; exit "$rc"; }
python3 tests/test_amsi_stub.py && echo "amsi_stub OK" || { rc=$?; exit "$rc"; }
python3 tests/test_security_center_status.py && echo "security_center_status OK" || { rc=$?; exit "$rc"; }
python3 tests/test_offline_e2e_status.py && echo "offline_e2e_status OK" || { rc=$?; exit "$rc"; }
# Broker systemd unit and bus activation file; skips cleanly without systemd-analyze/dbus-daemon/python3-dbus-next.
python3 tests/test_broker_unit.py && echo "broker_unit OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_archive.py && echo "fuzz_archive OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_manifest.py && echo "fuzz_manifest OK" || { rc=$?; exit "$rc"; }
python3 tests/fuzz_offline_bundle.py && echo "fuzz_offline_bundle OK" || { rc=$?; exit "$rc"; }
python3 ../firewall/tests/fuzz_fw_policy.py && echo "fuzz_fw_policy OK" || { rc=$?; exit "$rc"; }
bash ../firewall/tests/test_boot_firewall.sh && echo "boot_firewall_offline OK" || { rc=$?; exit "$rc"; }
;;
eicar)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/wcos-sec-smoke.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/scan"
python3 - "$TMP/scan/eicar.com" <<'PY'
import os, sys
pieces = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*")
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
fd = os.open(sys.argv[1], flags, 0o600)
with os.fdopen(fd, "wb") as fh:
    fh.write(b"".join(pieces))
PY
echo "clean text" > "$TMP/scan/clean.txt"
cp ../../compat/peloader/fixtures/bin/hello_min.exe "$TMP/scan/" 2>/dev/null || true
set +e
python3 wcos_scan.py scan "$TMP/scan" --store "$TMP/quarantine" --quarantine
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "expected exit 1 (detection), got $rc"; exit 1; }
[ ! -e "$TMP/scan/eicar.com" ] || { echo "EICAR file was not quarantined"; exit 1; }
python3 wcos_scan.py quarantine list --store "$TMP/quarantine"
echo "security.scanner-proto smoke OK"
;;
esac
