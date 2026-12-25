#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Phase 1 exit 3 (boot firewall): boot the systemd image with a test-only guest payload and check that the
# nftables policy firewall drops inbound traffic and lets outbound traffic through.
# Proposed hook for testing/smoke/phase1/pending.sh "firewall" (suite entry phase1.boot-firewall).
#
#   security/firewall/tests/boot-firewall-test.sh
#
# How it works
#   * Boots kernel/systemd-image/work/wcos-systemd.img through kernel/systemd-image/systemd-boot-test.sh
#     --extra-units security/firewall/guest/phase1-units (same mechanism as the slot-3 payload).
#   * The systemd image is built with "-nic none", so this script adds one NIC through QEMU_EXTRA:
#     a virtio-net on QEMU user-mode networking (slirp) with a TCP host forward
#     host 127.0.0.1:PORT -> guest port 18080. No root, no tap device, no internet.
#   * Inbound: while the guest listens on 18080, this script connects from the host to 127.0.0.1:PORT
#     several times (QEMU's slirp itself accepts those connects on the host side, so a bare connect with no
#     banner is expected and is counted as slirp_accepts, not as a hit). PASS needs all of: the host never got
#     the listener's banner (banner_hits=0), the guest accepted no
#     connection from the host, and the guest's counter on the "in:default-drop" rule grew. The guest
#     also connects to its own listener over loopback, which must work (proves the listener is up).
#   * Outbound: this script runs a TCP listener on the host, bound to 127.0.0.1 on a free port, which sends
#     the banner "wcos-phase1-fw-tcp". QEMU user-net maps the guest's 10.0.2.2:<port> to host loopback. The
#     port and banner go to the guest in etc/wcos/phase1-fw-outbound.env inside a copy of the payload
#     (under the results dir), which --extra-units injects. The guest connects to 10.0.2.2:<port> and checks
#     the banner. PASS needs that banner match. The guest also sends an ICMP echo to 10.0.2.2 and a DNS
#     query to 10.0.2.3 (slirp answers both itself, no internet); those are logged as extra evidence only.
#   * Also required: firewall state "policy", the live input chain check ok, WCOS-BOOTCHECK OK, the guest
#     check DONE, and the boot test itself passing.
# Prints "PHASE1-FIREWALL: inbound dropped PASS|FAIL ..." and "PHASE1-FIREWALL: outbound ok PASS|FAIL ..."
# plus "PHASE1-FIREWALL: summary ...". Exit 0 only if everything passed; 77 if the image, OVMF or QEMU is missing.
# Environment: WCOS_FW_BOOT_TIMEOUT (seconds for the whole boot, default 600).
# Never run while another QEMU job holds the slot.
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "boot-firewall-test: unexpected arguments" >&2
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
if [ "${WCOS_FW_BOOT_OUT+x}" = "x" ]; then _reject_unsafe_path "$WCOS_FW_BOOT_OUT" "WCOS_FW_BOOT_OUT"; fi
if [ "${WCOS_FW_BOOT_TIMEOUT+x}" = "x" ]; then
  if ! [[ "$WCOS_FW_BOOT_TIMEOUT" =~ ^[0-9]+$ ]] || [ "$WCOS_FW_BOOT_TIMEOUT" -lt 1 ] || [ "$WCOS_FW_BOOT_TIMEOUT" -gt 7200 ]; then
    echo "boot-firewall-test: invalid WCOS_FW_BOOT_TIMEOUT (expected 1..7200)" >&2
    exit 2
  fi
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
cd "$ROOT" || exit 1
IMG=kernel/systemd-image/work/wcos-systemd.img
BOOT=kernel/systemd-image/systemd-boot-test.sh
UNITS=security/firewall/guest/phase1-units
GUEST_PORT=18080

skip() { echo "PHASE1-FIREWALL: SKIP $*"; exit 77; }
[ -e "$IMG" ] || skip "$IMG missing (build it with kernel/systemd-image/build-image.sh)"
[ -r /usr/share/OVMF/OVMF_CODE_4M.fd ] && [ -r /usr/share/OVMF/OVMF_VARS_4M.fd ] || skip "OVMF firmware missing"
command -v qemu-system-x86_64 >/dev/null || skip "qemu-system-x86_64 missing"
[ -x "$BOOT" ] || skip "$BOOT missing"
[ -d "$UNITS" ] || { echo "PHASE1-FIREWALL: FAIL payload $UNITS missing"; exit 1; }
for t in python3 sha256sum; do command -v "$t" >/dev/null || skip "$t missing"; done

OUTDIR="${WCOS_FW_BOOT_OUT:-testing/results/phase1-boot-firewall-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUTDIR"
SHA_BEFORE=$(sha256sum "$IMG" | cut -d' ' -f1)
echo "PHASE1-FIREWALL: image $IMG sha256 $SHA_BEFORE"

# a free TCP port on 127.0.0.1 for the host forward
HPORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
echo "PHASE1-FIREWALL: hostfwd 127.0.0.1:$HPORT -> guest $GUEST_PORT"
PROBES="$OUTDIR/host-probes.txt"; : > "$PROBES"

# Outbound TCP listener on the host: 127.0.0.1, free port, sends a known banner to every connection.
TCP_BANNER=wcos-phase1-fw-tcp
TCPLOG="$OUTDIR/host-tcp-listener.txt"; : > "$TCPLOG"
TCPPORT_FILE="$OUTDIR/host-tcp-port"
python3 - "$TCPPORT_FILE" "$TCP_BANNER" >> "$TCPLOG" 2>&1 <<'PY' &
import socket, sys, threading
portfile, banner = sys.argv[1], sys.argv[2].encode() + b"\n"
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0)); srv.listen(8)
open(portfile, "w").write(str(srv.getsockname()[1]))
def serve(c, a):
    try:
        c.sendall(banner)
    except OSError:
        pass
    finally:
        c.close()
    print("served %s:%s" % a, flush=True)
while True:
    c, a = srv.accept()
    threading.Thread(target=serve, args=(c, a), daemon=True).start()
PY
TCP_PID=$!
for _ in $(seq 1 50); do [ -s "$TCPPORT_FILE" ] && break; sleep 0.1; done
TCPPORT=$(cat "$TCPPORT_FILE" 2>/dev/null)
trap 'kill "$TCP_PID" 2>/dev/null || true' EXIT INT TERM
[ -n "$TCPPORT" ] || { echo "PHASE1-FIREWALL: FAIL host TCP listener did not start"; exit 1; }
echo "PHASE1-FIREWALL: host TCP listener 127.0.0.1:$TCPPORT banner=$TCP_BANNER (guest reaches it as 10.0.2.2:$TCPPORT)"

# copy of the payload with the outbound port and banner added (the committed payload is not modified)
PAYLOAD="$OUTDIR/phase1-units"
rm -rf "$PAYLOAD"; cp -a "$UNITS" "$PAYLOAD"
mkdir -p "$PAYLOAD/etc/wcos"
printf 'TCP_PORT=%s\nTCP_BANNER=%s\n' "$TCPPORT" "$TCP_BANNER" > "$PAYLOAD/etc/wcos/phase1-fw-outbound.env"

# Host-side inbound probe: runs while the guest boots. Starts when the guest says it is ready for inbound
# probes, then connects to the forwarded port every few seconds, 6 times. Each attempt records one of:
#   CONNECTED banner=...      the guest's listener banner came back: inbound was NOT dropped (a "banner hit")
#   SLIRP-ACCEPT no-banner .. the TCP connect succeeded but no banner came (timeout, or closed at once). This is
#                             QEMU's user-mode network (slirp) accepting on the HOST side of the forward, before
#                             anything reaches the guest, so it is expected and proves nothing about the guest
#   REFUSED, TIMEOUT, ERROR   no connection
LOG=kernel/systemd-image/work/systemd-boot-test.log
(
  for _ in $(seq 1 900); do
    grep -aq "PHASE1-FW-GUEST: READY-FOR-INBOUND" "$LOG" 2>/dev/null && break
    sleep 1
  done
  grep -aq "PHASE1-FW-GUEST: READY-FOR-INBOUND" "$LOG" 2>/dev/null || { echo "no-ready-marker" >> "$PROBES"; exit 0; }
  for _ in 1 2 3 4 5 6; do
    python3 - "$HPORT" >> "$PROBES" 2>&1 <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    try:
        d = s.recv(64)
        print("CONNECTED banner=%r" % d if d else "SLIRP-ACCEPT no-banner (closed, host-side accept)")
    except socket.timeout:
        print("SLIRP-ACCEPT no-banner (timeout, host-side accept)")
except ConnectionRefusedError:
    print("REFUSED")
except socket.timeout:
    print("TIMEOUT")
except OSError as e:
    print("ERROR %s" % e.strerror)
finally:
    s.close()
PY
    sleep 1
  done
) &
PROBE_PID=$!

START=$(date +%s)
BOOT_RC=0
QEMU_EXTRA="${QEMU_EXTRA:-} -netdev user,id=p1fw,hostfwd=tcp:127.0.0.1:$HPORT-:$GUEST_PORT -device virtio-net-pci,netdev=p1fw" \
  timeout "${WCOS_FW_BOOT_TIMEOUT:-600}" "$BOOT" --extra-units "$PAYLOAD" > "$OUTDIR/boot-test.out" 2>&1 || BOOT_RC=$?
wait "$PROBE_PID" 2>/dev/null || true
kill "$TCP_PID" 2>/dev/null || true
echo "PHASE1-FIREWALL: boot finished in $(( $(date +%s) - START ))s, boot test exit $BOOT_RC"

CLEAN="$OUTDIR/serial.clean.log"
tr -d '\r' < "$LOG" > "$CLEAN" 2>/dev/null || true
grep -a "PHASE1-FW-GUEST\|WCOS-BOOTCHECK\|WCOS-EXTRA\|systemd-boot-test:" "$OUTDIR/boot-test.out" | sed 's/^/  | /' | head -80 || true
echo "PHASE1-FIREWALL: host probes: $(tr '\n' ';' < "$PROBES")"
echo "PHASE1-FIREWALL: host TCP listener: $(tr '\n' ';' < "$TCPLOG")"

fails=0
verdict() { echo "PHASE1-FIREWALL: $1"; }
has() { grep -aq -- "$1" "$CLEAN"; }

# ---- inbound
IN_GUEST=$(grep -a "PHASE1-FW-GUEST: inbound dropped " "$CLEAN" | tail -n1 | sed 's/.*PHASE1-FW-GUEST: //' || true)
NPROBE=$(grep -ac . "$PROBES") || true
NHIT=$(grep -ac "^CONNECTED banner=" "$PROBES") || true   # banner_hits: only the listener's banner proves the guest accepted
NSLIRP=$(grep -ac "^SLIRP-ACCEPT" "$PROBES") || true        # slirp_accepts: host-side connects by QEMU user-net, expected
if echo "$IN_GUEST" | grep -q "^inbound dropped PASS" && [ "$NPROBE" -ge 1 ] && [ "$NHIT" -eq 0 ] && ! grep -aq "no-ready-marker" "$PROBES"; then
  verdict "inbound dropped PASS ($IN_GUEST; host probes=$NPROBE banner_hits=0 slirp_accepts=$NSLIRP (expected, host-side))"
else
  verdict "inbound dropped FAIL (guest: ${IN_GUEST:-no guest verdict}; host probes=$NPROBE banner_hits=$NHIT slirp_accepts=$NSLIRP (expected, host-side))"
  fails=$((fails+1))
fi

# ---- outbound
OUT_GUEST=$(grep -a "PHASE1-FW-GUEST: outbound ok " "$CLEAN" | tail -n1 | sed 's/.*PHASE1-FW-GUEST: //' || true)
OUT_DETAIL=$(echo "$OUT_GUEST" | sed 's/^outbound ok [A-Z]* //')
if echo "$OUT_GUEST" | grep -q "^outbound ok PASS tcp 10\.0\.2\.2:$TCPPORT banner=ok" && grep -aq '^served ' "$TCPLOG"; then
  verdict "outbound ok PASS ($OUT_DETAIL)"
else
  verdict "outbound ok FAIL (guest: ${OUT_GUEST:-no guest verdict}; host listener served=$(grep -ac '^served ' "$TCPLOG"))"
  fails=$((fails+1))
fi

# ---- supporting conditions
chk() { if has "$2"; then echo "PHASE1-FIREWALL: ok   $1"; else echo "PHASE1-FIREWALL: FAIL $1"; fails=$((fails+1)); fi; }
chk "guest payload copied and started" "WCOS-EXTRA: started wcos-phase1-fw.service"
chk "firewall state policy" "PHASE1-FW-GUEST: begin firewall-state=policy live=ok"
chk "WCOS-BOOTCHECK OK" "WCOS-BOOTCHECK: OK firewall=policy"
chk "guest check finished" "PHASE1-FW-GUEST: DONE"
# the boot test prints its summary on stdout (boot-test.out), not on the guest serial console
if grep -aqE "systemd-boot-test: [0-9]+ passed, 0 failed" "$OUTDIR/boot-test.out"; then
  echo "PHASE1-FIREWALL: ok   boot test passed"
else
  echo "PHASE1-FIREWALL: FAIL boot test passed"; fails=$((fails+1))
fi
[ "$BOOT_RC" -eq 0 ] || { echo "PHASE1-FIREWALL: FAIL boot test exit $BOOT_RC"; fails=$((fails+1)); }
if grep -aq "PHASE1-FW-GUEST: .*FAIL" "$CLEAN"; then echo "PHASE1-FIREWALL: FAIL guest printed a FAIL line"; fails=$((fails+1)); fi
SHA_AFTER=$(sha256sum "$IMG" | cut -d' ' -f1)
[ "$SHA_BEFORE" = "$SHA_AFTER" ] || { echo "PHASE1-FIREWALL: FAIL image sha256 changed during the boot"; fails=$((fails+1)); }

echo "PHASE1-FIREWALL: summary $fails failed (logs in $OUTDIR)"
[ "$fails" -eq 0 ]
