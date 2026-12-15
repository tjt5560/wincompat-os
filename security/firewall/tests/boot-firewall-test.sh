#!/usr/bin/env bash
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
#     several times. PASS needs all of: the host never got the listener's banner, the guest accepted no
#     connection from the host, and the guest's counter on the "in:default-drop" rule grew. The guest
#     also connects to its own listener over loopback, which must work (proves the listener is up).
#   * Outbound: the guest sends an ICMP echo to the slirp gateway 10.0.2.2 and a DNS query to the slirp
#     resolver 10.0.2.3. Slirp answers both itself, so no real internet is needed. PASS if either answers.
#   * Also required: firewall state "policy", the live input chain check ok, WCOS-BOOTCHECK OK, the guest
#     check DONE, and the boot test itself passing.
# Prints "PHASE1-FIREWALL: inbound dropped PASS|FAIL ..." and "PHASE1-FIREWALL: outbound ok PASS|FAIL ..."
# plus "PHASE1-FIREWALL: summary ...". Exit 0 only if everything passed; 77 if the image, OVMF or QEMU is missing.
# Environment: WCOS_FW_BOOT_TIMEOUT (seconds for the whole boot, default 600).
# Never run while another QEMU job holds the slot.
set -uo pipefail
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
for t in python3 sha256sum; do command -v $t >/dev/null || skip "$t missing"; done

OUTDIR="${WCOS_FW_BOOT_OUT:-testing/results/phase1-boot-firewall-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUTDIR"
SHA_BEFORE=$(sha256sum "$IMG" | cut -d' ' -f1)
echo "PHASE1-FIREWALL: image $IMG sha256 $SHA_BEFORE"

# a free TCP port on 127.0.0.1 for the host forward
HPORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
echo "PHASE1-FIREWALL: hostfwd 127.0.0.1:$HPORT -> guest $GUEST_PORT"
PROBES="$OUTDIR/host-probes.txt"; : > "$PROBES"

# Host-side inbound probe: runs while the guest boots. Starts when the guest says it is ready for inbound
# probes, then connects to the forwarded port every few seconds, 6 times. Each attempt records CONNECTED
# (banner received: inbound NOT dropped), REFUSED, TIMEOUT or ERROR.
LOG=kernel/systemd-image/work/systemd-boot-test.log
(
  for i in $(seq 1 900); do
    grep -aq "PHASE1-FW-GUEST: READY-FOR-INBOUND" "$LOG" 2>/dev/null && break
    sleep 1
  done
  grep -aq "PHASE1-FW-GUEST: READY-FOR-INBOUND" "$LOG" 2>/dev/null || { echo "no-ready-marker" >> "$PROBES"; exit 0; }
  for i in 1 2 3 4 5 6; do
    python3 - "$HPORT" >> "$PROBES" 2>&1 <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    try:
        d = s.recv(64)
        print("CONNECTED banner=%r" % d if d else "CONNECTED no-banner")
    except socket.timeout:
        print("CONNECTED no-banner (timeout)")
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
QEMU_EXTRA="${QEMU_EXTRA:-} -netdev user,id=p1fw,hostfwd=tcp:127.0.0.1:$HPORT-:$GUEST_PORT -device virtio-net-pci,netdev=p1fw" \
  timeout "${WCOS_FW_BOOT_TIMEOUT:-600}" "$BOOT" --extra-units "$UNITS" > "$OUTDIR/boot-test.out" 2>&1
BOOT_RC=$?
wait "$PROBE_PID" 2>/dev/null
echo "PHASE1-FIREWALL: boot finished in $(( $(date +%s) - START ))s, boot test exit $BOOT_RC"

CLEAN="$OUTDIR/serial.clean.log"
tr -d '\r' < "$LOG" > "$CLEAN" 2>/dev/null
grep -a "PHASE1-FW-GUEST\|WCOS-BOOTCHECK\|WCOS-EXTRA\|systemd-boot-test:" "$OUTDIR/boot-test.out" | sed 's/^/  | /' | head -80
echo "PHASE1-FIREWALL: host probes: $(tr '\n' ';' < "$PROBES")"

fails=0
verdict() { echo "PHASE1-FIREWALL: $1"; }
has() { grep -aq -- "$1" "$CLEAN"; }

# ---- inbound
IN_GUEST=$(grep -a "PHASE1-FW-GUEST: inbound dropped " "$CLEAN" | tail -n1 | sed 's/.*PHASE1-FW-GUEST: //')
NPROBE=$(grep -ac . "$PROBES")
NHIT=$(grep -ac "^CONNECTED banner=" "$PROBES")   # only the listener's banner proves the guest accepted
if echo "$IN_GUEST" | grep -q "^inbound dropped PASS" && [ "$NPROBE" -ge 1 ] && [ "$NHIT" -eq 0 ] && ! grep -aq "no-ready-marker" "$PROBES"; then
  verdict "inbound dropped PASS ($IN_GUEST; host probes=$NPROBE connected=0)"
else
  verdict "inbound dropped FAIL (guest: ${IN_GUEST:-no guest verdict}; host probes=$NPROBE connected=$NHIT)"
  fails=$((fails+1))
fi

# ---- outbound
OUT_GUEST=$(grep -a "PHASE1-FW-GUEST: outbound ok " "$CLEAN" | tail -n1 | sed 's/.*PHASE1-FW-GUEST: //')
if echo "$OUT_GUEST" | grep -q "^outbound ok PASS"; then
  verdict "outbound ok PASS ($OUT_GUEST)"
else
  verdict "outbound ok FAIL (guest: ${OUT_GUEST:-no guest verdict})"
  fails=$((fails+1))
fi

# ---- supporting conditions
chk() { if has "$2"; then echo "PHASE1-FIREWALL: ok   $1"; else echo "PHASE1-FIREWALL: FAIL $1"; fails=$((fails+1)); fi; }
chk "guest payload copied and started" "WCOS-EXTRA: started wcos-phase1-fw.service"
chk "firewall state policy" "PHASE1-FW-GUEST: begin firewall-state=policy live=ok"
chk "WCOS-BOOTCHECK OK" "WCOS-BOOTCHECK: OK firewall=policy"
chk "guest check finished" "PHASE1-FW-GUEST: DONE"
chk "boot test passed" "systemd-boot-test: .* passed, 0 failed"
[ "$BOOT_RC" -eq 0 ] || { echo "PHASE1-FIREWALL: FAIL boot test exit $BOOT_RC"; fails=$((fails+1)); }
if grep -aq "PHASE1-FW-GUEST: .*FAIL" "$CLEAN"; then echo "PHASE1-FIREWALL: FAIL guest printed a FAIL line"; fails=$((fails+1)); fi
SHA_AFTER=$(sha256sum "$IMG" | cut -d' ' -f1)
[ "$SHA_BEFORE" = "$SHA_AFTER" ] || { echo "PHASE1-FIREWALL: FAIL image sha256 changed during the boot"; fails=$((fails+1)); }

echo "PHASE1-FIREWALL: summary $fails failed (logs in $OUTDIR)"
[ "$fails" -eq 0 ]
