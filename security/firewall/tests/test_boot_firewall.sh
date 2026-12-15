#!/bin/sh
# Cheap offline checks for the Phase 1 exit 3 boot-firewall test. No QEMU, no root.
#   security/firewall/tests/test_boot_firewall.sh   -> prints "test_boot_firewall: N passed, 0 failed"
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
HOST=$HERE/boot-firewall-test.sh
UNITS=$HERE/../guest/phase1-units
GUEST=$UNITS/usr/local/sbin/wcos-phase1-fw
UNIT=$UNITS/etc/systemd/system/wcos-phase1-fw.service
P=0; F=0
ok() { P=$((P+1)); echo "  ok   $1"; }
bad() { F=$((F+1)); echo "  FAIL $1"; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }

check "host script exists and is executable" "[ -x $HOST ]"
check "host script parses (bash -n)" "bash -n $HOST"
check "guest script exists and is executable (0755)" "[ -x $GUEST ] && [ \"$(stat -c %a $GUEST)\" = 755 ]"
check "guest script parses (sh -n)" "sh -n $GUEST"
check "guest unit exists (0644)" "[ -f $UNIT ] && [ \"$(stat -c %a $UNIT)\" = 644 ]"
check "guest unit runs the guest script before the selftest" "grep -q '^ExecStart=/usr/local/sbin/wcos-phase1-fw$' $UNIT && grep -q '^Before=wcos-selftest.service$' $UNIT"
check "host script boots through systemd-boot-test.sh with the payload" "grep -q 'systemd-image/systemd-boot-test.sh' $HOST && grep -q -- '--extra-units \"\$UNITS\"' $HOST && grep -q 'UNITS=security/firewall/guest/phase1-units' $HOST"
check "host script adds a user-net NIC with a host forward" "grep -q 'netdev user,id=p1fw,hostfwd=tcp:127.0.0.1:' $HOST && grep -q 'virtio-net-pci,netdev=p1fw' $HOST"
check "host script prints the inbound marker" "grep -q 'verdict \"inbound dropped PASS' "$HOST && grep -q 'verdict \"inbound dropped FAIL' "$HOST"
check "host script prints the outbound marker" "grep -q 'verdict \"outbound ok PASS' "$HOST && grep -q 'verdict \"outbound ok FAIL' "$HOST"
check "guest script prints both verdicts" "grep -q 'inbound dropped PASS' $GUEST && grep -q 'outbound ok PASS' $GUEST"
check "inbound needs the default-drop counter to grow" "grep -q 'in:default-drop' $GUEST && grep -q 'DROP1\" -gt \"\$DROP0' $GUEST"
check "outbound uses the slirp gateway and resolver (no internet)" "grep -q '10.0.2.2' $GUEST && grep -q '10.0.2.3' $GUEST"
check "pending.sh expects this hook path" "grep -q 'security/firewall/tests/boot-firewall-test.sh' $ROOT/testing/smoke/phase1/pending.sh"
check "no raw EICAR string in the new files" "! grep -rqF 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' $UNITS $HOST"

# guest python blocks compile
check "guest embedded python compiles" "python3 - $GUEST <<'PY'
import re, sys
s = open(sys.argv[1]).read()
b = re.findall(r\"<<'PY'\\n(.*?)\\nPY\\n\", s, re.S)
assert len(b) == 2
for x in b: compile(x, 'guest', 'exec')
PY"

# the outbound probe runs (as non-root it cannot open a raw socket, but it must not crash and must report)
T=$(mktemp -d)
python3 - $GUEST "$T" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
b = re.findall(r"<<'PY'\n(.*?)\nPY\n", s, re.S)
open(sys.argv[2] + "/listen.py", "w").write(b[0]); open(sys.argv[2] + "/out.py", "w").write(b[1])
PY
check "outbound probe reports icmp= and dns=" "timeout 30 python3 -B $T/out.py | grep -q 'icmp=.*dns='"
# listener: answers on loopback and records the peer
(timeout 8 python3 -B "$T/listen.py" 18099 "$T/acc.txt" >/dev/null 2>&1 &) 
i=0; while [ $i -lt 20 ] && [ ! -e "$T/acc.txt.ready" ]; do sleep 0.2; i=$((i+1)); done
check "listener answers on loopback" "python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\",18099),5); assert s.recv(20).startswith(b\"wcos-phase1-fw\")'"
check "listener records the peer" "grep -q '^127.0.0.1:' $T/acc.txt"
pkill -f "listen.py 18099" 2>/dev/null
rm -rf "$T"

# missing image -> SKIP exit 77, no boot (only if the image is absent; otherwise not exercised)
if [ ! -e "$ROOT/kernel/systemd-image/work/wcos-systemd.img" ]; then
  check "missing image gives SKIP exit 77" "cd $ROOT && $HOST | grep -q 'PHASE1-FIREWALL: SKIP'; [ \$? -eq 0 ]"
fi
echo "test_boot_firewall: $P passed, $F failed"
[ "$F" -eq 0 ]
