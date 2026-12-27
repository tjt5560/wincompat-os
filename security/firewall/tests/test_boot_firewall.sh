#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Cheap offline checks for the Phase 1 exit 3 boot-firewall test. No QEMU, no root.
#   security/firewall/tests/test_boot_firewall.sh   -> prints "test_boot_firewall: N passed, 0 failed"
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "test_boot_firewall: unexpected arguments" >&2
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
T=""; T2=""
cleanup() { [ -n "$T" ] && rm -rf "$T" || true; [ -n "$T2" ] && rm -rf "$T2" || true; }
trap cleanup EXIT INT TERM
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
check "host script boots through systemd-boot-test.sh with a copy of the payload" "grep -q 'systemd-image/systemd-boot-test.sh' $HOST && grep -q -- '--extra-units \"\$PAYLOAD\"' $HOST && grep -q 'UNITS=security/firewall/guest/phase1-units' $HOST && grep -q 'cp -a \"\$UNITS\" \"\$PAYLOAD\"' $HOST"
check "host script adds a user-net NIC with a host forward" "grep -q 'netdev user,id=p1fw,hostfwd=tcp:127.0.0.1:' $HOST && grep -q 'virtio-net-pci,netdev=p1fw' $HOST"
check "host script prints the inbound marker" "grep -q 'verdict \"inbound dropped PASS' "$HOST && grep -q 'verdict \"inbound dropped FAIL' "$HOST"
check "host script prints the outbound marker" "grep -q 'verdict \"outbound ok PASS' "$HOST && grep -q 'verdict \"outbound ok FAIL' "$HOST"
check "guest script prints both verdicts" "grep -q 'inbound dropped PASS' $GUEST && grep -q 'outbound ok PASS' $GUEST"
check "inbound needs the default-drop counter to grow" "grep -q 'in:default-drop' $GUEST && grep -q 'DROP1\" -gt \"\$DROP0' $GUEST"
check "outbound uses the slirp gateway and resolver (no internet)" "grep -q '10.0.2.2' $GUEST && grep -q '10.0.2.3' $GUEST"
check "host script runs a TCP listener on 127.0.0.1 that sends the banner" "grep -q 'srv.bind((\"127.0.0.1\", 0))' $HOST && grep -q 'TCP_BANNER=wcos-phase1-fw-tcp' $HOST && grep -q 'c.sendall(banner)' $HOST"
check "host script passes port and banner to the guest in the payload env file" "grep -q 'etc/wcos/phase1-fw-outbound.env' $HOST && grep -q 'TCP_PORT=%s' $HOST"
check "guest reads the port and banner from the injected env file" "grep -q '/etc/wcos/phase1-fw-outbound.env' $GUEST && grep -q 'TCP_PORT=' $GUEST && grep -q 'TCP_BANNER=' $GUEST"
check "guest outbound connects to 10.0.2.2:<port> and checks the banner" "grep -q 'socket.create_connection((\"10.0.2.2\", int(port)), 10)' $GUEST && grep -q 'banner=ok\" if got == want.encode()' $GUEST"
check "guest outbound PASS requires the banner match" "grep -q '\"\$TCPR\" = \"banner=ok\"' $GUEST && ! grep -q 'icmp=reply\*|\*dns=reply' $GUEST"
check "host outbound PASS requires the guest banner match and a served connection" "grep -q 'banner=ok\" && grep -aq ' $HOST && grep -q '\^served ' $HOST"
check "pending.sh expects this hook path" "grep -q 'security/firewall/tests/boot-firewall-test.sh' $ROOT/testing/smoke/phase1/pending.sh"
check "boot-test summary is checked in boot-test.out, where the boot test prints it" "grep -q 'grep -aqE \"systemd-boot-test: \[0-9\]+ passed, 0 failed\" \"\$OUTDIR/boot-test.out\"' $HOST"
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
# Run the extracted guest probe without contacting the guest virtual network.
cat > "$T/out-offline.py" <<'PY'
import os, runpy, socket, sys

def unavailable(*args, **kwargs):
    raise PermissionError("offline test")

def refused(address, timeout=None):
    assert address == ("10.0.2.2", 9), address
    raise ConnectionRefusedError("offline test")

socket.socket = unavailable
socket.create_connection = refused
probe = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out.py")
sys.argv = [probe] + sys.argv[1:]
runpy.run_path(probe, run_name="__main__")
PY
check "outbound probe reports tcp=, icmp= and dns=" "timeout 30 python3 -B $T/out-offline.py | grep -q 'tcp=banner=error:no-port icmp=.*dns='"
# host listener logic, run locally: extract it from the host script, connect, compare the banner
python3 - $HOST "$T" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
lines = s.splitlines()
k = next(n for n, l in enumerate(lines) if l.startswith('python3 - "$TCPPORT_FILE" "$TCP_BANNER"'))
e = next(n for n in range(k + 1, len(lines)) if lines[n] == 'PY')
body = "\n".join(lines[k + 1:e])
open(sys.argv[2] + "/tcplisten.py", "w").write(body)
PY
(timeout 15 python3 -B "$T/tcplisten.py" "$T/tcpport" wcos-phase1-fw-tcp > "$T/tcplog" 2>&1 &)
i=0; while [ $i -lt 25 ] && [ ! -s "$T/tcpport" ]; do sleep 0.2; i=$((i+1)); done
check "host TCP listener binds a free port on 127.0.0.1" "[ -s $T/tcpport ]"
check "host TCP listener sends the banner" "python3 -c 'import socket,sys; s=socket.create_connection((\"127.0.0.1\",int(open(sys.argv[1]).read())),5); d=b\"\"
while not d.endswith(b\"\\n\"): d+=s.recv(64)
assert d==b\"wcos-phase1-fw-tcp\\n\", d' $T/tcpport"
check "host TCP listener logs the served connection" "sleep 0.3; grep -q '^served 127.0.0.1:' $T/tcplog"
# guest outbound probe against a local banner server on 127.0.0.1 is not possible (it targets 10.0.2.2),
# but a wrong/closed port must be reported as a banner error, never as banner=ok
check "guest outbound probe reports a banner error for a closed port" "timeout 30 python3 -B $T/out-offline.py 9 wcos-phase1-fw-tcp | grep -q 'tcp=banner=error:' && ! timeout 30 python3 -B $T/out-offline.py 9 x | grep -q 'banner=ok'"
pkill -f "tcplisten.py $T/tcpport" 2>/dev/null || true
# listener: answers on loopback and records the peer
(timeout 8 python3 -B "$T/listen.py" 18099 "$T/acc.txt" >/dev/null 2>&1 &) 
i=0; while [ $i -lt 20 ] && [ ! -e "$T/acc.txt.ready" ]; do sleep 0.2; i=$((i+1)); done
check "listener answers on loopback" "python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\",18099),5); assert s.recv(20).startswith(b\"wcos-phase1-fw\")'"
check "listener records the peer" "grep -q '^127.0.0.1:' $T/acc.txt"
pkill -f "listen.py 18099" 2>/dev/null || true
rm -rf "$T"

# ---- slirp host-side accepts vs banner hits (Dec 15): the verdict field is banner_hits, not "connected"
check "inbound verdict has no 'connected=' field any more" "! grep -q 'connected=' $HOST"
check "inbound PASS and FAIL verdicts report banner_hits and slirp_accepts" "grep -q 'inbound dropped PASS (\$IN_GUEST; host probes=\$NPROBE banner_hits=0 slirp_accepts=\$NSLIRP (expected, host-side))' $HOST && grep -q 'banner_hits=\$NHIT slirp_accepts=\$NSLIRP (expected, host-side))' $HOST"
check "banner_hits counts only the listener banner, slirp_accepts only SLIRP-ACCEPT lines" "grep -q 'NHIT=\$(grep -ac \"^CONNECTED banner=\" \"\$PROBES\")' $HOST && grep -q 'NSLIRP=\$(grep -ac \"^SLIRP-ACCEPT\" \"\$PROBES\")' $HOST"
check "verdict prefixes Testing matches on are unchanged" "grep -q 'verdict \"inbound dropped PASS' $HOST && grep -q 'verdict \"outbound ok PASS' $HOST && grep -q 'PHASE1-FIREWALL: summary' $HOST"
T2=$(mktemp -d)
python3 - $HOST "$T2" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
# the host-side inbound probe (the heredoc that writes to $PROBES)
m = re.search(r"python3 - \"\$HPORT\" >> \"\$PROBES\" 2>&1 <<'PY'\n(.*?)\nPY\n", s, re.S)
open(sys.argv[2] + "/probe.py", "w").write(m.group(1))
# the inbound verdict block
a = s.index("# ---- inbound"); b = s.index("# ---- outbound")
open(sys.argv[2] + "/inbound.sh", "w").write(s[a:b])
PY
cat > $T2/srv.py <<'PY'
import socket, sys, time
mode = sys.argv[1]
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(4)
open(sys.argv[2], "w").write(str(s.getsockname()[1]))
c, _ = s.accept()
if mode == "banner":
    c.sendall(b"wcos-phase1-fw-tcp\n"); time.sleep(1)
elif mode == "silent":
    time.sleep(5)
c.close()
PY
probe_with() { rm -f $T2/port; (timeout 10 python3 -B $T2/srv.py $1 $T2/port &) ; i=0; while [ $i -lt 25 ] && [ ! -s $T2/port ]; do sleep 0.2; i=$((i+1)); done; timeout 10 python3 -B $T2/probe.py "$(cat $T2/port)"; }
check "probe: a connect with no banner (silent peer) is SLIRP-ACCEPT, not CONNECTED" "[ \"\$(probe_with silent)\" = 'SLIRP-ACCEPT no-banner (timeout, host-side accept)' ]"
check "probe: a connect closed at once is SLIRP-ACCEPT" "[ \"\$(probe_with close)\" = 'SLIRP-ACCEPT no-banner (closed, host-side accept)' ]"
check "probe: a banner is CONNECTED banner= (a banner hit)" "probe_with banner | grep -q '^CONNECTED banner='"
# the inbound verdict block, run against stub inputs: PASS logic must be as before
inb() { # $1 guest verdict text, then the probe lines on stdin
  cat > $T2/probes; printf 'x PHASE1-FW-GUEST: %s\n' "$1" > $T2/clean
  bash -c 'fails=0; verdict() { echo "PHASE1-FIREWALL: $1"; }; CLEAN='$T2'/clean; PROBES='$T2'/probes; . '$T2'/inbound.sh; echo "fails=$fails"'
}
# shellcheck disable=SC2034  # referenced via eval inside check()
SL='SLIRP-ACCEPT no-banner (timeout, host-side accept)'
# shellcheck disable=SC2034  # referenced via eval inside check()
GP='inbound dropped PASS drop-counter 0->13 host-connections-accepted=0 loopback-listener=ok'
check "inbound PASS with 6 slirp accepts: banner_hits=0 slirp_accepts=6 (expected, host-side)" "printf '%s\n' \"\$SL\" \"\$SL\" \"\$SL\" \"\$SL\" \"\$SL\" \"\$SL\" | inb \"\$GP\" | grep -q '^PHASE1-FIREWALL: inbound dropped PASS (.*host probes=6 banner_hits=0 slirp_accepts=6 (expected, host-side))\$'"
check "inbound PASS prints fails=0" "printf '%s\n' \"\$SL\" | inb \"\$GP\" | grep -q '^fails=0\$'"
check "inbound FAIL on a banner hit (banner_hits=1), even if the guest says PASS" "printf '%s\n' \"CONNECTED banner=b'x'\" \"\$SL\" | inb \"\$GP\" | grep -q 'inbound dropped FAIL .*banner_hits=1 slirp_accepts=1'"
check "inbound FAIL when the guest does not say PASS (drop counter / loopback / accepts)" "printf '%s\n' \"\$SL\" | inb 'inbound dropped FAIL drop-counter 0->0' | grep -q '^PHASE1-FIREWALL: inbound dropped FAIL '"
check "inbound FAIL with no probes, or with the no-ready marker" "! printf '' | inb \"\$GP\" | grep -q '^PHASE1-FIREWALL: inbound dropped PASS' && ! printf '%s\n' no-ready-marker | inb \"\$GP\" | grep -q '^PHASE1-FIREWALL: inbound dropped PASS'"
rm -rf "$T2"

# missing image -> SKIP exit 77, no boot, independently of locally built images
T2=$(mktemp -d)
mkdir -p "$T2/security/firewall/tests"
cp "$HOST" "$T2/security/firewall/tests/boot-firewall-test.sh"
check "missing image gives SKIP exit 77" '
  rc=0
  out=$(bash "$T2/security/firewall/tests/boot-firewall-test.sh" 2>&1) || rc=$?
  [ "$rc" -eq 77 ] && [[ "$out" == *"PHASE1-FIREWALL: SKIP kernel/systemd-image/work/wcos-systemd.img missing"* ]]
'
rm -rf "$T2"
T2=""
echo "test_boot_firewall: $P passed, $F failed"
[ "$F" -eq 0 ]
