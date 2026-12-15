#!/usr/bin/env python3
"""Cheap offline check of the slot-3 guest payload (guest/sec3-units): files, modes, script syntax,
and no contiguous EICAR string (it must be assembled at boot). No QEMU, no root."""
import os
import re
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GUEST = os.path.join(os.path.dirname(HERE), "guest")
UNITS = os.path.join(GUEST, "sec3-units")
SCRIPT = os.path.join(UNITS, "usr", "local", "sbin", "wcos-sec3")
SERVICE = os.path.join(UNITS, "etc", "systemd", "system", "wcos-sec3.service")
# Built from pieces so this test file holds no raw EICAR string either.
EICAR = b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))


def restart_block():
    """The text of the broker-restart check (section 4b) of the payload script."""
    with open(SCRIPT) as f:
        body = f.read()
    a = body.index("# --- 4b.")
    b = body.index("# --- 5.")
    return body[a:b]


# A stub world for the block: systemctl/kill/date/sleep/scan are shell functions; state lives in files because
# the block calls them inside $(...). MODE selects the scenario.
HARNESS = r"""
U=wcos-security-broker.service; D=/nonexistent; P=0; F=0
say() { echo "WCOS-SEC: $*"; }
res() { if [ "$2" = PASS ]; then P=$((P+1)); else F=$((F+1)); fi; say "$1 $2 $3"; }
one() { tr '
' ' ' | sed 's/ *$//'; }
scan() { echo "$SCAN_OUT"; }
date() { n=$(cat $T/clock); echo $((n + STEP)) > $T/clock; echo $(( (n + STEP) * 1000000 )); }
sleep() { :; }
kill() { echo "$2" > $T/killed; echo 0 > $T/polls; }
systemctl() {
  case "$*" in
    "show -p RestartUSec --value"*) echo "$RSU" ;;
    "show -p NRestarts --value"*) echo 1 ;;
    "is-active"*) [ "$MODE" = down ] && echo inactive || echo active ;;
    "show -p MainPID --value"*)
      if [ ! -e $T/killed ]; then echo 1111; elif [ "$MODE" = never ]; then echo 0; elif [ "$MODE" = samepid ]; then echo 1111;
      else echo 2222; fi ;;
    "show -p ActiveState --value"*)
      if [ "$MODE" = never ]; then echo activating; else echo active; fi ;;
    *) echo "unexpected systemctl $*" >&2; return 9 ;;
  esac
}
"""


def run_restart_block(rsu="500ms", mode="ok", step=100, scan_out="verdict=clean reason_code=clean defs_version=1 detections=0"):
    with tempfile.TemporaryDirectory() as t:
        with open(os.path.join(t, "clock"), "w") as f:
            f.write("1000000")
        script = HARNESS + restart_block() + 'echo "COUNTS P=$P F=$F"\n'
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "T": t, "RSU": rsu, "MODE": mode,
               "STEP": str(step), "SCAN_OUT": scan_out}
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, timeout=30)
        return r.returncode, r.stdout, r.stderr


class RestartCheck(unittest.TestCase):
    """Both branches of the broker-restart check, run against stubs (no root, no systemd, no QEMU)."""

    def test_old_image_prints_not_run_and_counts_nothing(self):
        for rsu, shown in (("2s", "2s"), ("", "unknown"), ("100ms", "100ms")):
            rc, out, err = run_restart_block(rsu=rsu)
            self.assertEqual((rc, err), (0, ""), (rsu, out, err))
            self.assertEqual(out.splitlines(),
                             ["WCOS-SEC: broker-restart NOT-RUN (image unit RestartSec=%s, needs rebuild)" % shown,
                              "COUNTS P=0 F=0"], rsu)

    def test_not_run_label_cannot_trip_forbids(self):
        _, out, _ = run_restart_block(rsu="2s")
        for word in ("SKIP", "FAIL", "PASS"):
            self.assertNotIn(word, out)

    def test_new_image_pass_counts_one(self):
        rc, out, err = run_restart_block(step=100)
        self.assertEqual((rc, err), (0, ""), out)
        lines = out.splitlines()
        self.assertEqual(lines[-1], "COUNTS P=1 F=0")
        self.assertRegex(lines[0], r"^WCOS-SEC: broker-restart PASS restart_ms=\d+ limit_ms=2000 old_pid=1111 new_pid=2222 nrestarts=1 answer=clean$")
        ms = int(re.search(r"restart_ms=(\d+)", lines[0]).group(1))
        self.assertTrue(0 <= ms <= 2000, ms)
        self.assertEqual(len(lines), 2)

    def test_too_slow_fails(self):
        rc, out, _ = run_restart_block(step=2500)
        lines = out.splitlines()
        self.assertEqual(lines[-1], "COUNTS P=0 F=1")
        self.assertRegex(lines[0], r"^WCOS-SEC: broker-restart FAIL restart_ms=\d+ limit_ms=2000 reason=too-slow ")
        self.assertGreater(int(re.search(r"restart_ms=(\d+)", lines[0]).group(1)), 2000)

    def test_not_answering_fails(self):
        _, out, _ = run_restart_block(scan_out="ERROR org.wcos.Security1.EngineUnavailable []")
        lines = out.splitlines()
        self.assertEqual(lines[-1], "COUNTS P=0 F=1")
        self.assertRegex(lines[0], r"^WCOS-SEC: broker-restart FAIL restart_ms=\d+ limit_ms=2000 .*answer=ERROR ")

    def test_never_comes_back_or_same_pid_fails(self):
        for mode in ("never", "samepid"):
            _, out, _ = run_restart_block(mode=mode)
            lines = out.splitlines()
            self.assertEqual(lines[-1], "COUNTS P=0 F=1", mode)
            self.assertRegex(lines[0], r"^WCOS-SEC: broker-restart FAIL restart_ms=-1 limit_ms=2000 reason=not-active-with-new-pid ", mode)

    def test_broker_down_before_kill_fails_without_killing(self):
        _, out, _ = run_restart_block(mode="down")
        lines = out.splitlines()
        self.assertEqual(lines[-1], "COUNTS P=0 F=1")
        self.assertRegex(lines[0], r"^WCOS-SEC: broker-restart FAIL restart_ms=-1 limit_ms=2000 reason=broker-not-active-before-kill")

    def test_block_sits_between_reactivation_and_mask_and_kills_with_sigkill(self):
        with open(SCRIPT) as f:
            body = f.read()
        self.assertLess(body.index("res broker-reactivation PASS"), body.index("# --- 4b."))
        self.assertLess(body.index("# --- 4b."), body.index("# --- 5. activation impossible"))
        self.assertIn('kill -KILL "$opid"', restart_block())
        self.assertIn("RestartUSec", restart_block())


class GuestPayload(unittest.TestCase):
    def test_files_and_modes(self):
        self.assertTrue(os.path.isfile(SCRIPT), SCRIPT)
        self.assertTrue(os.path.isfile(SERVICE), SERVICE)
        self.assertEqual(stat.S_IMODE(os.stat(SCRIPT).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.stat(SERVICE).st_mode), 0o644)
        self.assertTrue(os.path.isfile(os.path.join(GUEST, "README.md")))

    def test_script_and_unit(self):
        with open(SCRIPT) as f:
            self.assertTrue(f.readline().startswith("#!/bin/sh"))
        self.assertEqual(subprocess.run(["sh", "-n", SCRIPT], capture_output=True).returncode, 0)
        with open(SERVICE) as f:
            unit = f.read()
        self.assertIn("Type=oneshot", unit)
        self.assertIn("ExecStart=/usr/local/sbin/wcos-sec3", unit)
        self.assertIn("Before=wcos-selftest.service", unit)

    def test_no_raw_eicar_and_built_from_pieces(self):
        found = []
        for root, _, files in os.walk(GUEST):
            for name in files:
                p = os.path.join(root, name)
                with open(p, "rb") as f:
                    if EICAR in f.read():
                        found.append(p)
        self.assertEqual(found, [])
        with open(SCRIPT, "rb") as f:
            body = f.read()
        self.assertIn(b"printf '%s%s%s'", body)          # assembled at runtime in the guest
        self.assertIn(b"> $D/eicar.com", body)


if __name__ == "__main__":
    unittest.main(verbosity=1)
