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
    b = body.index("# --- 4c.")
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



def appid_block():
    """The text of the broker-app-id check (section 4c) of the payload script."""
    with open(SCRIPT) as f:
        body = f.read()
    return body[body.index("# --- 4c."):body.index("# --- 5.")]


def real_scan_line(app_id, reason, pid, label, claimed="sec3"):
    """A SCAN journal line written by the broker's own _record_scan (so the check is tested against the real format)."""
    import contextlib
    import io
    import sys
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(HERE))
    import wcos_dbus as wd
    svc = wd.SecurityService(wd.Config())
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            svc._record_scan(app_id, reason, pid, 1001, {"app_id": claimed}, label, "clean")
    finally:
        svc.pool.shutdown()
    return err.getvalue().strip()


APPID_HARNESS = r"""
U=wcos-security-broker.service; P=0; F=0
say() { echo "WCOS-SEC: $*"; }
res() { if [ "$2" = PASS ]; then P=$((P+1)); else F=$((F+1)); fi; say "$1 $2 $3"; }
one() { tr '
' ' ' | sed 's/ *$//'; }
sleep() { :; }
timeout() { shift; "$@"; }
systemctl() { case "$*" in "show -p ProtectControlGroups --value"*) echo "$PCG" ;; *) echo "unexpected systemctl $*" >&2; return 9 ;; esac; }
bj() { cat "$T/journal"; }
scan() { echo "$OUTSIDE_OUT"; }
"""

CLEAN = "verdict=clean reason_code=clean defs_version=1 detections=0"


def run_appid_block(gate=True, pcg="yes", icg="/wcos.slice/app-sec3probe.scope", pid=4242,
                    inscope_scan=CLEAN, outside_scan=CLEAN, in_line=("sec3probe", "scope", 4242),
                    out_line=("unknown", "not_app_scope", 77), claimed="sec3", journal=None):
    with tempfile.TemporaryDirectory() as t:
        d = os.path.join(t, "d")
        os.mkdir(d)
        dbuspy = os.path.join(t, "wcos_dbus.py")
        with open(dbuspy, "w") as f:
            f.write("def lookup_app_id(pid):\n    pass\n" if gate else "def nothing():\n    pass\n")
        lines = []
        if in_line:
            lines.append(real_scan_line(in_line[0], in_line[1], in_line[2], d + "/appid-in.exe", claimed))
        if out_line:
            lines.append(real_scan_line(out_line[0], out_line[1], out_line[2], d + "/appid-out.exe", claimed))
        with open(os.path.join(t, "journal"), "w") as f:
            f.write("\n".join(lines if journal is None else journal) + "\n")
        os.mkdir(os.path.join(t, "bin"))
        stub = os.path.join(t, "bin", "systemd-run")      # dash cannot define a function with a '-' in its name
        with open(stub, "w") as f:
            f.write('#!/bin/sh\necho "$INSCOPE_OUT"\n')
        os.chmod(stub, 0o755)
        script = APPID_HARNESS + appid_block() + 'echo "COUNTS P=$P F=$F"\n'
        env = {"PATH": os.path.join(t, "bin") + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "T": t, "D": d, "DBUSPY": dbuspy, "PCG": pcg,
               "INSCOPE_OUT": "inscope pid=%d cgroup=%s %s" % (pid, icg, inscope_scan), "OUTSIDE_OUT": outside_scan}
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, timeout=60)
        return r.returncode, r.stdout, r.stderr


def result_line(out):
    return [l for l in out.splitlines() if l.startswith("WCOS-SEC: broker-app-id ")]


class AppIdCheck(unittest.TestCase):
    """The broker-app-id check (section 4c), run against stubs: no root, no systemd, no QEMU. The journal lines
    are produced by the broker's real _record_scan, so a change of the SCAN format breaks these tests."""

    def test_image_without_lookup_prints_not_run_and_counts_nothing(self):
        rc, out, err = run_appid_block(gate=False)
        self.assertEqual((rc, err), (0, ""), out)
        self.assertEqual(out.splitlines(),
                         ["WCOS-SEC: broker-app-id NOT-RUN (image broker has no app_id lookup, needs rebuild from 497fa01 or later)",
                          "COUNTS P=0 F=0"])
        for word in ("SKIP", "FAIL", "PASS"):
            self.assertNotIn(word, out)

    def test_pass_counts_one_with_the_agreed_prefix(self):
        rc, out, err = run_appid_block()
        self.assertEqual((rc, err), (0, ""), out)
        self.assertEqual(out.splitlines()[-1], "COUNTS P=1 F=0", out)
        (line,) = result_line(out)
        self.assertTrue(line.startswith("WCOS-SEC: broker-app-id PASS app_id=sec3probe unknown_ok=1 cgroup_readable=1 "), line)
        self.assertRegex(line, r" reason=scope outside_app_id=unknown outside_reason=not_app_scope peer_pid=4242 uid=1001 "
                               r"protect_cgroups=yes client_app_id_ignored=mismatch$")
        self.assertNotIn(" FAIL", out)
        # the evidence lines carry the broker's own journal format, the one Compat reuses
        self.assertIn("(4c) journal in-scope : wcos-broker: SCAN app_id=sec3probe reason=scope peer_pid=4242 ", out)

    def test_cgroup_unreadable_is_a_blocker_fail(self):
        rc, out, _ = run_appid_block(in_line=("unknown", "unreadable", 4242), out_line=("unknown", "unreadable", 77))
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1", out)
        (line,) = result_line(out)
        self.assertRegex(line, r"^WCOS-SEC: broker-app-id FAIL cgroup_readable=0 ")
        self.assertIn("BLOCKER-cgroup-unreadable(in=unreadable,out=unreadable)", line)

    def test_unreadable_only_for_the_in_scope_peer_is_still_a_blocker(self):
        _, out, _ = run_appid_block(in_line=("unknown", "unreadable", 4242))
        (line,) = result_line(out)
        self.assertIn("cgroup_readable=0", line)
        self.assertIn("BLOCKER-cgroup-unreadable", line)

    def test_in_scope_scan_labelled_unknown_fails(self):
        _, out, _ = run_appid_block(in_line=("unknown", "not_app_scope", 4242))
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        (line,) = result_line(out)
        self.assertIn("in-scope-app_id=unknown/reason=not_app_scope(want sec3probe/scope)", line)
        self.assertIn("cgroup_readable=1", line)

    def test_outside_scan_labelled_with_an_app_id_fails(self):
        _, out, _ = run_appid_block(out_line=("sec3probe", "scope", 77))
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertIn("outside-app_id=sec3probe/reason=scope(want unknown/not_app_scope)", result_line(out)[0])

    def test_scope_not_created_fails(self):
        _, out, _ = run_appid_block(icg="/system.slice/wcos-sec3.service")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertIn("scope-not-created(cgroup=/system.slice/wcos-sec3.service)", result_line(out)[0])

    def test_missing_journal_lines_fail(self):
        _, out, _ = run_appid_block(journal=[""])
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        line = result_line(out)[0]
        self.assertIn("no-in-scope-SCAN-line", line)
        self.assertIn("no-outside-SCAN-line", line)

    def test_peer_pid_mismatch_fails(self):
        _, out, _ = run_appid_block(in_line=("sec3probe", "scope", 9999))
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertIn("peer_pid=9999(want 4242)", result_line(out)[0])

    def test_client_claim_equal_to_derived_is_not_a_proof_and_fails(self):
        # if the client claim equals the derived id the check cannot show that the claim is ignored
        _, out, _ = run_appid_block(claimed="sec3probe")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertIn("client-app_id-not-ignored(in=same,out=mismatch)", result_line(out)[0])

    def test_scan_not_clean_and_unhardened_unit_fail(self):
        _, out, _ = run_appid_block(inscope_scan="ERROR org.wcos.Security1.EngineUnavailable []")
        self.assertIn("in-scope-scan-not-clean", result_line(out)[0])
        _, out, _ = run_appid_block(pcg="no")
        self.assertIn("protectcontrolgroups-not-set", result_line(out)[0])
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")

    def test_block_sits_after_restart_check_and_before_mask(self):
        with open(SCRIPT) as f:
            body = f.read()
        self.assertLess(body.index("# --- 4b."), body.index("# --- 4c."))
        self.assertLess(body.index("# --- 4c."), body.index("# --- 5. activation impossible"))
        blk = appid_block()
        for needle in ("--scope", "--slice=wcos.slice", "--unit=app-$TID", "--uid=wcos-app", "ProtectControlGroups",
                       "def lookup_app_id"):
            self.assertIn(needle, blk)
        # it must never touch the unit's hardening
        self.assertNotIn("systemctl set-property", blk)
        self.assertNotIn("edit", blk.replace("credit", ""))

    def test_gate_string_is_in_the_current_broker_and_not_in_the_old_one(self):
        with open(os.path.join(os.path.dirname(HERE), "wcos_dbus.py")) as f:
            self.assertIn("def lookup_app_id", f.read())
        r = subprocess.run(["git", "show", "497fa01^:security/scanner-proto/wcos_dbus.py"], capture_output=True, text=True,
                           cwd=os.path.dirname(HERE))
        if r.returncode != 0:
            self.skipTest("git history not available")
        self.assertNotIn("def lookup_app_id", r.stdout)

    def test_wrapper_scope_name_matches_the_launcher_charset(self):
        self.assertRegex("sec3probe", r"[a-z0-9][a-z0-9_-]{0,47}")


if __name__ == "__main__":
    unittest.main(verbosity=1)
