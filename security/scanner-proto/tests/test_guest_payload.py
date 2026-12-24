#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Cheap offline check of the slot-3 guest payload (guest/sec3-units): files, modes, script syntax,
and no contiguous EICAR string (it must be assembled at boot). No QEMU, no root."""
import os
import re
import stat
import subprocess
import sys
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


# A stub world for the broker-restart block. systemctl, kill and sleep are shell functions; date and python3 are stub
# scripts in a temp bin dir (the block starts the poller as a background python3 and times it with date); the clock
# lives in a file shared by both. MODE selects the scenario.
def script_helpers():
    """The shared helper lines (ERRP, fld) exactly as the payload defines them."""
    with open(SCRIPT) as f:
        body = f.read()
    keep = [l for l in body.splitlines() if l.startswith("ERRP=") or l.startswith("fld() {")]
    assert len(keep) == 2, keep
    return "\n".join(keep) + "\n"


HARNESS = r"""
U=wcos-security-broker.service; P=0; F=0; APP=
say() { echo "WCOS-SEC: $*"; }
res() { if [ "$2" = PASS ]; then P=$((P+1)); else F=$((F+1)); fi; say "$1 $2 $3"; }
one() { tr '
' ' ' | sed 's/ *$//'; }
sleep() { command sleep 0.01; }
kill() { echo "$2" > $T/killed; }
systemctl() {
  case "$*" in
    "show -p RestartUSec --value"*) echo "$RSU" ;;
    "show -p NRestarts --value"*) echo 1 ;;
    "is-active"*) [ "$MODE" = down ] && echo inactive || echo active ;;
    "show -p MainPID --value"*)
      if [ ! -e $T/killed ]; then echo 1111; elif [ "$MODE" = samepid ]; then echo 1111; else echo 2222; fi ;;
    *) echo "unexpected systemctl $*" >&2; return 9 ;;
  esac
}
"""
HARNESS += script_helpers()

STUB_DATE = """#!/bin/sh
n=$(cat "$T/clock"); n=$((n + STEP)); echo $n > "$T/clock"; echo $((n * 1000000))
"""
STUB_DETECT_VIRT = """#!/bin/sh
# stands in for: systemd-detect-virt --vm   (kvm = QEMU with KVM, qemu = QEMU TCG)
[ "$1" = --vm ] || { echo "unexpected systemd-detect-virt $*"; exit 9; }
[ "$DV" = missing ] && exit 127
echo "$DV"
[ "$DV" = none ] && exit 1
exit 0
"""


STUB_POLLER = """#!/bin/sh
# stands in for: python3 -B poll.py <exe> <armed> <go>
: > "$4"
while [ ! -e "$5" ]; do /bin/sleep 0.005; done
if [ "$MODE" = never ]; then echo "RESULT timeout not_ready=0 other_errors=3 last=NoReply"; exit 1; fi
n=$(cat "$T/clock"); n=$((n + STEP)); echo $n > "$T/clock"
v=clean; [ "$MODE" = notclean ] && v=malicious
echo "RESULT t_ms=$n not_ready=$NR other_errors=0 last=- verdict=$v reason_code=-"
"""


def make_bin(t, detect_virt=True):
    os.mkdir(os.path.join(t, "bin"))
    stubs = [("date", STUB_DATE), ("python3", STUB_POLLER)]
    if detect_virt:
        stubs.append(("systemd-detect-virt", STUB_DETECT_VIRT))
    for name, text in stubs:
        p = os.path.join(t, "bin", name)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, 0o755)


def run_restart_block(rsu="500ms", mode="ok", step=100, new_broker=True, nr=2, dv="kvm", detect_virt=True):
    with tempfile.TemporaryDirectory() as t:
        make_bin(t, detect_virt)
        d = os.path.join(t, "d")
        os.mkdir(d)
        with open(os.path.join(t, "clock"), "w") as f:
            f.write("1000000")
        dbuspy = os.path.join(t, "wcos_dbus.py")
        with open(dbuspy, "w") as f:
            f.write("X = 'WCOS_BROKER_TEST_ENGINE_DELAY_MS'\n" if new_broker else "def old():\n    pass\n")
        script = HARNESS + restart_block() + 'echo "COUNTS P=$P F=$F"\n'
        env = {"PATH": os.path.join(t, "bin") + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "T": t, "D": d,
               "DBUSPY": dbuspy, "RSU": rsu, "MODE": mode, "STEP": str(step), "NR": str(nr), "DV": dv}
        if not detect_virt:
            # no systemd-detect-virt anywhere on PATH: a bin dir holding only the other tools the block needs
            import shutil
            bare = os.path.join(t, "bare")
            os.mkdir(bare)
            for tool in ("sh", "grep", "sed", "tr", "cat", "mkdir", "rm", "chmod", "sleep", "tail"):
                src = shutil.which(tool)
                if src:
                    os.symlink(src, os.path.join(bare, tool))
            env["PATH"] = os.path.join(t, "bin") + ":" + bare
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, timeout=60)
        return r.returncode, r.stdout, r.stderr


def restart_line(out):
    return [l for l in out.splitlines() if l.startswith("WCOS-SEC: broker-restart ")]


class RestartCheck(unittest.TestCase):
    """The broker-restart check (time until the first REAL verdict), run against stubs: no root, no systemd, no QEMU."""

    def test_old_unit_prints_not_run_and_counts_nothing(self):
        for rsu, shown in (("2s", "2s"), ("", "unknown"), ("100ms", "100ms")):
            rc, out, err = run_restart_block(rsu=rsu)
            self.assertEqual((rc, err), (0, ""), (rsu, out, err))
            self.assertEqual(out.splitlines(),
                             ["WCOS-SEC: broker-restart NOT-RUN (image unit RestartSec=%s, needs rebuild)" % shown,
                              "COUNTS P=0 F=0"], rsu)

    def test_old_broker_loading_the_engine_first_prints_not_run_and_counts_nothing(self):
        rc, out, err = run_restart_block(new_broker=False)
        self.assertEqual((rc, err), (0, ""), out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 2, out)
        self.assertRegex(lines[0], r"^WCOS-SEC: broker-restart NOT-RUN \(image broker loads the engine before it claims its bus name, needs rebuild")
        self.assertEqual(lines[1], "COUNTS P=0 F=0")

    def test_not_run_labels_cannot_trip_forbids(self):
        for kw in ({"rsu": "2s"}, {"new_broker": False}):
            _, out, _ = run_restart_block(**kw)
            for word in ("SKIP", "FAIL", "PASS"):
                self.assertNotIn(word, out)

    def test_new_image_pass_counts_one_and_reports_not_ready_seen(self):
        rc, out, err = run_restart_block(step=100, nr=2)
        self.assertEqual((rc, err), (0, ""), out)
        self.assertEqual(out.splitlines()[-1], "COUNTS P=1 F=0", out)
        (line,) = restart_line(out)
        self.assertRegex(line, r"^WCOS-SEC: broker-restart PASS restart_ms=100 limit_ms=2000 old_pid=1111 new_pid=2222 "
                               r"nrestarts=1 not_ready_seen=2 answer=clean virt=kvm$")
        self.assertNotIn(" FAIL", out)

    def test_too_slow_fails(self):
        _, out, _ = run_restart_block(step=2500)
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        (line,) = restart_line(out)
        self.assertRegex(line, r"^WCOS-SEC: broker-restart FAIL restart_ms=2500 limit_ms=2000 reason=too-slow ")
        self.assertIn("not_ready_seen=2", line)

    def test_no_verdict_before_the_poller_gives_up_fails(self):
        _, out, _ = run_restart_block(mode="never")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        (line,) = restart_line(out)
        self.assertRegex(line, r"^WCOS-SEC: broker-restart FAIL restart_ms=-1 limit_ms=2000 reason=no-verdict-before-timeout ")

    def test_same_pid_fails(self):
        _, out, _ = run_restart_block(mode="samepid")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertIn("reason=not-active-with-new-pid", restart_line(out)[0])

    def test_answer_that_is_not_clean_fails(self):
        _, out, _ = run_restart_block(mode="notclean")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertRegex(restart_line(out)[0], r"reason=answer-not-clean .*answer=malicious virt=kvm$")

    def test_broker_down_before_kill_fails_without_killing(self):
        _, out, _ = run_restart_block(mode="down")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertRegex(restart_line(out)[0], r"^WCOS-SEC: broker-restart FAIL restart_ms=-1 limit_ms=2000 reason=broker-not-active-before-kill")

    def test_block_sits_between_reactivation_and_app_id_and_kills_with_sigkill(self):
        with open(SCRIPT) as f:
            body = f.read()
        self.assertLess(body.index("res broker-reactivation PASS"), body.index("# --- 4b."))
        self.assertLess(body.index("# --- 4b."), body.index("# --- 4c."))
        blk = restart_block()
        self.assertIn('kill -KILL "$opid"', blk)
        self.assertIn("RestartUSec", blk)
        self.assertIn("GetNameOwner", blk)               # waits for a NEW owner: a Scan alone would bus-activate the unit
        self.assertIn('if [ "$DV" = kvm ]; then LIM=2000; VIRT=kvm; else LIM=8000; VIRT=tcg; fi', blk)
        self.assertIn("systemd-detect-virt --vm", blk)   # 2000 ms only when KVM is positively detected


    # Limit by virtualization (coordinator-approved fallback, 2026-12-15): 2000 ms under KVM, 8000 ms under software
    # emulation (QEMU TCG) and whenever KVM is not positively detected. virt= is appended after the existing fields.
    def test_kvm_keeps_the_2000_ms_limit(self):
        _, out, _ = run_restart_block(step=2500, dv="kvm")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1", out)
        (line,) = restart_line(out)
        self.assertRegex(line, r"^WCOS-SEC: broker-restart FAIL restart_ms=2500 limit_ms=2000 reason=too-slow .* virt=kvm$")

    def test_tcg_uses_the_8000_ms_limit_and_passes_the_measured_guest_times(self):
        # 4014 ms (10:43, image 574684c1) and 4320 ms (10:20, image edd10da9) were measured under TCG
        for step in (4014, 4320):
            _, out, _ = run_restart_block(step=step, dv="qemu")
            self.assertEqual(out.splitlines()[-1], "COUNTS P=1 F=0", out)
            (line,) = restart_line(out)
            self.assertRegex(line, r"^WCOS-SEC: broker-restart PASS restart_ms=%d limit_ms=8000 old_pid=1111 new_pid=2222 "
                                   r"nrestarts=1 not_ready_seen=2 answer=clean virt=tcg$" % step)

    def test_tcg_still_fails_above_8000_ms(self):
        _, out, _ = run_restart_block(step=8500, dv="qemu")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1", out)
        (line,) = restart_line(out)
        self.assertRegex(line, r"^WCOS-SEC: broker-restart FAIL restart_ms=8500 limit_ms=8000 reason=too-slow "
                               r"old_pid=1111 new_pid=2222 nrestarts=1 not_ready_seen=2 answer=clean virt=tcg$")

    def test_kvm_fails_above_2000_ms_even_when_tcg_would_pass(self):
        _, out, _ = run_restart_block(step=4014, dv="kvm")
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1", out)
        self.assertRegex(restart_line(out)[0], r"FAIL restart_ms=4014 limit_ms=2000 reason=too-slow .* virt=kvm$")

    def test_without_positive_kvm_detection_the_tcg_limit_applies(self):
        for kw in ({"dv": "none"}, {"dv": "microsoft"}, {"dv": "missing"}, {"detect_virt": False}):
            _, out, err = run_restart_block(step=100, **kw)
            self.assertEqual(out.splitlines()[-1], "COUNTS P=1 F=0", (kw, out, err))
            (line,) = restart_line(out)
            self.assertRegex(line, r"PASS restart_ms=100 limit_ms=8000 .* answer=clean virt=tcg$", (kw, line))

    def test_other_failure_lines_keep_their_fields_and_end_with_virt(self):
        for mode, dv, tail in (("never", "qemu", r"reason=no-verdict-before-timeout old_pid=1111 new_pid=2222 nrestarts=1 "
                                                r"not_ready_seen=0 other_errors=3 virt=tcg$"),
                               ("samepid", "qemu", r"reason=not-active-with-new-pid .* virt=tcg$"),
                               ("down", "qemu", r"reason=broker-not-active-before-kill old_pid=1111 virt=tcg$"),
                               ("notclean", "kvm", r"reason=answer-not-clean .* answer=malicious virt=kvm$")):
            _, out, _ = run_restart_block(mode=mode, dv=dv)
            self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1", (mode, out))
            self.assertRegex(restart_line(out)[0], tail, mode)


def poller_source():
    """The text of poll.py, the persistent client of the restart check, cut out of the payload script."""
    blk = restart_block()
    a = blk.index("<<'PY'\n") + len("<<'PY'\n")
    return blk[a:blk.index("\nPY\n", a) + 1]


class PollerAgainstARealBroker(unittest.TestCase):
    """poll.py itself, against the real SecurityService on a private bus (no QEMU): waits for a NEW owner of the
    name, then Scans until the first verdict. NotReady errors on the way are counted, never taken for a verdict."""

    def test_poller_counts_not_ready_then_reports_the_first_clean_verdict(self):
        try:
            import private_bus
        except ImportError:
            self.skipTest("private bus helpers missing")
        ok, why = private_bus.available()
        if not ok:
            self.skipTest(why)
        import threading
        import time
        sys.dont_write_bytecode = True
        sys.path.insert(0, os.path.dirname(HERE))
        import dbus_helpers as dh
        import wcos_dbus as wd

        class Eng:
            status = {"engines": ["stub"]}

            def __init__(self):
                self.gate = threading.Event()

            def start(self):
                self.gate.wait(20)

            def close(self):
                pass

            def scan_fd(self, fd, label):
                return {"path": label, "verdict": "clean", "detections": [], "sha256": None}

        with private_bus.PrivateBus() as bus, tempfile.TemporaryDirectory() as t:
            exe = os.path.join(t, "clean.exe")
            with open(exe, "w") as f:
                f.write("MZ harmless\n")
            armed, go = os.path.join(t, "armed"), os.path.join(t, "go")
            lt1, lt2 = dh.LoopThread(), dh.LoopThread()
            try:
                first = wd.SecurityService(wd.Config(), Eng())
                first.engine.gate.set()
                lt1.run(first.start(address=bus.address))
                env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=bus.address, PYTHONDONTWRITEBYTECODE="1")
                pf = os.path.join(t, "poll.py")
                with open(pf, "w") as f:
                    f.write(poller_source())
                p = subprocess.Popen([sys.executable, "-B", pf, exe, armed, go], stdout=subprocess.PIPE, text=True, env=env)
                end = time.monotonic() + 20
                while not os.path.exists(armed) and time.monotonic() < end:
                    time.sleep(0.02)
                self.assertTrue(os.path.exists(armed))
                t0 = int(time.time() * 1000)
                lt1.run(first.stop())                    # the "kill": the name goes away
                with open(go, "w"):
                    pass
                time.sleep(0.5)                          # the poller must NOT scan the dead name or the old owner
                eng2 = Eng()
                second = wd.SecurityService(wd.Config(ready_wait=0.2), eng2)
                lt2.run(second.start(address=bus.address, background_engine=True))   # name first, engine still loading
                time.sleep(1.0)                          # a few NotReady rounds
                eng2.gate.set()
                out, _ = p.communicate(timeout=30)
                lt2.run(second.stop())
            finally:
                lt1.close()
                lt2.close()
        line = [l for l in out.splitlines() if l.startswith("RESULT")][-1]
        self.assertRegex(line, r"^RESULT t_ms=\d+ not_ready=\d+ other_errors=\d+ last=\S+ verdict=clean ")
        self.assertGreaterEqual(int(re.search(r"not_ready=(\d+)", line).group(1)), 1, line)
        self.assertGreaterEqual(int(re.search(r"t_ms=(\d+)", line).group(1)), t0 + 1000, line)


NR_HARNESS = r"""
U=wcos-security-broker.service; D=/nonexistent; P=0; F=0
say() { echo "WCOS-SEC: $*"; }
res() { if [ "$2" = PASS ]; then P=$((P+1)); else F=$((F+1)); fi; say "$1 $2 $3"; }
one() { tr '
' ' ' | sed 's/ *$//'; }
now_ms() { n=$(cat $T/clock); n=$((n + STEP)); echo $n > $T/clock; echo $n; }
ind() { sed 's/^/WCOS-SEC: | /'; }
bj() { cat $T/journal; }
systemctl() {
  case "$1" in
    daemon-reload|stop) return 0 ;;
    start) cp "$SYSD_RUN/$U.d/wcos-sec3-test.conf" $T/dropin.seen 2>/dev/null; echo "$START_OUT"; return ${START_RC:-0} ;;
    *) echo "unexpected systemctl $*" >&2; return 9 ;;
  esac
}
scan() { n=$(cat $T/n); echo $((n + 1)) > $T/n; sed -n "${n}p" $T/seq; }
"""
NR_HARNESS += script_helpers()

NOTREADY = "ERROR org.wcos.Security1.Error.NotReady ['the scan engine is still loading; retry shortly']"
CLEAN_V = "verdict=clean reason_code= defs_version=local-x detections=[]"
EICAR_V = "verdict=malicious reason_code= defs_version=local-x detections=['sha256:EICAR-Test-File (sha256)']"


def not_ready_block():
    """The text of the broker-not-ready check (section 4d) of the payload script."""
    with open(SCRIPT) as f:
        body = f.read()
    return body[body.index("# --- 4d."):body.index("# --- 5.")]


def broker_lines(verdict_before_ready=False, hook=True, not_ready_line=True, ready=True):
    import contextlib
    import io
    import sys as _sys
    _sys.dont_write_bytecode = True
    _sys.path.insert(0, os.path.dirname(HERE))
    import wcos_dbus as wd
    svc = wd.SecurityService(wd.Config())
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            svc._record_scan("unknown", "not_app_scope", 77, 1001, {"app_id": "sec3"}, "/run/wcos-sec3/clean.exe", "not_ready")
            svc._record_scan("unknown", "not_app_scope", 78, 1001, {"app_id": "sec3"}, "/run/wcos-sec3/clean.exe", "clean")
            svc._record_scan("unknown", "not_app_scope", 79, 1001, {"app_id": "sec3"}, "/run/wcos-sec3/eicar.com", "malicious")
    finally:
        svc.pool.shutdown()
    nr, ok1, ok2 = err.getvalue().strip().splitlines()
    lines = []
    if hook:
        lines.append("wcos-broker: TEST-HOOK engine_delay_ms=15000 ready_wait_ms=1500")
    lines.append("wcos-broker: BUS-NAME owned ms=420 engine=loading")
    if verdict_before_ready:
        lines.append(ok1)
    if not_ready_line:
        lines.append(nr)
    if ready:
        lines.append("wcos-broker: ENGINE ready ms=17800")
    if not verdict_before_ready:
        lines += [ok1, ok2]
    return "\n".join(lines) + "\n"


def run_not_ready_block(gate=True, seq=(NOTREADY, NOTREADY, CLEAN_V, EICAR_V), step=1600, start_rc=0, **jkw):
    with tempfile.TemporaryDirectory() as t:
        sysd = os.path.join(t, "sysd")
        os.mkdir(sysd)
        for name, text in (("clock", "1000000"), ("n", "1"), ("seq", "\n".join(seq) + "\n"), ("journal", broker_lines(**jkw))):
            with open(os.path.join(t, name), "w") as f:
                f.write(text)
        dbuspy = os.path.join(t, "wcos_dbus.py")
        with open(dbuspy, "w") as f:
            f.write("X = 'WCOS_BROKER_TEST_ENGINE_DELAY_MS'\n" if gate else "def old():\n    pass\n")
        script = NR_HARNESS + not_ready_block() + 'echo "COUNTS P=$P F=$F"\n'
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "T": t, "DBUSPY": dbuspy, "SYSD_RUN": sysd, "STEP": str(step),
               "START_RC": str(start_rc), "START_OUT": ""}
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, timeout=60)
        seen = None
        if os.path.exists(os.path.join(t, "dropin.seen")):
            with open(os.path.join(t, "dropin.seen")) as f:
                seen = f.read()
        return r.returncode, r.stdout, r.stderr, seen, os.listdir(sysd)


def nr_line(out):
    return [l for l in out.splitlines() if l.startswith("WCOS-SEC: broker-not-ready ")]


class NotReadyCheck(unittest.TestCase):
    """The broker-not-ready check (section 4d), run against stubs. The SCAN journal lines come from the broker's real
    _record_scan, so a change of that format breaks these tests."""

    def test_old_image_prints_not_run_and_counts_nothing(self):
        rc, out, err, seen, left = run_not_ready_block(gate=False)
        self.assertEqual((rc, err), (0, ""), out)
        self.assertEqual(out.splitlines(),
                         ["WCOS-SEC: broker-not-ready NOT-RUN (image broker has no background engine load or NotReady, needs rebuild)",
                          "COUNTS P=0 F=0"])
        self.assertIsNone(seen)                       # it did not even write the drop-in
        for word in ("SKIP", "FAIL", "PASS"):
            self.assertNotIn(word, out)

    def test_pass_counts_one_and_removes_the_drop_in(self):
        rc, out, err, seen, left = run_not_ready_block()
        self.assertEqual((rc, err), (0, ""), out)
        self.assertEqual(out.splitlines()[-1], "COUNTS P=1 F=0", out)
        (line,) = nr_line(out)
        self.assertTrue(line.startswith("WCOS-SEC: broker-not-ready PASS first_scan=NotReady waited_ms=1600 not_ready_seen=2 "
                                        "first_verdict=clean "), line)
        self.assertRegex(line, r" eicar=malicious engine_delay_ms=15000 ready_wait_ms=1500 journal_not_ready=1 verdict_after_ready=1 "
                               r"bus_name_ms=420 engine_ready_ms=17800 engine_ready_minus_delay_ms=2800$")
        self.assertNotIn(" FAIL", out)
        # the drop-in existed while the broker was started, with exactly the two test-only variables, and is gone
        self.assertEqual(seen, "[Service]\nEnvironment=WCOS_BROKER_TEST_ENGINE_DELAY_MS=15000\n"
                               "Environment=WCOS_BROKER_TEST_READY_WAIT_MS=1500\n")
        self.assertEqual(left, [])

    def test_verdict_during_the_load_is_a_fail_and_the_drop_in_is_still_removed(self):
        rc, out, _, _, left = run_not_ready_block(seq=(CLEAN_V, EICAR_V))
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1", out)
        self.assertIn("VERDICT-DURING-LOAD", nr_line(out)[0])
        self.assertEqual(left, [])

    def test_first_scan_that_did_not_wait_fails(self):
        _, out, _, _, _ = run_not_ready_block(step=10)
        self.assertIn("first-scan-did-not-wait(client_ms=10)", nr_line(out)[0])
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")

    def test_journal_order_is_checked(self):
        _, out, _, _, _ = run_not_ready_block(verdict_before_ready=True)
        self.assertEqual(out.splitlines()[-1], "COUNTS P=0 F=1")
        self.assertIn("verdict-logged-before-ENGINE-ready", nr_line(out)[0])
        _, out, _, _, _ = run_not_ready_block(ready=False)
        self.assertIn("no-ENGINE-ready-line", nr_line(out)[0])

    def test_missing_hook_line_missing_not_ready_record_and_bad_answers_fail(self):
        _, out, _, _, _ = run_not_ready_block(hook=False)
        self.assertIn("no-TEST-HOOK-line", nr_line(out)[0])
        _, out, _, _, _ = run_not_ready_block(not_ready_line=False)
        self.assertIn("no-outcome=not_ready-SCAN-line", nr_line(out)[0])
        _, out, _, _, _ = run_not_ready_block(seq=(NOTREADY, CLEAN_V, CLEAN_V))
        self.assertIn("eicar-not-malicious", nr_line(out)[0])
        _, out, _, _, _ = run_not_ready_block(seq=(NOTREADY, CLEAN_V, EICAR_V), start_rc=1)
        self.assertIn("start-failed(rc=1)", nr_line(out)[0])

    def test_block_sits_after_app_id_and_before_mask(self):
        with open(SCRIPT) as f:
            body = f.read()
        self.assertLess(body.index("# --- 4c."), body.index("# --- 4d."))
        self.assertLess(body.index("# --- 4d."), body.index("# --- 5. activation impossible"))
        blk = not_ready_block()
        self.assertIn("rm -rf $DROP", blk)
        for needle in ("WCOS_BROKER_TEST_ENGINE_DELAY_MS", "WCOS_BROKER_TEST_READY_WAIT_MS", "daemon-reload"):
            self.assertIn(needle, blk)
        self.assertNotIn("set-property", blk)


def appid_block():
    """The text of the broker-app-id check (section 4c) of the payload script."""
    with open(SCRIPT) as f:
        body = f.read()
    return body[body.index("# --- 4c."):body.index("# --- 4d.")]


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
                         ["WCOS-SEC: broker-app-id NOT-RUN (image broker has no app_id lookup, needs rebuild with the broker-side app_id lookup)",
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
        # Find the lookup commit by its subject, not its hash, so this works on any replay of the history.
        c = subprocess.run(["git", "log", "-1", "--format=%H", "--fixed-strings",
                            "--grep=security/scanner-proto: broker-side app_id lookup for Scan"],
                           capture_output=True, text=True, cwd=os.path.dirname(HERE))
        sha = c.stdout.strip() if c.returncode == 0 else ""
        if not sha:
            self.skipTest("git history not available")
        r = subprocess.run(["git", "show", sha + "^:security/scanner-proto/wcos_dbus.py"], capture_output=True, text=True,
                           cwd=os.path.dirname(HERE))
        if r.returncode != 0:
            self.skipTest("git history not available")
        self.assertNotIn("def lookup_app_id", r.stdout)

    def test_wrapper_scope_name_matches_the_launcher_charset(self):
        self.assertRegex("sec3probe", r"[a-z0-9][a-z0-9_-]{0,47}")


class SelfCheckTiming(unittest.TestCase):
    """guest/selfcheck-units: runs here with the real engine and small counts. The times on this box aren't judged."""
    TOP = os.path.join(GUEST, "selfcheck-units")
    PROG = os.path.join(TOP, "usr", "local", "sbin", "wcos-selfcheck-time")

    def run_it(self, lib):
        proto = os.path.dirname(HERE)
        return subprocess.run([sys.executable, "-B", self.PROG, "--lib", lib, "--config",
                               os.path.join(proto, "dbus", "broker.guest.json"), "--starts", "2", "--warm", "2"],
                              capture_output=True, text=True, timeout=120)

    def test_measures_idle_and_busy(self):
        r = self.run_it(os.path.dirname(HERE))
        for load in ("idle", "busy"):
            for kind, n in (("start", 2), ("first", 2), ("warm", 4)):
                self.assertRegex(r.stdout, r"WCOS-SELFCHECK: load=%s %s n=%d min_ms=[\d.]+ median_ms=[\d.]+ max_ms=[\d.]+\n" % (load, kind, n), r.stderr)
        self.assertRegex(r.stdout, r"WCOS-SELFCHECK: (PASS|FAIL) idle_max_ms=[\d.]+ busy_max_ms=[\d.]+ limit_ms=2000 virt=\w")

    def test_slow_or_dead_engine_is_a_fail(self):
        for body, want in (("import time; r = {'verdict': 'clean'}; time.sleep(0.03)", "FAIL idle_max_ms="),
                           ("r = {'verdict': 'error', 'reason_code': 'engine_crash'}", "FAIL error=RuntimeError: answer error/engine_crash")):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "wcos_broker.py"), "w") as f:
                    f.write("class Engine:\n    def __init__(self, **k): pass\n    def start(self): pass\n    def close(self): pass\n"
                            "    def scan_fd(self, fd, name):\n        %s\n        return r\n" % body)
                with open(os.path.join(d, "wcos_dbus.py"), "w") as f:
                    f.write("SELF_CHECK_TIMEOUT = 0.02\nclass Config:\n    rules = hashes = None\n    engine_timeout = 20.0\n    max_file_size = 1\n"
                            "    @classmethod\n    def parse(cls, raw): return cls()\n")
                r = self.run_it(d)
                self.assertIn(want, r.stdout, r.stderr)
                self.assertEqual(r.returncode, 1)

    def test_files(self):
        self.assertTrue(os.stat(self.PROG).st_mode & stat.S_IXUSR)
        with open(os.path.join(self.TOP, "etc", "systemd", "system", "wcos-selfcheck-time.service")) as f:
            self.assertIn("ExecStart=/usr/bin/python3 -B /usr/local/sbin/wcos-selfcheck-time\n", f.read())


if __name__ == "__main__":
    unittest.main(verbosity=1)
