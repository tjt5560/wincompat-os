#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host tests for wcos-open: "Try anyway" and the notice after two crashes in 10 minutes.

A small script stands in for wcos-run, so no Windows app runs here. The last class uses the real wcos-run and helper
in --dry-run mode with Security's fake broker, to show that a blocked file stays blocked. It skips without dbus.
Run: python3 compat/launcher/tests/test_open.py     (last line "test_open: OK")
"""
import contextlib, hashlib, importlib.machinery, importlib.util, io, json, os, pathlib, re, shutil, signal, subprocess, sys
import tempfile, threading, time, unittest
from unittest import mock

LAUNCHER = pathlib.Path(__file__).resolve().parents[1]
ROOT = LAUNCHER.parents[1]
FAKE = ROOT / "security/scanner-proto/tests/fake_broker.py"
loader = importlib.machinery.SourceFileLoader("wcos_open", str(LAUNCHER / "wcos-open"))
sys.dont_write_bytecode = True
O = importlib.util.module_from_spec(importlib.util.spec_from_loader("wcos_open", loader))
loader.exec_module(O)

# The line Wine printed when DB Browser crashed in our own run (RUN_20261221-box-tcg-flac-x64-42of44), completed from Wine's source.
CRASH = "wine: Unhandled page fault on read access to 01E9FFF0 at address 771A9E19 (thread 0024), starting debugger..."


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-open-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.exe = self.tmp / "Shaky App.exe"
        self.exe.write_bytes(b"MZ shaky")
        self.entry = {"id": "shaky-1", "name": "Shaky", "exe": "Shaky App.exe", "status": "unstable", "label": "Unstable",
                      "sha256": hashlib.sha256(b"MZ shaky").hexdigest(), "summary": "It crashes.",
                      "alternative": {"id": "good-1", "name": "Good", "reason": "Same job."}}
        self.data([self.entry])
        self.now = 1000.0
        for p in (mock.patch.object(O, "WCOS_RUN", str(self.tmp / "run")), mock.patch.object(O, "DATA", str(self.tmp / "data.json")),
                  mock.patch.object(O, "HUNG", str(self.tmp / "hung.exe")),
                  mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(self.tmp / "state")}),
                  mock.patch.object(O.signal, "signal")):
            p.start()
            self.addCleanup(p.stop)
        self.runner("exit 0")

    def data(self, apps, fmt=1):
        (self.tmp / "data.json").write_text(json.dumps({"format": fmt, "apps": apps}))

    def runner(self, script):
        """Stand-in for wcos-run. It records how it was called."""
        (self.tmp / "run").write_text('#!/bin/sh\nfor a; do printf "[%%s]" "$a"; done >> "%s/calls"\necho >> "%s/calls"\n%s\n'
                                      % (self.tmp, self.tmp, script))
        (self.tmp / "run").chmod(0o755)

    def calls(self):
        f = self.tmp / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(O.start, "__defaults__", (lambda: self.now,)):
            self.rc = O.main([str(a) for a in args])
        events = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertLessEqual(len(events), 1)
        return events[0] if events else None

    def crash(self, code=5):
        self.runner("echo '%s' >&2; exit %d" % (CRASH, code))


class Asking(Case):
    def test_known_problem_asks_and_starts_nothing(self):
        e = self.cli("start", self.exe)
        self.assertEqual((e["event"], e["app"]), ("ask", self.entry))
        self.assertEqual(self.calls(), [])

    def test_try_anyway_goes_through_wcos_run(self):
        self.assertEqual(self.cli("start", "--anyway", self.exe, "a b", "--anyway")["event"], "ended")
        self.assertEqual(self.calls(), ["[--][%s][a b][--anyway]" % self.exe])

    def test_asks_once_until_the_status_changes(self):
        for answer in (("start", "--anyway"), ("later",)):
            shutil.rmtree(self.tmp / "state", ignore_errors=True)
            self.data([self.entry])
            self.cli(*answer, self.exe)
            self.assertEqual(self.cli("start", self.exe)["event"], "ended")
            self.data([dict(self.entry, status="not_working")])
            self.assertEqual(self.cli("start", self.exe)["event"], "ask")

    def test_not_now_starts_nothing(self):
        self.cli("later", self.exe)
        self.assertEqual(self.calls(), [])

    def test_mute_and_unmute(self):
        self.cli("mute", self.exe)
        self.assertEqual(self.cli("start", self.exe)["event"], "ended")
        self.cli("unmute", self.exe)
        self.assertEqual(self.cli("start", self.exe)["event"], "ask")

    def test_other_statuses_just_start(self):
        for status in ("works", "works_with_issues", "unknown"):
            self.data([dict(self.entry, status=status)])
            self.assertEqual(self.cli("start", self.exe)["event"], "ended", status)

    def test_only_the_exact_tested_file_gets_the_label(self):
        self.exe.write_bytes(b"MZ another version")
        self.assertEqual(self.cli("start", self.exe)["app"]["label"], "Not tested yet")

    def test_no_labels_from_a_missing_broken_or_newer_file(self):
        for write in (lambda: self.data([self.entry], fmt=2), lambda: (self.tmp / "data.json").write_text("{"),
                      lambda: (self.tmp / "data.json").unlink()):
            write()
            self.assertEqual(self.cli("start", self.exe)["app"]["status"], "unknown")


class Crashes(Case):
    def setUp(self):
        super().setUp()
        self.cli("later", self.exe)
        self.crash()

    def start(self, at):
        self.now = at
        return self.cli("start", self.exe)

    def test_notice_on_the_second_crash_only_once(self):
        first, second = self.start(1000), self.start(1600)
        self.assertEqual((first["crashed"], first["notice"]), (True, None))
        self.assertEqual(second["notice"], {"crashes": 2, "text": "Shaky stopped 2 times in the last few minutes."})
        self.assertEqual(second["app"]["alternative"]["name"], "Good")
        self.assertIsNone(self.start(1601)["notice"])
        self.data([dict(self.entry, status="works", alternative=None)])
        self.assertIsNotNone(self.start(1602)["notice"])

    def test_no_notice_after_more_than_ten_minutes(self):
        self.start(1000)
        self.assertIsNone(self.start(1601)["notice"])

    def test_clock_set_back(self):
        self.start(5000)
        self.assertIsNone(self.start(1000)["notice"])

    def test_muted_app_gives_no_notice(self):
        self.cli("mute", self.exe)
        self.start(1000)
        self.assertIsNone(self.start(1001)["notice"])

    def test_apps_are_counted_separately(self):
        self.start(1000)
        other = self.tmp / "other.exe"
        other.write_bytes(b"MZ")
        self.assertIsNone(self.cli("start", other)["notice"])
        self.assertIsNotNone(self.cli("start", other)["notice"])

    def test_what_counts_as_a_crash(self):
        for script, crashed in (("exit 0", False), ("exit 1", False), ("exit 5", False), ("exit 255", False), ("kill -SEGV $$", True),
                                ("exit 134", True), ("exit 143", False), ("exit 137", False), ("kill -TERM $$", False),
                                ("echo '%s' >&2; exit 0" % CRASH, False), ("printf '%s' >&2; exit 5" % CRASH, True),
                                ("echo 'x %s' >&2; exit 5" % CRASH, False)):
            self.runner(script)
            self.assertEqual(self.start(1000)["crashed"], crashed, script)

    def test_no_notice_while_another_copy_is_open(self):
        self.start(1000)
        self.runner('if [ ! -e "%s/first" ]; then touch "%s/first"; while [ ! -e "%s/go" ]; do sleep 0.05; done; exit 0; fi\n'
                    "echo '%s' >&2; exit 5" % (self.tmp, self.tmp, self.tmp, CRASH))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        code = ("import importlib.machinery as m, importlib.util as u\nl = m.SourceFileLoader('o', %r)\no = u.module_from_spec("
                "u.spec_from_loader('o', l)); l.exec_module(o)\no.WCOS_RUN, o.DATA = %r, %r\no.start(%r, [], False, lambda: 1002)"
                % (str(LAUNCHER / "wcos-open"), O.WCOS_RUN, O.DATA, str(self.exe)))
        other = subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, text=True)
        while not (self.tmp / "first").exists():
            self.assertIsNone(other.poll())
            time.sleep(0.02)
        self.assertIsNone(self.start(1001)["notice"])
        (self.tmp / "go").touch()
        self.assertEqual(json.loads(other.communicate(timeout=20)[0])["notice"]["crashes"], 2)

    def test_background_process_holding_the_pipe_does_not_hang(self):
        self.runner("sleep 30 & echo $! > '%s/pid'; echo '%s' >&2; exit 5" % (self.tmp, CRASH))
        t = time.monotonic()
        self.assertTrue(self.start(1000)["crashed"])
        self.assertLess(time.monotonic() - t, 10)
        os.kill(int((self.tmp / "pid").read_text()), 9)

    def test_state_is_private_and_holds_no_paths(self):
        self.start(1000)
        other = self.tmp / "secret-name.exe"
        other.write_bytes(b"MZ")
        self.cli("start", other)
        d = self.tmp / "state/wcos/apps"
        self.assertEqual((d.stat().st_mode & 0o777, (d / "state.json").stat().st_mode & 0o777), (0o700, 0o600))
        self.assertNotIn("secret-name", (d / "state.json").read_text() + " ".join(os.listdir(d)))

    def test_damaged_or_unusable_state_never_stops_an_app(self):
        f = self.tmp / "state/wcos/apps/state.json"
        for bad in ("{", "[]", '{"shaky-1": 3}', '{"shaky-1": {"crashes": 7, "asked": "unstable"}}'):
            f.write_text(bad)
            self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "ended", bad)
        shutil.rmtree(self.tmp / "state")
        (self.tmp / "state").write_text("a file, not a folder")
        self.assertEqual(self.cli("start", self.exe)["event"], "ended")


class Hangs(Case):
    """wcos-open runs as its own process here, and gets real signals."""
    def setUp(self):
        super().setUp()
        self.cli("later", self.exe)
        (self.tmp / "hung.exe").write_bytes(b"MZ")
        self.app("exec sleep 30")
        self.answer("echo 'wcos-hung: hung'")

    def app(self, script):
        self.app_script = script

    def answer(self, script):
        self.answer_script = script

    def begin(self, wait=15):
        self.runner('if [ "$2" = "%s/hung.exe" ]; then %s; exit; fi\ntouch "%s/up"\n%s'
                    % (self.tmp, self.answer_script, self.tmp, self.app_script))
        (self.tmp / "up").unlink(missing_ok=True)
        code = ("import importlib.machinery as m, importlib.util as u, sys\nl = m.SourceFileLoader('o', %r)\no = u.module_from_spec("
                "u.spec_from_loader('o', l)); l.exec_module(o)\no.WCOS_RUN, o.DATA, o.HUNG, o.HUNG_WAIT = %r, %r, %r, %r\n"
                "sys.exit(o.main(['start', %r]))" % (str(LAUNCHER / "wcos-open"), O.WCOS_RUN, O.DATA, O.HUNG, wait, str(self.exe)))
        p = subprocess.Popen([sys.executable, "-c", code], env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                             stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(), p.stdout.close()))
        end = time.monotonic() + 20
        while not (self.tmp / "up").exists():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)
        return p

    def finish(self, p):
        return json.loads(p.communicate(timeout=20)[0].splitlines()[-1])

    def end(self, **kw):
        p = self.begin(**kw)
        p.send_signal(signal.SIGUSR2)
        return self.finish(p)

    def test_two_stuck_apps_ended_by_the_user_give_the_notice(self):
        first, second = self.end(), self.end()
        self.assertEqual((first["code"], first["crashed"], first["ended_by_user"], first["hung"], first["notice"]),
                         (143, False, True, True, None))
        self.assertEqual(second["notice"]["crashes"], 2)
        self.assertIn("[--][%s/hung.exe][Shaky App.exe]" % self.tmp, self.calls())

    def test_a_hang_and_a_crash_add_up(self):
        self.end()
        self.crash()
        self.now = time.time()
        self.assertEqual(self.cli("start", self.exe)["notice"]["crashes"], 2)

    def test_ending_a_working_app_never_counts(self):
        self.answer("echo 'wcos-hung: responding'")
        for i in range(3):
            e = self.end()
            self.assertEqual((e["ended_by_user"], e["hung"], e["notice"]), (True, False, None))

    def test_no_clear_answer_never_counts_but_still_ends_the_app(self):
        for answer in ("echo 'wcos-hung: unknown'", "exit 0", "echo 'wcos-hung: hung'; exit 1", "echo 'x wcos-hung: hung'",
                       "echo 'wcos-run: blocked: a: scan failed' >&2; exit 126"):
            self.answer(answer)
            e = self.end()
            self.assertEqual((e["ended_by_user"], e["hung"], e["notice"]), (True, False, None), answer)
        self.answer("exec sleep 30")
        self.assertFalse(self.end(wait=0.5)["hung"])
        (self.tmp / "hung.exe").unlink()
        self.assertFalse(self.end()["hung"])

    def test_sign_out_never_counts(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            for i in range(2):
                p = self.begin()
                p.send_signal(sig)
                e = self.finish(p)
                self.assertEqual((e["ended_by_user"], e["hung"], e["notice"]), (False, False, None))

    def test_app_that_closes_by_itself_first_never_counts(self):
        self.app("sleep 1")
        self.answer("sleep 3; echo 'wcos-hung: hung'")
        for i in range(2):
            e = self.end()
            self.assertEqual((e["code"], e["ended_by_user"], e["hung"], e["notice"]), (0, False, False, None))

    def test_checking_leaves_the_app_running_and_the_last_check_decides(self):
        self.answer("if [ -e '%s/better' ]; then echo 'wcos-hung: responding'; else echo 'wcos-hung: hung'; fi" % self.tmp)
        p = self.begin()
        p.send_signal(signal.SIGUSR1)
        self.assertEqual(json.loads(p.stdout.readline()), {"event": "responding", "responding": False})
        self.assertIsNone(p.poll())
        (self.tmp / "better").touch()
        p.send_signal(signal.SIGUSR2)
        e = self.finish(p)
        self.assertEqual((e["ended_by_user"], e["hung"]), (True, False))


class Probe(unittest.TestCase):
    def test_builds_and_asks_wine(self):
        cc = "x86_64-w64-mingw32-gcc"
        if not shutil.which(cc):
            self.skipTest("mingw-w64 not installed")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["make", "-s", "-C", str(LAUNCHER / "hung"), "OUT=" + d], check=True)
            data = pathlib.Path(d, "wcos-hung.exe").read_bytes()
        self.assertEqual(data[:2], b"MZ")
        self.assertIn(b"IsHungAppWindow", data)
        self.assertNotIn(b"TerminateProcess", data)


class Blocked(Case):
    def test_blocked_file_gets_no_compatibility_prompt(self):
        self.runner("echo 'wcos-run: blocked: /x/a: b.exe: detected (Test)' >&2; exit 126")
        for i in range(4):
            e = self.cli("start", "--anyway", self.exe)
            self.assertEqual((e, self.rc), ({"event": "blocked", "file": "Shaky App.exe", "reason": "detected (Test)"}, 126))
        self.assertEqual(len(self.calls()), 4)

    def test_block_after_two_crashes_shows_no_notice(self):
        self.runner("echo '%s' >&2; echo 'wcos-run: blocked: a: scan failed' >&2; exit 126" % CRASH)
        for i in range(3):
            self.assertEqual(set(self.cli("start", "--anyway", self.exe)), {"event", "file", "reason"})
        self.runner("exit 0")
        self.assertIsNone(self.cli("start", "--anyway", self.exe)["notice"])

    def test_launcher_refusal_is_not_a_crash(self):
        for line, code in (("wcos-run-helper: firewall: no", 1), ("wcos-run-helper: not-mz: no", 2), ("sudo: a password is required", 1)):
            self.runner("echo '%s' >&2; exit %d" % (line, code))
            self.assertEqual(self.cli("start", "--anyway", self.exe), {"event": "not-started", "file": "Shaky App.exe", "code": code})

    def test_the_code_starts_only_wcos_run(self):
        src = (LAUNCHER / "wcos-open").read_text()
        self.assertEqual(re.findall(r"Popen\(\[(\w+)", src), ["WCOS_RUN", "WCOS_RUN"])
        self.assertEqual(len(re.findall(r"subprocess\.(?!Popen|PIPE|DEVNULL)|os\.(?:exec|spawn|posix_spawn|system|popen)", src)), 0)
        self.assertNotRegex(src, r"/wine|WINE\b|environ\[|get\(\"WCOS")

    def test_file_name_is_cleaned(self):
        odd = self.tmp / "a\u202egpj\n.exe"
        odd.write_bytes(b"MZ")
        self.runner("exit 126")
        self.assertEqual(self.cli("start", odd)["file"], "a gpj .exe")


class RealScan(Case):
    """Real wcos-run and helper (plan only, nothing is started) against Security's fake broker."""
    def test_malicious_file_stays_blocked_with_try_anyway(self):
        try:
            import dbus_next  # noqa: F401
        except ImportError:
            self.skipTest("dbus-next not installed")
        if not shutil.which("dbus-daemon"):
            self.skipTest("dbus-daemon not installed")
        self.tmp.chmod(0o700)
        self.exe.write_bytes(b"MZ" + bytes(126))
        self.exe.chmod(0o755)
        conf = self.tmp / "relaxed.toml"
        conf.write_text('run_as = "invoker"\nallow_world_writable_dirs = true\n')
        broker = subprocess.Popen([sys.executable, str(FAKE), "--spawn-bus", "--mode", "malicious", "--state", "ok", "--log",
                                   str(self.tmp / "log")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(lambda: (broker.terminate(), broker.wait(10), broker.stdin.close(), broker.stdout.close()))
        watchdog = threading.Timer(20, broker.kill)
        watchdog.start()
        self.addCleanup(watchdog.cancel)
        address = broker.stdout.readline().strip().split("=", 1)[1]
        self.assertEqual(broker.stdout.readline().strip(), "READY")
        self.runner('shift; exec "%s" "%s" --dry-run "$@"' % (sys.executable, LAUNCHER / "wcos-run"))
        env = {"WCOS_TEST_MODE": "1", "WCOS_RUN_CONFIG": str(conf), "WCOS_SECURITY_BUS_ADDRESS": address, "WCOS_SCAN_TEST_TIMEOUT": "5"}
        with mock.patch.dict(os.environ, env):
            for i in range(2):
                self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "blocked")
            self.assertEqual(self.rc, 126)
            broker.stdin.write("mode clean\n")
            broker.stdin.flush()
            broker.stdout.readline()
            self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "ended")    # so it was the scan that blocked it


if __name__ == "__main__":
    r = unittest.main(exit=False).result
    print("test_open: " + ("OK" if r.wasSuccessful() else "FAILED"))
    sys.exit(not r.wasSuccessful())
