#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the broker-side app_id lookup (wcos_dbus.lookup_app_id and the Scan record).

The lookup tests use fake /proc trees in a temp dir. The Scan tests run the real broker on a private
dbus-daemon and skip cleanly without dbus-daemon or python3-dbus-next.
"""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import wcos_dbus as wd  # noqa: E402
import private_bus  # noqa: E402

GOOD = "7zip-exe-0123456789abcdef"


def stat_line(pid, starttime, comm="wcos-run (helper)"):
    fields = ["S"] + [str(i) for i in range(1, 19)] + [str(starttime)] + ["0", "0"]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


class FakeProc:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="wcos-fakeproc-")

    def add(self, pid, cgroup=None, starttime=1000, stat=True):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        if cgroup is not None:
            with open(os.path.join(d, "cgroup"), "wb") as f:
                f.write(cgroup if isinstance(cgroup, bytes) else cgroup.encode())
        if stat:
            with open(os.path.join(d, "stat"), "w") as f:
                f.write(stat_line(pid, starttime))

    def remove(self):
        shutil.rmtree(self.root, ignore_errors=True)


class LookupTests(unittest.TestCase):
    def setUp(self):
        self.fp = FakeProc()

    def tearDown(self):
        self.fp.remove()

    def look(self, pid):
        return wd.lookup_app_id(pid, self.fp.root)

    def test_valid_scope(self):
        self.fp.add(101, f"0::/wcos.slice/app-{GOOD}.scope\n")
        self.assertEqual(self.look(101), (GOOD, "scope"))
        self.fp.add(102, "0::/wcos.slice/app-a.scope\n")                 # shortest id
        self.assertEqual(self.look(102), ("a", "scope"))
        longest = "a" * 48
        self.fp.add(103, f"0::/wcos.slice/app-{longest}.scope\n")
        self.assertEqual(self.look(103), (longest, "scope"))
        self.fp.add(104, "0::/wcos.slice/app-app-___________________________-e0b7095903fc7d7d.scope\n")
        self.assertEqual(self.look(104)[0], "app-___________________________-e0b7095903fc7d7d")
        self.fp.add(105, f"11:memory:/x\n0::/wcos.slice/app-{GOOD}.scope\n")   # hybrid: v2 line used
        self.assertEqual(self.look(105), (GOOD, "scope"))
        self.fp.add(106, f"0::/wcos.slice/app-{GOOD}.scope")               # no trailing newline
        self.assertEqual(self.look(106), (GOOD, "scope"))

    def test_nested_path_rejected(self):
        for i, p in enumerate(["/wcos.slice/app-x.scope/child", "/wcos.slice/wcos.slice/app-x.scope",
                               "/user.slice/user-1000.slice/user@1000.service/wcos.slice/app-x.scope",
                               "/wcos.slice/app-x.scope/", "/wcos.slice/sub.slice/app-x.scope"]):
            self.fp.add(200 + i, f"0::{p}\n")
            self.assertEqual(self.look(200 + i), ("unknown", "not_app_scope"), p)

    def test_non_wcos_slice(self):
        for i, p in enumerate(["/system.slice/wcos-security-broker.service", "/", "/wcos.slice",
                               "/wcos.slice/wineserver-1000.scope", "/other.slice/app-x.scope",
                               "/wcos.slice/app-x.service", "/WCOS.slice/app-x.scope"]):
            self.fp.add(300 + i, f"0::{p}\n")
            self.assertEqual(self.look(300 + i), ("unknown", "not_app_scope"), p)

    def test_garbage(self):
        cases = [b"", b"garbage\n", b"0::\n", b"0:/wcos.slice/app-x.scope\n",
                 b"0::/wcos.slice/app-x.scope\n0::/wcos.slice/app-y.scope\n",       # two v2 lines
                 b"0::/wcos.slice/app-\xff.scope\n", b"\x00\x01\x02",
                 b"0:: /wcos.slice/app-x.scope\n", b"0::/wcos.slice/app-x.scope \n",
                 b" 0::/wcos.slice/app-x.scope\n", b"a" * 70000]
        for i, c in enumerate(cases):
            self.fp.add(400 + i, c)
            self.assertEqual(self.look(400 + i)[0], "unknown", c[:40])
        self.fp.add(450, None)                                               # cgroup file missing
        self.assertEqual(self.look(450), ("unknown", "unreadable"))
        os.makedirs(os.path.join(self.fp.root, "451", "cgroup"))              # cgroup is a directory
        self.assertEqual(self.look(451)[0], "unknown")

    def test_missing_pid(self):
        self.assertEqual(self.look(999), ("unknown", "pid_gone"))
        for bad in (None, 0, -1, True, "101", 1.0, 2**31, 2**40):
            self.assertEqual(self.look(bad), ("unknown", "no_pid"), repr(bad))
        self.assertEqual(wd.lookup_app_id(101, os.path.join(self.fp.root, "does-not-exist")),
                         ("unknown", "pid_gone"))

    def test_hostile_id_charset(self):
        bad = ["../etc", "..", ".", "A-Upper", "x/y", "x y", "x;y", "-lead", "_lead", "a" * 49,
               "x%2f", "x\n", "caf\u00e9", "x.scope", "x$y", ""]
        for i, ident in enumerate(bad):
            self.fp.add(500 + i, f"0::/wcos.slice/app-{ident}.scope\n")
            self.assertEqual(self.look(500 + i)[0], "unknown", repr(ident))
        # newline inside the id cannot smuggle a second line either
        self.fp.add(560, "0::/wcos.slice/app-x\n0::/wcos.slice/app-y.scope\n")
        self.assertEqual(self.look(560)[0], "unknown")

    def test_pid_reuse_detected(self):
        self.fp.add(601, f"0::/wcos.slice/app-{GOOD}.scope\n", starttime=1000)
        real = wd._read
        calls = {"stat": 0}

        def changing(path, limit):
            data = real(path, limit)
            if path.endswith("/stat"):
                calls["stat"] += 1
                if calls["stat"] == 2:            # pid reused between the two start-time reads
                    return stat_line(601, 2000).encode()
            return data

        with mock.patch.object(wd, "_read", side_effect=changing):
            self.assertEqual(self.look(601), ("unknown", "pid_reused"))
        self.assertEqual(calls["stat"], 2)
        self.assertEqual(self.look(601), (GOOD, "scope"))           # stable start time: accepted

        # the process exits during the read: stat readable before, gone after
        calls["stat"] = 0

        def vanishing(path, limit):
            if path.endswith("/stat"):
                calls["stat"] += 1
                if calls["stat"] == 2:
                    return None
            return real(path, limit)

        with mock.patch.object(wd, "_read", side_effect=vanishing):
            self.assertEqual(self.look(601), ("unknown", "pid_reused"))

    def test_never_raises(self):
        with mock.patch.object(wd, "_read", side_effect=RuntimeError("boom")):
            self.fp.add(701, f"0::/wcos.slice/app-{GOOD}.scope\n")
            self.assertEqual(self.look(701), ("unknown", "error"))

    def test_real_proc_is_readable(self):
        app, reason = wd.lookup_app_id(os.getpid())
        self.assertIn(reason, ("scope", "not_app_scope"))
        self.assertEqual(app, "unknown")          # the test runner is not in an app scope


DBUS_OK, DBUS_WHY = private_bus.available()


@unittest.skipUnless(DBUS_OK, DBUS_WHY)
class ScanRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import dbus_helpers as dh
        cls.dh = dh
        cls.bus = private_bus.PrivateBus()
        cls.bus.start()

    @classmethod
    def tearDownClass(cls):
        cls.bus.stop()

    def setUp(self):
        self.fp = FakeProc()
        self.tmp = tempfile.mkdtemp(prefix="wcos-appid-")
        self.clean = os.path.join(self.tmp, "clean.txt")
        with open(self.clean, "w") as f:
            f.write("clean text\n")
        self.lt = self.dh.LoopThread()
        self.svc = wd.SecurityService(wd.Config())
        self.lt.run(self.svc.start(address=self.bus.address))
        self.svc.proc_root = self.fp.root
        self.client = self.dh.Client(self.bus.address)

    def tearDown(self):
        self.client.close()
        try:
            self.lt.run(self.svc.stop())
        finally:
            self.lt.close()
        self.fp.remove()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, ctx):
        fd = os.open(self.clean, os.O_RDONLY)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                rep = self.client.scan(fd, ctx)
        finally:
            os.close(fd)
        return rep, err.getvalue()

    def me(self, cgroup):
        self.fp.add(os.getpid(), cgroup)

    def test_derived_from_peer_pid_and_client_app_id_ignored(self):
        self.me(f"0::/wcos.slice/app-{GOOD}.scope\n")
        rep, log = self.scan({"app_id": "trusted-app-ffffffffffffffff", "exe_path": self.clean,
                              "purpose": "wine-preexec"})
        v = self.dh.verdict(rep)
        self.assertEqual(v["verdict"], "clean")
        self.assertNotIn("app_id", v)                              # reply shape unchanged
        rec = self.svc.last_scan
        self.assertEqual(rec["app_id"], GOOD)
        self.assertEqual(rec["peer_pid"], os.getpid())
        self.assertEqual(rec["client_app_id"], "trusted-app-ffffffffffffffff")
        self.assertIn(f"SCAN app_id={GOOD} reason=scope peer_pid={os.getpid()} ", log)
        self.assertIn("client_app_id=trusted-app-ffffffffffffffff client_app_id_ignored=mismatch", log)

    def test_child_exec_scan_without_client_app_id(self):
        self.me("0::/wcos.slice/app-notepad-exe-0336912da7cc037c.scope\n")
        rep, log = self.scan({"exe_path": self.clean, "purpose": "wine-preexec"})
        self.assertEqual(self.dh.verdict(rep)["verdict"], "clean")
        self.assertEqual(self.svc.last_scan["app_id"], "notepad-exe-0336912da7cc037c")
        self.assertNotIn("client_app_id", self.svc.last_scan)
        self.assertNotIn("client_app_id", log)

    def test_matching_client_app_id_is_still_only_a_label(self):
        self.me(f"0::/wcos.slice/app-{GOOD}.scope\n")
        rep, log = self.scan({"app_id": GOOD})
        self.assertEqual(self.dh.verdict(rep)["verdict"], "clean")
        self.assertIn("client_app_id_ignored=same", log)

    def test_caller_outside_app_scope_is_unknown(self):
        self.me("0::/user.slice/user-1000.slice/session-2.scope\n")
        rep, log = self.scan({"app_id": GOOD})
        self.assertEqual(self.dh.verdict(rep)["verdict"], "clean")
        self.assertEqual(self.svc.last_scan["app_id"], "unknown")
        self.assertIn("client_app_id_ignored=mismatch", log)

    def test_lookup_failure_never_blocks_or_allows(self):
        # no /proc entry for the caller at all, and the lookup raising: verdict still computed normally
        rep, log = self.scan({"app_id": GOOD})
        self.assertEqual(self.dh.verdict(rep)["verdict"], "clean")
        self.assertEqual(self.svc.last_scan["app_id"], "unknown")
        self.assertEqual(self.svc.last_scan["app_id_reason"], "pid_gone")
        with mock.patch.object(wd, "lookup_app_id", side_effect=RuntimeError("boom")):
            rep, log = self.scan({})
        self.assertEqual(self.dh.verdict(rep)["verdict"], "clean")
        self.assertEqual((self.svc.last_scan["app_id"], self.svc.last_scan["app_id_reason"]), ("unknown", "error"))
        # a malicious file stays malicious when the lookup fails
        eicar = os.path.join(self.tmp, "eicar.com")
        with open(eicar, "wb") as f:
            f.write(b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*")))
        fd = os.open(eicar, os.O_RDONLY)
        try:
            with mock.patch.object(wd, "lookup_app_id", side_effect=RuntimeError("boom")), \
                    contextlib.redirect_stderr(io.StringIO()):
                rep = self.client.scan(fd, {"app_id": GOOD})
        finally:
            os.close(fd)
        self.assertEqual(self.dh.verdict(rep)["verdict"], "malicious")
        self.assertEqual(self.svc.last_scan["app_id"], "unknown")

    def test_failed_scan_is_recorded_too(self):
        self.me(f"0::/wcos.slice/app-{GOOD}.scope\n")
        fd = os.open(self.tmp, os.O_RDONLY)            # a directory: BadFd
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rep = self.client.scan(fd, {})
        finally:
            os.close(fd)
        self.assertEqual(rep.message_type.name, "ERROR")
        self.assertEqual(self.svc.last_scan["app_id"], GOOD)
        self.assertEqual(self.svc.last_scan["outcome"], "error:BadFd")

    def test_hostile_client_app_id_cannot_forge_log_lines(self):
        self.me("0::/\n")
        rep, log = self.scan({"app_id": "x\nSCAN app_id=admin forged\x1b[31m"})
        self.assertEqual(self.dh.verdict(rep)["verdict"], "clean")
        lines = [l for l in log.splitlines() if "SCAN app_id=" in l]
        self.assertEqual(len(lines), 1, log)
        self.assertNotIn("forged\n", log)


if __name__ == "__main__":
    unittest.main(verbosity=1)

