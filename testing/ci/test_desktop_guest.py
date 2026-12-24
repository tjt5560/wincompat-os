# SPDX-License-Identifier: MPL-2.0
"""Unit tests for testing/smoke/desktop/guest_desktop.py. The probes run for real, but not across accounts."""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1] / "smoke/desktop"
sys.path.insert(0, str(HERE))
import guest_desktop as guest  # noqa: E402

CLEAN = {"dev_tty": "ENXIO", "type_dev_tty": "ENXIO", "type_tty1": "EACCES", "tty_nr": 0, "tty_fds": [], "uid": 1001,
         "cgroup": "0::/wcos.slice/app-probe-1.scope", "display": {}}
REFUSED = {"connect": "ok", "list": "EACCES", "add": "EACCES", "replace": "EACCES", "delete": "EACCES",
           "chmod": "EPERM"}


class Terminal(unittest.TestCase):
    def test_probe_sees_a_real_terminal(self):
        self.assertEqual(guest.judge_control(guest.on_scratch_terminal(), guest.typing_allowed()), [])

    def test_probe_without_a_terminal(self):
        code = ("import sys, json; sys.path.insert(0, sys.argv[1]); import guest_desktop as g; "
                "print(json.dumps(g.app_report()))")
        r = subprocess.run([sys.executable, "-B", "-c", code, str(HERE)], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, start_new_session=True, check=True)
        report = guest.json.loads(r.stdout)
        self.assertEqual((report["dev_tty"], report["tty_nr"], report["tty_fds"]), ("ENXIO", 0, []))
        self.assertTrue(guest.judge_control(report, True))       # the control would notice a probe that sees nothing

    def test_verdict(self):
        self.assertEqual(guest.judge_app(CLEAN, 1001), [])
        self.assertEqual(guest.judge_app(dict(CLEAN, display={"WAYLAND_DISPLAY": guest.SOCKET}), 1001), [])
        for change in ({"dev_tty": "ok"}, {"type_dev_tty": "ok"}, {"tty_nr": 1025}, {"tty_fds": [0]}, {"uid": 0},
                       {"type_tty1": "ok"}, {"type_tty1": "ENOENT"}, {"cgroup": "0::/user.slice"},
                       {"display": {"DISPLAY": ":0"}}, {"display": {"WAYLAND_DISPLAY": "wayland-0"}}):
            self.assertEqual(len(guest.judge_app(dict(CLEAN, **change), 1001)), 1, change)

    def test_typing_turned_off_in_the_kernel(self):
        r = dict(guest.on_scratch_terminal(), type_dev_tty="EIO")
        self.assertEqual(guest.judge_control(r, False), [])
        self.assertTrue(guest.judge_control(r, True))


class Folder(unittest.TestCase):
    def test_verdict(self):
        good = {"add": "ok", "delete": "ok"}
        self.assertEqual(guest.judge_folder(REFUSED, good), [])
        for what in REFUSED:
            self.assertEqual(len(guest.judge_folder(dict(REFUSED, **{what: "ECONNREFUSED"}), good)), 1, what)
        self.assertIn("control", guest.judge_folder(REFUSED, dict(good, add="EACCES"))[0])

    def test_attempts_really_happen(self):
        with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_UNIX) as s:
            s.bind(d + "/wayland-0")
            s.listen(1)
            self.assertEqual(guest.folder_control(d), {"add": "ok", "delete": "ok"})
            got = guest.folder_attempts(d, d + "/wayland-0")
            # The owner of the folder can do everything: "replace" moves the socket, so there is nothing left to delete.
            self.assertEqual(got, dict.fromkeys(got, "ok") | {"delete": "ENOENT"})
            self.assertTrue(guest.judge_folder(got, {"add": "ok", "delete": "ok"}))


class Desktop(unittest.TestCase):
    def test_x11_answers(self):
        for reply, want in ((b"\1", "accepted"), (b"\0", "refused"), (b"", "closed (b'')")):
            with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_UNIX) as s:
                s.bind(d + "/X0")
                s.listen(1)

                def serve():
                    c = s.accept()[0]
                    c.recv(64)
                    c.sendall(reply)
                    c.close()
                t = threading.Thread(target=serve)
                t.start()
                self.assertEqual(guest.x11(d + "/X0"), want)
                t.join()
        self.assertEqual(guest.x11("/nonexistent/X0"), "ENOENT")

    def test_family(self):
        procs = {1: (0, 0, []), 5: (1, 9, []), 6: (5, 9, []), 7: (6, 9, []), 8: (1, 9, [])}
        self.assertEqual(guest.family(procs, 5), {5, 6, 7})
        self.assertIn(os.getpid(), guest.processes())

    def test_every_check_has_a_function(self):
        for name in guest.CHECKS:
            self.assertTrue(callable(getattr(guest, "check_" + name.replace("-", "_"))), name)

    def test_go_arrives_over_a_terminal(self):
        master, slave = guest.pty.openpty()
        t = threading.Timer(0.5, os.write, (master, b"go\n"))
        t.start()
        self.assertTrue(guest.wait_for_go(os.ttyname(slave), 20))
        self.assertFalse(guest.wait_for_go(os.ttyname(slave), 0))
        os.close(master)
        os.close(slave)

    def test_shell_wrapper_parses(self):
        subprocess.run(["sh", "-n", str(HERE / "app-display-wrapper")], check=True)


if __name__ == "__main__":
    unittest.main()
