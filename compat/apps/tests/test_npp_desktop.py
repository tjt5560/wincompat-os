#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for compat/apps/desktop/. No guest is booted and no Windows app runs. The connection reader works on real
sockets, and the window list on a real headless labwc when it is installed."""
import contextlib
import glob
import io
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/apps/desktop"))
import guest_npp as guest  # noqa: E402
import npp_desktop_test as host  # noqa: E402

NPP = {"pid": 9, "name": "notepad++.exe", "uid": 1001, "cgroup": "0::/wcos.slice/app-notepad-1a.scope", "npp": True,
       "wayland": True, "x11": False, "display": {"WAYLAND_DISPLAY": guest.SOCKET},
       "peers": ["socket", guest.SOCKET + ".new"]}
OTHER = dict(NPP, pid=8, name="explorer.exe", npp=False)


def every(procs):
    return (guest.judge_account(procs, 1001) + guest.judge_environment(procs) + guest.judge_wayland(procs)
            + guest.judge_no_x11(procs))


class Guest(unittest.TestCase):
    def test_good(self):
        self.assertEqual(every([NPP, OTHER]), [])
        self.assertEqual(every([NPP, dict(OTHER, x11=True)]), [])       # reported in the detail, not a failure

    def test_each_problem_is_found(self):
        own = ["/run/user/1002/wayland-0"]
        for change in ({"uid": 1002}, {"cgroup": "0::/user.slice"}, {"cgroup": NPP["cgroup"] + "/x"}, {"wayland": False},
                       {"x11": True}, {"display": {}}, {"display": {"WAYLAND_DISPLAY": "wayland-0"}}, {"peers": []},
                       {"display": dict(NPP["display"], DISPLAY=":0")}, {"peers": NPP["peers"] + own},
                       {"peers": NPP["peers"] + ["@/tmp/.X11-unix/X0"]}, {"peers": NPP["peers"] + ["/tmp/.X11-unix/X0"]},
                       {"peers": NPP["peers"] + ["tcp:127.0.0.1:6000"]}):
            self.assertEqual(len(every([dict(NPP, **change), OTHER])), 1, change)

    def test_other_processes_count_too(self):
        for change in ({"display": {"DISPLAY": ":0"}}, {"peers": ["@/tmp/.X11-unix/X0"]},
                       {"peers": ["/run/user/1002/wayland-0"]}):
            self.assertEqual(len(every([NPP, dict(OTHER, **change)])), 1, change)

    def test_no_notepad_never_passes(self):
        for judge in (lambda p: guest.judge_account(p, 1001), guest.judge_environment, guest.judge_wayland,
                      guest.judge_no_x11):
            self.assertTrue(judge([]))
            self.assertTrue(judge([OTHER]))

    def test_window_and_text(self):
        good = ("WINTEXT found=1\r\nWINTEXT title=Z:\\opt\\wcos-npp\\npp-hello.txt - Notepad++\r\n"
                "WINTEXT class=Notepad++\r\n"
                "WINTEXT scintilla=Hello from Notepad++ on the WCOS desktop.\\nSecond line.\\n\r\n")
        self.assertEqual(guest.judge_window(good, 0) + guest.judge_text(good), [])
        self.assertTrue(guest.judge_window(good, 1))
        self.assertTrue(guest.judge_window(good.replace("npp-hello", "new 1"), 0))
        self.assertTrue(guest.judge_window(good.replace("class=Notepad++", "class=#32770"), 0))
        self.assertTrue(guest.judge_text(good.replace("Second", "Third")))
        self.assertTrue(guest.judge_window("", 0) and guest.judge_text(""))

    def test_desktop_windows_and_close(self):
        win = {"title": "Z:\\npp-hello.txt - Notepad++", "app_id": "notepad++.exe"}
        self.assertEqual(guest.judge_compositor([win, {"title": "Other", "app_id": ""}]), [])
        self.assertTrue(guest.judge_compositor([]) and guest.judge_compositor([win, win]))
        self.assertEqual(guest.judge_gone([OTHER], []), [])
        self.assertTrue(guest.judge_gone([NPP], []) and guest.judge_gone([], [win]))

    def test_peers_of_another_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = tmp + "/wayland-0"
            abstract = "\0wcos-npp-test-%d" % os.getpid()
            servers = [socket.socket(socket.AF_UNIX), socket.socket(socket.AF_UNIX), socket.socket()]
            servers[0].bind(path + ".new")
            servers[1].bind(abstract)
            servers[2].bind(("127.0.0.1", 0))
            for s in servers:
                self.addCleanup(s.close)
                s.listen()
            os.rename(path + ".new", path)
            port = servers[2].getsockname()[1]
            code = ("import socket, sys\na = socket.socket(socket.AF_UNIX); a.connect(sys.argv[1])\n"
                    "b = socket.socket(socket.AF_UNIX); b.connect('\\0' + sys.argv[2])\n"
                    "c = socket.create_connection(('127.0.0.1', int(sys.argv[3])))\nd = socket.socket()\n"
                    "print('up', flush=True); sys.stdin.read()")
            p = subprocess.Popen([sys.executable, "-c", code, path, abstract[1:], str(port)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE)
            try:
                p.stdout.readline()
                seen = guest.look(p.pid)
            finally:
                p.communicate()
        # A renamed socket still reports the name it was bound to, which is why RESTRICTED has both.
        self.assertEqual(seen["peers"], sorted([path + ".new", "@" + abstract[1:], f"tcp:127.0.0.1:{port}"]))
        self.assertFalse(seen["npp"] or seen["wayland"] or seen["x11"])

    def test_notepad_is_recognised_by_its_process_name(self):
        for argv0, want in (("Z:\\opt\\notepad++.exe", True), ("/opt/x/notepad++.exe", True), ("/usr/bin/wine", False)):
            p = subprocess.Popen([argv0, "30"], executable="/usr/bin/sleep")
            try:
                self.assertEqual(guest.look(p.pid)["npp"], want, argv0)
            finally:
                p.kill()
                p.wait()

    @unittest.skipUnless(shutil.which("labwc"), "labwc is not installed")
    def test_window_list_from_labwc(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, XDG_RUNTIME_DIR=tmp, HOME=tmp, WLR_BACKENDS="headless", WLR_LIBINPUT_NO_DEVICES="1",
                       WLR_RENDERER="pixman")
            for k in ("WAYLAND_DISPLAY", "DISPLAY"):
                env.pop(k, None)
            procs = [subprocess.Popen(["labwc", "-C", tmp], env=env, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)]
            try:
                self.until(lambda: glob.glob(tmp + "/wayland-?"))
                self.assertEqual(guest.desktop_windows(tmp), [])
                env["WAYLAND_DISPLAY"] = os.path.basename(glob.glob(tmp + "/wayland-?")[0])
                placeholder = ROOT / "kernel/systemd-image/desktop/wcos-shell-placeholder"
                procs.append(subprocess.Popen([sys.executable, placeholder], env=env, stdout=subprocess.DEVNULL))
                self.until(lambda: len(guest.desktop_windows(tmp)) == 1)
                self.assertTrue(guest.judge_compositor(guest.desktop_windows(tmp)))
            finally:
                for p in reversed(procs):
                    p.terminate()
                    p.wait(10)

    def until(self, ready):
        end = time.monotonic() + 20
        while not ready():
            self.assertLess(time.monotonic(), end, "timed out")
            time.sleep(0.1)


def picture(paint=lambda x, y: None, w=80, h=60):
    rgb = b"".join(bytes(paint(x, y) or (10, 20, 30)) for y in range(h) for x in range(w))
    return b"P6\n%d %d\n255\n" % (w, h) + rgb


def window(x, y):
    return (x * 3, y * 4, 200) if 20 <= x < 60 and 10 <= y < 50 else None


class Host(unittest.TestCase):
    LOG = "".join(f"NPP-GUEST: CHECK {n} PASS - as expected\r\n" for n in guest.CHECKS) + "WCOS-SYSTEMD-OK\r\n"

    def test_log(self):
        self.assertEqual(host.judge_log(self.LOG), [])
        self.assertEqual(len(host.judge_log("")), len(guest.CHECKS) + 1)
        for name in guest.CHECKS:
            line = f"NPP-GUEST: CHECK {name} PASS"
            self.assertEqual(len(host.judge_log(self.LOG.replace(line, line[:-4] + "FAIL"))), 1)
            self.assertEqual(len(host.judge_log(self.LOG.replace(line, "x"))), 1)
        self.assertTrue(host.judge_log(self.LOG + "NPP-GUEST: CHECK window PASS - again\n"))
        self.assertTrue(host.judge_log(self.LOG + "NPP-GUEST: CHECK new PASS - x\n"))
        self.assertTrue(host.judge_log(self.LOG.replace("SYSTEMD-OK", "SYSTEMD-FAIL")))

    def test_pictures(self):
        empty, shown = picture(), picture(window)
        self.assertEqual(host.judge_pictures(empty, shown), [])
        self.assertTrue(host.judge_pictures(empty, empty))
        blank_window = picture(lambda x, y: window(x, y) and (255, 255, 255))
        only_a_pointer = picture(lambda x, y: (x, y, 9) if x < 8 and y < 8 else None)
        self.assertTrue(host.judge_pictures(empty, blank_window))
        self.assertTrue(host.judge_pictures(empty, only_a_pointer))
        self.assertTrue(host.judge_pictures(empty, picture(window, w=81)))
        self.assertTrue(host.judge_pictures(None, shown) and host.judge_pictures(empty, None))
        self.assertTrue(host.judge_pictures(empty, shown[:-1]))

    def test_no_image_is_a_skip(self):
        env = os.environ.pop("WCOS_DESKTOP_IMAGE", None)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(host.main([]), 77)
                self.assertEqual(host.main(["--image", "/nonexistent"]), 1)
        finally:
            if env is not None:
                os.environ["WCOS_DESKTOP_IMAGE"] = env

    def test_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            (tmp / "app/plugins").mkdir(parents=True)
            (tmp / "app/notepad++.exe").write_bytes(b"MZ")
            (tmp / "app/plugins/a.dll").write_bytes(b"MZ")
            (tmp / "wcos-wintext.exe").write_bytes(b"MZ")
            host.payload(tmp / "p", tmp / "app", tmp / "wcos-wintext.exe")
            files = sorted(str(p.relative_to(tmp / "p")) for p in (tmp / "p").rglob("*") if p.is_file())
            self.assertEqual(files, ["etc/systemd/system/wcos-npp-check.service", "opt/wcos-npp/expected.json",
                                     "opt/wcos-npp/npp-hello.txt", "opt/wcos-npp/wcos-wintext.exe",
                                     "opt/wcos/appdirs/notepadpp-x64/notepad++.exe",
                                     "opt/wcos/appdirs/notepadpp-x64/plugins/a.dll", "usr/local/sbin/wcos-npp"])
            self.assertTrue(os.access(tmp / "p/usr/local/sbin/wcos-npp", os.X_OK))


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    if result.wasSuccessful():
        print("test_npp_desktop: OK")
    sys.exit(not result.wasSuccessful())
