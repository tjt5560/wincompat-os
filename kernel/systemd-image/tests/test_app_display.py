#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-app-display: the restricted socket is published only when it is really restricted (DN-0003).

Most tests use a small stand-in compositor. One uses the real labwc, headless, and is skipped without it.
No root, no image, no QEMU."""
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
PROG = pathlib.Path(__file__).resolve().parents[1] / "desktop/wcos-app-display"
_l = importlib.machinery.SourceFileLoader("app_display", str(PROG))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("app_display", _l))
_l.exec_module(m)

HIDDEN = """ext_foreign_toplevel_list_v1 ext_idle_notifier_v1 ext_session_lock_manager_v1 ext_workspace_manager_v1
wp_security_context_manager_v1 zcosmic_workspace_manager_v1 zwlr_data_control_manager_v1
zwlr_export_dmabuf_manager_v1 zwlr_foreign_toplevel_manager_v1 zwlr_gamma_control_manager_v1 zwlr_layer_shell_v1
zwlr_output_manager_v1 zwlr_output_power_manager_v1 zwlr_screencopy_manager_v1 zwlr_virtual_pointer_manager_v1
zwp_input_method_manager_v2 zwp_virtual_keyboard_manager_v1""".split()


class Compositor:
    """Stand-in: answers registry and sync, and takes over the restricted listener after commit."""

    def __init__(self, path, full, restricted, error=False, silent=False):
        self.full, self.restricted, self.error, self.silent = full, restricted, error, silent
        self.names, self.fds, self.committed, self.conns = [], [], False, []
        self.main = socket.socket(socket.AF_UNIX)
        self.main.bind(path)
        self.main.listen()
        self.spawn(self.accept, self.main, full)

    def spawn(self, f, *a):
        threading.Thread(target=f, args=a, daemon=True).start()

    def accept(self, listener, names):
        while True:
            try:
                c = listener.accept()[0]
            except OSError:
                return
            self.conns.append(c)
            self.spawn(self.client, c, names)

    def client(self, c, names):
        buf, registry, context = b"", None, None
        while True:
            try:
                data, fds, _, _ = socket.recv_fds(c, 65536, 4)
            except OSError:
                return
            if not data:
                return
            if self.silent:
                continue
            self.fds += fds
            buf += data
            while len(buf) >= 8 and len(buf) >= struct.unpack_from("=I", buf, 4)[0] >> 16:
                obj, word = struct.unpack_from("=II", buf)
                body, buf = buf[8:word >> 16], buf[word >> 16:]
                op = word & 0xffff
                if (obj, op) == (1, 1):
                    registry = struct.unpack("=I", body)[0]
                    for i, n in enumerate(names):
                        self.event(c, registry, 0, struct.pack("=I", i + 1) + m.text(n) + struct.pack("=I", 1))
                elif (obj, op) == (1, 0):
                    self.event(c, struct.unpack("=I", body)[0], 0, struct.pack("=I", 0))
                elif obj == registry:
                    manager = struct.unpack("=I", body[-4:])[0]
                elif obj == context and op in (1, 2, 3):
                    self.names.append(body[4:].rstrip(b"\0").decode())
                elif obj == context and op == 4:
                    if self.error:
                        self.event(c, 1, 0, struct.pack("=II", context, 1) + m.text("not today"))
                        continue
                    self.committed = True
                    with socket.socket(fileno=os.dup(self.fds[0])) as l:
                        self.draft_mode = stat.S_IMODE(os.lstat(l.getsockname()).st_mode)
                    self.spawn(self.accept, socket.socket(fileno=self.fds[0]), self.restricted)
                elif context is None and obj == manager and op == 1:
                    context = struct.unpack("=I", body)[0]

    @staticmethod
    def event(c, obj, op, body):
        c.sendall(struct.pack("=II", obj, (len(body) + 8) << 16 | op) + body)

    def stop(self):
        self.main.close()
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class AppDisplay(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = pathlib.Path(t.name)
        self.folder = self.d / "apps"
        self.folder.mkdir()
        self.folder.chmod(0o710)
        self.path = self.folder / "wayland-0"

    def compositor(self, full=None, restricted=None, **k):
        full = sorted(m.ALLOWED) + HIDDEN if full is None else full
        c = Compositor(str(self.d / "desktop"), full, sorted(m.ALLOWED) if restricted is None else restricted, **k)
        self.addCleanup(c.stop)
        return c

    def start(self, display="desktop"):
        env = {"PATH": os.environ["PATH"], "XDG_RUNTIME_DIR": str(self.d), "WAYLAND_DISPLAY": display}
        p = subprocess.Popen([sys.executable, str(PROG), "--path", str(self.path), "--timeout", "2"], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.communicate()))
        return p

    def connect(self, path, timeout):
        w = m.Wayland(path, timeout)
        self.addCleanup(w.sock.close)
        return w

    def ready(self, **k):
        p = self.start(**k)
        self.assertEqual(p.stdout.readline(), "WCOS-APP-DISPLAY-READY\n")
        return p

    def refused(self, reason):
        p = self.start()
        out, err = p.communicate(timeout=20)
        self.assertEqual((p.returncode, out), (1, ""))
        self.assertIn(reason, err)

    def test_publishes_a_restricted_socket(self):
        c = self.compositor()
        self.ready()
        self.assertEqual(c.draft_mode, 0o600)                    # closed to apps until it was checked
        self.assertEqual(c.names, ["org.wcos", "windows-apps", "shared"])
        self.assertEqual(os.listdir(self.folder), ["wayland-0"])
        s = self.path.lstat()
        self.assertTrue(stat.S_ISSOCK(s.st_mode))
        self.assertEqual(stat.S_IMODE(s.st_mode), 0o660)
        self.assertEqual(set(self.connect(str(self.path), 2).globals), m.ALLOWED)

    def test_socket_takes_the_folders_group(self):
        other = [g for g in os.getgroups() if g != os.getgid()]
        if not other:
            self.skipTest("this account has only one group")
        os.chown(self.folder, -1, other[0])
        self.folder.chmod(0o2710)
        self.compositor()
        self.ready()
        self.assertEqual(self.path.lstat().st_gid, other[0])

    def test_nothing_is_published_when_it_would_not_be_restricted(self):
        for name in HIDDEN + ["something_new_v1"]:
            with self.subTest(name):
                c = self.compositor(restricted=sorted(m.ALLOWED) + [name])
                self.refused(name)
                self.assertTrue(c.committed)
                self.assertEqual(os.listdir(self.folder), [])
                c.stop()
                (self.d / "desktop").unlink()

    def test_other_failures_publish_nothing(self):
        for reason, k in ((m.MANAGER, dict(full=sorted(m.ALLOWED))), ("not today", dict(error=True)),
                          ("timed out", dict(silent=True)), ("missing: xdg_wm_base", dict(
                              restricted=sorted(m.ALLOWED - {"xdg_wm_base"})))):
            with self.subTest(reason):
                c = self.compositor(**k)
                self.refused(reason)
                self.assertEqual(os.listdir(self.folder), [])
                c.stop()
                (self.d / "desktop").unlink()
        self.refused("No such file")                             # no compositor at all

    def test_unsafe_folder_or_foreign_file_refused(self):
        self.compositor()
        self.folder.chmod(0o770)
        self.refused("nobody else can write")
        self.folder.chmod(0o710)
        self.path.write_text("mine")
        self.refused("isn't a socket")
        self.assertEqual(self.path.read_text(), "mine")

    def test_leftover_socket_is_replaced(self):
        with socket.socket(socket.AF_UNIX) as old:
            old.bind(str(self.path))
        self.compositor()
        self.ready()
        self.connect(str(self.path), 2)

    def test_second_copy_leaves_the_first_alone(self):
        self.compositor()
        self.ready()
        before = self.path.lstat().st_ino
        self.refused("already running")
        self.assertEqual(self.path.lstat().st_ino, before)
        self.connect(str(self.path), 2)

    def test_stopping_removes_the_socket_and_tells_the_compositor(self):
        c = self.compositor()
        p = self.ready()
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        self.assertEqual(os.listdir(self.folder), [])
        self.assertEqual(os.read(c.fds[1], 1), b"")              # hang-up: stop accepting

    def test_ends_with_the_compositor(self):
        c = self.compositor()
        p = self.ready()
        c.stop()
        self.assertEqual(p.wait(10), 0)
        self.assertEqual(os.listdir(self.folder), [])

    def test_real_labwc(self):
        if not shutil.which("labwc"):
            self.skipTest("labwc not installed")
        run = self.d / "rt"
        run.mkdir(mode=0o700)
        env = {"PATH": os.environ["PATH"], "HOME": str(self.d), "XDG_RUNTIME_DIR": str(run),
               "WLR_BACKENDS": "headless", "WLR_RENDERER": "pixman", "WLR_LIBINPUT_NO_DEVICES": "1"}
        (self.d / "cfg").mkdir()
        lab = subprocess.Popen(["labwc", "-C", str(self.d / "cfg")], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(lambda: (os.killpg(lab.pid, signal.SIGKILL) if lab.poll() is None else None, lab.wait()))
        for _ in range(100):
            found = [p for p in run.glob("wayland-*") if p.is_socket()]
            if found:
                break
            time.sleep(0.1)
        p = self.ready(display=str(found[0]))
        full = self.connect(str(found[0]), 5).globals
        apps = self.connect(str(self.path), 5).globals
        self.assertEqual(set(full) - set(apps), set(HIDDEN))      # control: the normal socket has them all
        self.assertLessEqual(set(apps), m.ALLOWED)
        for name in HIDDEN:
            with self.subTest(name):
                normal = self.connect(str(found[0]), 5)
                normal.bind(name)
                normal.sync()                                    # control: the same request works there
                app = self.connect(str(self.path), 5)
                app.bind(name, full[name])
                with self.assertRaises((m.Refused, OSError)):
                    app.sync()
        lab.terminate()
        self.assertEqual(p.wait(10), 0)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
