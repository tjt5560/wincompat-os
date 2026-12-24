#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for testing/smoke/shell_quiet.py, including live runs against a stand-in shell when labwc is installed."""
import contextlib
import io
import os
import pathlib
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "smoke"))
import shell_quiet as quiet  # noqa: E402

STAND_IN = '''#!/usr/bin/python3
import os, socket, sys, gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk
MODE = %r
GLib.set_prgname("wcos-shell")
app = Gtk.Application(application_id="org.wcos.Standin", flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
def show(title, *widgets):
    w = Gtk.Window(application=app, title=title)
    box = Gtk.Box()
    for x in widgets: box.append(x)
    w.set_child(box); w.present(); return w
def run(app, cmd):
    if "--toggle-start" in cmd.get_arguments():
        entry = Gtk.SearchEntry(placeholder_text="Search apps")
        entry.update_property([Gtk.AccessibleProperty.LABEL], ["Search apps"])
        show("Start menu", entry, Gtk.Label(label="Upgrade to Premium" if MODE == "ad" else "Apps"))
        entry.grab_focus()
        print("WCOS-SHELL-START-OPEN 0 0 10 10", flush=True)
        if MODE == "online":
            pid = os.fork()                 # a short-lived child, gone long before anyone looks at the process list
            if pid == 0:
                try: socket.create_connection(("192.0.2.1", 80), 1)
                except OSError: pass
                os._exit(0)
            os.waitpid(pid, 0)
    else:
        show("Taskbar", Gtk.Button(label="Start"), Gtk.Label(label="Quiet check"))
        print("WCOS-SHELL-READY 0 0 10 10", flush=True)
    return 0
app.connect("command-line", run)
app.run(sys.argv)
'''


class Text(unittest.TestCase):
    def test_ad_wording(self):
        for bad in ("Sponsored", "Tips for you", "Try now", "Upgrade to Pro", "See https://example.org", "An ad"):
            self.assertTrue(quiet.ad_words([bad]), bad)
        self.assertEqual(quiet.ad_words(["Start", "Search", "Adobe Reader", "Loading", "Taskbar",
                                         "Recommended", ""]), [])

    def test_rust_strings(self):
        source = '''// "ad" in a comment\nlet a = "Buy \\"now\\""; /* "tip" */ let q = '"';
                    let r = r#"raw "x" text"#; f("b");'''
        self.assertEqual(quiet.rust_strings(source), ['Buy \\"now\\"', 'raw "x" text', "b"])

    def test_skips_are_not_passes(self):
        if not quiet.SOURCE.is_dir():
            self.assertEqual(quiet.main(["--scan-only"]), 77)
            return
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(quiet.main(["--bin", "/nonexistent"]), 77)
        self.assertNotIn("PASS", out.getvalue())


class Guard(unittest.TestCase):
    def attempts(self, code):
        rc, seen = quiet.guarded([sys.executable, "-c", code], limit=30)
        self.assertEqual(rc, 0)
        return seen

    def test_local_sockets_are_fine(self):
        self.assertEqual(self.attempts("import socket as s; s.socketpair(); s.socket(s.AF_UNIX); "
                                       "s.socket(s.AF_NETLINK, s.SOCK_RAW)"), [])

    def test_network_sockets_are_seen_and_refused(self):
        code = ("import socket as s\nfor f in (s.AF_INET, s.AF_INET6):\n"
                "  try: s.socket(f, s.SOCK_DGRAM); raise SystemExit(9)\n"
                "  except OSError as e: assert e.errno == 101, e")
        seen = self.attempts(code)
        self.assertEqual([re.match(r"IPv.", a)[0] for a in seen], ["IPv4", "IPv6"])

    def test_children_are_covered(self):
        seen = self.attempts("import subprocess, sys; subprocess.run([sys.executable, '-c', "
                             "'import socket\\ntry: socket.socket()\\nexcept OSError: pass'])")
        self.assertEqual(len(seen), 1, seen)

    def test_time_limit(self):
        self.assertEqual(quiet.guarded(["sleep", "30"], limit=1)[0], 124)


@unittest.skipIf(quiet.missing(), "labwc, wtype, dbus-daemon or pyatspi is missing")
class Live(unittest.TestCase):
    def run_with(self, mode):
        with tempfile.TemporaryDirectory() as d:
            shell = pathlib.Path(d, "wcos-shell")
            shell.write_text(STAND_IN % mode)
            shell.chmod(0o755)
            r, w = os.pipe()
            saved = os.dup(1)
            os.dup2(w, 1)
            try:
                problems = quiet.live(shell, pathlib.Path(d), 1)
            finally:
                sys.stdout.flush()
                os.dup2(saved, 1)
                os.close(w)
                os.close(saved)
            with os.fdopen(r) as f:
                return problems, f.read()

    def test_quiet_shell_passes(self):
        problems, out = self.run_with("quiet")
        self.assertEqual(problems, [], out)

    def test_one_short_connection_fails(self):
        problems, out = self.run_with("online")
        self.assertTrue(any("IPv4 socket by" in p for p in problems), out)

    def test_an_ad_in_start_fails(self):
        problems, out = self.run_with("ad")
        self.assertTrue(problems)
        self.assertIn("'Upgrade' in 'Upgrade to Premium'", out)


if __name__ == "__main__":
    unittest.main()
