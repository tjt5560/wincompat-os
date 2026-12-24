#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Checks of the desktop start script and labwc settings, with stand-in shells.

    python3 shell/session/tests/test_session.py

The live part runs a headless labwc and needs labwc and wtype; without them those tests are skipped by name.
"""
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
SESSION = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(SESSION))
SCRIPT = os.path.join(SESSION, "wcos-desktop-session")
CONFIG = os.path.join(SESSION, "labwc")
APP_DISPLAY = os.path.join(REPO, "kernel/systemd-image/desktop/wcos-app-display")
INSTALLED_SHELL = "/usr/libexec/wcos/wcos-shell"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-session-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = os.path.join(self.tmp, "log")
        open(self.log, "w").close()
        self.env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        self.env.update(XDG_RUNTIME_DIR=self.tmp, LOG=self.log,
                        WCOS_APP_DISPLAY_CMD=self.program("appd", 'echo "appd $$" >> "$LOG"; exec sleep 300'))

    def program(self, name, body):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(path, 0o755)
        return path

    def shell(self, body):
        self.env["WCOS_SHELL_CMD"] = self.program("shell", body)

    def lines(self):
        with open(self.log) as f:
            return f.read().split("\n")[:-1]

    def wait_for(self, pattern, count=1, seconds=10):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            hits = [x for x in self.lines() if re.search(pattern, x)]
            if len(hits) >= count:
                return hits
            time.sleep(0.05)
        self.fail(f"{pattern!r} not seen {count} times; log: {self.lines()}")

    def assert_gone(self, pid):
        for _ in range(100):
            try:
                with open(f"/proc/{pid}/stat") as f:
                    if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                        return
            except FileNotFoundError:
                return
            time.sleep(0.05)
        self.fail(f"process {pid} is still running")


class Script(Base):
    def run_script(self, **extra):
        return subprocess.run([SCRIPT], env={**self.env, "WAYLAND_DISPLAY": "wayland-9", **extra},
                              capture_output=True, text=True, timeout=30)

    def appd_pid(self):
        return int(self.wait_for("^appd ")[0].split()[1])

    def test_refuses_without_labwc(self):
        self.shell("exit 0")
        r = subprocess.run([SCRIPT], env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.lines(), [])

    def test_normal_end_is_not_restarted_and_nothing_is_left(self):
        self.shell('echo "shell" >> "$LOG"; sleep 0.3')
        self.assertEqual(self.run_script().returncode, 0)
        self.assertEqual(self.lines().count("shell"), 1)
        self.assert_gone(self.appd_pid())

    def test_x11_is_not_passed_on(self):
        self.shell('echo "shell [${DISPLAY-unset}] [${XAUTHORITY-unset}] [$WAYLAND_DISPLAY]" >> "$LOG"; sleep 0.3')
        self.run_script(DISPLAY=":0", XAUTHORITY="/x")
        self.assertIn("shell [unset] [unset] [wayland-9]", self.lines())

    def test_one_crash_restarts_only_the_shell(self):
        self.shell('echo shell >> "$LOG"; [ "$(grep -c "^shell" "$LOG")" -ge 2 ] || exit 3; sleep 0.2')
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.lines().count("shell"), 2)
        self.assertEqual(len([x for x in self.lines() if x.startswith("appd")]), 1)

    def test_repeated_crashes_give_up(self):
        self.shell('echo shell >> "$LOG"; kill -SEGV $$')
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.lines().count("shell"), 4)
        self.assertIn("giving up", r.stderr)
        self.assert_gone(self.appd_pid())

    def test_missing_app_display_does_not_stop_the_shell(self):
        self.shell('echo shell >> "$LOG"')
        self.assertEqual(self.run_script(WCOS_APP_DISPLAY_CMD="/nonexistent").returncode, 0)
        self.assertEqual(self.lines(), ["shell"])

    def test_term_stops_both(self):
        self.shell('echo "shell $$" >> "$LOG"; exec sleep 300')
        p = subprocess.Popen([SCRIPT], env={**self.env, "WAYLAND_DISPLAY": "wayland-9"}, stderr=subprocess.DEVNULL)
        pids = [int(self.wait_for(f"^{n} ")[0].split()[1]) for n in ("shell", "appd")]
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        for pid in pids:
            self.assert_gone(pid)

    def test_shell_sigterm_does_not_restart(self):
        self.shell('echo "shell $$" >> "$LOG"; exec sleep 300')
        p = subprocess.Popen([SCRIPT], env={**self.env, "WAYLAND_DISPLAY": "wayland-9"}, stderr=subprocess.DEVNULL)
        shell_pid = int(self.wait_for("^shell ")[0].split()[1])
        appd_pid = self.appd_pid()
        os.kill(shell_pid, signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        self.assertEqual(len([x for x in self.lines() if x.startswith("shell ")]), 1)
        self.assert_gone(appd_pid)

    def test_term_during_restart_backoff_stops_immediately(self):
        self.shell('echo "shell $$" >> "$LOG"; exit 3')
        p = subprocess.Popen([SCRIPT], env={**self.env, "WAYLAND_DISPLAY": "wayland-9"}, stderr=subprocess.DEVNULL)
        self.wait_for("^shell ", 1)
        time.sleep(0.25)
        p.send_signal(signal.SIGTERM)
        t0 = time.monotonic()
        self.assertEqual(p.wait(10), 0)
        self.assertLess(time.monotonic() - t0, 0.7)
        self.assertEqual(len([x for x in self.lines() if x.startswith("shell ")]), 1)

    def test_reparented_parent_exit_during_backoff_stops_restart(self):
        # Simulate labwc exiting while wcos-desktop-session is in its 1s restart delay.
        self.shell('echo "shell $$" >> "$LOG"; exit 3')
        launcher = self.program(
            "fake_labwc",
            "\n".join([
                f'WAYLAND_DISPLAY=wayland-9 "{SCRIPT}" 2>>"$LOG.err" &',
                'child=$!',
                'echo "session $child" >> "$LOG"',
                'sleep 0.35',
                'exit 0',
            ]),
        )
        r = subprocess.run([launcher], env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)
        session_pid = int(self.wait_for("^session ")[0].split()[1])
        self.assert_gone(session_pid)
        time.sleep(1.3)
        self.assertEqual(len([x for x in self.lines() if x.startswith("shell ")]), 1)

    def test_replaced_wayland_socket_stops_restart(self):
        # Simulate a new labwc starting on the same WAYLAND_DISPLAY name (new inode) during backoff.
        sock_path = os.path.join(self.tmp, "wayland-9")
        s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s1.bind(sock_path)
        self.addCleanup(s1.close)
        self.shell('echo "shell $$" >> "$LOG"; exit 3')
        p = subprocess.Popen([SCRIPT], env={**self.env, "WAYLAND_DISPLAY": "wayland-9"}, stderr=subprocess.DEVNULL)
        self.wait_for("^shell ", 1)
        time.sleep(0.25)
        s1.close()
        os.unlink(sock_path)
        s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s2.bind(sock_path)
        self.addCleanup(s2.close)
        self.assertEqual(p.wait(10), 1)
        self.assertEqual(len([x for x in self.lines() if x.startswith("shell ")]), 1)


class Settings(unittest.TestCase):
    def test_files_parse_and_commands_drop_display(self):
        rc = ET.parse(os.path.join(CONFIG, "rc.xml")).getroot()
        ET.parse(os.path.join(CONFIG, "menu.xml"))
        self.assertIsNone(rc.find("keyboard/default"), "labwc's own key list must stay off")
        commands = [a.get("command") for a in rc.iter("action") if a.get("name") == "Execute"]
        self.assertEqual(
            commands,
            [
                f"env -u DISPLAY {INSTALLED_SHELL} --toggle-start",
                "env -u DISPLAY /usr/bin/wcos-explorer",
                f"env -u DISPLAY {INSTALLED_SHELL} --snap-picker",
                f"env -u DISPLAY {INSTALLED_SHELL} --toggle-start",
                f"env -u DISPLAY {INSTALLED_SHELL} --clipboard-history",
                f"env -u DISPLAY {INSTALLED_SHELL} --screenshot",
                f"env -u DISPLAY {INSTALLED_SHELL} --window-overview",
                f"env -u DISPLAY {INSTALLED_SHELL} --zone-editor",
                f"env -u DISPLAY {INSTALLED_SHELL} --toggle-auto-tile",
                f"env -u DISPLAY {INSTALLED_SHELL} --new-desktop",
                f"env -u DISPLAY {INSTALLED_SHELL} --color-picker",
                f"env -u DISPLAY {INSTALLED_SHELL} --shortcuts-cheatsheet",
                f"env -u DISPLAY {INSTALLED_SHELL} --big-screen",
            ],
        )


@unittest.skipUnless(shutil.which("labwc") and shutil.which("wtype"), "labwc or wtype is not installed")
class Live(Base):
    def setUp(self):
        super().setUp()
        os.chmod(self.tmp, 0o700)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".config/labwc"))
        with open(os.path.join(self.home, ".config/labwc/autostart"), "w") as f:
            f.write('echo user-autostart >> "$LOG"\n')
        self.config = os.path.join(self.tmp, "config")
        shutil.copytree(CONFIG, self.config)
        toggle = self.program("toggle", 'echo "toggle [${DISPLAY-unset}] $*" >> "$LOG"')
        rc = os.path.join(self.config, "rc.xml")
        with open(rc) as f:
            text = f.read()
        self.assertIn(INSTALLED_SHELL, text)
        with open(rc, "w") as f:
            f.write(text.replace(INSTALLED_SHELL, toggle))
        self.env.update(HOME=self.home, WLR_BACKENDS="headless", WLR_LIBINPUT_NO_DEVICES="1", WLR_RENDERER="pixman")
        self.env.pop("XDG_CONFIG_HOME", None)

    def start(self):
        self.err = open(os.path.join(self.tmp, "labwc.err"), "w+")
        self.addCleanup(self.err.close)
        p = subprocess.Popen(["labwc", "-C", self.config, "-S", SCRIPT], env=self.env, stdin=subprocess.DEVNULL,
                             stdout=self.err, stderr=self.err)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait()))
        return p

    def key(self, *args):
        display = self.wait_for("^shell ")[0].split()[2]
        subprocess.run(["wtype", *args], env={**self.env, "WAYLAND_DISPLAY": display}, check=True, timeout=10)

    # Like a real client, it ends with an error when the compositor goes away.
    SHELL = ('echo "shell $$ $WAYLAND_DISPLAY [${DISPLAY-unset}]" >> "$LOG"; '
             'while [ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]; do sleep 0.1; done; exit 1')

    def test_windows_key_and_clean_environment(self):
        self.shell(self.SHELL)
        p = self.start()
        self.assertIn("[unset]", self.wait_for("^shell ")[0])
        self.key("-k", "Super_L")
        self.assertEqual(self.wait_for("^toggle"), ["toggle [unset] --toggle-start"])
        self.key("-M", "logo", "-k", "Up", "-m", "logo")
        time.sleep(0.5)
        self.assertEqual(len([x for x in self.lines() if x.startswith("toggle")]), 1)
        self.assertNotIn("user-autostart", self.lines())
        pid = int(self.wait_for("^shell ")[0].split()[1])
        p.terminate()
        p.wait(10)
        self.assert_gone(pid)
        self.assert_gone(int(self.wait_for("^appd ")[0].split()[1]))
        self.assertEqual(len(self.wait_for("^shell ")), 1)
        self.err.seek(0)
        text = self.err.read()
        self.assertNotRegex(text, r"(?i)(invalid|unknown|unable to parse|\[ERROR\].*(rc\.xml|menu|action|key))")

    def test_repeated_crashes_end_labwc(self):
        self.shell('echo "shell $$" >> "$LOG"; exit 9')
        self.start().wait(20)
        self.assertEqual(len(self.wait_for("^shell ")), 4)

    def test_real_app_display_survives_a_shell_restart(self):
        folder = os.path.join(self.tmp, "apps")
        os.mkdir(folder, 0o700)
        self.env["WCOS_APP_DISPLAY_CMD"] = self.program(
            "appd", f'exec python3 "{APP_DISPLAY}" --path "{folder}/wayland-0" >> "$LOG" 2>&1')
        self.shell(self.SHELL)
        self.start()
        self.wait_for("^WCOS-APP-DISPLAY-READY$")
        inode = os.stat(folder + "/wayland-0").st_ino
        os.kill(int(self.wait_for("^shell ")[0].split()[1]), signal.SIGKILL)
        self.wait_for("^shell ", 2)
        self.assertEqual(os.stat(folder + "/wayland-0").st_ino, inode)
        self.assertEqual(self.lines().count("WCOS-APP-DISPLAY-READY"), 1)


class DesktopIntegrationTest(unittest.TestCase):
    def test_rc_xml_binds_win_e_to_wcos_explorer_without_display(self):
        import xml.etree.ElementTree as ET

        tree = ET.parse(os.path.join(SESSION, "labwc", "rc.xml"))
        binds = {
            kb.attrib.get("key"): [
                (a.attrib.get("name"), a.attrib.get("command", ""))
                for a in kb.findall("action")
            ]
            for kb in tree.findall(".//keyboard/keybind")
        }
        self.assertIn("W-e", binds)
        self.assertEqual(
            binds["W-e"],
            [("Execute", "env -u DISPLAY /usr/bin/wcos-explorer")],
        )

    def test_wcos_explorer_desktop_entry_is_valid_and_offline(self):
        import configparser

        path = os.path.join(SESSION, "applications", "wcos-explorer.desktop")
        self.assertTrue(os.path.isfile(path), path)
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotRegex(raw, r"(?i)https?://")
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        cp.read_string(raw)
        self.assertIn("Desktop Entry", cp)
        de = cp["Desktop Entry"]
        self.assertEqual(de.get("Type"), "Application")
        self.assertEqual(de.get("Name"), "Files")
        self.assertEqual(de.get("Exec"), "/usr/bin/wcos-explorer %f")
        self.assertEqual(de.get("Terminal"), "false")
        self.assertIn("inode/directory;", de.get("MimeType", ""))


if __name__ == "__main__":
    unittest.main()
