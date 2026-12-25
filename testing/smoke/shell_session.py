# SPDX-License-Identifier: MIT
"""The real desktop session (message bus, labwc, start script, shell) for the shell tests, by default without a screen.
Used by shell_quiet.py, shell_themes.py and shell_scroll.py."""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import desktop_screenshot as shot  # noqa: E402

_SAFE_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "shell/native/src"
SESSION = ROOT / "shell/session"
BINARY = ROOT / "shell/native/target/release/wcos-shell"
READY = r"^WCOS-SHELL-READY (\d+) (\d+) (\d+) (\d+)\s*$"
START_OPEN = r"^WCOS-SHELL-START-OPEN (\d+) (\d+) (\d+) (\d+)\s*$"
STARTED = r"^WCOS-TEST-SHELL-STARTED\s*$"
HEADLESS = {"WLR_BACKENDS": "headless", "WLR_LIBINPUT_NO_DEVICES": "1", "WLR_RENDERER": "pixman",
            "GSK_RENDERER": "cairo"}
WINDOW = """import sys, gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gtk, GLib
Gtk.init()
Gtk.Window(title=sys.argv[1]).present()
GLib.MainLoop().run()
"""


def missing(*tools):
    found = [t for t in ("labwc", "dbus-daemon", *tools) if not shutil.which(t)]
    r = subprocess.run([sys.executable, "-c", "import gi; gi.require_version('Gtk', '4.0')"], capture_output=True)
    return found + (["GTK 4 for Python"] if r.returncode else [])


class Session:
    """with Session(binary, out) as s: ... The output of everything in it goes to out/NAME.log, and the shell's error
    output to out/NAME.err."""

    def __init__(self, binary, out, name="session", settings="", env=None, display=None):
        if not isinstance(name, str) or not _SAFE_SESSION_NAME_RE.match(name) or ".." in name:
            raise ValueError(f"session name: unsafe session name refused ({name!r})")
        self.binary = shot._assert_safe_path(binary, label="binary")
        self.out = shot._assert_safe_path(out, label="out")
        self.name = name
        self.log = self.out / f"{name}.log"
        self.err = self.out / f"{name}.err"
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-shell-"))
        os.chmod(self.tmp, 0o700)
        self.settings = self.tmp / "config/wcos/shell.conf"
        self.data = self.tmp / "data"
        self.procs = []
        drop = ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DEBUG")
        self.env = {k: v for k, v in os.environ.items() if k not in drop}
        wrapper = self.tmp / "start-shell"
        # Says each time a shell is started, so a restart can't go unnoticed. exec keeps the shell's own name.
        shot._write_bytes_atomic_0600(
            wrapper,
            b'#!/bin/sh\necho WCOS-TEST-SHELL-STARTED\nexec "$WCOS_TEST_SHELL" 2>>"$WCOS_TEST_ERR"\n',
            label="start-shell",
        )
        wrapper.chmod(0o700)
        self.env.update(HOME=str(self.tmp), XDG_RUNTIME_DIR=str(self.tmp), XDG_CONFIG_HOME=str(self.tmp / "config"),
                        XDG_DATA_HOME=str(self.data), WCOS_SHELL_CMD=str(wrapper), WCOS_TEST_SHELL=str(self.binary),
                        WCOS_TEST_ERR=str(self.err), WCOS_APP_DISPLAY_CMD="/bin/true",
                        DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={self.tmp}/no-system-bus",
                        **(HEADLESS if display is None else display), **(env or {}))
        self.configure(settings)

    def configure(self, text):
        """Replace the settings file in one step, as a careful settings page would."""
        shot._write_bytes_atomic_0600(self.settings, text.encode("utf-8"), label="shell.conf")

    def __enter__(self):
        try:
            bus = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address=1"], env=self.env,
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            self.procs.append(bus)
            self.env["DBUS_SESSION_BUS_ADDRESS"] = bus.stdout.readline().strip()
            shutil.copytree(SESSION / "labwc", self.tmp / "labwc")
            with open(self.log, "w") as f:
                self.labwc = subprocess.Popen(["labwc", "-C", str(self.tmp / "labwc"), "-S",
                                               str(SESSION / "wcos-desktop-session")],
                                              env=self.env, stdout=f, stderr=subprocess.STDOUT)
            self.procs.append(self.labwc)
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_):
        for p in reversed(self.procs):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            if p.stdout:
                p.stdout.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def lines(self, pattern):
        raw = shot._read_regular_bytes(self.log, shot.MAX_LOG_BYTES, label=self.log.name)
        text = raw.decode("utf-8", errors="replace") if raw is not None else ""
        return re.findall(pattern, text, re.M)

    def wait(self, pattern, count=1, limit=20):
        """The last match once there are at least `count`. TimeoutError if they never come."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            found = self.lines(pattern)
            if len(found) >= count:
                return found[-1]
            time.sleep(0.05)
        raise TimeoutError(f"{self.name}: never saw {pattern} in the session's output")

    def ready(self):
        """Wait for the taskbar. Returns its rectangle."""
        rect = tuple(map(int, self.wait(READY)))
        self.env["WAYLAND_DISPLAY"] = next(p.name for p in self.tmp.glob("wayland-*") if p.suffix != ".lock")
        return rect

    def run(self, *argv, limit=30):
        return subprocess.run(list(map(str, argv)), env=self.env, capture_output=True, timeout=limit)

    def toggle_start(self):
        self.run(self.binary, "--toggle-start")

    def open_start(self):
        """Open Start and wait until it is drawn. Returns its rectangle."""
        n = len(self.lines(START_OPEN))
        self.toggle_start()
        return tuple(map(int, self.wait(START_OPEN, n + 1)))

    def open_window(self, title):
        self.procs.append(subprocess.Popen([sys.executable, "-c", WINDOW, title], env=self.env))

    def picture(self):
        """The screen as PPM bytes."""
        r = self.run("grim", "-t", "ppm", "-")
        if r.returncode:
            raise OSError(f"grim: {r.stderr.decode(errors='replace')[-200:]}")
        return r.stdout

    def still_picture(self, limit=8):
        """A picture taken once two in a row are the same, so not in the middle of an animation. A blinking text cursor
        can keep that from happening, so after `limit` seconds the last one is used."""
        last, end = self.picture(), time.monotonic() + limit
        while True:
            time.sleep(0.3)
            now = self.picture()
            if now == last or time.monotonic() > end:
                return now
            last = now
