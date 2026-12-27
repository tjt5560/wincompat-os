# SPDX-License-Identifier: MIT
"""The real desktop session (message bus, labwc, start script, shell) for the shell tests, by default without a screen.
Used by shell_quiet.py, shell_themes.py and shell_scroll.py."""
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import desktop_screenshot as shot  # noqa: E402

_SAFE_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass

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



def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path refused")
    p_obj = shot._assert_safe_path(raw, label=label)
    cur = p_obj if p_obj.is_absolute() else (pathlib.Path.cwd() / p_obj)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: non-directory or symlinked ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None and (stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode)):
        raise ValueError(f"{label}: special file refused ({_scrub_pii(repr(raw))})")
    return p_obj


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY"):
        fl = getattr(vfs, "f_flag", None)
        if isinstance(fl, int) and (fl & os.ST_RDONLY):
            raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _read_regular_bytes_strict(path, max_bytes: int, label: str = "file") -> bytes | None:
    p_obj = _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p_obj), flags)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: non-regular file refused ({_scrub_pii(str(p_obj))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(p_obj))})")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p_obj))})")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p_obj))})")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def missing(*tools):
    found = [t for t in ("labwc", "dbus-daemon", *tools) if not shutil.which(t)]
    r = subprocess.run([sys.executable, "-c", "import gi; gi.require_version('Gtk', '4.0')"], capture_output=True)
    return found + (["GTK 4 for Python"] if r.returncode else [])


class Session:
    """with Session(binary, out) as s: ... The output of everything in it goes to out/NAME.log, and the shell's error
    output to out/NAME.err."""

    def __init__(self, binary, out, name="session", settings="", env=None, display=None):
        if not isinstance(name, str) or not _SAFE_SESSION_NAME_RE.match(name) or ".." in name:
            raise ValueError(f"session name: unsafe session name refused ({_scrub_pii(repr(name))})")
        self.binary = _assert_safe_path(binary, label="binary")
        self.out = _assert_writable_dir(out, label="out")
        self.name = name
        self.log = self.out / f"{name}.log"
        self.err = self.out / f"{name}.err"
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-shell-"))
        _safe_chmod(self.tmp, 0o700)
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
        _safe_chmod(wrapper, 0o700)
        self.env.update(HOME=str(self.tmp), XDG_RUNTIME_DIR=str(self.tmp), XDG_CONFIG_HOME=str(self.tmp / "config"),
                        XDG_DATA_HOME=str(self.data), WCOS_SHELL_CMD=str(wrapper), WCOS_TEST_SHELL=str(self.binary),
                        WCOS_TEST_ERR=str(self.err), WCOS_APP_DISPLAY_CMD=os.path.realpath("/bin/true"),
                        DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={self.tmp}/no-system-bus",
                        **(HEADLESS if display is None else display), **(env or {}))
        self.configure(settings)

    def configure(self, text):
        """Replace the settings file in one step, as a careful settings page would."""
        shot._write_bytes_atomic_0600(self.settings, text.encode("utf-8"), label="shell.conf")

    def __enter__(self):
        os.umask(0o077)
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
        raw = _read_regular_bytes_strict(self.log, shot.MAX_LOG_BYTES, label=self.log.name)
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
        sock = next((p.name for p in self.tmp.glob("wayland-*") if p.suffix != ".lock"), None)
        if sock is None:
            raise FileNotFoundError("no wayland socket found")
        self.env["WAYLAND_DISPLAY"] = sock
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
