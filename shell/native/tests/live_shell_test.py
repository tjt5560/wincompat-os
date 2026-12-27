#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Live checks of wcos-shell on headless labwc.

    python3 shell/native/tests/live_shell_test.py [--bin PATH] [--out DIR]

Needs a built wcos-shell (default shell/native/target/release/wcos-shell), labwc, grim, wtype,
wlrctl, wlr-randr, dbus-daemon, python3-pyatspi and GTK 4 for Python. If anything is missing it
prints SKIP with the names and exits 77. Exit 0: all checks passed. Exit 1: a check failed.
A skip is never a pass.
"""
import argparse
import glob
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
NATIVE = os.path.dirname(HERE)
SHELL_DIR = os.path.dirname(NATIVE)
SESSION = os.path.join(SHELL_DIR, "session")
ROOT = os.path.dirname(SHELL_DIR)
sys.path.insert(0, os.path.join(ROOT, "testing", "smoke"))

PROBE = os.path.join(HERE, "probe_window.py")
REPO = os.path.dirname(SHELL_DIR)
INSTALLED = "/usr/libexec/wcos/wcos-shell"
SKIP = 77
READY = re.compile(r"WCOS-SHELL-READY (\d+) (\d+) (\d+) (\d+)")
START = re.compile(r"WCOS-SHELL-START-OPEN (\d+) (\d+) (\d+) (\d+)")
CLOSE = re.compile(r"WCOS-SHELL-CLOSE-ITEM (\d+) (\d+) (\d+) (\d+)")


MAX_PATH_BYTES = 4096
MAX_PNG_BYTES = 32 * 1024 * 1024
_VIRTUAL_FS_PREFIXES = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text):
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _USER_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_USER_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _has_control_chars(value):
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_virtual_fs_path(path):
    norm = os.path.normpath(path)
    return any(norm == pfx or norm.startswith(pfx + "/") for pfx in _VIRTUAL_FS_PREFIXES)


def _has_symlink_component(path):
    norm = os.path.normpath(path)
    if norm in ("", "."):
        return False
    cur = "/" if norm.startswith("/") else ""
    parts = [seg for seg in norm.split("/") if seg]
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except NotADirectoryError:
            return True
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _validate_safe_path(raw, label, *, expect_dir):
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    if len(raw.encode("utf-8", errors="surrogateescape")) > MAX_PATH_BYTES:
        raise ValueError(f"{label} exceeds {MAX_PATH_BYTES} bytes")
    if _has_control_chars(raw):
        raise ValueError(f"{label} contains forbidden control characters")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label} must not contain '..' traversal")
    if _is_virtual_fs_path(raw):
        raise ValueError(f"{label} must not target /dev, /proc, or /sys")
    if _has_symlink_component(raw):
        raise ValueError(f"{label} must not be or traverse a symlink")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        st = None
    if st is not None:
        if expect_dir and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label} exists and is not a directory")
        if not expect_dir and not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} exists and is not a regular file")
    return raw


def _assert_writable_dir(path, label):
    cur = os.path.abspath(path)
    while not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise PermissionError(f"{label} is not accessible") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} ancestor is not a regular directory")
    if (st.st_mode & 0o222) == 0:
        raise PermissionError(f"{label} is read-only")
    try:
        vfs = os.statvfs(cur)
        if vfs.f_flag & getattr(os, "ST_RDONLY", 1):
            raise PermissionError(f"{label} is on a read-only filesystem")
    except OSError:
        pass
    if os.geteuid() != 0 and not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"{label} is not writable")


def _read_regular_bytes(path, max_bytes=MAX_PNG_BYTES):
    safe_path = _validate_safe_path(str(path), "image path", expect_dir=False)
    flags = os.O_RDONLY
    for attr in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(safe_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("image path must be a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError("image file has no read permission bits")
        if st.st_size > max_bytes:
            raise ValueError(f"image file exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"image file exceeds {max_bytes} bytes")
                chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def missing(binary):
    out = []
    for tool in ("readelf", "labwc", "grim", "wtype", "wlrctl", "wlr-randr", "dbus-daemon"):
        if not shutil.which(tool):
            out.append(tool)
    try:
        import pyatspi  # noqa: F401
    except ImportError:
        out.append("python3-pyatspi")
    if not os.access(binary, os.X_OK):
        out.append(f"built wcos-shell at {_scrub_pii(binary)}")
    return out


def read_png(path):
    """Minimal PNG reader for grim output (8-bit RGB or RGBA, no interlace)."""
    data = _read_regular_bytes(path, MAX_PNG_BYTES)
    pos = 8
    idat = b""
    w = h = ctype = None
    while pos < len(data):
        n = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + n]
        if kind == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
            if depth != 8 or interlace or ctype not in (2, 6):
                raise ValueError("unsupported PNG")
        elif kind == b"IDAT":
            idat += body
        pos += 12 + n
    raw = zlib.decompress(idat)
    bpp = 3 if ctype == 2 else 4
    stride = w * bpp
    rows = []
    prev = bytearray(stride)
    i = 0
    for _ in range(h):
        f = raw[i]
        line = bytearray(raw[i + 1:i + 1 + stride])
        i += 1 + stride
        for x in range(stride):
            a = line[x - bpp] if x >= bpp else 0
            b = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if f == 1:
                line[x] = (line[x] + a) & 255
            elif f == 2:
                line[x] = (line[x] + b) & 255
            elif f == 3:
                line[x] = (line[x] + (a + b) // 2) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                line[x] = (line[x] + pr) & 255
        rows.append(bytes(line))
        prev = line
    return w, h, bpp, rows


def pixel(img, x, y):
    w, h, bpp, rows = img
    x = max(0, min(w - 1, x))
    y = max(0, min(h - 1, y))
    o = x * bpp
    return tuple(rows[y][o:o + 3])


def differs(p, q, tol=24):
    return sum(abs(a - b) for a, b in zip(p, q)) > tol


def column(img, x):
    """RGB pixels of one column, top to bottom."""
    return [pixel(img, x, y) for y in range(img[1])]


def window_bottom_edge(before_col, after_col, bar_top, tol=24):
    """Find where the maximised window ends in one screen column.

    before_col / after_col: RGB pixels of the same column before and after the maximised
    window opened. bar_top: first row of the taskbar (672 for a 48 px bar, 668 for a 52 px
    bar, at 1280x720). Returns (last_window_row, first_bar_row_changed).
    The window's pixels are rows that changed since "before"; the last such row above the
    bar is its bottom edge. A correct window ends exactly at bar_top - 1 (row 671 at
    1280x720 with the bar starting at 672)."""
    last = None
    for y in range(min(bar_top, len(after_col))):
        if differs(after_col[y], before_col[y], tol):
            last = y
    bar_changed = any(differs(after_col[y], before_col[y], 12) for y in range(bar_top, len(after_col)))
    return last, bar_changed


def maximised_edge_ok(before_col, after_col, bar_top, tol=24):
    """Pure decision: True only if the window's bottom edge is the row just above the bar
    and no taskbar row changed. A window that stops short fails; a window drawn over the
    bar fails because bar rows change. Limits: if the bar is fully opaque and stacked above
    the window, a window continuing underneath it looks the same in a screenshot as one that
    stops at the bar, so pixels alone cannot tell those two apart."""
    last, bar_changed = window_bottom_edge(before_col, after_col, bar_top, tol)
    return last == bar_top - 1 and not bar_changed


def maximised_size_ok(edge, size, bar_rect, w, h):
    """The window's own reported size must be the screen less the taskbar. This catches a window
    that carries on underneath an opaque bar, which a screenshot can't show."""
    if size is None:
        return False
    _, _, rw, rh = bar_rect
    want = (w, h - rh) if edge in ("bottom", "top") else (w - rw, h)
    return tuple(size) == want


def edge_columns(img, rect_edge, bar_rect):
    """Columns to inspect and the first bar row, for a taskbar on any edge.
    For bottom/top the scan is vertical in a column near the right side; for left/right it is
    horizontal in a row near the bottom, returned already ordered from the screen side
    towards the bar side."""
    w, h = img[0], img[1]
    x, y, rw, rh = bar_rect
    if rect_edge == "bottom":
        return column(img, w - 5), y
    if rect_edge == "top":
        return column(img, w - 5)[::-1], h - (y + rh)
    row = h // 2
    line = [pixel(img, xx, row) for xx in range(w)]
    if rect_edge == "left":
        return line[::-1], w - (x + rw)
    return line, x

class Session:
    def __init__(self, scale=1.0, config=None, session=False, binary=None):
        self.tmp = tempfile.mkdtemp(prefix="wcos-native-")
        os.chmod(self.tmp, 0o700)
        self.scale = scale
        self.config = config
        self.session = session
        self.binary = binary
        self.procs = []

    def __enter__(self):
        env = dict(os.environ, XDG_RUNTIME_DIR=self.tmp)
        try:
            p = subprocess.run(["dbus-daemon", "--session", "--fork", "--print-address=1", "--print-pid=1"],
                               env=env, capture_output=True, text=True, timeout=10)
            addr, pid = p.stdout.split()
            self.dbus_pid = int(pid)
            env["DBUS_SESSION_BUS_ADDRESS"] = addr
        except (OSError, ValueError, subprocess.SubprocessError):
            self.dbus_pid = None
        env.update({"XDG_RUNTIME_DIR": self.tmp, "WLR_BACKENDS": "headless",
                    "WLR_LIBINPUT_NO_DEVICES": "1", "WLR_RENDERER": "pixman",
                    "XDG_CONFIG_HOME": os.path.join(self.tmp, "config")})
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("DISPLAY", None)
        cfg = os.path.join(self.tmp, "labwc")
        if self.config:
            # The real settings, with only the installed path changed to the program under test.
            shutil.copytree(self.config, cfg)
            rc = os.path.join(cfg, "rc.xml")
            with open(rc) as f:
                text = f.read()
            if INSTALLED not in text:
                raise RuntimeError(f"{INSTALLED} isn't in rc.xml, so the Windows key can't be tested")
            with open(rc, "w") as f:
                f.write(text.replace(INSTALLED, self.binary))
        else:
            os.makedirs(cfg)
        self.log_path = os.path.join(self.tmp, "session.log")
        self.log = open(self.log_path, "w")
        if self.session:
            env["WCOS_SHELL_CMD"] = self.binary
            if self.scale != 1.0:
                # Scale the screen first, so the shell never sees it unscaled.
                env["WCOS_SHELL_CMD"] = os.path.join(self.tmp, "scaled-shell")
                with open(env["WCOS_SHELL_CMD"], "w") as f:
                    f.write(f"#!/bin/sh\nwlr-randr --output HEADLESS-1 --scale {self.scale}\nsleep 1\nexec '{self.binary}'\n")
                os.chmod(env["WCOS_SHELL_CMD"], 0o755)
            env["WCOS_APP_DISPLAY_CMD"] = "/bin/true"
            cmd = ["labwc", "-C", cfg, "-S", os.path.join(SESSION, "wcos-desktop-session")]
        else:
            cmd = ["labwc", "-C", cfg]
        self.labwc = subprocess.Popen(cmd, env=env, stdout=self.log, stderr=subprocess.STDOUT)
        socks = []
        for _ in range(200):
            socks = [s for s in glob.glob(os.path.join(self.tmp, "wayland-*")) if not s.endswith(".lock")]
            if socks:
                break
            time.sleep(0.05)
        if not socks:
            raise RuntimeError("labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = os.path.basename(socks[0])
        time.sleep(0.3)
        self.env = env
        return self

    def log_text(self):
        self.log.flush()
        with open(self.log_path, errors="replace") as f:
            return f.read()

    def spawn(self, argv, log_path=None, **extra):
        env = dict(self.env, **{k: str(v) for k, v in extra.items()})
        out = open(log_path, "w") if log_path else subprocess.DEVNULL
        p = subprocess.Popen(argv, env=env, stdout=out, stderr=subprocess.STDOUT)
        self.procs.append(p)
        return p

    def shot(self, path):
        subprocess.run(["grim", path], env=self.env, capture_output=True)
        return read_png(path)

    def key(self, *args):
        subprocess.run(["wtype", *args], env=self.env, capture_output=True, timeout=10)

    def __exit__(self, *a):
        for p in self.procs + [self.labwc]:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(3)
                except subprocess.TimeoutExpired:
                    p.kill()
        if self.dbus_pid:
            try:
                os.kill(self.dbus_pid, 15)
            except OSError:
                pass
        self.log.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


def wait_line(read, rx, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        m = rx.search(read())
        if m:
            return tuple(int(v) for v in m.groups())
        time.sleep(0.1)
    return None


def shell_pids(binary):
    name = os.path.basename(binary)
    pids = []
    for d in glob.glob("/proc/[0-9]*"):
        try:
            if os.path.basename(os.readlink(os.path.join(d, "exe"))) == name:
                pids.append(int(os.path.basename(d)))
        except OSError:
            pass
    return pids


def ip_sockets(pid):
    inodes = set()
    for fd in glob.glob(f"/proc/{pid}/fd/*"):
        try:
            t = os.readlink(fd)
        except OSError:
            continue
        if t.startswith("socket:["):
            inodes.add(t[8:-1])
    found = []
    for table in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(f"/proc/{pid}/net/{table}") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) > 9 and parts[9] in inodes:
                        found.append(table)
        except OSError:
            pass
    return found


def edge_ok(edge, rect, w, h, tol=2):
    x, y, rw, rh = rect
    if edge in ("bottom", "top"):
        thick_ok = 40 <= rh <= 80 * 2
        span_ok = abs(rw - w) <= tol
        pos_ok = abs(y + rh - h) <= tol if edge == "bottom" else abs(y) <= tol
    else:
        thick_ok = 50 <= rw <= 100 * 2
        span_ok = abs(rh - h) <= tol
        pos_ok = abs(x) <= tol if edge == "left" else abs(x + rw - w) <= tol
    return thick_ok and span_ok and pos_ok


def shell_nodes(s):
    """The taskbar's accessibility tree: a list of role, name, text and box (in its window)."""
    try:
        r = subprocess.run([sys.executable, os.path.join(HERE, "atspi_nodes.py"), "wcos-shell"],
                           env=s.env, capture_output=True, text=True, timeout=20)
        return json.loads(r.stdout)
    except (ValueError, subprocess.SubprocessError):
        return []


def names_of(nodes):
    return {n["name"] for n in nodes if n["name"]}


def node_centre(s, name):
    """Centre of the taskbar button with this accessible name, inside the taskbar."""
    for n in shell_nodes(s):
        b = n["box"]
        if n["name"] == name and "button" in n["role"] and b and b[2] > 0 and b[3] > 0:
            return b[0] + b[2] // 2, b[1] + b[3] // 2
    return None


def click_at(s, x, y, button="left"):
    """A real pointer click at screen pixel x, y. The pointer goes to the top-left corner first."""
    for argv in (["move", "-5000", "-5000"], ["move", str(x), str(y)], ["click", button]):
        subprocess.run(["wlrctl", "pointer", *argv], env=s.env, capture_output=True, timeout=10)
        time.sleep(0.15)


def click_named(s, name, bar_rect, button="left"):
    pos = node_centre(s, name)
    if pos is None:
        return False
    click_at(s, bar_rect[0] + pos[0], bar_rect[1] + pos[1], button)
    return True


def probe(s, title, color, *extra, log=None):
    return s.spawn([sys.executable, PROBE, "--title", title, "--color", color, *extra], log)


def probe_size(log):
    """Last size the probe reported while maximised."""
    m = re.findall(r"^PROBE (\d+) (\d+) maximised", open(log, errors="replace").read(), re.M)
    return tuple(int(v) for v in m[-1]) if m else None


def close_to(p, q):
    return not differs(p, q, 24)


def app_rows(s):
    return [n["name"] for n in shell_nodes(s) if n["role"] == "list item" and n["name"]]


def fake_apps(tmp):
    """Desktop entries in tmp/data. Returns the file that opening Alpha Editor creates."""
    apps = os.path.join(tmp, "data", "applications")
    os.makedirs(apps)
    run, marker = os.path.join(tmp, "wcos-run"), os.path.join(tmp, "opened")
    with open(run, "w") as f:
        f.write("#!/bin/sh\n")
    os.chmod(run, 0o755)
    entries = {
        "alpha": f"Name=Alpha Editor\nExec=/usr/bin/touch {marker}",
        "db": f"Name=DB Tool\nExec={run} /opt/db.exe\nX-WCOS-App=sqlitebrowser-3.13.1-x86",
        "game": f"Name=Gamma <b>Game</b>\nExec={run} /opt/game.exe",
        "hidden": "Name=Hidden\nExec=/bin/true\nNoDisplay=true",
        "console": "Name=Console\nExec=/bin/true\nTerminal=true",
    }
    for name, body in entries.items():
        with open(os.path.join(apps, name + ".desktop"), "w") as f:
            f.write(f"[Desktop Entry]\nType=Application\n{body}\n")
    return marker


def fake_open(tmp):
    """A stand-in for wcos-open that logs how it was called and answers by program name."""
    tool, calls = os.path.join(tmp, "wcos-open"), os.path.join(tmp, "open-calls")
    app = {"id": "sqlitebrowser-3.13.1-x86", "name": "DB Tool", "version": "1", "status": "unstable",
           "label": "Unstable", "summary": "It closed by itself in our tests.",
           "alternative": {"id": "sqlite3-cli", "name": "SQLite command line", "reason": "Opens the same files."}}
    with open(tool, "w") as f:
        f.write(f"""#!{sys.executable}
import json, signal, sys, time
def note(text):
    with open({calls!r}, "a") as f:
        f.write(text + "\\n")
def say(event, **more):
    print(json.dumps(dict(more, event=event)), flush=True)
app = {app!r}
note(" ".join(sys.argv[1:]))
args = sys.argv[1:]
if args[0] == "start":
    if args[-1].endswith("game.exe"):
        say("blocked", file="game.exe", reason="malicious")
        sys.exit(126)
    if args[-1].endswith("stuck.exe"):
        signal.signal(signal.SIGUSR1, lambda *_: say("responding", responding=False))
        def end(*_):
            note("USR2")
            say("ended", code=137, crashed=False, ended_by_user=True, hung=True, app=app, notice=None)
            sys.exit(137)
        signal.signal(signal.SIGUSR2, end)
        while True:
            time.sleep(0.1)
    if "--anyway" in args:
        say("ended", code=139, crashed=True, app=app,
            notice={{"crashes": 2, "text": "DB Tool stopped 2 times in the last few minutes."}})
    else:
        say("ask", app=app)
""")
    os.chmod(tool, 0o755)
    with open(os.path.join(tmp, "data", "applications", "stuck.desktop"), "w") as f:
        f.write(f"[Desktop Entry]\nType=Application\nName=Stuck Tool\nExec={tmp}/wcos-run /opt/stuck.exe\n")
    return tool, calls


def press(s, name):
    """Press a button by name through accessibility: a notice doesn't say where it is on the screen."""
    r = subprocess.run([sys.executable, os.path.join(HERE, "atspi_nodes.py"), "wcos-shell", "--press", name],
                       env=s.env, capture_output=True, text=True, timeout=20)
    return r.returncode == 0


ORANGE, GREEN = (255, 136, 0), (0, 170, 68)


def window_area_pixel(img):
    return pixel(img, img[0] // 2, img[1] // 2)


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(NATIVE, "target", "release", "wcos-shell"))
    ap.add_argument("--out", default=os.path.join(SHELL_DIR, "spike", "results", "native-live"))
    args = ap.parse_args()
    try:
        _validate_safe_path(args.bin, "--bin", expect_dir=False)
        _validate_safe_path(args.out, "--out", expect_dir=True)
        _assert_writable_dir(args.out, "--out")
    except (ValueError, PermissionError, OSError) as exc:
        print(f"error: {_scrub_pii(exc)}", file=sys.stderr)
        return 2
    binary = os.path.abspath(args.bin)
    miss = missing(binary)
    if miss:
        print("SKIP: live wcos-shell test not run; missing: " + _scrub_pii(", ".join(miss)))
        return SKIP
    os.makedirs(args.out, exist_ok=True)
    failures = []

    def check(cond, what):
        print(("PASS " if cond else "FAIL ") + what, flush=True)
        if not cond:
            failures.append(what)

    needed = re.findall(r"NEEDED.*\[(\S+)\]", subprocess.run(["readelf", "-d", binary], capture_output=True, text=True).stdout)
    pair = [n for n in needed if n.startswith(("libgtk4-layer-shell", "libwayland-client", "libgtk-4"))]
    check(bool(pair) and pair[0].startswith("libgtk4-layer-shell"), f"gtk4-layer-shell is loaded first (saw {pair})")

    if failures:
        print("FAILED: the taskbar can't attach to a screen edge like this; the live checks were not run")
        return 1

    # Four edges, ready rectangle, maximised window, window list, AT-SPI, sockets.
    for edge in ("bottom", "top", "left", "right"):
        with Session() as s:
            log = os.path.join(args.out, f"shell-{edge}.log")
            s.spawn([binary], log, WCOS_SHELL_EDGE=edge, WCOS_SHELL_TIME="09:41")
            rect = wait_line(lambda: open(log, errors="replace").read(), READY)
            check(rect is not None, f"{edge}: WCOS-SHELL-READY printed")
            if rect is None:
                continue
            time.sleep(0.5)
            img = s.shot(os.path.join(args.out, f"bar-{edge}.png"))
            w, h = img[0], img[1]
            check(edge_ok(edge, rect, w, h), f"{edge}: ready rectangle {rect} is on the {edge} edge of {w}x{h}")
            x, y, rw, rh = rect
            inside = pixel(img, x + rw // 2, y + rh // 2)
            outside = pixel(img, w // 2, h // 2)
            check(differs(inside, outside), f"{edge}: pixels inside the ready rectangle differ from the desktop")

            if edge == "bottom":
                pids = shell_pids(binary)
                check(bool(pids) and not any(ip_sockets(p) for p in pids), "no IP sockets in wcos-shell")
                have = names_of(shell_nodes(s))
                check({"Start", "09:41"} <= have, f"accessible names for Start and the clock (saw {sorted(have)})")

            plog = os.path.join(args.out, f"probe-{edge}.log")
            win = probe(s, "Window A", "#ff8800", "--maximize", log=plog)
            time.sleep(2.0)
            img2 = s.shot(os.path.join(args.out, f"maximised-{edge}.png"))
            size = probe_size(plog)
            check(maximised_size_ok(edge, size, rect, w, h),
                  f"{edge}: maximised window reports {size} on {w}x{h} with taskbar {rect}")
            # And it must be drawn right up to the bar, with no bar pixel changed at the edge.
            bcol, btop = edge_columns(img, edge, rect)
            acol, _ = edge_columns(img2, edge, rect)
            last, bar_changed = window_bottom_edge(bcol, acol, btop)
            check(maximised_edge_ok(bcol, acol, btop),
                  f"{edge}: maximised window is drawn up to the bar "
                  f"(last window line {last}, bar starts at {btop}, bar changed {bar_changed})")
            win.terminate()
            time.sleep(0.5)

    # Window buttons: list, changed title, activate, minimise, restore, close.
    with Session() as s:
        log = os.path.join(args.out, "shell-click.log")
        s.spawn([binary], log, WCOS_SHELL_EDGE="bottom", WCOS_SHELL_TIME="09:41")
        rect = wait_line(lambda: open(log, errors="replace").read(), READY)
        check(rect is not None, "click: taskbar ready")
        if rect is not None:
            a = probe(s, "Window A", "#ff8800")
            time.sleep(1.5)
            b = probe(s, "Window B", "#00aa44", "--retitle", "Window B renamed", "2")
            time.sleep(1.5)
            names = names_of(shell_nodes(s))
            check({"Window A", "Window B"} <= names, f"window list shows both windows (saw {sorted(names)})")
            mid = lambda f: window_area_pixel(s.shot(os.path.join(args.out, f)))  # noqa: E731
            check(close_to(mid("click-1-b-front.png"), GREEN), "click: Window B starts in front")
            time.sleep(2.0)
            names = names_of(shell_nodes(s))
            check("Window B renamed" in names and "Window B" not in names, "window list shows the changed title")
            check(click_named(s, "Window A", rect), "click: Window A's button found and clicked")
            time.sleep(0.8)
            check(close_to(mid("click-2-a-front.png"), ORANGE), "click: Window A comes to the front")
            check(click_named(s, "Window A", rect), "click: Window A's button clicked again")
            time.sleep(0.8)
            check(close_to(mid("click-3-a-minimised.png"), GREEN), "click: second click minimises Window A")
            check(click_named(s, "Window A", rect), "click: Window A's button clicked a third time")
            time.sleep(0.8)
            check(close_to(mid("click-4-a-restored.png"), ORANGE), "click: third click restores Window A")
            check(click_named(s, "Start", rect), "click: Start button found and clicked")
            start = wait_line(lambda: open(log, errors="replace").read(), START, 5)
            time.sleep(0.4)
            s.shot(os.path.join(args.out, "click-5-start.png"))
            check(start is not None, "click: the Start button opens Start")
            s.key("-k", "Escape")
            time.sleep(0.5)
            check(click_named(s, "Window B renamed", rect, "right"), "close: Window B's button right-clicked")
            item = wait_line(lambda: open(log, errors="replace").read(), CLOSE, 5)
            menu = s.shot(os.path.join(args.out, "click-6-menu.png"))
            check(item is not None, "close: the menu says where Close is")
            if item is not None:
                cx, cy = item[0] + item[2] // 2, item[1] + item[3] // 2
                check(cy < rect[1] and close_to(pixel(menu, item[0] + 3, cy), (250, 251, 255)),
                      f"close: Close {item} is drawn above the taskbar")
                s.key("-k", "Escape")
                time.sleep(0.5)
                gone = s.shot(os.path.join(args.out, "click-7-menu-closed.png"))
                check(differs(pixel(menu, item[0] + 3, cy), pixel(gone, item[0] + 3, cy)), "close: Escape closes the menu")
                check(b.poll() is None, "close: Escape leaves the window open")
                click_named(s, "Window B renamed", rect, "right")
                time.sleep(0.8)
                item = tuple(int(v) for v in CLOSE.findall(open(log, errors="replace").read())[-1])
                click_at(s, item[0] + item[2] // 2, item[1] + item[3] // 2)
                time.sleep(1.5)
                check(b.poll() == 0, f"close: Window B was asked to close and ended by itself (exit {b.poll()})")
                check(a.poll() is None, "close: Window A stays open")
                names = names_of(shell_nodes(s))
                check("Window A" in names and "Window B renamed" not in names,
                      f"close: only Window B's button is gone (saw {sorted(names)})")
            a.terminate()
            time.sleep(1.5)
            check("Window A" not in names_of(shell_nodes(s)), "window list drops a closed window")
            if b.poll() is None:
                b.terminate()

    # The same menu on the other edges.
    for edge in ("top", "left", "right"):
        with Session() as s:
            log = os.path.join(args.out, f"shell-close-{edge}.log")
            s.spawn([binary], log, WCOS_SHELL_EDGE=edge, WCOS_SHELL_TIME="09:41")
            rect = wait_line(lambda: open(log, errors="replace").read(), READY)
            win = probe(s, "Window A", "#ff8800")
            time.sleep(1.5)
            check(rect is not None and click_named(s, "Window A", rect, "right"), f"{edge}: window button right-clicked")
            item = wait_line(lambda: open(log, errors="replace").read(), CLOSE, 5)
            s.shot(os.path.join(args.out, f"menu-{edge}.png"))
            check(item is not None, f"{edge}: the menu says where Close is")
            if item is not None:
                click_at(s, item[0] + item[2] // 2, item[1] + item[3] // 2)
                time.sleep(1.0)
                check(win.poll() == 0, f"{edge}: clicking Close {item} closes the window (exit {win.poll()})")

    # Start's app list: order, labels, search, opening an app, and an app that can't be opened.
    with Session() as s:
        log = os.path.join(args.out, "shell-apps.log")
        read = lambda: open(log, errors="replace").read()  # noqa: E731
        marker = fake_apps(s.tmp)
        s.spawn([binary], log, WCOS_SHELL_TIME="09:41", XDG_DATA_HOME=os.path.join(s.tmp, "data"),
                XDG_DATA_DIRS=os.path.join(s.tmp, "none"),
                WCOS_COMPAT_DATA=os.path.join(REPO, "compat", "apps", "compat_center.json"))
        rect = wait_line(read, READY)
        check(rect is not None and click_named(s, "Start", rect), "apps: Start clicked")
        start = wait_line(read, START, 5)
        time.sleep(0.6)
        s.shot(os.path.join(args.out, "apps-1-all.png"))
        rows = app_rows(s)
        check([r.split(",")[0] for r in rows] == ["Alpha Editor", "Compatibility Center", "DB Tool", "Gamma <b>Game</b>"]
              and "Unstable" in rows[2] and "Alternative: SQLite command line" in rows[2]
              and rows[3].endswith("Not tested yet"), f"apps: names, labels and one alternative (saw {rows})")
        s.key("db")
        time.sleep(0.5)
        s.shot(os.path.join(args.out, "apps-2-search.png"))
        rows = app_rows(s)
        check(len(rows) == 1 and rows[0].startswith("DB Tool"), f"apps: typing narrows the list (saw {rows})")
        s.key("zz")
        time.sleep(0.5)
        check(not app_rows(s) and "No apps match your search." in names_of(shell_nodes(s)), "apps: says when nothing matches")
        s.key("-k", "Return")
        time.sleep(0.3)
        check(not os.path.exists(marker), "apps: Enter with no match opens nothing")
        s.key("-k", "Escape")
        time.sleep(0.4)
        click_named(s, "Start", rect)
        time.sleep(0.6)
        check(len(app_rows(s)) == 4, "apps: Start opens again with an empty search")
        before = s.shot(os.path.join(args.out, "apps-3-again.png"))
        s.key("alpha")
        time.sleep(0.4)
        s.key("-k", "Return")
        time.sleep(1.0)
        check(os.path.exists(marker), "apps: Enter opens the first match")
        after = s.shot(os.path.join(args.out, "apps-4-opened.png"))
        if start is not None:
            mid = (start[0] + start[2] // 2, start[1] + start[3] - 20)
            check(differs(pixel(before, *mid), pixel(after, *mid)), "apps: Start closes once the app was started")

    # A stand-in for wcos-open: the question, "Try anyway", the crash notice, a blocked file, a stuck
    # app, and the Compatibility Center.
    with Session() as s:
        log = os.path.join(args.out, "shell-open.log")
        fake_apps(s.tmp)
        tool, calls = fake_open(s.tmp)
        said = lambda: open(calls).read().splitlines() if os.path.exists(calls) else []  # noqa: E731
        s.spawn([binary], log, WCOS_SHELL_TIME="09:41", XDG_DATA_HOME=os.path.join(s.tmp, "data"),
                XDG_DATA_DIRS=os.path.join(s.tmp, "none"), WCOS_OPEN=tool,
                WCOS_COMPAT_DATA=os.path.join(REPO, "compat", "apps", "compat_center.json"))
        rect = wait_line(lambda: open(log, errors="replace").read(), READY)

        def start_app(typed):
            click_named(s, "Start", rect)
            time.sleep(0.6)
            s.key(typed)
            time.sleep(0.4)
            s.key("-k", "Return")
            time.sleep(1.5)
            return names_of(shell_nodes(s))

        seen = start_app("db")
        s.shot(os.path.join(args.out, "open-1-question.png"))
        check(said() == ["start /opt/db.exe"], f"open: Start uses wcos-open (saw {said()})")
        check({"Try anyway", "Not now", "Mute for this app"} <= seen, "open: a known problem asks first")
        check("Open SQLite command line" not in seen, "open: an alternative that isn't installed has no Open button")
        check(press(s, "Try anyway"), "open: Try anyway can be pressed")
        time.sleep(1.5)
        seen = names_of(shell_nodes(s))
        s.shot(os.path.join(args.out, "open-2-crash.png"))
        check(said()[-1] == "start --anyway /opt/db.exe", "open: Try anyway goes back to wcos-open")
        check("DB Tool stopped 2 times in the last few minutes." in seen, "open: the crash notice shows")
        press(s, "Mute for this app")
        time.sleep(1.0)
        check(said()[-1] == "mute /opt/db.exe", "open: Mute is stored by wcos-open")
        seen = start_app("gamma")
        s.shot(os.path.join(args.out, "open-3-blocked.png"))
        check("This file was blocked, so it wasn't opened." in seen and "Dismiss" in seen
              and "Try anyway" not in seen, "open: a blocked file can only be dismissed")
        press(s, "Dismiss")
        start_app("stuck")
        win = probe(s, "Stuck window", "#ff8800", "--app-id", "stuck.exe", "--ignore-close")
        time.sleep(1.5)
        click_named(s, "Stuck window", rect, "right")
        item = wait_line(lambda: open(log, errors="replace").read(), CLOSE, 5)
        if item is not None:
            click_at(s, item[0] + item[2] // 2, item[1] + item[3] // 2)
        time.sleep(3.0)
        check("End app" not in names_of(shell_nodes(s)), "open: nothing is offered before 5 seconds")
        time.sleep(4.0)
        s.shot(os.path.join(args.out, "open-4-stuck.png"))
        check(win.poll() is None and "End app" in names_of(shell_nodes(s)), "open: a stuck app can be ended")
        press(s, "End app")
        time.sleep(1.0)
        check(said()[-1] == "USR2", f"open: End app is left to wcos-open (saw {said()[-1:]})")
        start_app("compat")
        nodes = shell_nodes(s)
        s.shot(os.path.join(args.out, "open-5-center.png"))
        check(sum(n["role"] == "list item" for n in nodes) > 20, "open: the Compatibility Center lists the tested apps")

    # Start through the Windows key and the session's labwc settings, plus restart.
    with Session(config=os.path.join(SESSION, "labwc"), session=True, binary=binary) as s:
        rect = wait_line(s.log_text, READY)
        check(rect is not None, "session: taskbar ready")
        before = s.shot(os.path.join(args.out, "session-desktop.png"))
        s.key("-k", "Super_L")
        start = wait_line(s.log_text, START, 5)
        check(start is not None, "Windows key opens Start (WCOS-SHELL-START-OPEN)")
        if start is not None:
            time.sleep(0.5)
            after = s.shot(os.path.join(args.out, "session-start.png"))
            x, y, w, h = start
            changed = differs(pixel(before, x + w // 2, y + h // 2), pixel(after, x + w // 2, y + h // 2))
            check(changed, "Start rectangle pixels changed after opening")
            check(rect is None or y + h <= rect[1] + 2, "Start sits above the bottom taskbar")
            s.key("-k", "Escape")
            time.sleep(0.8)
            closed = s.shot(os.path.join(args.out, "session-start-closed.png"))
            check(not differs(pixel(before, x + w // 2, y + h // 2), pixel(closed, x + w // 2, y + h // 2)),
                  "Escape in the search box closes Start")
            s.key("-k", "Super_L")
            time.sleep(0.8)
            n = len(START.findall(s.log_text()))
            s.shot(os.path.join(args.out, "session-start-again.png"))
            check(n >= 2, f"Start opens again after Escape closed it (START-OPEN lines: {n})")
        pids = shell_pids(binary)
        if pids:
            os.kill(pids[0], 9)
            time.sleep(3.0)
            new = shell_pids(binary)
            check(bool(new) and pids[0] not in new, "wcos-desktop-session starts the shell again after a crash")
        else:
            check(False, "shell process not found for the restart check")

    # Scaling: Start fits above the bar at 150% and 200%.
    for scale in (1.5, 2.0):
        with Session(scale=scale, config=os.path.join(SESSION, "labwc"), session=True, binary=binary) as s:
            rect = wait_line(s.log_text, READY)
            s.key("-k", "Super_L")
            start = wait_line(s.log_text, START, 5)
            tag = f"{int(scale * 100)}%"
            check(start is not None and rect is not None, f"{tag}: taskbar and Start reported")
            if start and rect:
                time.sleep(0.5)
                img = s.shot(os.path.join(args.out, f"start-{tag}.png"))
                check(edge_ok("bottom", rect, img[0], img[1]) and abs(rect[3] - 52 * scale) <= 1,
                      f"{tag}: taskbar {rect} is on the bottom edge and scaled")
                check(start[1] >= 0 and start[1] + start[3] <= rect[1] + 2,
                      f"{tag}: Start {start} is fully above the taskbar {rect}")

    # --toggle-start without a running shell fails.
    with Session() as s:
        r = subprocess.run([binary, "--toggle-start"], env=s.env, capture_output=True, text=True, timeout=10)
        check(r.returncode != 0 and "no running shell" in r.stderr,
              f"--toggle-start without a shell exits non-zero with a message (rc={r.returncode})")

    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        return 1
    print("OK: all live wcos-shell checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
