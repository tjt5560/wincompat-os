#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Boot test for the desktop image (DN-0002) and the screenshot test for Phase 3 exit 1: the session boots in QEMU with
virtio-gpu to a desktop that shows the taskbar and Start menu.

What it needs from the session, on the serial console, with
positions in screen pixels:
    WCOS-SHELL-READY X Y W H        once the taskbar has been drawn
    WCOS-SHELL-START-OPEN X Y W H   once the Start menu has been drawn, after the Windows key is pressed
The test doesn't trust those lines alone. It takes both pictures from outside the guest and checks the pixels.
Then smoke/desktop/guest_desktop.py checks the session, the terminals and the app display folder inside the guest, and
the image's own self-test has to pass.

    QEMU_ACCEL=kvm python3 testing/smoke/desktop_screenshot.py --image IMAGE
    python3 testing/smoke/desktop_screenshot.py --verdict-only DIR

Until the real shell is in the image, a placeholder fills the screen with four colours. --placeholder tests that: one
picture and the same checks in the guest. It has its own verdict line and says nothing about Phase 3 exit 1.
"""
import argparse
import json
import os
import pathlib
import re
import errno
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
UEFI = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
GUEST = pathlib.Path(__file__).resolve().parent / "desktop"
# Any clean program will do: the stand-in for Wine never runs it.
PROBE_EXE = ROOT / "compat/peloader/fixtures/bin/hello_min.exe"
sys.path.insert(0, str(GUEST))
from guest_desktop import CHECKS  # noqa: E402

CHECK = re.compile(r"DESKTOP-GUEST: CHECK (\S+) (PASS|FAIL) - (.*)")
NAMES = {"READY": "taskbar", "START-OPEN": "start-open"}
LINE = re.compile(r"WCOS-SHELL-(READY|START-OPEN) (\d+) (\d+) (\d+) (\d+)\s*$", re.M)
PLACEHOLDER = re.compile(r"WCOS-SHELL-PLACEHOLDER-READY (\d+) (\d+)\s*$", re.M)
# kernel/systemd-image/desktop/wcos-shell-placeholder: top left, top right, bottom left, bottom right
QUARTERS = ((0x1F, 0x6F, 0xEB), (0xE8, 0xA3, 0x3D), (0x2D, 0xA4, 0x4E), (0xBF, 0x39, 0x89))
MIN_COLOURS = 8     # a flat or two-colour strip isn't a taskbar with a Start button, icons and a clock
START_CHANGED = 0.5   # share of the Start menu's area that must differ from the desktop picture
OUTSIDE_CHANGED = 0.05  # share of everything else that may differ (clock, highlighted Start button)
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_PPM_BYTES = 64 * 1024 * 1024
MAX_PPM_DIM = 16384
MAX_TIMEOUT_SEC = 86400
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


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


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path refused")
    p = pathlib.Path(raw)
    if ".." in raw.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label}: '..' traversal refused ({_scrub_pii(raw)!r})")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (raw, abs_norm, real_norm):
        if _is_forbidden_sys_path(cand):
            raise ValueError(f"{label}: /dev, /proc, and /sys paths are refused ({_scrub_pii(repr(raw))})")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    _USR_MERGE_LINKS = (pathlib.Path("/bin"), pathlib.Path("/sbin"), pathlib.Path("/lib"), pathlib.Path("/lib64"))
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) and anc not in _USR_MERGE_LINKS:
            raise ValueError(f"{label}: symlinked ancestor directory refused ({_scrub_pii(str(anc))})")
        if not stat.S_ISLNK(ast.st_mode) and not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(repr(raw))})")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label}: special file refused ({_scrub_pii(repr(raw))})")
    return p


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


def _read_regular_bytes(path, max_bytes: int, label: str = "file") -> bytes | None:
    p = _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(str(p))})") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"{label}: non-regular file or FIFO refused ({_scrub_pii(str(p))})") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: non-regular file refused ({_scrub_pii(str(p))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(p))})")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p))})")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p))})")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_bytes_atomic_0600(path, data: bytes, label: str = "output") -> None:
    p = _assert_safe_path(path, label=label)
    try:
        st = os.lstat(str(p))
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing non-regular target ({_scrub_pii(str(p))})")
    _assert_writable_dir(p.parent, label=label)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", dir=str(p.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, p)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_ppm(data):
    """Returns (width, height, rgb bytes) for the binary PPM that QEMU's screendump writes."""
    m = re.match(rb"P6\s+(?:#.*\n)?(\d+)\s+(\d+)\s+255\s", data)
    if not m:
        raise ValueError("not a binary PPM picture")
    w, h = int(m[1]), int(m[2])
    if w < 1 or h < 1 or w > MAX_PPM_DIM or h > MAX_PPM_DIM:
        raise ValueError(f"invalid PPM dimensions: {w}x{h}")
    rgb = data[m.end():]
    if len(rgb) != w * h * 3:
        raise ValueError(f"picture is cut short: {len(rgb)} bytes for {w}x{h}")
    return w, h, rgb


def png(w, h, rgb):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    rows = b"".join(b"\0" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def rects(log):
    """The first reported position of each part."""
    found = {}
    for m in LINE.finditer(log.replace("\r", "")):
        found.setdefault(NAMES[m[1]], tuple(int(v) for v in m.groups()[1:]))
    return found


def judge(log, desktop, start):
    """desktop and start are PPM bytes, or None. Returns a list of problems; empty means pass."""
    found = rects(log)
    problems = [f"the session never reported {n}" for n in ("taskbar", "start-open") if n not in found]
    problems += [f"no {n} picture" for n, p in (("desktop", desktop), ("start", start)) if p is None]
    if problems:
        return problems
    try:
        (w, h, a), (w2, h2, b) = read_ppm(desktop), read_ppm(start)
    except ValueError as e:
        return [str(e)]
    if (w, h) != (w2, h2):
        return [f"the screen size changed from {w}x{h} to {w2}x{h2}"]
    for name, (rx, ry, rw, rh) in found.items():
        if not rw or not rh or rx + rw > w or ry + rh > h:
            problems.append(f"{name} is empty or off the {w}x{h} screen: {rx} {ry} {rw} {rh}")
    if problems:
        return problems

    def pixels(rgb, x, y, rw, rh):
        for row in range(y, y + rh):
            line = rgb[(row * w + x) * 3:(row * w + x + rw) * 3]
            yield from zip(line[::3], line[1::3], line[2::3])

    def changed(rect):
        return sum(p != q for p, q in zip(pixels(a, *rect), pixels(b, *rect)))

    tx, ty, tw, th = bar = found["taskbar"]
    full_width = tx == 0 and tw == w and (ty == 0 or ty + th == h)
    full_height = ty == 0 and th == h and (tx == 0 or tx + tw == w)
    if not (full_width or full_height) or tw * th * 4 > w * h:
        problems.append(f"the taskbar isn't a strip along one screen edge: {tx} {ty} {tw} {th} on {w}x{h}")
    for name, rgb in (("desktop", a), ("start", b)):
        n = len(set(pixels(rgb, *bar)))
        if n < MIN_COLOURS:
            problems.append(f"the taskbar area is nearly blank in the {name} picture: {n} colours")
    menu = found["start-open"]
    area, in_menu = menu[2] * menu[3], changed(menu)
    if len(set(pixels(b, *menu))) < MIN_COLOURS:
        problems.append("the Start menu area is nearly blank")
    if in_menu < START_CHANGED * area:
        problems.append(f"only {in_menu / area:.0%} of the Start menu area changed when it opened")
    rest = w * h - area
    if not rest or changed((0, 0, w, h)) - in_menu > OUTSIDE_CHANGED * rest:
        problems.append("too much of the screen outside the Start menu changed when it opened")
    return problems


def judge_placeholder(log, desktop):
    said = PLACEHOLDER.search(log.replace("\r", ""))
    if not said or desktop is None:
        return ["the placeholder never reported that it had drawn" if not said else "no desktop picture"]
    try:
        w, h, rgb = read_ppm(desktop)
    except ValueError as e:
        return [str(e)]
    problems = []
    if (w, h) != (int(said[1]), int(said[2])):
        problems.append(f"the placeholder drew {said[1]}x{said[2]} on a {w}x{h} screen")
    for i, want in enumerate(QUARTERS):     # the middle of each quarter; a mouse pointer covers far less than half
        x, y = w * (1 + 4 * (i % 2)) // 8, h * (1 + 4 * (i // 2)) // 8
        rows = (rgb[(row * w + x) * 3:(row * w + x + w // 4) * 3] for row in range(y, y + h // 4))
        good = sum(p == want for row in rows for p in zip(row[::3], row[1::3], row[2::3]))
        if good < 0.9 * (w // 4) * (h // 4):
            problems.append(f"quarter {i + 1} of the screen isn't the placeholder's colour")
    return problems


def judge_guest(log):
    """Problems from the checks inside the guest. A check that didn't run is a problem too."""
    log = log.replace("\r", "")
    seen = {}
    for name, result, detail in CHECK.findall(log):
        seen.setdefault(name, []).append((result, detail))
    problems = []
    for name in CHECKS:
        got = seen.pop(name, [])
        if len(got) != 1:
            problems.append(f"guest check {name}: {'did not run' if not got else 'ran more than once'}")
        elif got[0][0] != "PASS":
            problems.append(f"guest check {name}: {got[0][1]}")
    problems += [f"unknown guest check: {name}" for name in seen]
    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test didn't pass")
    if "failed-units=[]" not in log:
        problems.append("not confirmed: no failed units")
    return problems


class Qmp:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(str(path))
        self.file = self.sock.makefile("rw")
        self.file.readline()  # greeting
        self("qmp_capabilities")

    def __call__(self, command, **arguments):
        self.file.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
        self.file.flush()
        for line in self.file:
            reply = json.loads(line)
            if "error" in reply:
                raise RuntimeError(f"{command}: {reply['error']['desc']}")
            if "return" in reply:
                return reply["return"]
        raise RuntimeError(f"{command}: QEMU closed the connection")

    def close(self):
        self.file.close()
        self.sock.close()


def drawn(rgb_ppm, rect):
    """True once the area holds a real picture rather than a blank strip."""
    try:
        w, h, rgb = read_ppm(rgb_ppm)
    except ValueError:
        return False
    x, y, rw, rh = rect
    rows = (rgb[(row * w + x) * 3:(row * w + x + rw) * 3] for row in range(y, min(y + rh, h)))
    return len({p for r in rows for p in zip(r[::3], r[1::3], r[2::3])}) >= MIN_COLOURS


def shoot(qmp, path, ready, tries=10, pause=0.5):
    """Take the picture until ready(picture) is true: a frame can reach the screen just after its line is printed.
    The last picture is kept either way, and judge() decides."""
    for _ in range(tries):
        time.sleep(pause)
        qmp("screendump", filename=str(path))
        if ready(path.read_bytes()):
            return True
    return False


def wait_for(name, serial, proc, deadline):
    return wait_until(lambda log: name in rects(log), serial, proc, deadline)


def wait_until(seen, serial, proc, deadline):
    while time.monotonic() < deadline:
        if serial.exists() and seen(serial.read_text(errors="replace").replace("\r", "")):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.5)
    return False


def payload(root):
    """The files the image's test hook copies in for this one boot."""
    for src, dst, mode in ((GUEST / "guest_desktop.py", "usr/local/sbin/wcos-desktop-check", 0o755),
                           (GUEST / "guest_desktop.py", "usr/local/libexec/wcos-test/wine", 0o755),
                           (GUEST / "app-display-wrapper", "usr/local/libexec/wcos-test/app-display", 0o755),
                           (GUEST / "wcos-desktop-check.service", "etc/systemd/system/wcos-desktop-check.service",
                            0o644),
                           (GUEST / "session-test.conf", "etc/systemd/system/wcos-desktop.service.d/test.conf", 0o644),
                           (PROBE_EXE, "opt/wcos-test/probe.exe", 0o644)):
        path = root / dst
        _assert_writable_dir(path.parent, label="payload directory")
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, path)
        _safe_chmod(path, mode)


def pictures(qmp, serial, proc, out, deadline, placeholder):
    if placeholder:
        if wait_until(PLACEHOLDER.search, serial, proc, deadline):
            log = serial.read_text(errors="replace")
            shoot(qmp, out / "desktop.ppm", lambda p: not judge_placeholder(log, p))
        return
    if not wait_for("taskbar", serial, proc, deadline):
        return
    bar = rects(serial.read_text(errors="replace"))["taskbar"]
    shoot(qmp, out / "desktop.ppm", lambda p: drawn(p, bar))
    qmp("send-key", keys=[{"type": "qcode", "data": "meta_l"}])
    if wait_for("start-open", serial, proc, deadline):
        log, desktop = serial.read_text(errors="replace"), (out / "desktop.ppm").read_bytes()
        shoot(qmp, out / "start.ppm", lambda p: not judge(log, desktop, p))


def guest_checks(port, serial, proc, deadline):
    """Tell the guest to start its checks, then wait for the self-test, which ends by turning the guest off."""
    told = False
    while proc.poll() is None and time.monotonic() < deadline:
        log = serial.read_text(errors="replace")
        if re.search(r"WCOS-SYSTEMD-(OK|FAIL)", log):
            return
        if not told and "DESKTOP-GUEST: waiting" in log:
            told = "DESKTOP-GUEST: go" in log
            if not told:                # repeated: the guest may not be listening yet
                port.sendall(b"go\n")
        time.sleep(1)


def connect(path, proc, tries=120):
    for _ in range(tries):
        if path.exists() or proc.poll() is not None:
            break
        time.sleep(0.5)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(str(path))
    return s


def boot(image, out, limit, placeholder=False):
    """Boot the image, take both pictures into out, run the guest checks, then stop the guest."""
    serial = out / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-shot-") as tmp, open(out / "qemu.out", "w") as err:
        # not in out: a socket path can't be longer than about 100 characters
        tmp = pathlib.Path(tmp)
        sock, go = tmp / "qmp", tmp / "go"
        payload(tmp / "payload")
        extra = f"-vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci " \
                f"-qmp unix:{sock},server=on,wait=off -serial unix:{go},server=on,wait=off"
        env = dict(os.environ, QEMU_LOG=str(serial), QEMU_TIMEOUT=str(2 * limit + 120),
                   WCOS_EXTRA_UNITS=str(tmp / "payload"),
                   QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip())
        proc = subprocess.Popen([str(UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)
        qmp = port = None
        try:
            port = connect(go, proc)
            qmp = Qmp(sock)
            try:
                pictures(qmp, serial, proc, out, time.monotonic() + limit, placeholder)
            except (OSError, RuntimeError, ValueError) as e:
                print(f"  problem: {e}")
            guest_checks(port, serial, proc, time.monotonic() + limit)   # also without pictures: they say why
        except (OSError, RuntimeError, ValueError) as e:
            print(f"  problem: {e}")
        finally:
            try:
                proc.wait(60 if qmp and "WCOS-SYSTEMD-" in serial.read_text(errors="replace") else 0)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    qmp("quit") if qmp else proc.terminate()
                except (OSError, RuntimeError, ValueError):
                    proc.terminate()
            for s in (qmp, port):
                if s:
                    s.close()
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def verdict(out, placeholder=False):
    out = _assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    vst = os.lstat(out)
    if (stat.S_IMODE(vst.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")

    def load(name):
        return _read_regular_bytes(out / name, MAX_PPM_BYTES, label=name)

    log_bytes = _read_regular_bytes(out / "serial.log", MAX_LOG_BYTES, label="serial.log")
    log = log_bytes.decode("utf-8", errors="replace") if log_bytes is not None else ""
    problems = judge_placeholder(log, load("desktop.ppm")) if placeholder else \
        judge(log, load("desktop.ppm"), load("start.ppm"))
    problems += judge_guest(log)
    for p in problems:
        print(f"  problem: {p}")
    print(f"DESKTOP-{'PLACEHOLDER' if placeholder else 'SCREENSHOT'}: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Desktop image boot and screenshot test (Phase 3 exit 1).")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=600,
                    help="seconds to wait for the desktop, and again for the checks inside the guest (default 600)")
    ap.add_argument("--verdict-only", type=str, default=None, metavar="DIR")
    ap.add_argument("--placeholder", action="store_true", help="the image has the four-colour stand-in")
    args = ap.parse_args(argv)
    try:
        if args.timeout < 1 or args.timeout > MAX_TIMEOUT_SEC:
            raise ValueError(f"--timeout must be between 1 and {MAX_TIMEOUT_SEC}")
        if args.verdict_only is not None:
            vdir = _assert_safe_path(args.verdict_only, label="verdict-only")
            return verdict(vdir, args.placeholder)
        if args.image is None:
            print("SKIP: no image with a desktop session was given, so Phase 3 exit 1 is not shown")
            return 77
        img = _assert_safe_path(args.image, label="image")
        if img.exists() and not img.is_file():
            raise ValueError(f"image: not a regular file ({_scrub_pii(str(img))})")
        if not img.is_file() or not shutil.which("qemu-system-x86_64"):
            print(f"  problem: {_scrub_pii(str(img))} or qemu-system-x86_64 not found\nDESKTOP-SCREENSHOT: FAIL")
            return 1
        out = ROOT / "testing/results/desktop-screenshot" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        _assert_writable_dir(out, label="results directory")
        out.mkdir(parents=True, mode=0o700)
        boot(img.resolve(), out, args.timeout, args.placeholder)
        for ppm in out.glob("*.ppm"):
            try:
                raw_ppm = _read_regular_bytes(ppm, MAX_PPM_BYTES, label=ppm.name)
                if raw_ppm is not None:
                    _write_bytes_atomic_0600(ppm.with_suffix(".png"), png(*read_ppm(raw_ppm)), label=ppm.with_suffix(".png").name)
            except ValueError:
                pass  # judge() reports it
        print(f"DESKTOP-SCREENSHOT: pictures and logs in {out.relative_to(ROOT)}")
        return verdict(out, args.placeholder)
    except (ValueError, OSError) as exc:
        print(f"desktop_screenshot: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
