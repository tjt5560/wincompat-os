#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/desktop_screenshot.py, for one test boot of the desktop image (DN-0002, DN-0003).

  wcos-desktop-check        as root: waits for "go" on the second serial port, runs every check, prints the results
  wine EXE                  stands in for Wine at the end of a real launch from the desktop session, as wcos-app, and
                            reports what a Windows app would find: its terminal, account, scope and display variables

Everything before that last step is the real launcher: wcos-run, sudo, the root helper, the scan and the app scope.
Each result is one line: "DESKTOP-GUEST: CHECK <name> PASS|FAIL - <detail>".
"""
import errno
import fcntl
import glob
import grp
import json
import math
import os
import pathlib
import pty
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import tty

USER, APP = "wcos-user", "wcos-app"
FOLDER = "/run/wcos-app-display"
SOCKET = FOLDER + "/wayland-0"
CONF = pathlib.Path("/etc/wcos/launcher.conf")
WORK = pathlib.Path("/run/wcos-desktop-test")     # the desktop session's copy of the launch output lands here
FAKE_WINE = "/usr/local/libexec/wcos-test/wine"
CHECKS = ("label", "session", "session-terminal", "groups", "socket-owner", "socket-folder", "desktop-socket", "x11",
          "terminal-app", "terminal-control")

MAX_PROC_BYTES = 1024 * 1024
MAX_PIPE_BYTES = 1024 * 1024
MAX_CONF_BYTES = 1024 * 1024
MAX_OUT_BYTES = 16 * 1024 * 1024
MAX_WAIT_SECONDS = 86_400

_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")
_USR_MERGE_DIRS = frozenset({"/bin", "/sbin", "/lib", "/lib64"})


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


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_virtual_fs(path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    if norm.startswith("/"):
        norm = "/" + norm.lstrip("/")
    return any(norm == p or norm.startswith(p + "/") for p in _VIRTUAL_PREFIXES)


def _assert_writable_dir(path, label="directory"):
    p = _assert_safe_path(path, label)
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label} is inaccessible: {_scrub_pii(str(p))}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} is not a directory: {_scrub_pii(str(p))}")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label} is read-only: {_scrub_pii(str(p))}")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY") and isinstance(getattr(vfs, "f_flag", None), int) and (vfs.f_flag & os.ST_RDONLY):
        raise PermissionError(f"{label} is on a read-only filesystem: {_scrub_pii(str(p))}")
    return p


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            raise


def _assert_safe_path(raw, label="path", *, allow_tty=False):
    s = os.fspath(raw)
    if not isinstance(s, str) or not s or not s.strip() or "\x00" in s or _has_control_chars(s):
        raise ValueError(f"{label} must be a non-empty path without whitespace-only, NUL, or control characters")
    p = pathlib.Path(s)
    if ".." in s.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label} must not contain '..' traversal: {_scrub_pii(repr(s))}")
    if allow_tty:
        if not (s == "/dev/tty" or s.startswith("/dev/tty") or s.startswith("/dev/pts/")):
            raise ValueError(f"{label} must be a /dev/tty* or /dev/pts/* device: {_scrub_pii(repr(s))}")
        if os.path.islink(s):
            raise ValueError(f"{label} must not be a symlink: {_scrub_pii(repr(s))}")
        return p
    abs_norm = os.path.normpath(os.path.abspath(s))
    if _is_virtual_fs(s) or _is_virtual_fs(abs_norm):
        raise ValueError(f"{label} must not point into /dev, /proc, or /sys: {_scrub_pii(repr(s))}")
    resolved = os.path.realpath(abs_norm)
    if _is_virtual_fs(resolved):
        raise ValueError(f"{label} resolves into /dev, /proc, or /sys: {_scrub_pii(repr(resolved))}")
    cur = pathlib.Path(abs_norm)
    for anc in cur.parents:
        anc_s = str(anc)
        if anc_s in ("", "/", "."):
            continue
        try:
            ast = os.lstat(anc_s)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label} has non-directory ancestor: {_scrub_pii(repr(anc_s))}") from exc
        if stat.S_ISLNK(ast.st_mode) and anc_s not in _USR_MERGE_DIRS:
            raise ValueError(f"{label} must not traverse a symlink: {_scrub_pii(repr(anc_s))}")
        if not stat.S_ISLNK(ast.st_mode) and not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label} has non-directory ancestor: {_scrub_pii(repr(anc_s))}")
    try:
        st = os.lstat(str(cur))
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label} has non-directory ancestor: {_scrub_pii(repr(str(cur)))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) and str(cur) not in _USR_MERGE_DIRS:
            raise ValueError(f"{label} must not be a symlink: {_scrub_pii(repr(str(cur)))}")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label} must not be a special file: {_scrub_pii(repr(str(cur)))}")
    return p


def _read_regular_text(path, max_bytes, label="file"):
    p = _assert_safe_path(path, label)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(p, flags)
    except OSError as exc:
        raise OSError(exc.errno, f"{label} unreadable: {_scrub_pii(str(p))}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} is not a regular file: {_scrub_pii(str(p))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label} has no read permission bits: {_scrub_pii(str(p))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} bytes: {_scrub_pii(str(p))}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} bytes: {_scrub_pii(str(p))}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _read_proc_bytes(path, max_bytes=MAX_PROC_BYTES):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
    )
    try:
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{path} exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_text(path, content, mode=0o600):
    p = _assert_safe_path(path, "output path")
    _assert_writable_dir(p.parent, "output parent")
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"output path is not a regular file: {_scrub_pii(str(p))}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    tmp_name = str(p.parent / f".{p.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    fd = os.open(tmp_name, flags, 0o600)
    try:
        _best_effort_fchmod(fd, mode)
        data = content.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write")
            written += n
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_name, p)


def _strict_json_loads(text):
    if not isinstance(text, str) or len(text.encode("utf-8", errors="replace")) > MAX_PIPE_BYTES:
        raise ValueError("JSON payload invalid or exceeds size cap")

    def _no_dups(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    def _no_nan(constant):
        raise ValueError(f"non-finite JSON constant: {constant!r}")

    return json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_nan)


def attempt(action):
    """"ok", or the name of the error."""
    try:
        action()
        return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))


def tty_nr(pid="self"):
    if pid != "self":
        if isinstance(pid, bool):
            raise ValueError("pid must not be bool")
        pid_s = str(pid)
        if not pid_s.isdigit() or int(pid_s) <= 0:
            raise ValueError(f"invalid pid: {pid!r}")
    else:
        pid_s = "self"
    raw = _read_proc_bytes(f"/proc/{pid_s}/stat", MAX_PROC_BYTES).decode("utf-8", errors="replace")
    return int(raw.rsplit(")", 1)[1].split()[4])


def type_into(path):
    """Try to type one character into a terminal that belongs to someone else, or to us."""
    _assert_safe_path(path, "tty path", allow_tty=True)
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, termios.TIOCSTI, b"\n")
    finally:
        os.close(fd)


def terminal_state():
    """What this process can do with a terminal. The app and the control case both use this."""
    fds = [fd for fd in sorted(int(f) for f in os.listdir("/proc/self/fd") if f.isdigit()) if os.isatty(fd)]
    return {"dev_tty": attempt(lambda: os.close(os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC))),
            "type_dev_tty": attempt(lambda: type_into("/dev/tty")),
            "type_tty1": attempt(lambda: type_into("/dev/tty1")),
            "tty_nr": tty_nr(), "tty_fds": fds}


def app_report():
    cg = _read_proc_bytes("/proc/self/cgroup", MAX_PROC_BYTES).decode("utf-8", errors="replace").strip()
    return dict(terminal_state(), uid=os.getuid(), cgroup=cg,
                display={k: os.environ[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET") if k in os.environ})


def on_scratch_terminal():
    """The same probe on a terminal of our own, where typing works. It shows that the probe can tell the difference."""
    master, slave = pty.openpty()
    back, report = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            os.write(report, json.dumps(terminal_state(), allow_nan=False).encode("utf-8"))
        finally:
            os._exit(0)
    os.close(report)
    os.close(slave)
    with os.fdopen(back, "rb") as f:
        data = f.read(MAX_PIPE_BYTES + 1)
    os.waitpid(pid, 0)
    os.close(master)
    if len(data) > MAX_PIPE_BYTES:
        raise ValueError("scratch terminal probe output exceeded cap")
    return _strict_json_loads(data.decode("utf-8", errors="replace"))


def judge_app(r, app_uid):
    if not isinstance(r, dict):
        return ["malformed app report (not a dict)"]
    if isinstance(app_uid, bool) or not isinstance(app_uid, int) or app_uid < 0:
        raise ValueError(f"invalid app_uid: {app_uid!r}")
    bad = []
    if r.get("uid") != app_uid:
        bad.append(f"runs as uid {r.get('uid')}")
    cg = r.get("cgroup", "")
    if not isinstance(cg, str) or not cg.startswith("0::/wcos.slice/app-"):
        bad.append(f"isn't in an app scope: {cg}")
    if r.get("dev_tty") != "ENXIO" or r.get("type_dev_tty") != "ENXIO":
        bad.append(f"/dev/tty: open {r.get('dev_tty')}, typing {r.get('type_dev_tty')}, expected ENXIO")
    if r.get("tty_nr") or r.get("tty_fds"):
        bad.append(f"has a terminal: tty_nr {r.get('tty_nr')}, open terminals {r.get('tty_fds')}")
    if r.get("type_tty1") not in ("EACCES", "EPERM"):
        bad.append(f"tty1: {r.get('type_tty1')}, expected EACCES")
    # The restricted socket is the only display an app may ever be told about. Today it gets none.
    disp = r.get("display")
    if not isinstance(disp, dict):
        bad.append(f"malformed display map: {disp!r}")
    else:
        bad += [f"was given {k}={v}" for k, v in disp.items() if (k, v) != ("WAYLAND_DISPLAY", SOCKET)]
    return bad


def judge_control(r, typing_allowed):
    if not isinstance(r, dict):
        return ["malformed control report (not a dict)"]
    bad = []
    if r.get("dev_tty") != "ok" or not r.get("tty_nr") or not r.get("tty_fds"):
        bad.append(f"the probe missed a real terminal: {json.dumps(r, allow_nan=False)}")
    if typing_allowed and r.get("type_dev_tty") != "ok":
        bad.append(f"typing failed where it should work: {r.get('type_dev_tty')}")
    return bad


def typing_allowed():
    """dev.tty.legacy_tiocsti: once the kernel turns this off, no process can type into a terminal this way."""
    try:
        return _read_proc_bytes("/proc/sys/dev/tty/legacy_tiocsti", 64).decode("utf-8", errors="replace").strip() != "0"
    except OSError:
        return True


def as_user(name, function):
    """function() in a child that has switched to that account. Returns its JSON-able result."""
    account = pwd.getpwnam(name)
    back, out = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.initgroups(name, account.pw_gid)
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            os.chdir("/")
            os.write(out, json.dumps(function(), allow_nan=False).encode("utf-8"))
        except BaseException as e:  # noqa: B902 - the parent has to hear about anything
            os.write(out, json.dumps({"error": repr(e)}, allow_nan=False).encode("utf-8"))
        finally:
            os._exit(0)
    os.close(out)
    with os.fdopen(back, "rb") as f:
        data = f.read(MAX_PIPE_BYTES + 1)
    os.waitpid(pid, 0)
    if len(data) > MAX_PIPE_BYTES:
        return {"error": "child output exceeded size cap"}
    return _strict_json_loads(data.decode("utf-8", errors="replace"))


def connect(address):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(address)


def x11(address):
    """"accepted" or "refused" from the X server itself, or the error from the socket."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(60)            # labwc starts Xwayland at the first connection
            s.connect(address)
            s.sendall(struct.pack("<BxHHHHxx", 0x6C, 11, 0, 0, 0))
            reply = s.recv(1)
            return {b"\1": "accepted", b"\0": "refused", b"\2": "refused"}.get(reply, f"closed ({reply!r})")
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))


def folder_attempts(folder=FOLDER, sock=SOCKET):
    """Everything wcos-app must not be able to do in the folder, and the one thing it must."""
    new = f"{folder}/test-{os.getuid()}"
    return {"connect": attempt(lambda: connect(sock)),
            "list": attempt(lambda: os.listdir(folder)),
            "add": attempt(lambda: os.close(os.open(new, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600))),
            "replace": attempt(lambda: os.rename(sock, new)),
            "delete": attempt(lambda: os.unlink(sock)),
            "chmod": attempt(lambda: os.chmod(folder, 0o777))}


def folder_control(folder=FOLDER):
    """The folder's owner can add and delete, so a refusal above is about the account."""
    new = f"{folder}/test-{os.getuid()}"

    def add():
        os.close(os.open(new, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600))
    return {"add": attempt(add), "delete": attempt(lambda: os.unlink(new))}


def judge_folder(app, owner):
    bad = [f"wcos-app can't connect: {app['connect']}"] if app["connect"] != "ok" else []
    bad += [f"wcos-app {what}: {app[what]}, expected a refusal"
            for what in ("list", "add", "replace", "delete", "chmod") if app[what] not in ("EACCES", "EPERM")]
    bad += [f"control: the owner can't {what}: {r}" for what, r in owner.items() if r != "ok"]
    return bad


def processes():
    """{pid: (parent, uid, command line)}"""
    found = {}
    for p in glob.glob("/proc/[0-9]*"):
        try:
            status = _read_proc_bytes(os.path.join(p, "status"), MAX_PROC_BYTES).decode("utf-8", errors="replace")
            args = _read_proc_bytes(os.path.join(p, "cmdline"), MAX_PROC_BYTES).split(b"\0")
        except OSError:
            continue
        field = {k: v.split() for k, _, v in (ln.partition(":") for ln in status.splitlines())}
        words = [a.decode(errors="replace") for a in args if a]
        if "PPid" in field and "Uid" in field and len(field["Uid"]) >= 2:
            found[int(p[6:])] = (int(field["PPid"][0]), int(field["Uid"][1]), words)
    return found


def family(procs, top):
    inside = {top}
    while True:
        more = {pid for pid, (parent, _, _) in procs.items() if parent in inside} - inside
        if not more:
            return inside
        inside |= more


def run(*argv, limit=60):
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=limit).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def find_labwc(procs):
    return [pid for pid, (_, _, args) in procs.items() if args and os.path.basename(args[0]) == "labwc"]


def check_label():
    label = run("findmnt", "-n", "-o", "LABEL", "/")
    return [] if label == "WCOS-TEST-ONLY" else [f"the root filesystem's label is {label!r}"]


def check_session():
    uid, procs = pwd.getpwnam(USER).pw_uid, processes()
    labwc = find_labwc(procs)
    if len(labwc) != 1:
        return [f"{len(labwc)} labwc processes, expected 1"]
    members = family(procs, labwc[0])
    wrong = [f"{' '.join(procs[p][2])[:80]} runs as uid {procs[p][1]}" for p in members if procs[p][1] != uid]
    if not any("wcos-desktop-session" in " ".join(procs[p][2]) for p in members):
        wrong.append("the session start script isn't running under labwc")
    states = []
    for line in run("loginctl", "list-sessions", "--no-legend").splitlines():
        shown = run("loginctl", "show-session", line.split()[0], "-p", "Name", "-p", "Seat", "-p", "Active")
        states.append(dict(s.partition("=")[::2] for s in shown.splitlines()))
    if {"Name": USER, "Seat": "seat0", "Active": "yes"} not in states:
        wrong.append(f"no active session for {USER} on seat0: {states}")
    return wrong


def check_session_terminal():
    procs = processes()
    labwc = find_labwc(procs)
    if not labwc:
        return ["labwc isn't running"]
    return [f"{' '.join(procs[p][2])[:80]} has a controlling terminal" for p in family(procs, labwc[0])
            if os.path.exists(f"/proc/{p}") and tty_nr(p)]


def check_groups():
    account = pwd.getpwnam(USER)
    names = {grp.getgrgid(g).gr_name for g in os.getgrouplist(USER, account.pw_gid)}
    return [f"{USER} is in {g}" for g in ("input", "render", "sudo", "tty", "video") if g in names]


def check_socket_owner():
    bad = []
    for path, kind, mode in ((FOLDER, stat.S_ISDIR, 0o2710), (SOCKET, stat.S_ISSOCK, 0o660)):
        try:
            s = os.lstat(path)
        except OSError as e:
            bad.append(str(e))
            continue
        want = (True, mode, pwd.getpwnam(USER).pw_uid, grp.getgrnam(APP).gr_gid)
        got = (kind(s.st_mode), stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid)
        if got != want:
            bad.append(f"{path}: mode {got[1]:o} owner {got[2]}:{got[3]}, expected {mode:o} {want[2]}:{want[3]}")
    return bad


def check_socket_folder():
    owner = as_user(USER, folder_control)
    app = as_user(APP, folder_attempts)
    return [r["error"] for r in (owner, app) if "error" in r] or judge_folder(app, owner)


def check_desktop_socket():
    found = [p for p in glob.glob(f"/run/user/{pwd.getpwnam(USER).pw_uid}/wayland-*") if not p.endswith(".lock")]
    if not found:
        return ["labwc's own socket wasn't found"]
    bad = []
    for path in found:
        app, owner = (as_user(who, lambda: attempt(lambda: connect(path))) for who in (APP, USER))
        if app not in ("EACCES", "EPERM") or owner != "ok":
            bad.append(f"{path}: wcos-app {app}, control as {USER} {owner}")
    return bad


def check_x11():
    found = sorted(glob.glob("/tmp/.X11-unix/X*"))
    if not found:
        return ["labwc's X11 socket wasn't found"]
    bad = []
    for address in found + ["\0" + p for p in found]:
        shown = address.replace("\0", "@")
        owner, app = (as_user(who, lambda: x11(address)) for who in (USER, APP))
        if address[0] == "\0" and owner == app == "ECONNREFUSED":
            continue                    # no abstract socket at all, which is fine
        if app not in ("refused", "EACCES", "EPERM") or owner != "accepted":
            bad.append(f"{shown}: wcos-app {app}, control as {USER} {owner}")
    return bad


def check_terminal_app():
    """Ask the desktop session to open an app through the launcher, with the probe in Wine's place."""
    before = _read_regular_text(CONF, MAX_CONF_BYTES, "launcher.conf")
    conf_mode = stat.S_IMODE(os.lstat(CONF).st_mode)
    try:
        _atomic_write_text(CONF, before + f'\nwine = "{FAKE_WINE}"\n', mode=conf_mode)
        _atomic_write_text(WORK / "start", "", mode=0o600)
        for _ in range(600):
            if (WORK / "rc").exists():
                break
            time.sleep(1)
        else:
            return ["the desktop session never finished the launch"]
    finally:
        _atomic_write_text(CONF, before, mode=conf_mode)
    out = _read_regular_text(WORK / "out", MAX_OUT_BYTES, "launch output")
    lines = [ln.partition("DESKTOP-APP: ")[2] for ln in out.splitlines() if ln.startswith("DESKTOP-APP: ")]
    if len(lines) != 1:
        rc_text = _read_regular_text(WORK / "rc", 256, "launch rc").strip()
        return [f"the launch failed with exit {rc_text}: {out[-300:]}"]
    return judge_app(_strict_json_loads(lines[0]), pwd.getpwnam(APP).pw_uid)


def check_terminal_control():
    r = as_user(APP, on_scratch_terminal)
    return [r["error"]] if "error" in r else judge_control(r, typing_allowed())


def wait_for_go(path="/dev/ttyS1", limit=3600):
    if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(limit) or not (0 <= limit <= MAX_WAIT_SECONDS):
        raise ValueError(f"limit must be 0..{MAX_WAIT_SECONDS}, got {limit!r}")
    _assert_safe_path(path, "serial device", allow_tty=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        tty.setraw(fd)
        seen, end = b"", time.monotonic() + limit
        while b"go" not in seen and time.monotonic() < end:
            if select.select([fd], [], [], 5)[0]:
                seen = (seen + os.read(fd, 64))[-64:]
        return b"go" in seen
    finally:
        os.close(fd)


def main(argv=None):
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if os.path.basename(sys.argv[0]) == "wine":
        if args == ["--version"]:      # the launcher matches its prefix template to this
            os.execv("/usr/bin/wine", ["/usr/bin/wine", "--version"])
        print("DESKTOP-APP: " + json.dumps(app_report(), allow_nan=False), flush=True)
        return 0
    if args:
        print("usage: guest_desktop.py (takes no arguments unless invoked as 'wine')", file=sys.stderr)
        return 2
    _assert_safe_path(WORK, "work dir")
    WORK.mkdir(mode=0o700, exist_ok=True)
    os.chown(WORK, pwd.getpwnam(USER).pw_uid, -1)
    print("DESKTOP-GUEST: waiting", flush=True)
    print(f"DESKTOP-GUEST: {'go' if wait_for_go() else 'never told to go'}", flush=True)
    print(f"DESKTOP-GUEST: typing into terminals is {'on' if typing_allowed() else 'off'} in this kernel", flush=True)
    for name in CHECKS:
        try:
            bad = globals()["check_" + name.replace("-", "_")]()
        except Exception as e:  # one broken check must not hide the others
            bad = [_scrub_pii(repr(e))]
        detail = "; ".join(bad).replace("\n", " ") or "as expected"
        print(f"DESKTOP-GUEST: CHECK {name} {'FAIL' if bad else 'PASS'} - {detail}", flush=True)
    print("DESKTOP-GUEST: done", flush=True)
    return 0


def cli(argv=None) -> int:
    try:
        return main(argv)
    except (ValueError, OSError, KeyError) as exc:
        print(f"guest_desktop: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
