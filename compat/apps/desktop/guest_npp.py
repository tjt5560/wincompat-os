#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of npp_desktop_test.py: opens Notepad++ on the desktop image and proves how it is displayed. Run as root.

  wcos-npp check     the whole test, in step with the host over the second serial port
  wcos-npp open      start Notepad++ through wcos-run as wcos-user, and wait for its window
  wcos-npp prove     check the Notepad++ that is running now, however it was started
  wcos-npp gone      check that no Notepad++ process or window is left

The last three are for other tests to build on. Each check prints "NPP-GUEST: CHECK <name> PASS|FAIL - <detail>", and
the exit code is 1 if any failed.

A socket's other end is read from the app's own open connection (pidfd_getfd, then getpeername), because this kernel has
no UNIX_DIAG. So the result says which display each process is really connected to, not which one it was told about.
"""
import ctypes
import glob
import hashlib
import json
import os
import pathlib
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
import tty

USER, APP = "wcos-user", "wcos-app"
SOCKET = "/run/wcos-app-display/wayland-0"
# wcos-app-display binds this name and then renames it. A connection keeps reporting the name that was bound.
RESTRICTED = {SOCKET, SOCKET + ".new"}
HERE = pathlib.Path("/opt/wcos-npp")
EXE = "/opt/wcos/appdirs/notepadpp-x64/notepad++.exe"
WINTEXT = str(HERE / "wcos-wintext.exe")
TITLE = "npp-hello.txt - Notepad++"
TEXT = "Hello from Notepad++ on the WCOS desktop.\r\nSecond line.\r\n"
DISPLAY_VARS = ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XAUTHORITY")
CHECKS = ("files", "clean-start", "window", "text", "account", "environment", "wayland", "no-x11", "compositor",
          "close")
SYS_PIDFD_GETFD = 438
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_MAX_LOG_BYTES = 4 * 1024 * 1024
_MAX_MANIFEST_BYTES = 1 * 1024 * 1024


def _reject_json_constant(token):
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _assert_safe_path(path, label="path"):
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_paths(path)}")
    for cand in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if cand == pref or cand.startswith(pref + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_paths(path)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            anc_st = os.lstat(str(anc))
            if stat.S_ISLNK(anc_st.st_mode):
                raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_paths(anc)}")
            if not stat.S_ISDIR(anc_st.st_mode):
                raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(anc)}")
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(anc)}") from exc
    try:
        if stat.S_ISLNK(os.lstat(raw).st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_user_paths(path)}")
    except FileNotFoundError:
        pass
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(path)}") from exc
    return p


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)
_MAX_PINNED_BYTES = 512 * 1024 * 1024



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_paths_raw(text):
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_paths(text):
    return _scrub_user_paths_raw(_scrub_pct_tokens(str(text), _scrub_user_paths_raw))

_scrub_user_path = _scrub_user_paths


def _read_regular_bytes(path, label, max_bytes=_MAX_LOG_BYTES):
    p = _assert_safe_path(path, label)
    pre_st = os.lstat(str(p))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_paths(path)}")
    if (pre_st.st_mode & 0o444) == 0:
        raise PermissionError(f"{label}: file is unreadable")
    fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {path}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"{label}: file is unreadable")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks)


def _sha256_regular_file(path, label="pinned", max_bytes=_MAX_PINNED_BYTES):
    p = _assert_safe_path(path, label)
    pre_st = os.lstat(str(p))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_paths(path)}")
    if (pre_st.st_mode & 0o444) == 0:
        raise PermissionError(f"{label}: file is unreadable")
    h = hashlib.sha256()
    fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {path}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"{label}: file is unreadable")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


# --- what is really running ---

def peers(pid):
    """The other end of every open socket of a process: a path ("@name" for an abstract one) or "tcp:host:port"."""
    found = set()
    libc = ctypes.CDLL(None, use_errno=True)
    pidfd = os.pidfd_open(pid)
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                if not os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"):
                    continue
            except FileNotFoundError:
                continue                # closed since the listing
            copy = libc.syscall(SYS_PIDFD_GETFD, pidfd, int(fd), 0)
            if copy < 0:
                if ctypes.get_errno() == 9:     # EBADF: closed since the listing
                    continue
                raise OSError(ctypes.get_errno(), f"pidfd_getfd {pid} {fd}")
            with socket.socket(fileno=copy) as s:
                try:
                    name = s.getpeername()
                except OSError:
                    continue            # not connected
                if s.family in (socket.AF_INET, socket.AF_INET6):
                    found.add(f"tcp:{name[0]}:{name[1]}")
                elif s.family == socket.AF_UNIX and name:
                    found.add(os.fsdecode(name).replace("\0", "@"))
    finally:
        os.close(pidfd)
    return sorted(found)


def look(pid):
    """One process as this test sees it."""
    p = pathlib.Path("/proc", str(pid))
    env = dict(e.partition("=")[::2] for e in (p / "environ").read_bytes().decode(errors="replace").split("\0") if e)
    maps = (p / "maps").read_text(errors="replace")
    name = (p / "comm").read_text().strip()
    # Wine may read the program into memory instead of mapping the file, so its own process name counts too.
    argv0 = re.split(r"[/\\]", (p / "cmdline").read_bytes().split(b"\0")[0].decode(errors="replace"))[-1]
    return {"pid": pid, "name": name, "uid": p.stat().st_uid,
            "cgroup": (p / "cgroup").read_text().strip(),
            "npp": "/notepad++.exe" in maps or "notepad++.exe" in (name, argv0),
            "wayland": "/winewayland.so" in maps, "x11": "/winex11.so" in maps,
            "display": {k: env[k] for k in DISPLAY_VARS if k in env}, "peers": peers(pid)}


def app_processes():
    try:
        uid = pwd.getpwnam(APP).pw_uid
    except KeyError:
        return []
    found = []
    for p in glob.glob("/proc/[0-9]*"):
        try:
            if os.stat(p).st_uid == uid:
                found.append(look(int(p[6:])))
        except (FileNotFoundError, ProcessLookupError):
            pass                        # it ended while we looked
    return found


class Desktop:
    """Lists the windows the compositor has, the way a taskbar does, over the desktop's own socket."""
    MANAGER = "zwlr_foreign_toplevel_manager_v1"

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(path)
        self.buf, self.last, self.globals, self.windows, self.manager = b"", 2, {}, {}, None
        self.send(1, 1, struct.pack("=I", 2))                   # wl_display.get_registry
        self.sync()
        if self.MANAGER not in self.globals:
            raise RuntimeError("the compositor doesn't offer a window list")
        self.manager = self.last = self.last + 1
        raw = self.MANAGER.encode() + b"\0"
        self.send(2, 0, struct.pack("=II", self.globals[self.MANAGER], len(raw)) + raw + b"\0" * (-len(raw) % 4)
                  + struct.pack("=II", 1, self.manager))
        self.sync()

    def send(self, obj, op, body=b""):
        self.sock.sendall(struct.pack("=II", obj, (len(body) + 8) << 16 | op) + body)

    def read(self, n):
        while len(self.buf) < n:
            more = self.sock.recv(65536)
            if not more:
                raise RuntimeError("the compositor closed the connection")
            self.buf += more
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def sync(self):
        done = self.last = self.last + 1
        self.send(1, 0, struct.pack("=I", done))
        while True:
            obj, word = struct.unpack("=II", self.read(8))
            op, body = word & 0xffff, self.read((word >> 16) - 8)
            if obj == done:
                return
            if (obj, op) == (1, 0):
                raise RuntimeError(f"the compositor refused: {body[12:]!r}")
            if (obj, op) == (2, 0):                             # wl_registry.global
                name, n = struct.unpack_from("=II", body)
                self.globals[body[8:7 + n].decode()] = name
            elif obj == self.manager and op == 0:               # a window
                self.windows[struct.unpack("=I", body)[0]] = {"title": "", "app_id": ""}
            elif obj in self.windows and op in (0, 1):          # its title, its app ID
                n = struct.unpack_from("=I", body)[0]
                self.windows[obj][("title", "app_id")[op]] = body[4:3 + n].decode(errors="replace")


def desktop_windows(folder=None):
    folder = folder or f"/run/user/{pwd.getpwnam(USER).pw_uid}"
    paths = [p for p in glob.glob(folder + "/wayland-*") if not p.endswith(".lock")]
    if len(paths) != 1:
        raise RuntimeError(f"{len(paths)} desktop sockets in {folder}, expected 1")
    d = Desktop(paths[0])
    d.sock.close()
    return list(d.windows.values())


# --- verdicts: each returns a list of problems ---

def notepads(procs):
    return [p for p in procs if p["npp"]]


def judge_account(procs, uid):
    bad = [] if notepads(procs) else ["no Notepad++ process"]
    for p in notepads(procs):
        if p["uid"] != uid:
            bad.append(f"Notepad++ runs as uid {p['uid']}")
        if not re.fullmatch(r"0::/wcos\.slice/app-[a-z0-9_-]+\.scope", p["cgroup"]):
            bad.append(f"Notepad++ isn't in an app scope: {p['cgroup']}")
    return bad


def judge_environment(procs):
    bad = [] if notepads(procs) else ["no Notepad++ process"]
    bad += [f"Notepad++ has WAYLAND_DISPLAY={p['display'].get('WAYLAND_DISPLAY')!r}" for p in notepads(procs)
            if p["display"].get("WAYLAND_DISPLAY") != SOCKET]
    return bad + [f"{p['name']} has {k}={p['display'][k]}" for p in procs
                  for k in ("DISPLAY", "WAYLAND_SOCKET", "XAUTHORITY") if k in p["display"]]


def judge_wayland(procs):
    bad = [] if notepads(procs) else ["no Notepad++ process"]
    for p in notepads(procs):
        if not p["wayland"]:
            bad.append("Notepad++ hasn't loaded winewayland.so")
        if not RESTRICTED & set(p["peers"]):
            bad.append(f"Notepad++ isn't connected to the restricted socket: {p['peers']}")
    return bad + [f"{p['name']} is connected to the desktop's own socket: {a}" for p in procs for a in p["peers"]
                  if re.search(r"/run/user/.*wayland", a)]


def judge_no_x11(procs):
    """Another Wine process may try and drop the X11 driver at start-up, so that alone is only reported (see detail)."""
    bad = [] if notepads(procs) else ["no Notepad++ process"]
    bad += ["Notepad++ has loaded winex11.so" for p in notepads(procs) if p["x11"]]
    for p in procs:
        for a in p["peers"]:
            tcp = re.fullmatch(r"tcp:.*:(\d+)", a)
            if "X11-unix" in a or (tcp and 6000 <= int(tcp[1]) <= 6063):
                bad.append(f"{p['name']} is connected to an X server: {a}")
    return bad


def judge_window(text, rc):
    title = re.search(r"^WINTEXT title=(.*?)\r?$", text, re.M)
    bad = [] if rc == 0 else [f"the window check ended with {rc}: {text[-300:]!r}"]
    if not title or TITLE not in title[1]:
        bad.append(f"window title: {title[1] if title else None!r}")
    if not re.search(r"^WINTEXT class=Notepad\+\+\r?$", text, re.M):
        bad.append("the window's class isn't Notepad++")
    return bad


def judge_text(text):
    got = re.search(r"^WINTEXT scintilla=(.*?)\r?$", text, re.M)
    want = TEXT.replace("\r", "").replace("\n", "\\n")
    return [] if got and got[1] == want else [f"the editor shows {got[1][:120] if got else None!r}"]


def judge_compositor(windows):
    n = sum(TITLE in w["title"] for w in windows)
    return [] if n == 1 else [f"{n} Notepad++ windows on the desktop, expected 1: {json.dumps(windows, allow_nan=False)}"]


def judge_gone(procs, windows):
    bad = [f"Notepad++ is still running as {p['pid']}" for p in notepads(procs)]
    return bad + [f"the desktop still has {w['title']!r}" for w in windows if "Notepad++" in w["title"]]


# --- steps ---

def launch(out, *argv):
    """Start a Windows program the way the desktop session does: as wcos-user, through wcos-run, with no terminal."""
    who = pwd.getpwnam(USER)
    # Output goes to a file: Wine's background processes can keep a pipe open after the program has ended.
    safe_out = _assert_safe_path(out, "log_out")
    fd = os.open(str(safe_out), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        return subprocess.Popen(["/usr/bin/wcos-run", *argv], cwd="/", stdin=subprocess.DEVNULL, stdout=f, stderr=f,
                                user=who.pw_uid, group=who.pw_gid, extra_groups=os.getgrouplist(USER, who.pw_gid),
                                start_new_session=True,
                                env={"PATH": "/usr/bin:/bin", "HOME": who.pw_dir, "USER": USER, "LANG": "C.UTF-8"})


def wintext(name, *argv, limit=900):
    out = f"/run/wcos-npp-{name}.log"
    p = launch(out, WINTEXT, "--class", "Notepad++", *argv)
    try:
        rc = p.wait(limit)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = "timeout"
    return _read_regular_bytes(out, "wintext_log", max_bytes=_MAX_LOG_BYTES).decode("utf-8", errors="replace"), rc


def report(name, bad, detail="as expected"):
    line = ("; ".join(bad) or detail).replace("\n", " ").replace("\r", " ")
    print(f"NPP-GUEST: CHECK {name} {'FAIL' if bad else 'PASS'} - {line}", flush=True)
    return not bad


def tried(name, function):
    """Run one check. If it breaks, that is a failure of this check and the others still run."""
    try:
        got = function()
        return report(name, *(got if isinstance(got, tuple) else (got,)))
    except Exception as e:
        return report(name, [repr(e)])


def files(manifest_path=None):
    mp = HERE / "expected.json" if manifest_path is None else pathlib.Path(manifest_path)
    raw = _read_regular_bytes(mp, "expected.json", max_bytes=_MAX_MANIFEST_BYTES).decode("utf-8")
    want = json.loads(raw, parse_constant=_reject_json_constant, object_pairs_hook=_strict_json_pairs)
    if not isinstance(want, dict):
        raise ValueError("expected.json must be a JSON object")
    return [f"{path}: not the pinned file" for path, sha in want.items()
            if _sha256_regular_file(path, "pinned") != sha]


def open_notepad():
    launch("/run/wcos-npp-app.log", EXE, "-multiInst", "-nosession", "Z:\\opt\\wcos-npp\\npp-hello.txt")
    text, rc = wintext("window", TITLE, "600")
    ok = tried("window", lambda: judge_window(text, rc))
    if not ok:
        print(f"NPP-GUEST: launcher said: {_read_regular_bytes('/run/wcos-npp-app.log', 'launcher_log', max_bytes=_MAX_LOG_BYTES).decode('utf-8', errors='replace')[-600:]!r}")
    return tried("text", lambda: judge_text(text)) and ok


def prove():
    try:
        procs = app_processes()
    except Exception as e:
        procs = []
        print(f"NPP-GUEST: couldn't read the app processes: {e!r}", flush=True)
    for p in procs:
        print("NPP-GUEST: process " + json.dumps(p, allow_nan=False), flush=True)
    ok = [tried("account", lambda: judge_account(procs, pwd.getpwnam(APP).pw_uid)),
          tried("environment", lambda: judge_environment(procs)),
          tried("wayland", lambda: judge_wayland(procs)),
          tried("no-x11", lambda: (judge_no_x11(procs), "X11 driver still loaded in: "
                                   + (", ".join(p["name"] for p in procs if p["x11"]) or "no process")))]

    def compositor():
        windows = desktop_windows()
        return judge_compositor(windows), "windows on the desktop: " + json.dumps(windows, allow_nan=False)
    return all([*ok, tried("compositor", compositor)])


def gone(name="close", wait=30):
    for _ in range(wait):
        try:
            if not judge_gone(app_processes(), desktop_windows()):
                break
        except (OSError, RuntimeError):
            pass                        # the last try below reports it
        time.sleep(1)
    return tried(name, lambda: judge_gone(app_processes(), desktop_windows()))


class Host:
    """Waits for a word from the host on the second serial port."""

    def __init__(self, path="/dev/ttyS1"):
        self.fd = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            tty.setraw(self.fd)
        except BaseException:
            os.close(self.fd)
            self.fd = -1
            raise

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def wait(self, word, limit=3600):
        print(f"NPP-GUEST: waiting for {word}", flush=True)
        seen, end = b"", time.monotonic() + limit
        while time.monotonic() < end:
            if select.select([self.fd], [], [], 5)[0]:
                seen = (seen + os.read(self.fd, 64))[-64:]
            if word.encode() in seen:
                print(f"NPP-GUEST: got {word}", flush=True)
                return
        print(f"NPP-GUEST: the host never sent {word}", flush=True)


def check():
    try:
        host = Host()
    except OSError as exc:
        print(f"NPP-GUEST: serial channel unavailable: {_scrub_user_paths(exc)}", file=sys.stderr, flush=True)
        return False
    with host:
        host.wait("begin")
        ok = [tried("files", files),
              tried("clean-start", lambda: [f"already running: {p['name']}" for p in app_processes()])]
        ok += [open_notepad(), prove()]
        host.wait("close")
        try:
            text, rc = wintext("close", "--close", TITLE, "60")
            print(f"NPP-GUEST: asked the window to close: exit {rc}, {'closed=1' in text}", flush=True)
        except OSError as e:
            print(f"NPP-GUEST: couldn't ask the window to close: {_scrub_user_paths(e)}", flush=True)
        ok.append(gone() if all(ok) else report("close", ["not judged: an earlier check failed"]))
        print("NPP-GUEST: done", flush=True)
        return all(ok)


if __name__ == "__main__":
    steps = {"check": check, "open": open_notepad, "prove": prove, "gone": gone}
    if len(sys.argv) != 2 or sys.argv[1] not in steps:
        sys.exit(__doc__)
    try:
        sys.exit(0 if steps[sys.argv[1]]() else 1)
    except (OSError, ValueError) as exc:
        print(f"guest_npp: error: {_scrub_user_paths(exc)}", file=sys.stderr)
        sys.exit(2)
