#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 3 exit 5: the desktop shell shows no ads (Shell M1 P11) and makes no network requests (P12).

    python3 testing/smoke/shell_quiet.py --scan-only          the text in the shell's source and labwc menu
    python3 testing/smoke/shell_quiet.py [--bin PATH]         that, then the real shell in a headless labwc session

P12: the whole session (message bus, labwc, start script, shell and everything they start) runs under a seccomp filter
that reports every attempt to open a network socket and refuses it, so a request that lasts a millisecond is caught too.
It opens Start, types a search, opens a window and then watches for --idle seconds.
P11: every string in the source and everything the shell exposes to a screen reader is checked for ad wording and web
addresses. Pictures are saved for a person to look at, because P11 also asks for that.

Not covered: a timer that fires later than the watch lasts, and a request made for the shell by a system service (the
session has no system bus here). Exit 0 pass, 1 fail, 77 the shell or a tool is missing, which is never a pass.
"""
import argparse
import ctypes
import errno
import fcntl
import json
import os
import pathlib
import re
import select
import shutil
import signal
import socket
import stat

MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_PROC_BYTES = 256 * 1024
MAX_IDLE_SECONDS = 3600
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
    return any(norm == pref or norm.startswith(pref + "/") for pref in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in raw.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(p))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {_scrub_pii(str(p))}")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(p))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(p))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {_scrub_pii(str(resolved))}")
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


def _strict_json_loads(raw: str):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok: str):
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _read_regular_text(path: pathlib.Path, max_bytes: int = MAX_SOURCE_BYTES, label: str = "source") -> str:
    path = _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(path))})")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: {_scrub_pii(str(path))} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: {_scrub_pii(str(path))} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8")
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import shell_session as session  # noqa: E402
from shell_session import BINARY, ROOT, SESSION, SOURCE  # noqa: E402

# The Start menu's optional "Recommended" section isn't an ad: P4 and P5 cover it, so that word isn't here.
AD = re.compile(r"\b(ads?|advert\w*|sponsor\w*|promot\w+|suggested|tips?|did you know|upgrade|premium|subscri\w+|"
                r"special offers?|deals?|buy|discount\w*|free trial|get more|try (?:it|now|our)|rate (?:us|this)|"
                r"donat\w+|what's new)\b", re.I)
WEB = re.compile(r"\b(?:https?|wss?)://|\bwww\.", re.I)
RUST = re.compile(r'//[^\n]*|/\*.*?\*/|b?r(#*)"(?P<raw>.*?)"\1|"(?P<text>(?:[^"\\]|\\.)*)"|'
                  r"'(?:\\.[^']*|[^'\\])'", re.S)


def ad_words(texts):
    return [f"{m[0]!r} in {t.strip()[:100]!r}" for t in texts for m in (AD.search(t) or WEB.search(t),) if m]


def rust_strings(source):
    return [s for m in RUST.finditer(source) for s in (m["raw"] or m["text"],) if s]


def scan_source():
    files = sorted(SOURCE.rglob("*.rs"))
    texts = [(f, s) for f in files for s in rust_strings(_read_regular_text(f, MAX_SOURCE_BYTES, label=f.name))]
    menu = SESSION / "labwc/menu.xml"
    texts += [(menu, s) for s in re.findall(r'label="([^"]*)"', _read_regular_text(menu, MAX_SOURCE_BYTES, label="menu.xml"))]
    problems = [f"{f.relative_to(ROOT)}: {p}" for f, s in texts for p in ad_words([s])]
    if not any(s == "Start" for _, s in texts):
        problems.append("the scan didn't even find the word Start, so it isn't reading the shell's text")
    print(f"  text: {len(texts)} strings in {len(files)} source files and the labwc menu")
    return problems


# --- the network guard (x86-64) -------------------------------------------------------------------------------------
SYS_SOCKET, SYS_SECCOMP, SYS_IO_URING_SETUP, X86_64 = 41, 317, 425, 0xC000003E
RECV, SEND = 0xC0502100, 0xC0182101         # SECCOMP_IOCTL_NOTIF_RECV and _SEND
FAMILIES = {2: "IPv4", 10: "IPv6", 17: "raw packet"}


def install_filter():
    """Report socket() for anything but local (AF_UNIX) and kernel (AF_NETLINK) sockets. Returns the listener."""
    allow, report = 0x7FFF0000, 0x7FC00000
    load, equal, at_least, ret = 0x20, 0x15, 0x35, 0x06
    program = [(load, 0, 0, 4), (equal, 0, 9, X86_64),              # another ABI has other numbers: report it
               (load, 0, 0, 0), (at_least, 7, 0, 0x40000000), (equal, 6, 0, SYS_IO_URING_SETUP),
               (equal, 0, 3, SYS_SOCKET), (load, 0, 0, 16), (equal, 1, 0, socket.AF_UNIX),
               (equal, 0, 2, socket.AF_NETLINK), (ret, 0, 0, allow), (ret, 0, 0, allow), (ret, 0, 0, report)]
    code = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *op) for op in program))

    class Program(ctypes.Structure):
        _fields_ = [("count", ctypes.c_ushort), ("code", ctypes.c_void_p)]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0):          # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "no_new_privs")
    fd = libc.syscall(SYS_SECCOMP, 1, 8, ctypes.byref(Program(len(program), ctypes.addressof(code))))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "seccomp")
    return fd


def describe(nr, arch, family):
    if arch != X86_64 or nr >= 0x40000000:
        return "a system call from another ABI"
    if nr == SYS_IO_URING_SETUP:
        return "io_uring, which could open sockets unseen"
    return f"{FAMILIES.get(family, f'family {family}')} socket"


def guarded(argv, env=None, limit=180):
    """Run argv under the guard. Returns (exit code, [what each attempt was]); 124 means it ran out of time."""
    ours, theirs = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            fd = install_filter()
            socket.send_fds(theirs, [b"x"], [fd])
            os.close(fd)
            os.execvpe(argv[0], argv, env or os.environ)
        except BaseException as e:  # noqa: B902 - the child must never return into the caller
            print(f"guard: {e!r}", file=sys.stderr, flush=True)
        os._exit(125)
    theirs.close()
    _, fds, _, _ = socket.recv_fds(ours, 1, 1)
    ours.close()
    attempts, code, end = [], None, time.monotonic() + limit
    if fds:
        poll = select.poll()
        poll.register(fds[0], select.POLLIN)
    while code is None:
        if fds and poll.poll(100):
            note = bytearray(80)
            try:
                fcntl.ioctl(fds[0], RECV, note)
                number, caller, _, nr, arch, _, family = struct.unpack_from("=QIIiIQQ", note)
                try:
                    with open(f"/proc/{caller}/cmdline", "rb") as cf:
                        words = cf.read(MAX_PROC_BYTES).split(b"\0")
                    who = b" ".join(words).decode(errors="replace")
                except OSError:
                    who = f"process {caller}"
                attempts.append(f"{describe(nr, arch & 0xFFFFFFFF, family & 0xFFFFFFFF)} by {who.strip()[:120]}")
                refusal = errno.ENOSYS if nr != SYS_SOCKET else errno.ENETUNREACH
                fcntl.ioctl(fds[0], SEND, struct.pack("=QqiI", number, 0, -refusal, 0))
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.EINTR):      # ENOENT: the caller has gone
                    raise
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            code = os.waitstatus_to_exitcode(status)
        elif time.monotonic() > end:
            os.killpg(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            code = 124
    try:
        os.killpg(pid, signal.SIGKILL)       # anything the session left behind
    except ProcessLookupError:
        pass
    for fd in fds:
        os.close(fd)
    return code, attempts


# --- inside the guard -----------------------------------------------------------------------------------------------
READ_TEXT = """
import json, sys, pyatspi
out = []
def walk(node, depth=0):
    if node is None or depth > 14: return
    out.extend(t for t in (node.name, node.description) if t)
    try: out.append(node.queryText().getText(0, node.queryText().characterCount))
    except Exception: pass
    for child in node: walk(child, depth + 1)
for app in pyatspi.Registry.getDesktop(0):
    if app is not None and app.name == sys.argv[1]: walk(app)
json.dump(out, sys.stdout)
"""


def inside(binary, out, idle):
    """Runs the session. Everything started here is under the guard."""
    problems = []

    def look(state, must_have):
        time.sleep(1)
        r = subprocess.run([sys.executable, "-c", READ_TEXT, binary.name], env=desk.env, capture_output=True,
                           text=True, timeout=30)
        texts = _strict_json_loads(r.stdout) if r.returncode == 0 and r.stdout else []
        if shutil.which("grim"):
            desk.run("grim", out / f"{state}.png")
        if must_have not in texts:
            problems.append(f"{state}: {must_have!r} isn't in the shell's text: {texts[:12]} {r.stderr[-200:]}")
        problems.extend(f"{state}: {p}" for p in ad_words(texts))
        print(f"  {state}: read {len(texts)} texts", flush=True)
    try:
        with session.Session(binary, out) as desk:
            desk.ready()
            look("taskbar", "Start")
            desk.open_start()
            look("start", "Search apps")
            # The keyboard exists only while wtype runs, so give the shell a moment to notice it before typing.
            desk.run("wtype", "-s", "1000", "weather")
            look("search", "weather")
            desk.run("wtype", "-s", "500", "-k", "Escape")
            desk.open_window("Quiet check")
            time.sleep(2)
            look("window", "Quiet check")
            time.sleep(idle)
            if desk.labwc.poll() is not None:
                problems.append("the session ended while it was being watched")
    except (OSError, StopIteration, ValueError, subprocess.SubprocessError) as e:
        problems.append(repr(e))
    for p in problems:
        print(f"  problem: {p}", flush=True)
    return 1 if problems else 0


def missing():
    r = subprocess.run([sys.executable, "-c", "import pyatspi"], capture_output=True)
    return session.missing("wtype") + (["python3-pyatspi"] if r.returncode else [])


def live(binary, out, idle):
    # A guard that sees nothing would pass everything, so first show that it catches a name lookup.
    _, seen = guarded([sys.executable, "-c", "import socket\ntry: socket.getaddrinfo('wcos.invalid', 80)\n"
                       "except OSError: pass"], limit=60)
    if not seen:
        return ["control: the guard missed a name lookup, so nothing it says counts"]
    code, attempts = guarded([sys.executable, os.path.abspath(__file__), "--inside", str(binary), "--out", str(out),
                              "--idle", str(idle)], limit=idle + 180)
    problems = [f"tried to open {a}" for a in dict.fromkeys(attempts)]
    print(f"  network: {len(attempts)} attempts in the session; the control lookup made {len(seen)}")
    if code:
        problems.append("the session check failed, see above" if code == 1 else f"the session check ended with {code}")
    return problems


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Phase 3 exit 5: no ads and no network requests by the shell.")
    ap.add_argument("--bin", type=str, default=str(os.environ.get("WCOS_SHELL_BIN", BINARY)))
    ap.add_argument("--scan-only", action="store_true")
    ap.add_argument("--idle", type=int, default=30, help="seconds to watch the idle desktop (default 30)")
    ap.add_argument("--out", type=str, default=None)
    ap.add_argument("--inside", type=str, default=None, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.idle < 0 or args.idle > MAX_IDLE_SECONDS:
        print(f"shell_quiet: ERROR --idle must be between 0 and {MAX_IDLE_SECONDS}", file=sys.stderr)
        return 2
    try:
        args.bin = _assert_safe_path(args.bin, label="--bin")
        if args.out is not None:
            args.out = _assert_safe_path(args.out, label="--out")
        if args.inside is not None:
            args.inside = _assert_safe_path(args.inside, label="--inside")
    except ValueError as exc:
        print(f"shell_quiet: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2
    if args.inside:
        try:
            return inside(args.inside, args.out, args.idle)
        except (ValueError, OSError) as exc:
            print(f"shell_quiet: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
            return 2
    if not SOURCE.is_dir():
        print("SKIP: shell/native/src isn't in this checkout, so P11 and P12 are not shown")
        return 77
    try:
        problems = scan_source()
        if not args.scan_only and not problems:
            if args.bin.exists() and not args.bin.is_file():
                raise ValueError(f"--bin: not a regular file ({_scrub_pii(str(args.bin))})")
            lacks = missing() + ([] if os.access(args.bin, os.X_OK) else [f"a built shell at {_scrub_pii(str(args.bin))}"])
            if lacks:
                print(f"SKIP: missing {', '.join(lacks)}, so P12 and the live half of P11 are not shown")
                return 77
            out = args.out or ROOT / "testing/results/shell-quiet" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
            _assert_writable_dir(out, label="--out")
            out.mkdir(parents=True, exist_ok=True, mode=0o700)
            problems = live(args.bin.resolve(), out, args.idle)
            print(f"  pictures for a person to check: {os.path.relpath(out, ROOT)}")
    except (ValueError, OSError) as exc:
        print(f"shell_quiet: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"  problem: {p}")
    print(f"SHELL-QUIET{'-TEXT' if args.scan_only else ''}: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
