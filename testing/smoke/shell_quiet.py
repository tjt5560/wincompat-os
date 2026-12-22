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
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "shell/native/src"
SESSION = ROOT / "shell/session"
BINARY = ROOT / "shell/native/target/release/wcos-shell"
INSTALLED = "/usr/libexec/wcos/wcos-shell"
TOOLS = ("labwc", "dbus-daemon", "wtype")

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
    texts = [(f, s) for f in files for s in rust_strings(f.read_text())]
    menu = SESSION / "labwc/menu.xml"
    texts += [(menu, s) for s in re.findall(r'label="([^"]*)"', menu.read_text())]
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
                    words = pathlib.Path(f"/proc/{caller}/cmdline").read_bytes().split(b"\0")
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
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-quiet-"))
    problems, procs, log = [], [], out / "session.log"
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")}
    env.update(HOME=str(tmp), XDG_RUNTIME_DIR=str(tmp), XDG_CONFIG_HOME=str(tmp / "config"), WLR_BACKENDS="headless",
               WLR_LIBINPUT_NO_DEVICES="1", WLR_RENDERER="pixman", GSK_RENDERER="cairo", WCOS_SHELL_CMD=str(binary),
               WCOS_APP_DISPLAY_CMD="/bin/true", DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={tmp}/no-system-bus")

    def wait(pattern, limit=20):
        for _ in range(limit * 10):
            if re.search(pattern, log.read_text(errors="replace"), re.M):
                return True
            time.sleep(0.1)
        problems.append(f"never saw {pattern} in the session's output")
        return False

    def look(state, must_have):
        time.sleep(1)
        r = subprocess.run([sys.executable, "-c", READ_TEXT, pathlib.Path(binary).name], env=env, capture_output=True,
                           text=True, timeout=30)
        texts = json.loads(r.stdout) if r.returncode == 0 and r.stdout else []
        if shutil.which("grim"):
            subprocess.run(["grim", str(out / f"{state}.png")], env=env, capture_output=True, timeout=30)
        if must_have not in texts:
            problems.append(f"{state}: {must_have!r} isn't in the shell's text: {texts[:12]} {r.stderr[-200:]}")
        problems.extend(f"{state}: {p}" for p in ad_words(texts))
        print(f"  {state}: read {len(texts)} texts", flush=True)
    try:
        bus = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address=1"], env=env, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        procs.append(bus)
        env["DBUS_SESSION_BUS_ADDRESS"] = bus.stdout.readline().strip()
        shutil.copytree(SESSION / "labwc", tmp / "labwc")
        with open(log, "w") as f:
            labwc = subprocess.Popen(["labwc", "-C", str(tmp / "labwc"), "-S", str(SESSION / "wcos-desktop-session")],
                                     env=env, stdout=f, stderr=subprocess.STDOUT)
        procs.append(labwc)
        if wait(r"^WCOS-SHELL-READY \d+ \d+ \d+ \d+\s*$"):
            env["WAYLAND_DISPLAY"] = next(p.name for p in tmp.glob("wayland-*") if p.suffix != ".lock")
            look("taskbar", "Start")
            subprocess.run([str(binary), "--toggle-start"], env=env, timeout=20)
            if wait(r"^WCOS-SHELL-START-OPEN \d+ \d+ \d+ \d+\s*$"):
                look("start", "Search")
                # The keyboard exists only while wtype runs, so give the shell a moment to notice it before typing.
                subprocess.run(["wtype", "-s", "1000", "weather"], env=env, timeout=20)
                look("search", "weather")
                subprocess.run(["wtype", "-s", "500", "-k", "Escape"], env=env, timeout=20)
            window = subprocess.Popen([sys.executable, "-c", "import gi; gi.require_version('Gtk', '4.0')\n"
                                       "from gi.repository import Gtk, GLib\nGtk.init()\n"
                                       "Gtk.Window(title='Quiet check').present()\nGLib.MainLoop().run()"], env=env)
            procs.append(window)
            time.sleep(2)
            look("window", "Quiet check")
            time.sleep(idle)
            if labwc.poll() is not None:
                problems.append("the session ended while it was being watched")
    except (OSError, StopIteration, ValueError, subprocess.SubprocessError) as e:
        problems.append(repr(e))
    finally:
        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    for p in problems:
        print(f"  problem: {p}", flush=True)
    return 1 if problems else 0


def missing():
    found = [t for t in TOOLS if not shutil.which(t)]
    r = subprocess.run([sys.executable, "-c", "import pyatspi, gi; gi.require_version('Gtk', '4.0')"],
                       capture_output=True)
    return found + (["python3-pyatspi and GTK 4 for Python"] if r.returncode else [])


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
    ap = argparse.ArgumentParser(description="Phase 3 exit 5: no ads and no network requests by the shell.")
    ap.add_argument("--bin", type=pathlib.Path, default=pathlib.Path(os.environ.get("WCOS_SHELL_BIN", BINARY)))
    ap.add_argument("--scan-only", action="store_true")
    ap.add_argument("--idle", type=int, default=30, help="seconds to watch the idle desktop (default 30)")
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--inside", type=pathlib.Path, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.inside:
        return inside(args.inside, args.out, args.idle)
    if not SOURCE.is_dir():
        print("SKIP: shell/native/src isn't in this checkout, so P11 and P12 are not shown")
        return 77
    problems = scan_source()
    if not args.scan_only and not problems:
        lacks = missing() + ([] if os.access(args.bin, os.X_OK) else [f"a built shell at {args.bin}"])
        if lacks:
            print(f"SKIP: missing {', '.join(lacks)}, so P12 and the live half of P11 are not shown")
            return 77
        out = args.out or ROOT / "testing/results/shell-quiet" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        out.mkdir(parents=True, exist_ok=True)
        problems = live(args.bin.resolve(), out, args.idle)
        print(f"  pictures for a person to check: {os.path.relpath(out, ROOT)}")
    for p in problems:
        print(f"  problem: {p}")
    print(f"SHELL-QUIET{'-TEXT' if args.scan_only else ''}: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
