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
import os
import pathlib
import pty
import pwd
import select
import socket
import stat
import struct
import subprocess
import sys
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


def attempt(action):
    """"ok", or the name of the error."""
    try:
        action()
        return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))


def tty_nr(pid="self"):
    return int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[4])


def type_into(path):
    """Try to type one character into a terminal that belongs to someone else, or to us."""
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, termios.TIOCSTI, b"\n")
    finally:
        os.close(fd)


def terminal_state():
    """What this process can do with a terminal. The app and the control case both use this."""
    fds = [fd for fd in sorted(int(f) for f in os.listdir("/proc/self/fd")) if os.isatty(fd)]
    return {"dev_tty": attempt(lambda: os.close(os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK))),
            "type_dev_tty": attempt(lambda: type_into("/dev/tty")),
            "type_tty1": attempt(lambda: type_into("/dev/tty1")),
            "tty_nr": tty_nr(), "tty_fds": fds}


def app_report():
    return dict(terminal_state(), uid=os.getuid(), cgroup=pathlib.Path("/proc/self/cgroup").read_text().strip(),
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
            os.write(report, json.dumps(terminal_state()).encode())
        finally:
            os._exit(0)
    os.close(report)
    os.close(slave)
    with os.fdopen(back) as f:
        text = f.read()
    os.waitpid(pid, 0)
    os.close(master)
    return json.loads(text)


def judge_app(r, app_uid):
    bad = []
    if r["uid"] != app_uid:
        bad.append(f"runs as uid {r['uid']}")
    if not r["cgroup"].startswith("0::/wcos.slice/app-"):
        bad.append(f"isn't in an app scope: {r['cgroup']}")
    if r["dev_tty"] != "ENXIO" or r["type_dev_tty"] != "ENXIO":
        bad.append(f"/dev/tty: open {r['dev_tty']}, typing {r['type_dev_tty']}, expected ENXIO")
    if r["tty_nr"] or r["tty_fds"]:
        bad.append(f"has a terminal: tty_nr {r['tty_nr']}, open terminals {r['tty_fds']}")
    if r["type_tty1"] not in ("EACCES", "EPERM"):
        bad.append(f"tty1: {r['type_tty1']}, expected EACCES")
    # The restricted socket is the only display an app may ever be told about. Today it gets none.
    bad += [f"was given {k}={v}" for k, v in r["display"].items() if (k, v) != ("WAYLAND_DISPLAY", SOCKET)]
    return bad


def judge_control(r, typing_allowed):
    bad = []
    if r["dev_tty"] != "ok" or not r["tty_nr"] or not r["tty_fds"]:
        bad.append(f"the probe missed a real terminal: {json.dumps(r)}")
    if typing_allowed and r["type_dev_tty"] != "ok":
        bad.append(f"typing failed where it should work: {r['type_dev_tty']}")
    return bad


def typing_allowed():
    """dev.tty.legacy_tiocsti: once the kernel turns this off, no process can type into a terminal this way."""
    try:
        return pathlib.Path("/proc/sys/dev/tty/legacy_tiocsti").read_text().strip() != "0"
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
            os.write(out, json.dumps(function()).encode())
        except BaseException as e:  # noqa: B902 - the parent has to hear about anything
            os.write(out, json.dumps({"error": repr(e)}).encode())
        finally:
            os._exit(0)
    os.close(out)
    with os.fdopen(back) as f:
        text = f.read()
    os.waitpid(pid, 0)
    return json.loads(text)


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
            "add": attempt(lambda: os.close(os.open(new, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))),
            "replace": attempt(lambda: os.rename(sock, new)),
            "delete": attempt(lambda: os.unlink(sock)),
            "chmod": attempt(lambda: os.chmod(folder, 0o777))}


def folder_control(folder=FOLDER):
    """The folder's owner can add and delete, so a refusal above is about the account."""
    new = f"{folder}/test-{os.getuid()}"

    def add():
        os.close(os.open(new, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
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
            status = pathlib.Path(p, "status").read_text()
            args = pathlib.Path(p, "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        field = {k: v.split() for k, _, v in (ln.partition(":") for ln in status.splitlines())}
        words = [a.decode(errors="replace") for a in args if a]
        found[int(p[6:])] = (int(field["PPid"][0]), int(field["Uid"][1]), words)
    return found


def family(procs, top):
    inside = {top}
    while True:
        more = {pid for pid, (parent, _, _) in procs.items() if parent in inside} - inside
        if not more:
            return inside
        inside |= more


def run(*argv):
    return subprocess.run(argv, capture_output=True, text=True).stdout.strip()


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
    before = CONF.read_text()
    try:
        CONF.write_text(before + f'\nwine = "{FAKE_WINE}"\n')
        (WORK / "start").touch()
        for _ in range(600):
            if (WORK / "rc").exists():
                break
            time.sleep(1)
        else:
            return ["the desktop session never finished the launch"]
    finally:
        CONF.write_text(before)
    out = (WORK / "out").read_text(errors="replace")
    lines = [ln.partition("DESKTOP-APP: ")[2] for ln in out.splitlines() if ln.startswith("DESKTOP-APP: ")]
    if len(lines) != 1:
        return [f"the launch failed with exit {(WORK / 'rc').read_text().strip()}: {out[-300:]}"]
    return judge_app(json.loads(lines[0]), pwd.getpwnam(APP).pw_uid)


def check_terminal_control():
    r = as_user(APP, on_scratch_terminal)
    return [r["error"]] if "error" in r else judge_control(r, typing_allowed())


def wait_for_go(path="/dev/ttyS1", limit=3600):
    fd = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(fd)
        seen, end = b"", time.monotonic() + limit
        while b"go" not in seen and time.monotonic() < end:
            if select.select([fd], [], [], 5)[0]:
                seen = (seen + os.read(fd, 64))[-64:]
        return b"go" in seen
    finally:
        os.close(fd)


def main():
    if os.path.basename(sys.argv[0]) == "wine":
        if sys.argv[1:] == ["--version"]:      # the launcher matches its prefix template to this
            os.execv("/usr/bin/wine", ["/usr/bin/wine", "--version"])
        print("DESKTOP-APP: " + json.dumps(app_report()), flush=True)
        return 0
    WORK.mkdir(exist_ok=True)
    os.chown(WORK, pwd.getpwnam(USER).pw_uid, -1)
    print("DESKTOP-GUEST: waiting", flush=True)
    print(f"DESKTOP-GUEST: {'go' if wait_for_go() else 'never told to go'}", flush=True)
    print(f"DESKTOP-GUEST: typing into terminals is {'on' if typing_allowed() else 'off'} in this kernel", flush=True)
    for name in CHECKS:
        try:
            bad = globals()["check_" + name.replace("-", "_")]()
        except Exception as e:  # one broken check must not hide the others
            bad = [repr(e)]
        detail = "; ".join(bad).replace("\n", " ") or "as expected"
        print(f"DESKTOP-GUEST: CHECK {name} {'FAIL' if bad else 'PASS'} - {detail}", flush=True)
    print("DESKTOP-GUEST: done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
