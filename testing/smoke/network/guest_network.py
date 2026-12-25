#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/network_quiet.py, for one test boot.

  wcos-network-check up      early in the boot: connects the test network card and marks the first phase
  wcos-network-check         as root, once the system is up: goes through the phases and prints the results

A phase starts with a marker packet, so the host can tell in its own recording which phase each packet belongs to.
Each result is one line: "NETWORK-GUEST: CHECK <name> PASS|FAIL - <detail>".
"""
import glob
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import time

MAX_STATUS_BYTES = 1 * 1024 * 1024


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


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


def _read_regular_text(path: pathlib.Path, max_bytes: int = MAX_STATUS_BYTES) -> str:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or _has_control_chars(raw):
        raise ValueError(f"unsafe path: {path!r}")
    p_obj = pathlib.Path(raw)
    if ".." in p_obj.parts:
        raise ValueError(f"refusing parent traversal in {p_obj}")
    cur = p_obj if p_obj.is_absolute() else (pathlib.Path.cwd() / p_obj)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"refusing non-directory or symlinked ancestor {anc}")
    try:
        lst = os.lstat(cur)
    except FileNotFoundError:
        lst = None
    if lst is not None:
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"refusing symlink {p_obj}")
        if stat.S_ISFIFO(lst.st_mode) or stat.S_ISSOCK(lst.st_mode) or stat.S_ISBLK(lst.st_mode) or stat.S_ISCHR(lst.st_mode):
            raise ValueError(f"refusing special file {p_obj}")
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
            raise ValueError(f"refusing non-regular file {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{path} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{path} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace")

MAC = "52:54:00:57:43:01"
HOST, MARK_PORT, MARK = "10.0.2.2", 9, b"WCOS-PHASE "
SERVER_NAME = "updates.wcos-test.invalid"       # .invalid never exists (RFC 2606)
BY_NAME = f"https://{SERVER_NAME}/defs"
BY_ADDRESS = f"https://{HOST}:4443/defs"
QUIET = ("off", "default", "manual")            # nothing may be sent
CONTROL = ("control-name", "control-address")   # a request must be seen, or the recording proves nothing
CHECKS = ("desktop", "off-timer", "off-button", "other-timers", "windows-app", "default-timer", "default-button",
          "manual-timer", "control-name", "control-address")
PROGRAM = ("/usr/bin/python3", "-I", "-B", "/usr/lib/wcos/security/wcos_update_check.py")
STATUS = pathlib.Path("/var/lib/wcos-update-check/status.json")
SETTING = pathlib.Path("/var/lib/wcos-update-setting/setting.json")
APP = "/opt/wcos-test/hello.exe"


def run(*argv, limit=300):
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=limit)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, "", str(e)


def run_to_file(*argv, limit=300):
    """Run argv without pipes so long-lived background children (e.g. wineserver -p) cannot block EOF."""
    with tempfile.TemporaryFile("w+b") as out, tempfile.TemporaryFile("w+b") as err:
        try:
            r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=limit)
            rc = r.returncode
        except (OSError, subprocess.TimeoutExpired) as e:
            return -1, "", str(e)
        out.seek(0)
        err.seek(0)
        return rc, out.read().decode(errors="replace").strip(), err.read().decode(errors="replace").strip()


def as_user(*argv, limit=300):
    return run("runuser", "-u", "wcos-user", "--", *argv, limit=limit)


def as_user_file(*argv, limit=300):
    return run_to_file("runuser", "-u", "wcos-user", "--", *argv, limit=limit)


def phase(name):
    time.sleep(2)               # let the last packets of the phase before this one leave first
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(3):      # the first one can be lost while the address of the gateway is looked up
            s.sendto(MARK + name.encode(), (HOST, MARK_PORT))
            time.sleep(0.5)
    print(f"NETWORK-GUEST: phase {name}", flush=True)


def report(name, ok, detail):
    print(f"NETWORK-GUEST: CHECK {name} {'PASS' if ok else 'FAIL'} - {' '.join(str(detail).split())[:300]}", flush=True)


def up():
    os.umask(0o077)
    card = next(p.split("/")[4] for p in glob.glob("/sys/class/net/*/address")
                if pathlib.Path(p).read_text().strip() == MAC)
    for args in (("link", "set", card, "up"), ("addr", "add", "10.0.2.15/24", "dev", card),
                 ("route", "add", "default", "via", HOST)):
        rc, _, err = run("ip", *args)
        if rc:
            raise SystemExit(f"NETWORK-GUEST: ip {' '.join(args)}: {err}")
    phase("off")


def choose(*argv):
    rc, out, err = as_user(*PROGRAM, *argv)
    if rc:
        raise RuntimeError(f"{' '.join(argv)}: {out} {err}")


def timer_check():
    """Run what the timer runs, under its own service, and return what it reported."""
    STATUS.unlink(missing_ok=True)
    run("systemctl", "reset-failed", "wcos-update-check.service")
    run("systemctl", "start", "wcos-update-check.service")
    return _strict_json_loads(_read_regular_text(STATUS))


def button_check():
    return _strict_json_loads(as_user(*PROGRAM, "now")[1])


def expect(name, check, state):
    try:
        got = check()
        report(name, got.get("state") == state, json.dumps(got, sort_keys=True, allow_nan=False))
    except (OSError, ValueError) as e:
        report(name, False, repr(e))


def desktop():
    for _ in range(120):
        found = {pathlib.Path(p).read_text().strip() for p in glob.glob("/proc/[0-9]*/comm") if pathlib.Path(p).exists()}
        if {"labwc", "wcos-shell"} <= found:
            return True
        time.sleep(1)
    return False


def other_timers():
    """Start what every enabled timer would start later in the day."""
    _, out, _ = run("systemctl", "list-unit-files", "--type=timer", "--state=enabled", "--no-legend", "--plain")
    done, bad = [], []
    for timer in (ln.split()[0] for ln in out.splitlines() if ln.strip()):
        service = run("systemctl", "show", timer, "-p", "Unit", "--value")[1]
        rc, _, err = run("systemctl", "start", service)
        (bad if rc else done).append(service if not rc else f"{service}: {err}")
        if rc:
            run("systemctl", "reset-failed", service)   # reported here; the image's self-test is about the boot
    report("other-timers", done and not bad, f"ran {done}, failed {bad}")


def main():
    os.umask(0o077)
    report("desktop", desktop(), "taskbar and labwc running")
    expect("off-timer", timer_check, "off")
    expect("off-button", button_check, "off")
    other_timers()
    rc, out, err = as_user_file("/usr/bin/wcos-run", APP, limit=600)
    report("windows-app", rc == 42, f"exit {rc}: {out[-120:]} {err[-120:] if rc != 42 else ''}")
    time.sleep(60)

    phase("default")
    SETTING.unlink()
    expect("default-timer", timer_check, "no_server_chosen")
    expect("default-button", button_check, "no_server_chosen")

    phase("manual")
    choose("manual")
    choose("mirror", BY_NAME)
    expect("manual-timer", timer_check, "manual")

    phase("control-name")
    choose("automatic")
    expect("control-name", timer_check, "failed")       # nobody answers; the host looks for the question

    phase("control-address")
    choose("mirror", BY_ADDRESS)
    expect("control-address", button_check, "failed")

    phase("end")


if __name__ == "__main__":
    if sys.argv[1:] == ["up"]:
        up()
    elif not sys.argv[1:]:
        main()
    else:
        print(f"guest_network: ERROR unsupported arguments: {sys.argv[1:]!r}", file=sys.stderr)
        sys.exit(2)
