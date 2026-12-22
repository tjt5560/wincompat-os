#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/shell_live.py, for one test boot. Runs as root and does what the host asks over the second
serial port: one JSON list in, one JSON answer out, a line each."""
import glob
import json
import os
import pathlib
import pwd
import subprocess
import sys
import termios
import time
import tty

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import shell_scroll as scroll  # noqa: E402

USER = pwd.getpwnam("wcos-user") if "wcos-user" in {p.pw_name for p in pwd.getpwall()} else None
PORT = "/dev/ttyS1"


def configure(theme):
    """Replace the settings file in one step, as a careful settings page would."""
    path = pathlib.Path(USER.pw_dir, ".config/wcos/shell.conf")
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_suffix(".new")
    new.write_text(f"theme = {theme}\n")
    for p in (path.parent.parent, path.parent, new):
        os.chown(p, USER.pw_uid, USER.pw_gid)
    new.replace(path)
    return "ok"


def restart(theme):
    configure(theme)
    subprocess.run(["systemctl", "restart", "wcos-desktop.service"], check=True, timeout=120)
    return "ok"


def runtime():
    return pathlib.Path(f"/run/user/{USER.pw_uid}")


def pad():
    return scroll.Touchpad(next(p for p in sorted(runtime().glob("wayland-*")) if p.suffix != ".lock"))


def stroke(x, y, w, h):
    """Point at the list and scroll it once, so the host can see from its pictures that it moves."""
    p = pad()
    p.move(x, y, w, h)
    time.sleep(0.5)
    p.stroke(True)
    time.sleep(1.5)
    p.close()
    return "ok"


def renderer():
    """How the desktop is drawn, from the running programs and the kernel's own words."""
    found = {}
    for proc in glob.glob("/proc/[0-9]*"):
        try:
            name = pathlib.Path(proc, "comm").read_text().strip()
            env = pathlib.Path(proc, "environ").read_bytes().decode(errors="replace").split("\0")
        except OSError:
            continue
        for key, who in (("WLR_RENDERER", "labwc"), ("GSK_RENDERER", "wcos-shell")):
            if name == who:
                found[who] = next((v.partition("=")[2] for v in env if v.startswith(key + "=")), "automatic")
    log = subprocess.run(["dmesg"], capture_output=True, text=True).stdout
    found["virtio_gpu"] = next((ln.split("features:")[1].strip() for ln in log.splitlines()
                                if "virgl" in ln and "features:" in ln), "unknown")
    return found


def measure(seconds):
    p = pad()
    begin, end = scroll.scroll_for(p, seconds)
    p.close()
    log = (runtime() / "wcos-test-shell.err").read_text(errors="replace")
    return {**scroll.machine(True), "renderer": renderer(), **scroll.summary(log, begin, end)}


COMMANDS = {"theme": configure, "restart": restart, "stroke": stroke, "measure": measure}


def main():
    fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY)
    tty.setraw(fd)
    termios.tcflush(fd, termios.TCIOFLUSH)
    with os.fdopen(fd, "r+b", buffering=0) as port:
        print("SHELL-LIVE-GUEST: waiting", flush=True)
        data = b""
        while True:
            while b"\n" not in data:
                data += port.read(4096)
            line, _, data = data.partition(b"\n")
            line = line.replace(b"\x00", b"").strip()
            if not line:
                continue
            name, *args = json.loads(line)
            if name == "done":
                return 0
            try:
                answer = {"answer": COMMANDS[name](*args)}
            except Exception as e:  # the host has to hear about anything
                answer = {"error": repr(e)}
            out = json.dumps(answer).encode() + b"\n"
            while out:
                out = out[port.write(out):]


if __name__ == "__main__":
    sys.exit(main())
