#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/shell_live.py, for one test boot. Runs as root and does what the host asks over the second
serial port: one JSON list in, one JSON answer out, a line each."""
import glob
import json
import os
import pathlib
import pwd
import stat
import subprocess
import sys
import tempfile
import termios
import time
import tty

MAX_CMD_LINE_BYTES = 64 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_THEME_LEN = 64


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _strict_json_loads(raw):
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


def _read_regular_bytes(path: pathlib.Path, max_bytes: int = MAX_LOG_BYTES) -> bytes:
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
    return b"".join(chunks)

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import shell_scroll as scroll  # noqa: E402

USER = pwd.getpwnam("wcos-user") if "wcos-user" in {p.pw_name for p in pwd.getpwall()} else None
PORT = "/dev/ttyS1"


def configure(theme):
    """Replace the settings file in one step, as a careful settings page would."""
    if not isinstance(theme, str) or not theme or not theme.strip() or len(theme) > MAX_THEME_LEN or _has_control_chars(theme):
        raise ValueError(f"invalid theme name: {theme!r}")
    path = pathlib.Path(USER.pw_dir, ".config/wcos/shell.conf")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError(f"refusing symlink settings file {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=".shell.conf-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"theme = {theme}\n")
            fh.flush()
            os.fsync(fh.fileno())
        for p in (path.parent.parent, path.parent, pathlib.Path(tmp_name)):
            os.chown(p, USER.pw_uid, USER.pw_gid)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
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
    log = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=30).stdout
    found["virtio_gpu"] = next((ln.split("features:")[1].strip() for ln in log.splitlines()
                                if "virgl" in ln and "features:" in ln), "unknown")
    return found


def measure(seconds):
    p = pad()
    begin, end = scroll.scroll_for(p, seconds)
    p.close()
    log = _read_regular_bytes(runtime() / "wcos-test-shell.err", MAX_LOG_BYTES).decode("utf-8", errors="replace")
    return {**scroll.machine(True), "renderer": renderer(), **scroll.summary(log, begin, end)}


COMMANDS = {"theme": configure, "restart": restart, "stroke": stroke, "measure": measure}


def main():
    os.umask(0o077)
    fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY)
    tty.setraw(fd)
    termios.tcflush(fd, termios.TCIOFLUSH)
    with os.fdopen(fd, "r+b", buffering=0) as port:
        print("SHELL-LIVE-GUEST: waiting", flush=True)
        data = b""
        while True:
            while b"\n" not in data:
                chunk = port.read(4096)
                if not chunk:
                    return 0
                data += chunk
                if len(data) > MAX_CMD_LINE_BYTES:
                    raise ValueError("serial command line exceeds maximum size")
            line, _, data = data.partition(b"\n")
            line = line.replace(b"\x00", b"").strip()
            if not line:
                continue
            try:
                parsed = _strict_json_loads(line.decode("utf-8"))
                if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], str):
                    raise ValueError("command must be a non-empty JSON list starting with command name")
                name, *args = parsed
            except Exception as e:
                out = json.dumps({"error": repr(e)}, allow_nan=False).encode() + b"\n"
                while out:
                    out = out[port.write(out):]
                continue
            if name == "done":
                return 0
            try:
                if name not in COMMANDS:
                    raise KeyError(f"unknown command: {name!r}")
                answer = {"answer": COMMANDS[name](*args)}
            except Exception as e:  # the host has to hear about anything
                answer = {"error": repr(e)}
            out = json.dumps(answer, allow_nan=False).encode() + b"\n"
            while out:
                out = out[port.write(out):]


if __name__ == "__main__":
    if sys.argv[1:]:
        print(f"guest_shell_live: ERROR unsupported arguments: {sys.argv[1:]!r}", file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
