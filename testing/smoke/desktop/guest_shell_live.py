#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/shell_live.py, for one test boot. Runs as root and does what the host asks over the second
serial port: one JSON list in, one JSON answer out, a line each."""
import errno
import glob
import json
import os
import pathlib
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import termios
import time
import tty

MAX_CMD_LINE_BYTES = 64 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_PROC_BYTES = 256 * 1024
MAX_THEME_LEN = 64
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


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _is_virtual_fs(path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    if norm.startswith("/"):
        norm = "/" + norm.lstrip("/")
    return any(norm == p or norm.startswith(p + "/") for p in _VIRTUAL_PREFIXES)


def _strict_json_loads(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8", errors="replace")) > MAX_CMD_LINE_BYTES:
        raise ValueError("JSON payload invalid or exceeds size cap")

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


def _validate_safe_path(path: pathlib.Path | str) -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"unsafe path: {_scrub_pii(repr(path))}")
    p_obj = pathlib.Path(raw)
    if ".." in raw.replace("\\", "/").split("/") or ".." in p_obj.parts:
        raise ValueError(f"refusing parent traversal in {_scrub_pii(str(p_obj))}")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    if _is_virtual_fs(raw) or _is_virtual_fs(abs_norm) or _is_virtual_fs(os.path.realpath(abs_norm)):
        raise ValueError(f"refusing virtual filesystem path {_scrub_pii(str(p_obj))}")
    cur = pathlib.Path(abs_norm)
    for anc in cur.parents:
        anc_s = str(anc)
        if anc_s in ("", "/", "."):
            continue
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"refusing non-directory ancestor {_scrub_pii(anc_s)}") from exc
        if stat.S_ISLNK(ast.st_mode) and anc_s not in _USR_MERGE_DIRS:
            raise ValueError(f"refusing symlinked ancestor {_scrub_pii(anc_s)}")
        if not stat.S_ISLNK(ast.st_mode) and not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"refusing non-directory ancestor {_scrub_pii(anc_s)}")
    try:
        lst = os.lstat(cur)
    except FileNotFoundError:
        lst = None
    except NotADirectoryError as exc:
        raise ValueError(f"refusing non-directory ancestor for {_scrub_pii(str(p_obj))}") from exc
    if lst is not None:
        if stat.S_ISLNK(lst.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink {_scrub_pii(str(p_obj))}")
        if stat.S_ISFIFO(lst.st_mode) or stat.S_ISSOCK(lst.st_mode) or stat.S_ISBLK(lst.st_mode) or stat.S_ISCHR(lst.st_mode):
            raise ValueError(f"refusing special file {_scrub_pii(str(p_obj))}")
    return p_obj


def _assert_writable_dir(path: pathlib.Path | str, label: str = "directory") -> pathlib.Path:
    p = _validate_safe_path(path)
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


def _read_regular_bytes(path: pathlib.Path, max_bytes: int = MAX_LOG_BYTES) -> bytes:
    p_obj = _validate_safe_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p_obj), flags)
    except OSError as exc:
        raise OSError(exc.errno, f"unreadable file {_scrub_pii(str(p_obj))}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file {_scrub_pii(str(p_obj))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"file has no read permission bits: {_scrub_pii(str(p_obj))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{_scrub_pii(str(p_obj))} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{_scrub_pii(str(p_obj))} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks)


def _read_virtual_bytes(path: pathlib.Path | str, max_bytes: int = MAX_PROC_BYTES) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(os.fspath(path), flags)
    try:
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{_scrub_pii(os.fspath(path))} exceeds {max_bytes} bytes")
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
    if USER is None:
        raise RuntimeError("wcos-user account not found")
    path = _validate_safe_path(pathlib.Path(USER.pw_dir, ".config/wcos/shell.conf"))
    if path.parent.exists():
        _assert_writable_dir(path.parent, "settings parent")
    else:
        anc = path.parent
        while not anc.exists() and anc != anc.parent:
            anc = anc.parent
        _assert_writable_dir(anc, "settings ancestor")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=".shell.conf-", dir=str(path.parent))
    try:
        _best_effort_fchmod(fd, 0o600)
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
    sock = next((p for p in sorted(runtime().glob("wayland-*")) if p.suffix != ".lock"), None)
    if sock is None:
        raise FileNotFoundError("no wayland socket found")
    return scroll.Touchpad(sock)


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
            name = _read_virtual_bytes(pathlib.Path(proc, "comm"), 256).decode("utf-8", errors="replace").strip()
            env = _read_virtual_bytes(pathlib.Path(proc, "environ"), MAX_PROC_BYTES).decode("utf-8", errors="replace").split("\0")
        except OSError:
            continue
        for key, who in (("WLR_RENDERER", "labwc"), ("GSK_RENDERER", "wcos-shell")):
            if name == who:
                found[who] = next((v.partition("=")[2] for v in env if v.startswith(key + "=")), "automatic")
    try:
        log = subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        log = ""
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


def cli(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        print(f"guest_shell_live: ERROR unsupported arguments: {_scrub_pii(repr(args))}", file=sys.stderr)
        return 2
    try:
        return main()
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"guest_shell_live: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
