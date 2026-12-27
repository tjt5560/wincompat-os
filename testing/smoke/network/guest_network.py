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
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time

MAX_STATUS_BYTES = 1 * 1024 * 1024
MAX_CMD_OUTPUT_BYTES = 4 * 1024 * 1024
_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")
_USR_MERGE_DIRS = frozenset({"/bin", "/sbin", "/lib", "/lib64"})
_PHASE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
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


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    p = (_validate_safe_path(path) if "_validate_safe_path" in globals() else _assert_safe_npp_path(path))
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label} is inaccessible: {_scrub_pii(str(target))}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} is not a directory: {_scrub_pii(str(target))}")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label} is read-only: {_scrub_pii(str(target))}")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY") and isinstance(getattr(vfs, "f_flag", None), int) and (vfs.f_flag & os.ST_RDONLY):
        raise PermissionError(f"{label} is on a read-only filesystem: {_scrub_pii(str(target))}")
    return p


def _strict_json_loads(raw: str):
    if not isinstance(raw, str) or len(raw.encode("utf-8", errors="replace")) > MAX_STATUS_BYTES:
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
            raise ValueError(f"refusing symlink {_scrub_pii(str(p_obj))}")
        if stat.S_ISFIFO(lst.st_mode) or stat.S_ISSOCK(lst.st_mode) or stat.S_ISBLK(lst.st_mode) or stat.S_ISCHR(lst.st_mode):
            raise ValueError(f"refusing special file {_scrub_pii(str(p_obj))}")
    return p_obj


def _read_regular_text(path: pathlib.Path, max_bytes: int = MAX_STATUS_BYTES) -> str:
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
    return b"".join(chunks).decode("utf-8", errors="replace")


def _read_virtual_text(path: pathlib.Path | str, max_bytes: int = 4096) -> str:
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
            chunk = os.read(fd, min(4096, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{_scrub_pii(os.fspath(path))} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _safe_unlink(path: pathlib.Path | str, *, missing_ok: bool = False) -> None:
    p_obj = _validate_safe_path(path)
    parent = p_obj.parent
    try:
        pst = os.lstat(parent)
    except FileNotFoundError:
        if missing_ok:
            return
        raise
    if not stat.S_ISDIR(pst.st_mode):
        raise ValueError(f"parent is not a directory: {_scrub_pii(str(parent))}")
    if (stat.S_IMODE(pst.st_mode) & 0o222) == 0 or not os.access(parent, os.W_OK):
        raise PermissionError(f"parent directory is read-only: {_scrub_pii(str(parent))}")
    try:
        vfs = os.statvfs(parent)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY") and isinstance(getattr(vfs, "f_flag", None), int) and (vfs.f_flag & os.ST_RDONLY):
        raise PermissionError(f"parent directory is on a read-only filesystem: {_scrub_pii(str(parent))}")
    try:
        st = os.lstat(p_obj)
    except FileNotFoundError:
        if missing_ok:
            return
        raise
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to unlink non-regular file {_scrub_pii(str(p_obj))}")
    os.unlink(p_obj)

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
        return rc, out.read(MAX_CMD_OUTPUT_BYTES).decode(errors="replace").strip(), err.read(MAX_CMD_OUTPUT_BYTES).decode(errors="replace").strip()


def as_user(*argv, limit=300):
    return run("runuser", "-u", "wcos-user", "--", *argv, limit=limit)


def as_user_file(*argv, limit=300):
    return run_to_file("runuser", "-u", "wcos-user", "--", *argv, limit=limit)


def phase(name):
    if not isinstance(name, str) or not _PHASE_RE.fullmatch(name):
        raise ValueError(f"invalid phase name: {name!r}")
    time.sleep(2)               # let the last packets of the phase before this one leave first
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(3):      # the first one can be lost while the address of the gateway is looked up
            s.sendto(MARK + name.encode(), (HOST, MARK_PORT))
            time.sleep(0.5)
    print(f"NETWORK-GUEST: phase {name}", flush=True)


def report(name, ok, detail):
    clean = _scrub_pii(" ".join(str(detail).split()))[:300]
    print(f"NETWORK-GUEST: CHECK {name} {'PASS' if ok else 'FAIL'} - {clean}", flush=True)


def up():
    os.umask(0o077)
    card = None
    for p in sorted(glob.glob("/sys/class/net/*/address")):
        try:
            if _read_virtual_text(p, 128).strip() == MAC:
                card = p.split("/")[4]
                break
        except (OSError, ValueError):
            continue
    if not card:
        raise RuntimeError(f"no network interface with MAC {MAC}")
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
    _safe_unlink(STATUS, missing_ok=True)
    run("systemctl", "reset-failed", "wcos-update-check.service")
    run("systemctl", "start", "wcos-update-check.service")
    return _strict_json_loads(_read_regular_text(STATUS))


def button_check():
    return _strict_json_loads(as_user(*PROGRAM, "now")[1])


def expect(name, check, state):
    try:
        got = check()
        report(name, got.get("state") == state, json.dumps(got, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, RuntimeError) as e:
        report(name, False, _scrub_pii(repr(e)))


def desktop():
    for _ in range(120):
        found = set()
        for p in glob.glob("/proc/[0-9]*/comm"):
            try:
                found.add(_read_virtual_text(p, 256).strip())
            except (OSError, ValueError):
                continue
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
    _safe_unlink(SETTING, missing_ok=False)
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


def cli(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args == ["up"]:
            up()
            return 0
        if not args:
            main()
            return 0
        print(f"guest_network: ERROR unsupported arguments: {_scrub_pii(repr(args))}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"guest_network: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
