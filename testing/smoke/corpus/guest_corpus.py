#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/corpus_signoff.py. Runs as root in the systemd Wine image, for one test boot only.

The image under test ships Wine and the launcher, but only one app and no X server. This script takes the apps and
the current Wine test script from the payload disk, adds the X server and test tools from the older test root disk
(files of packages the image does not have; nothing in the image is replaced), and runs the Wine checks as wcos-app.
Every line that matters starts with "CORPUS-GUEST:" or "WCOS-WINE:".
"""
import os
import pathlib
import re
import stat
import subprocess
import sys
import threading

# openssl: the age check makes its throwaway key with it, and the image ships only the library.
WANT_PKGS = ("openssl", "xvfb", "x11-apps", "x11-utils", "netpbm", "psmisc")
PAYLOAD, DONOR = pathlib.Path("/run/corpus/payload"), pathlib.Path("/run/corpus/donor")
APP_USER, APP_HOME, RESULTS = "wcos-app", "/var/lib/wcos-app", pathlib.Path("/results")
BM = "/proc/sys/fs/binfmt_misc"
BM_ALLOWED = {
    "register :wcos-pe:M::MZ::/tmp/bin/wcos-binfmt-stub:", "register :wine:M::MZ::/usr/bin/wine:",
    "wine 0", "wine 1", "wcos-pe -1",
}

MAX_STATUS_BYTES = 32 * 1024 * 1024
MAX_LIST_BYTES = 8 * 1024 * 1024
MAX_APP_BYTES = 64 * 1024 * 1024
MAX_SERIAL_BYTES = 256
MAX_DONOR_FILES = 50_000
MAX_KEEP_LINES = 10_000
MAX_FIFO_LINE_BYTES = 1024

_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_DEVNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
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


def _assert_writable_dir(path: str | os.PathLike[str], label: str = "directory") -> pathlib.Path:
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


def _assert_safe_path(raw: str | os.PathLike[str], label: str = "path", *, allow_virtual: bool = False) -> pathlib.Path:
    s = os.fspath(raw)
    if not isinstance(s, str) or not s or not s.strip() or "\x00" in s or _has_control_chars(s):
        raise ValueError(f"{label} must be a non-empty path without whitespace-only, NUL, or control characters")
    p = pathlib.Path(s)
    if ".." in s.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label} must not contain '..' traversal: {_scrub_pii(repr(s))}")
    abs_norm = os.path.normpath(os.path.abspath(s))
    if not allow_virtual:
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
        raise ValueError(f"{label} has non-directory ancestor: {cur}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) and str(cur) not in _USR_MERGE_DIRS:
            raise ValueError(f"{label} must not be a symlink: {cur}")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label} must not be a special file: {cur}")
    return p


def _read_regular_bytes(path: str | os.PathLike[str], max_bytes: int, label: str = "file") -> bytes:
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
        return b"".join(chunks)
    finally:
        os.close(fd)


def _is_safe_donor_member(line: str) -> bool:
    if not line or not line.startswith("/") or line == "/.":
        return False
    if "\x00" in line or _has_control_chars(line):
        return False
    if ".." in pathlib.Path(line).parts:
        return False
    if _is_virtual_fs(line):
        return False
    return True


def say(msg):
    print(f"CORPUS-GUEST: {msg}", flush=True)


def packages(status_text):
    """{name: set of names it depends on} for the installed packages in a dpkg status file (first alternative only)."""
    if not isinstance(status_text, str):
        raise ValueError("dpkg status must be a string")
    if "\x00" in status_text or len(status_text.encode("utf-8", errors="replace")) > MAX_STATUS_BYTES:
        raise ValueError("dpkg status is invalid or exceeds size cap")
    out = {}
    for block in status_text.split("\n\n"):
        name = re.search(r"^Package: (\S+)", block, re.M)
        if not name or "\nStatus: install ok installed" not in block:
            continue
        deps = out.setdefault(name.group(1), set())
        for line in re.findall(r"^(?:Pre-)?Depends: (.*)", block, re.M):
            deps.update(re.split(r"[ (:|]", d.strip())[0] for d in line.split(",") if d.strip())
    return out


def missing_packages(image_status, donor_status, want=WANT_PKGS):
    """Packages to take from the donor: the closure of `want`, minus what the image has."""
    for pkg in want:
        if not isinstance(pkg, str) or not _PKG_RE.fullmatch(pkg):
            raise ValueError(f"unsafe package name: {pkg!r}")
    have, donor = packages(image_status), packages(donor_status)
    absent = [p for p in want if p not in donor and p not in have]
    if absent:
        raise SystemExit(f"CORPUS-GUEST: FAIL donor disk has no {' '.join(absent)}")
    need, queue = set(), list(want)
    while queue:
        p = queue.pop()
        if p in need or p not in donor:
            continue
        need.add(p)
        queue.extend(donor[p])
    return sorted(need - set(have))


def disk(serial, sys_block="/sys/block"):
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        raise ValueError(f"unsafe disk serial: {serial!r}")
    sb_raw = os.fspath(sys_block)
    if not isinstance(sb_raw, str) or not sb_raw or not sb_raw.strip() or "\x00" in sb_raw or _has_control_chars(sb_raw):
        raise ValueError("sys_block must be a non-empty path without control characters")
    sb_path = pathlib.Path(sb_raw)
    if ".." in sb_path.parts:
        raise ValueError(f"sys_block must not contain '..' traversal: {_scrub_pii(sb_raw)}")
    for s in sorted(sb_path.glob("*/serial")):
        dev_name = s.parent.name
        if not _DEVNAME_RE.fullmatch(dev_name) or dev_name in (".", "..") or s.is_symlink():
            continue
        try:
            fd = os.open(
                s,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
            )
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                raw = os.read(fd, MAX_SERIAL_BYTES)
            finally:
                os.close(fd)
        except OSError:
            continue
        if raw.decode("utf-8", errors="replace").strip() == serial:
            return f"/dev/{dev_name}"
    raise SystemExit(f"CORPUS-GUEST: FAIL no disk with serial {serial}")


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def add_x_server():
    status = "var/lib/dpkg/status"
    image_status = _read_regular_bytes(pathlib.Path("/", status), MAX_STATUS_BYTES, "image dpkg status").decode("utf-8", errors="replace")
    donor_status = _read_regular_bytes(DONOR / status, MAX_STATUS_BYTES, "donor dpkg status").decode("utf-8", errors="replace")
    pkgs = missing_packages(image_status, donor_status)
    files, info = [], DONOR / "var/lib/dpkg/info"
    for p in pkgs:
        if not _PKG_RE.fullmatch(p):
            raise SystemExit(f"CORPUS-GUEST: FAIL unsafe package name {p!r}")
        lists = [f for f in (info / f"{p}.list", info / f"{p}:amd64.list") if f.is_file() and not f.is_symlink()]
        if not lists:
            raise SystemExit(f"CORPUS-GUEST: FAIL donor disk has no file list for {p}")
        list_text = _read_regular_bytes(lists[0], MAX_LIST_BYTES, f"{p}.list").decode("utf-8", errors="replace")
        for line in list_text.splitlines():
            if not _is_safe_donor_member(line):
                continue
            src = DONOR / line.lstrip("/")
            if not line.startswith(("/usr/share/doc", "/usr/share/man")) and \
               (src.is_symlink() or src.is_file()) and not os.path.lexists(line):
                files.append(line.lstrip("/"))
                if len(files) > MAX_DONOR_FILES:
                    raise SystemExit(f"CORPUS-GUEST: FAIL donor file count exceeds {MAX_DONOR_FILES}")
    listing = "\0".join(files).encode("utf-8")
    tar = subprocess.Popen(["tar", "-C", str(DONOR), "--null", "-T", "-", "-cf", "-"],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    out = subprocess.Popen(["tar", "-C", "/", "--skip-old-files", "-xf", "-"], stdin=tar.stdout)
    assert tar.stdout is not None and tar.stdin is not None
    tar.stdout.close()
    tar.stdin.write(listing)
    tar.stdin.close()
    if out.wait() or tar.wait():
        raise SystemExit("CORPUS-GUEST: FAIL copying the X server and test tools")
    run("ldconfig")
    say(f"added {len(files)} files from {len(pkgs)} packages the image does not have (X server and test tools)")


def serve_binfmt():
    """Same contract as wcos-guest-init: a FIFO pair that accepts only the test's own registrations."""
    req, ack = "/run/wcos/bm.req", "/run/wcos/bm.ack"
    for f in (req, ack):
        _assert_writable_dir(pathlib.Path(f).parent, "binfmt fifo dir")
        if os.path.lexists(f):
            raise SystemExit(f"CORPUS-GUEST: FAIL pre-existing path at {_scrub_pii(f)}")
        os.mkfifo(f, 0o600)
        run("chown", f"{APP_USER}:{APP_USER}", f)

    def loop():
        while True:
            with open(req, encoding="utf-8", errors="replace") as f:
                line = f.readline(MAX_FIFO_LINE_BYTES).rstrip("\n")
            rc = 1
            if line in BM_ALLOWED:
                name, value = line.split(" ", 1)
                try:
                    pathlib.Path(BM, name).write_text(value + "\n", encoding="utf-8")
                    rc = 0
                except OSError:
                    pass
            with open(ack, "w", encoding="utf-8") as f:
                f.write(f"{rc}\n")
    threading.Thread(target=loop, daemon=True).start()


def main(argv=None):
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        print("usage: guest_corpus.py (takes no arguments)", file=sys.stderr)
        return 2
    for path, serial, opts in ((PAYLOAD, "wcoscorpus", "rw"), (DONOR, "wcosdonor", "ro,noload")):
        _assert_safe_path(path, "mount path")
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        run("mount", "-t", "ext4", "-o", opts, disk(serial), str(path))
    image_7zr = pathlib.Path("/opt/wcos/apps/7zr.exe")
    payload_7zr = PAYLOAD / "opt/apps/7zr.exe"
    same = (
        image_7zr.is_file()
        and not image_7zr.is_symlink()
        and payload_7zr.is_file()
        and not payload_7zr.is_symlink()
        and _read_regular_bytes(image_7zr, MAX_APP_BYTES, "image 7zr.exe")
        == _read_regular_bytes(payload_7zr, MAX_APP_BYTES, "payload 7zr.exe")
    )
    say(f"7zr.exe in the image matches the corpus: {'yes' if same else 'NO'}")
    run("mount", "--bind", str(PAYLOAD / "opt"), "/opt/wcos")
    add_x_server()
    RESULTS.mkdir(mode=0o755, exist_ok=True)
    run("chown", f"{APP_USER}:{APP_USER}", str(RESULTS))
    run("install", "-d", "-m", "1777", "/tmp/.X11-unix")
    if os.path.exists("/dev/ntsync") and not os.path.islink("/dev/ntsync"):
        run("chgrp", APP_USER, "/dev/ntsync")
        run("chmod", "g+rw", "/dev/ntsync")
    serve_binfmt()
    say("running the Wine checks")
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin", "HOME": APP_HOME,
           "USER": APP_USER, "LOGNAME": APP_USER, "LANG": "C.UTF-8"}
    p = subprocess.Popen(["setpriv", f"--reuid={APP_USER}", f"--regid={APP_USER}", "--init-groups",
                          "sh", "/opt/wcos/wcos-wine-tests.sh"],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    keep = []
    assert p.stdout is not None
    for line in p.stdout:
        print(line, end="", flush=True)
        if re.match(r"WCOS-WINE: (CHECK|summary|done)", line) and len(keep) < MAX_KEEP_LINES:
            keep.append(line.strip())
    rc = p.wait()
    # Said twice on purpose: kernel messages can cut a serial line in half, so the host reads both copies.
    for line in keep:
        print(f"CORPUS-REPEAT {line}", flush=True)
    say(f"DONE rc={rc}")
    return rc


def cli(argv=None) -> int:
    try:
        return main(argv)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"guest_corpus: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
