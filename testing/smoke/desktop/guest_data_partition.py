#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest-side helpers for DN-0006 (app data partition) checks.

Run inside a WCOS_DATA=1 guest (or imported by host unit tests with synthetic mountinfo/paths).
Each check prints:
    DATA-GUEST: CHECK <name> PASS|FAIL - <detail>
"""
import errno
import math
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

DATA_ROOT = "/var/wcos-data"
BIND_PATHS = ("/home", "/var/lib/wcos-app", "/var/tmp")
ALL_DATA_PATHS = (DATA_ROOT, *BIND_PATHS)
DEFAULT_SENTINEL = "/var/wcos-data/home/wcos-persist-sentinel.txt"

MAX_MOUNTINFO_BYTES = 4 * 1024 * 1024
MAX_SENTINEL_BYTES = 4096
MAX_TOKEN_LEN = 256
MAX_CHUNK_BYTES = 64 * 1024 * 1024
MAX_CHUNKS = 1_000_000
MAX_INODE_FILES = 1_000_000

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


def _assert_writable_dir(path, label="directory"):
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


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            raise


def _assert_safe_path(raw, label="path"):
    s = os.fspath(raw)
    if not isinstance(s, str) or not s or not s.strip() or "\x00" in s or _has_control_chars(s):
        raise ValueError(f"{label} must be a non-empty path without whitespace-only, NUL, or control characters")
    p = pathlib.Path(s)
    if ".." in s.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label} must not contain '..' traversal: {_scrub_pii(repr(s))}")
    abs_norm = os.path.normpath(os.path.abspath(s))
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
        raise ValueError(f"{label} has non-directory ancestor: {_scrub_pii(repr(str(cur)))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) and str(cur) not in _USR_MERGE_DIRS:
            raise ValueError(f"{label} must not be a symlink: {_scrub_pii(repr(str(cur)))}")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label} must not be a special file: {_scrub_pii(repr(str(cur)))}")
    return p


def _read_regular_text(path, max_bytes=MAX_SENTINEL_BYTES, label="file"):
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
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _read_mountinfo(path="/proc/self/mountinfo"):
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or _has_control_chars(raw):
        raise ValueError("mountinfo path must be non-empty without control characters")
    fd = os.open(
        raw,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
    )
    try:
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_MOUNTINFO_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MOUNTINFO_BYTES:
                raise ValueError(f"mountinfo exceeds {MAX_MOUNTINFO_BYTES} bytes")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _validate_token(token):
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LEN:
        raise ValueError(f"token must be 1..{MAX_TOKEN_LEN} characters")
    if "\x00" in token or _has_control_chars(token) or any(ch.isspace() for ch in token):
        raise ValueError("token must not contain NUL, control, or whitespace characters")
    return token


def parse_mountinfo(text):
    """Parse /proc/self/mountinfo into {mount_point: dict}."""
    if not isinstance(text, str):
        raise ValueError("mountinfo text must be a string")
    if "\x00" in text or len(text.encode("utf-8", errors="replace")) > MAX_MOUNTINFO_BYTES:
        raise ValueError("mountinfo text is invalid or exceeds size cap")
    mounts = {}
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lfields = left.split()
        rfields = right.split()
        if len(lfields) < 6 or len(rfields) < 3:
            continue
        mp = lfields[4].replace("\\040", " ")
        mounts[mp] = {
            "dev": lfields[2],
            "root": lfields[3],
            "mount_point": mp,
            "opts": set(lfields[5].split(",")),
            "fstype": rfields[0],
            "source": rfields[1],
            "super_opts": set(rfields[2].split(",")),
        }
    return mounts


def check_mounts(mountinfo_text):
    """DN-0006 test 1: /var/wcos-data and all three bind mounts share one ext4 dev, distinct from /, nosuid+nodev, no noexec."""
    mounts = parse_mountinfo(mountinfo_text)
    problems = []
    if "/" not in mounts:
        return ["missing / in mountinfo"]
    root_dev = mounts["/"]["dev"]
    data_devs = set()
    for p in ALL_DATA_PATHS:
        m = mounts.get(p)
        if not m:
            problems.append(f"{p} is not mounted")
            continue
        if m["dev"] == root_dev:
            problems.append(f"{p} is on the system partition ({root_dev})")
        if m["fstype"] != "ext4":
            problems.append(f"{p} fstype is {m['fstype']!r}, expected 'ext4'")
        all_opts = m["opts"] | m["super_opts"]
        for req in ("nosuid", "nodev"):
            if req not in all_opts:
                problems.append(f"{p} missing required mount option {req}")
        if "noexec" in all_opts:
            problems.append(f"{p} has forbidden mount option noexec")
        data_devs.add(m["dev"])
    if len(data_devs) > 1:
        problems.append(f"app-data paths span multiple filesystems: {sorted(data_devs)}")
    return problems


def check_unwritable_paths(root_dir, uid, gid, skip_prefixes=()):
    """DN-0006 test 2 (+ Testing addition 5): verify no directory under root_dir on the same device is writable by uid/gid."""
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise ValueError(f"uid must be a non-negative integer, got {uid!r}")
    if isinstance(gid, bool) or not isinstance(gid, int) or gid < 0:
        raise ValueError(f"gid must be a non-negative integer, got {gid!r}")
    root_dir = _assert_safe_path(root_dir, "root_dir")
    root_dev = root_dir.lstat().st_dev
    writable = []
    for cur, dirs, _files in os.walk(root_dir, followlinks=False):
        cur_p = pathlib.Path(cur)
        if any(cur == s or cur.startswith(s + "/") for s in skip_prefixes):
            dirs[:] = []
            continue
        try:
            st = cur_p.lstat()
        except OSError:
            dirs[:] = []
            continue
        if st.st_dev != root_dev:
            dirs[:] = []
            continue
        mode = st.st_mode
        can_write = (
            (st.st_uid == uid and bool(mode & 0o200))
            or (st.st_gid == gid and bool(mode & 0o020))
            or bool(mode & 0o002)
        )
        if can_write:
            writable.append(f"{cur} (mode={oct(mode & 0o7777)} uid={st.st_uid} gid={st.st_gid})")
    return [f"writable system dir for uid={uid}: {w}" for w in writable[:20]]


def check_empty_mountpoints(paths):
    """DN-0006 Testing addition 4: when the data partition is missing/damaged, nothing was written under the 3 paths on /."""
    problems = []
    for p in paths:
        path = _assert_safe_path(p, "mountpoint")
        if not path.exists():
            continue
        entries = [e.name for e in path.iterdir()]
        if entries:
            problems.append(f"{p} on system partition is not empty: {entries[:5]}")
    return problems


def check_missing_or_damaged(mountinfo_text, empty_paths=BIND_PATHS, log_text=""):
    """DN-0006 test 4 + Testing #2/#4: data partition unmounted, root mountpoints empty, WCOS-DATA: ERROR logged."""
    mounts = parse_mountinfo(mountinfo_text)
    problems = []
    if DATA_ROOT in mounts:
        problems.append(f"{DATA_ROOT} should not be mounted when partition is missing/damaged")
    root_dev = mounts.get("/", {}).get("dev")
    for bp in BIND_PATHS:
        m = mounts.get(bp)
        if m and root_dev and m["dev"] != root_dev:
            problems.append(f"{bp} is mounted on {m['dev']} instead of staying unmounted")
    problems.extend(check_empty_mountpoints(empty_paths))
    if log_text and "WCOS-DATA: ERROR" not in log_text:
        problems.append("journal/log missing WCOS-DATA: ERROR")
    return problems


def write_persist_sentinel(path, token):
    """Write and fsync a sentinel file on the app-data partition (for reboot, rollback, and power-loss checks)."""
    p = _assert_safe_path(path, "sentinel path")
    tok = _validate_token(token)
    try:
        existing = os.lstat(p)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise ValueError(f"sentinel path is not a regular file: {_scrub_pii(str(p))}")
    if p.parent.exists():
        _assert_writable_dir(p.parent, "sentinel parent")
    else:
        anc = p.parent
        while not anc.exists() and anc != anc.parent:
            anc = anc.parent
        _assert_writable_dir(anc, "sentinel ancestor")
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".wcos-sentinel.", dir=str(p.parent))
    try:
        _best_effort_fchmod(tmp_fd, 0o600)
        os.write(tmp_fd, (tok + "\n").encode("utf-8"))
        os.fsync(tmp_fd)
    except BaseException:
        os.close(tmp_fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.close(tmp_fd)
    os.replace(tmp_name, p)
    dir_fd = os.open(p.parent, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                raise
    finally:
        os.close(dir_fd)


def check_persist_sentinel(path, expected_token):
    """DN-0006 test 3 / test 5: verify synced sentinel survived reboot, A/B rollback, or power-cut."""
    try:
        p = _assert_safe_path(path, "sentinel path")
    except ValueError as e:
        return [f"unsafe sentinel path: {e}"]
    if not p.exists():
        return [f"sentinel missing: {p}"]
    try:
        got = _read_regular_text(p, MAX_SENTINEL_BYTES, "sentinel").strip()
    except (OSError, ValueError) as e:
        return [f"sentinel unreadable: {e}"]
    if got != expected_token:
        return [f"sentinel mismatch: got {got!r}, expected {expected_token!r}"]
    return []


def run_persist_reboot(sentinel_path, token, reboot_fn=None):
    """Two-boot persistence check for QEMU_REBOOT=1: boot 1 writes sentinel + reboots, boot 2 verifies."""
    p = _assert_safe_path(sentinel_path, "sentinel path")
    tok = _validate_token(token)
    if p.exists():
        bad = check_persist_sentinel(p, tok)
        return 0 if report("persist-reboot-rollback", bad) else 1
    write_persist_sentinel(p, tok)
    print(f"DATA-GUEST: STEP persist-write done ({p}), rebooting", flush=True)
    if reboot_fn is not None:
        reboot_fn()
    else:
        subprocess.run(["systemctl", "reboot"], check=True)
    return 0


def check_grow(data_root=DATA_ROOT, min_mib=4096, sentinel_path=None, expected_token=None, statvfs_fn=os.statvfs):
    """DN-0006 test 7: verify /var/wcos-data grew past min_mib while preserving existing files."""
    if isinstance(min_mib, bool) or not isinstance(min_mib, (int, float)) or not math.isfinite(min_mib) or min_mib < 0:
        raise ValueError(f"min_mib must be a non-negative finite number, got {min_mib!r}")
    _assert_safe_path(data_root, "data_root")
    problems = []
    try:
        st = statvfs_fn(data_root)
    except OSError as e:
        return [f"statvfs({data_root}) failed: {e}"]
    total_mib = (st.f_frsize * st.f_blocks) / (1024 * 1024)
    if total_mib < min_mib:
        problems.append(f"{data_root} size {total_mib:.1f} MiB < expected >= {min_mib} MiB after grow")
    if sentinel_path and expected_token is not None:
        problems.extend(check_persist_sentinel(sentinel_path, expected_token))
    return problems


def check_grow_noop(size_before_bytes, size_after_bytes):
    """DN-0006 test 7 (second boot): verify grow is a no-op when no trailing space remains."""
    if size_before_bytes != size_after_bytes:
        return [f"second-boot size changed ({size_before_bytes} -> {size_after_bytes})"]
    return []


def check_full_by_size(data_root=DATA_ROOT, chunk_bytes=1024 * 1024, max_chunks=2048, write_fn=None):
    """DN-0006 test 8 (bytes): fill data_root to ENOSPC, verify clean failure, permanently delete, verify recovery."""
    _assert_writable_dir(data_root, "data_root")
    if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or not (1 <= chunk_bytes <= MAX_CHUNK_BYTES):
        raise ValueError(f"chunk_bytes must be 1..{MAX_CHUNK_BYTES}")
    if isinstance(max_chunks, bool) or not isinstance(max_chunks, int) or not (1 <= max_chunks <= MAX_CHUNKS):
        raise ValueError(f"max_chunks must be 1..{MAX_CHUNKS}")
    problems = []
    td = pathlib.Path(tempfile.mkdtemp(prefix="wcos-fill-bytes-", dir=data_root))
    os.chmod(td, 0o700)
    hit_enospc = False
    chunk = b"\x5a" * chunk_bytes
    try:
        for i in range(max_chunks):
            target = td / f"blob-{i:04d}.bin"
            try:
                if write_fn is not None:
                    write_fn(target, chunk)
                else:
                    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600)
                    try:
                        os.write(fd, chunk)
                    finally:
                        os.close(fd)
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    hit_enospc = True
                    break
                problems.append(f"unexpected write error before ENOSPC: {e}")
                break
        if not hit_enospc and not problems:
            problems.append(f"did not hit ENOSPC within {max_chunks} chunks")
        # Permanent delete must free space so a follow-up write succeeds.
        shutil.rmtree(td, ignore_errors=False)
        td.mkdir(mode=0o700, parents=True, exist_ok=True)
        probe = td / "recovered.txt"
        try:
            fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600)
            try:
                os.write(fd, b"ok\n")
            finally:
                os.close(fd)
        except OSError as e:
            problems.append(f"write after permanent delete failed: {e}")
    finally:
        shutil.rmtree(td, ignore_errors=True)
    return problems


def check_full_by_inodes(data_root=DATA_ROOT, max_files=250000, create_fn=None):
    """DN-0006 test 8 (inodes): exhaust inodes to ENOSPC, verify clean failure, permanently delete, verify recovery."""
    _assert_writable_dir(data_root, "data_root")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or not (1 <= max_files <= MAX_INODE_FILES):
        raise ValueError(f"max_files must be 1..{MAX_INODE_FILES}")
    problems = []
    td = pathlib.Path(tempfile.mkdtemp(prefix="wcos-fill-inodes-", dir=data_root))
    os.chmod(td, 0o700)
    hit_enospc = False
    try:
        for i in range(max_files):
            target = td / f"f-{i:06d}"
            try:
                if create_fn is not None:
                    create_fn(target)
                else:
                    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600)
                    os.close(fd)
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    hit_enospc = True
                    break
                problems.append(f"unexpected inode error before ENOSPC: {e}")
                break
        if not hit_enospc and not problems:
            problems.append(f"did not hit ENOSPC within {max_files} files")
        shutil.rmtree(td, ignore_errors=False)
        td.mkdir(mode=0o700, parents=True, exist_ok=True)
        probe = td / "recovered.txt"
        try:
            fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600)
            try:
                os.write(fd, b"ok\n")
            finally:
                os.close(fd)
        except OSError as e:
            problems.append(f"inode creation after permanent delete failed: {e}")
    finally:
        shutil.rmtree(td, ignore_errors=True)
    return problems


def report(name, problems, detail="as expected"):
    line = ("; ".join(problems) or detail).replace("\n", " ").replace("\r", " ")
    print(f"DATA-GUEST: CHECK {name} {'FAIL' if problems else 'PASS'} - {line}", flush=True)
    return not problems


def main(argv=None):
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(
            "usage: guest_data_partition.py "
            "<mounts|persist-write TOKEN|persist-check TOKEN|persist-reboot TOKEN|missing-partition|damaged-partition|grow [TOKEN]|full-by-size|full-by-inodes>",
            file=sys.stderr,
        )
        return 2
    cmd = args[0]
    try:
        if cmd == "mounts" and len(args) == 1:
            bad = check_mounts(_read_mountinfo())
            return 0 if report("mounts", bad) else 1
        if cmd == "persist-write" and len(args) == 2:
            write_persist_sentinel(DEFAULT_SENTINEL, _validate_token(args[1]))
            return 0
        if cmd == "persist-check" and len(args) == 2:
            bad = check_persist_sentinel(DEFAULT_SENTINEL, _validate_token(args[1]))
            return 0 if report("persist-reboot-rollback", bad) else 1
        if cmd == "persist-reboot" and len(args) == 2:
            return run_persist_reboot(DEFAULT_SENTINEL, _validate_token(args[1]))
        if cmd in ("missing-partition", "damaged-partition") and len(args) == 1:
            bad = check_missing_or_damaged(_read_mountinfo())
            return 0 if report(cmd, bad) else 1
        if cmd == "grow" and len(args) in (1, 2):
            token = _validate_token(args[1]) if len(args) == 2 else None
            bad = check_grow(
                DATA_ROOT,
                min_mib=4096,
                sentinel_path=DEFAULT_SENTINEL if token else None,
                expected_token=token,
            )
            return 0 if report("grow-8gib", bad) else 1
        if cmd == "full-by-size" and len(args) == 1:
            bad = check_full_by_size(DATA_ROOT)
            return 0 if report("full-by-size", bad) else 1
        if cmd == "full-by-inodes" and len(args) == 1:
            bad = check_full_by_inodes(DATA_ROOT)
            return 0 if report("full-by-inodes", bad) else 1
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        print(f"guest_data_partition.py: error: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    print(f"unknown subcommand or wrong argument count: {_scrub_pii(' '.join(args))}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
