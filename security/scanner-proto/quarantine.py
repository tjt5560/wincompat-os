# SPDX-License-Identifier: MPL-2.0
"""Quarantine store for the WCOS security-suite prototype.

A quarantined file is *moved* (never deleted) into the store, XOR-scrambled so it cannot be
executed or matched in place, and described by a JSON metadata record that allows an exact restore
(original path, mode, owner, mtime, sha256). The store directory is mode 0700, every file in it 0600.

Layout of a store directory:
    <id>.qbin   scrambled content
    <id>.json   metadata (appears last, atomically: an item exists only once its record exists)

Durability: the blob and its directory entry are fsynced before the metadata is written, the
metadata and the directory are fsynced before the original is unlinked, and on restore the restored
file and its directory are fsynced before the store entry is removed. A crash at any point leaves
either the original or a complete quarantine item (or, at worst, both), never neither.

Everything read back from the store (metadata, ids) is treated as untrusted input.
"""
from __future__ import annotations

import datetime
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile

SCRAMBLE_KEY = 0x5A  # prototype only: obfuscation, not encryption
HEX64 = re.compile(r"^[0-9a-f]{64}$")
QID_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,100}$")
MAX_META_BYTES = 1 << 20
MAX_STORE_BYTES = 128 << 20      # all quarantined files together
KEEP_FREE = 200 << 20            # left on the disk for updates


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(r"(?:/(?:home|Users|run/media|media|mnt)/[^/\\\s\'\"\):,]+|/root(?:[/\\][^/\\\s\'\"\):,]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"\):,]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _WIN_USER_PATH_RE.sub("<user-dir>", _USER_PATH_RE.sub("/<user-dir>", str(text)))
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _best_effort_chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as e:
        if e.errno not in (
            errno.EPERM,
            errno.EOPNOTSUPP,
            getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
            errno.EINVAL,
        ):
            raise


def _assert_writable_dir(path: str, label: str) -> None:
    """Fail closed before creating or writing if deepest existing ancestor is 0o555 or ST_RDONLY."""
    cur = os.path.abspath(path)
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return
            cur = parent
            continue
        except OSError as e:
            raise QuarantineError(f"cannot inspect {label} {_scrub_user_path(cur)}: {_scrub_user_path(e)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise QuarantineError(f"refusing symlink ancestor in {label}: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise QuarantineError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise QuarantineError(f"{label} {_scrub_user_path(cur)} is read-only or not writable")
        try:
            vfs = os.statvfs(cur)
            if isinstance(getattr(vfs, "f_flag", None), int) and (vfs.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise QuarantineError(f"{label} {_scrub_user_path(cur)} is on a read-only filesystem")
        except OSError:
            pass
        if not os.access(cur, os.W_OK | os.X_OK):
            raise QuarantineError(f"{label} {_scrub_user_path(cur)} is read-only or not writable")
        return


class QuarantineError(Exception):
    pass


def _no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str):
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _check_safe_path(path: str, label: str, *, check_final_symlink: bool = True) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise QuarantineError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise QuarantineError(f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    for cand in (os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        norm_c = "/" + cand.lstrip("/") if cand.startswith("/") else cand
        for root in _FORBIDDEN_ROOTS:
            if norm_c == root or norm_c.startswith(root + os.sep):
                raise QuarantineError(f"refusing system path in {label}: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    parts = [p for p in absp.split(os.sep) if p]
    check_parts = parts if check_final_symlink else parts[:-1]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(check_parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise QuarantineError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise QuarantineError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise QuarantineError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


def _scramble(data: bytes) -> bytes:
    return bytes(b ^ SCRAMBLE_KEY for b in data)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fsync_dir(path: str) -> None:
    fd = os.open(path or ".", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_store(store: str) -> None:
    store = _check_safe_path(store, "quarantine store")
    if os.path.islink(store):
        raise QuarantineError(f"quarantine store {_scrub_user_path(store)} is a symlink; refusing")
    _assert_writable_dir(store, "quarantine store")
    try:
        os.makedirs(store, mode=0o700, exist_ok=True)
        if os.path.islink(store) or not os.path.isdir(store):
            raise QuarantineError(f"quarantine store {_scrub_user_path(store)} is not a directory")
        _assert_writable_dir(store, "quarantine store")
        _best_effort_chmod(store, 0o700)
    except OSError as e:
        raise QuarantineError(f"cannot use quarantine store {_scrub_user_path(store)}: {_scrub_user_path(e)}") from None


_ensure_store = ensure_store  # old name


def store_usage(store: str) -> dict:
    """Return DN-0006 quarantine storage accounting (128 MiB cap, 200 MiB free-space floor)."""
    try:
        used = 0
        jsons: set[str] = set()
        qbins: set[str] = set()
        with os.scandir(store) as it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                if stat.S_ISREG(st.st_mode):
                    used += st.st_size
                if e.name.endswith(".json"):
                    jsons.add(e.name[:-5])
                elif e.name.endswith(".qbin"):
                    qbins.add(e.name[:-5])
        disk = os.statvfs(store)
    except OSError as e:
        raise QuarantineError(f"cannot measure quarantine store {store}: {e}") from None
    avail = disk.f_bavail * disk.f_frsize
    cap_headroom = max(0, MAX_STORE_BYTES - used)
    disk_headroom = max(0, avail - KEEP_FREE)
    return {
        "used_bytes": used,
        "entry_count": len(jsons),
        "orphan_count": len(qbins - jsons),
        "max_store_bytes": MAX_STORE_BYTES,
        "keep_free_bytes": KEEP_FREE,
        "disk_avail_bytes": avail,
        "headroom_bytes": min(cap_headroom, disk_headroom),
    }


def cleanup_orphans(store: str) -> list[str]:
    """Remove orphan .qbin blobs that have no matching .json record (e.g. after power loss).
    Never touches any valid .json/.qbin pair or non-QID files. Returns removed filenames."""
    store = _check_safe_path(store, "quarantine store")
    if not os.path.isdir(store):
        return []
    removed: list[str] = []
    try:
        entries = set(os.listdir(store))
    except OSError as e:
        raise QuarantineError(f"cannot list quarantine store {store}: {e}") from None
    for name in sorted(entries):
        if not name.endswith(".qbin"):
            continue
        qid = name[:-5]
        if not QID_RE.match(qid):
            continue
        if (qid + ".json") in entries:
            continue
        full = os.path.join(store, name)
        try:
            st = os.lstat(full)
            if stat.S_ISREG(st.st_mode):
                os.remove(full)
                removed.append(name)
        except OSError:
            pass
    if removed:
        _fsync_dir(store)
    return removed


def check_room(store: str, size: int, meta_bytes: int = 0) -> None:
    """Refuse what doesn't fit. The caller leaves the file where it is, still detected; nothing older is dropped."""
    if size < 0 or meta_bytes < 0:
        raise QuarantineError("invalid negative size for quarantine room check")
    usage = store_usage(store)
    needed = size + meta_bytes
    if usage["used_bytes"] + needed > MAX_STORE_BYTES:
        raise QuarantineError(f"quarantine is full ({MAX_STORE_BYTES >> 20} MiB limit); the file was left in place")
    if usage["disk_avail_bytes"] - needed < KEEP_FREE:
        raise QuarantineError(f"less than {KEEP_FREE >> 20} MiB would stay free on the disk; the file was left in place")


def _new_id() -> str:
    return datetime.datetime.now().strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(4)


def _write_new(path: str, payload: bytes, created: list) -> None:
    """Create *path* exclusively (never follows a symlink, never overwrites), mode 0600, fsynced.
    The path is recorded in *created* the moment it exists, so a failure can clean up exactly it."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    created.append(path)
    with os.fdopen(fd, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())


def _load_quarantine_receipts():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().with_name("app_receipts.py")
    spec = importlib.util.spec_from_file_location("_wcos_quarantine_app_receipts", path)
    if spec is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    with open(path, "rb") as f:
        source = f.read()
    exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


def _warn_receipt_failure() -> None:
    try:
        import sys
        print("quarantine: receipt write failed", file=sys.stderr)
    except Exception:
        pass


def _write_quarantine_receipt(receipts_store, action: str, success: bool,
                              store, protected: list) -> None:
    try:
        from pathlib import Path

        if not isinstance(receipts_store, (str, Path)):
            raise ValueError("invalid receipts store")
        raw = str(receipts_store)
        if (not raw.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in raw)
                or ".." in Path(raw).parts):
            raise ValueError("receipts store must be an absolute path")
        target = os.path.realpath(raw)
        if os.path.islink(raw):
            raise ValueError("refusing symlinked receipts store")
        if isinstance(store, str):
            directory = os.path.realpath(store)
            if target == directory or target.startswith(directory.rstrip(os.sep) + os.sep):
                raise ValueError("receipts store is inside the quarantine store")
        here = os.path.dirname(os.path.realpath(__file__))
        for other in [*protected, os.path.join(here, "quarantine.py"),
                      os.path.join(here, "app_receipts.py")]:
            if not isinstance(other, (str, Path)):
                continue
            other_raw = str(other)
            if target == os.path.realpath(other_raw):
                raise ValueError("receipts store overlaps a quarantine file")
            if (os.path.exists(raw) and os.path.exists(other_raw)
                    and os.path.samefile(raw, other_raw)):
                raise ValueError("receipts store overlaps a quarantine file")

        ar = _load_quarantine_receipts()
        path = Path(raw)
        for line in ar._read_lines_no_follow(path, max_bytes=ar.DEFAULT_MAX_BYTES):
            if ar.validate_receipt(ar._strict_json_loads(line.decode("utf-8"))):
                raise ValueError("receipts store is invalid")

        outcomes = {
            "quarantine": ("quarantined", "File moved to quarantine", "File quarantine failed"),
            "restore": ("allowed", "File restored from quarantine", "Quarantine restore failed"),
            "delete": ("allowed", "Quarantined file permanently deleted",
                       "Permanent deletion from quarantine failed"),
        }
        outcome, summary, failure = outcomes[action]
        if not success:
            outcome, summary = "denied", failure
        receipt = ar.build_receipt(
            app_id="quarantine",
            app_name="Quarantine",
            event_type="file_touch_summary",
            resource="quarantine-" + action,
            outcome=outcome,
            summary=summary,
        )
        ar.append_receipt(path, receipt)
    except Exception:
        _warn_receipt_failure()


def _with_quarantine_receipt(action, operation, receipts_store, store, protected):
    try:
        result = operation()
    except BaseException:
        _write_quarantine_receipt(receipts_store, action, False, store, protected)
        raise
    _write_quarantine_receipt(receipts_store, action, True, store, protected)
    return result


def _quarantine_file(path: str, store: str, detections: list | None = None,
                    expect_sha256: str | None = None) -> dict:
    """Move *path* into *store*. Returns the metadata record (including its 'id').

    expect_sha256: the digest the scanner computed. If the file's content no longer matches it, the
    file changed after it was scanned and is not quarantined (it may be a different, innocent file).
    """
    path = _check_safe_path(path, "source path")
    store = _check_safe_path(store, "quarantine store")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as e:
        raise QuarantineError(f"cannot open {path}: {e}") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise QuarantineError(f"not a regular file: {_scrub_user_path(path)}")
    if (st.st_mode & 0o444) == 0:
        os.close(fd)
        raise QuarantineError(f"cannot read {_scrub_user_path(path)}: permission denied")
    src_dir = os.path.dirname(path) or "."
    try:
        src_dir_st = os.lstat(src_dir)
        if (src_dir_st.st_mode & 0o222) == 0:
            os.close(fd)
            raise QuarantineError(f"cannot quarantine {_scrub_user_path(path)} from read-only directory; file left in place")
    except OSError:
        pass
    try:
        src_vfs = os.statvfs(src_dir)
        st_rdonly = getattr(os, "ST_RDONLY", 1)
        if isinstance(getattr(src_vfs, "f_flag", None), int) and (src_vfs.f_flag & st_rdonly):
            os.close(fd)
            raise QuarantineError(f"cannot quarantine {_scrub_user_path(path)} from read-only media; file left in place")
    except OSError:
        pass
    try:
        ensure_store(store)
        check_room(store, st.st_size)        # before reading, so a huge file can't use up memory
    except QuarantineError:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        try:
            data = f.read(st.st_size + 1)
        except OSError as e:
            raise QuarantineError(f"cannot read {path}: {e}") from None
    if len(data) != st.st_size:
        raise QuarantineError(f"{path} changed while it was being read; not quarantined")
    digest = _sha256(data)
    if expect_sha256 is not None and digest != expect_sha256:
        raise QuarantineError(f"{path} changed after it was scanned (sha256 differs); not quarantined")
    created: list = []     # only files THIS call created are ever removed on failure

    def cleanup():
        for p in created:
            try:
                os.remove(p)
            except OSError:
                pass

    try:
        for _attempt in range(20):    # ids are random; a collision must never touch the existing item
            qid = _new_id()
            blob = os.path.join(store, qid + ".qbin")
            meta_path = os.path.join(store, qid + ".json")
            if os.path.lexists(meta_path):
                continue
            try:
                _write_new(blob, _scramble(data), created)
            except FileExistsError:   # only raised by the exclusive create: nothing of ours exists
                continue
            break
        else:
            raise QuarantineError("could not allocate a unique quarantine id")
        meta = {
            "id": qid,
            "original_path": path,
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mtime_ns": st.st_mtime_ns,
            "size": len(data),
            "sha256": digest,
            "quarantined_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "detections": detections or [],
        }
        tmp = meta_path + ".tmp"
        _write_new(tmp, json.dumps(meta, indent=2, allow_nan=False).encode("utf-8"), created)
        _fsync_dir(store)                    # blob + tmp entries durable before the record appears
        os.replace(tmp, meta_path)           # metadata appears atomically, last
        created.remove(tmp)
        created.append(meta_path)
        _fsync_dir(store)                    # record durable before the original is unlinked
    except OSError as e:
        cleanup()
        raise QuarantineError(f"could not write quarantine entry for {path}: {e}") from e
    except QuarantineError:
        cleanup()
        raise
    try:
        now = os.lstat(path)
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise QuarantineError(f"{path} was replaced while it was being quarantined; left in place")
        os.remove(path)
    except QuarantineError:
        cleanup()
        raise
    except OSError as e:  # keep the store consistent if the original cannot be removed
        cleanup()
        raise QuarantineError(f"could not remove original {path}: {e}") from e
    try:
        _fsync_dir(os.path.dirname(path))
    except OSError:
        pass  # the item is safe in the store either way
    return meta


def _check_meta(meta, qid: str | None = None) -> dict:
    """Validate a metadata record read from disk. Raises ValueError on any problem."""
    if not isinstance(meta, dict):
        raise ValueError("not an object")
    def is_int(v):
        return isinstance(v, int) and not isinstance(v, bool)
    mid = meta.get("id")
    if not isinstance(mid, str) or not QID_RE.match(mid) or (qid is not None and mid != qid):
        raise ValueError("bad id")
    op = meta.get("original_path")
    if (
        not isinstance(op, str)
        or not op
        or "\x00" in op
        or len(op) > 4096
        or not os.path.isabs(op)
        or op.endswith(os.sep)
        or ".." in op.replace("\\", "/").split("/")
    ):
        raise ValueError("bad original_path")
    for k, hi in (("mode", 0o7777), ("uid", 2 ** 32 - 1), ("gid", 2 ** 32 - 1)):
        if not is_int(meta.get(k)) or not 0 <= meta[k] <= hi:
            raise ValueError(f"bad {k}")
    if not is_int(meta.get("mtime_ns")) or not 0 <= meta["mtime_ns"] < 2 ** 63:
        raise ValueError("bad mtime_ns")
    if not isinstance(meta.get("sha256"), str) or not HEX64.match(meta["sha256"]):
        raise ValueError("bad sha256")
    if "size" in meta and (not is_int(meta["size"]) or meta["size"] < 0):
        raise ValueError("bad size")
    det = meta.get("detections", [])
    if not isinstance(det, list) or not all(isinstance(d, dict) and isinstance(d.get("name", ""), str) for d in det):
        raise ValueError("bad detections")
    return meta


def _read_meta(path: str):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("record is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(errno.EACCES, "record is unreadable")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        raw = f.read(MAX_META_BYTES + 1)
    if len(raw) > MAX_META_BYTES:
        raise ValueError("record too large")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dups,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        raise ValueError("record nested too deeply") from None


def list_quarantine(store: str) -> list:
    """Every record is validated; invalid ones are listed as corrupt (never raises for bad content)."""
    store = _check_safe_path(store, "quarantine store")
    if not os.path.isdir(store):
        return []
    out = []
    for name in sorted(os.listdir(store)):
        if name.endswith(".json"):
            qid = name[:-5]
            try:
                meta = _check_meta(_read_meta(os.path.join(store, name)), qid)
                meta.setdefault("size", 0)
                meta.setdefault("detections", [])
                out.append(meta)
            except (OSError, ValueError):  # one corrupt record must not hide the others
                out.append({"id": qid, "original_path": "?", "size": 0, "detections": [], "corrupt": True})
    return out


def _load(store: str, qid: str) -> tuple[dict, str]:
    store = _check_safe_path(store, "quarantine store")
    if not isinstance(qid, str) or not QID_RE.match(qid):
        raise QuarantineError(f"invalid quarantine id: {qid!r}")
    meta_path = os.path.join(store, qid + ".json")
    if not os.path.isfile(meta_path):
        raise QuarantineError(f"no such quarantine item: {qid}")
    try:
        meta = _check_meta(_read_meta(meta_path), qid)
    except (OSError, ValueError) as e:
        raise QuarantineError(f"quarantine record {qid} is unreadable or corrupt: {e}") from None
    return meta, os.path.join(store, qid + ".qbin")


def _restore_file(store: str, qid: str, dest: str | None = None, overwrite: bool = False) -> str:
    """Restore item *qid* to its original path (or *dest*). Returns the restored path.

    The record's original_path is untrusted (validated, never followed through a symlink, setuid/
    setgid/sticky bits dropped). The temporary file is created exclusively next to the target, so a
    pre-planted symlink at a predictable temp name cannot redirect the write.
    """
    store = _check_safe_path(store, "quarantine store")
    meta, blob = _load(store, qid)
    raw_target = dest if dest is not None else meta["original_path"]
    if not isinstance(raw_target, str) or not raw_target or "\x00" in raw_target:
        raise QuarantineError("invalid restore target: empty or NUL byte")
    rstore = os.path.realpath(store)
    rdir = os.path.realpath(os.path.dirname(os.path.abspath(raw_target)))
    if rdir == rstore or rdir.startswith(rstore + os.sep):
        raise QuarantineError("refusing to restore into the quarantine store")
    target = _check_safe_path(raw_target, "restore target", check_final_symlink=not overwrite)
    if os.path.isdir(target) and not os.path.islink(target):
        raise QuarantineError(f"refusing to overwrite directory: {target}")
    if os.path.lexists(target) and not overwrite:
        raise QuarantineError(f"refusing to overwrite existing file: {target}")
    try:
        bfd = os.open(blob, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            bst = os.fstat(bfd)
            if not stat.S_ISREG(bst.st_mode):
                raise QuarantineError(f"quarantined content of {qid} is not a regular file")
            if (bst.st_mode & 0o444) == 0:
                raise QuarantineError(f"quarantined content of {qid} is unreadable: permission denied")
            if bst.st_size > MAX_STORE_BYTES:
                raise QuarantineError(f"quarantined content of {qid} exceeds store size limit")
        except Exception:
            os.close(bfd)
            raise
        with os.fdopen(bfd, "rb") as f:
            raw_blob = f.read(MAX_STORE_BYTES + 1)
        if len(raw_blob) > MAX_STORE_BYTES:
            raise QuarantineError(f"quarantined content of {qid} exceeds store size limit")
        data = _scramble(raw_blob)
    except OSError as e:
        raise QuarantineError(f"quarantined content of {qid} is unreadable: {e}") from None
    if _sha256(data) != meta["sha256"]:
        raise QuarantineError(f"quarantined content of {qid} is corrupt (sha256 mismatch)")
    _assert_writable_dir(os.path.dirname(target) or ".", "restore directory")
    tmp = None
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".wcos-restore-", dir=os.path.dirname(target))  # O_EXCL, 0600
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fchmod(f.fileno(), meta["mode"] & 0o777)
            except OSError as chmod_err:
                if chmod_err.errno not in (
                    errno.EPERM,
                    errno.EOPNOTSUPP,
                    getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                    errno.EINVAL,
                ):
                    raise
            try:
                os.fchown(f.fileno(), meta["uid"], meta["gid"])
            except PermissionError:
                pass  # non-root restore keeps the restoring user as owner
            os.utime(f.fileno(), ns=(meta["mtime_ns"], meta["mtime_ns"]))
            os.fsync(f.fileno())
        if overwrite:
            os.replace(tmp, target)
        else:
            try:
                os.link(tmp, target)     # atomic no-clobber: fails if the name appeared meanwhile
            except FileExistsError:
                raise QuarantineError(f"refusing to overwrite existing file: {target}") from None
            os.unlink(tmp)
        tmp = None
        _fsync_dir(os.path.dirname(target))
    except QuarantineError:
        _rm(tmp)
        raise
    except (OSError, TypeError, ValueError, OverflowError) as e:  # the quarantined copy stays until restore succeeded
        _rm(tmp)
        raise QuarantineError(f"restore of {qid} failed, item kept in quarantine: {e}") from None
    # restored file and directory are durable: only now remove the store entry (record first)
    os.remove(os.path.join(store, qid + ".json"))
    os.remove(blob)
    _fsync_dir(store)
    return target


def _rm(p):
    if p:
        try:
            os.remove(p)
        except OSError:
            pass


def _delete_file(store: str, qid: str) -> None:
    """Permanently delete a quarantined item."""
    _, blob = _load(store, qid)
    for p in (os.path.join(store, qid + ".json"), blob):
        if os.path.lexists(p):
            os.remove(p)
    _fsync_dir(store)


def quarantine_file(path: str, store: str, detections: list | None = None,
                    expect_sha256: str | None = None, *, receipts_store=None) -> dict:
    if receipts_store is None:
        return _quarantine_file(path, store, detections, expect_sha256)
    return _with_quarantine_receipt(
        "quarantine", lambda: _quarantine_file(path, store, detections, expect_sha256),
        receipts_store, store, [path])


def restore_file(store: str, qid: str, dest: str | None = None, overwrite: bool = False,
                 *, receipts_store=None) -> str:
    if receipts_store is None:
        return _restore_file(store, qid, dest, overwrite)
    protected = [dest]
    try:
        meta, _ = _load(store, qid)
        protected.append(meta.get("original_path"))
    except Exception:
        pass
    return _with_quarantine_receipt(
        "restore", lambda: _restore_file(store, qid, dest, overwrite),
        receipts_store, store, protected)


def delete_file(store: str, qid: str, *, receipts_store=None) -> None:
    if receipts_store is None:
        return _delete_file(store, qid)
    protected = []
    try:
        meta, _ = _load(store, qid)
        protected.append(meta.get("original_path"))
    except Exception:
        pass
    return _with_quarantine_receipt(
        "delete", lambda: _delete_file(store, qid),
        receipts_store, store, protected)


quarantine_file.__doc__ = _quarantine_file.__doc__
restore_file.__doc__ = _restore_file.__doc__
delete_file.__doc__ = _delete_file.__doc__


def _is_cli_receipts_readonly_dir(path: str) -> bool:
    try:
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode) and (st.st_mode & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st_vfs = os.statvfs(path)
        if st_vfs.f_flag & getattr(os, "ST_RDONLY", 0):
            return True
    except OSError:
        pass
    return not os.access(path, os.W_OK | os.X_OK)


def _assert_cli_receipts_writable(path: str, label: str) -> None:
    cur = os.path.abspath(path)
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return
            cur = parent
            continue
        except OSError as e:
            raise QuarantineError(f"cannot inspect {label} {_scrub_user_path(cur)}: {_scrub_user_path(e)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise QuarantineError(f"{label} ancestor must not be a symlink: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise QuarantineError(f"{label} ancestor is not a directory: {_scrub_user_path(cur)}")
        if _is_cli_receipts_readonly_dir(cur):
            raise QuarantineError(f"{label} is read-only: {_scrub_user_path(cur)}")
        return


def check_cli_receipts_store(raw, store, protected, *, error=QuarantineError,
                             check_path=None, check_writable=None) -> str:
    """Validate an explicitly requested receipt store without creating or changing files."""
    check_path = check_path or _check_safe_path
    check_writable = check_writable or _assert_cli_receipts_writable

    if not isinstance(raw, str) or not raw.startswith("/"):
        raise error("--receipts-store must be an absolute path")
    check_path(raw, "--receipts-store", check_final_symlink=True)
    if raw.endswith("/") or os.path.basename(raw) in ("", ".", "..") or "\\" in raw:
        raise error("--receipts-store must name a file")
    target = "/" + os.path.normpath(raw).lstrip("/")

    def inside(child, parent):
        return child == parent or child.startswith(parent.rstrip("/") + "/")

    def overlaps(other):
        if other is None:
            return False
        for candidate in {os.path.abspath(other), os.path.realpath(other)}:
            if inside(target, candidate) or inside(candidate, target):
                return True
            if os.path.lexists(target) and os.path.lexists(candidate):
                if os.path.samefile(target, candidate):
                    return True
        return False

    if os.path.isdir(store):
        for item in list_quarantine(store):
            original = item.get("original_path")
            if isinstance(original, str) and os.path.isabs(original):
                protected.append(("quarantined file", original))

    for label, other in protected:
        if overlaps(other):
            raise error(f"--receipts-store overlaps {label}")

    check_writable(os.path.dirname(target), "--receipts-store directory")
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise error("--receipts-store must be a regular file")
        if st.st_nlink != 1:
            raise error("--receipts-store must not be a hard link")
        if not (st.st_mode & 0o222) or not os.access(target, os.R_OK | os.W_OK):
            raise error("--receipts-store is not readable and writable")

    from pathlib import Path
    try:
        ar = _load_quarantine_receipts()
        for line in ar._read_lines_no_follow(Path(target), max_bytes=ar.DEFAULT_MAX_BYTES):
            if ar.validate_receipt(ar._strict_json_loads(line.decode("utf-8"))):
                raise ValueError("invalid receipt")
    except Exception as e:
        raise error(f"--receipts-store cannot be used: {_scrub_user_path(e)}") from None
    return target
