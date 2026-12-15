"""Quarantine store for the WCOS security-suite prototype (M0).

A quarantined file is *moved* (never deleted) into the store, XOR-scrambled so it
cannot be executed or matched in place, and described by a JSON metadata record
that allows an exact restore (original path, mode, owner, mtime, sha256).

Layout of a store directory (created mode 0700):
    <id>.qbin   scrambled content
    <id>.json   metadata
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import secrets
import shutil
import stat

SCRAMBLE_KEY = 0x5A  # prototype only: obfuscation, not encryption


class QuarantineError(Exception):
    pass


def _scramble(data: bytes) -> bytes:
    return bytes(b ^ SCRAMBLE_KEY for b in data)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ensure_store(store: str) -> None:
    os.makedirs(store, mode=0o700, exist_ok=True)
    os.chmod(store, 0o700)


def quarantine_file(path: str, store: str, detections: list | None = None) -> dict:
    """Move *path* into *store*. Returns the metadata record (including its 'id')."""
    path = os.path.abspath(path)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise QuarantineError(f"not a regular file: {path}")
    _ensure_store(store)
    with open(path, "rb") as f:
        data = f.read()
    qid = datetime.datetime.now().strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(4)
    blob = os.path.join(store, qid + ".qbin")
    meta_path = os.path.join(store, qid + ".json")
    meta = {
        "id": qid,
        "original_path": path,
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime_ns": st.st_mtime_ns,
        "size": len(data),
        "sha256": _sha256(data),
        "quarantined_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "detections": detections or [],
    }
    # Fault-tolerant ordering: the original is removed only after blob and metadata are fully written;
    # any failure before that leaves the original untouched and removes partial store entries.
    # (Verified by tests/test_fault_injection.py, which injects a failure at every step.)
    def _cleanup():
        for p in (blob, meta_path, meta_path + ".tmp"):
            try:
                os.remove(p)
            except OSError:
                pass

    try:
        fd = os.open(blob, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(_scramble(data))
            f.flush()
            os.fsync(f.fileno())
        with open(meta_path + ".tmp", "w") as f:
            json.dump(meta, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(meta_path + ".tmp", meta_path)  # metadata appears atomically, last
    except OSError as e:
        _cleanup()
        raise QuarantineError(f"could not write quarantine entry for {path}: {e}") from e
    try:
        os.remove(path)
    except OSError as e:  # keep the store consistent if the original cannot be removed
        _cleanup()
        raise QuarantineError(f"could not remove original {path}: {e}") from e
    return meta


def list_quarantine(store: str) -> list:
    if not os.path.isdir(store):
        return []
    out = []
    for name in sorted(os.listdir(store)):
        if name.endswith(".json"):
            try:
                with open(os.path.join(store, name)) as f:
                    meta = json.load(f)
                if not isinstance(meta, dict) or "id" not in meta:
                    raise ValueError("not a quarantine record")
                out.append(meta)
            except (OSError, ValueError):  # one corrupt record must not hide the others
                out.append({"id": name[:-5], "original_path": "?", "size": 0, "detections": [],
                            "corrupt": True})
    return out


def _load(store: str, qid: str) -> tuple[dict, str]:
    if not qid or "/" in qid or qid.startswith("."):
        raise QuarantineError(f"invalid quarantine id: {qid!r}")
    meta_path = os.path.join(store, qid + ".json")
    if not os.path.isfile(meta_path):
        raise QuarantineError(f"no such quarantine item: {qid}")
    try:
        with open(meta_path) as f:
            meta = json.load(f)
        if not isinstance(meta, dict) or not all(k in meta for k in ("original_path", "mode", "uid", "gid", "mtime_ns", "sha256")):
            raise ValueError("incomplete record")
    except (OSError, ValueError) as e:
        raise QuarantineError(f"quarantine record {qid} is unreadable or corrupt: {e}") from None
    return meta, os.path.join(store, qid + ".qbin")


def restore_file(store: str, qid: str, dest: str | None = None, overwrite: bool = False) -> str:
    """Restore item *qid* to its original path (or *dest*). Returns the restored path."""
    meta, blob = _load(store, qid)
    target = os.path.abspath(dest or meta["original_path"])
    if os.path.lexists(target) and not overwrite:
        raise QuarantineError(f"refusing to overwrite existing file: {target}")
    try:
        with open(blob, "rb") as f:
            data = _scramble(f.read())
    except OSError as e:
        raise QuarantineError(f"quarantined content of {qid} is unreadable: {e}") from None
    if _sha256(data) != meta["sha256"]:
        raise QuarantineError(f"quarantined content of {qid} is corrupt (sha256 mismatch)")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    tmp = target + ".wcos-restore-tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, meta["mode"])
        try:
            os.chown(tmp, meta["uid"], meta["gid"])
        except PermissionError:
            pass  # non-root restore keeps the restoring user as owner
        os.utime(tmp, ns=(meta["mtime_ns"], meta["mtime_ns"]))
        os.replace(tmp, target)
    except (OSError, TypeError, ValueError) as e:  # the quarantined copy stays until the restore succeeded
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise QuarantineError(f"restore of {qid} failed, item kept in quarantine: {e}") from None
    os.remove(blob)
    os.remove(os.path.join(store, qid + ".json"))
    return target


def delete_file(store: str, qid: str) -> None:
    """Permanently delete a quarantined item."""
    _, blob = _load(store, qid)
    for p in (blob, os.path.join(store, qid + ".json")):
        if os.path.exists(p):
            os.remove(p)
