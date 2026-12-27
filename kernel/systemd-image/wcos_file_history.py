#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-28) local user-folder file history and restore CLI.

Creates bounded, hard-link deduplicated, SHA-256 verified local snapshots of
user folders on wcos-data onto a user-chosen backup destination (external or
second disk), lists per-file/folder timelines for Shell's restore UI, and
restores earlier versions fail-closed without ever touching system partitions.

Host-testable, offline, local-only, zero network.
"""
from __future__ import annotations

import argparse
import datetime as dt
import errno
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import sys

SCHEMA_VERSION = "wcos-file-history-v1"
MANIFEST_SCHEMA = "wcos-file-history-manifest-v1"
MAX_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB per file safety cap
MAX_SNAPSHOTS = 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # 16 MiB manifest safety cap

FORBIDDEN_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")

FORBIDDEN_SYSTEM_ROOTS: frozenset[str] = frozenset({
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/efi",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
})


USER_PATH_PII_RE = re.compile(
    r"""(?:([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\])[^/\\\s'"\,;]+|([A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'",;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))([/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))))""",
    re.IGNORECASE,
)


def _decode_pct_ascii(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"(?i)%(?:u00)?([0-9A-Fa-f]{2})|&#(?:x([0-9A-Fa-f]{1,4})|([0-9]{1,4}));|&(bsol|sol);",
            lambda m: (
                chr(int(m.group(1), 16)) if (m.group(1) and 0x20 <= int(m.group(1), 16) <= 0x7E)
                else chr(int(m.group(2), 16)) if (m.group(2) and 0x20 <= int(m.group(2), 16) <= 0x7E)
                else chr(int(m.group(3), 10)) if (m.group(3) and 0x20 <= int(m.group(3), 10) <= 0x7E)
                else ("\\" if (m.group(4) or "").lower() == "bsol" else "/" if m.group(4) else m.group(0))
            ),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_user_path(text: str) -> str:
    def _sub(m: re.Match[str]) -> str:
        if m.group(3):
            return "/<user-dir>"
        return f"{m.group(1) or m.group(2)}[REDACTED]"
    if "%" in text or "&" in text:
        dec = _decode_pct_ascii(text)
        if dec != text:
            dec_out = USER_PATH_PII_RE.sub(_sub, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_sub, text)
    return out


def _is_readonly_fs(path: pathlib.Path) -> bool:
    probe = path
    while not probe.exists() and not probe.is_symlink() and probe != probe.parent:
        probe = probe.parent
    try:
        st_mode = os.lstat(probe).st_mode
        if stat.S_ISLNK(st_mode):
            return False
        if stat.S_ISDIR(st_mode) and (stat.S_IMODE(st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st = os.statvfs(probe)
    except OSError:
        return False
    fl = getattr(st, "f_flag", None)
    return isinstance(fl, int) and bool(fl & getattr(os, "ST_RDONLY", 1))


def _best_effort_chmod(target: pathlib.Path | int, mode: int) -> None:
    try:
        if isinstance(target, int):
            os.fchmod(target, mode)
        else:
            os.chmod(target, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _best_effort_copystat(src: pathlib.Path, dst: pathlib.Path) -> None:
    try:
        shutil.copystat(src, dst, follow_symlinks=False)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _is_forbidden_virtual_path(path: pathlib.Path) -> bool:
    raw = str(path).replace("\\", "/")
    candidates = (
        raw,
        os.path.normpath(raw),
        str(path.resolve(strict=False)),
    )
    for cand in candidates:
        c = cand
        while c.startswith("//"):
            c = c[1:]
        for pref in FORBIDDEN_VIRTUAL_PREFIXES:
            if c == pref or c.startswith(pref + "/"):
                return True
    return False


def _assert_safe_root(path: pathlib.Path, label: str) -> pathlib.Path:
    raw_s = str(path)
    if not raw_s.strip() or "\x00" in raw_s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError(f"{label} must not be empty or contain NUL/control characters")
    if ".." in path.parts or ".." in raw_s.replace("\\", "/").split("/"):
        raise ValueError(f"{label} must not contain '..' traversal: {_redact_user_path(str(path))}")
    if _is_forbidden_virtual_path(path):
        raise ValueError(f"refusing to operate on a protected system root: {_redact_user_path(str(path))}")
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {_redact_user_path(str(path))}")
    cur = path.parent
    while True:
        if cur.is_symlink():
            raise ValueError(f"{label} must not traverse a symlinked parent: {_redact_user_path(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"non-directory ancestor refused for {label}: {_redact_user_path(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    res = path.resolve(strict=False)
    if str(res) in FORBIDDEN_SYSTEM_ROOTS or _is_forbidden_virtual_path(res):
        raise ValueError("refusing to operate on a protected system root")
    if os.path.lexists(raw_s):
        st = os.lstat(raw_s)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"{label} must not be a special file: {_redact_user_path(str(path))}")
    return res


def _strict_json_loads(raw: str) -> dict:
    def _reject_const(val: str) -> None:
        raise ValueError(f"non-finite JSON constant not allowed: {val}")

    def _no_dups(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    data = json.loads(raw, parse_constant=_reject_const, object_pairs_hook=_no_dups)
    if not isinstance(data, dict):
        raise ValueError("manifest JSON must be an object")
    return data


def _sha256_file(path: pathlib.Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_redact_user_path(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"unreadable file refused: {_redact_user_path(str(path))}")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def _write_atomic(path: pathlib.Path, content: str, mode: int = 0o600) -> None:
    _assert_safe_root(path, "output")
    if path.exists() and path.is_dir():
        raise ValueError(f"refusing to overwrite directory: {_redact_user_path(str(path))}")
    if _is_readonly_fs(path.parent):
        raise PermissionError(f"read-only directory refused: {_redact_user_path(str(path.parent))}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".wcos-fh-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp_path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            _best_effort_chmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _validate_roots(data_root: pathlib.Path, backup_root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    d_res = _assert_safe_root(data_root, "data_root")
    b_res = _assert_safe_root(backup_root, "backup_root")
    if d_res == b_res or str(b_res).startswith(str(d_res) + os.sep) or str(d_res).startswith(str(b_res) + os.sep):
        raise ValueError("data_root and backup_root must not overlap")
    return d_res, b_res


def _safe_relpath(rel: str) -> pathlib.PurePosixPath:
    if not isinstance(rel, str) or "\x00" in rel or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel):
        raise ValueError(f"unsafe relative path: {rel!r}")
    raw = rel.strip().replace("\\", "/")
    if not raw or raw.startswith("/"):
        raise ValueError(f"path must be relative: {rel!r}")
    p = pathlib.PurePosixPath(raw)
    if any(part in ("", ".", "..") for part in p.parts):
        raise ValueError(f"unsafe relative path: {rel!r}")
    return p


def _list_snapshot_dirs(backup_root: pathlib.Path) -> list[pathlib.Path]:
    snaps_dir = backup_root / "snapshots"
    if snaps_dir.is_symlink():
        raise ValueError(f"refusing symlinked snapshots directory: {_redact_user_path(str(snaps_dir))}")
    if not snaps_dir.is_dir():
        return []
    return sorted(
        p for p in snaps_dir.iterdir()
        if p.is_dir() and not p.is_symlink() and (p / "MANIFEST.json").is_file()
    )


def _load_manifest(snap_dir: pathlib.Path) -> dict:
    mf = snap_dir / "MANIFEST.json"
    if mf.is_symlink() or not mf.is_file():
        raise ValueError(f"missing or symlinked manifest in {snap_dir.name}")
    try:
        fd = os.open(mf, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        raise ValueError(f"cannot open manifest in {snap_dir.name}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"manifest is not a regular file in {snap_dir.name}")
        if st.st_size > MAX_MANIFEST_BYTES:
            raise ValueError(f"manifest exceeds safety limit ({MAX_MANIFEST_BYTES} bytes)")
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_MANIFEST_BYTES + 1)
        if len(raw_bytes) > MAX_MANIFEST_BYTES:
            raise ValueError(f"manifest exceeds safety limit ({MAX_MANIFEST_BYTES} bytes)")
        raw = raw_bytes.decode("utf-8")
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    data = _strict_json_loads(raw)
    if data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"unexpected manifest schema in {snap_dir.name}")
    if not isinstance(data.get("snapshot_id"), str) or not isinstance(data.get("created_at_utc"), str):
        raise ValueError(f"malformed manifest metadata in {snap_dir.name}")
    files = data.get("files")
    if not isinstance(files, dict):
        raise ValueError(f"manifest files field must be an object in {snap_dir.name}")
    for rel_key, meta in files.items():
        _safe_relpath(rel_key)
        if not isinstance(meta, dict):
            raise ValueError(f"malformed file entry for {rel_key!r} in {snap_dir.name}")
        if not isinstance(meta.get("sha256"), str) or not isinstance(meta.get("size"), int) or isinstance(meta.get("size"), bool):
            raise ValueError(f"malformed file hash/size for {rel_key!r} in {snap_dir.name}")
    return data


def create_snapshot(
    data_root: pathlib.Path,
    backup_root: pathlib.Path,
    label: str = "",
    max_snapshots: int = 24,
) -> dict:
    d_res, b_res = _validate_roots(data_root, backup_root)
    if not d_res.is_dir():
        raise ValueError(f"data_root does not exist: {_redact_user_path(str(d_res))}")
    if isinstance(max_snapshots, bool) or max_snapshots < 1 or max_snapshots > MAX_SNAPSHOTS:
        raise ValueError(f"max_snapshots must be between 1 and {MAX_SNAPSHOTS}")

    if _is_readonly_fs(b_res):
        raise ValueError("backup_root is on a read-only filesystem")
    b_res.mkdir(parents=True, exist_ok=True, mode=0o700)
    _best_effort_chmod(b_res, 0o700)
    snaps_dir = b_res / "snapshots"
    if snaps_dir.is_symlink():
        raise ValueError(f"refusing symlinked snapshots directory: {_redact_user_path(str(snaps_dir))}")
    snaps_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _best_effort_chmod(snaps_dir, 0o700)

    existing = _list_snapshot_dirs(b_res)
    prev_dir = existing[-1] if existing else None
    prev_files: dict[str, dict] = {}
    if prev_dir is not None:
        prev_mf = _load_manifest(prev_dir)
        prev_files = prev_mf.get("files", {})

    now = dt.datetime.now(dt.timezone.utc)
    base_id = now.strftime("%Y%m%dT%H%M%SZ")
    seq = 1
    while (snaps_dir / f"{base_id}-{seq:02d}").exists():
        seq += 1
    snap_id = f"{base_id}-{seq:02d}"
    snap_dir = snaps_dir / snap_id
    files_dir = snap_dir / "files"
    snap_dir.mkdir(parents=False, exist_ok=False)
    try:
        _best_effort_chmod(snap_dir, 0o700)
        files_dir.mkdir(parents=False, exist_ok=False)
        _best_effort_chmod(files_dir, 0o700)

        manifest_files: dict[str, dict] = {}
        dedup_count = 0
        copied_count = 0
        skipped_symlinks = 0
        total_bytes = 0

        def _on_walk_err(exc: OSError) -> None:
            raise ValueError(f"cannot traverse data_root: {exc}") from exc

        for cur_dir, dirnames, filenames in os.walk(d_res, followlinks=False, onerror=_on_walk_err):
            dirnames[:] = sorted(d for d in dirnames if not (pathlib.Path(cur_dir) / d).is_symlink())
            for fname in sorted(filenames):
                src = pathlib.Path(cur_dir) / fname
                if src.is_symlink() or not src.is_file():
                    skipped_symlinks += 1
                    continue
                st = src.stat()
                if st.st_size > MAX_FILE_BYTES:
                    raise ValueError(f"file exceeds safety limit ({MAX_FILE_BYTES} bytes): {src.name}")
                rel = src.relative_to(d_res).as_posix()
                digest = _sha256_file(src)
                dst = files_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

                linked = False
                if prev_dir is not None and rel in prev_files:
                    pf = prev_files[rel]
                    prev_src = prev_dir / "files" / rel
                    if (
                        pf.get("sha256") == digest
                        and pf.get("size") == st.st_size
                        and prev_src.is_file()
                        and not prev_src.is_symlink()
                    ):
                        try:
                            os.link(prev_src, dst)
                            linked = True
                            dedup_count += 1
                        except OSError:
                            linked = False
                if not linked:
                    shutil.copyfile(src, dst)
                    _best_effort_copystat(src, dst)
                    copied_count += 1

                total_bytes += st.st_size
                manifest_files[rel] = {
                    "size": st.st_size,
                    "mtime_ns": st.st_mtime_ns,
                    "sha256": digest,
                    "deduplicated": linked,
                }

        manifest = {
            "schema": MANIFEST_SCHEMA,
            "snapshot_id": snap_id,
            "created_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "label": label[:64],
            "telemetry_enabled": False,
            "local_only": True,
            "file_count": len(manifest_files),
            "total_bytes": total_bytes,
            "copied_files": copied_count,
            "deduplicated_files": dedup_count,
            "skipped_symlinks": skipped_symlinks,
            "files": manifest_files,
        }
        _write_atomic(snap_dir / "MANIFEST.json", json.dumps(manifest, indent=2, allow_nan=False) + "\n", mode=0o600)
    except Exception:
        shutil.rmtree(snap_dir, ignore_errors=True)
        raise

    pruned = prune_snapshots(b_res, keep=max_snapshots)
    return {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "snapshot_id": snap_id,
        "file_count": len(manifest_files),
        "total_bytes": total_bytes,
        "copied_files": copied_count,
        "deduplicated_files": dedup_count,
        "pruned_snapshots": pruned["pruned"],
    }


def prune_snapshots(backup_root: pathlib.Path, keep: int) -> dict:
    b_res = _assert_safe_root(backup_root, "backup_root")
    if isinstance(keep, bool) or keep < 1 or keep > MAX_SNAPSHOTS:
        raise ValueError(f"keep must be between 1 and {MAX_SNAPSHOTS}")
    snaps = _list_snapshot_dirs(b_res)
    removed: list[str] = []
    while len(snaps) > keep:
        oldest = snaps.pop(0)
        shutil.rmtree(oldest)
        removed.append(oldest.name)
    return {"schema": SCHEMA_VERSION, "ok": True, "pruned": removed, "remaining": len(snaps)}


def get_timeline(backup_root: pathlib.Path, rel_path: str | None = None) -> dict:
    b_res = _assert_safe_root(backup_root, "backup_root")
    snaps = list(reversed(_list_snapshot_dirs(b_res)))
    filter_rel = _safe_relpath(rel_path).as_posix() if rel_path else None
    entries: list[dict] = []
    for snap_dir in snaps:
        mf = _load_manifest(snap_dir)
        files = mf.get("files", {})
        if filter_rel is None:
            entries.append({
                "snapshot_id": mf["snapshot_id"],
                "created_at_utc": mf["created_at_utc"],
                "label": mf.get("label", ""),
                "file_count": mf.get("file_count", 0),
                "total_bytes": mf.get("total_bytes", 0),
            })
        elif filter_rel in files:
            meta = files[filter_rel]
            entries.append({
                "snapshot_id": mf["snapshot_id"],
                "created_at_utc": mf["created_at_utc"],
                "path": filter_rel,
                "size": meta["size"],
                "sha256": meta["sha256"],
            })
        else:
            prefix = filter_rel + "/"
            matching = [k for k in files if k.startswith(prefix)]
            if matching:
                entries.append({
                    "snapshot_id": mf["snapshot_id"],
                    "created_at_utc": mf["created_at_utc"],
                    "path": filter_rel,
                    "kind": "directory",
                    "file_count": len(matching),
                })
    return {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "telemetry_enabled": False,
        "local_only": True,
        "filter_path": filter_rel,
        "entries": entries,
    }


def restore_path(
    data_root: pathlib.Path,
    backup_root: pathlib.Path,
    snapshot_id: str,
    rel_path: str,
    dest_root: pathlib.Path | None = None,
    dry_run: bool = False,
) -> dict:
    d_res, b_res = _validate_roots(data_root, backup_root)
    rel = _safe_relpath(rel_path).as_posix()
    if "/" in snapshot_id or "\\" in snapshot_id or snapshot_id in ("", ".", ".."):
        raise ValueError(f"invalid snapshot_id: {snapshot_id!r}")
    snaps_dir = b_res / "snapshots"
    if snaps_dir.is_symlink():
        raise ValueError(f"refusing symlinked snapshots directory: {_redact_user_path(str(snaps_dir))}")
    snap_dir = snaps_dir / snapshot_id
    if not snap_dir.is_dir() or snap_dir.is_symlink():
        raise ValueError(f"snapshot not found: {snapshot_id}")

    mf = _load_manifest(snap_dir)
    files = mf.get("files", {})
    target_root = _assert_safe_root(dest_root, "dest_root") if dest_root is not None else d_res

    targets: list[str] = []
    if rel in files:
        targets = [rel]
    else:
        prefix = rel + "/"
        targets = sorted(k for k in files if k.startswith(prefix))
    if not targets:
        raise ValueError(f"path {rel!r} not found in snapshot {snapshot_id}")

    # Verify SHA-256 of every file BEFORE writing anything (fail-closed)
    verified: list[tuple[str, pathlib.Path, str]] = []
    for item_rel in targets:
        safe_item = _safe_relpath(item_rel).as_posix()
        src = snap_dir / "files" / safe_item
        if src.is_symlink() or not src.is_file():
            raise ValueError(f"snapshot file missing or symlinked: {safe_item}")
        expected_sha = files[item_rel]["sha256"]
        actual_sha = _sha256_file(src)
        if actual_sha != expected_sha:
            raise ValueError(
                f"integrity check failed for {safe_item}: expected {expected_sha}, got {actual_sha}"
            )
        verified.append((safe_item, src, actual_sha))

    restored: list[str] = []
    if not dry_run:
        if _is_readonly_fs(target_root):
            raise ValueError("restore destination is on a read-only filesystem")
        for item_rel, src, _sha in verified:
            # Refuse any symlinked intermediate directory inside target_root
            cur = target_root
            for part in pathlib.PurePosixPath(item_rel).parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"refusing symlinked restore parent directory: {_redact_user_path(str(cur))}")
            dst = target_root / item_rel
            if dst.is_symlink():
                raise ValueError(f"refusing to overwrite symlink destination: {_redact_user_path(str(dst))}")
            dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp_path = dst.parent / f".wcos-restore-{secrets.token_hex(8)}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
            fd = os.open(tmp_path, flags, 0o600)
            try:
                src_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
                if not stat.S_ISREG(os.fstat(src_fd).st_mode):
                    os.close(src_fd)
                    os.close(fd)
                    raise ValueError(f"refusing non-regular snapshot source: {_redact_user_path(str(src))}")
                with os.fdopen(fd, "wb") as out_fh, os.fdopen(src_fd, "rb") as in_fh:
                    shutil.copyfileobj(in_fh, out_fh, length=65536)
                    out_fh.flush()
                    os.fsync(out_fh.fileno())
                _best_effort_copystat(src, tmp_path)
                os.replace(tmp_path, dst)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            restored.append(item_rel)
    else:
        restored = [item_rel for item_rel, _, _ in verified]

    return {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "snapshot_id": snapshot_id,
        "dry_run": dry_run,
        "restored_count": len(restored),
        "restored_paths": restored,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="WCOS P7-28 local user-folder file history & restore CLI.")
    ap.add_argument("--data-root", type=str, default="/var/wcos-data/home")
    ap.add_argument("--backup-root", type=str, required=True)
    ap.add_argument("--json", action="store_true")

    sub = ap.add_subparsers(dest="cmd", required=True)
    p_snap = sub.add_parser("snapshot", help="Create a verified local snapshot")
    p_snap.add_argument("--label", default="")
    p_snap.add_argument("--max-snapshots", type=int, default=24)

    p_tl = sub.add_parser("timeline", help="List snapshots or versions of a file/folder")
    p_tl.add_argument("--path", default=None)

    p_res = sub.add_parser("restore", help="Restore a verified file or folder from a snapshot")
    p_res.add_argument("--snapshot", required=True)
    p_res.add_argument("--path", required=True)
    p_res.add_argument("--dest", type=str, default=None)
    p_res.add_argument("--dry-run", action="store_true")

    p_pr = sub.add_parser("prune", help="Prune oldest snapshots")
    p_pr.add_argument("--keep", type=int, required=True)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {"--data-root", "--backup-root", "--dest"}
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"FILE-HISTORY: ERROR - empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"FILE-HISTORY: ERROR - empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = ap.parse_args(argv)
    for _lbl, _raw in (("--data-root", args.data_root), ("--backup-root", args.backup_root)):
        if not isinstance(_raw, str) or not _raw.strip():
            print(f"FILE-HISTORY: ERROR - empty path argument refused for {_lbl}", file=sys.stderr)
            return 2
    args.data_root = pathlib.Path(args.data_root)
    args.backup_root = pathlib.Path(args.backup_root)
    if getattr(args, "dest", None) is not None:
        if not isinstance(args.dest, str) or not args.dest.strip():
            print("FILE-HISTORY: ERROR - empty path argument refused for --dest", file=sys.stderr)
            return 2
        args.dest = pathlib.Path(args.dest)
    try:
        if args.cmd == "snapshot":
            out = create_snapshot(args.data_root, args.backup_root, label=args.label, max_snapshots=args.max_snapshots)
        elif args.cmd == "timeline":
            out = get_timeline(args.backup_root, rel_path=args.path)
        elif args.cmd == "restore":
            out = restore_path(
                args.data_root,
                args.backup_root,
                snapshot_id=args.snapshot,
                rel_path=args.path,
                dest_root=args.dest,
                dry_run=args.dry_run,
            )
        elif args.cmd == "prune":
            out = prune_snapshots(args.backup_root, keep=args.keep)
        else:
            return 2
    except (ValueError, OSError) as exc:
        msg = _redact_user_path(str(exc))
        err = {"schema": SCHEMA_VERSION, "ok": False, "error": msg}
        if args.json:
            print(json.dumps(err, indent=2, allow_nan=False))
        else:
            print(f"FILE-HISTORY: ERROR - {msg}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(f"FILE-HISTORY ({args.cmd.upper()}): OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
