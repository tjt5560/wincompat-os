#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-29): Per-app undo (isolated Wine prefix snapshot & rollback engine).

Captures bounded local snapshots of an installed app's isolated Wine prefix
under `<state-root>/snapshots/<app_id>/<snapshot_id>/`, verifies every file's
SHA-256 before restoring, and performs an atomic sibling-swap rollback so a
bad setting, plugin, or update inside one app can be undone cleanly without
touching any other app or user data.

Schema: wcos-prefix-undo-v1.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import errno
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    from compat.apps import compat_profile
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import compat_profile  # type: ignore[no-redef]

SCHEMA_VERSION = "wcos-prefix-undo-v1"
DEFAULT_STATE_ROOT = Path("/var/lib/wcos-app/installed")
DEFAULT_MAX_SNAPSHOTS = 5
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024  # 256 MiB cap per snapshot
SNAPSHOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")


class UndoError(ValueError):
    """Raised when a prefix snapshot or restore fails validation."""


MAX_MANIFEST_BYTES = 1 * 1024 * 1024


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def _safe_chmod(path: Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise


def _reject_readonly_dir(target_dir: Path, label: str = "output directory") -> None:
    anc = target_dir
    while not anc.exists() and anc != anc.parent:
        anc = anc.parent
    if anc.exists():
        try:
            sv = os.statvfs(str(anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise UndoError(f"{label} is on a read-only filesystem: {_scrub_user_path(anc)}")
        st_anc = os.lstat(str(anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise UndoError(f"{label} ancestor is a symlink: {_scrub_user_path(anc)}")
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(anc), os.W_OK | os.X_OK):
            raise UndoError(f"{label} is not writable: {_scrub_user_path(anc)}")


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _assert_safe_path(path: Path, *, allow_missing: bool = False) -> Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise UndoError(f"empty, whitespace-only, or control-character path refused: {path!r}")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise UndoError(f"refusing parent traversal in path: {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise UndoError(f"forbidden system path: {_scrub_user_path(path)}")
    cur = Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise UndoError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise UndoError(f"refusing symlinked ancestor: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
            raise UndoError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise UndoError(f"refusing non-directory ancestor in path: {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise UndoError(f"refusing symlink path: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise UndoError(f"refusing special file path: {_scrub_user_path(path)}")
    if not allow_missing and not path.exists():
        raise UndoError(f"path does not exist: {_scrub_user_path(path)}")
    return path


def _read_manifest_json(path: Path) -> dict[str, Any]:
    _assert_safe_path(path, allow_missing=False)
    try:
        fd = os.open(
            str(path),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
    except OSError as exc:
        raise UndoError(f"cannot open snapshot manifest {_scrub_user_path(path)}: {_scrub_user_path(exc.strerror or exc)}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UndoError(f"manifest is not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise UndoError(f"manifest is unreadable (mode 0000): {_scrub_user_path(path)}")
        if st.st_size > MAX_MANIFEST_BYTES:
            raise UndoError(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes: {_scrub_user_path(path)}")
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise UndoError(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes: {_scrub_user_path(path)}")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_json_pairs,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise UndoError(f"corrupt snapshot manifest JSON {_scrub_user_path(path)}: {_scrub_user_path(exc)}") from exc
    if not isinstance(data, dict):
        raise UndoError(f"snapshot manifest is not a JSON object: {_scrub_user_path(path)}")
    return data


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _validate_snapshot_id(snapshot_id: str) -> str:
    if not isinstance(snapshot_id, str) or not SNAPSHOT_ID_RE.match(snapshot_id) or ".." in snapshot_id:
        raise UndoError(f"invalid snapshot_id: {snapshot_id!r}")
    return snapshot_id


def _atomic_write_json(target: Path, data: dict[str, Any]) -> None:
    _assert_safe_path(target, allow_missing=True)
    try:
        st_dst = os.lstat(str(target))
        if not stat.S_ISREG(st_dst.st_mode):
            raise UndoError(f"refusing non-regular target: {_scrub_user_path(target)}")
    except FileNotFoundError:
        pass
    existing_anc = None
    for cand in (target.parent, *target.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        _reject_readonly_dir(existing_anc, "output directory")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(target.parent / f".{target.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing prefix undo manifest")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(target))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sha256_file(path: Path) -> str:
    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UndoError(f"non-regular file in prefix: {path}")
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def _walk_regular_files(root: Path) -> list[tuple[str, Path, int]]:
    """Return sorted (rel_posix, abs_path, size) while refusing any symlink."""
    _assert_safe_path(root)
    files: list[tuple[str, Path, int]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for d in dirnames:
            sub = dp / d
            if sub.is_symlink():
                raise UndoError(f"refusing symlink directory inside prefix: {sub}")
        for fn in filenames:
            fp = dp / fn
            if fp.is_symlink():
                raise UndoError(f"refusing symlink file inside prefix: {fp}")
            st = fp.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise UndoError(f"refusing non-regular file inside prefix: {fp}")
            rel = fp.relative_to(root).as_posix()
            files.append((rel, fp, st.st_size))
    files.sort(key=lambda item: item[0])
    return files


def _app_dirs(state_root: Path, app_id: str) -> tuple[Path, Path]:
    _assert_safe_path(state_root, allow_missing=True)
    try:
        app_id = compat_profile.validate_app_id(app_id)
    except compat_profile.ProfileError as exc:
        raise UndoError(str(exc)) from exc
    prefix_dir = state_root / "prefixes" / app_id
    snaps_dir = state_root / "snapshots" / app_id
    if not _is_within(prefix_dir, state_root / "prefixes"):
        raise UndoError("prefix path escapes state root")
    if not _is_within(snaps_dir, state_root / "snapshots"):
        raise UndoError("snapshots path escapes state root")
    return prefix_dir, snaps_dir


def list_snapshots(app_id: str, *, state_root: Path = DEFAULT_STATE_ROOT) -> list[dict[str, Any]]:
    _prefix_dir, snaps_dir = _app_dirs(state_root, app_id)
    if not os.path.lexists(str(snaps_dir)):
        return []
    st_s = os.lstat(str(snaps_dir))
    if not stat.S_ISDIR(st_s.st_mode):
        raise UndoError(f"snapshots dir is not a directory: {_scrub_user_path(snaps_dir)}")
    if (st_s.st_mode & 0o444) == 0 or not os.access(str(snaps_dir), os.R_OK | os.X_OK):
        raise UndoError(f"snapshots dir is unreadable: {_scrub_user_path(snaps_dir)}")
    _assert_safe_path(snaps_dir)
    out: list[dict[str, Any]] = []
    for entry in sorted(snaps_dir.iterdir()):
        if entry.is_symlink():
            raise UndoError(f"refusing symlink snapshot entry: {_scrub_user_path(entry)}")
        if not entry.is_dir():
            continue
        manifest = entry / "manifest.json"
        if not manifest.is_file() or manifest.is_symlink():
            continue
        data = _read_manifest_json(manifest)
        if data.get("schema") == SCHEMA_VERSION and data.get("app_id") == app_id:
            out.append(data)
    out.sort(key=lambda item: (item.get("created_utc", ""), item.get("snapshot_id", "")))
    return out


def prune_snapshots(
    app_id: str,
    *,
    state_root: Path = DEFAULT_STATE_ROOT,
    max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
) -> list[str]:
    if max_snapshots < 1:
        raise UndoError("max_snapshots must be >= 1")
    _prefix_dir, snaps_dir = _app_dirs(state_root, app_id)
    snaps = list_snapshots(app_id, state_root=state_root)
    removed: list[str] = []
    while len(snaps) > max_snapshots:
        oldest = snaps.pop(0)
        sid = _validate_snapshot_id(str(oldest["snapshot_id"]))
        target = snaps_dir / sid
        if _is_within(target, snaps_dir) and target.exists():
            shutil.rmtree(target)
            removed.append(sid)
    return removed


def create_snapshot(
    app_id: str,
    *,
    label: str = "manual",
    snapshot_id: str | None = None,
    state_root: Path = DEFAULT_STATE_ROOT,
    max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
    max_bytes: int = MAX_SNAPSHOT_BYTES,
) -> dict[str, Any]:
    prefix_dir, snaps_dir = _app_dirs(state_root, app_id)
    _assert_safe_path(prefix_dir)
    if not prefix_dir.is_dir():
        raise UndoError(f"prefix does not exist for app {app_id!r}: {_scrub_user_path(prefix_dir)}")

    clean_label = "".join(ch for ch in label if ord(ch) >= 0x20).strip()[:80] or "manual"
    now = dt.datetime.now(dt.timezone.utc)
    sid = _validate_snapshot_id(snapshot_id or now.strftime("snap-%Y%m%dT%H%M%S-%fZ"))

    files = _walk_regular_files(prefix_dir)
    total_bytes = sum(sz for _, _, sz in files)
    if total_bytes > max_bytes:
        raise UndoError(f"prefix size {total_bytes} exceeds snapshot cap {max_bytes} bytes")

    _reject_readonly_dir(snaps_dir, "snapshots directory")
    snaps_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _safe_chmod(snaps_dir, 0o700)
    snap_dir = snaps_dir / sid
    if snap_dir.exists():
        raise UndoError(f"snapshot already exists: {sid}")

    payload_dir = snap_dir / "payload"
    try:
        payload_dir.mkdir(parents=True, mode=0o700)
        _safe_chmod(snap_dir, 0o700)
        file_hashes: dict[str, str] = {}
        for rel, src, _sz in files:
            dst = payload_dir / rel
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            _safe_chmod(dst, 0o600)
            file_hashes[rel] = _sha256_file(dst)

        manifest: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "app_id": app_id,
            "snapshot_id": sid,
            "label": clean_label,
            "created_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "file_count": len(file_hashes),
            "total_bytes": total_bytes,
            "files": file_hashes,
        }
        _atomic_write_json(snap_dir / "manifest.json", manifest)
    except Exception:
        shutil.rmtree(snap_dir, ignore_errors=True)
        raise

    pruned = prune_snapshots(app_id, state_root=state_root, max_snapshots=max_snapshots)
    return {"manifest": manifest, "pruned": pruned}


def verify_snapshot(
    app_id: str,
    snapshot_id: str,
    *,
    state_root: Path = DEFAULT_STATE_ROOT,
) -> dict[str, Any]:
    _prefix_dir, snaps_dir = _app_dirs(state_root, app_id)
    sid = _validate_snapshot_id(snapshot_id)
    snap_dir = snaps_dir / sid
    if not _is_within(snap_dir, snaps_dir) or not snap_dir.is_dir():
        raise UndoError(f"snapshot not found: {sid}")
    manifest_path = snap_dir / "manifest.json"
    _assert_safe_path(manifest_path)
    manifest = _read_manifest_json(manifest_path)
    if manifest.get("schema") != SCHEMA_VERSION or manifest.get("app_id") != app_id:
        raise UndoError(f"corrupt snapshot manifest: {sid}")

    payload_dir = snap_dir / "payload"
    expected_files: dict[str, str] = manifest.get("files", {})
    actual_entries = _walk_regular_files(payload_dir)
    actual_map = {rel: _sha256_file(fp) for rel, fp, _ in actual_entries}

    mismatches = [rel for rel, digest in expected_files.items() if actual_map.get(rel) != digest]
    extras = [rel for rel in actual_map if rel not in expected_files]
    ok = len(mismatches) == 0 and len(extras) == 0
    return {
        "app_id": app_id,
        "snapshot_id": sid,
        "ok": ok,
        "mismatches": mismatches,
        "extras": extras,
    }


def restore_snapshot(
    app_id: str,
    snapshot_id: str,
    *,
    state_root: Path = DEFAULT_STATE_ROOT,
) -> dict[str, Any]:
    """Verify snapshot integrity and atomically roll back the live prefix."""
    ver = verify_snapshot(app_id, snapshot_id, state_root=state_root)
    if not ver["ok"]:
        raise UndoError(f"refusing to restore tampered/corrupt snapshot {snapshot_id}: {ver}")

    prefix_dir, snaps_dir = _app_dirs(state_root, app_id)
    sid = _validate_snapshot_id(snapshot_id)
    payload_dir = snaps_dir / sid / "payload"

    prefixes_root = prefix_dir.parent
    _reject_readonly_dir(prefixes_root, "prefixes root")
    prefixes_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".restore-{app_id}-", dir=str(prefixes_root)))
    backup = Path(tempfile.mkdtemp(prefix=f".backup-{app_id}-", dir=str(prefixes_root)))
    # Remove empty placeholder backup dir so rename into it works cleanly.
    backup.rmdir()
    try:
        shutil.rmtree(staging)
        def _fat32_safe_copy(src: str, dst: str) -> str:
            shutil.copyfile(src, dst)
            try:
                shutil.copystat(src, dst)
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                    raise
            return dst

        for dirpath, dirnames, filenames in os.walk(payload_dir, followlinks=False):
            rel = Path(dirpath).relative_to(payload_dir)
            out_dir = staging / rel
            out_dir.mkdir(parents=True, exist_ok=True)
            for fname in filenames:
                _fat32_safe_copy(os.path.join(dirpath, fname), str(out_dir / fname))
        _safe_chmod(staging, 0o700)

        had_existing = prefix_dir.exists()
        if had_existing:
            _assert_safe_path(prefix_dir)
            os.rename(prefix_dir, backup)
        try:
            os.rename(staging, prefix_dir)
        except Exception:
            if had_existing and backup.exists() and not prefix_dir.exists():
                os.rename(backup, prefix_dir)
            raise
        if backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    return {
        "app_id": app_id,
        "restored_snapshot_id": sid,
        "prefix_dir": str(prefix_dir),
        "verified": True,
    }


def delete_snapshot(
    app_id: str,
    snapshot_id: str,
    *,
    state_root: Path = DEFAULT_STATE_ROOT,
) -> bool:
    _prefix_dir, snaps_dir = _app_dirs(state_root, app_id)
    sid = _validate_snapshot_id(snapshot_id)
    snap_dir = snaps_dir / sid
    if not _is_within(snap_dir, snaps_dir) or not snap_dir.exists():
        return False
    _assert_safe_path(snap_dir)
    shutil.rmtree(snap_dir)
    return True


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="WCOS per-app undo (prefix snapshot & restore) CLI (P7-29)")
    ap.add_argument("--state-root", type=_raw_cli_path, default=DEFAULT_STATE_ROOT)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create a bounded snapshot of an app's isolated prefix")
    p_create.add_argument("app_id")
    p_create.add_argument("--label", default="manual")
    p_create.add_argument("--snapshot-id", default=None)
    p_create.add_argument("--max-snapshots", type=int, default=DEFAULT_MAX_SNAPSHOTS)

    p_list = sub.add_parser("list", help="List snapshots for an app")
    p_list.add_argument("app_id")

    p_ver = sub.add_parser("verify", help="Verify SHA-256 integrity of a snapshot")
    p_ver.add_argument("app_id")
    p_ver.add_argument("snapshot_id")

    p_rest = sub.add_parser("restore", help="Atomically restore an app prefix from a verified snapshot")
    p_rest.add_argument("app_id")
    p_rest.add_argument("snapshot_id")

    p_del = sub.add_parser("delete", help="Delete a snapshot")
    p_del.add_argument("app_id")
    p_del.add_argument("snapshot_id")
    return ap


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "create":
            res = create_snapshot(
                args.app_id,
                label=args.label,
                snapshot_id=args.snapshot_id,
                state_root=args.state_root,
                max_snapshots=args.max_snapshots,
            )
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "list":
            print(json.dumps(list_snapshots(args.app_id, state_root=args.state_root), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "verify":
            res = verify_snapshot(args.app_id, args.snapshot_id, state_root=args.state_root)
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0 if res["ok"] else 1
        if args.cmd == "restore":
            res = restore_snapshot(args.app_id, args.snapshot_id, state_root=args.state_root)
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "delete":
            removed = delete_snapshot(args.app_id, args.snapshot_id, state_root=args.state_root)
            print(json.dumps({"app_id": args.app_id, "snapshot_id": args.snapshot_id, "removed": removed}, allow_nan=False))
            return 0
    except (UndoError, OSError) as exc:
        print(f"prefix-undo: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
