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
import hashlib
import json
import os
import pathlib
import shutil
import sys
import tempfile

SCHEMA_VERSION = "wcos-file-history-v1"
MANIFEST_SCHEMA = "wcos-file-history-manifest-v1"
MAX_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB per file safety cap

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


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _write_atomic(path: pathlib.Path, content: str, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wcos-fh-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _validate_roots(data_root: pathlib.Path, backup_root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    if data_root.is_symlink() or backup_root.is_symlink():
        raise ValueError("data_root and backup_root must not be symlinks")
    d_res = data_root.resolve()
    b_res = backup_root.resolve()
    if str(d_res) in FORBIDDEN_SYSTEM_ROOTS or str(b_res) in FORBIDDEN_SYSTEM_ROOTS:
        raise ValueError("refusing to operate on a protected system root")
    if d_res == b_res or str(b_res).startswith(str(d_res) + os.sep) or str(d_res).startswith(str(b_res) + os.sep):
        raise ValueError("data_root and backup_root must not overlap")
    return d_res, b_res


def _safe_relpath(rel: str) -> pathlib.PurePosixPath:
    raw = rel.strip().replace("\\", "/")
    if not raw or raw.startswith("/"):
        raise ValueError(f"path must be relative: {rel!r}")
    p = pathlib.PurePosixPath(raw)
    if any(part in ("", ".", "..") for part in p.parts):
        raise ValueError(f"unsafe relative path: {rel!r}")
    return p


def _list_snapshot_dirs(backup_root: pathlib.Path) -> list[pathlib.Path]:
    snaps_dir = backup_root / "snapshots"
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
    return json.loads(mf.read_text(encoding="utf-8"))


def create_snapshot(
    data_root: pathlib.Path,
    backup_root: pathlib.Path,
    label: str = "",
    max_snapshots: int = 24,
) -> dict:
    d_res, b_res = _validate_roots(data_root, backup_root)
    if not d_res.is_dir():
        raise ValueError(f"data_root does not exist: {d_res}")
    if max_snapshots < 1:
        raise ValueError("max_snapshots must be >= 1")

    snaps_dir = b_res / "snapshots"
    snaps_dir.mkdir(parents=True, exist_ok=True)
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
    files_dir.mkdir(parents=True, exist_ok=False)

    manifest_files: dict[str, dict] = {}
    dedup_count = 0
    copied_count = 0
    skipped_symlinks = 0
    total_bytes = 0

    for cur_dir, dirnames, filenames in os.walk(d_res, followlinks=False):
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
            dst.parent.mkdir(parents=True, exist_ok=True)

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
                shutil.copy2(src, dst)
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
    _write_atomic(snap_dir / "MANIFEST.json", json.dumps(manifest, indent=2) + "\n", mode=0o600)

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
    if keep < 1:
        raise ValueError("keep must be >= 1")
    snaps = _list_snapshot_dirs(backup_root)
    removed: list[str] = []
    while len(snaps) > keep:
        oldest = snaps.pop(0)
        shutil.rmtree(oldest)
        removed.append(oldest.name)
    return {"schema": SCHEMA_VERSION, "ok": True, "pruned": removed, "remaining": len(snaps)}


def get_timeline(backup_root: pathlib.Path, rel_path: str | None = None) -> dict:
    snaps = list(reversed(_list_snapshot_dirs(backup_root)))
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
    snap_dir = b_res / "snapshots" / snapshot_id
    if not snap_dir.is_dir() or snap_dir.is_symlink():
        raise ValueError(f"snapshot not found: {snapshot_id}")

    mf = _load_manifest(snap_dir)
    files = mf.get("files", {})
    target_root = dest_root.resolve() if dest_root else d_res
    if str(target_root) in FORBIDDEN_SYSTEM_ROOTS:
        raise ValueError("refusing to restore into a protected system root")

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
        src = snap_dir / "files" / item_rel
        if src.is_symlink() or not src.is_file():
            raise ValueError(f"snapshot file missing or symlinked: {item_rel}")
        expected_sha = files[item_rel]["sha256"]
        actual_sha = _sha256_file(src)
        if actual_sha != expected_sha:
            raise ValueError(
                f"integrity check failed for {item_rel}: expected {expected_sha}, got {actual_sha}"
            )
        verified.append((item_rel, src, actual_sha))

    restored: list[str] = []
    if not dry_run:
        for item_rel, src, _sha in verified:
            dst = target_root / item_rel
            if dst.is_symlink():
                raise ValueError(f"refusing to overwrite symlink destination: {dst}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".wcos-restore-", dir=str(dst.parent))
            os.close(fd)
            try:
                shutil.copy2(src, tmp_name)
                os.replace(tmp_name, dst)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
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
    ap = argparse.ArgumentParser(description="WCOS P7-28 local user-folder file history & restore CLI.")
    ap.add_argument("--data-root", type=pathlib.Path, default=pathlib.Path("/var/wcos-data/home"))
    ap.add_argument("--backup-root", type=pathlib.Path, required=True)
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
    p_res.add_argument("--dest", type=pathlib.Path, default=None)
    p_res.add_argument("--dry-run", action="store_true")

    p_pr = sub.add_parser("prune", help="Prune oldest snapshots")
    p_pr.add_argument("--keep", type=int, required=True)

    args = ap.parse_args(argv)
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
    except ValueError as exc:
        err = {"schema": SCHEMA_VERSION, "ok": False, "error": str(exc)}
        if args.json:
            print(json.dumps(err, indent=2))
        else:
            print(f"FILE-HISTORY: ERROR - {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"FILE-HISTORY ({args.cmd.upper()}): OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
