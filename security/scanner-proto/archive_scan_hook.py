#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-18) — Read-Only Archive Browsing & Scan-Before-Open Hook.

Clean-room, offline-only, fail-closed archive inspection and single-member
extraction hook for `.zip` and `.tar` archives (schema ``wcos-archive-hook-v1``).

Design invariants:
- Read-only listing without extraction: enforces zip-slip / path-traversal
  rejection, symlink/device rejection, bounded entry count (``<= 4096``),
  bounded total uncompressed size (``<= 512 MiB``), and max compression ratio
  (``<= 100:1``) to block zip-bombs.
- Scan-before-open extraction: extracts a single requested regular member into
  an isolated ``0700`` staging dir, runs a fail-closed scanner callback (only
  ``clean`` verdict is returned; any other verdict immediately purges the
  extracted file).
- Zero network I/O, zero telemetry, standalone (not imported by ``wcos_dbus``
  or ``engine_worker``).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import lzma
import os
import posixpath
import re
import signal
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable

SCHEMA_ID = "wcos-archive-hook-v1"
SCHEMA_VERSION = 1
MAX_ENTRIES = 4096
MAX_TOTAL_UNCOMPRESSED = 512 * 1024 * 1024  # 512 MiB
MAX_MEMBER_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_COMPRESSION_RATIO = 100.0
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB cap on raw archive file size
_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+", re.IGNORECASE)
_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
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


def _is_readonly_dir(path: Path) -> bool:
    cur = os.path.abspath(str(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
            continue
        except OSError:
            return True
        if not stat.S_ISDIR(st.st_mode):
            return True
        if (st.st_mode & 0o222) == 0:
            return True
        try:
            sv = os.statvfs(cur)
            if isinstance(getattr(sv, "f_flag", None), int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
                return True
        except OSError:
            pass
        return not os.access(cur, os.W_OK | os.X_OK)
    return False


def _best_effort_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(str(path), mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


def validate_member_name(name: str) -> str:
    if not isinstance(name, str) or not name or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise ValueError(f"invalid archive member name: {_scrub_user_path(name)!r}")
    norm = name.replace("\\", "/")
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        raise ValueError(f"drive-prefixed path rejected in archive member: {_scrub_user_path(name)!r}")
    if norm.startswith("/") or norm.startswith("../") or "/../" in norm or norm == "..":
        raise ValueError(f"path traversal rejected in archive member: {_scrub_user_path(name)!r}")
    cleaned = posixpath.normpath(norm)
    if cleaned.startswith("/") or cleaned == ".." or cleaned.startswith("../"):
        raise ValueError(f"normalized path traversal rejected: {_scrub_user_path(name)!r}")
    return cleaned


def _parse_cli_path(raw: str | Path) -> Path:
    if isinstance(raw, Path):
        raw_s = str(raw)
    elif isinstance(raw, str):
        raw_s = raw
    else:
        raise ValueError("invalid archive path")
    if not raw_s.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError("archive path must be non-empty and free of control characters")
    return Path(raw_s)


def _reject_system_path(path: Path) -> None:
    raw = str(path)
    if not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"invalid path: {_scrub_user_path(path)!r}")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal path: {_scrub_user_path(path)}")
    raw_norm = raw.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for candidate in (slash_norm, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise ValueError(f"refusing system path: {_scrub_user_path(path)}")
    try:
        st_self = os.lstat(raw)
    except FileNotFoundError:
        st_self = None
    if st_self is not None:
        if stat.S_ISLNK(st_self.st_mode):
            raise ValueError(f"refusing symlinked path: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(st_self.st_mode) or stat.S_ISSOCK(st_self.st_mode) or stat.S_ISBLK(st_self.st_mode) or stat.S_ISCHR(st_self.st_mode):
            raise ValueError(f"refusing special file path: {_scrub_user_path(path)}")
    cur = Path(os.path.abspath(raw)).parent
    seen: set[str] = set()
    while str(cur) not in seen:
        seen.add(str(cur))
        try:
            st_cur = os.lstat(str(cur))
        except FileNotFoundError:
            st_cur = None
        if st_cur is not None:
            if stat.S_ISLNK(st_cur.st_mode):
                raise ValueError(f"refusing symlinked ancestor: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(st_cur.st_mode):
                raise ValueError(f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
        if cur.parent == cur:
            break
        cur = cur.parent


def _open_regular_archive(archive_path: str | Path):
    p = _parse_cli_path(archive_path)
    _reject_system_path(p)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"archive must be a regular file: {_scrub_user_path(p)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"archive is not readable: {_scrub_user_path(p)}")
        if st.st_size > MAX_ARCHIVE_BYTES:
            raise ValueError(f"archive exceeds {MAX_ARCHIVE_BYTES} bytes")
        fobj = os.fdopen(fd, "rb")
        fd = -1
        return p, fobj
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _check_archive_path(archive_path: str | Path) -> None:
    _p, fobj = _open_regular_archive(archive_path)
    fobj.close()


def inspect_archive_readonly(archive_path: str | Path) -> dict[str, Any]:
    """Inspect .zip or .tar archive metadata read-only with zip-slip and zip-bomb checks."""
    p, fobj = _open_regular_archive(archive_path)
    entries: list[dict[str, Any]] = []
    total_uncompressed = 0

    with fobj:
        # A tar archive can contain a ZIP file near its end. Prefer the outer
        # tar format so that the embedded ZIP is not mistaken for the archive.
        is_tar_outer = tarfile.is_tarfile(fobj)
        fobj.seek(0)
        is_zip = False if is_tar_outer else zipfile.is_zipfile(fobj)
        fobj.seek(0)
        if is_zip:
            fmt = "zip"
            with zipfile.ZipFile(fobj, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ENTRIES:
                    raise ValueError(f"archive exceeds {MAX_ENTRIES} entries")
                for info in infos:
                    if info.is_dir():
                        continue
                    # Reject symlinks encoded in Unix external_attr
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == stat.S_IFLNK:
                        raise ValueError(f"symlink member rejected: {info.filename!r}")
                    clean_name = validate_member_name(info.filename)
                    if info.file_size > MAX_MEMBER_BYTES:
                        raise ValueError(f"member exceeds size cap: {clean_name}")
                    if info.compress_size > 0:
                        ratio = info.file_size / info.compress_size
                        if ratio > MAX_COMPRESSION_RATIO:
                            raise ValueError(f"compression ratio bomb rejected ({ratio:.1f}x): {clean_name}")
                    total_uncompressed += info.file_size
                    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED:
                        raise ValueError("archive total uncompressed size exceeds cap")
                    entries.append(
                        {
                            "name": clean_name,
                            "size": info.file_size,
                            "compressed_size": info.compress_size,
                        }
                    )
        else:
            is_tar = False
            try:
                with tarfile.open(fileobj=fobj, mode="r:*") as tf:
                    is_tar = True
                    fmt = "tar"
                    members = tf.getmembers()
                    if len(members) > MAX_ENTRIES:
                        raise ValueError(f"archive exceeds {MAX_ENTRIES} entries")
                    for m in members:
                        if m.isdir():
                            continue
                        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                            raise ValueError(f"special/symlink member rejected: {m.name!r}")
                        clean_name = validate_member_name(m.name)
                        if m.size > MAX_MEMBER_BYTES:
                            raise ValueError(f"member exceeds size cap: {clean_name}")
                        total_uncompressed += m.size
                        if total_uncompressed > MAX_TOTAL_UNCOMPRESSED:
                            raise ValueError("archive total uncompressed size exceeds cap")
                        entries.append({"name": clean_name, "size": m.size, "compressed_size": m.size})
            except tarfile.TarError:
                if is_tar:
                    raise
                raise ValueError(f"unsupported archive format: {p.name}") from None

    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "format": fmt,
        "entry_count": len(entries),
        "total_uncompressed_bytes": total_uncompressed,
        "entries": entries,
    }


def _extract_and_scan_member(
    archive_path: str | Path,
    member_name: str,
    *,
    staging_root: str | Path,
    scanner_fn: Callable[[Path], str],
) -> dict[str, Any]:
    """Extract one validated member to an isolated 0700 dir and enforce fail-closed scan before open."""
    if not callable(scanner_fn):
        raise TypeError("scanner_fn must be callable")
    arc_path = _parse_cli_path(archive_path)
    stage_path = _parse_cli_path(staging_root)
    report = inspect_archive_readonly(arc_path)
    wanted = validate_member_name(member_name)
    _reject_system_path(stage_path)
    if stage_path.is_symlink() or stage_path.parent.is_symlink():
        raise ValueError(f"refusing symlinked staging_root: {_scrub_user_path(stage_path)}")
    if os.path.lexists(str(stage_path)) and not stat.S_ISDIR(os.lstat(str(stage_path)).st_mode):
        raise ValueError(f"staging_root must be a directory: {_scrub_user_path(stage_path)}")
    if _is_readonly_dir(stage_path):
        raise OSError(errno.EROFS, f"staging_root is read-only or unwritable: {_scrub_user_path(stage_path)}")
    stage_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="wcos-arc-", dir=str(stage_path)))
    _best_effort_chmod(work_dir, 0o700)
    out_file = work_dir / Path(wanted).name

    try:
        data: bytes | None = None
        _p, arc_fobj = _open_regular_archive(arc_path)
        with arc_fobj:
            if report["format"] == "zip":
                with zipfile.ZipFile(arc_fobj, "r") as zf:
                    for info in zf.infolist():
                        if not info.is_dir() and validate_member_name(info.filename) == wanted:
                            with zf.open(info, "r") as zf_in:
                                data = zf_in.read(MAX_MEMBER_BYTES + 1)
                            break
            else:
                with tarfile.open(fileobj=arc_fobj, mode="r:*") as tf:
                    for m in tf.getmembers():
                        if m.isfile() and validate_member_name(m.name) == wanted:
                            fobj = tf.extractfile(m)
                            if fobj is not None:
                                with fobj:
                                    data = fobj.read(MAX_MEMBER_BYTES + 1)
                            break
        if data is None:
            raise KeyError(f"member not found: {wanted}")
        if len(data) > MAX_MEMBER_BYTES:
            raise ValueError("extracted member exceeds MAX_MEMBER_BYTES")

        fd = os.open(str(out_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0), 0o400)
        try:
            _best_effort_fchmod(fd, 0o400)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while extracting archive member")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)

        verdict = scanner_fn(out_file)
        if verdict != "clean":
            raise PermissionError(f"archive member blocked by scanner verdict: {verdict!r}")
        return {
            "schema": SCHEMA_ID,
            "member": wanted,
            "verdict": verdict,
            "extracted_path": str(out_file),
            "sha256": hashlib.sha256(data).hexdigest(),
            "byte_size": len(data),
        }
    except BaseException:
        if os.path.lexists(str(out_file)):
            try:
                _best_effort_chmod(out_file, 0o600)
            except OSError:
                pass
        shutil.rmtree(str(work_dir), ignore_errors=True)
        raise


def _load_extraction_receipts():
    import importlib.util

    here = Path(__file__).resolve().parent
    path = (INSTALLED_SCANNER.parent if here == INSTALLED_HOOK_DIR else here) / "app_receipts.py"
    spec = importlib.util.spec_from_file_location("_wcos_archive_app_receipts", path)
    if spec is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    with open(path, "rb") as f:
        source = f.read()
    exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


def _write_extraction_receipt(store: Any, verdict: Any, *, archive_path: Any,
                              staged: list[Path], protected: tuple = ()) -> None:
    """Write one redacted receipt without changing the extraction result."""
    try:
        if not isinstance(store, (str, Path)):
            raise ValueError("invalid receipts store")
        raw = str(store)
        if not raw.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in raw):
            raise ValueError("receipts store must be an absolute path")
        if ".." in Path(raw).parts:
            raise ValueError("invalid receipts store")
        path = Path(raw)
        target = os.path.realpath(raw)

        here = Path(__file__).resolve().parent
        others = [archive_path, *protected, Path(__file__).resolve(),
                  here / "app_receipts.py", _scanner_script()]
        for other in others:
            if other is None:
                continue
            other_raw = os.fspath(other)
            if target == os.path.realpath(other_raw):
                raise ValueError("receipts store overlaps an extraction input")
            if os.path.exists(raw) and os.path.exists(other_raw) and os.path.samefile(raw, other_raw):
                raise ValueError("receipts store overlaps an extraction input")
        if os.path.lexists(raw) and os.path.islink(raw):
            raise ValueError("refusing symlinked receipts store")
        directories = list(staged)
        directories.extend(Path(x) for x in protected if x is not None and os.path.isdir(x))
        for directory in directories:
            d = os.path.realpath(directory)
            if target == d or target.startswith(d + os.sep):
                raise ValueError("receipts store is inside the extracted staging directory")

        ar = _load_extraction_receipts()
        for line in ar._read_lines_no_follow(path, max_bytes=ar.DEFAULT_MAX_BYTES):
            if ar.validate_receipt(ar._strict_json_loads(line.decode("utf-8"))):
                raise ValueError("receipts store is invalid")

        if isinstance(verdict, str) and verdict == "clean":
            outcome, summary = "clean", "Archive member extracted after a clean scan"
        elif isinstance(verdict, str) and verdict in ("malicious", "suspicious"):
            outcome, summary = "denied", "Archive extraction blocked because a threat was detected"
        elif isinstance(verdict, str) and verdict == "unscannable":
            outcome, summary = "denied", "Archive extraction blocked because the member could not be scanned"
        else:
            outcome, summary = "denied", "Archive extraction failed or was blocked"

        receipt = ar.build_receipt(
            app_id="archive-scan-hook",
            app_name="Archive scan hook",
            event_type="scan_verdict",
            resource="archive-extract",
            outcome=outcome,
            summary=summary,
        )
        ar.append_receipt(path, receipt)
    except Exception:
        try:
            print("archive-scan-hook: receipt write failed", file=sys.stderr)
        except Exception:
            pass


def extract_and_scan_member(
    archive_path: str | Path,
    member_name: str,
    *,
    staging_root: str | Path,
    scanner_fn: Callable[[Path], str],
    receipts_store: str | Path | None = None,
) -> dict[str, Any]:
    """Extract and scan one member, optionally writing a redacted receipt."""
    if receipts_store is None:
        return _extract_and_scan_member(
            archive_path, member_name, staging_root=staging_root, scanner_fn=scanner_fn)
    state: dict[str, Any] = {"verdict": "error", "staged": []}

    def tracked(path: Path) -> str:
        state["staged"].append(path.parent)
        verdict = scanner_fn(path)
        state["verdict"] = verdict
        return verdict

    try:
        doc = _extract_and_scan_member(
            archive_path, member_name, staging_root=staging_root,
            scanner_fn=tracked if callable(scanner_fn) else scanner_fn)
    except BaseException:
        verdict = state["verdict"]
        if verdict == "clean":
            verdict = "error"
        _write_extraction_receipt(receipts_store, verdict, archive_path=archive_path,
                                  staged=state["staged"])
        raise
    verdict = "clean" if doc.get("verdict") == "clean" else "error"
    _write_extraction_receipt(receipts_store, verdict, archive_path=archive_path,
                              staged=state["staged"])
    return doc


SCANNER_TIMEOUT_SECONDS = 120
INSTALLED_HOOK_DIR = Path("/usr/libexec/wcos")
INSTALLED_SCANNER = Path("/usr/lib/wcos/security/wcos_scan.py")


def _scanner_script() -> Path:
    here = Path(__file__).resolve().parent
    # The file named wcos_scan.py in /usr/libexec/wcos is the launcher's D-Bus
    # client, not the file scanner.
    if here == INSTALLED_HOOK_DIR:
        return INSTALLED_SCANNER
    return here / "wcos_scan.py"


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key in scanner output")
        out[key] = value
    return out


def _reject_json_constant(value: str) -> Any:
    raise ValueError("non-finite number in scanner output")


def _cli_scanner(args: argparse.Namespace, state: dict[str, Any]) -> Callable[[Path], str]:
    def scan(path: Path) -> str:
        state["verdict"] = "error"
        scanner = _scanner_script()
        if not scanner.is_file():
            raise OSError(errno.ENOENT, "file scanner is not installed")
        absolute = os.path.abspath(str(path))
        with open(absolute, "rb") as f:
            original = f.read(MAX_MEMBER_BYTES + 1)
        digest = hashlib.sha256(original).hexdigest()

        cmd = [sys.executable, "-B", "-E", str(scanner), "scan", "--json",
               "--store=" + str(path.parent / ".scanner-store")]
        for rule in args.rules or []:
            cmd.append("--rules=" + rule)
        if args.hashes is not None:
            cmd.append("--hashes=" + args.hashes)
        if args.definitions is not None:
            cmd.append("--definitions=" + args.definitions)
            if args.keys is not None:
                cmd.append("--keys=" + args.keys)
        cmd.extend(["--", absolute])
        try:
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, encoding="utf-8", timeout=SCANNER_TIMEOUT_SECONDS,
                                  check=False)
        except subprocess.TimeoutExpired:
            raise ValueError("scanner timed out") from None

        try:
            doc = json.loads(proc.stdout, object_pairs_hook=_unique_json_object,
                             parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            detail = proc.stderr.strip()
            raise ValueError("scanner returned no valid result" + (f": {detail}" if detail else "")) from None
        if not isinstance(doc, dict) or type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
            raise ValueError("scanner returned an invalid result")
        results = doc.get("results")
        summary = doc.get("summary")
        if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
            raise ValueError("scanner must return exactly one file result")
        if not isinstance(summary, dict):
            raise ValueError("scanner returned an invalid summary")
        result = results[0]
        verdict = result.get("verdict")
        if result.get("path") != absolute:
            raise ValueError("scanner result does not match the staged file")
        if verdict == "error":
            raise ValueError(f"scanner error: {result.get('reason', 'unknown error')}")
        if result.get("sha256") != digest:
            raise ValueError("scanner result does not match the staged file content")
        st = os.lstat(absolute)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("staged file changed during scanning")
        with open(absolute, "rb") as f:
            if hashlib.sha256(f.read(MAX_MEMBER_BYTES + 1)).hexdigest() != digest:
                raise ValueError("staged file changed during scanning")
        if sorted(os.listdir(path.parent)) != [path.name]:
            raise ValueError("unexpected files remain in the staging directory")

        detections = result.get("detections")
        if not isinstance(detections, list):
            raise ValueError("scanner returned an invalid detection list")
        if verdict == "malicious" and proc.returncode == 1 and detections:
            state["verdict"] = "malicious"
            return "malicious"
        if verdict == "unscannable" and proc.returncode == 3 and not detections:
            state["verdict"] = "unscannable"
            return "unscannable"
        if verdict == "clean" and proc.returncode == 0 and not detections:
            engines = summary.get("engines")
            if (not isinstance(engines, list) or not engines
                    or type(summary.get("files_scanned")) is not int or summary["files_scanned"] != 1
                    or type(summary.get("detected")) is not int or summary["detected"] != 0
                    or type(summary.get("unscannable")) is not int or summary["unscannable"] != 0):
                raise ValueError("scanner returned an inconsistent clean summary")
            archive = result.get("archive", {})
            if not isinstance(archive, dict):
                raise ValueError("scanner returned an invalid archive result")
            if result.get("not_inspected") or archive.get("problems"):
                state["verdict"] = "unscannable"
                return "unscannable"
            state["verdict"] = "clean"
            return "clean"
        raise ValueError("scanner returned an inconsistent or unknown verdict")

    return scan


def _remove_cli_staging(work_dir: Path) -> None:
    if os.path.lexists(str(work_dir)):
        shutil.rmtree(str(work_dir), ignore_errors=True)
    if os.path.lexists(str(work_dir)):
        raise OSError(errno.EIO, "could not remove blocked staged file")


def _run_extract_unrecorded(args: argparse.Namespace) -> int:
    state: dict[str, Any] = {"verdict": "error"}
    staged_dirs: list[Path] = []
    tracking = getattr(args, "_receipt_tracking", None)
    if tracking is not None:
        tracking["state"] = state
        tracking["staged"] = staged_dirs
    scanner = _cli_scanner(args, state)

    def tracked_scan(path: Path) -> str:
        staged_dirs.append(path.parent)
        return scanner(path)

    def terminated(signum: int, frame: Any) -> None:
        raise InterruptedError("extraction interrupted")

    previous = None
    installed = False
    try:
        try:
            previous = signal.signal(signal.SIGTERM, terminated)
            installed = True
        except ValueError:
            # main() may be called from a non-main thread by an embedding caller.
            pass
        if args.keys is not None and args.definitions is None:
            raise ValueError("--keys requires --definitions")
        if args.definitions is not None and (args.rules or args.hashes is not None):
            raise ValueError("--definitions cannot be combined with --rules or --hashes")
        for label in ("hashes", "definitions", "keys"):
            value = getattr(args, label)
            if value is not None:
                _parse_cli_path(value)
        doc = extract_and_scan_member(
            _parse_cli_path(args.archive),
            args.member,
            staging_root=_parse_cli_path(args.staging_root),
            scanner_fn=tracked_scan,
        )
        if doc.get("verdict") != "clean" or state["verdict"] != "clean":
            raise PermissionError("archive member was not reported clean")
        doc["extracted_path"] = os.path.abspath(doc["extracted_path"])
        doc["telemetry_enabled"] = False
        output = json.dumps(doc, indent=2, sort_keys=True, allow_nan=False)
        sys.stdout.write(output + "\n")
        sys.stdout.flush()
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        try:
            for work_dir in staged_dirs:
                _remove_cli_staging(work_dir)
        except OSError as cleanup_exc:
            print(f"archive-scan-hook: {_scrub_user_path(cleanup_exc)}", file=sys.stderr)
            return 2
        verdict = state["verdict"]
        if isinstance(exc, PermissionError) and verdict == "malicious":
            code = 1
        elif isinstance(exc, PermissionError) and verdict == "unscannable":
            code = 3
        else:
            code = 2
        message = "extraction interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        print(f"archive-scan-hook: {_scrub_user_path(message)}", file=sys.stderr)
        return code
    finally:
        if installed:
            signal.signal(signal.SIGTERM, previous)


def _run_extract(args: argparse.Namespace) -> int:
    store = getattr(args, "receipts_store", None)
    if store is None:
        return _run_extract_unrecorded(args)
    tracking: dict[str, Any] = {"state": {"verdict": "error"}, "staged": []}
    args._receipt_tracking = tracking

    def record(clean: bool) -> None:
        verdict = tracking["state"].get("verdict", "error")
        if clean:
            verdict = "clean"
        elif verdict == "clean":
            verdict = "error"
        protected = [*(args.rules or []), args.hashes, args.definitions, args.keys]
        _write_extraction_receipt(store, verdict, archive_path=args.archive,
                                  staged=tracking["staged"], protected=tuple(protected))

    try:
        code = _run_extract_unrecorded(args)
    except BaseException:
        record(False)
        raise
    finally:
        del args._receipt_tracking
    record(code == 0)
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="archive_scan_hook.py",
        description="WCOS P7-18 clean-room read-only archive browser & scan-before-open hook.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ls = sub.add_parser("inspect", help="Inspect .zip/.tar archive read-only with zip-slip/bomb checks.")
    p_ls.add_argument("archive", type=str)

    p_ex = sub.add_parser("extract", help="Extract one member and keep it only if the offline scan is clean.")
    p_ex.add_argument("archive", type=str)
    p_ex.add_argument("member", type=str, help="member name as listed by inspect")
    p_ex.add_argument("--staging-root", required=True, help="directory in which to create a private staging directory")
    p_ex.add_argument("--rules", action="append", help="YARA rule file or directory (repeatable)")
    p_ex.add_argument("--hashes", help="SHA-256 block list (JSON)")
    p_ex.add_argument("--definitions", metavar="STORE", help="use the active signed definition set in STORE")
    p_ex.add_argument("--keys", help="trusted definition-signing keys (with --definitions)")
    p_ex.add_argument("--receipts-store", metavar="PATH", default=None,
                      help="write an optional redacted receipt to this absolute path (host-only; disabled by default)")

    os.umask(0o077)
    args = parser.parse_args(argv)
    if args.cmd == "extract":
        return _run_extract(args)
    if args.cmd == "inspect":
        try:
            doc = inspect_archive_readonly(_parse_cli_path(args.archive))
        except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError, EOFError, zlib.error, lzma.LZMAError) as exc:
            print(f"archive-scan-hook: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
