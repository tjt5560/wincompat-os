#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline signed definition bundle packager, verifier, and importer CLI (M2).

  offline_bundle.py pack   --source DIR --output FILE [--keys DIR] [--json]
  offline_bundle.py verify --bundle FILE --keys DIR [--rust-verifier BIN] [--json]
  offline_bundle.py import --bundle FILE --store DIR --keys DIR [--health-check] [--rust-verifier BIN] [--json]

Security properties:
- Zero network I/O.
- Safe tar extraction: refuses symlinked bundle files (O_NOFOLLOW), rejects
  absolute paths, '..' traversal, backslashes, symlinks/hardlinks/devices/FIFOs,
  duplicate entries, unexpected paths outside the definition-set layout,
  oversized members (enforced while streaming, not trusting tar headers), and
  oversized total extracted size (tar/gzip bomb defense).
- Verification and atomic A/B slot activation delegate to definitions.py
  (Ed25519 signature, SHA-256 manifest hashes, anti-rollback sequence/timestamp
  checks, optional Rust wcos-verify dual verdict, optional sandboxed engine
  health-check).
- Fail-closed: every error exits 2 with "offline-bundle: <code>: <message>".
"""
from __future__ import annotations

import argparse
import gzip
import errno
import hashlib
import io
import json
import os
import re
import posixpath
import shutil
import stat
import sys
import tarfile
import tempfile
import time
from typing import Any, Callable

PROTO_DIR = os.path.dirname(os.path.abspath(__file__))
if PROTO_DIR not in sys.path:
    sys.path.insert(0, PROTO_DIR)

import definitions as defs

MAX_BUNDLE_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB compressed bundle cap
MAX_TOTAL_EXTRACTED_BYTES = 32 * 1024 * 1024  # 32 MiB unpacked cap
MAX_MEMBER_BYTES = defs.MAX_FILE_SIZE
MAX_MEMBERS = 256
ALLOWED_TOP_FILES = frozenset({"manifest.json", "manifest.sig", "hashes.json"})
CHUNK_BYTES = 65536


class BundleError(defs.DefinitionsError):
    """Fail-closed error raised on malformed, unsafe, or rejected offline bundles."""


def _validate_member_path(raw_name: str, is_dir: bool) -> str:
    """Validate and normalize a tar member path; return safe relative POSIX path."""
    if not isinstance(raw_name, str) or not raw_name:
        raise BundleError("bad_bundle", "empty archive member name")
    if "\x00" in raw_name or "\\" in raw_name:
        raise BundleError("bad_bundle", f"forbidden character in member path: {raw_name!r}")
    if raw_name.startswith("/"):
        raise BundleError("bad_bundle", f"absolute path rejected: {raw_name!r}")

    # Allow trailing slash on directory entries only; strip it for validation.
    name = raw_name[:-1] if (is_dir and raw_name.endswith("/")) else raw_name
    if not name or name.endswith("/"):
        raise BundleError("bad_bundle", f"invalid member path: {raw_name!r}")

    parts = name.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise BundleError("bad_bundle", f"path traversal or dot segment rejected: {raw_name!r}")

    norm = posixpath.normpath(name)
    if norm != name or norm.startswith("/") or norm == ".":
        raise BundleError("bad_bundle", f"non-canonical member path rejected: {raw_name!r}")

    if is_dir:
        if norm != "rules":
            raise BundleError("bad_bundle", f"unexpected directory in bundle: {norm!r}")
        return norm

    if norm in ALLOWED_TOP_FILES:
        return norm
    if len(parts) == 2 and parts[0] == "rules":
        return norm
    raise BundleError("bad_bundle", f"unexpected file outside definition-set layout: {norm!r}")


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


def _check_safe_path(path: str, *, code: str = "io", label: str = "path") -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise BundleError(code, f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise BundleError(code, f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    for cand in (os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        norm_c = "/" + cand.lstrip("/") if cand.startswith("/") else cand
        for root in _FORBIDDEN_ROOTS:
            if norm_c == root or norm_c.startswith(root + os.sep):
                raise BundleError(code, f"refusing system path in {label}: {_scrub_user_path(path)}")
    abs_p = os.path.abspath(path)
    parts = [p for p in abs_p.split(os.sep) if p]
    cur = os.sep if abs_p.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise BundleError(code, f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise BundleError("bad_bundle" if label == "bundle" else code, f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise BundleError(code, f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return abs_p


def _ensure_real_dir(path: str, *, code: str = "io", label: str = "directory") -> None:
    """Verify path is an existing real (non-symlink) directory via O_DIRECTORY|O_NOFOLLOW."""
    _check_safe_path(path, code=code, label=label)
    dflags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        dfd = os.open(path, dflags)
    except OSError as exc:
        raise BundleError(code, f"{label} must be a real non-symlink directory: {exc.strerror or exc}") from None
    os.close(dfd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write")
        written += n


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\s\'\"`:;,)\]]+|/root(?:[/\\][^/\\\s\'\"`:;,)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"`:;,)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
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

_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _best_effort_chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_writable_dir(path: str, label: str = "directory") -> None:
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if parent == cur:
                return
            cur = parent
            continue
        except OSError as exc:
            raise BundleError("io", f"cannot inspect {label} ({_scrub_user_path(cur)}): {exc.strerror or exc}") from None
        if stat.S_ISLNK(st.st_mode):
            raise BundleError("io", f"refusing symlink ancestor in {label}: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise BundleError("io", f"{label} is not a directory: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise BundleError("io", f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
        is_ro = False
        try:
            sv = os.statvfs(cur)
            flag = getattr(sv, "f_flag", None)
            if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise BundleError("io", f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise BundleError("io", f"unwritable {label}: {_scrub_user_path(cur)}")
        return


def _open_bundle_nofollow(path: str, max_bundle_bytes: int) -> bytes:
    _check_safe_path(path, code="io", label="bundle")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise BundleError("io", f"cannot open bundle safely: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleError("bad_bundle", "bundle path is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise BundleError("io", "bundle file is not readable")
        if st.st_size > max_bundle_bytes:
            raise BundleError("too_large", f"bundle exceeds {max_bundle_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bundle_bytes:
                raise BundleError("too_large", f"bundle exceeds {max_bundle_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def extract_bundle_safe(
    bundle_path: str,
    dest_dir: str,
    *,
    max_bundle_bytes: int = MAX_BUNDLE_FILE_BYTES,
    max_member_bytes: int = MAX_MEMBER_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
    max_members: int = MAX_MEMBERS,
) -> dict[str, Any]:
    """Strictly validate and extract a signed definition tar/tar.gz bundle into dest_dir."""
    _ensure_real_dir(dest_dir, code="io", label="extraction directory")
    raw = _open_bundle_nofollow(bundle_path, max_bundle_bytes)
    bundle_sha256 = hashlib.sha256(raw).hexdigest()

    seen_files: set[str] = set()
    member_count = 0
    total_extracted = 0

    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BundleError("bad_bundle", f"unreadable tar archive: {exc}") from None

    with tf:
        try:
            members = tf.getmembers()
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise BundleError("bad_bundle", f"corrupt tar header: {exc}") from None

        for info in members:
            member_count += 1
            if member_count > max_members:
                raise BundleError("too_large", f"bundle exceeds max member count ({max_members})")

            if info.issym() or info.islnk():
                raise BundleError("bad_bundle", f"link member rejected: {info.name!r}")
            if info.isdev() or info.isfifo():
                raise BundleError("bad_bundle", f"special device/fifo member rejected: {info.name!r}")
            if not (info.isfile() or info.isdir()):
                raise BundleError("bad_bundle", f"unsupported tar member type for {info.name!r}")

            rel = _validate_member_path(info.name, is_dir=info.isdir())
            out_path = os.path.join(dest_dir, rel)

            if info.isdir():
                if os.path.islink(out_path):
                    raise BundleError("io", f"extraction subdirectory is a symlink: {rel!r}")
                try:
                    os.makedirs(out_path, mode=0o755, exist_ok=True)
                except OSError as exc:
                    raise BundleError("io", f"cannot create extraction subdirectory {rel!r} (read-only or unwritable): {exc.strerror or exc}") from None
                _ensure_real_dir(out_path, code="io", label=f"extraction subdirectory {rel!r}")
                continue

            if rel in seen_files:
                raise BundleError("bad_bundle", f"duplicate member rejected: {rel!r}")
            seen_files.add(rel)

            if info.size < 0 or info.size > max_member_bytes:
                raise BundleError("too_large", f"member {rel!r} exceeds {max_member_bytes} bytes")

            parent = os.path.dirname(out_path)
            if parent and parent != dest_dir:
                if os.path.islink(parent):
                    raise BundleError("io", f"extraction parent directory is a symlink: {rel!r}")
                try:
                    os.makedirs(parent, mode=0o755, exist_ok=True)
                except OSError as exc:
                    raise BundleError("io", f"cannot create extraction parent directory for {rel!r} (read-only or unwritable): {exc.strerror or exc}") from None
                _ensure_real_dir(parent, code="io", label="extraction parent directory")

            try:
                src_stream = tf.extractfile(info)
            except (tarfile.TarError, OSError, EOFError) as exc:
                raise BundleError("bad_bundle", f"cannot read member {rel!r}: {exc}") from None
            if src_stream is None:
                raise BundleError("bad_bundle", f"missing stream for member {rel!r}")

            wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                try:
                    fd = os.open(out_path, wflags, 0o644)
                except OSError as exc:
                    raise BundleError("io", f"cannot write extracted member {rel!r} (read-only or unwritable): {exc.strerror or exc}") from None
                member_written = 0
                try:
                    while True:
                        buf = src_stream.read(CHUNK_BYTES)
                        if not buf:
                            break
                        member_written += len(buf)
                        total_extracted += len(buf)
                        if member_written > max_member_bytes:
                            raise BundleError("too_large", f"member {rel!r} exceeded {max_member_bytes} bytes during read")
                        if total_extracted > max_total_bytes:
                            raise BundleError("too_large", f"bundle exceeded {max_total_bytes} extracted bytes")
                        try:
                            _write_all(fd, buf)
                        except OSError as exc:
                            raise BundleError("io", f"write failed while extracting {rel!r}: {exc.strerror or exc}") from None
                finally:
                    os.close(fd)
            finally:
                src_stream.close()

    missing_req = {"manifest.json", "manifest.sig"} - seen_files
    if missing_req:
        raise BundleError("bad_bundle", f"missing required file(s): {sorted(missing_req)}")

    return {
        "bundle_sha256": bundle_sha256,
        "bundle_bytes": len(raw),
        "extracted_bytes": total_extracted,
        "files": sorted(seen_files),
    }


def _collect_source_files(source_dir: str) -> list[tuple[str, str]]:
    """Collect regular files from a signed definition set directory (rejecting symlinks/extras)."""
    if not os.path.isdir(source_dir) or os.path.islink(source_dir):
        raise BundleError("bad_source", "source must be a real directory")

    entries: list[tuple[str, str]] = []
    for name in sorted(os.listdir(source_dir)):
        full = os.path.join(source_dir, name)
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            raise BundleError("bad_source", f"symlink rejected in source: {name!r}")
        if name in ALLOWED_TOP_FILES:
            if not stat.S_ISREG(st.st_mode):
                raise BundleError("bad_source", f"expected regular file: {name!r}")
            entries.append((name, full))
        elif name == "rules":
            if not stat.S_ISDIR(st.st_mode):
                raise BundleError("bad_source", "rules must be a directory")
            for rname in sorted(os.listdir(full)):
                rfull = os.path.join(full, rname)
                rst = os.lstat(rfull)
                if stat.S_ISLNK(rst.st_mode) or not stat.S_ISREG(rst.st_mode):
                    raise BundleError("bad_source", f"non-regular entry in rules/: {rname!r}")
                entries.append((f"rules/{rname}", rfull))
        else:
            raise BundleError("bad_source", f"unexpected entry in source directory: {name!r}")

    names = {rel for rel, _ in entries}
    missing = {"manifest.json", "manifest.sig"} - names
    if missing:
        raise BundleError("bad_source", f"missing required source file(s): {sorted(missing)}")
    return entries


def pack_bundle(
    source_dir: str,
    output_path: str,
    *,
    keys_dir: str | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """Deterministically pack a signed definition set directory into a .tar.gz offline bundle."""
    if keys_dir is not None:
        keys = defs.load_keys(keys_dir)
        defs.verify_set(source_dir, keys, backend=backend)

    entries = _collect_source_files(source_dir)
    out_abs = os.path.abspath(output_path)
    if os.path.islink(out_abs):
        raise BundleError("io", "output path must not be a symlink")
    out_dir = os.path.dirname(out_abs) or "."
    if os.path.islink(out_dir):
        raise BundleError("io", "output directory must not be a symlink")
    try:
        os.makedirs(out_dir, mode=0o755, exist_ok=True)
    except OSError as exc:
        raise BundleError("io", f"cannot prepare output directory (read-only or unwritable): {exc.strerror or exc}") from None
    _ensure_real_dir(out_dir, code="io", label="output directory")

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            has_rules = any(rel.startswith("rules/") for rel, _ in entries)
            if has_rules:
                dinfo = tarfile.TarInfo(name="rules")
                dinfo.type = tarfile.DIRTYPE
                dinfo.mode = 0o755
                dinfo.mtime = 0
                dinfo.uid = 0
                dinfo.gid = 0
                dinfo.uname = ""
                dinfo.gname = ""
                tf.addfile(dinfo)
            for rel, _full in entries:
                data = defs.read_exact(source_dir, rel, limit=MAX_MEMBER_BYTES)
                finfo = tarfile.TarInfo(name=rel)
                finfo.size = len(data)
                finfo.mode = 0o644
                finfo.mtime = 0
                finfo.uid = 0
                finfo.gid = 0
                finfo.uname = ""
                finfo.gname = ""
                tf.addfile(finfo, io.BytesIO(data))
    bundle_bytes = buf.getvalue()

    _assert_writable_dir(out_dir, "output directory")
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".wcos-bundle-", suffix=".tmp", dir=out_dir)
    except OSError as exc:
        raise BundleError("io", f"cannot create temporary bundle file (read-only or unwritable): {exc.strerror or exc}") from None
    try:
        try:
            _write_all(fd, bundle_bytes)
            _best_effort_fchmod(fd, 0o644)
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.islink(out_abs):
            raise BundleError("io", "output path must not be a symlink")
        os.replace(tmp_path, out_abs)
        defs._fsync_dir(out_dir)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise

    return {
        "output": out_abs,
        "sha256": hashlib.sha256(bundle_bytes).hexdigest(),
        "size": len(bundle_bytes),
        "members": [rel for rel, _ in entries],
    }


def verify_bundle(
    bundle_path: str,
    keys_dir: str,
    *,
    rust_verifier_bin: str | None = None,
    now_fn: Callable[[], float] = time.time,
    backend: str | None = None,
    max_bundle_bytes: int = MAX_BUNDLE_FILE_BYTES,
    max_member_bytes: int = MAX_MEMBER_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
) -> dict[str, Any]:
    """Safely extract and verify a signed offline bundle (Ed25519 + optional wcos-verify); installs nothing."""
    _check_safe_path(keys_dir, code="io", label="keys_dir")
    if rust_verifier_bin is not None:
        _check_safe_path(rust_verifier_bin, code="io", label="rust_verifier_bin")
    keys = defs.load_keys(keys_dir)
    try:
        staging = tempfile.mkdtemp(prefix="wcos-bundle-verify-")
        _best_effort_chmod(staging, 0o700)
    except OSError as exc:
        raise BundleError("io", f"cannot create staging directory for bundle verification: {exc.strerror or exc}") from None
    try:
        meta = extract_bundle_safe(
            bundle_path,
            staging,
            max_bundle_bytes=max_bundle_bytes,
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
        )
        manifest = defs.verify_set(staging, keys, backend=backend)
        rust_verdict = None
        if rust_verifier_bin is not None:
            rv = defs.RustVerifier(rust_verifier_bin, keys_dir)
            rust_verdict = rv.check(staging, manifest, 0, 0, now_fn())
        return {
            "valid": True,
            "bundle_sha256": meta["bundle_sha256"],
            "sequence": manifest["sequence"],
            "version": manifest["version"],
            "expires": manifest["expires"],
            "files": len(manifest["files"]),
            "rust_verified": rust_verdict is not None,
        }
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def import_bundle(
    bundle_path: str,
    store_dir: str,
    keys_dir: str,
    *,
    health_check: bool = False,
    rust_verifier_bin: str | None = None,
    now_fn: Callable[[], float] = time.time,
    backend: str | None = None,
    max_bundle_bytes: int = MAX_BUNDLE_FILE_BYTES,
    max_member_bytes: int = MAX_MEMBER_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
) -> dict[str, Any]:
    """Safely extract, verify, and atomically activate an offline bundle into DefinitionStore A/B slots."""
    _check_safe_path(store_dir, code="io", label="store_dir")
    if os.path.islink(store_dir):
        raise BundleError("io", "store directory must not be a symlink")
    _assert_writable_dir(store_dir, "store_dir")
    _check_safe_path(keys_dir, code="io", label="keys_dir")
    if rust_verifier_bin is not None:
        _check_safe_path(rust_verifier_bin, code="io", label="rust_verifier_bin")
    keys = defs.load_keys(keys_dir)
    try:
        staging = tempfile.mkdtemp(prefix="wcos-bundle-import-")
        _best_effort_chmod(staging, 0o700)
    except OSError as exc:
        raise BundleError("io", f"cannot create staging directory for bundle import: {exc.strerror or exc}") from None
    try:
        meta = extract_bundle_safe(
            bundle_path,
            staging,
            max_bundle_bytes=max_bundle_bytes,
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
        )
        rv = defs.RustVerifier(rust_verifier_bin, keys_dir) if rust_verifier_bin is not None else None
        store = defs.DefinitionStore(
            store_dir,
            keys,
            now=now_fn,
            health_check=defs.engine_health_check if health_check else None,
            backend=backend,
            rust_verifier=rv,
        )
        applied = store.apply(staging)
        applied["bundle_sha256"] = meta["bundle_sha256"]
        return applied
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="offline-bundle",
        description="Pack, verify, and import signed offline WCOS definition bundles.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="Pack a signed definition set directory into a deterministic .tar.gz")
    p_pack.add_argument("--source", required=True)
    p_pack.add_argument("--output", required=True)
    p_pack.add_argument("--keys", help="Optional keys dir to verify source before packing")
    p_pack.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Safely extract and verify a signed offline bundle without installing")
    p_ver.add_argument("--bundle", required=True)
    p_ver.add_argument("--keys", required=True)
    p_ver.add_argument("--rust-verifier", metavar="BIN")
    p_ver.add_argument("--json", action="store_true")

    p_imp = sub.add_parser("import", help="Safely extract, verify, and atomically activate an offline bundle")
    p_imp.add_argument("--bundle", required=True)
    p_imp.add_argument("--store", required=True)
    p_imp.add_argument("--keys", required=True)
    p_imp.add_argument("--health-check", action="store_true")
    p_imp.add_argument("--rust-verifier", metavar="BIN")
    p_imp.add_argument("--json", action="store_true")

    os.umask(0o077)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "pack":
            out = pack_bundle(args.source, args.output, keys_dir=args.keys)
        elif args.cmd == "verify":
            out = verify_bundle(args.bundle, args.keys, rust_verifier_bin=args.rust_verifier)
        else:
            out = import_bundle(
                args.bundle,
                args.store,
                args.keys,
                health_check=args.health_check,
                rust_verifier_bin=args.rust_verifier,
            )
    except defs.DefinitionsError as exc:
        print(f"offline-bundle: {exc.code}: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"offline-bundle: io: {_scrub_user_path(exc.strerror or exc)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(" ".join(f"{k}={v}" for k, v in out.items() if not isinstance(v, (dict, list))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
