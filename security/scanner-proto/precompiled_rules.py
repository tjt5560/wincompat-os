#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only precompiled YARA rule pack build, integrity verification, and fail-closed loader.

Implements docs/security/PRECOMPILED_RULES_DESIGN.md:
- Separate, optional signed compiled pack: pack.json, pack.sig, rules.bin.
- Ed25519 signature over domain prefix "WCOS-COMPILED-RULES-v1\\0" + pack.json bytes
  (cannot reuse or be reused by definitions signatures).
- Tied to exact definitions manifest SHA-256 and yara_build (<arch>:<libyara sha256>).
- Copies rules.bin into a kernel-sealed memfd (MFD_ALLOW_SEALING + F_SEAL_*) and verifies
  exact size and SHA-256 on the copied bytes before yara.load() ever sees them.
- Persistent bad-pack skip record written before load and cleared on success so a pack
  that crashes or fails loading is never retried across restarts until definitions, pack,
  or YARA changes.
- Fail-closed fallback: any missing, damaged, mismatched, or skipped pack falls back to
  compiling the verified signed source rules with includes=False.
"""
from __future__ import annotations

import argparse
import errno
import base64
import fcntl
import hashlib
import json
import os
import platform
import re
import secrets
import stat
import sys
import tempfile
import time
from typing import Any, Callable

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import definitions as defs  # noqa: E402

try:
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    yara = None  # type: ignore

PACK_FORMAT = 1
PACK_TYPE = "wcos-compiled-rules"
PACK_DOMAIN = b"WCOS-COMPILED-RULES-v1\x00"
PACK_SIG_MAGIC = "wcos-compiled-sig-v1"

MAX_PACK_META_BYTES = 16 * 1024
MAX_PACK_SIG_BYTES = 1024
MAX_PACK_RULES_BYTES = 128 << 20  # 128 MiB per PRECOMPILED_RULES_DESIGN.md
MAX_SKIP_RECORD_BYTES = 4 * 1024
REQUIRED_MEMFD_SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
ENGINE_LOAD_BUDGET_MS = 10_000.0       # 10 s trigger/budget per PRECOMPILED_RULES_DESIGN.md
BROKER_READY_WAIT_MS = 20_000.0        # 20 s broker ready_wait per ENGINE_LOAD_BENCHMARK.md
BROKER_STARTUP_TIMEOUT_MS = 60_000.0   # 60 s broker startup_timeout per ENGINE_LOAD_BENCHMARK.md

PACK_KEYS = frozenset(
    {
        "format",
        "type",
        "definitions_sha256",
        "yara_build",
        "size",
        "sha256",
        "rule_count",
        "key_id",
    }
)
SKIP_RECORD_KEYS = frozenset({"format", "pack_sha256", "definitions_sha256", "yara_build"})
YARA_BUILD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}:[0-9a-f]{64}$")

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOCTTY = getattr(os, "O_NOCTTY", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class PrecompiledRulesError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _require_yara():
    if yara is None:
        raise PrecompiledRulesError("yara_error", "yara python module is not installed")
    return yara


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    off = 0
    while off < len(view):
        written = os.write(fd, view[off:])
        if written <= 0:
            raise OSError("short write")
        off += written


def _reject_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token!r}")


_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)[^/\\\s'\"` :;,\)\]]+", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"` :;,\)\]]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"` :;,\)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        s = _USER_PATH_RE.sub(r"\1<redacted>", str(text))
        s = _ROOT_PATH_RE.sub("/<user-dir>", s)
        return _WIN_USER_PATH_RE.sub("<user-path>", s)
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


def _assert_writable_dir(dir_path: str, label: str = "output directory") -> None:
    cur = os.path.abspath(dir_path)
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                return
            cur = parent
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PrecompiledRulesError("io", f"{label} ancestor is not a real directory: {_scrub_user_path(cur)}")
    if (st.st_mode & 0o222) == 0:
        raise PrecompiledRulesError("io", f"{label} is read-only: {_scrub_user_path(cur)}")
    if hasattr(os, "statvfs"):
        try:
            sv = os.statvfs(cur)
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PrecompiledRulesError("io", f"{label} is on a read-only filesystem: {_scrub_user_path(cur)}")
        except OSError:
            pass


def _check_safe_path(path: str, label: str = "path") -> None:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise PrecompiledRulesError("io", f"invalid {label}")
    parts = [part for part in path.replace("\\", "/").split("/") if part]
    if ".." in parts:
        raise PrecompiledRulesError("io", f"{label} must not contain '..': {_scrub_user_path(path)}")
    for candidate in (os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise PrecompiledRulesError("io", f"{label} must not point into /dev, /proc, or /sys: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    abs_parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(abs_parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise PrecompiledRulesError("io", f"{label} must not have symlink component: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise PrecompiledRulesError("io", f"{label} must not use special file: {_scrub_user_path(cur)}")
        if idx < len(abs_parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise PrecompiledRulesError("io", f"{label} has non-directory ancestor: {_scrub_user_path(cur)}")


def _open_dir_nofollow(path: str) -> int:
    _check_safe_path(path, "directory")
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC)
    except OSError as e:
        raise PrecompiledRulesError("io", f"cannot open directory {path}: {e.strerror or e}") from None


def _read_regular_at(dir_fd: int, name: str, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as e:
        raise PrecompiledRulesError("io", f"cannot open {name}: {e.strerror or e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrecompiledRulesError("corrupt", f"{name} is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PrecompiledRulesError("io", f"{name} is unreadable (mode 0000)")
        if st.st_size > max_bytes:
            raise PrecompiledRulesError("size_limit", f"{name} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise PrecompiledRulesError("size_limit", f"{name} exceeds {max_bytes} bytes")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_file(dir_path: str, filename: str, data: bytes, mode: int = 0o644) -> None:
    _check_safe_path(dir_path, "output directory")
    _assert_writable_dir(dir_path, "output directory")
    dfd = _open_dir_nofollow(dir_path)
    os.close(dfd)
    dest = os.path.join(dir_path, filename)
    _check_safe_path(dest, "output file")
    if os.path.isdir(dest):
        raise PrecompiledRulesError("io", f"refusing to overwrite directory: {dest}")
    fd, tmp_path = tempfile.mkstemp(prefix=f".{filename}.", suffix=".tmp", dir=dir_path)
    try:
        try:
            _write_all(fd, data)
            try:
                os.fchmod(fd, mode)
            except OSError as chmod_err:
                if chmod_err.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL):
                    raise
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.islink(dest):
            raise PrecompiledRulesError("io", f"refusing to overwrite symlink: {dest}")
        os.replace(tmp_path, dest)
        defs._fsync_dir(dir_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _find_libyara_path() -> str:
    """Locate the loaded libyara shared object (or yara extension module if static)."""
    y = _require_yara()
    try:
        with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as fh:
            candidates = sorted(
                {
                    line.split()[-1]
                    for line in fh
                    if "libyara.so" in line and line.split()[-1].startswith("/")
                }
            )
        if candidates:
            return candidates[0]
    except OSError:
        pass
    mod_path = getattr(y, "__file__", None)
    if not mod_path or not os.path.isfile(mod_path):
        raise PrecompiledRulesError("yara_error", "cannot locate libyara library file")
    return mod_path


def current_yara_build(lib_path: str | None = None) -> str:
    """Return '<arch>:<sha256>' identifying the exact CPU architecture and libyara binary."""
    path = lib_path or _find_libyara_path()
    h = hashlib.sha256()
    try:
        fd = os.open(path, os.O_RDONLY | _CLOEXEC)
    except OSError as e:
        raise PrecompiledRulesError("io", f"cannot read libyara at {path}: {e.strerror or e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrecompiledRulesError("io", f"libyara path is not a regular file: {path}")
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
    finally:
        os.close(fd)
    return f"{platform.machine()}:{h.hexdigest()}"


def _count_rules(rules: Any) -> int:
    return sum(1 for _ in rules)


def compile_source_rules(defs_dir: str, keys: dict) -> tuple[Any, bytes, int]:
    """Verify signed definitions and compile rules/*.yar(a) with includes=False.

    Returns (yara.Rules, manifest_bytes, rule_count).
    """
    y = _require_yara()
    try:
        manifest = defs.verify_set(defs_dir, keys)
        manifest_bytes = defs.read_exact(defs_dir, "manifest.json", limit=defs.MAX_MANIFEST)
        sources: dict[str, str] = {}
        for entry in manifest["files"]:
            rel = entry["path"]
            if rel.startswith("rules/"):
                raw = defs.read_exact(defs_dir, rel, size=entry["size"])
                if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                    raise PrecompiledRulesError("corrupt", f"SHA-256 mismatch for {rel}")
                sources[rel] = raw.decode("utf-8")
    except defs.DefinitionsError as e:
        raise PrecompiledRulesError("io", f"definitions verification failed: {e}") from None
    except UnicodeDecodeError as e:
        raise PrecompiledRulesError("corrupt", f"rule file is not valid UTF-8: {e}") from None

    if not sources:
        raise PrecompiledRulesError("bad_pack", "definition set contains no YARA rule files")
    try:
        rules = y.compile(sources=sources, includes=False)
    except (y.Error, OSError, ValueError) as e:
        raise PrecompiledRulesError("yara_error", f"cannot compile source rules: {e}") from None
    return rules, manifest_bytes, _count_rules(rules)


def build_pack(
    defs_dir: str,
    out_dir: str,
    *,
    key_id: str,
    sign_fn: Callable[[bytes], bytes],
    keys: dict,
    yara_build: str | None = None,
) -> dict[str, Any]:
    """Compile verified signed definitions into a signed precompiled pack (pack.json, pack.sig, rules.bin)."""
    _check_safe_path(out_dir, "output directory")
    _assert_writable_dir(out_dir, "output directory")
    os.makedirs(out_dir, mode=0o755, exist_ok=True)
    # Verify out_dir is a real directory, not a symlink race, and refuse pre-existing target symlinks early.
    dfd = _open_dir_nofollow(out_dir)
    os.close(dfd)
    for fname in ("rules.bin", "pack.json", "pack.sig"):
        target = os.path.join(out_dir, fname)
        if os.path.islink(target):
            raise PrecompiledRulesError("io", f"refusing to overwrite symlink: {target}")

    rules, manifest_bytes, rule_count = compile_source_rules(defs_dir, keys)
    defs_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    yb = yara_build or current_yara_build()
    if not YARA_BUILD_RE.fullmatch(yb):
        raise PrecompiledRulesError("bad_pack", f"invalid yara_build format: {yb!r}")

    # Save compiled bytecode into an unlinked temp file or BytesIO-backed temp fd, then write atomically.
    fd, tmp_bin = tempfile.mkstemp(prefix=".rules-build.", suffix=".tmp", dir=out_dir)
    try:
        with os.fdopen(fd, "wb") as fh:
            rules.save(file=fh)
            fh.flush()
            os.fsync(fh.fileno())
        with open(tmp_bin, "rb") as fh:
            rules_bytes = fh.read(MAX_PACK_RULES_BYTES + 1)
    finally:
        try:
            os.unlink(tmp_bin)
        except OSError:
            pass

    if not rules_bytes or len(rules_bytes) > MAX_PACK_RULES_BYTES:
        raise PrecompiledRulesError("size_limit", f"compiled rules.bin size invalid ({len(rules_bytes)} bytes)")

    rules_sha256 = hashlib.sha256(rules_bytes).hexdigest()
    meta: dict[str, Any] = {
        "format": PACK_FORMAT,
        "type": PACK_TYPE,
        "definitions_sha256": defs_sha256,
        "yara_build": yb,
        "size": len(rules_bytes),
        "sha256": rules_sha256,
        "rule_count": rule_count,
        "key_id": key_id,
    }
    pack_json_bytes = (json.dumps(meta, indent=1, sort_keys=True) + "\n").encode("utf-8")
    sig_raw = sign_fn(PACK_DOMAIN + pack_json_bytes)
    pack_sig_bytes = f"{PACK_SIG_MAGIC} {key_id} {base64.b64encode(sig_raw).decode('ascii')}\n".encode(
        "ascii"
    )

    _atomic_write_file(out_dir, "rules.bin", rules_bytes, mode=0o644)
    _atomic_write_file(out_dir, "pack.json", pack_json_bytes, mode=0o644)
    _atomic_write_file(out_dir, "pack.sig", pack_sig_bytes, mode=0o644)
    return meta


def _parse_pack_json(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_PACK_META_BYTES:
        raise PrecompiledRulesError("size_limit", "pack.json exceeds size limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PrecompiledRulesError("bad_pack", "pack.json is not valid UTF-8") from None
    try:
        doc = json.loads(text, object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
    except (ValueError, defs.DefinitionsError) as e:
        raise PrecompiledRulesError("bad_pack", f"invalid pack.json: {e}") from None
    if not isinstance(doc, dict) or set(doc.keys()) != PACK_KEYS:
        raise PrecompiledRulesError("bad_pack", "pack.json has unexpected or missing keys")
    if defs._has_lone_surrogate(doc):
        raise PrecompiledRulesError("bad_pack", "pack.json contains lone surrogate")

    if type(doc["format"]) is not int or doc["format"] != PACK_FORMAT:
        raise PrecompiledRulesError("bad_pack", "unsupported pack format")
    if doc["type"] != PACK_TYPE:
        raise PrecompiledRulesError("bad_pack", "unexpected pack type")
    if not isinstance(doc["definitions_sha256"], str) or not defs.HEX64_RE.fullmatch(doc["definitions_sha256"]):
        raise PrecompiledRulesError("bad_pack", "invalid definitions_sha256")
    if not isinstance(doc["yara_build"], str) or not YARA_BUILD_RE.fullmatch(doc["yara_build"]):
        raise PrecompiledRulesError("bad_pack", "invalid yara_build")
    if type(doc["size"]) is not int or not (1 <= doc["size"] <= MAX_PACK_RULES_BYTES):
        raise PrecompiledRulesError("size_limit", "invalid rules.bin size in pack.json")
    if not isinstance(doc["sha256"], str) or not defs.HEX64_RE.fullmatch(doc["sha256"]):
        raise PrecompiledRulesError("bad_pack", "invalid sha256 in pack.json")
    if type(doc["rule_count"]) is not int or doc["rule_count"] < 1:
        raise PrecompiledRulesError("bad_pack", "invalid rule_count in pack.json")
    if not isinstance(doc["key_id"], str) or not defs.KEY_ID_RE.fullmatch(doc["key_id"]):
        raise PrecompiledRulesError("bad_pack", "invalid key_id in pack.json")
    return doc


def _parse_pack_sig(raw: bytes) -> tuple[str, bytes]:
    if len(raw) > MAX_PACK_SIG_BYTES:
        raise PrecompiledRulesError("bad_sig", "pack.sig too large")
    try:
        line = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise PrecompiledRulesError("bad_sig", "pack.sig is not ASCII") from None
    if "\n" in line or "\r" in line or "\t" in line:
        raise PrecompiledRulesError("bad_sig", "malformed multiline or tabbed pack.sig")
    parts = line.split(" ")
    if len(parts) != 3 or parts[0] != PACK_SIG_MAGIC or not defs.KEY_ID_RE.fullmatch(parts[1]):
        raise PrecompiledRulesError("bad_sig", "malformed pack.sig")
    try:
        sig = base64.b64decode(parts[2], validate=True)
    except ValueError:
        raise PrecompiledRulesError("bad_sig", "bad base64 in pack.sig") from None
    if len(sig) != 64:
        raise PrecompiledRulesError("bad_sig", "wrong signature length in pack.sig")
    return parts[1], sig


def verify_pack_metadata(
    pack_dir: str,
    keys: dict,
    expected_defs_sha256: str,
    expected_yara_build: str | None = None,
) -> dict[str, Any]:
    """Verify pack.json + pack.sig (Ed25519 over PACK_DOMAIN), definitions_sha256, and yara_build."""
    dfd = _open_dir_nofollow(pack_dir)
    try:
        pack_json_bytes = _read_regular_at(dfd, "pack.json", MAX_PACK_META_BYTES)
        pack_sig_bytes = _read_regular_at(dfd, "pack.sig", MAX_PACK_SIG_BYTES)
    finally:
        os.close(dfd)

    meta = _parse_pack_json(pack_json_bytes)
    sig_kid, sig_bytes = _parse_pack_sig(pack_sig_bytes)
    if sig_kid != meta["key_id"]:
        raise PrecompiledRulesError("bad_sig", "pack.sig key_id does not match pack.json")
    pub = keys.get(sig_kid)
    if pub is None:
        raise PrecompiledRulesError("unknown_key", f"signing key {sig_kid} is not trusted")
    if not defs.ed25519_verify(pub, sig_bytes, PACK_DOMAIN + pack_json_bytes):
        raise PrecompiledRulesError("bad_sig", "pack signature verification failed")

    if not isinstance(expected_defs_sha256, str) or not defs.HEX64_RE.fullmatch(expected_defs_sha256):
        raise PrecompiledRulesError("mismatch", "invalid expected definitions_sha256")
    if meta["definitions_sha256"] != expected_defs_sha256:
        raise PrecompiledRulesError("mismatch", "pack definitions_sha256 does not match active manifest")
    yb = expected_yara_build if expected_yara_build is not None else current_yara_build()
    if not isinstance(yb, str) or not YARA_BUILD_RE.fullmatch(yb):
        raise PrecompiledRulesError("build_mismatch", "invalid expected yara_build")
    if meta["yara_build"] != yb:
        raise PrecompiledRulesError("build_mismatch", "pack yara_build does not match local libyara")
    return meta


def copy_rules_to_sealed_memfd(pack_dir: str, meta: dict[str, Any]) -> int:
    """Copy rules.bin into a sealed memfd and verify exact size + SHA-256 on the copied bytes.

    Caller owns and must close the returned file descriptor.
    """
    expect_size = meta["size"]
    expect_sha = meta["sha256"]

    dfd = _open_dir_nofollow(pack_dir)
    try:
        flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY
        try:
            rfd = os.open("rules.bin", flags, dir_fd=dfd)
        except OSError as e:
            raise PrecompiledRulesError("io", f"cannot open rules.bin: {e.strerror or e}") from None
    finally:
        os.close(dfd)

    mfd = -1
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            raise PrecompiledRulesError("corrupt", "rules.bin is not a regular file")
        if st.st_size > MAX_PACK_RULES_BYTES:
            raise PrecompiledRulesError("size_limit", "rules.bin exceeds max pack size")
        if st.st_size != expect_size:
            raise PrecompiledRulesError(
                "corrupt", f"rules.bin size mismatch before copy: got {st.st_size}, expected {expect_size}"
            )

        mfd = os.memfd_create("wcos-compiled-rules", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(rfd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_PACK_RULES_BYTES or total > expect_size:
                raise PrecompiledRulesError("corrupt", "rules.bin larger than declared size")
            h.update(chunk)
            _write_all(mfd, chunk)

        if total != expect_size:
            raise PrecompiledRulesError("corrupt", f"rules.bin truncated: got {total}, expected {expect_size}")
        if h.hexdigest() != expect_sha:
            raise PrecompiledRulesError("corrupt", "rules.bin SHA-256 mismatch")

        fcntl.fcntl(mfd, fcntl.F_ADD_SEALS, REQUIRED_MEMFD_SEALS)
        verify_memfd_seals(mfd)
        os.lseek(mfd, 0, os.SEEK_SET)
        out_fd = mfd
        mfd = -1
        return out_fd
    finally:
        os.close(rfd)
        if mfd >= 0:
            os.close(mfd)


def verify_memfd_seals(mfd: int) -> int:
    """Verify that mfd carries all REQUIRED_MEMFD_SEALS; fail closed otherwise."""
    try:
        applied = fcntl.fcntl(mfd, fcntl.F_GET_SEALS)
    except OSError as e:
        raise PrecompiledRulesError("memfd_seal", f"fd is not a sealable memfd: {e.strerror or e}") from None
    if (applied & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS:
        raise PrecompiledRulesError("memfd_seal", f"memfd missing required seals (got 0x{applied:x})")
    return applied


def load_rules_from_memfd(mfd: int, expected_rule_count: int) -> Any:
    """Load YARA rules from a verified, sealed memfd and enforce expected rule_count."""
    verify_memfd_seals(mfd)
    y = _require_yara()
    os.lseek(mfd, 0, os.SEEK_SET)
    dup_fd = os.dup(mfd)
    try:
        with os.fdopen(dup_fd, "rb") as fh:
            try:
                rules = y.load(file=fh)
            except (y.Error, OSError, ValueError) as e:
                raise PrecompiledRulesError("yara_error", f"yara.load failed: {e}") from None
    except BaseException:
        raise
    actual = _count_rules(rules)
    if actual != expected_rule_count:
        raise PrecompiledRulesError(
            "rule_count_mismatch",
            f"loaded rule count {actual} does not match declared {expected_rule_count}",
        )
    return rules



def compile_pack_bytes(defs_dir: str, keys: dict) -> tuple[bytes, bytes, int]:
    """Compile verified signed definitions into raw YARA bytecode without writing a pack.

    Returns (rules_bytes, manifest_bytes, rule_count).
    """
    rules, manifest_bytes, rule_count = compile_source_rules(defs_dir, keys)
    fd, tmp_bin = tempfile.mkstemp(prefix=".wcos-rules-bytes.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            rules.save(file=fh)
            fh.flush()
        with open(tmp_bin, "rb") as fh:
            rules_bytes = fh.read(MAX_PACK_RULES_BYTES + 1)
    finally:
        try:
            os.unlink(tmp_bin)
        except OSError:
            pass
    if not rules_bytes or len(rules_bytes) > MAX_PACK_RULES_BYTES:
        raise PrecompiledRulesError("size_limit", f"compiled rules.bin size invalid ({len(rules_bytes)} bytes)")
    return rules_bytes, manifest_bytes, rule_count


def verify_reproducible_build(
    defs_dir: str,
    pack_dir: str,
    keys: dict,
    *,
    keys_dir: str | None = None,
    yara_build: str | None = None,
) -> dict[str, Any]:
    """Verify a signed pack AND independently recompile the signed definitions in a fresh process.

    Per docs/security/PRECOMPILED_RULES_DESIGN.md, independent recompilation confirms the signed
    rules.bin SHA-256 and size match the signed source rules byte-for-byte.
    """
    import subprocess

    try:
        defs.verify_set(defs_dir, keys)
        manifest_bytes = defs.read_exact(defs_dir, "manifest.json", limit=defs.MAX_MANIFEST)
    except defs.DefinitionsError as e:
        raise PrecompiledRulesError("io", f"definitions verification failed: {e}") from None
    defs_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    meta = verify_pack_metadata(pack_dir, keys, defs_sha256, expected_yara_build=yara_build)

    # First verify the pack's own rules.bin integrity via sealed memfd.
    mfd = copy_rules_to_sealed_memfd(pack_dir, meta)
    os.close(mfd)

    if keys_dir is not None:
        # Compile in a completely separate Python interpreter process to test cross-process reproducibility.
        code = (
            "import hashlib, json, sys; "
            "sys.path.insert(0, sys.argv[1]); "
            "import definitions as d, precompiled_rules as p; "
            "ks = d.load_keys(sys.argv[3]); "
            "rb, _, rc = p.compile_pack_bytes(sys.argv[2], ks); "
            "print(json.dumps({'size': len(rb), 'sha256': hashlib.sha256(rb).hexdigest(), 'rule_count': rc}))"
        )
        cp = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, HERE, defs_dir, keys_dir],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if cp.returncode != 0:
            raise PrecompiledRulesError("yara_error", f"isolated recompilation failed: {cp.stderr.strip()}")
        repro = json.loads(cp.stdout)
        repro_size, repro_sha, repro_count = repro["size"], repro["sha256"], repro["rule_count"]
    else:
        rb, _, repro_count = compile_pack_bytes(defs_dir, keys)
        repro_size = len(rb)
        repro_sha = hashlib.sha256(rb).hexdigest()

    if repro_size != meta["size"] or repro_sha != meta["sha256"] or repro_count != meta["rule_count"]:
        raise PrecompiledRulesError(
            "repro_mismatch",
            f"recompiled rules differ from pack (got size={repro_size} sha={repro_sha[:12]} count={repro_count})",
        )
    return {
        "reproducible": True,
        "size": repro_size,
        "sha256": repro_sha,
        "rule_count": repro_count,
        "definitions_sha256": defs_sha256,
        "yara_build": meta["yara_build"],
    }


def verify_memfd_load_in_subprocess(mfd: int, expected_rule_count: int, *, timeout_s: float = 15.0) -> int:
    """Verify loading a sealed memfd in a separate child process so a YARA crash cannot kill the caller.

    Returns the verified rule count, or raises PrecompiledRulesError on crash/mismatch.
    """
    import subprocess

    os.lseek(mfd, 0, os.SEEK_SET)
    code = (
        "import os, sys, yara; "
        "fd = int(sys.argv[1]); exp = int(sys.argv[2]); "
        "os.lseek(fd, 0, os.SEEK_SET); "
        "fh = os.fdopen(fd, 'rb'); "
        "rules = yara.load(file=fh); fh.close(); "
        "cnt = sum(1 for _ in rules); "
        "sys.exit(0 if cnt == exp else 3)"
    )
    cp = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, str(mfd), str(expected_rule_count)],
        pass_fds=(mfd,),
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if cp.returncode == 3:
        raise PrecompiledRulesError("rule_count_mismatch", "subprocess rule_count mismatch")
    if cp.returncode != 0:
        raise PrecompiledRulesError("yara_error", f"subprocess yara.load exited rc={cp.returncode}")
    return expected_rule_count


class BadPackGuard:
    """Persistent bad-pack skip record (PRECOMPILED_RULES_DESIGN.md).

    Written BEFORE trying a pack and cleared once loading succeeds. If the process crashes
    or fails mid-load, the record remains on disk so that pack is skipped on subsequent
    starts until the pack hash, definitions manifest hash, or yara_build changes.
    """

    def __init__(self, path: str):
        self.path = path

    def is_skipped(self, pack_sha256: str, defs_sha256: str, yara_build: str) -> bool:
        """Return True if this pack should be skipped (matching record OR unreadable/corrupt record)."""
        try:
            _check_safe_path(self.path, "bad-pack record")
        except PrecompiledRulesError:
            return True
        parent = os.path.dirname(self.path) or "."
        name = os.path.basename(self.path)
        try:
            dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC)
        except OSError:
            return True
        try:
            try:
                fd = os.open(name, os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY, dir_fd=dfd)
            except FileNotFoundError:
                return False
            except OSError:
                return True
            try:
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or (st.st_mode & 0o022) != 0
                    or st.st_size > MAX_SKIP_RECORD_BYTES
                ):
                    return True
                raw = os.read(fd, MAX_SKIP_RECORD_BYTES + 1)
                if len(raw) > MAX_SKIP_RECORD_BYTES:
                    return True
            finally:
                os.close(fd)
        finally:
            os.close(dfd)

        try:
            doc = json.loads(raw.decode("utf-8"), object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError, defs.DefinitionsError):
            return True
        if not isinstance(doc, dict) or set(doc.keys()) != SKIP_RECORD_KEYS:
            return True
        # Fail closed on corrupt/wrong-typed/unsupported skip record fields.
        if (
            type(doc["format"]) is not int
            or doc["format"] != 1
            or not isinstance(doc["pack_sha256"], str)
            or not defs.HEX64_RE.fullmatch(doc["pack_sha256"])
            or not isinstance(doc["definitions_sha256"], str)
            or not defs.HEX64_RE.fullmatch(doc["definitions_sha256"])
            or not isinstance(doc["yara_build"], str)
            or not YARA_BUILD_RE.fullmatch(doc["yara_build"])
        ):
            return True
        return (
            doc["pack_sha256"] == pack_sha256
            and doc["definitions_sha256"] == defs_sha256
            and doc["yara_build"] == yara_build
        )

    def mark_trying(self, pack_sha256: str, defs_sha256: str, yara_build: str) -> None:
        parent = os.path.dirname(self.path) or "."
        name = os.path.basename(self.path)
        doc = {
            "format": 1,
            "pack_sha256": pack_sha256,
            "definitions_sha256": defs_sha256,
            "yara_build": yara_build,
        }
        payload = (json.dumps(doc, sort_keys=True) + "\n").encode("utf-8")
        try:
            _atomic_write_file(parent, name, payload, mode=0o600)
        except (OSError, PrecompiledRulesError) as e:
            raise PrecompiledRulesError("skip_record", f"cannot write bad-pack record: {e}") from None

    def clear(self) -> None:
        try:
            if not os.path.islink(self.path):
                os.unlink(self.path)
                parent = os.path.dirname(self.path) or "."
                defs._fsync_dir(parent)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def load_rules_with_fallback(
    defs_dir: str,
    keys: dict,
    *,
    pack_dir: str | None = None,
    skip_record_path: str | None = None,
    yara_build: str | None = None,
    loader_fn: Callable[[int, int], Any] | None = None,
    source_compiler_fn: Callable[[str, dict], tuple[Any, bytes, int]] | None = None,
    budget_ms: float = ENGINE_LOAD_BUDGET_MS,
) -> tuple[Any, dict[str, Any]]:
    """Verify definitions, try the optional signed compiled pack, and fail closed to source rules.

    Never scans with fewer rules or allows a launch because a pack failed.
    Records monotonic load-time telemetry (verify_ms, memfd_copy_ms, load_ms, total_ms, within_budget).
    """
    t_start = time.perf_counter()
    try:
        defs.verify_set(defs_dir, keys)
        manifest_bytes = defs.read_exact(defs_dir, "manifest.json", limit=defs.MAX_MANIFEST)
    except defs.DefinitionsError as e:
        raise PrecompiledRulesError("io", f"definitions verification failed: {e}") from None
    defs_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    yb = yara_build if yara_build is not None else current_yara_build()
    t_defs_done = time.perf_counter()
    verify_ms = (t_defs_done - t_start) * 1000.0
    memfd_copy_ms = 0.0

    fallback_reason: str | None = None
    if pack_dir is None or not os.path.lexists(pack_dir):
        fallback_reason = "pack_missing"
    else:
        guard = BadPackGuard(skip_record_path) if skip_record_path else None
        try:
            t_meta0 = time.perf_counter()
            meta = verify_pack_metadata(pack_dir, keys, defs_sha256, expected_yara_build=yb)
            verify_ms += (time.perf_counter() - t_meta0) * 1000.0
            if guard is not None:
                if guard.is_skipped(meta["sha256"], defs_sha256, yb):
                    raise PrecompiledRulesError("skip_record", "pack previously failed to load")
                guard.mark_trying(meta["sha256"], defs_sha256, yb)
            t_copy0 = time.perf_counter()
            mfd = copy_rules_to_sealed_memfd(pack_dir, meta)
            memfd_copy_ms = (time.perf_counter() - t_copy0) * 1000.0
            try:
                t_load0 = time.perf_counter()
                load_fn = loader_fn or load_rules_from_memfd
                rules = load_fn(mfd, meta["rule_count"])
                load_ms = (time.perf_counter() - t_load0) * 1000.0
            finally:
                os.close(mfd)
            if guard is not None:
                guard.clear()
            total_ms = (time.perf_counter() - t_start) * 1000.0
            return rules, {
                "source": "precompiled",
                "rule_count": meta["rule_count"],
                "pack_sha256": meta["sha256"],
                "definitions_sha256": defs_sha256,
                "yara_build": yb,
                "verify_ms": round(verify_ms, 3),
                "memfd_copy_ms": round(memfd_copy_ms, 3),
                "load_ms": round(load_ms, 3),
                "total_ms": round(total_ms, 3),
                "budget_ms": float(budget_ms),
                "within_budget": total_ms <= float(budget_ms),
            }
        except PrecompiledRulesError as e:
            fallback_reason = e.code
        except Exception:
            fallback_reason = "loader_exception"

    t_src0 = time.perf_counter()
    compiler = source_compiler_fn or compile_source_rules
    rules, _, rule_count = compiler(defs_dir, keys)
    load_ms = (time.perf_counter() - t_src0) * 1000.0
    total_ms = (time.perf_counter() - t_start) * 1000.0
    return rules, {
        "source": "source_fallback",
        "fallback_reason": fallback_reason,
        "rule_count": rule_count,
        "definitions_sha256": defs_sha256,
        "yara_build": yb,
        "verify_ms": round(verify_ms, 3),
        "memfd_copy_ms": round(memfd_copy_ms, 3),
        "load_ms": round(load_ms, 3),
        "total_ms": round(total_ms, 3),
        "budget_ms": float(budget_ms),
        "within_budget": total_ms <= float(budget_ms),
    }


def build_pack_for_store(
    store_dir: str,
    out_dir: str,
    *,
    key_id: str,
    sign_fn: Callable[[bytes], bytes],
    keys: dict[str, bytes],
    yara_build: str | None = None,
    now: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Build and sign a precompiled YARA pack for the active verified slot in a DefinitionStore."""
    store = defs.DefinitionStore(store_dir, keys, now=now or time.time)
    active = store.active()
    meta = build_pack(
        active["dir"],
        out_dir,
        key_id=key_id,
        sign_fn=sign_fn,
        keys=keys,
        yara_build=yara_build,
    )
    return {
        "slot": active["slot"],
        "defs_dir": active["dir"],
        "fell_back": active["fell_back"],
        "stale": active["stale"],
        "meta": meta,
    }


def load_store_rules_with_fallback(
    store_dir: str,
    keys: dict[str, bytes],
    *,
    pack_dir: str | None = None,
    skip_record_path: str | None = None,
    yara_build: str | None = None,
    loader_fn: Callable[[int, int], Any] | None = None,
    source_compiler_fn: Callable[[str, dict], tuple[Any, bytes, int]] | None = None,
    budget_ms: float = ENGINE_LOAD_BUDGET_MS,
    now: Callable[[], float] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Resolve the verified active DefinitionStore slot and load rules via precompiled pack or source fallback."""
    store = defs.DefinitionStore(store_dir, keys, now=now or time.time)
    active = store.active()
    rules, info = load_rules_with_fallback(
        active["dir"],
        keys,
        pack_dir=pack_dir,
        skip_record_path=skip_record_path,
        yara_build=yara_build,
        loader_fn=loader_fn,
        source_compiler_fn=source_compiler_fn,
        budget_ms=budget_ms,
    )
    info = dict(info)
    info["slot"] = active["slot"]
    info["defs_dir"] = active["dir"]
    info["hashes"] = active["hashes"]
    info["store_fell_back"] = active["fell_back"]
    info["stale"] = active["stale"]
    return rules, info

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build or verify WCOS precompiled YARA rule packs (host-only)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Compile and sign a precompiled pack from a signed definition set")
    p_build.add_argument("--source", required=True, help="Signed definitions directory")
    p_build.add_argument("--out", required=True, help="Output directory for pack.json, pack.sig, rules.bin")
    p_build.add_argument("--keys", required=True, help="Trusted public keys directory")
    p_build.add_argument("--signing-key", required=True, help="Ed25519 private key PEM path")

    p_verify = sub.add_parser("verify", help="Verify a compiled pack against a signed definition set")
    p_verify.add_argument("--source", required=True, help="Signed definitions directory")
    p_verify.add_argument("--pack", required=True, help="Compiled pack directory")
    p_verify.add_argument("--keys", required=True, help="Trusted public keys directory")

    p_repro = sub.add_parser(
        "check-repro", help="Verify a compiled pack matches an independent fresh compilation byte-for-byte"
    )
    p_repro.add_argument("--source", required=True, help="Signed definitions directory")
    p_repro.add_argument("--pack", required=True, help="Compiled pack directory")
    p_repro.add_argument("--keys", required=True, help="Trusted public keys directory")

    p_load = sub.add_parser(
        "load-check", help="Run load_rules_with_fallback against a definition set and optional pack"
    )
    p_load.add_argument("--source", required=True, help="Signed definitions directory")
    p_load.add_argument("--pack", default=None, help="Optional compiled pack directory")
    p_load.add_argument("--keys", required=True, help="Trusted public keys directory")
    p_load.add_argument("--skip-record", default=None, help="Optional bad-pack skip record file path")

    p_store_load = sub.add_parser(
        "store-load-check", help="Run load_store_rules_with_fallback against a DefinitionStore and optional pack"
    )
    p_store_load.add_argument("--store", required=True, help="DefinitionStore root directory")
    p_store_load.add_argument("--pack", default=None, help="Optional compiled pack directory")
    p_store_load.add_argument("--keys", required=True, help="Trusted public keys directory")
    p_store_load.add_argument("--skip-record", default=None, help="Optional bad-pack skip record file path")

    os.umask(0o077)
    args = ap.parse_args(argv)
    try:
        keys = defs.load_keys(args.keys)
        if args.cmd == "build":
            import subprocess

            der = subprocess.run(
                ["openssl", "pkey", "-in", args.signing_key, "-pubout", "-outform", "DER"],
                check=True,
                capture_output=True,
            ).stdout
            kid = defs.key_id_of(der[-32:])

            def _openssl_sign(msg: bytes) -> bytes:
                fd, tmp_m = tempfile.mkstemp(prefix="wcos-pack-msg-")
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(msg)
                    return subprocess.run(
                        ["openssl", "pkeyutl", "-sign", "-inkey", args.signing_key, "-rawin", "-in", tmp_m],
                        check=True,
                        capture_output=True,
                    ).stdout
                finally:
                    try:
                        os.unlink(tmp_m)
                    except OSError:
                        pass

            meta = build_pack(args.source, args.out, key_id=kid, sign_fn=_openssl_sign, keys=keys)
            print(json.dumps(meta, indent=2, sort_keys=True))
            return 0
        if args.cmd == "verify":
            defs.verify_set(args.source, keys)
            mb = defs.read_exact(args.source, "manifest.json", limit=defs.MAX_MANIFEST)
            meta = verify_pack_metadata(args.pack, keys, hashlib.sha256(mb).hexdigest())
            mfd = copy_rules_to_sealed_memfd(args.pack, meta)
            try:
                load_rules_from_memfd(mfd, meta["rule_count"])
            finally:
                os.close(mfd)
            print(json.dumps(meta, indent=2, sort_keys=True))
            return 0
        if args.cmd == "check-repro":
            res = verify_reproducible_build(args.source, args.pack, keys, keys_dir=args.keys)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.cmd == "load-check":
            _, info = load_rules_with_fallback(
                args.source,
                keys,
                pack_dir=args.pack,
                skip_record_path=args.skip_record,
            )
            print(json.dumps(info, indent=2, sort_keys=True))
            return 0
        if args.cmd == "store-load-check":
            _, info = load_store_rules_with_fallback(
                args.store,
                keys,
                pack_dir=args.pack,
                skip_record_path=args.skip_record,
            )
            print(json.dumps(info, indent=2, sort_keys=True))
            return 0
    except (defs.DefinitionsError, PrecompiledRulesError, OSError) as e:
        print(f"precompiled-rules: {e}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
