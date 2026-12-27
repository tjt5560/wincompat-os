#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fail-closed Phase 5 installer image-manifest verification and ADR-0005 privacy gate.

Verifies an Ed25519-signed installer image manifest, enforces WCOS ADR-0005
zero-egress and privacy defaults, and streams SHA-256 verification of the image
file before any target-disk write. Performs zero network I/O and never opens or
writes block devices.
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tempfile
from typing import Any, Callable

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import definitions as defs

IMAGE_MANIFEST_FORMAT = 1
IMAGE_MANIFEST_TYPE = "wcos-installer-image"
IMAGE_MANIFEST_DOMAIN = b"WCOS-INSTALLER-IMAGE-v1\x00"
IMAGE_SIG_MAGIC = "wcos-image-sig-v1"

MAX_MANIFEST_BYTES = 1 << 20        # 1 MiB
MAX_SIG_BYTES = 4096                # 4 KiB
MAX_IMAGE_BYTES = 64 << 30          # 64 GiB upper sanity cap
HASH_CHUNK_BYTES = 1 << 20          # 1 MiB streaming chunks

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOCTTY = getattr(os, "O_NOCTTY", 0)

REQUIRED_MANIFEST_KEYS = frozenset({
    "format",
    "type",
    "image_version",
    "image_file",
    "image_sha256",
    "image_size_bytes",
    "signing_key_id",
    "privacy_defaults",
})
OPTIONAL_MANIFEST_KEYS = frozenset({
    "build_manifest_sha256",
    "security_epoch",
})
MAX_SECURITY_EPOCH = (1 << 63) - 1
ALLOWED_MANIFEST_KEYS = REQUIRED_MANIFEST_KEYS | OPTIONAL_MANIFEST_KEYS

# Exact ADR-0005 required values for every immutable privacy/zero-egress default.
REQUIRED_PRIVACY_EXACT: dict[str, Any] = {
    "telemetry_enabled": False,
    "diagnostics_local_only": True,
    "ads_and_promotions": False,
    "bundled_third_party_apps": False,
    "online_account_required": False,
    "default_search_engine": None,
    "security_cloud_lookups": False,
    "security_sample_upload": False,
    "installer_network_egress": "none",
}
REQUIRED_PRIVACY_KEYS = frozenset(REQUIRED_PRIVACY_EXACT.keys()) | frozenset({
    "anonymous_update_checks_default",
})


class InstallerTrustError(RuntimeError):
    """Raised when an installer image manifest, signature, privacy block, or image fails checks."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


def default_privacy_defaults(*, anonymous_update_checks_default: bool = True) -> dict[str, Any]:
    """Return a fresh ADR-0005 compliant privacy_defaults dictionary."""
    if not isinstance(anonymous_update_checks_default, bool):
        raise InstallerTrustError("privacy_policy", "anonymous_update_checks_default must be bool")
    out = dict(REQUIRED_PRIVACY_EXACT)
    out["anonymous_update_checks_default"] = anonymous_update_checks_default
    return out


def validate_privacy_defaults(privacy: Any) -> dict[str, Any]:
    """Enforce ADR-0005 privacy and zero-egress defaults fail-closed."""
    if not isinstance(privacy, dict):
        raise InstallerTrustError("privacy_policy", "privacy_defaults must be a JSON object")
    keys = set(privacy.keys())
    missing = sorted(REQUIRED_PRIVACY_KEYS - keys)
    extra = sorted(keys - REQUIRED_PRIVACY_KEYS)
    if missing:
        raise InstallerTrustError("privacy_policy", f"privacy_defaults missing keys: {', '.join(missing)}")
    if extra:
        raise InstallerTrustError("privacy_policy", f"privacy_defaults has unexpected keys: {', '.join(extra)}")

    for k, want in REQUIRED_PRIVACY_EXACT.items():
        got = privacy[k]
        # Strict type match so 0/1 never passes as False/True.
        if type(got) is not type(want) or got != want:
            raise InstallerTrustError(
                "privacy_policy",
                f"ADR-0005 violation for {k}: got {got!r}, required {want!r}",
            )

    upd = privacy["anonymous_update_checks_default"]
    if type(upd) is not bool:
        raise InstallerTrustError(
            "privacy_policy",
            "ADR-0005 violation for anonymous_update_checks_default: must be boolean",
        )
    return dict(privacy)


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")

_USER_PATH_RE = re.compile(r"(?:(/(?:home|Users|run/media|media|mnt)/)[^/\\\s'\"` :;,\)\]]+|/root(?:[/\\][^/\\\s'\"` :;,\)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"` :;,\)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        s = _USER_PATH_RE.sub(lambda m: (m.group(1) + "<redacted>") if m.group(1) else "/<user-dir>", str(text))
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
        raise InstallerTrustError("io", f"{label} ancestor is not a real directory: {_scrub_user_path(cur)}")
    if (st.st_mode & 0o222) == 0:
        raise InstallerTrustError("io", f"{label} is read-only: {_scrub_user_path(cur)}")
    if hasattr(os, "statvfs"):
        is_ro = False
        try:
            sv = os.statvfs(cur)
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise InstallerTrustError("io", f"{label} is on a read-only filesystem: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise InstallerTrustError("io", f"{label} is not writable: {_scrub_user_path(cur)}")



def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _check_safe_path(path: str, label: str = "path") -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise InstallerTrustError("io", f"invalid {label}")
    if ".." in path.replace("\\", "/").split("/"):
        raise InstallerTrustError("io", f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    raw_norm = path.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for cand in (slash_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise InstallerTrustError("io", f"refusing to access system path: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise InstallerTrustError("io", f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise InstallerTrustError("io", f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise InstallerTrustError("io", f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


def _reject_forbidden_system_path(path: str) -> None:
    _check_safe_path(path, "path")


def _open_dir_nofollow(path: str) -> int:
    path = _check_safe_path(path, "directory")
    if os.path.islink(path):
        raise InstallerTrustError("io", f"directory must not be a symlink: {_scrub_user_path(path)}")
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC)
    except OSError as e:
        raise InstallerTrustError("io", f"cannot open directory {_scrub_user_path(path)}: {_scrub_user_path(e.strerror or e)}") from None


def _read_regular_at(dfd: int, name: str, max_bytes: int) -> bytes:
    if not name or "/" in name or "\\" in name or name in (".", "..") or "\x00" in name:
        raise InstallerTrustError("bad_manifest", f"unsafe filename: {name!r}")
    try:
        fd = os.open(name, os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY, dir_fd=dfd)
    except OSError as e:
        raise InstallerTrustError("io", f"cannot open {name}: {e.strerror or e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallerTrustError("io", f"{name} is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise InstallerTrustError("io", f"{name} is unreadable (mode 0000)")
        if st.st_size > max_bytes:
            raise InstallerTrustError("bad_manifest", f"{name} exceeds size cap ({st.st_size} > {max_bytes})")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(65536, max_bytes - total + 1))
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise InstallerTrustError("bad_manifest", f"{name} grew past size cap")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _parse_manifest_json(raw: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=defs._no_dups,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, defs.DefinitionsError) as e:
        raise InstallerTrustError("bad_manifest", f"invalid manifest JSON: {e}") from None
    if not isinstance(doc, dict):
        raise InstallerTrustError("bad_manifest", "manifest root must be a JSON object")

    keys = set(doc.keys())
    missing = sorted(REQUIRED_MANIFEST_KEYS - keys)
    extra = sorted(keys - ALLOWED_MANIFEST_KEYS)
    if missing:
        raise InstallerTrustError("bad_manifest", f"manifest missing keys: {', '.join(missing)}")
    if extra:
        raise InstallerTrustError("bad_manifest", f"manifest has unexpected keys: {', '.join(extra)}")

    if type(doc["format"]) is not int or doc["format"] != IMAGE_MANIFEST_FORMAT:
        raise InstallerTrustError("bad_manifest", f"unsupported manifest format: {doc['format']!r}")
    if doc["type"] != IMAGE_MANIFEST_TYPE:
        raise InstallerTrustError("bad_manifest", f"unexpected manifest type: {doc['type']!r}")

    ver = doc["image_version"]
    if not isinstance(ver, str) or not VERSION_RE.fullmatch(ver):
        raise InstallerTrustError("bad_manifest", f"invalid image_version: {ver!r}")

    img_file = doc["image_file"]
    if (
        not isinstance(img_file, str)
        or not img_file
        or "/" in img_file
        or "\\" in img_file
        or "\x00" in img_file
        or img_file in (".", "..")
    ):
        raise InstallerTrustError("bad_manifest", f"unsafe image_file basename: {img_file!r}")

    sha = doc["image_sha256"]
    if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        raise InstallerTrustError("bad_manifest", "invalid image_sha256")

    sz = doc["image_size_bytes"]
    if type(sz) is not int or sz < 1 or sz > MAX_IMAGE_BYTES:
        raise InstallerTrustError("bad_manifest", f"invalid image_size_bytes: {sz!r}")

    kid = doc["signing_key_id"]
    if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
        raise InstallerTrustError("bad_manifest", "invalid signing_key_id")

    if "build_manifest_sha256" in doc:
        bm = doc["build_manifest_sha256"]
        if not isinstance(bm, str) or not SHA256_RE.fullmatch(bm):
            raise InstallerTrustError("bad_manifest", "invalid build_manifest_sha256")

    if "security_epoch" in doc:
        ep = doc["security_epoch"]
        if type(ep) is not int or ep < 1 or ep > MAX_SECURITY_EPOCH:
            raise InstallerTrustError("bad_manifest", "security_epoch must be a positive integer")

    validate_privacy_defaults(doc["privacy_defaults"])
    return doc


def _parse_manifest_sig(raw: bytes) -> tuple[str, bytes]:
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise InstallerTrustError("bad_sig", "signature file is not ASCII") from None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise InstallerTrustError("bad_sig", "signature file must contain exactly one line")
    parts = lines[0].split()
    if len(parts) != 3 or parts[0] != IMAGE_SIG_MAGIC:
        raise InstallerTrustError("bad_sig", "invalid signature header")
    kid, b64 = parts[1], parts[2]
    if not KEY_ID_RE.fullmatch(kid):
        raise InstallerTrustError("bad_sig", "invalid signature key_id")
    try:
        sig = base64.b64decode(b64, validate=True)
    except ValueError:
        raise InstallerTrustError("bad_sig", "signature is not valid base64") from None
    if len(sig) != 64:
        raise InstallerTrustError("bad_sig", f"Ed25519 signature must be 64 bytes, got {len(sig)}")
    return kid, sig


def verify_signed_manifest(
    bundle_dir: str,
    keys: dict[str, bytes],
    *,
    expected_build_manifest_sha256: str | None = None,
    backend: Any = None,
) -> dict[str, Any]:
    """Verify manifest.json + manifest.sig Ed25519 signature and ADR-0005 privacy defaults."""
    if not isinstance(keys, dict) or not keys:
        raise InstallerTrustError("unknown_key", "trusted key set is empty")
    if expected_build_manifest_sha256 is not None:
        if not isinstance(expected_build_manifest_sha256, str) or not SHA256_RE.fullmatch(expected_build_manifest_sha256):
            raise InstallerTrustError("bad_manifest", "expected_build_manifest_sha256 is not a valid SHA-256")

    dfd = _open_dir_nofollow(bundle_dir)
    try:
        raw_manifest = _read_regular_at(dfd, "manifest.json", MAX_MANIFEST_BYTES)
        raw_sig = _read_regular_at(dfd, "manifest.sig", MAX_SIG_BYTES)
    finally:
        os.close(dfd)

    kid, sig = _parse_manifest_sig(raw_sig)
    pub = keys.get(kid)
    if pub is None:
        raise InstallerTrustError("unknown_key", f"manifest signed by unknown or revoked key {kid}")

    # Verify Ed25519 signature BEFORE trusting any manifest fields.
    ok = defs.ed25519_verify(pub, sig, IMAGE_MANIFEST_DOMAIN + raw_manifest, backend=backend)
    if not ok:
        raise InstallerTrustError("bad_sig", "Ed25519 signature verification failed")

    doc = _parse_manifest_json(raw_manifest)
    if doc["signing_key_id"] != kid:
        raise InstallerTrustError("bad_sig", "signing_key_id in manifest.json does not match manifest.sig")

    if expected_build_manifest_sha256 is not None:
        got_bm = doc.get("build_manifest_sha256")
        if not got_bm or not hmac.compare_digest(got_bm, expected_build_manifest_sha256):
            raise InstallerTrustError("mismatch", "build_manifest_sha256 mismatch")

    return doc


def verify_and_open_verified_image(
    bundle_dir: str,
    keys: dict[str, bytes],
    *,
    expected_build_manifest_sha256: str | None = None,
    backend: Any = None,
) -> tuple[int, dict[str, Any]]:
    """Verify signed manifest + ADR-0005 defaults + image SHA-256 and return a verified read-only FD.

    The returned FD is rewound to offset 0 and owned by the caller so a target-disk
    writer can stream directly from the verified file descriptor without re-opening
    the image path (eliminating path-swap TOCTOU between verification and write).
    """
    doc = verify_signed_manifest(
        bundle_dir,
        keys,
        expected_build_manifest_sha256=expected_build_manifest_sha256,
        backend=backend,
    )
    dfd = _open_dir_nofollow(bundle_dir)
    try:
        try:
            fd = os.open(
                doc["image_file"],
                os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY,
                dir_fd=dfd,
            )
        except OSError as e:
            raise InstallerTrustError("io", f"cannot open image {doc['image_file']}: {e.strerror or e}") from None
    finally:
        os.close(dfd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallerTrustError("io", f"image {doc['image_file']} is not a regular file")
        if st.st_size != doc["image_size_bytes"]:
            raise InstallerTrustError(
                "corrupt",
                f"image size mismatch: got {st.st_size}, expected {doc['image_size_bytes']}",
            )
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > doc["image_size_bytes"]:
                raise InstallerTrustError("corrupt", "image grew while hashing")
            h.update(chunk)
        if total != doc["image_size_bytes"]:
            raise InstallerTrustError(
                "corrupt",
                f"image short read: got {total}, expected {doc['image_size_bytes']}",
            )
        digest = h.hexdigest()
        if not hmac.compare_digest(digest, doc["image_sha256"]):
            raise InstallerTrustError("corrupt", "image SHA-256 mismatch")
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise

    return fd, doc


def verify_image_for_install(
    bundle_dir: str,
    keys: dict[str, bytes],
    *,
    expected_build_manifest_sha256: str | None = None,
    backend: Any = None,
) -> dict[str, Any]:
    """Verify signed installer manifest, ADR-0005 privacy defaults, and image SHA-256."""
    fd, doc = verify_and_open_verified_image(
        bundle_dir,
        keys,
        expected_build_manifest_sha256=expected_build_manifest_sha256,
        backend=backend,
    )
    os.close(fd)
    return doc


def _atomic_write_nofollow(parent_dir: str, name: str, payload: bytes, mode: int = 0o644) -> None:
    _check_safe_path(parent_dir, "output directory")
    _assert_writable_dir(parent_dir, "output directory")
    if os.path.islink(parent_dir):
        raise InstallerTrustError("io", f"output directory must not be a symlink: {parent_dir}")
    target = os.path.join(parent_dir, name)
    if os.path.islink(target):
        raise InstallerTrustError("io", f"refusing to overwrite symlink: {target}")
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=f".{name}.", dir=parent_dir)
    except OSError as exc:
        raise InstallerTrustError("io", f"cannot create output file in {parent_dir} (read-only or unwritable): {exc}") from None
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as chmod_err:
            if chmod_err.errno not in (
                errno.EPERM,
                errno.EOPNOTSUPP,
                getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                errno.EINVAL,
                getattr(errno, "ENOSYS", errno.EOPNOTSUPP),
            ):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise InstallerTrustError("io", f"short write to {name}")
            written += n
        os.fsync(fd)
    except OSError as exc:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise InstallerTrustError("io", f"cannot write {name}: {exc}") from None
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(tmp_path, target)
    except OSError as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise InstallerTrustError("io", f"cannot commit {name}: {exc}") from None


def build_signed_image_manifest(
    bundle_dir: str,
    image_file: str,
    *,
    image_version: str,
    key_id: str,
    sign_fn: Callable[[bytes], bytes],
    privacy_defaults: dict[str, Any] | None = None,
    build_manifest_sha256: str | None = None,
    security_epoch: int | None = None,
) -> dict[str, Any]:
    """Hash bundle_dir/image_file and write signed manifest.json + manifest.sig atomically."""
    if not isinstance(image_version, str) or not VERSION_RE.fullmatch(image_version):
        raise InstallerTrustError("bad_manifest", f"invalid image_version: {image_version!r}")
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise InstallerTrustError("bad_manifest", "invalid key_id")
    if (
        not isinstance(image_file, str)
        or not image_file
        or "/" in image_file
        or "\\" in image_file
        or "\x00" in image_file
        or image_file in (".", "..")
    ):
        raise InstallerTrustError("bad_manifest", f"unsafe image_file basename: {image_file!r}")

    priv = validate_privacy_defaults(
        default_privacy_defaults() if privacy_defaults is None else privacy_defaults
    )

    dfd = _open_dir_nofollow(bundle_dir)
    try:
        try:
            fd = os.open(image_file, os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY, dir_fd=dfd)
        except OSError as e:
            raise InstallerTrustError("io", f"cannot open image {image_file}: {e.strerror or e}") from None
    finally:
        os.close(dfd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallerTrustError("io", f"image {image_file} is not a regular file")
        if st.st_size < 1 or st.st_size > MAX_IMAGE_BYTES:
            raise InstallerTrustError("bad_manifest", f"invalid image size: {st.st_size}")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
        digest = h.hexdigest()
    finally:
        os.close(fd)

    doc: dict[str, Any] = {
        "format": IMAGE_MANIFEST_FORMAT,
        "type": IMAGE_MANIFEST_TYPE,
        "image_version": image_version,
        "image_file": image_file,
        "image_sha256": digest,
        "image_size_bytes": total,
        "signing_key_id": key_id,
        "privacy_defaults": priv,
    }
    if build_manifest_sha256 is not None:
        if not isinstance(build_manifest_sha256, str) or not SHA256_RE.fullmatch(build_manifest_sha256):
            raise InstallerTrustError("bad_manifest", "invalid build_manifest_sha256")
        doc["build_manifest_sha256"] = build_manifest_sha256
    if security_epoch is not None:
        if type(security_epoch) is not int or security_epoch < 1 or security_epoch > MAX_SECURITY_EPOCH:
            raise InstallerTrustError("bad_manifest", "security_epoch must be a positive integer")
        doc["security_epoch"] = security_epoch

    raw_manifest = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("utf-8")
    sig = sign_fn(IMAGE_MANIFEST_DOMAIN + raw_manifest)
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        raise InstallerTrustError("bad_sig", "sign_fn must return a 64-byte Ed25519 signature")
    raw_sig = f"{IMAGE_SIG_MAGIC} {key_id} {base64.b64encode(bytes(sig)).decode('ascii')}\n".encode("ascii")

    _atomic_write_nofollow(bundle_dir, "manifest.json", raw_manifest, mode=0o644)
    _atomic_write_nofollow(bundle_dir, "manifest.sig", raw_sig, mode=0o644)
    return doc


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="installer_image_verify",
        description="Fail-closed Phase 5 installer image-manifest and ADR-0005 privacy verifier.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("verify", help="Verify signed manifest.json, ADR-0005 defaults, and image SHA-256")
    pv.add_argument("--bundle", required=True, help="Directory holding manifest.json, manifest.sig, and image file")
    pv.add_argument("--keys", required=True, help="Trusted Ed25519 public keys directory")
    pv.add_argument("--build-manifest-sha256", help="Optional expected build_manifest_sha256")
    pv.add_argument("--json", action="store_true", help="Print verified manifest metadata as JSON")

    pc = sub.add_parser("check-privacy", help="Validate an ADR-0005 privacy_defaults JSON file")
    pc.add_argument("--file", required=True, help="Path to a JSON file containing privacy_defaults")

    os.umask(0o077)
    args = p.parse_args(argv)
    try:
        if args.cmd == "verify":
            _check_safe_path(args.keys, "keys")
            try:
                keys = defs.load_keys(args.keys)
            except defs.DefinitionsError as e:
                raise InstallerTrustError("unknown_key", str(e)) from None
            doc = verify_image_for_install(
                args.bundle,
                keys,
                expected_build_manifest_sha256=args.build_manifest_sha256,
            )
            if args.json:
                print(json.dumps(doc, sort_keys=True, allow_nan=False))
            else:
                print(
                    f"INSTALLER-IMAGE-VERIFY: OK version={doc['image_version']} "
                    f"file={doc['image_file']} sha256={doc['image_sha256'][:16]} "
                    f"size={doc['image_size_bytes']} key={doc['signing_key_id']}"
                )
            return 0
        if args.cmd == "check-privacy":
            safe_file = _check_safe_path(args.file, "privacy_file")
            parent = os.path.dirname(safe_file)
            name = os.path.basename(safe_file)
            dfd = _open_dir_nofollow(parent)
            try:
                raw = _read_regular_at(dfd, name, MAX_MANIFEST_BYTES)
            finally:
                os.close(dfd)
            try:
                data = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=defs._no_dups,
                    parse_constant=_reject_constant,
                )
            except (UnicodeDecodeError, ValueError, defs.DefinitionsError) as e:
                raise InstallerTrustError("privacy_policy", f"invalid JSON: {e}") from None
            validate_privacy_defaults(data)
            print("INSTALLER-PRIVACY-DEFAULTS: OK")
            return 0
    except (InstallerTrustError, OSError, ValueError) as e:
        msg = _scrub_user_path(e)
        print(f"INSTALLER-IMAGE-VERIFY: FAIL ({msg})", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
