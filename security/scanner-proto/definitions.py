# SPDX-License-Identifier: MPL-2.0
"""Signed definition updates for the WCOS security suite (prototype, NEXT_ACTIONS S6).

A *definition set* is a directory holding manifest.json, manifest.sig and the files the manifest
lists (YARA rules under rules/, and hashes.json). The client:

  1. checks the Ed25519 signature over the exact manifest bytes (before parsing them),
  2. parses the manifest with a strict, size- and shape-limited, fail-closed parser,
  3. enforces rollback protection (sequence strictly greater than any ever applied), expiry and a
     clock-sanity check,
  4. copies each listed file from the source with bounded reads, checking size and sha256,
  5. test-loads the staged set (rules must compile), installs it into the inactive A/B slot,
     commits by atomically replacing state.json, then runs an optional health check and rolls back
     to the previous set automatically if it fails.

Only the publisher signs; this module contains no signing code. Format and procedures:
docs/security/DEFINITIONS_UPDATE.md. Signature backend: the 'cryptography' package if importable,
otherwise the openssl CLI (3.x, "pkeyutl -verify -rawin"); WCOS_ED25519_BACKEND=openssl|cryptography
forces one. Every failure is a DefinitionsError with a stable code; callers exit 2 (fail closed).
"""
from __future__ import annotations

import base64
import ctypes
import binascii
import datetime
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time

FORMAT = 1
ENGINE_API = 1                      # a manifest may require a newer engine (min_engine)
DOMAIN = b"WCOS-DEFS-MANIFEST-v1\x00"
SIG_MAGIC = "wcos-sig-v1"

MAX_MANIFEST = 1 << 20
MAX_SIG = 512
MAX_KEYFILE = 256
MAX_FILES = 1000
MAX_FILE_SIZE = 64 << 20
MAX_TOTAL = 256 << 20
MAX_VALIDITY = 120 * 86400          # expires - created
CLOCK_SKEW = 86400
MAX_SEQUENCE = 2 ** 53
CHUNK = 1 << 20

# Tightened format (Dec 15, 2026): every pattern is matched with fullmatch, so no value may carry a
# trailing newline (Python's "$" would allow one); timestamps use ASCII digits only ([0-9], not \d,
# which also matches Unicode digits); a rule-file name is at most 100 characters before the extension.
KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}")
LICENSE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")
SOURCE_RE = re.compile(r"[\x20-\x7e]{1,256}")
TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
PATH_RE = re.compile(r"(hashes\.json|rules/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(yar|yara))")
TOP_KEYS = {"format", "type", "sequence", "version", "created", "expires", "key_id", "min_engine", "files"}
FILE_KEYS = {"path", "size", "sha256", "license", "source"}


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)
_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
        getattr(errno, "ENOSYS", errno.EPERM),
    )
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


def _is_readonly_dir(path: str) -> bool:
    cur = os.path.abspath(path)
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
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                return True
        except OSError:
            pass
        return not os.access(cur, os.W_OK | os.X_OK)
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


class DefinitionsError(Exception):
    """code: bad_signature unknown_key bad_manifest bad_signature_file rollback expired not_yet_valid
    clock file_mismatch io validation_failed health_check_failed no_definitions corrupt busy
    unsupported_engine"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# ----------------------------------------------------------------------------- Ed25519

_EVP_PKEY_ED25519 = 1087  # NID_ED25519 in OpenSSL 3 <openssl/obj_mac.h>
_LIBCRYPTO = None


def _load_libcrypto():
    """Load libcrypto.so.3 (shipped in lean Debian images for Python ssl/hashlib) once."""
    global _LIBCRYPTO
    if _LIBCRYPTO is not None:
        return _LIBCRYPTO
    for soname in ("libcrypto.so.3", "libcrypto.so"):
        try:
            lib = ctypes.CDLL(soname)
            lib.EVP_PKEY_new_raw_public_key.argtypes = [
                ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
            ]
            lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
            lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
            lib.EVP_PKEY_free.restype = None
            lib.EVP_MD_CTX_new.argtypes = []
            lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
            lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_MD_CTX_free.restype = None
            lib.EVP_DigestVerifyInit.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ]
            lib.EVP_DigestVerifyInit.restype = ctypes.c_int
            lib.EVP_DigestVerify.argtypes = [
                ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ]
            lib.EVP_DigestVerify.restype = ctypes.c_int
            _LIBCRYPTO = lib
            return lib
        except (OSError, AttributeError):
            continue
    return None


def _ed25519_verify_libcrypto(pub: bytes, sig: bytes, msg: bytes) -> bool:
    lib = _load_libcrypto()
    if lib is None:
        raise DefinitionsError("io", "libcrypto.so.3 is not available")
    pkey = lib.EVP_PKEY_new_raw_public_key(_EVP_PKEY_ED25519, None, pub, len(pub))
    if not pkey:
        return False
    ctx = None
    try:
        ctx = lib.EVP_MD_CTX_new()
        if not ctx:
            raise DefinitionsError("io", "EVP_MD_CTX_new failed")
        if lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
            return False
        return lib.EVP_DigestVerify(ctx, sig, len(sig), msg, len(msg)) == 1
    finally:
        if ctx:
            lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)


def _backend_name(forced=None) -> str:
    want = forced or os.environ.get("WCOS_ED25519_BACKEND")
    if want in ("openssl", "cryptography", "libcrypto"):
        return want
    try:
        import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401
        return "cryptography"
    except ImportError:
        if _load_libcrypto() is not None:
            return "libcrypto"
        return "openssl"


_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def ed25519_verify(pub: bytes, sig: bytes, msg: bytes, backend: str | None = None) -> bool:
    """True only for a valid signature. Wrong sizes or any backend failure mean False (never raises
    for bad input); a missing backend raises DefinitionsError('io')."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    name = _backend_name(backend)
    if name == "cryptography":
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError:
            raise DefinitionsError("io", "the cryptography package is not installed") from None
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False
    if name == "libcrypto":
        return _ed25519_verify_libcrypto(pub, sig, msg)
    with tempfile.TemporaryDirectory(prefix="wcos-ed-") as d:
        paths = {n: os.path.join(d, n) for n in ("pub.der", "msg", "sig")}
        for n, data in (("pub.der", _SPKI_PREFIX + pub), ("msg", msg), ("sig", sig)):
            with open(paths[n], "wb") as f:
                f.write(data)
        try:
            cp = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
                                 paths["pub.der"], "-rawin", "-in", paths["msg"], "-sigfile", paths["sig"]],
                                capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        except (OSError, subprocess.TimeoutExpired) as e:
            raise DefinitionsError("io", f"openssl not usable: {_scrub_user_path(e)}") from None
        return cp.returncode == 0


# ----------------------------------------------------------------------------- keys and signatures

def key_id_of(pub: bytes) -> str:
    return hashlib.sha256(pub).digest()[:8].hex()


def _b64_canonical(text: str) -> bytes:
    """Strict base64 that also rejects non-canonical trailing bits: decode, re-encode, compare."""
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("non-canonical base64")
    return raw


def _has_lone_surrogate(obj) -> bool:
    """True if any decoded JSON string (key or value, at any depth) holds a lone surrogate."""
    todo = [obj]
    while todo:
        x = todo.pop()
        if isinstance(x, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in x):
                return True
        elif isinstance(x, dict):
            todo.extend(x.keys())
            todo.extend(x.values())
        elif isinstance(x, list):
            todo.extend(x)
    return False


def parse_key_file(data: bytes) -> bytes:
    """'ed25519 <base64 of 32 bytes>' -> raw public key."""
    if len(data) > MAX_KEYFILE:
        raise DefinitionsError("corrupt", "key file too large")
    try:
        kind, b64 = data.decode("ascii").split()
        raw = _b64_canonical(b64)
    except (UnicodeDecodeError, ValueError, binascii.Error):
        raise DefinitionsError("corrupt", "key file is not 'ed25519 <base64>'") from None
    if kind != "ed25519" or len(raw) != 32:
        raise DefinitionsError("corrupt", "key file is not a 32-byte ed25519 key")
    return raw


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


def _check_safe_path(path: str, label: str = "path") -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise DefinitionsError("io", f"invalid {label}: empty, whitespace-only, or control character")
    norm_raw = path.replace("\\", "/")
    if ".." in norm_raw.split("/"):
        raise DefinitionsError("io", f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    lead_norm = "/" + norm_raw.lstrip("/") if norm_raw.startswith("/") else norm_raw
    for cand in (lead_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise DefinitionsError("io", f"refusing system path in {label}: {_scrub_user_path(path)}")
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
            raise DefinitionsError("io", f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise DefinitionsError("io", f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise DefinitionsError("io", f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return abs_p


def load_keys(keys_dir: str) -> dict:
    """{key_id: raw public key} from <key_id>.pub files; <key_id>.revoked marks a revoked key.
    Any inconsistent file is an error: a trust store is never half-loaded."""
    _check_safe_path(keys_dir, "keys_dir")
    keys = {}
    dflags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        dfd = os.open(keys_dir, dflags)
    except OSError as e:
        raise DefinitionsError("io", f"cannot read key directory {_scrub_user_path(keys_dir)}: {_scrub_user_path(e)}") from None
    try:
        try:
            names = sorted(os.listdir(dfd))
        except OSError as e:
            raise DefinitionsError("io", f"cannot read key directory {_scrub_user_path(keys_dir)}: {_scrub_user_path(e)}") from None
        rflags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | os.O_CLOEXEC
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        for n in names:
            if not n.endswith(".pub"):
                continue
            kid = n[:-4]
            if not KEY_ID_RE.fullmatch(kid):
                raise DefinitionsError("corrupt", f"bad key file name {n!r}")
            try:
                kfd = os.open(n, rflags, dir_fd=dfd)
            except OSError as e:
                raise DefinitionsError("corrupt", f"bad key file {n!r}: {e.strerror or e}") from None
            with os.fdopen(kfd, "rb") as f:
                kst = os.fstat(f.fileno())
                if not stat.S_ISREG(kst.st_mode):
                    raise DefinitionsError("corrupt", f"bad key file {n!r}: not a regular file")
                if (kst.st_mode & 0o444) == 0:
                    raise DefinitionsError("io", f"key file {n!r} is not readable")
                raw = parse_key_file(f.read(MAX_KEYFILE + 1))
            if key_id_of(raw) != kid:
                raise DefinitionsError("corrupt", f"key file {n} does not match its id")
            if not os.path.lexists(os.path.join(keys_dir, kid + ".revoked")):
                keys[kid] = raw
    finally:
        os.close(dfd)
    if not keys:
        raise DefinitionsError("unknown_key", f"no usable trusted keys in {_scrub_user_path(keys_dir)}")
    return keys


def parse_sig_file(data: bytes):
    """'wcos-sig-v1 <key_id> <base64 64 bytes>\n' -> (key_id, sig)."""
    if len(data) > MAX_SIG:
        raise DefinitionsError("bad_signature_file", "signature file too large")
    try:
        text = data.decode("ascii")
        if not text.endswith("\n") or text.count("\n") != 1:
            raise ValueError
        magic, kid, b64 = text[:-1].split(" ")
        sig = _b64_canonical(b64)
    except (UnicodeDecodeError, ValueError, binascii.Error):
        raise DefinitionsError("bad_signature_file", "signature file is malformed") from None
    if magic != SIG_MAGIC or not KEY_ID_RE.fullmatch(kid) or len(sig) != 64:
        raise DefinitionsError("bad_signature_file", "signature file is malformed")
    return kid, sig


# ----------------------------------------------------------------------------- manifest parser

def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r}")
        d[k] = v
    return d


def _reject(_):
    raise ValueError("non-finite or float number")


def parse_ts(s) -> int:
    if not isinstance(s, str) or not TS_RE.fullmatch(s):
        raise ValueError("timestamp must be YYYY-MM-DDTHH:MM:SSZ")
    return int(datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp())


def fmt_ts(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int(v, lo, hi, what):
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise ValueError(f"{what} must be an integer in {lo}..{hi}")
    return v


def parse_manifest(data: bytes) -> dict:
    """Strict, fail-closed. Returns a normalised dict or raises DefinitionsError('bad_manifest').
    Unknown keys, duplicate keys, floats, wrong types, odd paths and out-of-range values are all errors.
    Shape is fixed (object > files array > file objects), so nesting depth is bounded by the schema;
    pathological nesting hits RecursionError in the JSON parser and is reported the same way."""
    try:
        if len(data) > MAX_MANIFEST:
            raise ValueError("manifest too large")
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_dups, parse_float=_reject,
                         parse_constant=_reject)
        if _has_lone_surrogate(doc):
            raise ValueError("lone surrogate in a string")
        if not isinstance(doc, dict) or set(doc) != TOP_KEYS:
            raise ValueError("unexpected or missing top-level keys")
        if _int(doc["format"], 1, 2 ** 31, "format") != FORMAT:
            raise ValueError(f"unsupported manifest format {doc['format']}")
        if doc["type"] != "wcos-definitions":
            raise ValueError("wrong manifest type")
        out = {"format": FORMAT, "type": doc["type"],
               "sequence": _int(doc["sequence"], 1, MAX_SEQUENCE, "sequence"),
               "min_engine": _int(doc["min_engine"], 1, 1000, "min_engine")}
        if not isinstance(doc["version"], str) or not VERSION_RE.fullmatch(doc["version"]):
            raise ValueError("bad version string")
        out["version"] = doc["version"]
        if not isinstance(doc["key_id"], str) or not KEY_ID_RE.fullmatch(doc["key_id"]):
            raise ValueError("bad key_id")
        out["key_id"] = doc["key_id"]
        out["created_ts"], out["expires_ts"] = parse_ts(doc["created"]), parse_ts(doc["expires"])
        out["created"], out["expires"] = doc["created"], doc["expires"]
        if not 0 < out["expires_ts"] - out["created_ts"] <= MAX_VALIDITY:
            raise ValueError("expires must be after created and within the maximum validity")
        files = doc["files"]
        if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
            raise ValueError(f"files must be a list of 1..{MAX_FILES} entries")
        seen, total, norm = set(), 0, []
        for f in files:
            if not isinstance(f, dict) or set(f) != FILE_KEYS:
                raise ValueError("unexpected or missing keys in a file entry")
            p = f["path"]
            if not isinstance(p, str) or not PATH_RE.fullmatch(p):
                raise ValueError(f"path not allowed: {str(p)[:60]!r}")
            if p in seen:
                raise ValueError(f"duplicate path {p}")
            seen.add(p)
            size = _int(f["size"], 0, MAX_FILE_SIZE, "size")
            total += size
            if total > MAX_TOTAL:
                raise ValueError("total size over limit")
            if not isinstance(f["sha256"], str) or not HEX64_RE.fullmatch(f["sha256"]):
                raise ValueError("bad sha256")
            if not isinstance(f["license"], str) or not LICENSE_RE.fullmatch(f["license"]):
                raise ValueError("bad license identifier")
            if not isinstance(f["source"], str) or not SOURCE_RE.fullmatch(f["source"]):
                raise ValueError("bad source")
            norm.append({"path": p, "size": size, "sha256": f["sha256"], "license": f["license"],
                         "source": f["source"]})
        if "hashes.json" not in seen or not any(p.startswith("rules/") for p in seen):
            raise ValueError("a set must contain hashes.json and at least one rules/*.yar file")
        out["files"] = norm
        return out
    except (ValueError, UnicodeDecodeError, RecursionError, KeyError, TypeError) as e:
        raise DefinitionsError("bad_manifest", f"manifest rejected: {str(e)[:200]}") from None


def verify_and_parse(manifest_bytes: bytes, sig_bytes: bytes, keys: dict, backend: str | None = None) -> dict:
    """Signature first (over the exact bytes), then the strict parse."""
    if len(manifest_bytes) > MAX_MANIFEST:
        raise DefinitionsError("bad_manifest", "manifest too large")
    kid, sig = parse_sig_file(sig_bytes)
    if kid not in keys:
        raise DefinitionsError("unknown_key", f"manifest is signed by unknown or revoked key {kid}")
    if not ed25519_verify(keys[kid], sig, DOMAIN + manifest_bytes, backend):
        raise DefinitionsError("bad_signature", "signature does not match the manifest")
    m = parse_manifest(manifest_bytes)
    if m["key_id"] != kid:
        raise DefinitionsError("bad_manifest", "manifest key_id differs from the signing key")
    if m["min_engine"] > ENGINE_API:
        raise DefinitionsError("unsupported_engine", f"definitions need engine API {m['min_engine']}, have {ENGINE_API}")
    return m


# ----------------------------------------------------------------------------- file helpers

def _open_under(root: str, rel: str) -> int:
    """Open root/rel read-only without following any symlink in any component."""
    _check_safe_path(root, "root")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    try:
        parts = rel.split("/")
        for comp in parts[:-1]:
            nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nfd
        leaf_flags = (
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
            | os.O_NONBLOCK
            | getattr(os, "O_NOCTTY", 0)
        )
        return os.open(parts[-1], leaf_flags, dir_fd=fd)
    finally:
        os.close(fd)


def read_exact(root: str, rel: str, size: int | None = None, limit: int = MAX_FILE_SIZE) -> bytes:
    """Bounded read of a regular file under root. If size is given the file must be exactly that long."""
    try:
        fd = _open_under(root, rel)
    except OSError as e:
        raise DefinitionsError("file_mismatch" if size is not None else "io", f"cannot open {rel}: {e.strerror or e}") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise DefinitionsError("file_mismatch", f"{rel} is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise DefinitionsError("io", f"{rel} is not readable")
        cap = size if size is not None else limit
        data = f.read(cap + 1)
    if len(data) > cap or (size is not None and len(data) != size):
        raise DefinitionsError("file_mismatch" if size is not None else "io", f"{rel} has the wrong size")
    return data


def _fsync_dir(path: str):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_file(path: str, data: bytes, mode: int = 0o644):
    parent = os.path.dirname(os.path.abspath(path))
    if parent and _is_readonly_dir(parent):
        raise DefinitionsError("io", f"cannot write {_scrub_user_path(path)}: read-only or unwritable directory")
    wflags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, wflags, mode)
    except OSError as e:
        raise DefinitionsError("io", f"cannot write {_scrub_user_path(path)}: {_scrub_user_path(e.strerror or e)}") from None
    with os.fdopen(fd, "wb") as f:
        _best_effort_fchmod(f.fileno(), mode)      # whatever the caller's umask is: the update check must be able to read state.json
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def verify_set(slot_dir: str, keys: dict, backend=None) -> dict:
    """Re-verify an installed or staged set from disk: signature, manifest, every file's size and sha256."""
    m = verify_and_parse(read_exact(slot_dir, "manifest.json", limit=MAX_MANIFEST),
                         read_exact(slot_dir, "manifest.sig", limit=MAX_SIG), keys, backend)
    for f in m["files"]:
        if hashlib.sha256(read_exact(slot_dir, f["path"], f["size"])).hexdigest() != f["sha256"]:
            raise DefinitionsError("file_mismatch", f"{f['path']} does not match its manifest hash")
    return m


# ----------------------------------------------------------------------------- optional Rust verifier

VERIFIER_TIMEOUT = 30.0
VERIFIER_OUTPUT_MAX = 4096
_VERIFY_OK_RE = re.compile(r"wcos-verify: ok sequence=([0-9]{1,16}) version=([0-9A-Za-z][0-9A-Za-z._+-]{0,63}) "
                           r"key_id=([0-9a-f]{16}) files=([0-9]{1,4})\n")


def _printable(raw: bytes, limit: int = 200) -> str:
    """Child output is untrusted text: ASCII printable only, bounded, so it cannot forge log lines."""
    return "".join(c if " " <= c <= "~" else "?" for c in raw.decode("ascii", "replace").strip())[:limit]


class RustVerifier:
    """Optional second opinion from the Rust `wcos-verify` binary (security/rust-verifier/).

    Coordinator ruling Q4: the verifier only returns verdicts; DefinitionStore keeps the A/B store,
    state.json and rollback. This Python module stays the reference. When a RustVerifier is configured,
    an update is installed only if BOTH accept it and agree on sequence, version, key_id and file count.
    Everything else rejects the update (fail closed, never fail open):
      verifier_unavailable  path not absolute, missing, not an executable regular file, cannot start,
                            timed out, killed by a signal, or exit 2 (usage or I/O error), or exit 0
                            with output that is not the documented ok line
      verifier_disagree     Python accepted but Rust rejected (exit 1), or the two report different
                            metadata
    The binary gets the same apply-time policy inputs Python used (highest_sequence, last_time, now)
    and its own --keys directory, so it loads the trust store independently. Exit codes 0/1/2 (Q5)."""

    def __init__(self, binary: str, keys_dir: str, timeout: float = VERIFIER_TIMEOUT):
        self.binary, self.keys_dir, self.timeout = binary, keys_dir, float(timeout)

    def _unavailable(self, why: str):
        return DefinitionsError("verifier_unavailable", f"Rust verifier {why}; update rejected (fail closed)")

    def _argv(self, slot_dir: str, highest_sequence: int, last_time: int, now: float) -> list:
        b = self.binary
        if not isinstance(b, str) or not os.path.isabs(b):
            raise self._unavailable("path must be absolute")
        try:
            st = os.stat(b)
        except OSError as e:
            raise self._unavailable(f"is missing ({e.strerror or e})") from None
        if not stat.S_ISREG(st.st_mode) or not os.access(b, os.X_OK):
            raise self._unavailable("is not an executable regular file")
        return [b, "defs", "--source", slot_dir, "--keys", self.keys_dir,
                "--highest-sequence", str(int(highest_sequence)), "--last-time", str(int(last_time)),
                "--now", str(int(now))]

    def check(self, slot_dir: str, m: dict, highest_sequence: int, last_time: int, now: float) -> tuple:
        """-> (sequence, version, key_id, files) when Rust agrees with the Python manifest m; else raises."""
        argv = self._argv(slot_dir, highest_sequence, last_time, now)
        try:
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 close_fds=True, start_new_session=True,
                                 env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        except OSError as e:
            raise self._unavailable(f"could not start ({e.strerror or e})") from None
        try:
            out, err = p.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
            p.communicate()
            raise self._unavailable(f"timed out after {self.timeout:g} s") from None
        rc = p.returncode
        if rc == 1:
            raise DefinitionsError("verifier_disagree",
                                   f"Python accepted the set but the Rust verifier rejected it: {_printable(err)}")
        if rc != 0:
            why = f"was killed by signal {-rc}" if rc < 0 else f"failed with exit {rc}"
            raise self._unavailable(f"{why}: {_printable(err)}")
        mo = _VERIFY_OK_RE.fullmatch(out.decode("ascii", "replace")) if len(out) <= VERIFIER_OUTPUT_MAX else None
        if mo is None:
            raise self._unavailable(f"exited 0 without the documented ok line: {_printable(out)!r}")
        got = (int(mo.group(1)), mo.group(2), mo.group(3), int(mo.group(4)))
        want = (m["sequence"], m["version"], m["key_id"], len(m["files"]))
        if got != want:
            raise DefinitionsError("verifier_disagree",
                                   f"Rust verifier reports sequence/version/key_id/files {got}, Python {want}")
        return got


# ----------------------------------------------------------------------------- validators

def default_validator(staged_dir: str) -> None:
    """The staged set must load: rules compile, hash list parses. Raises DefinitionsError."""
    import wcos_scan as ws
    try:
        ws.compile_rules([os.path.join(staged_dir, "rules")], explicit=True)
        ws.load_hashes(os.path.join(staged_dir, "hashes.json"), required=True)
    except ws.RuleError as e:
        raise DefinitionsError("validation_failed", f"definition set does not load: {e}") from None


def engine_health_check(slot_dir: str) -> None:
    """Start the sandboxed engine on the new set and require it to detect a generated EICAR file."""
    import wcos_broker as wb
    eicar = b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))
    eng = wb.Engine(rules=[os.path.join(slot_dir, "rules")], hashes=os.path.join(slot_dir, "hashes.json"))
    try:
        with tempfile.TemporaryDirectory(prefix="wcos-hc-") as d:
            p = os.path.join(d, "probe.com")
            with open(p, "wb") as f:
                f.write(eicar)
            try:
                res = wb.Broker(eng, os.path.join(d, "q")).scan_path(p)
            except wb.BrokerError as e:
                raise DefinitionsError("health_check_failed", f"engine would not start: {e}") from None
            if res["verdict"] != "malicious":
                raise DefinitionsError("health_check_failed",
                                       f"engine on the new set did not detect the test file ({res['verdict']})")
    finally:
        eng.close()


# ----------------------------------------------------------------------------- the store

class DefinitionStore:
    """root/state.json (commit point), root/slots/{A,B}/, root/current -> slot symlink (convenience)."""

    def __init__(self, root: str, keys: dict, now=time.time, validator=default_validator,
                 health_check=None, backend: str | None = None, rust_verifier: RustVerifier | None = None,
                 builtin_fallback: bool = False):
        self.root, self.keys, self.now = os.path.abspath(root), keys, now
        self.validator, self.health_check, self.backend = validator, health_check, backend
        self.rust_verifier = rust_verifier       # optional second verdict on apply; None = Python only
        self.slots = os.path.join(self.root, "slots")
        # The caller has a trusted set outside the store (the image's own rules). A bad first set is then
        # undone by having no active slot, instead of staying active because there is no previous one.
        self.builtin_fallback = builtin_fallback

    # test hook: tests make this raise to simulate a crash between any two steps
    def _step(self, name: str) -> None:
        pass

    # -- state
    def _state_path(self):
        return os.path.join(self.root, "state.json")

    def load_state(self) -> dict:
        try:
            raw = read_exact(self.root, "state.json", limit=1 << 16)
        except DefinitionsError as e:
            if not os.path.lexists(self._state_path()):
                return {"v": 1, "active": None, "previous": None, "highest_sequence": 0, "last_time": 0, "slots": {}}
            raise DefinitionsError("corrupt", f"state unreadable: {_scrub_user_path(e)}") from None
        try:
            s = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_float=_reject, parse_constant=_reject)
            if not isinstance(s, dict) or set(s) != {"v", "active", "previous", "highest_sequence", "last_time", "slots"}:
                raise ValueError("keys")
            if s["v"] != 1 or s["active"] not in (None, "A", "B") or s["previous"] not in (None, "A", "B"):
                raise ValueError("slots")
            if s["previous"] is not None and s["previous"] == s["active"]:
                raise ValueError("previous == active")
            _int(s["highest_sequence"], 0, MAX_SEQUENCE, "highest_sequence")
            _int(s["last_time"], 0, 2 ** 40, "last_time")
            if not isinstance(s["slots"], dict) or not set(s["slots"]) <= {"A", "B"}:
                raise ValueError("slots map")
            return s
        except (ValueError, UnicodeDecodeError, RecursionError, TypeError) as e:
            raise DefinitionsError("corrupt", f"state.json is invalid ({e}); not applying anything until it is repaired") from None

    def _save_state(self, s: dict):
        _check_safe_path(self.root, "store root")
        if os.path.islink(self.root):
            raise DefinitionsError("io", "store root must not be a symlink")
        if _is_readonly_dir(self.root):
            raise DefinitionsError("io", f"store root is read-only or unwritable: {_scrub_user_path(self.root)}")
        if os.path.islink(self._state_path()):
            raise DefinitionsError("corrupt", "state.json must not be a symlink")
        tmp = os.path.join(self.root, f".state-{secrets.token_hex(4)}.tmp")
        try:
            _write_file(tmp, json.dumps(s, indent=1, sort_keys=True, allow_nan=False).encode(), 0o644)
            if os.path.islink(self._state_path()):
                raise DefinitionsError("corrupt", "state.json must not be a symlink")
            os.replace(tmp, self._state_path())
            _fsync_dir(self.root)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def _init_dirs(self):
        if os.path.islink(self.root) or os.path.islink(self.slots):
            raise DefinitionsError("io", "store or slots directory must not be a symlink")
        os.makedirs(self.slots, mode=0o755, exist_ok=True)

    def _lock(self):
        _check_safe_path(self.root, "store root")
        if os.path.islink(self.root):
            raise DefinitionsError("io", "store root must not be a symlink")
        if _is_readonly_dir(self.root):
            raise DefinitionsError("io", f"store root is read-only or unwritable: {_scrub_user_path(self.root)}")
        try:
            os.makedirs(self.root, mode=0o755, exist_ok=True)
        except OSError as e:
            raise DefinitionsError("io", f"cannot create store root {_scrub_user_path(self.root)}: {_scrub_user_path(e.strerror or e)}") from None
        lflags = (
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | os.O_CLOEXEC
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        try:
            fd = os.open(os.path.join(self.root, ".lock"), lflags, 0o600)
        except OSError as e:
            raise DefinitionsError("io", f"cannot open store lock: {e.strerror or e}") from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise DefinitionsError("io", "store lock is not a regular file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except DefinitionsError:
            raise
        except OSError:
            os.close(fd)
            raise DefinitionsError("busy", "another definitions operation is running") from None
        return fd

    def _cleanup_leftovers(self):
        """Crash leftovers (staging dirs, trash, stray temp files) are never referenced; remove them."""
        for base in (self.root, self.slots):
            try:
                names = os.listdir(base)
            except OSError:
                continue
            for n in names:
                if n.startswith(("staging-", ".trash-", ".state-")):
                    p = os.path.join(base, n)
                    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) and not os.path.islink(p) else _rm(p)

    # -- reading
    def slot_path(self, name: str) -> str:
        return os.path.join(self.slots, name)

    def _try_slot(self, name):
        try:
            return verify_set(self.slot_path(name), self.keys, self.backend)
        except (DefinitionsError, OSError):
            return None

    def loadable(self) -> dict | None:
        """The set a reader should load now: the active slot if it verifies, else the previous one, else
        None. Takes no lock and writes nothing, so it also works while apply() runs: apply() only ever
        replaces the inactive slot. Raises DefinitionsError('corrupt') if state.json is damaged."""
        s = self.load_state()
        for name in (s["active"], s["previous"]):
            m = self._try_slot(name) if name else None
            if m is not None:
                d = self.slot_path(name)
                return {"slot": name, "manifest": m, "hashes": os.path.join(d, "hashes.json"),
                        "rules": sorted(os.path.join(d, f["path"]) for f in m["files"] if f["path"].startswith("rules/"))}
        return None

    def active(self) -> dict:
        """The verified active set; falls back to (and persists) the previous set if the active one
        is missing or fails verification. Raises DefinitionsError('no_definitions') if neither is good.
        -> {"slot", "dir", "manifest", "stale", "rules": [...], "hashes": path, "fell_back": bool}"""
        fd = self._lock()
        try:
            s = self.load_state()
            fell_back = False
            order = [n for n in (s["active"], s["previous"]) if n]
            for i, name in enumerate(order):
                m = self._try_slot(name)
                if m is None:
                    continue
                if i == 1:
                    s["active"], s["previous"] = name, None
                    self._save_state(s)
                    fell_back = True
                d = self.slot_path(name)
                rules = sorted(os.path.join(d, f["path"]) for f in m["files"] if f["path"].startswith("rules/"))
                return {"slot": name, "dir": d, "manifest": m, "stale": m["expires_ts"] <= self.now(),
                        "rules": rules, "hashes": os.path.join(d, "hashes.json"), "fell_back": fell_back}
            raise DefinitionsError("no_definitions", "no valid installed definition set")
        finally:
            os.close(fd)

    # -- apply
    def apply(self, source_dir: str) -> dict:
        _check_safe_path(source_dir, "source_dir")
        fd = self._lock()
        staging = None
        try:
            self._init_dirs()
            self._cleanup_leftovers()
            s = self.load_state()
            mb = read_exact(source_dir, "manifest.json", limit=MAX_MANIFEST)
            sb = read_exact(source_dir, "manifest.sig", limit=MAX_SIG)
            m = verify_and_parse(mb, sb, self.keys, self.backend)
            now = self.now()
            if now < s["last_time"] - CLOCK_SKEW:
                raise DefinitionsError("clock", "the system clock is behind the last time definitions were applied; refusing")
            if m["expires_ts"] <= now:
                raise DefinitionsError("expired", f"manifest expired at {m['expires']}")
            if m["created_ts"] > now + CLOCK_SKEW:
                raise DefinitionsError("not_yet_valid", f"manifest is dated {m['created']}, in the future")
            if m["sequence"] <= s["highest_sequence"]:
                raise DefinitionsError("rollback", f"sequence {m['sequence']} is not newer than {s['highest_sequence']} (replay or downgrade)")
            staging = os.path.join(self.slots, f"staging-{secrets.token_hex(6)}")
            os.mkdir(staging, 0o755)
            self._step("staging_created")
            for f in m["files"]:
                data = read_exact(source_dir, f["path"], f["size"])
                if hashlib.sha256(data).hexdigest() != f["sha256"]:
                    raise DefinitionsError("file_mismatch", f"{f['path']} does not match its manifest hash")
                dest = os.path.join(staging, f["path"])
                os.makedirs(os.path.dirname(dest), mode=0o755, exist_ok=True)
                _write_file(dest, data)
            _write_file(os.path.join(staging, "manifest.json"), mb)
            _write_file(os.path.join(staging, "manifest.sig"), sb)
            for dpath, _dirs, _files in os.walk(staging):
                _fsync_dir(dpath)
            self._step("files_staged")
            verify_set(staging, self.keys, self.backend)       # what we wrote is what was signed
            if self.rust_verifier is not None:                  # both must accept the staged copy
                self.rust_verifier.check(staging, m, s["highest_sequence"], s["last_time"], now)
                self._step("rust_verified")
            self.validator(staging)
            self._step("validated")
            target = "B" if s["active"] == "A" else "A"
            old = self.slot_path(target)
            if os.path.lexists(old):
                os.rename(old, os.path.join(self.slots, f".trash-{secrets.token_hex(6)}"))
            self._step("old_slot_moved")
            os.rename(staging, old)
            staging = None
            _fsync_dir(self.slots)
            self._step("slot_installed")
            new = {"v": 1, "active": target, "previous": s["active"], "highest_sequence": m["sequence"],
                   "last_time": max(int(now), s["last_time"]),
                   "slots": {**{k: v for k, v in s["slots"].items() if k == s["active"]},
                             target: {"sequence": m["sequence"], "version": m["version"], "applied_at": fmt_ts(now)}}}
            self._save_state(new)                               # COMMIT POINT
            self._step("committed")
            self._link_current(target)
            self._cleanup_leftovers()
            result = {"applied": True, "slot": target, "sequence": m["sequence"], "version": m["version"],
                      "previous_slot": s["active"], "rolled_back": False}
            if self.health_check is not None:
                try:
                    self.health_check(old)
                except DefinitionsError as e:
                    self._rollback_locked(f"health check failed: {e}")
                    raise DefinitionsError("health_check_failed", f"{e}; rolled back to the previous set") from None
                except Exception as e:
                    self._rollback_locked(f"health check crashed: {type(e).__name__}")
                    raise DefinitionsError("health_check_failed", f"health check crashed ({type(e).__name__}); rolled back") from None
            return result
        except OSError as e:
            raise DefinitionsError("io", f"{_scrub_user_path(e.strerror or e)}") from None
        finally:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
            os.close(fd)

    def _link_current(self, slot: str):
        tmp = os.path.join(self.root, f".state-{secrets.token_hex(4)}.tmp")
        try:
            os.symlink(os.path.join("slots", slot), tmp)
            os.replace(tmp, os.path.join(self.root, "current"))
        except OSError:
            _rm(tmp)          # the symlink is a convenience; state.json is authoritative

    # -- rollback
    def rollback(self, reason: str = "manual") -> dict:
        fd = self._lock()
        try:
            return self._rollback_locked(reason)
        finally:
            os.close(fd)

    def _rollback_locked(self, reason: str) -> dict:
        s = self.load_state()
        prev = s["previous"]
        if not prev or self._try_slot(prev) is None:
            if self.builtin_fallback and s["active"]:
                bad = s["active"]
                s["active"], s["previous"], s["slots"] = None, None, {}
                self._save_state(s)
                _rm(os.path.join(self.root, "current"))
                return {"rolled_back": True, "slot": None, "from": bad, "reason": reason}
            raise DefinitionsError("no_definitions", "there is no valid previous definition set to roll back to")
        bad = s["active"]
        s["active"], s["previous"] = prev, None      # highest_sequence is never lowered: replays stay rejected
        s["slots"] = {k: v for k, v in s["slots"].items() if k == prev}
        self._save_state(s)
        self._link_current(prev)
        return {"rolled_back": True, "slot": prev, "from": bad, "reason": reason}

    def status(self) -> dict:
        s = self.load_state()
        out = {"active": s["active"], "previous": s["previous"], "highest_sequence": s["highest_sequence"],
               "slots": s["slots"]}
        for name in ("active", "previous"):
            if s[name]:
                m = self._try_slot(s[name])
                out[name + "_valid"] = m is not None
                if m:
                    out[name + "_expires"] = m["expires"]
                    out[name + "_stale"] = m["expires_ts"] <= self.now()
        return out


def _rm(p):
    try:
        os.remove(p)
    except OSError:
        pass
