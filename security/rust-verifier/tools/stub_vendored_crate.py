#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Replace target-only vendored crates with stubs (method of cargo-vendor-filterer), offline.

Keeps the original Cargo.toml (name, version, licence, dependency metadata, so the lockfile still
resolves for every platform), the licence files, and adds an empty src/lib.rs. Everything else is
removed. .cargo-checksum.json keeps the original "package" checksum (the Cargo.lock checksum) and
lists the hashes of the files that remain, so cargo's directory-source integrity check still passes.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import sys

_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
MAX_FILE_BYTES = 32 * 1024 * 1024

STUB_LIB = (
    "// WCOS: stubbed vendored crate. Only needed on targets or cfgs WCOS does not build;\n"
    "// sources removed to save space. See docs/LICENSE_ALLOWLIST.md.\n"
    "compile_error!(\"this vendored crate is a stub; re-vendor it before building for this target\");\n"
)


import errno

_PII_RE = re.compile(
    r"(?:[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))[^\\/\s'\"`:;,\)\]]+"
    r"|(?:/home|/Users|/run/media|/media|/mnt)/[^/\s'\"`:;,\)\]]+"
    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\][^/\s'\"`:;,\)\]]*)?(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_FAT32_CHMOD_ERRNOS = frozenset(
    e
    for e in (
        errno.EPERM,
        errno.EINVAL,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        getattr(errno, "ENOSYS", errno.EPERM),
    )
)


def _tolerant_chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT32_CHMOD_ERRNOS:
            raise


def _scrub_pii(text: object) -> str:
    def _core(text: object) -> str:
        return _PII_RE.sub("/<user-dir>", str(text))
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


def _assert_writable_dir(path: str) -> None:
    cur = os.path.abspath(path)
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                raise
            cur = parent
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"refusing symlinked directory ancestor: {_scrub_pii(cur)}")
    if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o222) == 0:
        raise PermissionError(f"read-only or unwritable crate directory: {_scrub_pii(cur)}")
    is_ro = False
    try:
        sv = os.statvfs(cur)
        fl = getattr(sv, "f_flag", None)
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            is_ro = True
    except OSError:
        pass
    if is_ro:
        raise PermissionError(f"read-only filesystem for crate directory: {_scrub_pii(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"read-only or unwritable crate directory: {_scrub_pii(cur)}")


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_non_finite(token: str):
    raise ValueError(f"non-finite JSON constant not allowed: {token!r}")


def _strict_json_loads(raw: str):
    return json.loads(raw, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_non_finite)


def _assert_safe_crate_dir(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.strip()
        or "\x00" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
    ):
        raise ValueError("crate path must be a non-empty string without control characters")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in crate path: {_scrub_pii(path)}")
    norm_lead = re.sub(r"/+", "/", path.replace("\\", "/"))
    absp = os.path.abspath(path)
    for cand in (norm_lead, os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path: {_scrub_pii(cand)}")
    parts = [part for part in absp.split(os.sep) if part]
    cur = os.sep if absp.startswith(os.sep) else ""
    for part in parts:
        cur = os.path.join(cur, part) if cur else part
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component: {_scrub_pii(cur)}")
        if cur == absp and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"crate path must be a directory: {_scrub_pii(cur)}")
    for req in ("Cargo.toml", ".cargo-checksum.json"):
        req_path = os.path.join(absp, req)
        try:
            rst = os.lstat(req_path)
        except FileNotFoundError:
            raise ValueError(f"missing {req} in crate directory: {_scrub_pii(absp)}") from None
        if not stat.S_ISREG(rst.st_mode):
            raise ValueError(f"refusing non-regular {req} in crate directory: {_scrub_pii(absp)}")
        if (rst.st_mode & 0o444) == 0:
            raise PermissionError(f"refusing unreadable {req}: {_scrub_pii(req_path)}")
    return absp


def _read_regular_bytes(path: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file: {path}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"refusing unreadable file: {_scrub_pii(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {path}")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {path}")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_text(path: str, content: str) -> None:
    parent = os.path.dirname(path) or "."
    _assert_writable_dir(parent)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    _tolerant_chmod(parent, 0o700)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to overwrite non-regular file: {path}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    base = os.path.basename(path)
    tmp = None
    fd = -1
    for attempt in range(32):
        cand = os.path.join(parent, f".{base}.{os.getpid()}.{attempt}.tmp")
        try:
            fd = os.open(cand, flags, 0o600)
            tmp = cand
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp is None:
        raise OSError("could not create unique temporary file")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        _tolerant_chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def keep(name: str) -> bool:
    n = name.upper()
    return name == "Cargo.toml" or n.startswith(
        ("LICENSE", "COPYING", "COPYRIGHT", "NOTICE", "AUTHORS", "CONTRIBUTORS")
    )


def stub(d: str) -> None:
    safe_dir = _assert_safe_crate_dir(d)
    _assert_writable_dir(safe_dir)
    _read_regular_bytes(os.path.join(safe_dir, "Cargo.toml"))
    ck_path = os.path.join(safe_dir, ".cargo-checksum.json")
    ck = _strict_json_loads(_read_regular_bytes(ck_path).decode("utf-8"))
    if not isinstance(ck, dict) or "package" not in ck or (ck["package"] is not None and not isinstance(ck["package"], str)):
        raise ValueError(f"invalid .cargo-checksum.json in {safe_dir}")
    for n in os.listdir(safe_dir):
        p = os.path.join(safe_dir, n)
        st = os.lstat(p)
        if n == ".cargo-checksum.json" or (keep(n) and stat.S_ISREG(st.st_mode)):
            continue
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            shutil.rmtree(p)
        else:
            os.unlink(p)
    os.mkdir(os.path.join(safe_dir, "src"), 0o700)
    _atomic_write_text(os.path.join(safe_dir, "src", "lib.rs"), STUB_LIB)
    files = {}
    for root, _, names in os.walk(safe_dir, followlinks=False):
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, safe_dir)
            if rel == ".cargo-checksum.json":
                continue
            files[rel] = hashlib.sha256(_read_regular_bytes(p)).hexdigest()
    payload = json.dumps(
        {"files": dict(sorted(files.items())), "package": ck["package"]},
        separators=(",", ":"),
        allow_nan=False,
    )
    _atomic_write_text(ck_path, payload)


def main(argv=None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or any(a.startswith("-") for a in args):
        print("usage: stub_vendored_crate.py <crate-dir> [<crate-dir> ...]", file=sys.stderr)
        return 2
    try:
        for d in args:
            stub(d)
            print("stubbed", os.path.basename(d.rstrip("/")))
    except (ValueError, OSError) as e:
        print(f"stub_vendored_crate: {_scrub_pii(e)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
