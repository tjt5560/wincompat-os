#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline third-party & bundled-component licence inventory verifier for WCOS Phase 6.

Zero network imports, fail-closed file handling (O_NOFOLLOW + S_ISREG, refusing
symlinks and /dev, /proc, /sys), atomic 0600 JSON output
(`wcos-phase6-license-inventory-v1`).
"""

from __future__ import annotations

import argparse
import hashlib
import errno
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

SCHEMA = "wcos-phase6-license-inventory-v1"
MAX_FILE_BYTES = 2 * 1024 * 1024
UNSAFE_PREFIXES = ("/dev/", "/proc/", "/sys/")

VENDOR_TREES = (
    ("security-rust-verifier", "security/rust-verifier/vendor"),
    ("shell-native", "shell/native/vendor"),
)

# Permissive / OSI-approved SPDX identifiers allowed in vendored Rust crates.
ALLOWED_PERMISSIVE_LICENSES = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "BSD-2-Clause",
        "BSD-1-Clause",
        "ISC",
        "Unlicense",
        "Zlib",
        "0BSD",
        "BSL-1.0",
        "NCSA",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "MPL-2.0",
    }
)

# Weak-copyleft identifiers permitted ONLY as an OR-alternative alongside a permissive license.
ALLOWED_OR_ALTERNATIVES = frozenset(
    {
        "LGPL-2.1-or-later",
        "LGPL-2.1-only",
        "LGPL-3.0-or-later",
    }
)

ALLOWED_EXCEPTIONS = frozenset({"LLVM-exception"})

FORBIDDEN_LICENSE_PREFIXES = (
    "GPL-",
    "AGPL-",
    "SSPL",
    "BUSL",
    "PROPRIETARY",
    "CC-BY-NC",
)

# Bundled / redistributable OS components that must be documented in repo notices.
BUNDLED_COMPONENT_SPECS = (
    {
        "component": "wcos-first-party",
        "spdx": "MPL-2.0",
        "docs": ("LICENSE", "LICENSES/MPL-2.0.txt"),
        "required_tokens": ("Mozilla Public License", "2.0"),
        "redistribution_note": "First-party WCOS code under MPL-2.0; LICENSE matches LICENSES/MPL-2.0.txt.",
    },
    {
        "component": "linux-kernel",
        "spdx": "GPL-2.0-only",
        "docs": ("docs/LEGAL_CLEANROOM.md", "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md"),
        "required_tokens": ("GPL", "Linux"),
        "redistribution_note": "Linux kernel distributed under GPL-2.0-only; corresponding source offer required for public binary ISO releases.",
    },
    {
        "component": "wine",
        "spdx": "LGPL-2.1-or-later",
        "docs": ("docs/LEGAL_CLEANROOM.md", "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md"),
        "required_tokens": ("LGPL", "Wine"),
        "redistribution_note": "Wine compatibility layer under LGPL-2.1-or-later; keep dynamically linked with source/notice offer on public release.",
    },
    {
        "component": "gtk4",
        "spdx": "LGPL-2.1-or-later",
        "docs": ("docs/adr/0003-shell-on-wayland.md", "docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md"),
        "required_tokens": ("GTK", "LGPL"),
        "redistribution_note": "GTK 4 runtime linked dynamically by native Wayland shell; verify LGPL-2.1-or-later notice and dynamic-link compliance before public release.",
    },
)


_PII_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _PII_PATH_RE.sub("/<user-dir>", str(text))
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
        getattr(errno, "ENOSYS", errno.EPERM),
    )
)


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_writable_dir(path: Path, label: str = "out_path.parent") -> None:
    cur = os.path.abspath(os.fspath(path))
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            nxt = os.path.dirname(cur)
            if nxt == cur:
                raise PermissionError(f"{label}: parent directory does not exist: {_scrub_user_path(path)}")
            cur = nxt
    if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o222) == 0:
        raise PermissionError(f"{label}: read-only or unwritable directory: {_scrub_user_path(cur)}")
    is_ro = False
    try:
        sv = os.statvfs(cur)
        f_flag = getattr(sv, "f_flag", None)
        if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
            is_ro = True
    except OSError:
        pass
    if is_ro:
        raise PermissionError(f"{label}: read-only filesystem: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"{label}: read-only or unwritable directory: {_scrub_user_path(cur)}")


def _check_safe_path(path: Path, label: str) -> None:
    s = os.fspath(path)
    if not isinstance(s, str) or not s.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        raise ValueError(f"{label}: empty, whitespace-only, or control character refused")
    norm_raw = s.replace("\\", "/")
    if ".." in norm_raw.split("/"):
        raise ValueError(f"{label}: '..' traversal refused: {_scrub_user_path(s)}")
    lead_norm = "/" + norm_raw.lstrip("/") if norm_raw.startswith("/") else norm_raw
    for cand in (lead_norm, os.path.normpath(os.path.abspath(s)), os.path.realpath(s)):
        if any(cand == p.rstrip("/") or cand.startswith(p) for p in UNSAFE_PREFIXES):
            raise ValueError(f"{label}: unsafe device/pseudo-fs path refused: {_scrub_user_path(s)}")
    abs_p = Path(os.path.abspath(s))
    cur = Path(abs_p.anchor)
    parts = abs_p.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: special file refused: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: non-directory ancestor refused: {_scrub_user_path(cur)}")


def _read_regular_bytes(path: Path, label: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    _check_safe_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"{label}: file is not readable: {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: file exceeds {max_bytes} bytes: {_scrub_user_path(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"{label}: read exceeded {max_bytes} bytes: {_scrub_user_path(path)}")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_json_0600(out_path: Path, payload: dict[str, Any]) -> None:
    _check_safe_path(out_path, "out_path")
    parent = out_path.parent
    _check_safe_path(parent, "out_path.parent")
    if parent.exists() and not parent.is_dir():
        raise ValueError(f"out_path parent is not a directory: {_scrub_user_path(parent)}")
    if out_path.exists() and out_path.is_dir():
        raise ValueError(f"out_path is a directory: {_scrub_user_path(out_path)}")
    _assert_writable_dir(parent, "out_path.parent")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(parent / f".wcos-licinv-{secrets.token_hex(6)}.tmp")
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp_name, wflags, 0o600)
    try:
        _best_effort_fchmod(fd, 0o600)
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting license inventory")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(out_path))
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def validate_spdx_expression(expr: str) -> tuple[bool, str]:
    """Validate a Cargo SPDX license expression for vendored Rust crates fail-closed."""
    cleaned = expr.strip()
    if not cleaned:
        return False, "empty license expression"

    # Normalize legacy Cargo slash syntax ("MIT/Apache-2.0") to SPDX OR.
    norm = re.sub(r"\s*/\s*", " OR ", cleaned)
    # Check every atomic identifier against forbidden prefixes and allowlists.
    raw_tokens = re.findall(r"[A-Za-z0-9.\-+]+", norm)
    if not raw_tokens:
        return False, f"no license identifiers in {expr!r}"

    i = 0
    seen_permissive = False
    while i < len(raw_tokens):
        tok = raw_tokens[i]
        if tok in ("OR", "AND"):
            i += 1
            continue
        if tok == "WITH":
            if i + 1 >= len(raw_tokens) or raw_tokens[i + 1] not in ALLOWED_EXCEPTIONS:
                nxt = raw_tokens[i + 1] if i + 1 < len(raw_tokens) else "<missing>"
                return False, f"disallowed SPDX exception: {nxt!r}"
            i += 2
            continue
        upper = tok.upper()
        if any(upper.startswith(pfx) for pfx in FORBIDDEN_LICENSE_PREFIXES):
            return False, f"forbidden vendored crate license: {tok!r}"
        if tok in ALLOWED_PERMISSIVE_LICENSES:
            seen_permissive = True
        elif tok in ALLOWED_OR_ALTERNATIVES:
            # Allowed only when paired with a permissive OR alternative (checked below).
            pass
        else:
            return False, f"unapproved or unknown SPDX license identifier: {tok!r}"
        i += 1

    if not seen_permissive:
        return False, f"no permissive OSI license option in expression: {expr!r}"

    # If any weak-copyleft alternative appears, ensure it is not required via AND.
    for alt in ALLOWED_OR_ALTERNATIVES:
        if alt in raw_tokens:
            if re.search(rf"\bAND\s*\(?\s*{re.escape(alt)}\b|\b{re.escape(alt)}\s*\)?\s*AND\b", norm):
                return False, f"weak-copyleft license {alt!r} required via AND in {expr!r}"

    return True, "ok"


def audit_vendored_crates(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    trees: dict[str, Any] = {}
    total_crates = 0
    license_histogram: dict[str, int] = {}

    for label, rel_dir in VENDOR_TREES:
        vdir = repo_root / rel_dir
        if not vdir.is_dir():
            findings.append(f"missing vendor directory: {rel_dir}")
            trees[label] = {"path": rel_dir, "crate_count": 0, "crates": []}
            continue

        crates: list[dict[str, Any]] = []
        for entry in sorted(vdir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            if entry.is_symlink():
                findings.append(f"symlink refused in vendor dir: {rel_dir}/{entry.name}")
                continue
            cargo_toml = entry / "Cargo.toml"
            if not cargo_toml.is_file():
                findings.append(f"missing Cargo.toml in {rel_dir}/{entry.name}")
                continue
            raw = _read_regular_bytes(cargo_toml, f"{rel_dir}/{entry.name}/Cargo.toml")
            try:
                parsed = tomllib.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
                findings.append(f"invalid Cargo.toml in {rel_dir}/{entry.name}: {exc}")
                continue

            pkg = parsed.get("package") or {}
            name = pkg.get("name")
            version = pkg.get("version")
            lic = pkg.get("license")
            lic_file = pkg.get("license-file")

            if not isinstance(name, str) or not name.strip():
                findings.append(f"missing package.name in {rel_dir}/{entry.name}")
                continue
            if not isinstance(version, str) or not version.strip():
                findings.append(f"missing package.version in {rel_dir}/{entry.name}")
                continue

            notice_files = sorted(
                p.name
                for p in entry.iterdir()
                if p.is_file()
                and not p.is_symlink()
                and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))
            )

            ok = False
            reason = ""
            if isinstance(lic, str) and lic.strip():
                ok, reason = validate_spdx_expression(lic)
                license_histogram[lic] = license_histogram.get(lic, 0) + 1
            elif isinstance(lic_file, str) and lic_file.strip():
                raw_lf = entry / lic_file
                if raw_lf.is_symlink():
                    findings.append(f"symlink refused for license-file in {rel_dir}/{entry.name}")
                    continue
                lf_path = raw_lf.resolve()
                try:
                    lf_path.relative_to(entry.resolve())
                except ValueError:
                    findings.append(f"license-file escapes crate dir: {rel_dir}/{entry.name}")
                    continue
                if lf_path.is_file() and not lf_path.is_symlink():
                    ok, reason = True, f"license-file:{lic_file}"
                    key = f"file:{lic_file}"
                    license_histogram[key] = license_histogram.get(key, 0) + 1
                else:
                    ok, reason = False, f"missing license-file {lic_file!r}"
            else:
                ok, reason = False, "missing both package.license and package.license-file"

            if not ok:
                findings.append(f"{rel_dir}/{entry.name} ({name} {version}): {reason}")

            crates.append(
                {
                    "dir": entry.name,
                    "name": name,
                    "version": version,
                    "license": lic,
                    "license_file": lic_file,
                    "notice_files": notice_files,
                    "approved": ok,
                }
            )
            total_crates += 1

        trees[label] = {
            "path": rel_dir,
            "crate_count": len(crates),
            "crates": crates,
        }

    return {
        "passed": len(findings) == 0 and total_crates > 0,
        "total_vendored_crates": total_crates,
        "license_histogram": dict(sorted(license_histogram.items())),
        "trees": trees,
        "findings": findings,
    }


def audit_bundled_notices(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    components: list[dict[str, Any]] = []

    # Verify root LICENSE == LICENSES/MPL-2.0.txt byte-for-byte
    root_lic = repo_root / "LICENSE"
    mpl_lic = repo_root / "LICENSES" / "MPL-2.0.txt"
    mpl_parity = False
    if root_lic.is_file() and mpl_lic.is_file():
        mpl_parity = _read_regular_bytes(root_lic, "LICENSE") == _read_regular_bytes(
            mpl_lic, "LICENSES/MPL-2.0.txt"
        )
    if not mpl_parity:
        findings.append("LICENSE and LICENSES/MPL-2.0.txt do not match byte-for-byte")

    for spec in BUNDLED_COMPONENT_SPECS:
        comp_name = spec["component"]
        doc_texts: list[str] = []
        missing_docs: list[str] = []
        for rel in spec["docs"]:
            p = repo_root / rel
            if not p.is_file():
                missing_docs.append(rel)
            else:
                doc_texts.append(_read_regular_bytes(p, rel).decode("utf-8", errors="replace"))
        combined = "\n".join(doc_texts)
        missing_tokens = [
            tok for tok in spec["required_tokens"] if tok.lower() not in combined.lower()
        ]
        comp_ok = len(missing_docs) == 0 and len(missing_tokens) == 0
        if missing_docs:
            findings.append(f"{comp_name}: missing notice doc(s): {missing_docs}")
        if missing_tokens:
            findings.append(f"{comp_name}: missing expected notice token(s): {missing_tokens}")
        components.append(
            {
                "component": comp_name,
                "spdx": spec["spdx"],
                "docs_checked": list(spec["docs"]),
                "passed": comp_ok,
                "redistribution_note": spec["redistribution_note"],
            }
        )

    return {
        "passed": len(findings) == 0,
        "mpl_license_parity": mpl_parity,
        "components": components,
        "public_release_human_review_still_required": True,
        "remaining_human_legal_checks": [
            "Package GPL-2.0-only (Linux kernel) and LGPL-2.1-or-later (Wine, GTK 4) corresponding-source / written-offer bundle before public binary ISO redistribution.",
            "Confirm dynamic-linking / relinking compliance for GTK 4 and Wine in final public release images.",
        ],
        "findings": findings,
    }


def run_license_inventory(
    repo_root: Path, *, out_path: Path | None = None
) -> dict[str, Any]:
    _check_safe_path(repo_root, "repo_root")
    repo_root = repo_root.resolve()
    vendored = audit_vendored_crates(repo_root)
    bundled = audit_bundled_notices(repo_root)
    passed = vendored["passed"] and bundled["passed"]

    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "passed": passed,
        "checks": {
            "vendored_crates": vendored,
            "bundled_notices": bundled,
        },
    }
    digest = hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    doc["inventory_sha256"] = digest

    if out_path is not None:
        _atomic_write_json_0600(out_path, doc)

    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="WCOS Phase 6 offline third-party & vendored-crate licence inventory verifier"
    )
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--out", default=None, help="Optional atomic 0600 JSON output path")
    ap.add_argument("--json", action="store_true", help="Print full JSON to stdout")
    os.umask(0o077)
    args = ap.parse_args(argv)

    try:
        doc = run_license_inventory(
            Path(args.repo_root),
            out_path=Path(args.out) if args.out else None,
        )
    except Exception as exc:
        print(f"PHASE6-LICENSE-INVENTORY: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(doc, indent=2, sort_keys=True))
    else:
        v = doc["checks"]["vendored_crates"]
        b = doc["checks"]["bundled_notices"]
        status = "PASS" if doc["passed"] else "FAIL"
        print(
            f"PHASE6-LICENSE-INVENTORY: {status} "
            f"(crates={v['total_vendored_crates']}, "
            f"bundled_ok={b['passed']}, "
            f"human_legal_review_pending={b['public_release_human_review_still_required']}, "
            f"sha256={doc['inventory_sha256'][:16]}...)"
        )
    return 0 if doc["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
