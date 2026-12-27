#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 offline secret & credential-leak pre-check (zero network, fail-closed).

Complements testing/privacy/privacy_lint.py ahead of a full gitleaks git-history
CI pass by scanning:
  1. Phase 6 release & security documentation.
  2. Every file in a freshly staged tester-bundle (7 payload files + MANIFEST.sha256).
  3. First-party runtime scripts under security/scanner-proto/, compat/apps/,
     compat/launcher/, installer/, and kernel/baseline/ (excluding tests/ and vendor/).

Findings report only ``<path>:<line>:<rule_id>`` and NEVER echo matched secret values.
Outputs deterministic, secret-free JSON (schema ``wcos-phase6-secret-leak-audit-v1``,
atomic mode 0600, refusing symlinks and /dev, /proc, /sys).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA = "wcos-phase6-secret-leak-audit-v1"
MAX_SCAN_BYTES = 2 * 1024 * 1024

PHASE6_RELEASE_DOCS: tuple[str, ...] = (
    "docs/security/THIRD_PARTY_REDISTRIBUTION.md",
    "docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md",
    "docs/security/LIVE_ISO_VERIFICATION.md",
    "docs/compat/HOW_TO_REPORT_APP_COMPAT.md",
    "docs/shell/THEME_AUTHORING.md",
    "docs/shell/PHASE6_PERF_BUDGET.md",
    "kernel/baseline/PHASE6_OLDER_HW_REPORT.md",
    "installer/README.md",
)

RUNTIME_SCRIPT_DIRS: tuple[str, ...] = (
    "security/scanner-proto",
    "compat/apps",
    "compat/launcher",
    "installer",
    "kernel/baseline",
)

SCRIPT_EXTS = frozenset({".py", ".sh"})

_PLACEHOLDER_SUBSTRINGS = (
    "example",
    "placeholder",
    "changeme",
    "redacted",
    "dummy",
    "replace_me",
    "your_",
    "<",
    ">",
    "***",
    "xxxx",
)


def _build_rules() -> list[tuple[str, re.Pattern[str]]]:
    """Build secret-detection regexes without embedding literal private-key headers."""
    pem_prefix = "-" * 5 + "BEGIN "
    pem_suffix = "PRIVATE KEY" + "-" * 5
    return [
        (
            "private-key-pem",
            re.compile(
                re.escape(pem_prefix) + r"(?:[A-Z0-9 ]{0,24})?" + re.escape(pem_suffix)
            ),
        ),
        (
            "aws-access-key-id",
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ),
        (
            "github-token",
            re.compile(
                r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"
            ),
        ),
        (
            "slack-token",
            re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
        ),
        (
            "stripe-secret-key",
            re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        ),
        (
            "google-api-key",
            re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "generic-sk-api-key",
            re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b"),
        ),
        (
            "jwt-token",
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
            ),
        ),
        (
            "credentialed-url",
            re.compile(r"\bhttps?://[^/\s:@\"'<>]{2,}:[^/\s@\"'<>]{4,}@[^\s\"'<>]+"),
        ),
        (
            "hardcoded-credential-assignment",
            re.compile(
                r"""(?i)\b(?:api_key|secret_key|access_token|auth_token|client_secret|passwd|password)\s*[:=]\s*["']([^"'\s]{8,})["']"""
            ),
        ),
    ]


SECRET_RULES: list[tuple[str, re.Pattern[str]]] = _build_rules()


def _parse_cli_path(raw: str | Path, label: str) -> Path:
    s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(s, str) or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise ValueError(f"{label}: empty, whitespace-only, or control character refused")
    return Path(s)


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


def _assert_writable_dir(path: Path, label: str = "out_dir") -> None:
    cur = os.path.abspath(os.fspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return
            cur = parent
            continue
        except OSError as exc:
            raise PermissionError(errno.EACCES, f"cannot inspect {label} ({_scrub_user_path(cur)}): {_scrub_user_path(exc)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink ancestor: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise PermissionError(errno.EACCES, f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
        is_ro = False
        try:
            sv = os.statvfs(cur)
            flag = getattr(sv, "f_flag", None)
            if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise PermissionError(errno.EROFS, f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, f"unwritable {label}: {_scrub_user_path(cur)}")
        return


def _check_safe_path(path: Path, label: str) -> None:
    s = os.fspath(path)
    if not isinstance(s, str) or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise ValueError(f"{label}: empty, whitespace-only, or control character refused")
    if ".." in s.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing '..' traversal: {_scrub_user_path(s)}")
    for cand in (os.path.normpath(os.path.abspath(s)), os.path.realpath(s)):
        norm_c = "/" + cand.lstrip("/") if cand.startswith("/") else cand
        for bad in ("/dev", "/proc", "/sys"):
            if norm_c == bad or norm_c.startswith(bad + "/"):
                raise ValueError(f"{label}: refusing system path: {_scrub_user_path(s)}")
    abs_p = Path(os.path.abspath(s))
    cur = Path(abs_p.anchor)
    parts = abs_p.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor: {_scrub_user_path(cur)}")


def _read_regular_text(path: Path, label: str) -> str:
    _check_safe_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(errno.EACCES, f"{label}: file is not readable: {_scrub_user_path(path)}")
        if st.st_size > MAX_SCAN_BYTES:
            raise ValueError(f"{label}: file exceeds {MAX_SCAN_BYTES} bytes: {_scrub_user_path(path)}")
        owned = False
        with os.fdopen(fd, "rb") as f:
            raw = f.read(MAX_SCAN_BYTES + 1)
        if len(raw) > MAX_SCAN_BYTES:
            raise ValueError(f"{label}: read exceeded {MAX_SCAN_BYTES} bytes: {_scrub_user_path(path)}")
        return raw.decode("utf-8", errors="replace")
    except Exception:
        if owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _atomic_write_0600_json(out_path: Path, doc: dict[str, Any]) -> None:
    _check_safe_path(out_path, "out_path")
    parent = out_path.parent
    _check_safe_path(parent, "out_dir")
    if out_path.exists() and out_path.is_dir():
        raise ValueError(f"out_path is a directory: {_scrub_user_path(out_path)}")
    _assert_writable_dir(parent, "out_dir")
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise OSError(f"cannot create output directory for {out_path.name} (read-only or unwritable): {exc.strerror or exc}") from None
    payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(parent / f".wcos-secret-audit-{secrets.token_hex(6)}.tmp")
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(tmp_name, wflags, 0o600)
    except OSError as exc:
        raise OSError(f"cannot write output report {out_path.name} (read-only or unwritable): {exc.strerror or exc}") from None
    try:
        _best_effort_fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting secret leak audit")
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


def scan_text_for_secrets(rel_label: str, text: str) -> list[str]:
    """Return secret-free findings (<path>:<line>:<rule_id>) without echoing matched values."""
    hits: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule_id, rx in SECRET_RULES:
            m = rx.search(line)
            if not m:
                continue
            if rule_id == "hardcoded-credential-assignment":
                val = m.group(1).lower()
                if any(ph in val for ph in _PLACEHOLDER_SUBSTRINGS):
                    continue
            hits.append(f"{rel_label}:{lineno}:{rule_id}")
    return hits


def _load_py_module(name: str, path: Path) -> Any:
    _check_safe_path(path, name)
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_secret_leak_audit(
    repo_root: Path,
    *,
    staged_bundle_dir: Path | None = None,
    extra_scan_paths: list[Path] | None = None,
    out_path: Path | None = None,
) -> dict[str, Any]:
    _check_safe_path(repo_root, "repo_root")
    if not repo_root.is_dir():
        raise ValueError(f"repo_root is not an existing directory: {_scrub_user_path(repo_root)}")
    if staged_bundle_dir is not None:
        _check_safe_path(staged_bundle_dir, "staged_bundle_dir")
    if out_path is not None:
        _check_safe_path(out_path, "out_path")
    repo_root = repo_root.resolve()
    findings: list[str] = []
    docs_scanned: list[str] = []
    scripts_scanned: list[str] = []
    bundle_files_scanned: list[str] = []

    # 1. Phase 6 release docs
    for rel in PHASE6_RELEASE_DOCS:
        p = repo_root / rel
        if not p.is_file() or p.is_symlink():
            findings.append(f"missing-release-doc:{rel}")
            continue
        text = _read_regular_text(p, rel)
        findings.extend(scan_text_for_secrets(rel, text))
        docs_scanned.append(rel)

    # 2. First-party runtime scripts (non-test, non-vendor)
    for rel_dir in RUNTIME_SCRIPT_DIRS:
        d = repo_root / rel_dir
        if not d.is_dir() or d.is_symlink():
            findings.append(f"missing-script-dir:{rel_dir}")
            continue
        for child in sorted(d.iterdir()):
            if child.is_symlink():
                findings.append(f"symlink-in-script-dir:{rel_dir}/{child.name}")
                continue
            if not child.is_file() or child.suffix not in SCRIPT_EXTS:
                continue
            rel = f"{rel_dir}/{child.name}"
            text = _read_regular_text(child, rel)
            findings.extend(scan_text_for_secrets(rel, text))
            scripts_scanned.append(rel)

    # 3. Staged tester-bundle
    def _scan_bundle(bdir: Path) -> None:
        if not bdir.is_dir() or bdir.is_symlink():
            findings.append(f"invalid-bundle-dir:{bdir.name or 'bundle'}")
            return
        for child in sorted(bdir.iterdir()):
            if child.name == "__pycache__" and child.is_dir() and not child.is_symlink():
                continue
            if child.is_symlink() or not child.is_file():
                findings.append(f"invalid-bundle-entry:tester-bundle/{child.name}")
                continue
            rel = f"tester-bundle/{child.name}"
            text = _read_regular_text(child, rel)
            findings.extend(scan_text_for_secrets(rel, text))
            bundle_files_scanned.append(child.name)

    if staged_bundle_dir is not None:
        _scan_bundle(staged_bundle_dir)
    else:
        tb_script = repo_root / "compat" / "apps" / "tester_bundle.py"
        if not tb_script.is_file() or tb_script.is_symlink():
            findings.append("missing-tester-bundle-script:compat/apps/tester_bundle.py")
        else:
            tb_mod = _load_py_module("wcos_secret_audit_tb", tb_script)
            with tempfile.TemporaryDirectory(prefix="wcos-sec-tb-") as td:
                bdir = Path(td)
                tb_mod.stage_tester_bundle(bdir)
                ver = tb_mod.verify_tester_bundle(bdir)
                if not ver.get("ok"):
                    findings.append("tester-bundle-manifest-verify-failed")
                _scan_bundle(bdir)

    # 4. Optional extra paths (used by tests / ad-hoc pre-release checks)
    for ep in extra_scan_paths or []:
        text = _read_regular_text(ep, ep.name)
        findings.extend(scan_text_for_secrets(ep.name, text))

    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "passed": len(findings) == 0,
        "rules_count": len(SECRET_RULES),
        "release_docs_scanned": docs_scanned,
        "runtime_scripts_scanned_count": len(scripts_scanned),
        "tester_bundle_files_scanned": bundle_files_scanned,
        "gitleaks_full_history_scan_still_required": True,
        "findings": findings,
    }
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    doc["audit_sha256"] = hashlib.sha256(canonical).hexdigest()

    if out_path is not None:
        _atomic_write_0600_json(out_path, doc)
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Phase 6 secret & credential-leak pre-check (zero network, fail-closed)"
    )
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory",
    )
    ap.add_argument("--out", default=None, help="Optional atomic 0600 JSON output path")
    ap.add_argument("--json", action="store_true")
    os.umask(0o077)
    args = ap.parse_args(argv)

    try:
        repo_root = _parse_cli_path(args.repo_root, "repo_root")
        out_path = _parse_cli_path(args.out, "out_path") if args.out is not None else None
        doc = run_secret_leak_audit(
            repo_root,
            out_path=out_path,
        )
    except Exception as exc:
        print(f"PHASE6-SECRET-LEAK-AUDIT: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
    else:
        status = "PASS" if doc["passed"] else "FAIL"
        print(
            f"PHASE6-SECRET-LEAK-AUDIT: {status} "
            f"(docs={len(doc['release_docs_scanned'])}, "
            f"scripts={doc['runtime_scripts_scanned_count']}, "
            f"bundle={len(doc['tester_bundle_files_scanned'])}, "
            f"findings={len(doc['findings'])}, "
            f"gitleaks_ci_pending={doc['gitleaks_full_history_scan_still_required']}, "
            f"sha256={doc['audit_sha256'][:16]}...)"
        )
    return 0 if doc["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
