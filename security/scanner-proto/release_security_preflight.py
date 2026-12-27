#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only release-security preflight verifier for PHASE6_RELEASE_SECURITY_CHECKLIST.md.

Zero-network, fail-closed verifier (schema ``wcos-release-security-preflight-v1``) that
checks every automated Section 1 gate and explicitly tracks every remaining Section 2
human/CI gate without ever rubber-stamping public release readiness:

Automated gates (must all pass for exit 0 / preview_usb_ready=True):
  1. checklist_doc          - PHASE6_RELEASE_SECURITY_CHECKLIST.md present & structured.
  2. secret_leak_audit      - secret_leak_audit.py (0 findings) + .gitleaks.toml hygiene.
  3. license_and_spdx       - license_inventory.py (125 vendored crates + 4 notices)
                              and release_security_audit SPDX/MPL-2.0 parity.
  4. standing_defaults      - deny-inbound firewall, DN-0005/DN-0006 off, empty
                              OFFICIAL_SOURCE, zero raw EICAR committed.
  5. precompiled_yara_loader - precompiled_rules.py fail-closed invariants (domain
                              separation, rule_count >= 1, strict pack.sig, memfd
                              seals, BadPackGuard fail-closed, includes=False,
                              10,000 ms load budget) + honest yara-python status.

Remaining human/CI gates (explicitly tracked; public_release_ready stays False):
  - production_signing_and_secure_boot   (PENDING_HUMAN_ACTION)
  - gpl_lgpl_corresponding_source_review (PENDING_HUMAN_ACTION)
  - full_history_gitleaks_ci_scan        (PENDING_CI_RUNNER / TOOL_AVAILABLE_UNRUN)
  - official_update_server_decision      (PENDING_OWNER_DECISION)
"""

from __future__ import annotations

import argparse
import fcntl
import errno
import json
import os
import re
import shutil
import subprocess
import stat
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import definitions as defs  # noqa: E402
import license_inventory as lic_inv  # noqa: E402
import precompiled_rules as pcr  # noqa: E402
import release_security_audit as rel_audit  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

SCHEMA = "wcos-release-security-preflight-v1"
CHECKLIST_REL = "docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md"
GITLEAKS_REL = ".gitleaks.toml"
MAX_DOC_BYTES = 1 * 1024 * 1024

EXPECTED_HUMAN_GATE_IDS: tuple[str, ...] = (
    "production_signing_and_secure_boot",
    "gpl_lgpl_corresponding_source_review",
    "full_history_gitleaks_ci_scan",
    "official_update_server_decision",
)


class PreflightError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _parse_cli_path(raw: str | Path, label: str) -> Path:
    s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(s, str) or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise PreflightError(label, "empty, whitespace-only, or control-char path")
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


def _best_effort_chmod(path: Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_writable_dir(path: Path, label: str = "output_dir") -> None:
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
            raise PreflightError("io", f"cannot inspect {label} ({_scrub_user_path(cur)}): {_scrub_user_path(exc)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise PreflightError(label, f"refusing symlink ancestor: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise PreflightError(label, f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise PreflightError("io", f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
        is_ro = False
        try:
            sv = os.statvfs(cur)
            flag = getattr(sv, "f_flag", None)
            if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise PreflightError("io", f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise PreflightError("io", f"unwritable {label}: {_scrub_user_path(cur)}")
        return


def _check_safe_path(path: Path, label: str) -> None:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise PreflightError(label, "empty, whitespace-only, or control-char path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise PreflightError(label, f"refusing '..' traversal: {_scrub_user_path(raw)}")
    absp = os.path.abspath(raw)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        norm_c = "/" + cand.lstrip("/") if cand.startswith("/") else cand
        for bad in ("/dev", "/proc", "/sys"):
            if norm_c == bad or norm_c.startswith(bad + os.sep):
                raise PreflightError(label, f"refusing system path: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise PreflightError(label, f"refusing symlink component: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise PreflightError(label, f"refusing special file component: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise PreflightError(label, f"refusing non-directory ancestor: {_scrub_user_path(cur)}")


def _read_regular_text(path: Path, label: str, max_bytes: int = MAX_DOC_BYTES) -> str:
    _check_safe_path(path, label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise PreflightError(label, f"cannot open {_scrub_user_path(path)}: {_scrub_user_path(exc)}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PreflightError(label, f"not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PreflightError(label, f"file is not readable: {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise PreflightError(label, f"file exceeds size cap ({st.st_size} > {max_bytes}): {_scrub_user_path(path)}")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise PreflightError(label, f"file exceeds size cap ({len(raw)} > {max_bytes}): {_scrub_user_path(path)}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PreflightError(label, f"invalid UTF-8 in {_scrub_user_path(path)}: {exc}") from None


def _atomic_write_0600_json(out_path: Path, doc: dict[str, Any]) -> None:
    _check_safe_path(out_path, "output_path")
    if out_path.exists() and out_path.is_dir():
        raise PreflightError("output_path", f"refusing directory target: {_scrub_user_path(out_path)}")
    parent = out_path.parent
    _check_safe_path(parent, "output_dir")
    if not parent.is_dir():
        raise PreflightError("output_dir", f"output directory does not exist: {_scrub_user_path(parent)}")
    _assert_writable_dir(parent, "output_dir")
    payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".wcos-sec-preflight-", suffix=".tmp", dir=str(parent))
    except OSError as exc:
        raise PreflightError("io", f"cannot create output file in {_scrub_user_path(parent)} (read-only or unwritable): {_scrub_user_path(exc)}") from None
    fd_owned = True
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as chmod_err:
            if chmod_err.errno not in (
                errno.EPERM,
                errno.EOPNOTSUPP,
                getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                errno.EINVAL,
            ):
                raise
        fd_owned = False
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(out_path))
    except OSError as exc:
        if fd_owned:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise PreflightError("io", f"cannot write output file {_scrub_user_path(out_path)}: {_scrub_user_path(exc)}") from None
    except Exception:
        if fd_owned:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def check_checklist_doc(repo_root: Path) -> dict[str, Any]:
    """Verify PHASE6_RELEASE_SECURITY_CHECKLIST.md exists and lists all Section 1 & 2 gates."""
    path = repo_root / CHECKLIST_REL
    errors: list[str] = []
    try:
        text = _read_regular_text(path, "checklist_doc")
    except PreflightError as exc:
        return {"passed": False, "path": CHECKLIST_REL, "errors": [str(exc)]}

    required_tokens = (
        "## 1. Verified for Preview USB Testers",
        "## 2. Remaining Public-Release Gates",
        "Production Secure Boot & Release Signing Keys",
        "Third-Party & GTK Licence Review",
        "Full `gitleaks` Repository & History Scan",
        "Official Update Server Decision",
        "release_security_audit.py",
        "license_inventory.py",
        "secret_leak_audit.py",
    )
    missing = [tok for tok in required_tokens if tok not in text]
    if missing:
        errors.append(f"missing required checklist sections/tokens: {missing}")
    return {
        "passed": not errors,
        "path": CHECKLIST_REL,
        "required_tokens_checked": len(required_tokens),
        "missing_tokens": missing,
        "errors": errors,
    }


def check_gitleaks_config(repo_root: Path) -> dict[str, Any]:
    """Verify .gitleaks.toml keeps default rules enabled and has no stale or blanket allowlists."""
    path = repo_root / GITLEAKS_REL
    errors: list[str] = []
    try:
        raw = _read_regular_text(path, "gitleaks_config")
        cfg = tomllib.loads(raw)
    except (PreflightError, ValueError) as exc:
        return {"passed": False, "path": GITLEAKS_REL, "errors": [str(exc)]}

    if cfg.get("extend", {}).get("useDefault") is not True:
        errors.append(".gitleaks.toml must keep extend.useDefault = true")

    allowlists = cfg.get("allowlists", [])
    if not isinstance(allowlists, list) or not allowlists:
        errors.append(".gitleaks.toml must define non-empty allowlists")

    candidate_roots = (repo_root / "security", repo_root / "shell" / "native" / "vendor", repo_root / "compat")
    in_tree_files: list[str] = []
    for root in candidate_roots:
        if root.is_dir():
            for p in root.rglob("*"):
                if p.is_file():
                    in_tree_files.append(str(p.relative_to(repo_root)).replace(os.sep, "/"))

    regex_count = 0
    for entry in allowlists:
        if not isinstance(entry, dict):
            errors.append("allowlist entry is not a table")
            continue
        desc = str(entry.get("description", "")).strip()
        paths = entry.get("paths", [])
        if not desc:
            errors.append("allowlist entry missing description")
        if not isinstance(paths, list) or not paths:
            errors.append(f"allowlist entry missing paths: {desc!r}")
            continue
        for pat in paths:
            regex_count += 1
            if not isinstance(pat, str) or pat.strip() in (".*", "^.*$", ".+", "^.+$", "*"):
                errors.append(f"blanket wildcard allowlist regex refused: {pat!r}")
                continue
            try:
                rx = re.compile(pat)
            except re.error as exc:
                errors.append(f"invalid allowlist regex {pat!r}: {exc}")
                continue
            if not any(rx.search(rel) for rel in in_tree_files):
                errors.append(f"stale allowlist regex matches 0 files: {pat!r}")

    return {
        "passed": not errors,
        "path": GITLEAKS_REL,
        "use_default_rules": cfg.get("extend", {}).get("useDefault") is True,
        "allowlist_regex_count": regex_count,
        "errors": errors,
    }


def check_secret_leak_gate(repo_root: Path) -> dict[str, Any]:
    """Run offline secret_leak_audit.py and .gitleaks.toml hygiene checks."""
    errors: list[str] = []
    sla_doc = sla.run_secret_leak_audit(repo_root)
    findings = list(sla_doc.get("findings", []))
    sla_passed = bool(sla_doc.get("passed")) and len(findings) == 0
    if not sla_passed:
        errors.append(f"secret_leak_audit reported {len(findings)} finding(s)")
    gl = check_gitleaks_config(repo_root)
    if not gl["passed"]:
        errors.extend(gl["errors"])
    files_scanned = (
        len(sla_doc.get("release_docs_scanned", []))
        + int(sla_doc.get("runtime_scripts_scanned_count", 0))
        + len(sla_doc.get("tester_bundle_files_scanned", []))
    )
    return {
        "passed": not errors,
        "secret_leak_audit_passed": sla_passed,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "gitleaks_full_history_scan_still_required": bool(
            sla_doc.get("gitleaks_full_history_scan_still_required", True)
        ),
        "gitleaks_config": gl,
        "errors": errors,
    }


def check_license_and_spdx_gate(repo_root: Path) -> dict[str, Any]:
    """Verify vendored-crate license inventory + first-party SPDX/MPL-2.0 parity."""
    errors: list[str] = []
    inv = lic_inv.run_license_inventory(repo_root)
    inv_checks = inv.get("checks", {})
    vc = inv_checks.get("vendored_crates", {})
    bn = inv_checks.get("bundled_notices", {})
    inv_findings = list(vc.get("findings", [])) + list(bn.get("findings", []))
    inv_passed = bool(inv.get("passed")) and len(inv_findings) == 0
    if not inv_passed:
        errors.append(f"license_inventory failed ({len(inv_findings)} finding(s))")
    spdx = rel_audit.check_license_and_spdx(repo_root)
    spdx_findings = list(spdx.get("findings", []))
    spdx_missing = list(spdx.get("security_spdx_missing", []))
    spdx_passed = bool(spdx.get("passed")) and len(spdx_missing) == 0 and len(spdx_findings) == 0
    if not spdx_passed:
        errors.append(f"check_license_and_spdx failed (missing={len(spdx_missing)}, findings={len(spdx_findings)})")
    return {
        "passed": not errors,
        "license_inventory_passed": inv_passed,
        "vendored_crate_count": int(vc.get("total_vendored_crates", 0)),
        "bundled_notice_components": len(bn.get("components", [])),
        "public_release_human_review_still_required": bool(
            bn.get("public_release_human_review_still_required", True)
        ),
        "spdx_passed": spdx_passed,
        "spdx_total_files": int(spdx.get("security_spdx_total", 0)),
        "spdx_covered_files": int(spdx.get("security_spdx_covered", 0)),
        "spdx_missing_count": len(spdx_missing),
        "errors": errors,
    }


def check_standing_defaults_gate(repo_root: Path) -> dict[str, Any]:
    """Verify standing security & privacy defaults (firewall, DN-0005, DN-0006, empty update URL, zero EICAR)."""
    res = rel_audit.check_standing_defaults(repo_root)
    findings = list(res.get("findings", []))
    return {
        "passed": bool(res.get("passed")) and len(findings) == 0,
        "finding_count": len(findings),
        "errors": [str(f) for f in findings],
    }


def check_precompiled_yara_loader_gate(repo_root: Path) -> dict[str, Any]:
    """Verify fail-closed invariants of precompiled_rules.py (works with or without yara-python)."""
    errors: list[str] = []
    required_seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL

    if pcr.PACK_DOMAIN != b"WCOS-COMPILED-RULES-v1\x00":
        errors.append("unexpected PACK_DOMAIN")
    if pcr.PACK_DOMAIN == defs.DOMAIN:
        errors.append("PACK_DOMAIN must be domain-separated from definitions.DOMAIN")
    if pcr.MAX_PACK_RULES_BYTES != (128 << 20):
        errors.append(f"unexpected MAX_PACK_RULES_BYTES={pcr.MAX_PACK_RULES_BYTES}")
    if pcr.ENGINE_LOAD_BUDGET_MS != 10_000.0:
        errors.append(f"unexpected ENGINE_LOAD_BUDGET_MS={pcr.ENGINE_LOAD_BUDGET_MS}")
    if (pcr.REQUIRED_MEMFD_SEALS & required_seals) != required_seals:
        errors.append("REQUIRED_MEMFD_SEALS missing required F_SEAL_* flags")

    # Verify includes=False is present in precompiled_rules.py source compilation.
    try:
        pc_text = _read_regular_text(repo_root / "security/scanner-proto/precompiled_rules.py", "precompiled_rules")
        if "includes=False" not in pc_text:
            errors.append("precompiled_rules.py missing includes=False")
    except PreflightError as exc:
        errors.append(str(exc))

    # Live fail-closed checks: rule_count=0, duplicate JSON key, multiline sig, corrupt BadPackGuard.
    sample_meta = {
        "format": pcr.PACK_FORMAT,
        "type": pcr.PACK_TYPE,
        "definitions_sha256": "a" * 64,
        "yara_build": "x86_64:" + ("b" * 64),
        "size": 64,
        "sha256": "c" * 64,
        "rule_count": 0,
        "key_id": "0123456789abcdef",
    }
    try:
        pcr._parse_pack_json(json.dumps(sample_meta).encode("utf-8"))
        errors.append("_parse_pack_json accepted rule_count=0")
    except pcr.PrecompiledRulesError:
        pass

    try:
        pcr._parse_pack_json(b'{"format": 1, "format": 1}')
        errors.append("_parse_pack_json accepted duplicate JSON keys")
    except pcr.PrecompiledRulesError:
        pass

    try:
        pcr._parse_pack_sig(b"wcos-compiled-sig-v1 0123456789abcdef AAAA\nextra\n")
        errors.append("_parse_pack_sig accepted multiline signature")
    except pcr.PrecompiledRulesError:
        pass

    with tempfile.TemporaryDirectory(prefix="wcos-preflight-bpg-") as td:
        rec = os.path.join(td, "skip.json")
        guard = pcr.BadPackGuard(rec)
        bad_doc = {
            "format": True,
            "pack_sha256": "a" * 64,
            "definitions_sha256": "b" * 64,
            "yara_build": "x86_64:" + ("c" * 64),
        }
        Path(rec).write_text(json.dumps(bad_doc), encoding="utf-8")
        _best_effort_chmod(rec, 0o600)
        if not guard.is_skipped("a" * 64, "b" * 64, "x86_64:" + ("c" * 64)):
            errors.append("BadPackGuard.is_skipped did not fail closed on format=True")

    return {
        "passed": not errors,
        "yara_python_installed": pcr.yara is not None,
        "domain_separated": pcr.PACK_DOMAIN != defs.DOMAIN,
        "engine_load_budget_ms": float(pcr.ENGINE_LOAD_BUDGET_MS),
        "max_pack_rules_bytes": int(pcr.MAX_PACK_RULES_BYTES),
        "errors": errors,
    }


def build_remaining_human_gates() -> list[dict[str, Any]]:
    """Explicitly list remaining Section 2 human/CI gates required before general public release."""
    gitleaks_present = shutil.which("gitleaks") is not None
    return [
        {
            "id": "production_signing_and_secure_boot",
            "status": "PENDING_HUMAN_ACTION",
            "automated": False,
            "summary": "Provision offline production signing keys, PE/COFF Authenticode for EFI loaders, and detached Ed25519 ISO .sig.",
        },
        {
            "id": "gpl_lgpl_corresponding_source_review",
            "status": "PENDING_HUMAN_ACTION",
            "automated": False,
            "summary": "Package GPL/LGPL corresponding-source or written-offer archive and confirm GTK 4 / Wine dynamic-linking compliance.",
        },
        {
            "id": "full_history_gitleaks_ci_scan",
            "status": "TOOL_AVAILABLE_UNRUN" if gitleaks_present else "PENDING_CI_RUNNER",
            "automated": False,
            "gitleaks_binary_present": gitleaks_present,
            "summary": "Run full git-history + working-tree gitleaks scan on a runner with gitleaks installed before public release.",
        },
        {
            "id": "official_update_server_decision",
            "status": "PENDING_OWNER_DECISION",
            "automated": False,
            "summary": "Keep OFFICIAL_SOURCE empty until the project owner approves a signed update-mirror endpoint and key-rotation policy.",
        },
    ]


def check_firmware_license_gate(firmware_root: str, build_manifest: str) -> dict[str, Any]:
    """Run the read-only firmware audit with its build-manifest cross-check."""
    gate: dict[str, Any] = {
        "passed": False,
        "status": "FAIL",
        "review_status": "pending_human_review",
        "redistribution_approved": False,
        "unlisted_firmware": [],
        "unlisted_license_files": [],
        "errors": [],
    }

    def scrub(value: Any) -> Any:
        if isinstance(value, str):
            return _scrub_user_path(value)
        if isinstance(value, list):
            return [scrub(v) for v in value]
        if isinstance(value, dict):
            return {_scrub_user_path(k): scrub(v) for k, v in value.items()}
        return value

    try:
        _parse_cli_path(firmware_root, "firmware_root")
        _parse_cli_path(build_manifest, "firmware_build_manifest")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [
                sys.executable, "-B", str(HERE / "firmware_license_audit.py"),
                "--build-manifest=" + os.fspath(build_manifest),
                "--", os.fspath(firmware_root),
            ],
            capture_output=True, text=True, timeout=120, env=env, check=False,
        )
        doc = json.loads(result.stdout)
    except PreflightError as exc:
        gate["errors"].append(_scrub_user_path(exc))
        return gate
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, RecursionError):
        gate["errors"].append("firmware license audit could not run or returned an invalid report")
        return gate

    if (not isinstance(doc, dict)
            or doc.get("result") not in ("pass", "needs_review", "fail", "error")
            or not isinstance(doc.get("issues"), list)
            or not isinstance(doc.get("unlisted_firmware"), list)
            or not isinstance(doc.get("unlisted_license_files"), list)
            or not all(isinstance(item, dict) for item in
                       doc["unlisted_firmware"] + doc["unlisted_license_files"])):
        gate["errors"].append("firmware license audit returned an invalid report")
        return gate

    gate["unlisted_firmware"] = scrub([
        dict(item, status="needs_review") for item in doc["unlisted_firmware"]
    ])
    gate["unlisted_license_files"] = scrub([
        dict(item, status="needs_review") for item in doc["unlisted_license_files"]
    ])
    gate["audit_result"] = doc["result"]
    gate["audit_exit_code"] = result.returncode
    if "build_manifest" in doc:
        gate["build_manifest"] = scrub(doc["build_manifest"])
    gate["errors"].extend(scrub(doc["issues"]))

    if doc["result"] in ("fail", "error") or result.returncode != 0 or doc["issues"]:
        if not gate["errors"]:
            gate["errors"].append("firmware license audit failed")
        return gate

    if doc["result"] == "needs_review" or gate["unlisted_firmware"] or gate["unlisted_license_files"]:
        gate["status"] = "NEEDS_REVIEW"
        gate["errors"].append("unlisted firmware or license files need review")
        return gate

    build = doc.get("build_manifest")
    if (not isinstance(build, dict) or build.get("result") != "pass"
            or doc.get("review_status") != "pending_human_review"
            or doc.get("redistribution_approved") is not False):
        gate["errors"].append("firmware license audit did not confirm the build-manifest check")
        return gate

    gate["passed"] = True
    gate["status"] = "PASS"
    return gate


_SOURCE_BUNDLE_CHECK = r"""
import importlib.util, json, sys
from pathlib import Path

def fail(message):
    print(json.dumps({"passed": False, "errors": [message]}))
    raise SystemExit(2)

try:
    helper, repo, manifest, firmware_root = sys.argv[1:]
    spec = importlib.util.spec_from_file_location("_wcos_preflight_source_bundle", helper)
    bundle = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = bundle
    spec.loader.exec_module(bundle)
    path = bundle.audit._parse_cli_path(manifest, "source_bundle_manifest")
    saved = bundle._load_manifest(path)
    firmware = saved.get("firmware")
    if not isinstance(firmware, dict) or not firmware:
        fail("source bundle manifest has no firmware section")
    current = bundle.audit._collect_firmware_licenses(firmware_root)
    for item in current["files"]:
        item["bundle_path"] = "licenses/firmware/" + item["path"][len("usr/share/licenses/wcos-firmware/"):]
    errors = []
    if bundle._canonical(firmware.get("files")) != bundle._canonical(current["files"]):
        errors.append("staged firmware license documents no longer match the source bundle manifest")
    if bundle._canonical(firmware.get("firmware_manifest")) != bundle._canonical(current["firmware_manifest"]):
        errors.append("staged firmware manifest no longer matches the source bundle manifest")
    if errors:
        print(json.dumps({"passed": False, "errors": errors}))
        raise SystemExit(2)
    verified = bundle.verify_manifest(Path(repo), path, firmware_root=firmware_root)
    if bundle._canonical(verified) != bundle._canonical(saved):
        fail("source bundle manifest changed during verification")
    fw = verified.get("firmware")
    if not isinstance(fw, dict) or not fw:
        fail("source bundle manifest has no firmware section")
    if (fw.get("review_status") != "pending_human_review"
            or fw.get("status") != "PENDING_HUMAN_SIGNOFF"
            or fw.get("human_signoff_required") is not True
            or fw.get("redistribution_approved") is not False
            or verified.get("public_release_human_review_still_required") is not True):
        fail("source bundle manifest must keep firmware review pending human review")
    after = bundle.audit._collect_firmware_licenses(firmware_root)
    for item in after["files"]:
        item["bundle_path"] = "licenses/firmware/" + item["path"][len("usr/share/licenses/wcos-firmware/"):]
    if bundle._canonical(after["files"]) != bundle._canonical(fw.get("files")) or (
            bundle._canonical(after["firmware_manifest"]) != bundle._canonical(fw.get("firmware_manifest"))):
        fail("staged firmware license documents no longer match the source bundle manifest")
    print(json.dumps({
        "passed": True,
        "errors": [],
        "manifest_sha256": verified["manifest_sha256"],
        "firmware_files": [
            {"path": item["path"], "kind": item["kind"], "sha256": item["sha256"]}
            for item in fw["files"]
        ],
    }))
except SystemExit:
    raise
except Exception as exc:
    message = str(exc)
    try:
        message = bundle.audit._scrub_user_path(message)
    except Exception:
        pass
    fail("source bundle manifest verification failed: " + message)
"""


def check_source_bundle_manifest_gate(
    repo_root: Path, source_bundle_manifest: str | Path, firmware_root: str | Path,
) -> dict[str, Any]:
    """Verify a saved source bundle manifest against the staged firmware documents."""
    gate: dict[str, Any] = {
        "passed": False,
        "status": "FAIL",
        "review_status": "pending_human_review",
        "redistribution_approved": False,
        "errors": [],
    }
    try:
        manifest = _parse_cli_path(source_bundle_manifest, "source_bundle_manifest")
        firmware = _parse_cli_path(firmware_root, "firmware_root")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [
                sys.executable, "-B", "-c", _SOURCE_BUNDLE_CHECK,
                str(HERE / "source_bundle_manifest.py"), str(repo_root),
                os.fspath(manifest), os.fspath(firmware),
            ],
            capture_output=True, text=True, timeout=120, env=env, check=False,
        )
        doc = json.loads(result.stdout)
    except PreflightError as exc:
        gate["errors"].append(_scrub_user_path(exc))
        return gate
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, RecursionError):
        gate["errors"].append("source bundle manifest verification could not run or returned an invalid report")
        return gate

    if (not isinstance(doc, dict) or not isinstance(doc.get("passed"), bool)
            or not isinstance(doc.get("errors"), list)
            or not all(isinstance(e, str) for e in doc["errors"])):
        gate["errors"].append("source bundle manifest verification returned an invalid report")
        return gate
    if result.returncode != 0 or not doc["passed"] or doc["errors"]:
        gate["errors"].extend(_scrub_user_path(e) for e in doc["errors"])
        if not gate["errors"]:
            gate["errors"].append("source bundle manifest verification failed")
        return gate
    digest = doc.get("manifest_sha256")
    files = doc.get("firmware_files")
    if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(files, list) or not files
            or not all(isinstance(f, dict) and set(f) == {"path", "kind", "sha256"}
                       and all(isinstance(v, str) for v in f.values()) for f in files)):
        gate["errors"].append("source bundle manifest verification returned an invalid report")
        return gate
    gate["manifest_sha256"] = digest
    gate["firmware_files"] = [
        {k: _scrub_user_path(v) for k, v in f.items()} for f in files
    ]
    gate["passed"] = True
    gate["status"] = "PASS"
    return gate


def run_release_security_preflight(
    repo_root: Path,
    *,
    firmware_root: str | None = None,
    firmware_build_manifest: str | None = None,
    source_bundle_manifest: str | Path | None = None,
) -> dict[str, Any]:
    """Run all automated Section 1 release-security preflight checks and track Section 2 human gates."""
    _check_safe_path(repo_root, "repo_root")
    if not repo_root.is_dir():
        raise PreflightError("repo_root", f"not an existing directory: {_scrub_user_path(repo_root)}")
    root = repo_root.resolve()
    checks = {
        "checklist_doc": check_checklist_doc(root),
        "secret_leak_audit": check_secret_leak_gate(root),
        "license_and_spdx_parity": check_license_and_spdx_gate(root),
        "standing_defaults": check_standing_defaults_gate(root),
        "precompiled_yara_loader": check_precompiled_yara_loader_gate(root),
    }
    firmware_requested = firmware_root is not None or firmware_build_manifest is not None
    if firmware_requested:
        if firmware_root is None or firmware_build_manifest is None:
            raise PreflightError("firmware", "--firmware-root and --firmware-build-manifest must be given together")
        checks["firmware_license_audit"] = check_firmware_license_gate(firmware_root, firmware_build_manifest)
    if source_bundle_manifest is not None:
        if firmware_root is None:
            raise PreflightError("source_bundle_manifest", "--source-bundle-manifest requires --firmware-root")
        checks["source_bundle_manifest"] = check_source_bundle_manifest_gate(
            root, source_bundle_manifest, firmware_root)
    failing = [name for name, res in checks.items() if not res.get("passed")]
    human_gates = build_remaining_human_gates()
    if firmware_requested:
        human_gates.append({
            "id": "firmware_license_review",
            "status": "PENDING_HUMAN_ACTION",
            "automated": False,
            "summary": "Review firmware licenses and redistribution terms before public release.",
        })
    all_auto_ok = len(failing) == 0
    return {
        "schema": SCHEMA,
        "offline_only": True,
        "telemetry_enabled": False,
        "all_automated_gates_passed": all_auto_ok,
        "preview_usb_ready": all_auto_ok,
        "public_release_ready": False,
        "failing_automated_gates": failing,
        "automated_gates": checks,
        "remaining_human_gates": human_gates,
        "pending_human_gate_count": len(human_gates),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="WCOS host-only release-security preflight verifier for PHASE6_RELEASE_SECURITY_CHECKLIST.md"
    )
    ap.add_argument(
        "--repo-root",
        default=str(HERE.parent.parent),
        help="Repository root directory (default: auto-detected)",
    )
    ap.add_argument("--out", default=None, help="Optional atomic 0600 JSON output path")
    ap.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    ap.add_argument(
        "--require-public-ready",
        action="store_true",
        help="Fail closed (exit 2) unless public_release_ready is True (all human gates resolved)",
    )
    ap.add_argument("--firmware-root", default=None, help="Optional staged root for the firmware license audit")
    ap.add_argument("--firmware-build-manifest", default=None,
                    help="Build manifest with firmware records; required with --firmware-root")
    ap.add_argument("--source-bundle-manifest", default=None,
                    help="Optional saved source bundle manifest to verify; requires --firmware-root")
    os.umask(0o077)
    args = ap.parse_args(argv)
    if args.source_bundle_manifest is not None and args.firmware_root is None:
        ap.error("--source-bundle-manifest requires --firmware-root")
    if (args.firmware_root is None) != (args.firmware_build_manifest is None):
        ap.error("--firmware-root and --firmware-build-manifest must be given together")

    try:
        repo_root = _parse_cli_path(args.repo_root, "repo_root")
        if args.firmware_root is not None:
            if args.out is not None:
                out = Path(os.path.abspath(os.fspath(_parse_cli_path(args.out, "output_path"))))
                fw_root = Path(os.path.abspath(os.fspath(_parse_cli_path(args.firmware_root, "firmware_root"))))
                fw_build = Path(os.path.abspath(os.fspath(
                    _parse_cli_path(args.firmware_build_manifest, "firmware_build_manifest"))))
                if out == fw_build or out == fw_root or fw_root in out.parents:
                    raise PreflightError("output_path", "output must not overwrite the firmware root or its build manifest")
            extra: dict[str, Any] = {}
            if args.source_bundle_manifest is not None:
                saved = _parse_cli_path(args.source_bundle_manifest, "source_bundle_manifest")
                if args.out is not None:
                    out = _parse_cli_path(args.out, "output_path")
                    if out.resolve() == saved.resolve():
                        raise PreflightError("output_path", "output must not overwrite the source bundle manifest")
                extra["source_bundle_manifest"] = args.source_bundle_manifest
            report = run_release_security_preflight(
                repo_root,
                firmware_root=args.firmware_root,
                firmware_build_manifest=args.firmware_build_manifest,
                **extra,
            )
        else:
            report = run_release_security_preflight(repo_root)
        if args.out is not None:
            _atomic_write_0600_json(_parse_cli_path(args.out, "output_path"), report)
    except (PreflightError, rel_audit.ReleaseAuditError, OSError, ValueError) as exc:
        msg = _scrub_user_path(exc)
        print(f"release-security-preflight: {msg}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        status = "PASS" if report["all_automated_gates_passed"] else "FAIL"
        print(
            f"release-security-preflight: {status} "
            f"(automated_ok={report['all_automated_gates_passed']} "
            f"failing={len(report['failing_automated_gates'])} "
            f"pending_human_gates={report['pending_human_gate_count']} "
            f"public_release_ready={report['public_release_ready']})"
        )

    if not report["all_automated_gates_passed"]:
        return 2
    if args.require_public_ready and not report["public_release_ready"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
