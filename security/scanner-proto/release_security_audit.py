#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 offline release-readiness security & privacy audit (zero network, fail-closed).

Produces a deterministic, secret-free JSON report (schema ``wcos-phase6-release-audit-v1``,
written atomically with mode 0600, refusing symlinks and /dev, /proc, /sys) covering:
  1. License & SPDX compliance: LICENSES/MPL-2.0.txt parity with root LICENSE,
     CONTRIBUTING.md presence, and 100% first-party security/ SPDX coverage.
  2. Standing security/privacy defaults: deny-inbound firewall default, DN-0005
     scan-on-open disabled by default, DN-0006 telemetry disabled by default,
     empty official update-server URL, and zero raw EICAR committed under security/.
  3. Opt-in compatibility report exports, tester-bundle QUICKSTART.md/MANIFEST.sha256
     offline integrity, and docs/shell/THEME_AUTHORING.md offline guarantees.
  4. Optional Live-ISO verification (--iso) chaining phase5_security_verify.py and
     honestly recording Authenticode and Ed25519 signature status.
"""

from __future__ import annotations

import argparse
import ast
import errno
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA = "wcos-phase6-release-audit-v1"
MAX_TEXT_BYTES = 2 * 1024 * 1024

FORBIDDEN_NET_IMPORTS = frozenset({
    "socket",
    "ssl",
    "http",
    "urllib",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
    "websocket",
    "websockets",
    "paramiko",
})

_URL_RE = re.compile(r"https?://[^\s)\"'<>]+", re.IGNORECASE)
_LOCAL_USER_PATH_RE = re.compile(
    r"(/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+)"
)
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


class ReleaseAuditError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _eicar_bytes() -> bytes:
    """Construct standard EICAR test string at runtime so raw EICAR is never committed."""
    parts = (
        b"X5O!P%@AP[4\\PZX54(P^)",
        b"7CC)7}$EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!$H+H*",
    )
    return b"".join(parts)


def _parse_cli_path(raw: str | Path, label: str) -> Path:
    s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(s, str) or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise ReleaseAuditError(label, "empty, whitespace-only, or control-char path")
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
            raise ReleaseAuditError("io", f"cannot inspect {label} ({_scrub_user_path(cur)}): {_scrub_user_path(exc)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise ReleaseAuditError(label, f"refusing symlink ancestor: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ReleaseAuditError(label, f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise ReleaseAuditError("io", f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
        is_ro = False
        try:
            sv = os.statvfs(cur)
            flag = getattr(sv, "f_flag", None)
            if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise ReleaseAuditError("io", f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise ReleaseAuditError("io", f"unwritable {label}: {_scrub_user_path(cur)}")
        return


def _check_safe_path(path: Path, label: str) -> None:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ReleaseAuditError(label, "empty, whitespace-only, or control-char path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ReleaseAuditError(label, f"refusing '..' traversal: {_scrub_user_path(raw)}")
    absp = os.path.abspath(raw)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        norm_c = "/" + cand.lstrip("/") if cand.startswith("/") else cand
        for bad in ("/dev", "/proc", "/sys"):
            if norm_c == bad or norm_c.startswith(bad + os.sep):
                raise ReleaseAuditError(label, f"refusing system path: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ReleaseAuditError(label, f"refusing symlink component: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ReleaseAuditError(label, f"refusing special file component: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ReleaseAuditError(label, f"refusing non-directory ancestor: {_scrub_user_path(cur)}")


def _read_regular_bytes(path: Path, label: str, max_bytes: int = MAX_TEXT_BYTES) -> bytes:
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
        raise ReleaseAuditError(label, f"cannot open {_scrub_user_path(path)}: {_scrub_user_path(exc)}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReleaseAuditError(label, f"not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise ReleaseAuditError(label, f"file is not readable: {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ReleaseAuditError(label, f"file exceeds size cap ({st.st_size} > {max_bytes}): {_scrub_user_path(path)}")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with os.fdopen(fd, "rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ReleaseAuditError(label, f"file exceeds size cap ({len(data)} > {max_bytes}): {_scrub_user_path(path)}")
    return data


def _atomic_write_0600_json(out_path: Path, doc: dict[str, Any]) -> None:
    _check_safe_path(out_path, "out_path")
    if out_path.exists() and out_path.is_dir():
        raise ReleaseAuditError("out_path", f"refusing directory target: {_scrub_user_path(out_path)}")
    parent = out_path.parent
    _check_safe_path(parent, "out_dir")
    _assert_writable_dir(parent, "out_dir")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".wcos-release-audit-", dir=str(parent))
    except OSError as exc:
        raise ReleaseAuditError("io", f"cannot create output file in {_scrub_user_path(parent)} (read-only or unwritable): {_scrub_user_path(exc)}") from None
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
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, str(out_path))
    except OSError as exc:
        if fd_owned:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise ReleaseAuditError("io", f"cannot write output file {_scrub_user_path(out_path)}: {_scrub_user_path(exc)}") from None
    except Exception:
        if fd_owned:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_py_module(name: str, path: Path) -> Any:
    _check_safe_path(path, name)
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise ReleaseAuditError(name, f"unable to load module from {_scrub_user_path(path)}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_network_imports(py_path: Path) -> list[str]:
    src = _read_regular_bytes(py_path, "ast_check").decode("utf-8")
    tree = ast.parse(src, filename=str(py_path))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in FORBIDDEN_NET_IMPORTS:
                    found.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in FORBIDDEN_NET_IMPORTS:
                found.append(node.module)
    return sorted(set(found))


def check_license_and_spdx(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    root_lic = repo_root / "LICENSE"
    mpl_lic = repo_root / "LICENSES" / "MPL-2.0.txt"
    contrib = repo_root / "CONTRIBUTING.md"

    lic_parity = False
    if not root_lic.is_file() or root_lic.is_symlink():
        findings.append("root LICENSE missing or symlink")
    elif not mpl_lic.is_file() or mpl_lic.is_symlink():
        findings.append("LICENSES/MPL-2.0.txt missing or symlink")
    else:
        root_b = _read_regular_bytes(root_lic, "root_license")
        mpl_b = _read_regular_bytes(mpl_lic, "mpl_license")
        lic_parity = root_b == mpl_b
        if not lic_parity:
            findings.append("LICENSES/MPL-2.0.txt does not match root LICENSE byte-for-byte")

    contrib_ok = contrib.is_file() and not contrib.is_symlink()
    if not contrib_ok:
        findings.append("CONTRIBUTING.md missing or symlink")

    sec_root = repo_root / "security"
    code_exts = {".py", ".sh", ".c", ".h", ".rs", ".yar", ".yara", ".service"}
    total = 0
    missing_spdx: list[str] = []
    if sec_root.is_dir():
        for dirpath, dirnames, filenames in os.walk(str(sec_root)):
            dirnames[:] = sorted(
                d for d in dirnames if d not in ("vendor", "__pycache__", "target", ".git")
            )
            for fn in sorted(filenames):
                if os.path.splitext(fn)[1] not in code_exts:
                    continue
                total += 1
                full = Path(dirpath) / fn
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    head = [f.readline() for _ in range(5)]
                if not any("SPDX-License-Identifier:" in ln for ln in head):
                    missing_spdx.append(str(full.relative_to(repo_root)))
    else:
        findings.append("security/ directory missing")

    if missing_spdx:
        findings.append(f"{len(missing_spdx)} first-party security/ files missing SPDX headers")

    return {
        "passed": len(findings) == 0,
        "license_parity_ok": lic_parity,
        "contributing_ok": contrib_ok,
        "security_spdx_total": total,
        "security_spdx_covered": total - len(missing_spdx),
        "security_spdx_missing": missing_spdx[:20],
        "findings": findings,
    }


def check_standing_defaults(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []

    # 1. Firewall deny-inbound default
    fw_path = repo_root / "security" / "firewall" / "wcos_fw.py"
    fw_src = _read_regular_bytes(fw_path, "wcos_fw").decode("utf-8")
    fw_deny_inbound = "type filter hook input priority 0; policy drop;" in fw_src
    if not fw_deny_inbound:
        findings.append("firewall input chain default policy is not drop")

    # 2. DN-0005 scan-on-open off by default
    og_path = repo_root / "security" / "scanner-proto" / "wcos_open_gate.py"
    og_src = _read_regular_bytes(og_path, "wcos_open_gate").decode("utf-8")
    open_gate_default_off = bool(re.search(r"^\s*enabled\s*:\s*bool\s*=\s*False\b", og_src, re.MULTILINE))
    if not open_gate_default_off:
        findings.append("DN-0005 open-gate enabled default is not False")

    # 3. DN-0006 telemetry off by default
    sc_path = repo_root / "security" / "scanner-proto" / "security_center_status.py"
    sc_src = _read_regular_bytes(sc_path, "security_center_status").decode("utf-8")
    telemetry_default_off = '"telemetry_enabled": False' in sc_src
    if not telemetry_default_off:
        findings.append("DN-0006 telemetry_enabled default is not False")

    # 4. Empty official update server address
    uc_path = repo_root / "security" / "scanner-proto" / "wcos_update_check.py"
    uc_src = _read_regular_bytes(uc_path, "wcos_update_check").decode("utf-8")
    update_server_empty = bool(re.search(r'^OFFICIAL_SOURCE\s*=\s*""', uc_src, re.MULTILINE))
    if not update_server_empty:
        findings.append("wcos_update_check.OFFICIAL_SOURCE is not empty")

    # 5. Zero raw EICAR committed under security/
    eicar_sig = _eicar_bytes()
    eicar_hits: list[str] = []
    sec_root = repo_root / "security"
    for dirpath, dirnames, filenames in os.walk(str(sec_root)):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ("vendor", "__pycache__", "target", ".git")
        )
        for fn in sorted(filenames):
            full = Path(dirpath) / fn
            if full.is_symlink() or not full.is_file():
                continue
            try:
                if full.stat().st_size > 8 * 1024 * 1024:
                    continue
                data = full.read_bytes()
            except OSError:
                continue
            if eicar_sig in data:
                eicar_hits.append(str(full.relative_to(repo_root)))
    if eicar_hits:
        findings.append(f"raw EICAR signature found in: {', '.join(eicar_hits)}")

    return {
        "passed": len(findings) == 0,
        "firewall_deny_inbound": fw_deny_inbound,
        "open_gate_default_off": open_gate_default_off,
        "telemetry_default_off": telemetry_default_off,
        "update_server_empty": update_server_empty,
        "raw_eicar_hits": eicar_hits,
        "findings": findings,
    }


def check_opt_in_reports_and_offline_guarantees(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []

    # 1. compat_report.py: zero network imports + opt_in=False refusal + adversarial PII redaction
    cr_path = repo_root / "compat" / "apps" / "compat_report.py"
    cr_net = _find_network_imports(cr_path)
    if cr_net:
        findings.append(f"compat_report.py has forbidden network imports: {cr_net}")

    cr_mod = _load_py_module("wcos_audit_compat_report", cr_path)
    synth_tok = "".join(("sk_", "live_", "1234567890abcdef123456"))
    adversarial_note = (
        "Contact tester@example.org at /home/alice/secret.txt or C:\\Users\\bob\\notes.txt "
        "from 192.168.1.42 mac aa:bb:cc:dd:ee:ff uuid 12345678-1234-1234-1234-123456789abc "
        f"Bearer {synth_tok}"
    )
    preview = cr_mod.build_report_preview(
        app_id="7zip-7zr-26.06",
        app_version="26.06",
        wcos_version="0.1.0-preview",
        wine_version="10.0",
        observed_status="works",
        gpu_tier="unknown",
        comment=adversarial_note,
    )
    pii_findings = cr_mod.verify_report_privacy(preview)
    if pii_findings:
        findings.append(f"compat_report preview failed privacy check: {pii_findings}")
    redacted_comment = preview.get("comment", "")
    for leaked in (
        "tester@example.org",
        "/home/alice",
        "C:\\Users\\bob",
        "192.168.1.42",
        "aa:bb:cc:dd:ee:ff",
        "12345678-1234-1234-1234-123456789abc",
        synth_tok,
    ):
        if leaked.lower() in redacted_comment.lower():
            findings.append(f"compat_report leaked sensitive token: {leaked}")

    # Verify opt_in=False refuses export fail-closed
    opt_in_enforced = False
    with tempfile.TemporaryDirectory(prefix="wcos-audit-report-") as td:
        out_f = Path(td) / "report.json"
        try:
            cr_mod.export_opt_in_report(preview, out_f, opt_in=False)
        except Exception:
            opt_in_enforced = not out_f.exists()
        if not opt_in_enforced:
            findings.append("compat_report export did not fail closed when opt_in=False")

        # Verify opt_in=True writes 0600 and passes load_and_verify_report_file
        cr_mod.export_opt_in_report(preview, out_f, opt_in=True)
        mode = stat.S_IMODE(os.stat(out_f).st_mode)
        if mode != 0o600:
            findings.append(f"compat_report output mode is {oct(mode)}, expected 0o600")
        cr_mod.load_and_verify_report_file(out_f)

    # 2. shell/native/src/compat_report.rs offline + 0600 + opt-in check
    rs_cr_path = repo_root / "shell" / "native" / "src" / "compat_report.rs"
    rs_cr_src = _read_regular_bytes(rs_cr_path, "shell_compat_report").decode("utf-8")
    shell_cr_ok = (
        "std::net" not in rs_cr_src
        and "reqwest" not in rs_cr_src
        and "0o600" in rs_cr_src
        and "wcos-compat-report-v1" in rs_cr_src
    )
    if not shell_cr_ok:
        findings.append("shell/native/src/compat_report.rs failed offline/0600/schema check")

    # 3. tester_bundle.py: zero network imports + QUICKSTART.md / MANIFEST.sha256 offline round-trip
    tb_path = repo_root / "compat" / "apps" / "tester_bundle.py"
    tb_net = _find_network_imports(tb_path)
    if tb_net:
        findings.append(f"tester_bundle.py has forbidden network imports: {tb_net}")
    tb_mod = _load_py_module("wcos_audit_tester_bundle", tb_path)
    bundle_ok = False
    with tempfile.TemporaryDirectory(prefix="wcos-audit-bundle-") as td:
        bdir = Path(td) / "tester-bundle"
        tb_mod.stage_tester_bundle(bdir)
        res = tb_mod.verify_tester_bundle(bdir)
        qs_exists = (bdir / "QUICKSTART.md").is_file()
        mf_exists = (bdir / "MANIFEST.sha256").is_file()
        bundle_ok = bool(res.get("ok")) and qs_exists and mf_exists
    if not bundle_ok:
        findings.append("tester_bundle QUICKSTART.md / MANIFEST.sha256 offline verification failed")

    # 4. docs/shell/THEME_AUTHORING.md offline & clean-room guarantees
    theme_doc = repo_root / "docs" / "shell" / "THEME_AUTHORING.md"
    theme_text = _read_regular_bytes(theme_doc, "theme_authoring_doc").decode("utf-8")
    theme_urls = _URL_RE.findall(theme_text)
    theme_offline_ok = (
        len(theme_urls) == 0
        and "offline" in theme_text.lower()
        and "SPDX-License-Identifier: MPL-2.0" in theme_text
    )
    if not theme_offline_ok:
        findings.append(
            f"docs/shell/THEME_AUTHORING.md failed offline/clean-room check (urls={theme_urls})"
        )

    return {
        "passed": len(findings) == 0,
        "compat_report_net_imports": cr_net,
        "compat_report_opt_in_enforced": opt_in_enforced,
        "shell_compat_report_ok": shell_cr_ok,
        "tester_bundle_net_imports": tb_net,
        "tester_bundle_quickstart_manifest_ok": bundle_ok,
        "theme_authoring_offline_ok": theme_offline_ok,
        "findings": findings,
    }


def check_phase6_guides_and_scripts(repo_root: Path) -> dict[str, Any]:
    """Verify newly added Phase 6 guides and scripts stay offline, zero-URL, and SPDX-clean."""
    findings: list[str] = []

    guide_specs = [
        (
            "docs/compat/HOW_TO_REPORT_APP_COMPAT.md",
            ("offline", "wcos-compat-report-v1", "0600"),
        ),
        (
            "kernel/baseline/PHASE6_OLDER_HW_REPORT.md",
            ("-nic none", "phase6_constrained_tuning.py"),
        ),
        (
            "docs/shell/THEME_AUTHORING.md",
            ("offline", "SPDX-License-Identifier: MPL-2.0"),
        ),
    ]
    checked_guides: list[str] = []
    for rel, required_tokens in guide_specs:
        gpath = repo_root / rel
        if not gpath.is_file():
            findings.append(f"missing Phase 6 guide: {rel}")
            continue
        text = _read_regular_bytes(gpath, rel).decode("utf-8")
        urls = _URL_RE.findall(text)
        if urls:
            findings.append(f"{rel} contains forbidden URL tokens: {urls[:5]}")
        lower_text = text.lower()
        for tok in required_tokens:
            if tok.lower() not in lower_text:
                findings.append(f"{rel} missing required guarantee token: {tok!r}")
        checked_guides.append(rel)

    script_rel = "kernel/baseline/phase6_constrained_tuning.py"
    script_path = repo_root / script_rel
    script_net: list[str] = []
    script_spdx = False
    if not script_path.is_file():
        findings.append(f"missing Phase 6 script: {script_rel}")
    else:
        script_net = _find_network_imports(script_path)
        if script_net:
            findings.append(f"{script_rel} has forbidden network imports: {script_net}")
        head = _read_regular_bytes(script_path, script_rel)[:512].decode("utf-8", errors="replace")
        script_spdx = "SPDX-License-Identifier:" in head
        if not script_spdx:
            findings.append(f"{script_rel} missing SPDX-License-Identifier header")

    return {
        "passed": len(findings) == 0,
        "guides_checked": checked_guides,
        "phase6_tuning_script_spdx": script_spdx,
        "phase6_tuning_script_net_imports": script_net,
        "findings": findings,
    }



def check_third_party_license_inventory(repo_root: Path) -> dict[str, Any]:
    """Chain offline license_inventory.py and verify THIRD_PARTY_REDISTRIBUTION.md."""
    findings: list[str] = []
    inv_script = repo_root / "security" / "scanner-proto" / "license_inventory.py"
    inv_net: list[str] = []
    inv_doc: dict[str, Any] | None = None
    if not inv_script.is_file() or inv_script.is_symlink():
        findings.append("security/scanner-proto/license_inventory.py missing or symlink")
    else:
        inv_net = _find_network_imports(inv_script)
        if inv_net:
            findings.append(f"license_inventory.py has forbidden network imports: {inv_net}")
        li_mod = _load_py_module("wcos_audit_license_inventory", inv_script)
        inv_doc = li_mod.run_license_inventory(repo_root)
        if not inv_doc.get("passed"):
            for sec_name in ("vendored_crates", "bundled_notices"):
                sec = inv_doc.get("checks", {}).get(sec_name, {})
                for item in sec.get("findings", []):
                    findings.append(f"license_inventory.{sec_name}: {item}")

    redist_rel = "docs/security/THIRD_PARTY_REDISTRIBUTION.md"
    redist_path = repo_root / redist_rel
    redist_ok = False
    if not redist_path.is_file() or redist_path.is_symlink():
        findings.append(f"missing redistribution compliance note: {redist_rel}")
    else:
        rtxt = _read_regular_bytes(redist_path, redist_rel).decode("utf-8", errors="replace")
        required_redist_tokens = (
            "MPL-2.0",
            "GPL-2.0-only",
            "LGPL-2.1-or-later",
            "MIT",
            "Apache-2.0",
            "Linux kernel",
            "Wine",
            "GTK 4",
            "security/rust-verifier/vendor/",
            "shell/native/vendor/",
            "license_inventory.py",
        )
        missing_tokens = [tok for tok in required_redist_tokens if tok not in rtxt]
        redist_urls = _URL_RE.findall(rtxt)
        if missing_tokens:
            findings.append(f"{redist_rel} missing required tokens: {missing_tokens}")
        if redist_urls:
            findings.append(f"{redist_rel} contains forbidden URL tokens: {redist_urls[:5]}")
        if not missing_tokens and not redist_urls:
            redist_ok = True

    vc = (inv_doc or {}).get("checks", {}).get("vendored_crates", {})
    bn = (inv_doc or {}).get("checks", {}).get("bundled_notices", {})
    trees = vc.get("trees", {})
    return {
        "passed": len(findings) == 0,
        "total_vendored_crates": vc.get("total_vendored_crates", 0),
        "security_verifier_crates": trees.get("security-rust-verifier", {}).get("crate_count", 0),
        "shell_native_crates": trees.get("shell-native", {}).get("crate_count", 0),
        "bundled_notices_passed": bool(bn.get("passed", False)),
        "redistribution_doc_present": redist_ok,
        "public_release_human_review_still_required": bool(
            bn.get("public_release_human_review_still_required", True)
        ),
        "inventory_sha256": (inv_doc or {}).get("inventory_sha256", ""),
        "license_inventory_net_imports": inv_net,
        "findings": findings,
    }


def _scan_text_privacy_parity(
    rel_label: str,
    text: str,
    compiled_patterns: list[tuple[str, re.Pattern[str]]],
) -> list[str]:
    """Return secret-free findings for privacy_lint patterns or concrete local user paths."""
    hits: list[str] = []
    for label, rx in compiled_patterns:
        if rx.search(text):
            hits.append(f"{rel_label}: matched privacy_lint pattern [{label}]")
    if _LOCAL_USER_PATH_RE.search(text):
        hits.append(f"{rel_label}: matched concrete local user path")
    return hits


def check_release_privacy_parity(
    repo_root: Path,
    *,
    staged_bundle_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify tester-bundle and Phase 6 release docs match privacy_lint with zero path/name leaks."""
    findings: list[str] = []
    pl_script = repo_root / "testing" / "privacy" / "privacy_lint.py"
    patterns_file = repo_root / "testing" / "privacy" / "patterns.txt"
    compiled_patterns: list[tuple[str, re.Pattern[str]]] = []

    if not pl_script.is_file() or pl_script.is_symlink():
        findings.append("testing/privacy/privacy_lint.py missing or symlink")
    elif not patterns_file.is_file() or patterns_file.is_symlink():
        findings.append("testing/privacy/patterns.txt missing or symlink")
    else:
        pl_mod = _load_py_module("wcos_audit_privacy_lint", pl_script)
        for label, pat in pl_mod.load_patterns(patterns_file):
            compiled_patterns.append((label, re.compile(pat, re.I)))

    docs_scanned: list[str] = []
    for rel in PHASE6_RELEASE_DOCS:
        p = repo_root / rel
        if not p.is_file() or p.is_symlink():
            findings.append(f"missing Phase 6 release doc: {rel}")
            continue
        text = _read_regular_bytes(p, rel).decode("utf-8", errors="replace")
        findings.extend(_scan_text_privacy_parity(rel, text, compiled_patterns))
        docs_scanned.append(rel)

    bundle_files_scanned: list[str] = []
    if staged_bundle_dir is not None:
        bdir = staged_bundle_dir
        if not bdir.is_dir() or bdir.is_symlink():
            findings.append(f"invalid staged_bundle_dir: {bdir}")
        else:
            for child in sorted(bdir.iterdir()):
                if child.name == "__pycache__" and child.is_dir() and not child.is_symlink():
                    continue
                if child.is_symlink() or not child.is_file():
                    findings.append(f"tester-bundle entry is not a regular file: {child.name}")
                    continue
                btxt = _read_regular_bytes(child, f"tester-bundle/{child.name}").decode(
                    "utf-8", errors="replace"
                )
                findings.extend(
                    _scan_text_privacy_parity(
                        f"tester-bundle/{child.name}", btxt, compiled_patterns
                    )
                )
                bundle_files_scanned.append(child.name)
    else:
        tb_script = repo_root / "compat" / "apps" / "tester_bundle.py"
        if not tb_script.is_file() or tb_script.is_symlink():
            findings.append("compat/apps/tester_bundle.py missing or symlink")
        else:
            tb_mod = _load_py_module("wcos_audit_tester_bundle_privacy", tb_script)
            with tempfile.TemporaryDirectory(prefix="wcos-audit-tb-priv-") as td:
                bdir = Path(td)
                tb_mod.stage_tester_bundle(bdir)
                ver = tb_mod.verify_tester_bundle(bdir)
                if not ver.get("ok"):
                    findings.append(f"staged tester-bundle failed verify: {ver.get('errors')}")
                for child in sorted(bdir.iterdir()):
                    if child.name == "__pycache__" and child.is_dir() and not child.is_symlink():
                        continue
                    if child.is_symlink() or not child.is_file():
                        findings.append(f"tester-bundle entry is not a regular file: {child.name}")
                        continue
                    btxt = _read_regular_bytes(child, f"tester-bundle/{child.name}").decode(
                        "utf-8", errors="replace"
                    )
                    findings.extend(
                        _scan_text_privacy_parity(
                            f"tester-bundle/{child.name}", btxt, compiled_patterns
                        )
                    )
                    bundle_files_scanned.append(child.name)

    return {
        "passed": len(findings) == 0,
        "privacy_pattern_count": len(compiled_patterns),
        "release_docs_scanned": docs_scanned,
        "tester_bundle_files_scanned": bundle_files_scanned,
        "findings": findings,
    }


def check_secret_leak_audit(repo_root: Path) -> dict[str, Any]:
    """Chain offline secret_leak_audit.py ahead of full gitleaks CI scan."""
    findings: list[str] = []
    sla_script = repo_root / "security" / "scanner-proto" / "secret_leak_audit.py"
    sla_net: list[str] = []
    sla_doc: dict[str, Any] | None = None
    if not sla_script.is_file() or sla_script.is_symlink():
        findings.append("security/scanner-proto/secret_leak_audit.py missing or symlink")
    else:
        sla_net = _find_network_imports(sla_script)
        if sla_net:
            findings.append(f"secret_leak_audit.py has forbidden network imports: {sla_net}")
        sla_mod = _load_py_module("wcos_audit_secret_leak", sla_script)
        sla_doc = sla_mod.run_secret_leak_audit(repo_root)
        if not sla_doc.get("passed"):
            findings.extend(sla_doc.get("findings", []))

    return {
        "passed": len(findings) == 0,
        "rules_count": (sla_doc or {}).get("rules_count", 0),
        "release_docs_scanned": len((sla_doc or {}).get("release_docs_scanned", [])),
        "runtime_scripts_scanned": (sla_doc or {}).get("runtime_scripts_scanned_count", 0),
        "tester_bundle_files_scanned": len((sla_doc or {}).get("tester_bundle_files_scanned", [])),
        "gitleaks_full_history_scan_still_required": bool(
            (sla_doc or {}).get("gitleaks_full_history_scan_still_required", True)
        ),
        "secret_audit_sha256": (sla_doc or {}).get("audit_sha256", ""),
        "secret_leak_audit_net_imports": sla_net,
        "findings": findings,
    }

def check_source_offer_audit(repo_root: Path) -> dict[str, Any]:
    """Run offline source_offer_audit.py (GPL/LGPL corresponding-source & dynamic-linking Gate #2)."""
    findings: list[str] = []
    soa_script = repo_root / "security" / "scanner-proto" / "source_offer_audit.py"
    soa_net: list[str] = []
    soa_doc: dict[str, Any] | None = None
    if not soa_script.is_file() or soa_script.is_symlink():
        findings.append("security/scanner-proto/source_offer_audit.py missing or symlink")
    else:
        soa_net = _find_network_imports(soa_script)
        if soa_net:
            findings.append(f"source_offer_audit.py has forbidden network imports: {soa_net}")
        soa_mod = _load_py_module("wcos_audit_source_offer", soa_script)
        soa_doc = soa_mod.run_source_offer_audit(repo_root)
        if not soa_doc.get("passed"):
            findings.extend(soa_doc.get("findings", []))

    return {
        "passed": len(findings) == 0,
        "schema": (soa_doc or {}).get("schema", ""),
        "public_release_human_review_still_required": bool(
            (soa_doc or {}).get("public_release_human_review_still_required", True)
        ),
        "source_offer_bundle_packaged": bool(
            (soa_doc or {}).get("source_offer_bundle_packaged", False)
        ),
        "checklist_sha256": ((soa_doc or {}).get("legal_review_checklist") or {}).get(
            "checklist_sha256", ""
        ),
        "source_offer_audit_sha256": (soa_doc or {}).get("audit_sha256", ""),
        "source_offer_audit_net_imports": soa_net,
        "findings": findings,
    }


def check_host_security_env(repo_root: Path) -> dict[str, Any]:
    """Run offline security_env_preflight.py and verify zero network imports (fail-closed)."""
    findings: list[str] = []
    env_path = repo_root / "security" / "scanner-proto" / "security_env_preflight.py"
    env_net: list[str] = []
    env_doc: dict[str, Any] | None = None
    if not env_path.is_file() or env_path.is_symlink():
        findings.append("security/scanner-proto/security_env_preflight.py missing or symlinked")
    else:
        env_net = _find_network_imports(env_path)
        if env_net:
            findings.append(f"security_env_preflight.py has forbidden network imports: {env_net}")
        env_mod = _load_py_module("wcos_audit_security_env_preflight", env_path)
        env_doc = env_mod.run_security_env_preflight(repo_root)
        if not env_doc.get("passed"):
            for item in env_doc.get("remediation", []):
                findings.append(
                    f"host_env:{item.get('check', 'unknown')}: {item.get('error', 'failed')} | fix: {item.get('hint', '')}"
                )
            if not env_doc.get("remediation"):
                findings.append("security_env_preflight reported passed=False")

    return {
        "passed": len(findings) == 0,
        "schema": (env_doc or {}).get("schema", ""),
        "failing_checks": list((env_doc or {}).get("failing_checks", [])),
        "remediation": list((env_doc or {}).get("remediation", [])),
        "checks": (env_doc or {}).get("checks", {}),
        "optional_tools": (env_doc or {}).get("optional_tools", {}),
        "host_env_preflight_net_imports": env_net,
        "findings": findings,
    }


def run_release_security_audit(
    repo_root: Path,
    *,
    iso_path: Path | None = None,
    sha256_path: Path | None = None,
    sig_path: Path | None = None,
    keys_dir: Path | None = None,
    require_signature: bool = False,
    require_authenticode: bool = False,
    check_host_env: bool = False,
    out_path: Path | None = None,
) -> dict[str, Any]:
    _check_safe_path(repo_root, "repo_root")
    if not repo_root.is_dir():
        raise ReleaseAuditError("repo_root", f"not an existing directory: {_scrub_user_path(repo_root)}")
    if iso_path is not None:
        _check_safe_path(iso_path, "iso_path")
    if sha256_path is not None:
        _check_safe_path(sha256_path, "sha256_path")
    if sig_path is not None:
        _check_safe_path(sig_path, "sig_path")
    if keys_dir is not None:
        _check_safe_path(keys_dir, "keys_dir")
    if out_path is not None:
        _check_safe_path(out_path, "out_path")
    repo_root = repo_root.resolve()
    lic_spdx = check_license_and_spdx(repo_root)
    defaults = check_standing_defaults(repo_root)
    opt_in = check_opt_in_reports_and_offline_guarantees(repo_root)
    p6_guides = check_phase6_guides_and_scripts(repo_root)
    lic_inv = check_third_party_license_inventory(repo_root)
    priv_par = check_release_privacy_parity(repo_root)
    sec_leak = check_secret_leak_audit(repo_root)
    src_offer = check_source_offer_audit(repo_root)

    checks: dict[str, Any] = {
        "license_and_spdx": lic_spdx,
        "standing_defaults": defaults,
        "opt_in_reports_and_offline": opt_in,
        "phase6_guides_and_scripts": p6_guides,
        "third_party_license_inventory": lic_inv,
        "release_privacy_parity": priv_par,
        "secret_leak_audit": sec_leak,
        "source_offer_audit": src_offer,
    }

    if iso_path is not None:
        p5_path = repo_root / "security" / "scanner-proto" / "phase5_security_verify.py"
        p5_mod = _load_py_module("wcos_audit_phase5_verify", p5_path)
        loaded_keys = (
            p5_mod.defs.load_keys(str(keys_dir))
            if keys_dir is not None
            else None
        )
        iso_rec = p5_mod.verify_live_iso_artifact(
            str(iso_path),
            sha256_path=str(sha256_path) if sha256_path else None,
            sig_path=str(sig_path) if sig_path else None,
            keys=loaded_keys,
            require_signature=require_signature,
            require_authenticode=require_authenticode,
        )
        checks["live_iso"] = {
            "passed": True,
            "iso_name": iso_rec["iso_name"],
            "iso_sha256": iso_rec["iso_sha256"],
            "iso_size_bytes": iso_rec["iso_size_bytes"],
            "efi_binary_count": len(iso_rec["efi_binaries"]),
            "all_efi_authenticode_present": iso_rec["all_efi_authenticode_present"],
            "signature_verified": iso_rec["signature_verified"],
            "signing_key_id": iso_rec.get("signing_key_id"),
            "receipt_sha256": iso_rec["receipt_sha256"],
        }

    if check_host_env:
        checks["host_security_env"] = check_host_security_env(repo_root)

    all_passed = all(c["passed"] for c in checks.values())
    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "passed": all_passed,
        "checks": checks,
    }
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    doc["audit_sha256"] = hashlib.sha256(canonical).hexdigest()

    if out_path is not None:
        _atomic_write_0600_json(out_path, doc)

    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Phase 6 release-readiness security & privacy audit"
    )
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory",
    )
    ap.add_argument("--iso", default=None, help="Optional Live ISO path to verify")
    ap.add_argument("--sha256", default=None, help="Optional .sha256 sidecar path")
    ap.add_argument("--sig", default=None, help="Optional detached Ed25519 .sig path")
    ap.add_argument("--keys", default=None, help="Optional trusted Ed25519 public keys dir")
    ap.add_argument("--require-signature", action="store_true")
    ap.add_argument("--require-authenticode", action="store_true")
    ap.add_argument(
        "--check-host-env",
        action="store_true",
        help="Also run offline host security-environment dependency preflight (fail-closed)",
    )
    ap.add_argument("--out", default=None, help="Optional atomic 0600 JSON output path")
    ap.add_argument("--json", action="store_true")
    os.umask(0o077)
    args = ap.parse_args(argv)

    try:
        doc = run_release_security_audit(
            _parse_cli_path(args.repo_root, "repo_root"),
            iso_path=_parse_cli_path(args.iso, "iso_path") if args.iso is not None else None,
            sha256_path=_parse_cli_path(args.sha256, "sha256_path") if args.sha256 is not None else None,
            sig_path=_parse_cli_path(args.sig, "sig_path") if args.sig is not None else None,
            keys_dir=_parse_cli_path(args.keys, "keys_dir") if args.keys is not None else None,
            require_signature=args.require_signature,
            require_authenticode=args.require_authenticode,
            check_host_env=args.check_host_env,
            out_path=_parse_cli_path(args.out, "output_path") if args.out is not None else None,
        )
    except Exception as exc:
        msg = _scrub_user_path(exc)
        print(f"PHASE6-RELEASE-SECURITY-AUDIT: FAIL ({msg})", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
    else:
        status = "PASS" if doc["passed"] else "FAIL"
        iso_note = ""
        if "live_iso" in doc["checks"]:
            li = doc["checks"]["live_iso"]
            iso_note = (
                f", iso={li['iso_sha256'][:16]}..."
                f", authenticode={li['all_efi_authenticode_present']}"
                f", sig={li['signature_verified']}"
            )
        spdx = doc["checks"]["license_and_spdx"]
        inv = doc["checks"]["third_party_license_inventory"]
        print(
            f"PHASE6-RELEASE-SECURITY-AUDIT: {status} "
            f"(spdx={spdx['security_spdx_covered']}/{spdx['security_spdx_total']}, "
            f"crates={inv['total_vendored_crates']}, "
            f"defaults={doc['checks']['standing_defaults']['passed']}, "
            f"opt_in_offline={doc['checks']['opt_in_reports_and_offline']['passed']}"
            f"{(', host_env=' + str(doc['checks']['host_security_env']['passed'])) if 'host_security_env' in doc['checks'] else ''}"
            f"{iso_note}, audit={doc['audit_sha256'][:16]}...)"
        )
        if "host_security_env" in doc["checks"] and not doc["checks"]["host_security_env"]["passed"]:
            for item in doc["checks"]["host_security_env"].get("remediation", []):
                print(
                    f"  - {item.get('check', 'unknown')}: {item.get('error', '')} | fix: {item.get('hint', '')}",
                    file=sys.stderr,
                )
    return 0 if doc["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
