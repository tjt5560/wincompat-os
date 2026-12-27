#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline GPL/LGPL corresponding-source & dynamic-linking audit for WCOS Public Release Gate #2.

Zero network imports, fail-closed file handling (O_NOFOLLOW + S_ISREG, refusing
symlinks and /dev, /proc, /sys), atomic 0600 JSON output for both:
  - ``wcos-phase6-source-offer-audit-v1`` (full audit report)
  - ``wcos-phase6-legal-review-checklist-v1`` (machine-readable legal-review checklist artifact)

Validates the redistribution obligations documented in
``docs/security/THIRD_PARTY_REDISTRIBUTION.md`` for:
  - Linux kernel (``GPL-2.0-only``)
  - Wine (``LGPL-2.1-or-later``)
  - GTK 4 (``LGPL-2.1-or-later``)
"""

from __future__ import annotations

import argparse
import errno
import hashlib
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

SCHEMA = "wcos-phase6-source-offer-audit-v1"
CHECKLIST_SCHEMA = "wcos-phase6-legal-review-checklist-v1"
MAX_FILE_BYTES = 2 * 1024 * 1024
UNSAFE_PREFIXES = ("/dev/", "/proc/", "/sys/")
MIN_WRITTEN_OFFER_YEARS = 3
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_COPYLEFT_COMPONENTS: tuple[dict[str, Any], ...] = (
    {
        "component": "linux-kernel",
        "display_name": "Linux kernel",
        "spdx": "GPL-2.0-only",
        "expected_linkage": "standalone-kernel-image-and-modules",
        "doc_tokens": ("Linux kernel", "GPL-2.0-only", "3-year written offer", ".config"),
    },
    {
        "component": "wine",
        "display_name": "Wine",
        "spdx": "LGPL-2.1-or-later",
        "expected_linkage": "dynamic-out-of-process-shared-libraries",
        "doc_tokens": ("Wine", "LGPL-2.1-or-later", "dynamically linked", "written offer"),
    },
    {
        "component": "gtk4",
        "display_name": "GTK 4",
        "spdx": "LGPL-2.1-or-later",
        "expected_linkage": "dynamic-shared-library",
        "doc_tokens": ("GTK 4", "LGPL-2.1-or-later", "dynamically linked", "relink"),
    },
)

_FORBIDDEN_GTK_STATIC_RE = re.compile(
    r"""(?:static(?:\+[^=\s"']+)?=(?:gtk4?(?:-layer-shell)?|gtk-4|gdk-4)|\+crt-static)""",
    re.IGNORECASE,
)
_FORBIDDEN_WINE_STATIC_RE = re.compile(
    r"(?:libwine\.a|-l\s*:?libwine\.a|-Wl,-Bstatic[^\n]*-lwine)",
    re.IGNORECASE,
)

_PII_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


class SourceOfferAuditError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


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
                nxt = re.sub(
                    r"%(?:[uU]00)?([0-9A-Fa-f]{2})",
                    lambda hm: chr(int(hm.group(1), 16))
                    if 0x21 <= int(hm.group(1), 16) <= 0x7E
                    else hm.group(0),
                    dec,
                )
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


def _parse_cli_path(raw: str | Path, label: str) -> Path:
    s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(s, str) or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise SourceOfferAuditError(label, "empty, whitespace-only, or control-char path")
    return Path(s)


def _check_safe_path(path: Path, label: str) -> None:
    s = os.fspath(path)
    if not s or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise SourceOfferAuditError(label, "empty or control-char path")
    norm = os.path.normpath(os.path.abspath(s))
    for pfx in UNSAFE_PREFIXES:
        if norm == pfx.rstrip("/") or norm.startswith(pfx):
            raise SourceOfferAuditError(label, f"refusing special filesystem path: {_scrub_user_path(norm)}")


def _assert_no_symlink_ancestors(path: Path, label: str) -> None:
    cur = os.path.abspath(os.fspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return
            cur = parent
            continue
        except OSError as exc:
            raise SourceOfferAuditError(
                "io", f"cannot inspect {label} ({_scrub_user_path(cur)}): {_scrub_user_path(exc)}"
            ) from None
        if stat.S_ISLNK(st.st_mode):
            raise SourceOfferAuditError(label, f"refusing symlink ancestor: {_scrub_user_path(cur)}")
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return
        cur = parent


def _read_regular_bytes(path: Path, label: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    _check_safe_path(path, label)
    _assert_no_symlink_ancestors(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SourceOfferAuditError(label, f"refusing symlink: {_scrub_user_path(path)}") from None
        raise SourceOfferAuditError(
            "io", f"cannot open {label} ({_scrub_user_path(path)}): {_scrub_user_path(exc)}"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SourceOfferAuditError(label, f"not a regular file: {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise SourceOfferAuditError(
                label, f"file exceeds {max_bytes} bytes: {_scrub_user_path(path)}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SourceOfferAuditError(
                    label, f"file grew past {max_bytes} bytes: {_scrub_user_path(path)}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_regular_text(path: Path, label: str, max_bytes: int = MAX_FILE_BYTES) -> str:
    raw = _read_regular_bytes(path, label, max_bytes=max_bytes)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceOfferAuditError(
            label, f"invalid UTF-8 in {_scrub_user_path(path)}: {_scrub_user_path(exc)}"
        ) from None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_0600_json(out_path: Path, payload: dict[str, Any]) -> None:
    _check_safe_path(out_path, "out_path")
    _assert_no_symlink_ancestors(out_path, "out_path")
    if out_path.exists() or out_path.is_symlink():
        st = os.lstat(os.fspath(out_path))
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SourceOfferAuditError(
                "out_path", f"refusing symlink or non-regular output path: {_scrub_user_path(out_path)}"
            )
    parent = out_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{out_path.name}.{secrets.token_hex(4)}.",
        dir=os.fspath(parent),
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, os.fspath(out_path))
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _check_redistribution_doc(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    rel = "docs/security/THIRD_PARTY_REDISTRIBUTION.md"
    doc_path = repo_root / rel
    doc_sha256 = ""
    components_found: list[str] = []
    if not doc_path.is_file() or doc_path.is_symlink():
        findings.append(f"{rel} missing or symlinked")
    else:
        raw = _read_regular_bytes(doc_path, "redistribution_doc")
        doc_sha256 = _sha256_bytes(raw)
        txt = raw.decode("utf-8")
        for spec in REQUIRED_COPYLEFT_COMPONENTS:
            missing = [tok for tok in spec["doc_tokens"] if tok not in txt]
            if missing:
                findings.append(
                    f"{rel} missing required {spec['component']} redistribution tokens: {missing}"
                )
            else:
                components_found.append(spec["component"])
        if '"public_release_human_review_still_required": true' not in txt:
            findings.append(f'{rel} missing honest "public_release_human_review_still_required": true marker')
    return {
        "passed": len(findings) == 0,
        "path": rel,
        "sha256": doc_sha256,
        "components_documented": components_found,
        "findings": findings,
    }


def _check_linux_kernel(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    cfg_rel = "kernel/config/wcos.config"
    build_rel = "kernel/boot/build-kernel.sh"
    cfg_path = repo_root / cfg_rel
    build_path = repo_root / build_rel
    cfg_sha256 = ""
    build_sha256 = ""
    localversion = ""
    ikconfig_enabled = False
    ikconfig_proc_enabled = False

    if not cfg_path.is_file() or cfg_path.is_symlink():
        findings.append(f"{cfg_rel} missing or symlinked")
    else:
        raw = _read_regular_bytes(cfg_path, "kernel_config")
        cfg_sha256 = _sha256_bytes(raw)
        txt = raw.decode("utf-8")
        m = re.search(r'^CONFIG_LOCALVERSION="([^"]+)"\s*$', txt, re.MULTILINE)
        if m:
            localversion = m.group(1)
        else:
            findings.append(f"{cfg_rel} missing pinned CONFIG_LOCALVERSION")
        ikconfig_enabled = bool(re.search(r"^CONFIG_IKCONFIG=y\s*$", txt, re.MULTILINE))
        ikconfig_proc_enabled = bool(re.search(r"^CONFIG_IKCONFIG_PROC=y\s*$", txt, re.MULTILINE))
        if not (ikconfig_enabled and ikconfig_proc_enabled):
            findings.append(
                f"{cfg_rel} must enable CONFIG_IKCONFIG=y and CONFIG_IKCONFIG_PROC=y for exact .config reproducibility"
            )

    if not build_path.is_file() or build_path.is_symlink():
        findings.append(f"{build_rel} missing or symlinked")
    else:
        build_raw = _read_regular_bytes(build_path, "kernel_build_script")
        build_sha256 = _sha256_bytes(build_raw)

    return {
        "component": "linux-kernel",
        "spdx": "GPL-2.0-only",
        "passed": len(findings) == 0,
        "linkage": "standalone-kernel-image-and-modules",
        "config_path": cfg_rel,
        "config_sha256": cfg_sha256,
        "build_script_path": build_rel,
        "build_script_sha256": build_sha256,
        "localversion": localversion,
        "ikconfig_enabled": ikconfig_enabled,
        "ikconfig_proc_enabled": ikconfig_proc_enabled,
        "findings": findings,
    }


def _check_wine(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    doc_rel = "docs/compat/WINE_INTEGRATION.md"
    verify_rel = "kernel/preview/verify-preview-release.sh"
    peloader_mk_rel = "compat/peloader/Makefile"
    doc_path = repo_root / doc_rel
    verify_path = repo_root / verify_rel
    mk_path = repo_root / peloader_mk_rel
    doc_sha256 = ""
    wine_feature_pin = ""
    static_violations: list[str] = []

    if not doc_path.is_file() or doc_path.is_symlink():
        findings.append(f"{doc_rel} missing or symlinked")
    else:
        raw = _read_regular_bytes(doc_path, "wine_integration_doc")
        doc_sha256 = _sha256_bytes(raw)
        txt = raw.decode("utf-8")
        for tok in ("LGPL-2.1-or-later", "COPYING.LIB", "shared libraries", "No additional restrictions"):
            if tok not in txt:
                findings.append(f"{doc_rel} missing LGPL obligation token: {tok!r}")

    if not verify_path.is_file() or verify_path.is_symlink():
        findings.append(f"{verify_rel} missing or symlinked")
    else:
        vtxt = _read_regular_text(verify_path, "preview_verify_script")
        m = re.search(r'"(wine-\d+)"', vtxt)
        if m:
            wine_feature_pin = m.group(1)
        else:
            findings.append(f"{verify_rel} missing pinned wine-<major> feature assertion")

    if not mk_path.is_file() or mk_path.is_symlink():
        findings.append(f"{peloader_mk_rel} missing or symlinked")
    else:
        mk_txt = _read_regular_text(mk_path, "peloader_makefile")
        if _FORBIDDEN_WINE_STATIC_RE.search(mk_txt):
            static_violations.append(peloader_mk_rel)
            findings.append(f"{peloader_mk_rel} statically links libwine (violates LGPL-2.1 dynamic boundary)")

    return {
        "component": "wine",
        "spdx": "LGPL-2.1-or-later",
        "passed": len(findings) == 0,
        "linkage": "dynamic-out-of-process-shared-libraries",
        "dynamic_linking_ok": len(static_violations) == 0,
        "static_violations": static_violations,
        "integration_doc_path": doc_rel,
        "integration_doc_sha256": doc_sha256,
        "pinned_feature_series": wine_feature_pin,
        "findings": findings,
    }


def _check_gtk4(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    cargo_toml_rel = "shell/native/Cargo.toml"
    cargo_lock_rel = "shell/native/Cargo.lock"
    cargo_cfg_rel = "shell/native/.cargo/config.toml"
    cargo_toml_path = repo_root / cargo_toml_rel
    cargo_lock_path = repo_root / cargo_lock_rel
    cargo_cfg_path = repo_root / cargo_cfg_rel

    pinned_crates: dict[str, dict[str, str]] = {}
    dylib_flags: list[str] = []
    static_violations: list[str] = []

    if not cargo_toml_path.is_file() or cargo_toml_path.is_symlink():
        findings.append(f"{cargo_toml_rel} missing or symlinked")
    else:
        toml_txt = _read_regular_text(cargo_toml_path, "shell_cargo_toml")
        if _FORBIDDEN_GTK_STATIC_RE.search(toml_txt):
            static_violations.append(cargo_toml_rel)
            findings.append(f"{cargo_toml_rel} contains forbidden static GTK 4 linkage directive")
        try:
            parsed = tomllib.loads(toml_txt)
        except Exception as exc:
            findings.append(f"{cargo_toml_rel} invalid TOML: {_scrub_user_path(exc)}")
            parsed = {}
        deps = parsed.get("dependencies", {}) if isinstance(parsed, dict) else {}
        for crate in ("gtk4", "gtk4-layer-shell", "gdk4-wayland"):
            val = deps.get(crate)
            ver = val.get("version", "") if isinstance(val, dict) else (val if isinstance(val, str) else "")
            if not isinstance(ver, str) or not ver.startswith("="):
                findings.append(
                    f"{cargo_toml_rel} must exact-pin {crate} with '=x.y.z' (found {ver!r})"
                )
            else:
                pinned_crates[crate] = {"declared": ver, "locked_version": "", "locked_checksum": ""}

    if not cargo_lock_path.is_file() or cargo_lock_path.is_symlink():
        findings.append(f"{cargo_lock_rel} missing or symlinked")
    else:
        lock_txt = _read_regular_text(cargo_lock_path, "shell_cargo_lock")
        try:
            lock_data = tomllib.loads(lock_txt)
        except Exception as exc:
            findings.append(f"{cargo_lock_rel} invalid TOML: {_scrub_user_path(exc)}")
            lock_data = {}
        pkgs = lock_data.get("package", []) if isinstance(lock_data, dict) else []
        by_name = {
            p.get("name"): p for p in pkgs if isinstance(p, dict) and isinstance(p.get("name"), str)
        }
        for crate, info in pinned_crates.items():
            pkg = by_name.get(crate)
            if not pkg:
                findings.append(f"{cargo_lock_rel} missing locked package entry for {crate}")
                continue
            lver = str(pkg.get("version", ""))
            lchk = str(pkg.get("checksum", ""))
            info["locked_version"] = lver
            info["locked_checksum"] = lchk
            if info["declared"] != f"={lver}":
                findings.append(
                    f"{crate} version mismatch: Cargo.toml={info['declared']} vs Cargo.lock={lver}"
                )
            if not SHA256_HEX_RE.match(lchk):
                findings.append(f"{crate} missing valid SHA-256 checksum in {cargo_lock_rel}")

    if not cargo_cfg_path.is_file() or cargo_cfg_path.is_symlink():
        findings.append(f"{cargo_cfg_rel} missing or symlinked")
    else:
        cfg_txt = _read_regular_text(cargo_cfg_path, "shell_cargo_config")
        if _FORBIDDEN_GTK_STATIC_RE.search(cfg_txt):
            static_violations.append(cargo_cfg_rel)
            findings.append(f"{cargo_cfg_rel} contains forbidden static GTK 4 linkage directive")
        try:
            cfg_data = tomllib.loads(cfg_txt)
        except Exception as exc:
            findings.append(f"{cargo_cfg_rel} invalid TOML: {_scrub_user_path(exc)}")
            cfg_data = {}
        build_sec = cfg_data.get("build", {}) if isinstance(cfg_data, dict) else {}
        rustflags = build_sec.get("rustflags", []) if isinstance(build_sec, dict) else []
        if isinstance(rustflags, list):
            for fl in rustflags:
                if isinstance(fl, str) and "dylib=" in fl:
                    dylib_flags.append(fl)
        if not any("dylib=gtk4-layer-shell" in f for f in dylib_flags):
            findings.append(
                f"{cargo_cfg_rel} missing explicit dynamic linkage flag 'dylib=gtk4-layer-shell'"
            )

    return {
        "component": "gtk4",
        "spdx": "LGPL-2.1-or-later",
        "passed": len(findings) == 0,
        "linkage": "dynamic-shared-library",
        "dynamic_linking_ok": len(static_violations) == 0 and bool(dylib_flags),
        "dylib_flags": dylib_flags,
        "static_violations": static_violations,
        "pinned_crates": pinned_crates,
        "findings": findings,
    }


def _validate_source_offer_manifest(
    manifest_path: Path, linux_config_sha256: str
) -> dict[str, Any]:
    findings: list[str] = []
    raw = _read_regular_bytes(manifest_path, "source_offer_manifest")
    manifest_sha256 = _sha256_bytes(raw)
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SourceOfferAuditError(
            "source_offer_manifest", f"invalid JSON: {_scrub_user_path(exc)}"
        ) from None
    if not isinstance(data, dict):
        raise SourceOfferAuditError("source_offer_manifest", "top-level JSON value must be an object")

    entries = data.get("components")
    if not isinstance(entries, dict):
        findings.append("source-offer manifest missing 'components' object")
        entries = {}

    validated: dict[str, dict[str, Any]] = {}
    for spec in REQUIRED_COPYLEFT_COMPONENTS:
        comp = spec["component"]
        rec = entries.get(comp)
        if not isinstance(rec, dict):
            findings.append(f"source-offer manifest missing component entry: {comp}")
            continue
        spdx = rec.get("spdx")
        ver = rec.get("version")
        url = rec.get("upstream_url")
        tar_sha = rec.get("source_tarball_sha256")
        offer_years = rec.get("written_offer_valid_years")
        if spdx != spec["spdx"]:
            findings.append(f"{comp}: expected spdx={spec['spdx']!r}, got {spdx!r}")
        if not isinstance(ver, str) or not ver.strip():
            findings.append(f"{comp}: missing non-empty pinned 'version'")
        if not isinstance(url, str) or not url.startswith("https://"):
            findings.append(f"{comp}: 'upstream_url' must be an https:// URL")
        has_tarball = isinstance(tar_sha, str) and bool(SHA256_HEX_RE.match(tar_sha))
        has_offer = (
            isinstance(offer_years, int)
            and not isinstance(offer_years, bool)
            and offer_years >= MIN_WRITTEN_OFFER_YEARS
        )
        if not (has_tarball or has_offer):
            findings.append(
                f"{comp}: must provide valid 64-hex 'source_tarball_sha256' or 'written_offer_valid_years' >= {MIN_WRITTEN_OFFER_YEARS}"
            )
        if comp == "linux-kernel":
            m_cfg = rec.get("config_sha256")
            if not isinstance(m_cfg, str) or m_cfg != linux_config_sha256:
                findings.append(
                    f"linux-kernel: manifest config_sha256 does not match kernel/config/wcos.config ({linux_config_sha256[:16]}...)"
                )
        validated[comp] = {
            "version": ver if isinstance(ver, str) else "",
            "spdx": spdx if isinstance(spdx, str) else "",
            "has_source_tarball_sha256": has_tarball,
            "has_valid_written_offer": has_offer,
        }

    return {
        "provided": True,
        "passed": len(findings) == 0,
        "manifest_sha256": manifest_sha256,
        "components": validated,
        "findings": findings,
    }


def _build_legal_review_checklist(
    redist_doc: dict[str, Any],
    linux_info: dict[str, Any],
    wine_info: dict[str, Any],
    gtk4_info: dict[str, Any],
    manifest_info: dict[str, Any],
) -> dict[str, Any]:
    items: list[dict[str, Any]] = [
        {
            "id": "GATE2-DOC-01",
            "component": "all-copyleft",
            "spdx": "GPL-2.0-only / LGPL-2.1-or-later",
            "category": "metadata",
            "automated_check_passed": redist_doc["passed"],
            "human_signoff_required": False,
            "status": "PASS" if redist_doc["passed"] else "FAIL",
            "evidence": f"{redist_doc['path']} sha256={redist_doc['sha256'][:16]}",
            "remediation": "" if redist_doc["passed"] else "; ".join(redist_doc["findings"]),
        },
        {
            "id": "GATE2-LINUX-01",
            "component": "linux-kernel",
            "spdx": "GPL-2.0-only",
            "category": "metadata",
            "automated_check_passed": linux_info["passed"],
            "human_signoff_required": False,
            "status": "PASS" if linux_info["passed"] else "FAIL",
            "evidence": f"wcos.config sha256={linux_info['config_sha256'][:16]} localversion={linux_info['localversion']}",
            "remediation": "" if linux_info["passed"] else "; ".join(linux_info["findings"]),
        },
        {
            "id": "GATE2-WINE-01",
            "component": "wine",
            "spdx": "LGPL-2.1-or-later",
            "category": "dynamic_linking",
            "automated_check_passed": wine_info["passed"],
            "human_signoff_required": False,
            "status": "PASS" if wine_info["passed"] else "FAIL",
            "evidence": f"series={wine_info['pinned_feature_series']} dynamic_linking_ok={wine_info['dynamic_linking_ok']}",
            "remediation": "" if wine_info["passed"] else "; ".join(wine_info["findings"]),
        },
        {
            "id": "GATE2-GTK4-01",
            "component": "gtk4",
            "spdx": "LGPL-2.1-or-later",
            "category": "dynamic_linking",
            "automated_check_passed": gtk4_info["passed"],
            "human_signoff_required": False,
            "status": "PASS" if gtk4_info["passed"] else "FAIL",
            "evidence": (
                f"gtk4={gtk4_info['pinned_crates'].get('gtk4', {}).get('locked_version', '')} "
                f"dylib_flags={gtk4_info['dylib_flags']}"
            ),
            "remediation": "" if gtk4_info["passed"] else "; ".join(gtk4_info["findings"]),
        },
        {
            "id": "GATE2-OFFER-01",
            "component": "all-copyleft",
            "spdx": "GPL-2.0-only / LGPL-2.1-or-later",
            "category": "source_offer",
            "automated_check_passed": manifest_info["passed"] if manifest_info["provided"] else True,
            "human_signoff_required": True,
            "status": (
                "FAIL"
                if (manifest_info["provided"] and not manifest_info["passed"])
                else "PENDING_HUMAN_SIGNOFF"
            ),
            "evidence": (
                f"manifest_sha256={manifest_info['manifest_sha256'][:16]}"
                if manifest_info["provided"]
                else "no release source-offer manifest supplied (pre-release repo check)"
            ),
            "remediation": (
                "; ".join(manifest_info["findings"])
                if (manifest_info["provided"] and not manifest_info["passed"])
                else "Package GPL-2.0-only (Linux) and LGPL-2.1-or-later (Wine, GTK 4) corresponding-source or 3-year written-offer archive and complete human legal sign-off before public binary ISO release."
            ),
        },
    ]
    checklist: dict[str, Any] = {
        "schema": CHECKLIST_SCHEMA,
        "gate": "Public Release Gate #2 (GPL/LGPL Corresponding-Source & Dynamic-Linking Review)",
        "public_release_human_review_still_required": True,
        "items": items,
    }
    canon = json.dumps(checklist, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    checklist["checklist_sha256"] = _sha256_bytes(canon)
    return checklist


def _collect_firmware_licenses(firmware_root: str | Path) -> dict[str, Any]:
    """Collect staged firmware license documents for pending human legal review."""
    import importlib.util

    helper_path = Path(__file__).resolve().parent / "firmware_license_audit.py"
    spec = importlib.util.spec_from_file_location("_wcos_source_offer_firmware", helper_path)
    if spec is None or spec.loader is None:
        raise SourceOfferAuditError("firmware_root", "cannot load firmware audit helpers")
    fw = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(fw)
    finally:
        sys.dont_write_bytecode = previous

    tree = None
    try:
        raw = os.fspath(firmware_root)
        tree = fw.Tree(raw)
        manifest_info, data = tree.read(fw.MANIFEST, fw.MAX_DOC, collect=True)
        manifest = fw.strict_json(data)
        if not isinstance(manifest, dict) or manifest.get("schema") != fw.SCHEMA:
            raise SourceOfferAuditError("firmware_root", "invalid or unsupported firmware manifest")

        def doc_path(value: Any, kind: str) -> str:
            if value is None or value == "":
                raise SourceOfferAuditError("firmware_root", f"missing firmware {kind} file")
            rel = fw.relative(value)
            if rel == "FIRMWARE_MANIFEST.json" or rel.split("/")[:2] == ["lib", "firmware"]:
                raise SourceOfferAuditError("firmware_root", f"invalid firmware {kind} file")
            return fw.LIC + "/" + rel

        whence = doc_path(manifest.get("whence_file"), "WHENCE")
        categories = manifest.get("categories")
        if not isinstance(categories, dict) or not categories:
            raise SourceOfferAuditError("firmware_root", "firmware manifest has no categories")
        licenses: set[str] = set()
        for category, entries in categories.items():
            if category not in fw.ALLOWED or not isinstance(entries, list) or not entries:
                raise SourceOfferAuditError("firmware_root", "invalid firmware manifest category")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise SourceOfferAuditError("firmware_root", "invalid firmware manifest entry")
                fw.relative(entry.get("path"))
                license_path = doc_path(entry.get("license_file"), "license")
                if license_path == whence:
                    raise SourceOfferAuditError("firmware_root", "WHENCE cannot also serve as a firmware license")
                licenses.add(license_path)

        problems: list[Any] = []
        found = tree.walk(fw.LIC, problems.append)
        if problems:
            problem = problems[0]
            raise SourceOfferAuditError(
                "firmware_root",
                _scrub_user_path(f"{problem.code}: {problem.path}: {problem.message}"),
            )

        files = []
        for path in sorted(licenses | {whence} | (set(found) - {fw.MANIFEST})):
            info, content = tree.read(path, fw.MAX_DOC, collect=True)
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError:
                raise SourceOfferAuditError(
                    "firmware_root", f"firmware license document is not UTF-8: {_scrub_user_path(path)}"
                ) from None
            if not text.strip():
                raise SourceOfferAuditError(
                    "firmware_root", f"empty firmware license document: {_scrub_user_path(path)}"
                )
            if "\x00" in text:
                raise SourceOfferAuditError(
                    "firmware_root", f"invalid firmware license document: {_scrub_user_path(path)}"
                )
            kind = "whence" if path == whence else "license"
            files.append({
                "path": _scrub_user_path(path),
                "kind": kind,
                "sha256": info["sha256"],
                "size_bytes": info["size"],
                "declared": path == whence or path in licenses,
                "status": "PENDING_HUMAN_SIGNOFF",
            })
        current, _ = tree.read(fw.MANIFEST, fw.MAX_DOC)
        if current != manifest_info:
            raise SourceOfferAuditError("firmware_root", "firmware manifest changed during the audit")
        return {
            "id": "GATE2-FIRMWARE-01",
            "component": "firmware",
            "spdx": "NOASSERTION",
            "category": "firmware_licenses",
            "automated_check_passed": True,
            "human_signoff_required": True,
            "status": "PENDING_HUMAN_SIGNOFF",
            "review_status": "pending_human_review",
            "redistribution_approved": False,
            "evidence": f"{fw.MANIFEST} sha256={manifest_info['sha256']}",
            "firmware_manifest": {
                "path": fw.MANIFEST,
                "sha256": manifest_info["sha256"],
            },
            "files": files,
            "remediation": "Review the staged firmware licenses and WHENCE and complete human legal sign-off before redistribution.",
        }
    except fw.AuditError as exc:
        raise SourceOfferAuditError(
            "firmware_root", _scrub_user_path(f"{exc.code}: {exc.path}: {exc.message}")
        ) from None
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise SourceOfferAuditError(
            "firmware_root", f"cannot read staged firmware license documents: {_scrub_user_path(exc)}"
        ) from None
    finally:
        if tree is not None:
            tree.close()


def run_source_offer_audit(
    repo_root: Path,
    *,
    source_offer_manifest: Path | None = None,
    out_path: Path | None = None,
    checklist_out_path: Path | None = None,
    firmware_root: str | Path | None = None,
) -> dict[str, Any]:
    _check_safe_path(repo_root, "repo_root")
    if not repo_root.is_dir():
        raise SourceOfferAuditError("repo_root", f"not an existing directory: {_scrub_user_path(repo_root)}")
    if source_offer_manifest is not None:
        _check_safe_path(source_offer_manifest, "source_offer_manifest")
    if out_path is not None:
        _check_safe_path(out_path, "out_path")
    if checklist_out_path is not None:
        _check_safe_path(checklist_out_path, "checklist_out_path")

    firmware_item = None
    if firmware_root is not None:
        firmware_item = _collect_firmware_licenses(firmware_root)
        staged = Path(os.path.abspath(os.fspath(firmware_root)))
        for output in (out_path, checklist_out_path):
            if output is not None:
                target = Path(os.path.abspath(os.fspath(output)))
                if target == staged or staged in target.parents:
                    raise SourceOfferAuditError("out_path", "output must not be written inside the firmware root")

    repo_root = repo_root.resolve()
    redist_doc = _check_redistribution_doc(repo_root)
    linux_info = _check_linux_kernel(repo_root)
    wine_info = _check_wine(repo_root)
    gtk4_info = _check_gtk4(repo_root)

    if source_offer_manifest is not None:
        manifest_info = _validate_source_offer_manifest(
            source_offer_manifest, linux_info["config_sha256"]
        )
    else:
        manifest_info = {
            "provided": False,
            "passed": True,
            "manifest_sha256": "",
            "components": {},
            "findings": [],
        }

    findings: list[str] = []
    for section in (redist_doc, linux_info, wine_info, gtk4_info, manifest_info):
        findings.extend(section.get("findings", []))

    checklist = _build_legal_review_checklist(
        redist_doc, linux_info, wine_info, gtk4_info, manifest_info
    )

    if firmware_item is not None:
        checklist["items"].append(firmware_item)
        checklist.pop("checklist_sha256", None)
        canon = json.dumps(checklist, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        checklist["checklist_sha256"] = _sha256_bytes(canon)

    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "passed": len(findings) == 0,
        "public_release_human_review_still_required": True,
        "source_offer_bundle_packaged": bool(manifest_info["provided"] and manifest_info["passed"]),
        "redistribution_doc": redist_doc,
        "components": {
            "linux-kernel": linux_info,
            "wine": wine_info,
            "gtk4": gtk4_info,
        },
        "source_offer_manifest": manifest_info,
        "legal_review_checklist": checklist,
        "findings": findings,
    }
    canon = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    doc["audit_sha256"] = _sha256_bytes(canon)

    if out_path is not None:
        _atomic_write_0600_json(out_path, doc)
    if checklist_out_path is not None:
        _atomic_write_0600_json(checklist_out_path, checklist)
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline GPL/LGPL corresponding-source & dynamic-linking audit (Gate #2)"
    )
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory",
    )
    ap.add_argument(
        "--source-offer-manifest",
        default=None,
        help="Optional release source-offer manifest JSON to validate (fail-closed)",
    )
    ap.add_argument("--out", default=None, help="Optional atomic 0600 audit JSON output path")
    ap.add_argument(
        "--checklist-out",
        default=None,
        help="Optional atomic 0600 legal-review checklist JSON output path",
    )
    ap.add_argument(
        "--firmware-root",
        default=None,
        help="Optional staged root whose firmware licenses and WHENCE are added to the legal-review checklist",
    )
    ap.add_argument("--json", action="store_true")
    os.umask(0o077)
    args = ap.parse_args(argv)

    try:
        doc = run_source_offer_audit(
            _parse_cli_path(args.repo_root, "repo_root"),
            source_offer_manifest=(
                _parse_cli_path(args.source_offer_manifest, "source_offer_manifest")
                if args.source_offer_manifest is not None
                else None
            ),
            out_path=_parse_cli_path(args.out, "out_path") if args.out is not None else None,
            checklist_out_path=(
                _parse_cli_path(args.checklist_out, "checklist_out_path")
                if args.checklist_out is not None
                else None
            ),
            **({"firmware_root": args.firmware_root} if args.firmware_root is not None else {}),
        )
    except Exception as exc:
        print(f"PHASE6-SOURCE-OFFER-AUDIT: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
    else:
        status = "PASS" if doc["passed"] else "FAIL"
        print(
            f"PHASE6-SOURCE-OFFER-AUDIT: {status} "
            f"(linux={doc['components']['linux-kernel']['passed']}, "
            f"wine={doc['components']['wine']['passed']}, "
            f"gtk4={doc['components']['gtk4']['passed']}, "
            f"human_review_required={doc['public_release_human_review_still_required']}, "
            f"audit={doc['audit_sha256'][:16]}...)"
        )
    return 0 if doc["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
