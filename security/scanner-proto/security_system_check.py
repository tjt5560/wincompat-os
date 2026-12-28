#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Fast, offline, zero-network Security check module for WCOS System Check.

Callable standalone with ``--json`` and importable by ``wcos_system_check.py``.
Checks:
1. Clean-room YARA rule loading (``includes=False``, bounded ``O_NOFOLLOW`` read).
2. Quarantine and security state directory/file permissions (``0700``/``0600``, no symlinks).
3. Offline firewall policy readiness (``version == 1``, deny-inbound / valid deny_mode,
   ``wineserver.network == "deny"``).
4. Telemetry-OFF invariant (ADR-0005 / DN-0006: ``WCOS_DATA`` unset/0, ``telemetry_enabled`` false).
5. Reusable PII-scrub helper & bundle verifier (``scrub_pii_text`` and
   ``verify_bundle_pii_scrubbed``) for ``wcos-system-check`` diagnostic bundles.

Never opens network sockets, never invokes a shell, and fails closed on symlinks,
``..`` path traversal, and raw or resolved ``/dev|/proc|/sys`` paths.
The optional ``--hardware-diagnostics`` check only reads a fixed set of kernel security
interfaces under ``/proc/sys/kernel``, ``/sys/kernel/security``, and
``/sys/devices/system/cpu/vulnerabilities``.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any, Iterable, Mapping

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import installer_image_verify as _iiv  # noqa: E402
import live_usb_trust as _lut  # noqa: E402

SCHEMA_VERSION = "wcos.security_system_check.v1"
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_BUNDLE_FILES = 128
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_DEFAULT_GUEST_RULES = "/usr/share/wcos/security/rules/wcos-test.yar"
_DEFAULT_GUEST_FW = "/etc/wcos/firewall.toml"
_DEFAULT_GUEST_STATE = "/var/lib/wcos-security"
_DEFAULT_GUEST_QUARANTINE = "/var/lib/wcos-security/quarantine"
_DEFAULT_GUEST_PRIVACY = "/etc/wcos/privacy.json"


class SecuritySystemCheckError(ValueError):
    """Fail-closed validation or boundary error."""


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+)",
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


def _validate_safe_path(path: str | Path, *, label: str = "path") -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise SecuritySystemCheckError(f"invalid {label}: empty, whitespace-only, or control character")
    # Refuse explicit '..' traversal components.
    parts = raw.replace("\\", "/").split("/")
    if ".." in parts:
        raise SecuritySystemCheckError(f"refusing '..' traversal in {label}: {_scrub_user_path(raw)}")
    # Refuse raw, repeated-slash-normalized, normalized, or realpath-resolved /dev|/proc|/sys paths.
    slash_norm = re.sub(r"^/+", "/", raw) if raw.startswith("/") else raw
    candidates = (
        slash_norm,
        os.path.normpath(os.path.abspath(raw)),
        os.path.realpath(raw),
    )
    for cand in candidates:
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise SecuritySystemCheckError(f"refusing system path in {label}: {_scrub_user_path(raw)}")
    # Walk existing ancestors from root downward and reject symlink, special-file, or non-directory ancestors.
    p = Path(os.path.abspath(raw))
    cur = Path(p.anchor)
    p_parts = p.parts[1:]
    for idx, part in enumerate(p_parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise SecuritySystemCheckError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise SecuritySystemCheckError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(p_parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise SecuritySystemCheckError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return p


def _read_regular_bytes_nofollow(path: str | Path, *, label: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    safe = _validate_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(safe), flags)
    except OSError as exc:
        raise SecuritySystemCheckError(f"cannot safely open {label} ({_scrub_user_path(safe)}): {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecuritySystemCheckError(f"{label} must be a regular file: {_scrub_user_path(safe)}")
        if (st.st_mode & 0o444) == 0:
            raise SecuritySystemCheckError(f"{label} is not readable: {_scrub_user_path(safe)}")
        if st.st_size > max_bytes:
            raise SecuritySystemCheckError(f"{label} exceeds {max_bytes} byte cap: {_scrub_user_path(safe)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SecuritySystemCheckError(f"{label} exceeded {max_bytes} byte cap while reading: {_scrub_user_path(safe)}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _make_check(check_id: str, status: str, summary: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    if status not in ("pass", "warn", "fail"):
        raise ValueError(f"invalid status: {status!r}")
    return {
        "id": check_id,
        "status": status,
        "summary": summary,
        "details": details or {},
    }


def _default_rules_path() -> Path:
    repo_rules = _HERE / "rules" / "wcos-test.yar"
    if repo_rules.exists():
        return repo_rules
    return Path(_DEFAULT_GUEST_RULES)


def _default_firewall_policy_path() -> Path:
    guest_fw = Path(_DEFAULT_GUEST_FW)
    if guest_fw.exists():
        return guest_fw
    return _HERE.parent / "firewall" / "examples" / "default-allow.toml"


def check_yara_rules(rules_path: str | Path | None = None) -> dict[str, Any]:
    """Verify clean-room YARA rules can be safely read and compiled with includes=False."""
    target = Path(rules_path) if rules_path is not None else _default_rules_path()
    try:
        raw = _read_regular_bytes_nofollow(target, label="yara_rules")
        text = raw.decode("utf-8")
    except (SecuritySystemCheckError, UnicodeDecodeError) as exc:
        return _make_check("yara_rules", "fail", f"YARA rules unreadable: {exc}", {"path": str(target)})

    try:
        import yara  # type: ignore[import-not-found]
    except ImportError:
        return _make_check(
            "yara_rules",
            "warn",
            "YARA Python module not installed; rule file is present and readable",
            {"path": str(target), "bytes": len(raw)},
        )

    try:
        compiled = yara.compile(source=text, includes=False)
        rule_count = sum(1 for _ in compiled)
    except Exception as exc:
        return _make_check(
            "yara_rules",
            "fail",
            f"YARA rule compilation failed: {exc}",
            {"path": str(target)},
        )

    if rule_count < 1:
        return _make_check(
            "yara_rules",
            "fail",
            "YARA rule file compiled with zero rules",
            {"path": str(target), "rule_count": 0},
        )
    return _make_check(
        "yara_rules",
        "pass",
        f"Clean-room YARA rules compiled ({rule_count} rule(s), includes disabled)",
        {"path": str(target), "rule_count": rule_count, "includes": False},
    )


def _inspect_private_dir(path: Path, *, label: str) -> tuple[list[str], int]:
    """Verify a state/quarantine directory is 0700 (no group/other bits), non-symlinked,
    and contains only non-symlinked 0600 files / 0700 subdirs."""
    issues: list[str] = []
    checked = 0
    try:
        safe = _validate_safe_path(path, label=label)
    except SecuritySystemCheckError as exc:
        return [str(exc)], 0

    try:
        st = os.lstat(safe)
    except FileNotFoundError:
        return [f"{label} directory missing: {_scrub_user_path(safe)}"], 0
    except OSError as exc:
        return [f"cannot stat {label}: {exc.strerror or exc}"], 0

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return [f"{label} is not a real directory: {_scrub_user_path(safe)}"], 0

    dir_mode = stat.S_IMODE(st.st_mode)
    if dir_mode & 0o077:
        issues.append(f"{label} permissions too permissive: {oct(dir_mode)} (expected 0o700)")
    checked += 1

    try:
        with os.scandir(safe) as it:
            for entry in it:
                checked += 1
                try:
                    est = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    issues.append(f"{label}/{entry.name}: stat failed ({exc.strerror or exc})")
                    continue
                if stat.S_ISLNK(est.st_mode):
                    issues.append(f"{label}/{entry.name}: symlink not allowed")
                    continue
                emode = stat.S_IMODE(est.st_mode)
                if stat.S_ISDIR(est.st_mode):
                    if emode & 0o077:
                        issues.append(f"{label}/{entry.name}: subdir mode {oct(emode)} (expected 0o700)")
                elif stat.S_ISREG(est.st_mode):
                    if emode & 0o177:
                        issues.append(f"{label}/{entry.name}: file mode {oct(emode)} (expected 0o600)")
                else:
                    issues.append(f"{label}/{entry.name}: unexpected non-regular entry")
    except OSError as exc:
        issues.append(f"cannot list {label}: {exc.strerror or exc}")

    return issues, checked


def check_quarantine_and_state_permissions(
    state_dir: str | Path | None = None,
    quarantine_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Verify quarantine and security state directories enforce 0700/0600 permissions and zero symlinks."""
    targets: list[tuple[str, Path, bool]] = []
    if state_dir is not None:
        targets.append(("state_dir", Path(state_dir), True))
    elif Path(_DEFAULT_GUEST_STATE).exists() or Path(_DEFAULT_GUEST_STATE).is_symlink():
        targets.append(("state_dir", Path(_DEFAULT_GUEST_STATE), True))

    if quarantine_dir is not None:
        targets.append(("quarantine_dir", Path(quarantine_dir), True))
    elif Path(_DEFAULT_GUEST_QUARANTINE).exists() or Path(_DEFAULT_GUEST_QUARANTINE).is_symlink():
        targets.append(("quarantine_dir", Path(_DEFAULT_GUEST_QUARANTINE), True))

    if not targets:
        return _make_check(
            "state_permissions",
            "pass",
            "Security state and quarantine directories not yet initialized (clean boot state)",
            {"initialized": False, "checked_entries": 0},
        )

    all_issues: list[str] = []
    total_checked = 0
    checked_paths: list[str] = []
    for label, path, _required in targets:
        checked_paths.append(str(path))
        issues, count = _inspect_private_dir(path, label=label)
        all_issues.extend(issues)
        total_checked += count

    if all_issues:
        return _make_check(
            "state_permissions",
            "fail",
            f"State/quarantine permission check failed ({len(all_issues)} issue(s))",
            {"checked_paths": checked_paths, "checked_entries": total_checked, "issues": all_issues},
        )
    return _make_check(
        "state_permissions",
        "pass",
        f"State and quarantine permissions verified (0700/0600, {total_checked} entry(ies))",
        {"checked_paths": checked_paths, "checked_entries": total_checked, "issues": []},
    )


def check_firewall_policy(policy_path: str | Path | None = None) -> dict[str, Any]:
    """Verify the offline nftables firewall policy schema and fail-closed defaults."""
    target = Path(policy_path) if policy_path is not None else _default_firewall_policy_path()
    try:
        raw = _read_regular_bytes_nofollow(target, label="firewall_policy")
        doc = tomllib.loads(raw.decode("utf-8"))
    except (SecuritySystemCheckError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return _make_check("firewall_policy", "fail", f"Firewall policy invalid: {exc}", {"path": str(target)})

    if not isinstance(doc, dict) or doc.get("version") != 1:
        return _make_check(
            "firewall_policy",
            "fail",
            "Firewall policy missing required version = 1",
            {"path": str(target)},
        )

    outbound = doc.get("outbound")
    if not isinstance(outbound, dict):
        return _make_check("firewall_policy", "fail", "Firewall policy missing [outbound] table", {"path": str(target)})

    out_default = outbound.get("default")
    deny_mode = outbound.get("deny_mode", "reject")
    if out_default not in ("allow", "deny") or deny_mode not in ("reject", "drop"):
        return _make_check(
            "firewall_policy",
            "fail",
            f"Firewall [outbound] invalid (default={out_default!r}, deny_mode={deny_mode!r})",
            {"path": str(target)},
        )

    wineserver = doc.get("wineserver")
    ws_net = wineserver.get("network") if isinstance(wineserver, dict) else None
    if ws_net != "deny":
        return _make_check(
            "firewall_policy",
            "fail",
            f"Firewall [wineserver].network must be 'deny' (got {ws_net!r})",
            {"path": str(target)},
        )

    return _make_check(
        "firewall_policy",
        "pass",
        f"Firewall policy valid (deny-inbound, outbound={out_default}/{deny_mode}, wineserver=deny)",
        {
            "path": str(target),
            "version": 1,
            "outbound_default": out_default,
            "deny_mode": deny_mode,
            "wineserver_network": ws_net,
        },
    )


def check_telemetry_off(
    privacy_config_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Verify ADR-0005 / DN-0006 telemetry-OFF invariant."""
    env_map = os.environ if env is None else env
    wcos_data = str(env_map.get("WCOS_DATA", "")).strip()
    if wcos_data not in ("", "0", "false", "False", "off", "OFF"):
        return _make_check(
            "telemetry_off",
            "fail",
            f"WCOS_DATA telemetry opt-in is active ({wcos_data!r})",
            {"wcos_data": wcos_data},
        )

    cfg_path: Path | None = None
    if privacy_config_path is not None:
        cfg_path = Path(privacy_config_path)
    elif Path(_DEFAULT_GUEST_PRIVACY).exists() or Path(_DEFAULT_GUEST_PRIVACY).is_symlink():
        cfg_path = Path(_DEFAULT_GUEST_PRIVACY)

    if cfg_path is not None:
        try:
            raw = _read_regular_bytes_nofollow(cfg_path, label="privacy_config")
            doc = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except (SecuritySystemCheckError, UnicodeDecodeError, ValueError) as exc:
            return _make_check("telemetry_off", "fail", f"Privacy config invalid: {exc}", {"path": str(cfg_path)})
        if not isinstance(doc, dict) or doc.get("telemetry_enabled") is not False:
            return _make_check(
                "telemetry_off",
                "fail",
                "Privacy config does not enforce telemetry_enabled = false",
                {"path": str(cfg_path)},
            )
        return _make_check(
            "telemetry_off",
            "pass",
            "Telemetry is OFF (privacy config and environment verified)",
            {"path": str(cfg_path), "telemetry_enabled": False, "wcos_data_enabled": False},
        )

    defaults = _iiv.default_privacy_defaults()
    if defaults.get("telemetry_enabled") is not False:
        return _make_check("telemetry_off", "fail", "Default privacy policy has telemetry enabled", {})
    return _make_check(
        "telemetry_off",
        "pass",
        "Telemetry is OFF by default (ADR-0005 / DN-0006 verified)",
        {"telemetry_enabled": False, "wcos_data_enabled": False},
    )



_EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
_DEFAULT_EFIVARS_DIR = "/sys/firmware/efi/efivars"
_DEFAULT_TPM_DIR = "/sys/class/tpm"


def _read_efivar_flag(efivars_root: Path, name: str) -> tuple[str, int | None]:
    """Read a 5-byte UEFI boolean variable (4-byte attrs + 1-byte value) via O_NOFOLLOW."""
    var_path = efivars_root / f"{name}-{_EFI_GLOBAL_GUID}"
    try:
        st = os.lstat(var_path)
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "unreadable", None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return "invalid", None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(var_path, flags)
    except OSError:
        return "unreadable", None
    try:
        data = os.read(fd, 64)
    except OSError:
        return "unreadable", None
    finally:
        os.close(fd)
    if len(data) < 5:
        return "invalid", None
    return "ok", 1 if data[4] != 0 else 0


def check_firmware_trust_posture(
    efivars_dir: str | Path | None = None,
    tpm_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Read-only bare-metal UEFI Secure Boot (on/off/SetupMode) and TPM2 posture check.

    Gracefully reports missing efivars or absent TPM as warn/pass without failing on legacy BIOS
    or leaking raw firmware contents/serials. Rejects symlinked or unsafe caller-supplied paths.
    """
    efi_path = Path(_DEFAULT_EFIVARS_DIR) if efivars_dir is None else Path(efivars_dir)
    tpm_path = Path(_DEFAULT_TPM_DIR) if tpm_dir is None else Path(tpm_dir)

    if efivars_dir is not None:
        try:
            efi_path = _validate_safe_path(efi_path, label="efivars_dir")
        except SecuritySystemCheckError as exc:
            return _make_check("firmware_trust", "fail", str(exc), {"secure_boot": "invalid", "tpm_present": False})
    if tpm_dir is not None:
        try:
            tpm_path = _validate_safe_path(tpm_path, label="tpm_dir")
        except SecuritySystemCheckError as exc:
            return _make_check("firmware_trust", "fail", str(exc), {"secure_boot": "invalid", "tpm_present": False})

    tpm_present = False
    try:
        if tpm_path.is_dir() and not tpm_path.is_symlink():
            with os.scandir(tpm_path) as it:
                tpm_present = any(e.name.startswith("tpm") for e in it)
    except OSError:
        tpm_present = False

    if not efi_path.exists() or efi_path.is_symlink() or not efi_path.is_dir():
        return _make_check(
            "firmware_trust",
            "warn",
            f"UEFI efivars unavailable (legacy BIOS or unmounted efivarfs); TPM {'present' if tpm_present else 'absent'}",
            {"secure_boot": "unavailable", "setup_mode": None, "tpm_present": tpm_present},
        )

    sb_state, sb_val = _read_efivar_flag(efi_path, "SecureBoot")
    sm_state, sm_val = _read_efivar_flag(efi_path, "SetupMode")

    if sb_state == "invalid" or sm_state == "invalid":
        return _make_check(
            "firmware_trust",
            "fail",
            "UEFI SecureBoot/SetupMode variable is truncated or invalid",
            {"secure_boot": "invalid", "setup_mode": None, "tpm_present": tpm_present},
        )
    if sb_state != "ok":
        return _make_check(
            "firmware_trust",
            "warn",
            f"UEFI SecureBoot variable {sb_state}; TPM {'present' if tpm_present else 'absent'}",
            {"secure_boot": "unavailable", "setup_mode": sm_val == 1 if sm_state == "ok" else None, "tpm_present": tpm_present},
        )
    if sm_state == "ok" and sm_val == 1:
        return _make_check(
            "firmware_trust",
            "warn",
            f"UEFI firmware is in SetupMode (Secure Boot not enforcing); TPM {'present' if tpm_present else 'absent'}",
            {"secure_boot": "setup_mode", "setup_mode": True, "tpm_present": tpm_present},
        )
    if sb_val == 1:
        return _make_check(
            "firmware_trust",
            "pass",
            f"UEFI Secure Boot enabled; TPM {'present' if tpm_present else 'absent'}",
            {"secure_boot": "enabled", "setup_mode": False, "tpm_present": tpm_present},
        )
    return _make_check(
        "firmware_trust",
        "warn",
        f"UEFI Secure Boot disabled; TPM {'present' if tpm_present else 'absent'}",
        {"secure_boot": "disabled", "setup_mode": False, "tpm_present": tpm_present},
    )


def scrub_pii_text(
    text: str,
    *,
    extra_usernames: Iterable[str] = (),
    extra_hostnames: Iterable[str] = (),
) -> tuple[str, dict[str, int]]:
    """Scrub IPs, MACs, emails, serials, credentials, home paths, usernames, and hostnames."""
    if not isinstance(text, str):
        raise SecuritySystemCheckError("scrub_pii_text requires str input")
    literals = tuple(extra_usernames) + tuple(extra_hostnames)
    return _lut.redact_usb_log_text(text, extra_redact_literals=literals)


def verify_bundle_pii_scrubbed(
    bundle_dir: str | Path,
    *,
    extra_usernames: Iterable[str] = (),
    extra_hostnames: Iterable[str] = (),
) -> dict[str, Any]:
    """Fail-closed PII-scrub verifier for a generated wcos-system-check bundle directory.

    Refuses symlinks, '..' traversal, /dev|/proc|/sys paths, non-regular files, and
    oversized bundles. Never returns raw secret values in findings.
    """
    try:
        root = _validate_safe_path(bundle_dir, label="bundle_dir")
    except SecuritySystemCheckError as exc:
        return _make_check("pii_scrub", "fail", str(exc), {"files_checked": 0, "findings": [str(exc)]})

    try:
        st = os.lstat(root)
    except OSError as exc:
        return _make_check(
            "pii_scrub",
            "fail",
            f"Bundle directory unreadable: {exc.strerror or exc}",
            {"files_checked": 0, "findings": [f"unreadable:{errno.errorcode.get(exc.errno or 0, 'ERR')}"]},
        )
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return _make_check(
            "pii_scrub",
            "fail",
            "Bundle path is not a regular directory",
            {"files_checked": 0, "findings": ["not_a_directory"]},
        )

    findings: list[dict[str, str]] = []
    files_checked = 0
    extras_u = tuple(u for u in extra_usernames if isinstance(u, str) and len(u) >= 3)
    extras_h = tuple(h for h in extra_hostnames if isinstance(h, str) and len(h) >= 3)

    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            findings.append({"file": str(cur.relative_to(root)), "category": f"scandir_error:{exc.errno}"})
            continue
        for entry in entries:
            rel = str(Path(entry.path).relative_to(root))
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                findings.append({"file": rel, "category": "stat_error"})
                continue
            if stat.S_ISLNK(est.st_mode):
                findings.append({"file": rel, "category": "symlink_forbidden"})
                continue
            if stat.S_ISDIR(est.st_mode):
                stack.append(Path(entry.path))
                continue
            if not stat.S_ISREG(est.st_mode):
                findings.append({"file": rel, "category": "non_regular_file_forbidden"})
                continue

            files_checked += 1
            if files_checked > MAX_BUNDLE_FILES:
                findings.append({"file": rel, "category": "too_many_bundle_files"})
                stack.clear()
                break
            try:
                raw = _read_regular_bytes_nofollow(entry.path, label=rel)
                text = raw.decode("utf-8", errors="replace")
            except SecuritySystemCheckError as exc:
                findings.append({"file": rel, "category": f"read_error:{exc}"})
                continue

            try:
                _lut.audit_redacted_log(text, extra_redact_literals=extras_u + extras_h)
            except _lut.LiveUsbTrustError as exc:
                msg = str(exc)
                cats_part = msg.split(":", 1)[1].strip() if ":" in msg else exc.code
                for cat in [c.strip() for c in cats_part.split(",") if c.strip()]:
                    findings.append({"file": rel, "category": cat})

    if files_checked == 0 and not findings:
        return _make_check(
            "pii_scrub",
            "fail",
            "Bundle directory is empty (no files verified)",
            {"files_checked": 0, "findings": [{"file": ".", "category": "empty_bundle"}]},
        )

    if findings:
        return _make_check(
            "pii_scrub",
            "fail",
            f"PII-scrub verification failed ({len(findings)} finding(s) across {files_checked} file(s))",
            {"files_checked": files_checked, "findings": findings},
        )
    return _make_check(
        "pii_scrub",
        "pass",
        f"Bundle PII-scrub verified clean ({files_checked} file(s), 0 leaks)",
        {"files_checked": files_checked, "findings": []},
    )


_HW_CPU_VULNERABILITIES = frozenset({
    "gather_data_sampling", "ghostwrite", "indirect_target_selection", "itlb_multihit",
    "l1tf", "mds", "meltdown", "mmio_stale_data", "old_microcode",
    "reg_file_data_sampling", "retbleed", "spec_rstack_overflow", "spec_store_bypass",
    "spectre_v1", "spectre_v2", "spectre_v2_user", "srbds", "tsa",
    "tsx_async_abort", "vmscape",
})
_HW_MAX_BYTES = 4096
_HW_MAX_CPU_ENTRIES = 128


def _hw_open_dir(root: str, parts: tuple[str, ...] = ()) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in (*Path(root).parts[1:], *parts):
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _hw_read_at(dirfd: int, name: str) -> tuple[str | None, str | None]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    try:
        fd = os.open(name, flags, dir_fd=dirfd)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "invalid"
        if not st.st_mode & 0o444:
            return None, "unreadable"
        data = bytearray()
        while len(data) <= _HW_MAX_BYTES:
            chunk = os.read(fd, _HW_MAX_BYTES + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
    except OSError:
        return None, "unreadable"
    finally:
        os.close(fd)
    if len(data) > _HW_MAX_BYTES:
        return None, "invalid"
    try:
        value = bytes(data).decode("ascii")
    except UnicodeDecodeError:
        return None, "invalid"
    if value.endswith("\n"):
        value = value[:-1]
    if not value or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return None, "invalid"
    return value, None


def _hw_read(root: str, relative: str) -> tuple[str | None, str | None]:
    parts = tuple(relative.split("/"))
    try:
        fd = _hw_open_dir(root, parts[:-1])
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    try:
        return _hw_read_at(fd, parts[-1])
    finally:
        os.close(fd)


def _hw_item(check_id: str, status: str, value: str, reason: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"id": check_id, "status": status, "value": value}
    if reason is not None:
        item["reason"] = reason
    return item


def _hw_cpu_state(value: str) -> str:
    lower = value.lower()
    if value == "Not affected":
        return "not_affected"
    if value == "Vulnerable" or value.startswith("Vulnerable:") or value.startswith("Vulnerable "):
        return "vulnerable"
    if value.startswith("Mitigation:") and value[len("Mitigation:"):].strip():
        if re.search(r"\bvulnerable\b", lower):
            return "vulnerable"
        if re.search(r"\bunknown\b", lower):
            return "unknown"
        return "mitigated"
    return "unknown"


def _hw_cpu_check(root: str) -> dict[str, Any]:
    check_id = "cpu_vulnerabilities"
    try:
        fd = _hw_open_dir(root, ("sys", "devices", "system", "cpu", "vulnerabilities"))
    except FileNotFoundError:
        return _hw_item(check_id, "unknown", "unknown", "missing")
    except OSError:
        return _hw_item(check_id, "unknown", "unknown", "unreadable")
    entries: list[dict[str, Any]] = []
    unrecognized = 0
    try:
        names: list[str] = []
        with os.scandir(fd) as it:
            for entry in it:
                if len(names) >= _HW_MAX_CPU_ENTRIES:
                    return _hw_item(check_id, "unknown", "unknown", "too_many_entries")
                names.append(entry.name)
        for name in sorted(names):
            if name not in _HW_CPU_VULNERABILITIES:
                unrecognized += 1
                continue
            raw, reason = _hw_read_at(fd, name)
            state = "unknown" if raw is None else _hw_cpu_state(raw)
            entry_doc: dict[str, Any] = {"name": name, "state": state}
            if state == "unknown":
                entry_doc["reason"] = reason or "invalid"
            entries.append(entry_doc)
    except OSError:
        return _hw_item(check_id, "unknown", "unknown", "unreadable")
    finally:
        os.close(fd)

    states = {entry["state"] for entry in entries}
    reason = None
    if "vulnerable" in states:
        status, value = "warn", "vulnerable"
    elif not entries and not unrecognized:
        status, value, reason = "unknown", "unknown", "missing"
    elif "unknown" in states or unrecognized:
        status, value, reason = "unknown", "unknown", "incomplete"
    elif "mitigated" in states:
        status, value = "pass", "mitigated"
    else:
        status, value = "pass", "not_affected"
    result = _hw_item(check_id, status, value, reason)
    result["vulnerabilities"] = entries
    result["unrecognized_count"] = unrecognized
    return result


def check_hardware_diagnostics(root: str | Path | None = None) -> dict[str, Any]:
    """Read fixed kernel security interfaces without changing the system.

    An alternate root is an offline fixture or snapshot with the same proc/ and sys/ layout.
    Only fixed, normalized values are returned.
    """
    if root is None:
        base = "/"
    else:
        try:
            base = str(_validate_safe_path(root, label="hardware_root"))
        except (OSError, ValueError):
            raise SecuritySystemCheckError("invalid or unsafe hardware_root") from None

    checks: list[dict[str, Any]] = []
    numeric = (
        ("address_space_randomization", "proc/sys/kernel/randomize_va_space", {
            "0": ("warn", "disabled"),
            "1": ("warn", "partial"),
            "2": ("pass", "full"),
        }),
        ("kernel_pointer_restriction", "proc/sys/kernel/kptr_restrict", {
            "0": ("warn", "unrestricted"),
            "1": ("pass", "restricted"),
            "2": ("pass", "hidden"),
        }),
        ("ptrace_restriction", "proc/sys/kernel/yama/ptrace_scope", {
            "0": ("warn", "classic"),
            "1": ("pass", "restricted"),
            "2": ("pass", "admin_only"),
            "3": ("pass", "no_attach"),
        }),
    )
    for check_id, relative, mapping in numeric:
        raw, reason = _hw_read(base, relative)
        if raw is not None and raw in mapping:
            status, value = mapping[raw]
            checks.append(_hw_item(check_id, status, value))
        else:
            checks.append(_hw_item(check_id, "unknown", "unknown", reason or "invalid"))

    raw, reason = _hw_read(base, "sys/kernel/security/lockdown")
    lockdown = None
    if raw is not None:
        tokens = raw.split(" ")
        levels = ("none", "integrity", "confidentiality")
        if len(tokens) == len(levels):
            active = []
            valid = True
            for token, level in zip(tokens, levels):
                if token == f"[{level}]":
                    active.append(level)
                elif token != level:
                    valid = False
            if valid and len(active) == 1:
                lockdown = active[0]
    if lockdown is None:
        checks.append(_hw_item("kernel_lockdown", "unknown", "unknown", reason or "invalid"))
    else:
        checks.append(_hw_item("kernel_lockdown", "warn" if lockdown == "none" else "pass", lockdown))

    checks.append(_hw_cpu_check(base))
    counts = {"pass": 0, "warn": 0, "unknown": 0}
    for check in checks:
        counts[check["status"]] += 1
    status = "warn" if counts["warn"] else "unknown" if counts["unknown"] else "pass"
    return {
        "schema": "wcos.security_hardware_diagnostics.v1",
        "status": status,
        "checks": checks,
        "counts": counts,
    }


def _firewall_live_unknown(reason: str) -> dict[str, Any]:
    return {
        "schema": "wcos.security_firewall_live.v1",
        "status": "unknown",
        "state": "unknown",
        "reason": reason,
    }


def check_firewall_live(
    policy_path: str | Path | None = None,
    *,
    cgroup_root: str | Path | None = None,
    nft_run: Any = None,
) -> dict[str, Any]:
    """Read-only comparison of the loaded WCOS firewall table with the saved policy."""
    import importlib.util

    target = Path(policy_path) if policy_path is not None else Path(_DEFAULT_GUEST_FW)
    directory = None
    for candidate in (_HERE.parent / "firewall", _HERE):
        files = (candidate / "wcos_fw.py", candidate / "fw_policy.py")
        if any(f.exists() or f.is_symlink() for f in files):
            try:
                if all(stat.S_ISREG(f.lstat().st_mode) for f in files):
                    directory = candidate
            except OSError:
                pass
            break
    if directory is None:
        return _firewall_live_unknown("firewall_module_unavailable")

    root = "/sys/fs/cgroup" if cgroup_root is None else os.fspath(cgroup_root)
    if (not isinstance(root, str) or not root.strip()
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in root)
            or ".." in root.replace("\\", "/").split("/") or os.path.islink(root)):
        return _firewall_live_unknown("expected_rules_unavailable")

    try:
        data = _read_regular_bytes_nofollow(target, label="firewall_policy", max_bytes=256 * 1024)
    except (SecuritySystemCheckError, OSError, ValueError):
        data = None

    saved_path = list(sys.path)
    saved_bytecode = sys.dont_write_bytecode
    absent = object()
    names = ("fw_policy", "_wcos_firewall_live_diagnostic")
    saved = {name: sys.modules.get(name, absent) for name in names}

    def load(name: str, filename: str):
        spec = importlib.util.spec_from_file_location(name, directory / filename)
        if spec is None or spec.loader is None:
            raise ImportError("firewall module unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    try:
        sys.dont_write_bytecode = True
        load("fw_policy", "fw_policy.py")
        fw = load("_wcos_firewall_live_diagnostic", "wcos_fw.py")
        nft = fw.Nft() if nft_run is None else fw.Nft(binary="nft", run=nft_run)
        return fw.diagnose_loaded(nft, data, root)
    except Exception:
        # Never expose loader or command errors, which may contain private details.
        return _firewall_live_unknown("diagnostic_unavailable")
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        for name, previous in saved.items():
            if previous is absent:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def run_security_system_check(
    *,
    rules_path: str | Path | None = None,
    state_dir: str | Path | None = None,
    quarantine_dir: str | Path | None = None,
    firewall_policy_path: str | Path | None = None,
    privacy_config_path: str | Path | None = None,
    bundle_dir: str | Path | None = None,
    efivars_dir: str | Path | None = None,
    tpm_dir: str | Path | None = None,
    extra_usernames: Iterable[str] = (),
    extra_hostnames: Iterable[str] = (),
    env: Mapping[str, str] | None = None,
    hardware_diagnostics: bool = False,
    hardware_root: str | Path | None = None,
    firewall_live: bool = False,
    firewall_cgroup_root: str | Path | None = None,
) -> dict[str, Any]:
    """Run all offline WCOS System Check security checks and return structured JSON."""
    if not isinstance(hardware_diagnostics, bool):
        raise SecuritySystemCheckError("hardware_diagnostics must be a boolean")
    if hardware_root is not None and not hardware_diagnostics:
        raise SecuritySystemCheckError("hardware_root requires hardware_diagnostics")
    if not isinstance(firewall_live, bool):
        raise SecuritySystemCheckError("firewall_live must be a boolean")
    if firewall_cgroup_root is not None and not firewall_live:
        raise SecuritySystemCheckError("firewall_cgroup_root requires firewall_live")
    checks = [
        check_yara_rules(rules_path),
        check_quarantine_and_state_permissions(state_dir, quarantine_dir),
        check_firewall_policy(firewall_policy_path),
        check_telemetry_off(privacy_config_path, env=env),
    ]
    if efivars_dir is not None or tpm_dir is not None:
        checks.append(check_firmware_trust_posture(efivars_dir=efivars_dir, tpm_dir=tpm_dir))
    if bundle_dir is not None:
        checks.append(
            verify_bundle_pii_scrubbed(
                bundle_dir,
                extra_usernames=extra_usernames,
                extra_hostnames=extra_hostnames,
            )
        )

    counts = {"pass": 0, "warn": 0, "fail": 0}
    for chk in checks:
        counts[chk["status"]] += 1

    if counts["fail"] > 0:
        overall = "fail"
    elif counts["warn"] > 0:
        overall = "warn"
    else:
        overall = "pass"

    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "component": "security",
        "status": overall,
        "checks": checks,
        "counts": counts,
    }
    if hardware_diagnostics:
        report["hardware_diagnostics"] = check_hardware_diagnostics(hardware_root)
    if firewall_live:
        report["firewall_live"] = check_firewall_live(firewall_policy_path, cgroup_root=firewall_cgroup_root)
    return report


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Offline WCOS System Check security module")
    p.add_argument("--json", action="store_true", help="Emit deterministic JSON report")
    p.add_argument("--rules", default=None, help="Path to clean-room YARA rule file")
    p.add_argument("--state-dir", default=None, help="Path to security state directory (0700)")
    p.add_argument("--quarantine-dir", default=None, help="Path to quarantine directory (0700)")
    p.add_argument("--firewall-policy", default=None, help="Path to offline firewall TOML policy")
    p.add_argument("--privacy-config", default=None, help="Path to privacy JSON config")
    p.add_argument("--efivars-dir", default=None, help="Optional UEFI efivars directory for firmware trust posture check")
    p.add_argument("--tpm-dir", default=None, help="Optional TPM sysfs directory for firmware trust posture check")
    p.add_argument("--hardware-diagnostics", action="store_true",
                   help="Add optional read-only kernel and CPU security diagnostics")
    p.add_argument("--hardware-root", default=None,
                   help="Read hardware diagnostics from an offline root containing proc/ and sys/")
    p.add_argument("--firewall-live", action="store_true",
                   help="Add optional read-only comparison of loaded firewall rules with the saved policy")
    p.add_argument("--firewall-cgroup-root", default=None,
                   help="Cgroup root for the loaded firewall comparison (default: /sys/fs/cgroup)")
    p.add_argument("--verify-bundle", default=None, help="Verify PII scrubbing on a system-check bundle dir")
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _build_parser().parse_args(argv)
    for flag, val in (
        ("--rules", args.rules),
        ("--state-dir", args.state_dir),
        ("--quarantine-dir", args.quarantine_dir),
        ("--firewall-policy", args.firewall_policy),
        ("--privacy-config", args.privacy_config),
        ("--efivars-dir", args.efivars_dir),
        ("--tpm-dir", args.tpm_dir),
        ("--verify-bundle", args.verify_bundle),
    ):
        if val is not None and (not isinstance(val, str) or not val.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in val)):
            print(f"security-system-check: invalid {flag}: empty, whitespace-only, or control character", file=sys.stderr)
            return 2
    if args.hardware_root is not None and not args.hardware_diagnostics:
        print("security-system-check: --hardware-root requires --hardware-diagnostics", file=sys.stderr)
        return 2
    if args.firewall_cgroup_root is not None and not args.firewall_live:
        print("security-system-check: --firewall-cgroup-root requires --firewall-live", file=sys.stderr)
        return 2
    try:
        optional = {}
        if args.firewall_live:
            optional["firewall_live"] = True
            if args.firewall_cgroup_root is not None:
                optional["firewall_cgroup_root"] = args.firewall_cgroup_root
        if args.hardware_diagnostics:
            optional.update({"hardware_diagnostics": True, "hardware_root": args.hardware_root})
        report = run_security_system_check(
            **optional,
            rules_path=args.rules,
            state_dir=args.state_dir,
            quarantine_dir=args.quarantine_dir,
            firewall_policy_path=args.firewall_policy,
            privacy_config_path=args.privacy_config,
            bundle_dir=args.verify_bundle,
            efivars_dir=args.efivars_dir,
            tpm_dir=args.tpm_dir,
        )
    except (OSError, ValueError) as exc:
        msg = _scrub_user_path(exc)
        print(f"security-system-check: {msg}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(f"WCOS Security System Check: {report['status'].upper()}")
        for chk in report["checks"]:
            print(f"  [{chk['status'].upper()}] {chk['id']}: {chk['summary']}")
        if "hardware_diagnostics" in report:
            hardware = report["hardware_diagnostics"]
            print(f"Hardware diagnostics: {hardware['status'].upper()}")
            for chk in hardware["checks"]:
                print(f"  [{chk['status'].upper()}] {chk['id']}: {chk['value']}")
                for entry in chk.get("vulnerabilities", []):
                    print(f"    {entry['name']}: {entry['state']}")
                if chk.get("unrecognized_count"):
                    print(f"    unrecognized entries: {chk['unrecognized_count']}")
        if "firewall_live" in report:
            live = report["firewall_live"]
            print(f"Loaded firewall: {live['state']} ({live['reason']})")
    return 1 if report["status"] == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
