#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 5 unattended answer-file validator and package allow-list gate.

Implements Installer M1 criteria 9 (unattended mode), 11-13 (offline local
account, privacy defaults, neutral search choice per ADR-0005), 14 (installed
package allow-list diff), and 17 (validated input: one-line fail-closed errors
or safe defaults, never a crash).

Zero network imports. Never touches real block devices.

Exit codes (per docs/ARCHITECTURE.md):
  0 - Valid answer file / package list matches allow-list.
  1 - Validation or allow-list findings detected.
  2 - Invocation, file-safety, or I/O error.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

MAX_INPUT_BYTES = 64 * 1024  # 64 KiB cap for answer files / allow-lists

ALLOWED_SECTIONS = frozenset({"meta", "install", "account", "privacy", "search"})
ALLOWED_KEYS: Dict[str, FrozenSet[str]] = {
    "meta": frozenset({"schema_version", "mode"}),
    "install": frozenset(
        {
            "install_type",
            "confirm_erase_disk",
            "offline_mode",
            "locale",
            "keyboard",
            "timezone",
            "theme",
            "encryption",
        }
    ),
    "account": frozenset(
        {
            "account_type",
            "username",
            "full_name",
            "password_mode",
            "password_hash",
            "acknowledge_no_password_warning",
        }
    ),
    "privacy": frozenset(
        {
            "diagnostic_reports",
            "security_cloud_lookups",
            "security_sample_upload",
            "location_services",
            "ads_and_promotions",
            "bundled_third_party_apps",
            "anonymous_update_checks",
        }
    ),
    "search": frozenset({"choice", "custom_url"}),
}

ALLOWED_INSTALL_TYPES = frozenset({"alongside", "replace_disk", "custom"})
ALLOWED_THEMES = frozenset({"aurora", "glass-silk", "dusk-ridges"})
ALLOWED_PASSWORD_MODES = frozenset({"password", "pin", "none"})
ALLOWED_SEARCH_CHOICES = frozenset(
    {"none", "decide_later", "custom", "brave", "duckduckgo", "kagi", "qwant", "startpage"}
)

RESERVED_USERNAMES = frozenset(
    {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "www-data",
        "backup",
        "list",
        "irc",
        "nobody",
        "systemd-network",
        "systemd-resolve",
        "wcos-app",
    }
)

_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_LOCALE_RE = re.compile(r"^[a-z]{2,3}(_[A-Z]{2})?(\.[A-Za-z0-9-]+)?$")
_KEYBOARD_RE = re.compile(r"^[a-z0-9_-]{1,24}$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$")
_CRYPT_HASH_RE = re.compile(r"^\$(6|y|argon2id)\$[A-Za-z0-9./$+=_-]{16,256}$")
_CUSTOM_SEARCH_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/[^\s<>\"']*\{query\}[^\s<>\"']*$")
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?$")


class AnswerFileError(Exception):
    """Raised when an input file cannot be safely opened or parsed."""


class AllowlistError(Exception):
    """Raised when a package allow-list file is malformed or unsafe."""


@dataclasses.dataclass(frozen=True)
class AnswerConfig:
    schema_version: int = 1
    mode: str = "unattended"
    install_type: str = "alongside"
    confirm_erase_disk: bool = False
    offline_mode: bool = True
    locale: str = "en_US.UTF-8"
    keyboard: str = "us"
    timezone: str = "UTC"
    theme: str = "aurora"
    encryption: bool = True
    account_type: str = "local"
    username: str = "user"
    full_name: str = ""
    password_mode: str = "password"
    password_hash: str = ""
    acknowledge_no_password_warning: bool = False
    diagnostic_reports: bool = False
    security_cloud_lookups: bool = False
    security_sample_upload: bool = False
    location_services: bool = False
    ads_and_promotions: bool = False
    bundled_third_party_apps: bool = False
    anonymous_update_checks: bool = True
    search_choice: str = "none"
    search_custom_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class PackageAllowlist:
    allowed: FrozenSet[str]
    forbidden_exact: FrozenSet[str]
    forbidden_prefixes: Tuple[str, ...]
    groups: Dict[str, Tuple[str, ...]]


def _one_line(msg: str) -> str:
    return " ".join(msg.split())


def _assert_safe_input_path(path: Path, label: str = "input") -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw:
        raise AnswerFileError(f"{label}: empty or NUL path refused")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise AnswerFileError(f"{label}: control character in path refused")
    if ".." in path.parts:
        raise AnswerFileError(f"{label}: path traversal refused: {path}")
    if path.is_symlink():
        raise AnswerFileError(f"{label}: symlink refused: {path}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise AnswerFileError(f"{label}: symlinked ancestor refused: {ancestor}")
    for candidate in (raw, str(path.resolve(strict=False))):
        for forbidden in ("/dev", "/proc", "/sys"):
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise AnswerFileError(f"refusing system path: {path}")


def read_safe_regular_text(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> str:
    """Open a regular file with O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, verify S_ISREG, and enforce size cap."""
    _assert_safe_input_path(path, "input")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise AnswerFileError(_one_line(f"cannot open {path}: {exc.strerror or exc}")) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AnswerFileError(f"refusing non-regular file: {path}")
        if st.st_size > max_bytes:
            raise AnswerFileError(f"file exceeds {max_bytes} byte limit: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1  # owned by fh now
            raw = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > max_bytes:
        raise AnswerFileError(f"file exceeds {max_bytes} byte limit: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AnswerFileError(_one_line(f"invalid UTF-8 in {path}: {exc}")) from exc


def _require_bool(val: Any, field: str, findings: List[str], default: bool) -> bool:
    if not isinstance(val, bool):
        findings.append(f"{field} must be a boolean")
        return default
    return val


def _require_str(val: Any, field: str, findings: List[str], default: str) -> str:
    if not isinstance(val, str):
        findings.append(f"{field} must be a string")
        return default
    if any(ord(ch) < 32 for ch in val):
        findings.append(f"{field} contains control characters")
        return default
    return val


def validate_answer_data(
    data: Dict[str, Any], *, require_privacy_defaults: bool = False
) -> Tuple[Optional[AnswerConfig], List[str]]:
    """Validate parsed TOML dict against WCOS unattended answer-file schema."""
    findings: List[str] = []
    if not isinstance(data, dict):
        return None, ["answer file root must be a TOML table"]

    for sec in sorted(data.keys()):
        if sec not in ALLOWED_SECTIONS:
            findings.append(f"unknown section [{sec}]")
            continue
        sec_val = data[sec]
        if not isinstance(sec_val, dict):
            findings.append(f"section [{sec}] must be a table")
            continue
        for key in sorted(sec_val.keys()):
            if key not in ALLOWED_KEYS[sec]:
                findings.append(f"unknown or forbidden key '{sec}.{key}'")

    # [meta]
    meta = data.get("meta", {}) if isinstance(data.get("meta"), dict) else {}
    schema_version = meta.get("schema_version")
    if schema_version != 1 or isinstance(schema_version, bool):
        findings.append("meta.schema_version must be integer 1")
        schema_version = 1
    mode = _require_str(meta.get("mode", "unattended"), "meta.mode", findings, "unattended")
    if mode not in {"unattended", "interactive"}:
        findings.append(f"meta.mode must be 'unattended' or 'interactive', got {mode!r}")

    # [install]
    inst = data.get("install", {}) if isinstance(data.get("install"), dict) else {}
    install_type = _require_str(
        inst.get("install_type", "alongside"), "install.install_type", findings, "alongside"
    )
    if install_type not in ALLOWED_INSTALL_TYPES:
        findings.append(
            f"install.install_type must be one of {sorted(ALLOWED_INSTALL_TYPES)}, got {install_type!r}"
        )
    confirm_erase = _require_bool(
        inst.get("confirm_erase_disk", False), "install.confirm_erase_disk", findings, False
    )
    if install_type == "replace_disk" and not confirm_erase:
        findings.append("install.install_type='replace_disk' requires install.confirm_erase_disk=true")
    offline_mode = _require_bool(
        inst.get("offline_mode", True), "install.offline_mode", findings, True
    )
    if not offline_mode:
        findings.append("install.offline_mode must be true (WCOS installs offline with no network)")

    locale = _require_str(inst.get("locale", "en_US.UTF-8"), "install.locale", findings, "en_US.UTF-8")
    if not _LOCALE_RE.match(locale):
        findings.append(f"install.locale has invalid format: {locale!r}")
    keyboard = _require_str(inst.get("keyboard", "us"), "install.keyboard", findings, "us")
    if not _KEYBOARD_RE.match(keyboard):
        findings.append(f"install.keyboard has invalid format: {keyboard!r}")
    timezone = _require_str(inst.get("timezone", "UTC"), "install.timezone", findings, "UTC")
    if not _TIMEZONE_RE.match(timezone) or ".." in timezone:
        findings.append(f"install.timezone has invalid format: {timezone!r}")
    theme = _require_str(inst.get("theme", "aurora"), "install.theme", findings, "aurora")
    if theme not in ALLOWED_THEMES:
        findings.append(f"install.theme must be one of {sorted(ALLOWED_THEMES)}, got {theme!r}")
    encryption = _require_bool(inst.get("encryption", True), "install.encryption", findings, True)

    # [account]
    acct = data.get("account", {}) if isinstance(data.get("account"), dict) else {}
    account_type = _require_str(
        acct.get("account_type", "local"), "account.account_type", findings, "local"
    )
    if account_type != "local":
        findings.append("account.account_type must be 'local' (online accounts are never required)")

    username = _require_str(acct.get("username", ""), "account.username", findings, "")
    if not username:
        findings.append("account.username is required")
    elif not _USERNAME_RE.match(username):
        findings.append(f"account.username {username!r} is not a valid POSIX local username")
    elif username in RESERVED_USERNAMES:
        findings.append(f"account.username {username!r} is a reserved system account")

    full_name = _require_str(acct.get("full_name", ""), "account.full_name", findings, "")
    if len(full_name) > 64:
        findings.append("account.full_name exceeds 64 characters")

    password_mode = _require_str(
        acct.get("password_mode", "password"), "account.password_mode", findings, "password"
    )
    if password_mode not in ALLOWED_PASSWORD_MODES:
        findings.append(
            f"account.password_mode must be one of {sorted(ALLOWED_PASSWORD_MODES)}, got {password_mode!r}"
        )
    ack_no_pw = _require_bool(
        acct.get("acknowledge_no_password_warning", False),
        "account.acknowledge_no_password_warning",
        findings,
        False,
    )
    password_hash = _require_str(
        acct.get("password_hash", ""), "account.password_hash", findings, ""
    )
    if password_mode == "none":
        if not ack_no_pw:
            findings.append(
                "account.password_mode='none' requires account.acknowledge_no_password_warning=true"
            )
        if password_hash:
            findings.append("account.password_hash must be empty when account.password_mode='none'")
    else:
        if password_hash and not _CRYPT_HASH_RE.match(password_hash):
            findings.append(
                "account.password_hash must be a salted $6$, $y$, or $argon2id$ hash (never plaintext)"
            )

    # [privacy]
    priv = data.get("privacy", {}) if isinstance(data.get("privacy"), dict) else {}
    diag = _require_bool(
        priv.get("diagnostic_reports", False), "privacy.diagnostic_reports", findings, False
    )
    cloud = _require_bool(
        priv.get("security_cloud_lookups", False),
        "privacy.security_cloud_lookups",
        findings,
        False,
    )
    sample = _require_bool(
        priv.get("security_sample_upload", False),
        "privacy.security_sample_upload",
        findings,
        False,
    )
    loc = _require_bool(
        priv.get("location_services", False), "privacy.location_services", findings, False
    )
    ads = _require_bool(
        priv.get("ads_and_promotions", False), "privacy.ads_and_promotions", findings, False
    )
    bloat = _require_bool(
        priv.get("bundled_third_party_apps", False),
        "privacy.bundled_third_party_apps",
        findings,
        False,
    )
    updates = _require_bool(
        priv.get("anonymous_update_checks", True),
        "privacy.anonymous_update_checks",
        findings,
        True,
    )

    if ads:
        findings.append("privacy.ads_and_promotions must be false (ADR-0005)")
    if bloat:
        findings.append("privacy.bundled_third_party_apps must be false (ADR-0005)")
    if require_privacy_defaults:
        for flag_name, flag_val in (
            ("privacy.diagnostic_reports", diag),
            ("privacy.security_cloud_lookups", cloud),
            ("privacy.security_sample_upload", sample),
            ("privacy.location_services", loc),
        ):
            if flag_val:
                findings.append(f"{flag_name} must be false under strict privacy defaults")

    # [search]
    srch = data.get("search", {}) if isinstance(data.get("search"), dict) else {}
    search_choice = _require_str(srch.get("choice", "none"), "search.choice", findings, "none")
    if search_choice not in ALLOWED_SEARCH_CHOICES:
        findings.append(
            f"search.choice must be one of {sorted(ALLOWED_SEARCH_CHOICES)}, got {search_choice!r}"
        )
    custom_url = _require_str(srch.get("custom_url", ""), "search.custom_url", findings, "")
    if search_choice == "custom":
        if not custom_url:
            findings.append("search.custom_url is required when search.choice='custom'")
        elif "@" in custom_url.split("/", 3)[2] if custom_url.startswith("https://") else True:
            findings.append("search.custom_url must be https:// without embedded credentials")
        elif not _CUSTOM_SEARCH_URL_RE.match(custom_url):
            findings.append(
                "search.custom_url must be a valid https:// URL containing the {query} placeholder"
            )
    else:
        if custom_url:
            findings.append("search.custom_url must be empty unless search.choice='custom'")

    if findings:
        return None, findings

    return (
        AnswerConfig(
            schema_version=schema_version,
            mode=mode,
            install_type=install_type,
            confirm_erase_disk=confirm_erase,
            offline_mode=offline_mode,
            locale=locale,
            keyboard=keyboard,
            timezone=timezone,
            theme=theme,
            encryption=encryption,
            account_type=account_type,
            username=username,
            full_name=full_name,
            password_mode=password_mode,
            password_hash=password_hash,
            acknowledge_no_password_warning=ack_no_pw,
            diagnostic_reports=diag,
            security_cloud_lookups=cloud,
            security_sample_upload=sample,
            location_services=loc,
            ads_and_promotions=ads,
            bundled_third_party_apps=bloat,
            anonymous_update_checks=updates,
            search_choice=search_choice,
            search_custom_url=custom_url,
        ),
        [],
    )


def load_answer_file(
    path: Path, *, require_privacy_defaults: bool = False
) -> Tuple[Optional[AnswerConfig], List[str]]:
    text = read_safe_regular_text(path)
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return None, [_one_line(f"malformed TOML in {path.name}: {exc}")]
    return validate_answer_data(raw, require_privacy_defaults=require_privacy_defaults)


def load_answer_file_or_defaults(
    path: Path, *, require_privacy_defaults: bool = False
) -> Tuple[AnswerConfig, Optional[str]]:
    """Criterion 17 helper: never crashes; returns safe defaults + one-line error on bad input."""
    try:
        cfg, findings = load_answer_file(
            path, require_privacy_defaults=require_privacy_defaults
        )
    except AnswerFileError as exc:
        return AnswerConfig(), _one_line(str(exc))

    if cfg is not None and not findings:
        return cfg, None
    summary = "; ".join(findings) if findings else "invalid answer file"
    return AnswerConfig(), _one_line(summary)


def load_package_allowlist(path: Path) -> PackageAllowlist:
    try:
        text = read_safe_regular_text(path)
        data = tomllib.loads(text)
    except (AnswerFileError, tomllib.TOMLDecodeError) as exc:
        raise AllowlistError(_one_line(f"invalid allow-list {path}: {exc}")) from exc

    meta = data.get("meta")
    if not isinstance(meta, dict) or meta.get("schema_version") != 1:
        raise AllowlistError(f"{path}: meta.schema_version must be 1")

    groups_raw = data.get("groups")
    if not isinstance(groups_raw, dict) or not groups_raw:
        raise AllowlistError(f"{path}: [groups] table is required")

    allowed: Set[str] = set()
    groups: Dict[str, Tuple[str, ...]] = {}
    for gname, pkgs in groups_raw.items():
        if not isinstance(pkgs, list) or not all(isinstance(p, str) for p in pkgs):
            raise AllowlistError(f"{path}: groups.{gname} must be a list of package names")
        for pkg in pkgs:
            if not _PKG_NAME_RE.match(pkg):
                raise AllowlistError(f"{path}: invalid package name {pkg!r} in groups.{gname}")
            allowed.add(pkg)
        groups[gname] = tuple(pkgs)

    forb = data.get("forbidden", {})
    if not isinstance(forb, dict):
        raise AllowlistError(f"{path}: [forbidden] must be a table")
    forb_exact = forb.get("exact", [])
    forb_prefixes = forb.get("prefixes", [])
    if not isinstance(forb_exact, list) or not all(isinstance(p, str) for p in forb_exact):
        raise AllowlistError(f"{path}: forbidden.exact must be a list of strings")
    if not isinstance(forb_prefixes, list) or not all(isinstance(p, str) for p in forb_prefixes):
        raise AllowlistError(f"{path}: forbidden.prefixes must be a list of strings")

    overlap = allowed.intersection(forb_exact)
    if overlap:
        raise AllowlistError(f"{path}: packages appear in both allow-list and forbidden: {sorted(overlap)}")

    return PackageAllowlist(
        allowed=frozenset(allowed),
        forbidden_exact=frozenset(forb_exact),
        forbidden_prefixes=tuple(forb_prefixes),
        groups=groups,
    )


def parse_package_list_text(text: str) -> List[str]:
    pkgs: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for token in re.split(r"[\s,]+", line):
            tok = token.strip()
            if tok:
                pkgs.append(tok)
    return pkgs


def check_package_allowlist(
    installed: Sequence[str], allowlist: PackageAllowlist
) -> Dict[str, Any]:
    """Compare installed package list against WCOS allow-list (Criterion 14)."""
    installed_set = sorted(set(installed))
    unexpected: List[str] = []
    forbidden_hits: List[str] = []
    invalid_names: List[str] = []

    for pkg in installed_set:
        if not _PKG_NAME_RE.match(pkg):
            invalid_names.append(pkg)
            continue
        if pkg in allowlist.forbidden_exact or any(
            pkg.startswith(pref) for pref in allowlist.forbidden_prefixes
        ):
            forbidden_hits.append(pkg)
        if pkg not in allowlist.allowed:
            unexpected.append(pkg)

    ok = not unexpected and not forbidden_hits and not invalid_names
    return {
        "ok": ok,
        "installed_count": len(installed_set),
        "allowlist_count": len(allowlist.allowed),
        "unexpected": unexpected,
        "forbidden": forbidden_hits,
        "invalid_names": invalid_names,
    }


def extract_build_image_packages(
    build_script: Path, desktop_script: Path
) -> List[str]:
    """Extract PKGS, WINE_PKGS, and desktop --packages from kernel/systemd-image scripts."""
    text = read_safe_regular_text(build_script, max_bytes=256 * 1024)
    pkgs: List[str] = []
    for var in ("PKGS", "WINE_PKGS"):
        m = re.search(rf'^{var}="([^"]+)"', text, re.M)
        if not m:
            raise AllowlistError(f"could not find {var}= in {build_script}")
        pkgs.extend(parse_package_list_text(m.group(1)))

    proc = subprocess.run(
        ["bash", str(desktop_script), "--packages"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AllowlistError(
            _one_line(f"{desktop_script} --packages failed ({proc.returncode}): {proc.stderr}")
        )
    pkgs.extend(parse_package_list_text(proc.stdout))
    return sorted(set(pkgs))


def main(argv: Optional[Sequence[str]] = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_allowlist = Path(__file__).resolve().parent / "package_allowlist.toml"

    parser = argparse.ArgumentParser(
        description="WCOS Phase 5 unattended answer-file validator & package allow-list gate."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ans = sub.add_parser("validate-answer", help="Validate an unattended TOML answer file.")
    p_ans.add_argument("answer_file", type=Path)
    p_ans.add_argument(
        "--require-privacy-defaults",
        action="store_true",
        help="Fail if any optional data-sharing switch is enabled.",
    )
    p_ans.add_argument("--json", action="store_true", dest="json_out")

    p_pkg = sub.add_parser("check-packages", help="Diff an installed package list against allow-list.")
    p_pkg.add_argument("package_list", type=Path)
    p_pkg.add_argument("--allowlist", type=Path, default=default_allowlist)
    p_pkg.add_argument("--json", action="store_true", dest="json_out")

    p_bi = sub.add_parser(
        "check-build-image",
        help="Verify kernel/systemd-image package lists against installer/package_allowlist.toml.",
    )
    p_bi.add_argument(
        "--build-script",
        type=Path,
        default=repo_root / "kernel" / "systemd-image" / "build-image.sh",
    )
    p_bi.add_argument(
        "--desktop-script",
        type=Path,
        default=repo_root / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
    )
    p_bi.add_argument("--allowlist", type=Path, default=default_allowlist)
    p_bi.add_argument("--json", action="store_true", dest="json_out")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "validate-answer":
            cfg, findings = load_answer_file(
                args.answer_file, require_privacy_defaults=args.require_privacy_defaults
            )
            if findings or cfg is None:
                if args.json_out:
                    print(json.dumps({"ok": False, "findings": findings}, indent=2, allow_nan=False))
                else:
                    print(f"FAIL: {'; '.join(findings)}", file=sys.stderr)
                return 1
            if args.json_out:
                print(json.dumps({"ok": True, "config": cfg.to_dict()}, indent=2, allow_nan=False))
            else:
                print(
                    f"OK: answer file valid (install_type={cfg.install_type}, "
                    f"account={cfg.username}, search={cfg.search_choice})"
                )
            return 0

        if args.cmd == "check-packages":
            allowlist = load_package_allowlist(args.allowlist)
            installed = parse_package_list_text(read_safe_regular_text(args.package_list, max_bytes=512 * 1024))
            res = check_package_allowlist(installed, allowlist)
            if args.json_out:
                print(json.dumps(res, indent=2, allow_nan=False))
            elif res["ok"]:
                print(
                    f"OK: {res['installed_count']} installed packages match allow-list "
                    f"({res['allowlist_count']} allowed, 0 unexpected, 0 forbidden)"
                )
            else:
                print(
                    f"FAIL: unexpected={res['unexpected']} forbidden={res['forbidden']} "
                    f"invalid={res['invalid_names']}",
                    file=sys.stderr,
                )
            return 0 if res["ok"] else 1

        if args.cmd == "check-build-image":
            allowlist = load_package_allowlist(args.allowlist)
            installed = extract_build_image_packages(args.build_script, args.desktop_script)
            res = check_package_allowlist(installed, allowlist)
            if args.json_out:
                print(json.dumps(res, indent=2, allow_nan=False))
            elif res["ok"]:
                print(
                    f"OK: {res['installed_count']} build-image packages match allow-list "
                    f"(0 unexpected, 0 forbidden)"
                )
            else:
                print(
                    f"FAIL: unexpected={res['unexpected']} forbidden={res['forbidden']}",
                    file=sys.stderr,
                )
            return 0 if res["ok"] else 1
    except (AnswerFileError, AllowlistError) as exc:
        print(f"error: {_one_line(str(exc))}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
