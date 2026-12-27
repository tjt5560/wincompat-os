#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Opt-in one-click Compatibility Center report payload builder & privacy-redaction verifier.

Aligned with docs/compat/COMPATIBILITY_CENTER.md §6.2 and ADR-0005:
  - Strictly opt-in: default opt_in=False refuses export/submission fail-closed.
  - Exact transparent JSON preview: every field is shown verbatim before any save/send.
  - Zero network imports, zero automatic transmission.
  - Strict allow-list schema (schema="wcos-compat-report-v1") + independent fail-closed
    privacy-redaction verifier rejecting PII, hostnames, personal paths, IPs, emails,
    device/machine IDs, hardware serials, and secrets/tokens.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import pathlib
import re
import secrets
import stat
import sys
from typing import Any

SCHEMA = "wcos-compat-report-v1"
MAX_COMMENT_CHARS = 500
MAX_REPORT_BYTES = 16 * 1024  # 16 KiB cap for reading/verifying report JSON

ALLOWED_KEYS = frozenset({
    "schema",
    "app_id",
    "app_version",
    "wcos_version",
    "wine_version",
    "gpu_tier",
    "observed_status",
    "failed_checks",
    "alternative_installed",
    "comment",
})

ALLOWED_STATUSES = frozenset({
    "works",
    "works_with_issues",
    "unstable",
    "not_working",
})

ALLOWED_FAILED_CHECKS = frozenset({
    "launch",
    "window_render",
    "input",
    "audio",
    "save_open",
    "installer",
    "crash",
    "dpi_scaling",
    "other",
})

ALLOWED_GPU_TIERS = frozenset({
    "Full",
    "virtual-kms",
    "Desktop-only",
    "virtual-basic",
    "Unsupported",
    "unknown",
})

APP_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,80}$")
VERSION_RE = re.compile(r"^[a-zA-Z0-9._+-]{1,40}$")

# Privacy / PII / secret detection patterns (used by both scrubber and fail-closed verifier)
REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED-KEY]"),
    ("api_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED-TOKEN]"),
    ("bearer_secret", re.compile(r"(?i)(?:\bbearer\s+\S+|\b[A-Z0-9_]*?(?:authorization|api[_-]?key|password|passwd|secret|token)[A-Z0-9_]*\s*[:=]\s*\S+)"), "[REDACTED-SECRET]"),
    ("identity_env_var", re.compile(r"(?i)\b(?:USER|USERNAME|LOGNAME|COMPUTERNAME|HOSTNAME|USERPROFILE|HOME)\s*=\s*\S+"), "[REDACTED-ENV]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    ("win_user_path", re.compile(r"(?i)[A-Z]:[\\/]+Users[\\/]+[^\s\x22\x27<>|]+"), "[REDACTED-PATH]"),
    ("unc_path", re.compile(r"\\\\[A-Za-z0-9._-]+\\[^\s\x22\x27<>|]+"), "[REDACTED-PATH]"),
    ("unix_personal_path", re.compile(r"(?i)(?:^|(?<=[\s(\[\x22\x27=,:]))(?:(?:file://[A-Za-z0-9._-]*/*|/+)?(?:/home/[^\s\x22\x27)>,;]+|/Users/[^\s\x22\x27)>,;]+|/root(?:[\\/][^\s\x22\x27)>,;]*)?(?![A-Za-z0-9_-])|/workspace/[^\s\x22\x27)>,;]+|/run/media/[^\s\x22\x27)>,;]+|/media/[^\s\x22\x27)>,;]+|/mnt/[^\s\x22\x27)>,;]+)|~[A-Za-z0-9._-]*/[^\s\x22\x27)>,;]+)"), "[REDACTED-PATH]"),
    ("serial_kv", re.compile(r"(?i)\b(?:(?:board|chassis|product|disk|nvme|system|bios|motherboard|baseboard)_serial|serial(?:[_\s-]*number)?|s/n)\s*[:=]\s*(?!<redacted>|\[REDACTED)[^\s\x22\x27},;]+"), "[REDACTED-ID]"),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"), "[REDACTED-IP]"),
    ("mac_addr", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "[REDACTED-MAC]"),
    ("uuid_device_id", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "[REDACTED-ID]"),
)

FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")


def _local_sensitive_tokens() -> tuple[str, ...]:
    """Collect local hostname and username (if non-generic) to ensure they never leak."""
    tokens: set[str] = set()
    try:
        node = os.uname().nodename.strip()
        if len(node) >= 3 and node.lower() not in ("localhost", "wcos", "box"):
            tokens.add(node)
    except OSError:
        pass
    for env_key in ("USER", "LOGNAME", "USERNAME"):
        val = os.environ.get(env_key, "").strip()
        if len(val) >= 3 and val.lower() not in ("box", "root", "user", "wcos-user"):
            tokens.add(val)
    return tuple(sorted(tokens))


def redact_text(text: str, *, extra_sensitive: tuple[str, ...] = ()) -> str:
    """Scrub PII, personal paths, emails, IPs, MACs, UUIDs, hostnames, and secrets from free text."""
    cleaned = "".join(ch if (ch >= " " or ch in ("\n", "\t")) and ch != "\x7f" else " " for ch in text)
    def _apply_redaction_patterns(s: str) -> str:
        for _name, pattern, replacement in REDACTION_PATTERNS:
            s = pattern.sub(replacement, s)
        return s

    cleaned = _scrub_pct_tokens(cleaned, _apply_redaction_patterns)
    cleaned = _apply_redaction_patterns(cleaned)
    for tok in (*_local_sensitive_tokens(), *extra_sensitive):
        if len(tok) >= 3:
            cleaned = re.sub(re.escape(tok), "[REDACTED-HOST]", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.strip()
    if len(cleaned) > MAX_COMMENT_CHARS:
        cleaned = cleaned[: MAX_COMMENT_CHARS - 3].rstrip() + "..."
    return cleaned


def build_report_preview(
    *,
    app_id: str,
    app_version: str,
    wcos_version: str,
    wine_version: str,
    observed_status: str,
    failed_checks: list[str] | tuple[str, ...] = (),
    alternative_installed: bool = False,
    gpu_tier: str = "unknown",
    comment: str = "",
    extra_sensitive: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Construct an exact, transparent, privacy-scrubbed Compatibility Center report preview."""
    if not isinstance(app_id, str) or not APP_ID_RE.match(app_id):
        raise ValueError(f"invalid app_id: {app_id!r}")
    if not isinstance(app_version, str) or not VERSION_RE.match(app_version):
        raise ValueError(f"invalid app_version: {app_version!r}")
    if not isinstance(wcos_version, str) or not VERSION_RE.match(wcos_version):
        raise ValueError(f"invalid wcos_version: {wcos_version!r}")
    if not isinstance(wine_version, str) or not VERSION_RE.match(wine_version):
        raise ValueError(f"invalid wine_version: {wine_version!r}")
    if observed_status not in ALLOWED_STATUSES:
        raise ValueError(f"invalid observed_status: {observed_status!r}")
    if gpu_tier not in ALLOWED_GPU_TIERS:
        raise ValueError(f"invalid gpu_tier: {gpu_tier!r}")
    if type(alternative_installed) is not bool:
        raise ValueError("alternative_installed must be a boolean")

    norm_checks: list[str] = []
    for chk in failed_checks:
        if not isinstance(chk, str) or chk not in ALLOWED_FAILED_CHECKS:
            raise ValueError(f"invalid failed_check: {chk!r}")
        if chk not in norm_checks:
            norm_checks.append(chk)

    if not isinstance(comment, str):
        raise ValueError("comment must be a string")
    safe_comment = redact_text(comment, extra_sensitive=extra_sensitive)

    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "app_id": app_id,
        "app_version": app_version,
        "wcos_version": wcos_version,
        "wine_version": wine_version,
        "gpu_tier": gpu_tier,
        "observed_status": observed_status,
        "failed_checks": norm_checks,
        "alternative_installed": alternative_installed,
        "comment": safe_comment,
    }
    findings = verify_report_privacy(payload, extra_sensitive=extra_sensitive)
    if findings:
        raise ValueError(f"report failed privacy verification: {'; '.join(findings)}")
    return payload


def verify_report_privacy(
    payload: Any,
    *,
    extra_sensitive: tuple[str, ...] = (),
) -> list[str]:
    """Fail-closed privacy & schema verifier for a Compatibility Center report payload.

    Returns a list of violation strings (empty list means safe to preview/export).
    """
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]

    keys = set(payload.keys())
    extra_keys = sorted(keys - ALLOWED_KEYS)
    missing_keys = sorted(ALLOWED_KEYS - keys)
    if extra_keys:
        errors.append(f"forbidden/unexpected keys: {extra_keys}")
    if missing_keys:
        errors.append(f"missing required keys: {missing_keys}")
    if errors:
        return errors

    if payload["schema"] != SCHEMA:
        errors.append(f"unexpected schema: {payload['schema']!r}")
    if not isinstance(payload["app_id"], str) or not APP_ID_RE.match(payload["app_id"]):
        errors.append(f"invalid app_id: {payload['app_id']!r}")
    for vf in ("app_version", "wcos_version", "wine_version"):
        if not isinstance(payload[vf], str) or not VERSION_RE.match(payload[vf]):
            errors.append(f"invalid {vf}: {payload[vf]!r}")
    if payload["gpu_tier"] not in ALLOWED_GPU_TIERS:
        errors.append(f"invalid gpu_tier: {payload['gpu_tier']!r}")
    if payload["observed_status"] not in ALLOWED_STATUSES:
        errors.append(f"invalid observed_status: {payload['observed_status']!r}")
    if type(payload["alternative_installed"]) is not bool:
        errors.append("alternative_installed must be a boolean")

    checks = payload["failed_checks"]
    if not isinstance(checks, list) or any(not isinstance(c, str) or c not in ALLOWED_FAILED_CHECKS for c in checks):
        errors.append("failed_checks must be a list of allowed check identifiers")

    comment = payload["comment"]
    if not isinstance(comment, str):
        errors.append("comment must be a string")
    elif len(comment) > MAX_COMMENT_CHARS:
        errors.append(f"comment exceeds {MAX_COMMENT_CHARS} characters")

    # Scan every string value for residual PII / paths / hostnames / secrets
    sensitive = (*_local_sensitive_tokens(), *extra_sensitive)
    for k, v in payload.items():
        values = v if isinstance(v, list) else [v]
        for item in values:
            if not isinstance(item, str):
                continue
            for pname, pat, _repl in REDACTION_PATTERNS:
                if pname == "ipv4" and k in ("app_id", "app_version", "wcos_version", "wine_version"):
                    continue
                if pat.search(item):
                    errors.append(f"field {k!r} contains unredacted {pname}")
            for tok in sensitive:
                if len(tok) >= 3 and re.search(re.escape(tok), item, flags=re.IGNORECASE):
                    errors.append(f"field {k!r} contains local sensitive identifier")

    return errors


def format_preview_json(payload: dict[str, Any]) -> str:
    """Return deterministic, human-readable JSON preview of the exact payload."""
    return json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def _raw_cli_path(raw: str) -> pathlib.Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return pathlib.Path(raw)


def _check_safe_path_boundary(path: pathlib.Path, label: str = "path") -> None:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"refusing empty, whitespace-only, or control-character {label}")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing parent traversal in {label}: {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"refusing system path: {_scrub_user_path(path)}")
    cur = pathlib.Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlinked ancestor in {label}: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ValueError(f"refusing symlink in {label}: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ValueError(f"refusing non-regular special file in {label}: {_scrub_user_path(path)}")


def _check_safe_output_path(out_path: pathlib.Path) -> None:
    _check_safe_path_boundary(out_path, "output path")
    if out_path.is_symlink():
        raise ValueError(f"refusing symlink output path: {_scrub_user_path(out_path)}")
    if out_path.exists() and not out_path.is_file():
        raise ValueError(f"refusing non-regular output path: {_scrub_user_path(out_path)}")


def export_opt_in_report(
    payload: dict[str, Any],
    out_path: pathlib.Path,
    *,
    opt_in: bool = False,
    extra_sensitive: tuple[str, ...] = (),
) -> pathlib.Path:
    """Write a verified Compatibility Center report to disk ONLY when opt_in=True.

    Fail-closed: refuses if opt_in is not strictly True, if privacy verification fails,
    or if out_path is a symlink/FIFO/system path. Writes atomically with mode 0600.
    """
    if opt_in is not True:
        raise PermissionError("opt-in required: report export refused because opt_in is not True")
    findings = verify_report_privacy(payload, extra_sensitive=extra_sensitive)
    if findings:
        raise ValueError(f"privacy verification failed: {'; '.join(findings)}")
    _check_safe_output_path(out_path)

    rendered = format_preview_json(payload).encode("utf-8")
    if len(rendered) > MAX_REPORT_BYTES:
        raise ValueError("rendered report exceeds maximum size cap")

    existing_anc = None
    for cand in (out_path.parent, *out_path.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_anc))
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ValueError(f"refusing symlinked parent directory: {_scrub_user_path(existing_anc)}")
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(rendered)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while exporting compat report")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(out_path))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    return out_path


def load_and_verify_report_file(
    report_path: pathlib.Path,
    *,
    extra_sensitive: tuple[str, ...] = (),
) -> tuple[dict[str, Any] | None, list[str]]:
    """Fail-closed loader + privacy verifier for an existing report JSON file."""
    try:
        _check_safe_path_boundary(report_path, "report file")
    except ValueError as exc:
        return None, [str(exc)]
    try:
        st = os.lstat(str(report_path))
    except OSError as exc:
        return None, [f"cannot access report file: {_scrub_user_path(exc.strerror or exc)}"]
    if stat.S_ISLNK(st.st_mode):
        return None, ["refusing symlink report file"]
    if not stat.S_ISREG(st.st_mode):
        return None, ["refusing non-regular report file"]
    if (st.st_mode & 0o444) == 0:
        return None, ["refusing unreadable report file (mode 0000)"]
    if st.st_size > MAX_REPORT_BYTES:
        return None, [f"report file exceeds {MAX_REPORT_BYTES} bytes"]

    try:
        fd = os.open(str(report_path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        return None, [f"cannot open report file: {_scrub_user_path(exc.strerror or exc)}"]
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, ["refusing non-regular report file"]
        if (fst.st_mode & 0o444) == 0:
            return None, ["refusing unreadable report file (mode 0000)"]
        raw = os.read(fd, MAX_REPORT_BYTES + 1)
    except OSError as exc:
        return None, [f"cannot read report file: {_scrub_user_path(exc.strerror or exc)}"]
    finally:
        os.close(fd)
    if len(raw) > MAX_REPORT_BYTES:
        return None, [f"report file exceeds {MAX_REPORT_BYTES} bytes"]

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"disallowed JSON constant: {tok}")

    def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        data = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_const,
            object_pairs_hook=_strict_pairs,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        return None, [f"invalid JSON: {_scrub_user_path(exc)}"]

    findings = verify_report_privacy(data, extra_sensitive=extra_sensitive)
    return data, findings


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Opt-in Compatibility Center report builder & privacy verifier.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_prev = sub.add_parser("preview", help="Build and print an exact privacy-scrubbed JSON preview")
    p_prev.add_argument("--app-id", required=True)
    p_prev.add_argument("--app-version", default="unknown")
    p_prev.add_argument("--wcos-version", default="0.1.0")
    p_prev.add_argument("--wine-version", default="10.0")
    p_prev.add_argument("--status", required=True, choices=sorted(ALLOWED_STATUSES))
    p_prev.add_argument("--failed-check", action="append", default=[])
    p_prev.add_argument("--alternative-installed", action="store_true")
    p_prev.add_argument("--gpu-tier", default="unknown", choices=sorted(ALLOWED_GPU_TIERS))
    p_prev.add_argument("--comment", default="")
    p_prev.add_argument("--write", type=_raw_cli_path, default=None, help="Write report file (requires --opt-in)")
    p_prev.add_argument("--opt-in", action="store_true", help="Explicit user opt-in required to write report")

    p_ver = sub.add_parser("verify", help="Verify an existing report JSON file fail-closed")
    p_ver.add_argument("path", type=_raw_cli_path)

    args = ap.parse_args(argv)
    if args.cmd == "preview":
        try:
            payload = build_report_preview(
                app_id=args.app_id,
                app_version=args.app_version,
                wcos_version=args.wcos_version,
                wine_version=args.wine_version,
                observed_status=args.status,
                failed_checks=args.failed_check,
                alternative_installed=args.alternative_installed,
                gpu_tier=args.gpu_tier,
                comment=args.comment,
            )
            if args.write is not None:
                export_opt_in_report(payload, args.write, opt_in=args.opt_in)
        except (OSError, ValueError) as exc:
            print(f"COMPAT-REPORT: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
            return 2
        sys.stdout.write(format_preview_json(payload))
        return 0

    _data, findings = load_and_verify_report_file(args.path)
    if findings:
        print(f"COMPAT-REPORT: FAIL ({len(findings)} findings)", file=sys.stderr)
        for f in findings:
            print(f"  - {_scrub_user_path(f)}", file=sys.stderr)
        return 1
    print("COMPAT-REPORT: PASS (0 privacy/schema findings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
