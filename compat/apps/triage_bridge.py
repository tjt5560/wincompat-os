#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Phase 6 Exit 4 triage bridge combining wcos-compat-report-v1 with optional wcos-hw-report-v1.

Validates both inputs fail-closed (schema version, size caps, regular non-symlink
files, no /dev|/proc|/sys paths, and independent PII/secret scanning) and emits a
bounded, deterministic, PII-free `wcos-compat-triage-bridge-v1` summary (JSON or
Markdown) for outside-tester intake.

Zero network, zero telemetry, stdlib-only.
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
import tempfile
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compat_report  # noqa: E402
import feedback_triage  # noqa: E402

SCHEMA_VERSION = "wcos-compat-triage-bridge-v1"
EXPECTED_HW_SCHEMA = "wcos-hw-report-v1"
MAX_HW_REPORT_BYTES = 256 * 1024  # 256 KiB cap for wcos-hw-report-v1 JSON
REQUIRED_HW_SECTIONS = ("hwcheck", "sleep", "display", "ab_rollback", "firmware")
FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")

SERIAL_KV_RE = re.compile(r"(?i)\b(?:(?:board|chassis|product|disk|nvme|system|bios|motherboard|baseboard)_serial|serial(?:[_\s-]*number)?|s/n)\s*[:=]\s*(?!<redacted>|\[REDACTED)[^\s\x22\x27},;]+")
DEFAULT_COMPAT_CENTER = HERE / "compat_center.json"


class BridgeError(ValueError):
    """Fail-closed validation error raised by the offline triage bridge."""


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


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


def _check_not_system_path(path: pathlib.Path, label: str) -> None:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise BridgeError(f"{label}: refusing empty, whitespace-only, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise BridgeError(f"{label}: refusing parent traversal in {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise BridgeError(f"{label}: refusing system path {_scrub_user_path(path)}")
    cur = pathlib.Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise BridgeError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise BridgeError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
            raise BridgeError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise BridgeError(f"{label}: refusing non-directory ancestor in {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise BridgeError(f"{label}: refusing symlink {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise BridgeError(f"{label}: refusing special file {_scrub_user_path(path)}")


def _read_safe_regular_json(path: pathlib.Path, *, max_bytes: int, label: str) -> dict[str, Any]:
    _check_not_system_path(path, label)
    try:
        st = os.lstat(str(path))
    except OSError as exc:
        raise BridgeError(f"{label}: cannot stat {_scrub_user_path(path)}: {_scrub_user_path(exc)}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise BridgeError(f"{label}: refusing symlink or non-regular file {path.name}")
    if (st.st_mode & 0o444) == 0:
        raise BridgeError(f"{label}: refusing unreadable file (mode 0000) {path.name}")
    if st.st_size == 0:
        raise BridgeError(f"{label}: file is empty ({path.name})")
    if st.st_size > max_bytes:
        raise BridgeError(f"{label}: file exceeds {max_bytes} byte cap ({st.st_size} bytes)")

    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise BridgeError(f"{label}: read exceeded {max_bytes} byte cap")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise BridgeError(f"{label}: malformed JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise BridgeError(f"{label}: top-level JSON must be an object")
    return data


def _scan_value_for_pii(value: Any, *, path: str = "$") -> list[str]:
    """Recursively scan any JSON structure for unredacted PII or secrets."""
    findings: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            findings.extend(_scan_value_for_pii(v, path=f"{path}.{k}"))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            findings.extend(_scan_value_for_pii(item, path=f"{path}[{idx}]"))
    elif isinstance(value, str):
        for name, pattern, _replacement in compat_report.REDACTION_PATTERNS:
            if pattern.search(value):
                findings.append(f"{path}: unredacted {name}")
        if SERIAL_KV_RE.search(value):
            findings.append(f"{path}: unredacted serial")
    return findings


def validate_hw_report(hw_data: dict[str, Any]) -> dict[str, Any]:
    """Validate a wcos-hw-report-v1 object fail-closed and return a bounded summary."""
    if not isinstance(hw_data, dict):
        raise BridgeError("hw_report: top-level JSON must be an object")
    schema = hw_data.get("schema")
    if schema != EXPECTED_HW_SCHEMA:
        raise BridgeError(
            f"hw_report: schema mismatch (expected {EXPECTED_HW_SCHEMA!r}, got {schema!r})"
        )
    if hw_data.get("offline_only") is not True:
        raise BridgeError("hw_report: offline_only must be true")
    if hw_data.get("telemetry_enabled") is not False:
        raise BridgeError("hw_report: telemetry_enabled must be false")
    if hw_data.get("pii_scrubbed") is not True:
        raise BridgeError("hw_report: pii_scrubbed must be true")

    sections = hw_data.get("sections")
    if not isinstance(sections, dict):
        raise BridgeError("hw_report: missing sections object")
    for sec_name in REQUIRED_HW_SECTIONS:
        if not isinstance(sections.get(sec_name), dict):
            raise BridgeError(f"hw_report: missing or invalid section {sec_name!r}")

    pii_hits = _scan_value_for_pii(hw_data, path="hw_report")
    if pii_hits:
        raise BridgeError(f"hw_report: unredacted PII detected ({'; '.join(pii_hits[:5])})")

    hwcheck = sections["hwcheck"]
    sleep = sections["sleep"]
    display = sections["display"]
    ab = sections["ab_rollback"]
    fw = sections["firmware"]

    gpu_info = hwcheck.get("gpu") if isinstance(hwcheck.get("gpu"), dict) else {}
    gpu_tier = str(gpu_info.get("tier") or hwcheck.get("gpu_tier") or "unknown")
    gpu_driver = str(gpu_info.get("driver_default") or hwcheck.get("gpu_driver") or "unknown")
    outputs = display.get("outputs") if isinstance(display.get("outputs"), list) else []
    display_count = display.get("connected_count", len(outputs))
    if not isinstance(display_count, int) or isinstance(display_count, bool) or display_count < 0:
        raise BridgeError("hw_report: display.connected_count must be a non-negative integer")
    blob_count = fw.get("blob_count", 0)
    if not isinstance(blob_count, int) or isinstance(blob_count, bool) or blob_count < 0:
        raise BridgeError("hw_report: firmware.blob_count must be a non-negative integer")

    return {
        "schema": EXPECTED_HW_SCHEMA,
        "hwcheck_overall": str(hwcheck.get("overall") or hwcheck.get("preflight_status") or "unknown"),
        "gpu_tier": gpu_tier,
        "gpu_driver": gpu_driver,
        "sleep_status": str(sleep.get("status", "unknown")),
        "display_count": display_count,
        "ab_active_slot": str(ab.get("active_slot", "none")),
        "ab_rollback_available": bool(ab.get("rollback_available", False)),
        "firmware_blob_count": blob_count,
    }


def merge_intake_reports(
    compat_report_path: pathlib.Path,
    *,
    hw_report_path: pathlib.Path | None = None,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Verify and merge a wcos-compat-report-v1 with an optional wcos-hw-report-v1."""
    _check_not_system_path(compat_report_path, "compat_report")
    try:
        st = os.lstat(str(compat_report_path))
    except OSError as exc:
        raise BridgeError(f"compat_report: cannot stat {_scrub_user_path(compat_report_path)}: {_scrub_user_path(exc)}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise BridgeError(f"compat_report: refusing symlink or non-regular file {compat_report_path.name}")
    if (st.st_mode & 0o444) == 0:
        raise BridgeError(f"compat_report: refusing unreadable file (mode 0000) {compat_report_path.name}")

    report, verrs = compat_report.load_and_verify_report_file(compat_report_path)
    if verrs or report is None:
        raise BridgeError(
            f"compat_report: failed verification ({'; '.join(verrs) or 'invalid'})"
        )

    _check_not_system_path(compat_center_path, "compat_center")
    cc_index = feedback_triage._load_compat_center_index(compat_center_path)
    triage_bucket = feedback_triage.classify_report(report, cc_index)
    app_id = str(report["app_id"])
    corpus_entry = cc_index.get(app_id)
    corpus_status = str(corpus_entry.get("status")) if corpus_entry else "unknown"

    hw_summary: dict[str, Any] | None = None
    gpu_tier_match = "not_attached"
    if hw_report_path is not None:
        hw_raw = _read_safe_regular_json(
            hw_report_path,
            max_bytes=MAX_HW_REPORT_BYTES,
            label="hw_report",
        )
        hw_summary = validate_hw_report(hw_raw)
        rep_tier = str(report.get("gpu_tier", "unknown"))
        hw_tier = str(hw_summary.get("gpu_tier", "unknown"))
        if rep_tier == "unknown" or hw_tier == "unknown":
            gpu_tier_match = "unknown"
        elif rep_tier == hw_tier:
            gpu_tier_match = "match"
        else:
            gpu_tier_match = "mismatch"

    merged: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_verified_clean": True,
        "triage_bucket": triage_bucket,
        "gpu_tier_match": gpu_tier_match,
        "compat": {
            "schema": compat_report.SCHEMA,
            "app_id": app_id,
            "app_version": str(report.get("app_version", "unknown")),
            "corpus_status": corpus_status,
            "observed_status": str(report.get("observed_status", "")),
            "failed_checks": list(report.get("failed_checks", [])),
            "alternative_installed": bool(report.get("alternative_installed", False)),
            "gpu_tier": str(report.get("gpu_tier", "unknown")),
            "wcos_version": str(report.get("wcos_version", "")),
            "wine_version": str(report.get("wine_version", "")),
            "comment": str(report.get("comment", "")),
        },
        "hardware": hw_summary,
    }

    # Final fail-closed PII sweep over the merged summary.
    merged_pii = _scan_value_for_pii(merged, path="merged")
    if merged_pii:
        raise BridgeError(f"merged summary failed PII gate ({'; '.join(merged_pii[:5])})")
    return merged


def render_bridge_markdown(summary: dict[str, Any]) -> str:
    """Render a deterministic, PII-free Markdown triage summary."""
    c = summary["compat"]
    hw = summary.get("hardware")
    lines = [
        "# WCOS Outside-Tester Triage Bridge Summary",
        "",
        f"- **Schema:** `{summary['schema']}`",
        f"- **Triage bucket:** `{summary['triage_bucket']}`",
        f"- **App:** `{c['app_id']}` (`{c['app_version']}`, corpus: `{c['corpus_status']}`, observed: `{c['observed_status']}`)",
        f"- **WCOS / Wine:** `{c['wcos_version']}` / `{c['wine_version']}`",
        f"- **Report GPU tier:** `{c['gpu_tier']}` (hardware match: `{summary['gpu_tier_match']}`)",
    ]
    if c["comment"]:
        safe_comment = c["comment"].replace("\n", " ").strip()
        lines.append(f"- **Tester note:** {safe_comment}")
    if hw is not None:
        lines.extend(
            [
                "",
                "## Attached Hardware Diagnostics (`wcos-hw-report-v1`)",
                "",
                f"- **Overall hwcheck:** `{hw['hwcheck_overall']}`",
                f"- **GPU tier / driver:** `{hw['gpu_tier']}` / `{hw['gpu_driver']}`",
                f"- **Sleep status:** `{hw['sleep_status']}`",
                f"- **Connected displays:** `{hw['display_count']}`",
                f"- **A/B active slot:** `{hw['ab_active_slot']}` (rollback available: `{hw['ab_rollback_available']}`)",
                f"- **Firmware blobs:** `{hw['firmware_blob_count']}`",
            ]
        )
    else:
        lines.append("- **Hardware diagnostics:** not attached")
    lines.append("")
    return "\n".join(lines)


def _write_atomic_0600(dest: pathlib.Path, content: str) -> None:
    _check_not_system_path(dest, "out")
    try:
        st_dst = os.lstat(str(dest))
        if stat.S_ISLNK(st_dst.st_mode):
            raise BridgeError(f"out: refusing symlink target {_scrub_user_path(dest)}")
        if not stat.S_ISREG(st_dst.st_mode):
            raise BridgeError(f"out: refusing non-regular target {_scrub_user_path(dest)}")
    except FileNotFoundError:
        pass
    parent = dest.parent
    _check_not_system_path(parent, "out_parent")
    if parent.is_symlink():
        raise BridgeError(f"out: refusing symlink parent {_scrub_user_path(parent)}")
    existing_anc = None
    for cand in (parent, *parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise BridgeError(f"out: refusing symlinked parent {_scrub_user_path(existing_anc)}")
        fl = None
        try:
            fl = os.statvfs(str(existing_anc)).f_flag
        except OSError:
            fl = None
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_anc))
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = content.encode("utf-8")
    tmp_name = str(parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing triage bridge output")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(dest))
    except BaseException:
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


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        prog="triage_bridge.py",
        description="Offline Phase 6 Exit 4 triage bridge (wcos-compat-report-v1 + optional wcos-hw-report-v1).",
    )
    ap.add_argument("--compat-report", type=_raw_cli_path, required=True)
    ap.add_argument("--hw-report", type=_raw_cli_path, default=None)
    ap.add_argument("--compat-center", type=_raw_cli_path, default=DEFAULT_COMPAT_CENTER)
    ap.add_argument("--format", choices=("json", "markdown"), default="json")
    ap.add_argument("--out", type=_raw_cli_path, default=None)
    args = ap.parse_args(argv)

    try:
        summary = merge_intake_reports(
            args.compat_report,
            hw_report_path=args.hw_report,
            compat_center_path=args.compat_center,
        )
        rendered = (
            json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n"
            if args.format == "json"
            else render_bridge_markdown(summary)
        )
        if args.out is not None:
            _write_atomic_0600(args.out, rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except (BridgeError, ValueError, OSError) as exc:
        print(f"triage-bridge: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
