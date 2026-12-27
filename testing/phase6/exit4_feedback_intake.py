#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline Phase 6 Exit 4 outside-tester feedback intake & validator.

Ingests exported ``wcos-system-check`` JSON (``report.json``) and/or text
(``summary.txt``) reports or bundle directories, validates required Exit 4
fields and strict PII-free cleanliness, and emits a deterministic readiness
summary.

Fail-closed guarantees:
  - Zero real tester bundles -> ``ready = False`` (status ``PENDING``), exit 1.
  - Never fabricates tester reports or synthetic passing evidence.
  - Rejects symlinks, traversal, virtual paths, duplicate JSON keys, NaN/Inf,
    missing required fields, cross-file mismatches, and any unredacted PII.
  - Optional ``--write-triage-evidence`` emits ``wcos-compat-feedback-triage-v1``
    (compatible with ``testing/phase6/check_phase6_exits.py --feedback-evidence``)
    ONLY when intake is clean and ready.

Zero network, zero telemetry, zero shell=True.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any

INTAKE_SCHEMA = "wcos-phase6-exit4-intake-v1"
SYSTEM_CHECK_SCHEMA = "wcos-system-check-v1"
TRIAGE_SCHEMA = "wcos-compat-feedback-triage-v1"

MAX_REPORT_BYTES = 4 * 1024 * 1024
UNSAFE_PREFIXES = ("/dev", "/proc", "/sys")

TIMESTAMP_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
VALID_STATUSES = frozenset({"pass", "warn", "fail"})
VALID_PERSISTENCE = frozenset({"usb", "desktop", "tmp", "explicit"})
REQUIRED_CHECKS: tuple[str, ...] = (
    "hw_report",
    "hw_preflight",
    "display_caps",
    "sleep_check",
    "modules_and_firmware",
    "dmesg_errors",
    "compat_check",
    "security_check",
)

_PII_PATH_RE = re.compile(
    r"(?:(?<=\bfile://localhost)|(?<![A-Za-z0-9_]))"
    r"(?:[A-Za-z]:[/\\]+(?:Users|Documents and Settings)[/\\]+[^/\\\s\"'`,;)]+"
    r"|[/\\](?:var[/\\])?home[/\\][^/\\\s\"'`,;)]+"
    r"|[/\\]Users[/\\][^/\\\s\"'`,;)]+"
    r"|[/\\](?:run[/\\])?media[/\\][^/\\\s\"'`,;)]+"
    r"|[/\\]mnt[/\\][^/\\\s\"'`,;)]+"
    r"|[/\\]root[/\\][^/\\\s\"'`,;)]+"
    r"|[/\\]root(?![A-Za-z0-9_-]))",
    re.IGNORECASE,
)
_PCT_SEQ_RE = re.compile(r"%(?:[uU]00([0-9A-Fa-f]{2})|([0-9A-Fa-f]{2}))")
_HTML_ENT_RE = re.compile(
    r"&(?:#([0-9]{1,7})|#[xX]([0-9A-Fa-f]{1,6})|(bsol|sol));",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_BENIGN_IPV4 = frozenset({"0.0.0.0", "127.0.0.1"})
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(serial(?:[_\s-]*number)?|hostname|host_name|username|user_name|e?ssid)\s*[:=]\s*([^\s,;\"']+)"
)
_PII_KEY_NAMES = frozenset(
    {
        "email",
        "ip",
        "ip_address",
        "ipv4",
        "ipv6",
        "username",
        "user_name",
        "real_name",
        "home_dir",
        "hostname",
        "host_name",
        "serial",
        "serial_number",
        "machine_id",
        "product_uuid",
        "board_uuid",
        "mac_address",
        "hwaddr",
        "ssid",
        "essid",
        "bssid",
    }
)
_REDACTED_SENTINELS = frozenset(
    {
        "",
        "[redacted]",
        "<redacted>",
        "<user-dir>",
        "/<user-dir>",
        "redacted",
        "anonymous",
        "anon",
        "none",
        "n/a",
        "unknown",
    }
)

_SUMMARY_CHECK_RE = re.compile(r"^\s*-\s*\[(PASS|WARN|FAIL|UNKNOWN)\]\s*([a-z0-9_]+)\s*:\s*(.*)$", re.IGNORECASE)
_SUMMARY_LOCATION_RE = re.compile(r"^(.+?)\s*\(([a-z]+)\)\s*$")


class IntakeError(RuntimeError):
    """Fail-closed error for unsafe paths or invalid CLI options."""


def _decode_encoded_with_spans(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Decode printable ASCII %XX/%u00XX and HTML separator entities with source spans."""
    cur = text
    spans: list[tuple[int, int]] = [(i, i + 1) for i in range(len(text))]
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        out: list[str] = []
        new_spans: list[tuple[int, int]] = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%":
                m = _PCT_SEQ_RE.match(cur, i)
                if m is not None:
                    hx = m.group(1) or m.group(2)
                    val = int(hx, 16)
                    if 0x20 <= val <= 0x7E:
                        end = m.end()
                        out.append(chr(val))
                        new_spans.append((spans[i][0], spans[end - 1][1]))
                        i = end
                        changed = True
                        continue
            elif cur[i] == "&":
                m = _HTML_ENT_RE.match(cur, i)
                if m is not None:
                    dec_s, hex_s, named = m.group(1), m.group(2), m.group(3)
                    if dec_s is not None:
                        val = int(dec_s, 10)
                    elif hex_s is not None:
                        val = int(hex_s, 16)
                    else:
                        val = 0x5C if named.lower() == "bsol" else 0x2F
                    if 0x20 <= val <= 0x7E:
                        end = m.end()
                        out.append(chr(val))
                        new_spans.append((spans[i][0], spans[end - 1][1]))
                        i = end
                        changed = True
                        continue
            out.append(cur[i])
            new_spans.append(spans[i])
            i += 1
        if not changed:
            break
        cur = "".join(out)
        spans = new_spans
    return cur, spans


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" in s or "&" in s:
        dec, spans = _decode_encoded_with_spans(s)
        if dec != s:
            matches = list(_PII_PATH_RE.finditer(dec))
            if matches:
                out: list[str] = []
                last = 0
                for m in matches:
                    orig_start = spans[m.start()][0]
                    orig_end = spans[m.end() - 1][1]
                    if orig_start < last:
                        continue
                    out.append(s[last:orig_start])
                    out.append("/<user-dir>")
                    last = orig_end
                out.append(s[last:])
                s = "".join(out)
    return _PII_PATH_RE.sub("/<user-dir>", s)


def _assert_safe_path(path: Path, label: str) -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise IntakeError(f"empty, NUL, or control-character path refused for {label}")
    norm_raw = raw.replace("\\", "/")
    if ".." in path.parts or ".." in norm_raw.split("/"):
        raise IntakeError(f"path traversal refused for {label}: {_scrub_pii(raw)}")
    for cand in (norm_raw, os.path.normpath(norm_raw), str(path.resolve(strict=False))):
        c = cand
        while c.startswith("//"):
            c = c[1:]
        for pref in UNSAFE_PREFIXES:
            if c == pref or c.startswith(pref + "/"):
                raise IntakeError(f"virtual/system path refused for {label}: {_scrub_pii(raw)}")
    if path.is_symlink():
        raise IntakeError(f"symlink refused for {label}: {_scrub_pii(raw)}")
    cur = path.parent
    while True:
        if cur.is_symlink():
            raise IntakeError(f"symlinked ancestor refused for {label}: {_scrub_pii(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise IntakeError(f"non-directory ancestor refused for {label}: {_scrub_pii(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise IntakeError(f"special file refused for {label}: {_scrub_pii(raw)}")


def _read_bounded_text(path: Path, label: str) -> tuple[str, str]:
    _assert_safe_path(path, label)
    if not path.is_file():
        raise IntakeError(f"regular file expected for {label}: {_scrub_pii(str(path))}")
    st = os.lstat(path)
    if st.st_size > MAX_REPORT_BYTES:
        raise IntakeError(f"file exceeds {MAX_REPORT_BYTES} bytes for {label}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_REPORT_BYTES:
        raise IntakeError(f"file exceeds {MAX_REPORT_BYTES} bytes for {label}")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntakeError(f"non-UTF-8 file refused for {label}: {exc}") from exc
    return text, digest


def _strict_json_loads(raw: str) -> Any:
    def _reject_const(val: str) -> None:
        raise ValueError(f"non-finite JSON constant refused: {val}")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key refused: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, parse_constant=_reject_const, object_pairs_hook=_no_dups)


def scan_text_for_pii(text: str, location: str = "$") -> list[str]:
    """Return deterministic, scrubbed PII violation markers found in raw text."""
    findings: list[str] = []
    if _PII_PATH_RE.search(text):
        findings.append(f"raw_user_path@{location}")
    elif "%" in text or "&" in text:
        decoded, _ = _decode_encoded_with_spans(text)
        if decoded != text and _PII_PATH_RE.search(decoded):
            findings.append(f"encoded_user_path@{location}")
    if _EMAIL_RE.search(text):
        findings.append(f"raw_email@{location}")
    for m in _IPV4_RE.finditer(text):
        if m.group(0) not in _BENIGN_IPV4:
            findings.append(f"raw_ipv4@{location}")
            break
    if _MAC_RE.search(text):
        findings.append(f"raw_mac@{location}")
    if _UUID_RE.search(text):
        findings.append(f"raw_uuid@{location}")
    for m in _SENSITIVE_KV_RE.finditer(text):
        val = m.group(2).strip().strip(".,;").lower()
        if val not in _REDACTED_SENTINELS:
            findings.append(f"raw_{m.group(1).lower().replace('-', '_').replace(' ', '_')}@{location}")
    return findings


def scan_json_for_pii(obj: Any, path: str = "$") -> list[str]:
    """Recursively scan a parsed JSON report for unredacted PII keys or values."""
    findings: list[str] = []
    if isinstance(obj, dict):
        for k in sorted(obj.keys(), key=str):
            v = obj[k]
            key_lower = str(k).strip().lower()
            child = f"{path}.{k}"
            if key_lower in {"pii_scrubbed", "redacted", "anonymized"} and v is False:
                findings.append(f"{child}=false")
            elif key_lower in _PII_KEY_NAMES and isinstance(v, str):
                if v.strip().lower() not in _REDACTED_SENTINELS:
                    findings.append(f"raw_{key_lower}@{child}")
            findings.extend(scan_json_for_pii(v, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(scan_json_for_pii(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        findings.extend(scan_text_for_pii(obj, path))
    return sorted(set(findings))


def parse_summary_text(raw: str) -> tuple[dict[str, Any], list[str]]:
    """Parse a wcos-system-check summary.txt file into a structured record."""
    errors: list[str] = []
    lines = [ln.rstrip("\r\n") for ln in raw.splitlines()]
    if not lines or lines[0].strip() != "WCOS System Check Summary":
        errors.append("missing 'WCOS System Check Summary' header")

    fields: dict[str, str] = {}
    checks: dict[str, dict[str, str]] = {}
    in_checklist = False

    for ln in lines:
        stripped = ln.strip()
        if stripped == "Checklist:":
            in_checklist = True
            continue
        if stripped.startswith("Files in this bundle:"):
            in_checklist = False
            continue
        if in_checklist:
            m = _SUMMARY_CHECK_RE.match(ln)
            if m:
                st = m.group(1).lower()
                key = m.group(2).strip()
                detail = m.group(3).strip()
                if key in checks:
                    errors.append(f"duplicate checklist key in summary.txt: {key}")
                checks[key] = {"status": st, "summary": detail}
            continue
        for prefix, field_key in (
            ("Schema:", "schema"),
            ("Timestamp (UTC):", "timestamp_utc"),
            ("Overall Status:", "overall_status"),
            ("Saved Location:", "saved_location"),
            ("PII Scrubbed:", "pii_scrubbed_line"),
        ):
            if stripped.startswith(prefix):
                fields[field_key] = stripped[len(prefix) :].strip()

    persistence = ""
    saved_loc = fields.get("saved_location", "")
    loc_m = _SUMMARY_LOCATION_RE.match(saved_loc)
    if loc_m:
        persistence = loc_m.group(2).lower()

    pii_line = fields.get("pii_scrubbed_line", "").lower()
    pii_scrubbed = pii_line.startswith("yes")
    offline_only = "offline only" in pii_line
    telemetry_enabled = "zero telemetry" not in pii_line

    parsed: dict[str, Any] = {
        "schema": fields.get("schema", ""),
        "timestamp_utc": fields.get("timestamp_utc", ""),
        "overall_status": fields.get("overall_status", "").lower(),
        "persistence": persistence,
        "pii_scrubbed": pii_scrubbed,
        "offline_only": offline_only,
        "telemetry_enabled": telemetry_enabled,
        "checks": checks,
    }
    return parsed, errors


def _validate_report_fields(record: dict[str, Any], *, source_kind: str) -> tuple[list[str], bool]:
    errors: list[str] = []
    if record.get("schema") != SYSTEM_CHECK_SCHEMA:
        errors.append(f"{source_kind}: unexpected schema {record.get('schema')!r} (expected {SYSTEM_CHECK_SCHEMA!r})")
    if record.get("offline_only") is not True:
        errors.append(f"{source_kind}: offline_only must be true")
    if record.get("telemetry_enabled") is not False:
        errors.append(f"{source_kind}: telemetry_enabled must be false")
    if record.get("pii_scrubbed") is not True:
        errors.append(f"{source_kind}: pii_scrubbed must be true")

    ts = record.get("timestamp_utc")
    if not isinstance(ts, str) or not TIMESTAMP_RE.match(ts):
        errors.append(f"{source_kind}: invalid timestamp_utc (expected YYYYMMDDTHHMMSSZ)")

    overall = record.get("overall_status")
    if not isinstance(overall, str) or overall not in VALID_STATUSES:
        errors.append(f"{source_kind}: invalid overall_status {overall!r}")

    persistence = record.get("persistence")
    if not isinstance(persistence, str) or persistence not in VALID_PERSISTENCE:
        errors.append(f"{source_kind}: invalid persistence {persistence!r}")

    checks = record.get("checks")
    if not isinstance(checks, dict):
        errors.append(f"{source_kind}: checks must be an object")
        return errors, False

    missing = [k for k in REQUIRED_CHECKS if k not in checks]
    if missing:
        errors.append(f"{source_kind}: missing required checks: {', '.join(missing)}")

    derived_statuses: list[str] = []
    for key in REQUIRED_CHECKS:
        item = checks.get(key)
        if item is None:
            continue
        if not isinstance(item, dict):
            errors.append(f"{source_kind}: check {key!r} must be an object")
            continue
        st = item.get("status")
        if not isinstance(st, str) or st not in VALID_STATUSES:
            errors.append(f"{source_kind}: check {key!r} has invalid status {st!r}")
        else:
            derived_statuses.append(st)
        summary = item.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            errors.append(f"{source_kind}: check {key!r} missing non-empty summary")

    if not errors and derived_statuses:
        expected_overall = "fail" if "fail" in derived_statuses else ("warn" if "warn" in derived_statuses else "pass")
        if overall != expected_overall:
            errors.append(
                f"{source_kind}: overall_status {overall!r} disagrees with checks ({expected_overall!r})"
            )

    explicit_desktop = record.get("outside_tester_desktop_reached")
    if explicit_desktop is not None and not isinstance(explicit_desktop, bool):
        errors.append(f"{source_kind}: outside_tester_desktop_reached must be boolean when present")
        desktop_reached = False
    elif isinstance(explicit_desktop, bool):
        desktop_reached = explicit_desktop
    else:
        disp_st = checks.get("display_caps", {}).get("status") if isinstance(checks.get("display_caps"), dict) else None
        hw_st = checks.get("hw_preflight", {}).get("status") if isinstance(checks.get("hw_preflight"), dict) else None
        desktop_reached = overall in {"pass", "warn"} and disp_st != "fail" and hw_st != "fail"

    return errors, desktop_reached


def _discover_inputs(input_paths: list[Path]) -> list[dict[str, Any]]:
    """Expand files and directories deterministically into intake units."""
    units: list[dict[str, Any]] = []
    seen_real: set[Path] = set()

    def _add_bundle(bundle_dir: Path, label: str) -> None:
        resolved = bundle_dir.resolve()
        if resolved in seen_real:
            return
        seen_real.add(resolved)
        rep = bundle_dir / "report.json"
        summ = bundle_dir / "summary.txt"
        units.append(
            {
                "kind": "bundle",
                "label": label,
                "report_json": rep if rep.exists() or rep.is_symlink() else None,
                "summary_txt": summ if summ.exists() or summ.is_symlink() else None,
            }
        )

    def _add_file(fp: Path, label: str) -> None:
        resolved = fp.resolve()
        if resolved in seen_real:
            return
        seen_real.add(resolved)
        kind = "json" if fp.suffix.lower() == ".json" else "text"
        units.append(
            {
                "kind": kind,
                "label": label,
                "report_json": fp if kind == "json" else None,
                "summary_txt": fp if kind == "text" else None,
            }
        )

    for raw_path in input_paths:
        _assert_safe_path(raw_path, "input")
        if not raw_path.exists():
            raise IntakeError(f"input path does not exist: {_scrub_pii(str(raw_path))}")
        if raw_path.is_file():
            _add_file(raw_path, raw_path.name)
            continue
        if not raw_path.is_dir():
            raise IntakeError(f"input path is neither a regular file nor directory: {_scrub_pii(str(raw_path))}")

        direct_json = raw_path / "report.json"
        direct_txt = raw_path / "summary.txt"
        if direct_json.exists() or direct_json.is_symlink() or direct_txt.exists() or direct_txt.is_symlink():
            _add_bundle(raw_path, raw_path.name)
            continue

        for child in sorted(raw_path.iterdir(), key=lambda p: p.name):
            if child.name.startswith("."):
                continue
            _assert_safe_path(child, f"input entry {child.name}")
            if child.is_dir():
                c_json = child / "report.json"
                c_txt = child / "summary.txt"
                if c_json.exists() or c_json.is_symlink() or c_txt.exists() or c_txt.is_symlink():
                    _add_bundle(child, child.name)
            elif child.is_file() and child.suffix.lower() in {".json", ".txt"}:
                _add_file(child, child.name)

    units.sort(key=lambda u: str(u["label"]))
    return units


def _validate_unit(unit: dict[str, Any]) -> dict[str, Any]:
    label = str(unit["label"])
    errors: list[str] = []
    pii_findings: list[str] = []
    digests: dict[str, str] = {}

    json_record: dict[str, Any] | None = None
    txt_record: dict[str, Any] | None = None
    desktop_flags: list[bool] = []

    rep_path: Path | None = unit.get("report_json")
    txt_path: Path | None = unit.get("summary_txt")

    if rep_path is not None:
        try:
            raw_json, digest = _read_bounded_text(rep_path, f"{label}/report.json")
            digests["report_json_sha256"] = digest
            parsed = _strict_json_loads(raw_json)
            if not isinstance(parsed, dict):
                errors.append("json: top-level value must be a JSON object")
            else:
                json_record = parsed
                pii_findings.extend(scan_json_for_pii(parsed))
                j_errs, j_desktop = _validate_report_fields(parsed, source_kind="json")
                errors.extend(j_errs)
                desktop_flags.append(j_desktop)
        except (IntakeError, ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f"json: {_scrub_pii(str(exc))}")

    if txt_path is not None:
        try:
            raw_txt, digest = _read_bounded_text(txt_path, f"{label}/summary.txt")
            digests["summary_txt_sha256"] = digest
            pii_findings.extend(scan_text_for_pii(raw_txt, "summary.txt"))
            parsed_txt, parse_errs = parse_summary_text(raw_txt)
            errors.extend(f"text: {e}" for e in parse_errs)
            txt_record = parsed_txt
            t_errs, t_desktop = _validate_report_fields(parsed_txt, source_kind="text")
            errors.extend(t_errs)
            desktop_flags.append(t_desktop)
        except (IntakeError, ValueError, OSError) as exc:
            errors.append(f"text: {_scrub_pii(str(exc))}")

    if json_record is not None and txt_record is not None:
        for field in ("schema", "timestamp_utc", "overall_status", "persistence"):
            if json_record.get(field) != txt_record.get(field):
                errors.append(
                    f"mismatch between report.json and summary.txt on {field}: "
                    f"{json_record.get(field)!r} vs {txt_record.get(field)!r}"
                )
        j_checks = json_record.get("checks")
        t_checks = txt_record.get("checks")
        if isinstance(j_checks, dict) and isinstance(t_checks, dict):
            for key in REQUIRED_CHECKS:
                js = j_checks.get(key, {}).get("status") if isinstance(j_checks.get(key), dict) else None
                ts = t_checks.get(key, {}).get("status") if isinstance(t_checks.get(key), dict) else None
                if js != ts:
                    errors.append(f"mismatch between report.json and summary.txt on check {key}: {js!r} vs {ts!r}")

    pii_findings = sorted(set(pii_findings))
    primary = json_record if json_record is not None else (txt_record or {})
    pii_clean = len(pii_findings) == 0
    valid = len(errors) == 0 and pii_clean
    desktop_reached = bool(valid and desktop_flags and all(desktop_flags))
    overall = str(primary.get("overall_status", "unknown"))

    return {
        "label": label,
        "kind": unit["kind"],
        "valid": valid,
        "pii_clean": pii_clean,
        "timestamp_utc": str(primary.get("timestamp_utc", "")),
        "overall_status": overall,
        "desktop_reached": desktop_reached,
        "digests": digests,
        "errors": errors,
        "pii_findings": pii_findings,
    }


def evaluate_intake(input_paths: list[Path]) -> dict[str, Any]:
    """Ingest and validate all supplied outside-tester reports deterministically."""
    units = _discover_inputs(input_paths)
    reports = [_validate_unit(u) for u in units]

    valid_reports = [r for r in reports if r["valid"]]
    rejected_reports = [r for r in reports if not r["valid"]]
    pii_violations = sum(1 for r in reports if not r["pii_clean"])

    status_breakdown = {"pass": 0, "warn": 0, "fail": 0}
    for r in valid_reports:
        st = r["overall_status"]
        if st in status_breakdown:
            status_breakdown[st] += 1

    confirmed_works = sum(1 for r in valid_reports if r["overall_status"] in {"pass", "warn"} and r["desktop_reached"])
    new_regression = sum(1 for r in valid_reports if r["overall_status"] == "fail")
    desktop_reached_count = sum(1 for r in valid_reports if r["desktop_reached"])

    ready = (
        len(valid_reports) >= 1
        and len(rejected_reports) == 0
        and pii_violations == 0
        and confirmed_works >= 1
        and new_regression == 0
        and desktop_reached_count >= 1
    )

    if len(reports) == 0:
        status = "PENDING"
        reason = "zero real outside-tester bundles supplied (fail-closed; never fabricates tester data)"
    elif pii_violations > 0:
        status = "REJECTED"
        reason = f"{pii_violations} report(s) contain unredacted PII markers (fail-closed)"
    elif rejected_reports:
        status = "REJECTED"
        reason = f"{len(rejected_reports)} report(s) failed schema or consistency validation (fail-closed)"
    elif new_regression > 0:
        status = "FAIL"
        reason = f"{new_regression} valid tester report(s) recorded overall_status=fail"
    elif desktop_reached_count == 0 or confirmed_works == 0:
        status = "FAIL"
        reason = "no valid tester report confirmed reaching the desktop"
    else:
        status = "READY"
        reason = (
            f"{len(valid_reports)} clean outside-tester report(s) verified "
            f"({confirmed_works} confirmed, 0 regressions, 0 PII violations)"
        )

    return {
        "schema": INTAKE_SCHEMA,
        "offline_only": True,
        "telemetry_enabled": False,
        "ready": ready,
        "exit4_gate_ready": ready,
        "status": status,
        "reason": reason,
        "counts": {
            "total_ingested": len(reports),
            "valid_reports": len(valid_reports),
            "rejected_reports": len(rejected_reports),
            "pii_violations": pii_violations,
            "confirmed_works": confirmed_works,
            "new_regression": new_regression,
            "desktop_reached": desktop_reached_count,
        },
        "status_breakdown": status_breakdown,
        "reports": reports,
    }


def build_triage_evidence(summary: dict[str, Any]) -> dict[str, Any]:
    """Build a wcos-compat-feedback-triage-v1 artifact from a READY intake summary."""
    if not summary.get("ready"):
        raise IntakeError(
            f"refusing to emit Exit 4 triage evidence while intake status is {summary.get('status')!r} (fail-closed)"
        )
    counts = summary["counts"]
    return {
        "schema": TRIAGE_SCHEMA,
        "source_schema": INTAKE_SCHEMA,
        "offline_only": True,
        "anonymized": True,
        "redacted": True,
        "outside_tester_desktop_reached": counts["desktop_reached"] >= 1,
        "total_reports": counts["valid_reports"],
        "counts": {
            "total": counts["valid_reports"],
            "confirmed_works": counts["confirmed_works"],
            "new_regression": counts["new_regression"],
        },
        "report_digests": [
            {
                "label": r["label"],
                "timestamp_utc": r["timestamp_utc"],
                "overall_status": r["overall_status"],
                "digests": r["digests"],
            }
            for r in summary["reports"]
            if r["valid"]
        ],
    }


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    _assert_safe_path(path, "output triage file")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.parent / f".exit4-intake-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def render_text_summary(summary: dict[str, Any]) -> str:
    c = summary["counts"]
    lines = [
        "WCOS Phase 6 Exit 4 Outside-Tester Feedback Intake",
        "==================================================",
        f"Schema: {summary['schema']}",
        f"Status: {summary['status']} (ready={str(summary['ready']).lower()})",
        f"Reason: {summary['reason']}",
        (
            f"Counts: ingested={c['total_ingested']}, valid={c['valid_reports']}, "
            f"rejected={c['rejected_reports']}, pii_violations={c['pii_violations']}, "
            f"confirmed_works={c['confirmed_works']}, new_regression={c['new_regression']}, "
            f"desktop_reached={c['desktop_reached']}"
        ),
    ]
    if summary["reports"]:
        lines.append("")
        lines.append("Reports:")
        for r in summary["reports"]:
            verdict = "ACCEPT" if r["valid"] else "REJECT"
            extra = ""
            if r["pii_findings"]:
                extra += f" pii={','.join(r['pii_findings'][:3])}"
            if r["errors"]:
                extra += f" errors={len(r['errors'])}"
            lines.append(
                f"  - [{verdict}] {r['label']} ({r['kind']}, status={r['overall_status']}, "
                f"desktop_reached={str(r['desktop_reached']).lower()}){extra}"
            )
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="exit4-feedback-intake",
        description="Offline Phase 6 Exit 4 outside-tester wcos-system-check intake & validator.",
    )
    p.add_argument(
        "--input",
        dest="inputs",
        action="append",
        type=Path,
        default=[],
        help="Path to a wcos-system-check report.json, summary.txt, bundle dir, or folder of bundles (repeatable).",
    )
    p.add_argument(
        "--write-triage-evidence",
        type=Path,
        default=None,
        help="Write wcos-compat-feedback-triage-v1 JSON for check_phase6_exits.py (only when status is READY).",
    )
    p.add_argument("--json", action="store_true", help="Emit deterministic JSON summary to stdout.")
    p.add_argument(
        "--allow-pending",
        action="store_true",
        help="Exit 0 when status is PENDING (zero bundles); still exits non-zero on REJECTED/FAIL.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _build_parser().parse_args(argv)
    try:
        summary = evaluate_intake(list(args.inputs))
        if args.write_triage_evidence is not None:
            triage = build_triage_evidence(summary)
            _atomic_write_json(args.write_triage_evidence, triage)
    except (IntakeError, OSError, ValueError) as exc:
        safe = _scrub_pii(str(exc))
        if args.json:
            print(json.dumps({"schema": INTAKE_SCHEMA, "ready": False, "status": "ERROR", "error": safe}, indent=2, sort_keys=True))
        else:
            print(f"exit4-feedback-intake: error: {safe}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(render_text_summary(summary), end="")

    if summary["ready"]:
        return 0
    if args.allow_pending and summary["status"] == "PENDING":
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
