#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Scoring for the ADR-0003 toolkit spike, implementing shell/spike/RUBRIC.md section 3-4.

Pure functions over plain dicts, so it runs offline without any toolkit installed.
A metric that was not measured is "untested": it scores 0 points and is listed as a gap.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys

MAX_NAME_BYTES = 128
MAX_PATH_BYTES = 4096
MAX_JSON_BYTES = 16 * 1024 * 1024
_VIRTUAL_FS_PREFIXES = ("/dev", "/proc", "/sys")

WEIGHTS = {
    "C1": 13, "C2": 13, "C3": 4, "C4": 8, "C5": 11, "C6": 6, "C7": 8,
    "C8": 5, "C9": 5, "C10": 5, "C11": 8, "C12": 4, "C13": 4, "C14": 6,
}
NAMES = {
    "C1": "Startup time", "C2": "Memory PSS", "C3": "Memory RSS", "C4": "Idle CPU",
    "C5": "Frame timing", "C6": "Search latency", "C7": "AT-SPI exposure", "C8": "RTL",
    "C9": "IME", "C10": "Foreign-toplevel", "C11": "Scaling 100/150/200%",
    "C12": "Runtime disk footprint", "C13": "Licence fit", "C14": "Maintenance / language fit",
}
GATES = ["G1", "G2", "G3", "G4", "G5", "G6"]

# (threshold, points) bands, lower is better; first band whose threshold is >= value wins.
BANDS = {
    "C1": [(300, 10), (600, 7), (1200, 4), (2500, 1)],
    "C2": [(60, 10), (100, 7), (160, 4), (250, 1)],
    "C3": [(90, 10), (150, 7), (220, 4), (350, 1)],
    "C4": [(0.2, 10), (1.0, 7), (3.0, 4)],
    "C5": [(20, 10), (33.3, 7), (66.7, 4)],
    "C6": [(50, 10), (100, 7), (250, 4)],
    "C12": [(25, 10), (60, 7), (120, 4)],
}


_PII_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text: str) -> str:
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _PII_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_PII_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _as_finite_number(value, label: str = "value") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite number")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{label} must be finite")
    return fval


def _is_virtual_fs_path(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == pfx or norm.startswith(pfx + "/") for pfx in _VIRTUAL_FS_PREFIXES)


def _has_symlink_component(path: str) -> bool:
    norm = os.path.normpath(path)
    if norm in ("", "."):
        return False
    cur = "/" if norm.startswith("/") else ""
    parts = [seg for seg in norm.split("/") if seg]
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except NotADirectoryError:
            return True
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _validate_safe_file_path(raw: str, label: str = "path") -> str:
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    if len(raw.encode("utf-8", errors="surrogateescape")) > MAX_PATH_BYTES:
        raise ValueError(f"{label} exceeds {MAX_PATH_BYTES} bytes")
    if _has_control_chars(raw):
        raise ValueError(f"{label} contains forbidden control characters")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label} must not contain '..' traversal")
    if _is_virtual_fs_path(raw):
        raise ValueError(f"{label} must not target /dev, /proc, or /sys")
    if _has_symlink_component(raw):
        raise ValueError(f"{label} must not be or traverse a symlink")
    return raw


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_non_finite(token: str) -> None:
    raise ValueError(f"non-finite JSON constant not allowed: {token!r}")


def _strict_json_loads(raw_text: str):
    return json.loads(
        raw_text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_non_finite,
    )


def _read_regular_text(path: str, max_bytes: int = MAX_JSON_BYTES) -> str:
    safe_path = _validate_safe_file_path(path, "input path")
    flags = os.O_RDONLY
    for attr in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(safe_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_scrub_pii(safe_path)}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"unreadable file: {_scrub_pii(safe_path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_pii(safe_path)}")
        chunks = []
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_pii(safe_path)}")
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def band_points(crit: str, value):
    if value is None:
        return 0
    num = _as_finite_number(value, crit)
    if num < 0.0:
        return 0
    for threshold, pts in BANDS[crit]:
        if num <= threshold:
            return pts
    return 0


def median(values):
    vals = sorted(_as_finite_number(v, "median value") for v in values if v is not None)
    if not vals:
        return None
    n = len(vals)
    mid = n // 2
    return vals[mid] if n % 2 else (vals[mid - 1] + vals[mid]) / 2.0


def p95(values):
    """Nearest-rank 95th percentile."""
    vals = sorted(_as_finite_number(v, "p95 value") for v in values if v is not None)
    if not vals:
        return None
    rank = max(1, math.ceil(0.95 * len(vals)))
    return vals[rank - 1]


def summary(values):
    vals = [_as_finite_number(v, "summary value") for v in values if v is not None]
    return {"n": len(vals), "median": median(vals), "p95": p95(vals),
            "min": min(vals) if vals else None, "max": max(vals) if vals else None}


def share_points(share):
    if share is None:
        return 0
    num = _as_finite_number(share, "share")
    return int(round(10 * max(0.0, min(1.0, num))))


def criterion_points(crit: str, m: dict):
    """Points (0-10) for one criterion from the candidate's metrics dict.

    Returns (points, tested)."""
    if not isinstance(m, dict):
        raise ValueError("metrics must be a dict")
    if crit in BANDS:
        key = {"C1": "startup_ms_median", "C2": "pss_mib_median", "C3": "rss_mib_median",
               "C4": "idle_cpu_pct_median", "C5": "frame_p95_ms", "C6": "search_p95_ms",
               "C12": "footprint_mib"}[crit]
        v = m.get(key)
        return band_points(crit, v), v is not None
    if crit in ("C7", "C11"):
        key = "atspi_share" if crit == "C7" else "scaling_share"
        v = m.get(key)
        return share_points(v), v is not None
    if crit in ("C8", "C9", "C10", "C13", "C14"):
        key = {"C8": "rtl_points", "C9": "ime_points", "C10": "foreign_toplevel_points",
               "C13": "licence_points", "C14": "maintenance_points"}[crit]
        v = m.get(key)
        if v is None:
            return 0, False
        num = _as_finite_number(v, key)
        return max(0, min(10, num)), True
    raise KeyError(crit)


def gate_status(gates: dict) -> dict:
    """Each gate is True (pass), False (fail) or None (untested)."""
    if not isinstance(gates, dict):
        raise ValueError("gates must be a dict")
    out = {}
    for g in GATES:
        val = gates.get(g)
        if val is not None and not isinstance(val, bool):
            raise ValueError(f"gate {g} must be True, False, or None")
        out[g] = val
    return out


def score_candidate(name: str, metrics: dict, gates: dict) -> dict:
    if (
        not isinstance(name, str)
        or not name.strip()
        or len(name.encode("utf-8", errors="surrogateescape")) > MAX_NAME_BYTES
        or _has_control_chars(name)
    ):
        raise ValueError("candidate name must be non-empty, <= 128 bytes, with no control characters")
    if not isinstance(metrics, dict):
        raise ValueError("metrics must be a dict")
    crits = {}
    gaps = []
    total = 0.0
    for c, w in WEIGHTS.items():
        pts, tested = criterion_points(c, metrics)
        crits[c] = {"name": NAMES[c], "weight": w, "points": pts, "tested": tested,
                    "weighted": pts * w / 10.0}
        total += pts * w / 10.0
        if not tested:
            gaps.append(c)
    gs = gate_status(gates)
    failed = [g for g, v in gs.items() if v is False]
    untested = [g for g, v in gs.items() if v is None]
    a11y = sum(crits[c]["points"] for c in ("C7", "C8", "C9"))
    pss = metrics.get("pss_mib_median")
    if pss is not None:
        pss = _as_finite_number(pss, "pss_mib_median")
    return {"candidate": name, "criteria": crits, "weighted_total": round(total, 2),
            "gates": gs, "gates_failed": failed, "gates_untested": untested,
            "eligible": not failed and not untested, "untested_criteria": gaps,
            "accessibility_subtotal": a11y, "pss_mib_median": pss}


def rank(results: list) -> dict:
    """Rank eligible candidates. Ties within 3 weighted points: higher accessibility
    subtotal (C7+C8+C9), then lower PSS (RUBRIC.md section 4)."""
    if not isinstance(results, list):
        raise ValueError("results must be a list")
    for r in results:
        if not isinstance(r, dict):
            raise ValueError("each result must be a dict")
        _as_finite_number(r["weighted_total"], "weighted_total")
        _as_finite_number(r["accessibility_subtotal"], "accessibility_subtotal")
        if r.get("pss_mib_median") is not None:
            _as_finite_number(r["pss_mib_median"], "pss_mib_median")
    eligible = [r for r in results if r["eligible"]]
    eligible.sort(key=lambda r: -r["weighted_total"])
    if len(eligible) >= 2 and eligible[0]["weighted_total"] - eligible[1]["weighted_total"] <= 3:
        top = [r for r in eligible if eligible[0]["weighted_total"] - r["weighted_total"] <= 3]
        rest = [r for r in eligible if r not in top]
        top.sort(key=lambda r: (-r["accessibility_subtotal"],
                                r["pss_mib_median"] if r["pss_mib_median"] is not None else 1e9))
        eligible = top + rest
    return {"order": [r["candidate"] for r in eligible],
            "ineligible": {r["candidate"]: {"failed": r["gates_failed"], "untested": r["gates_untested"]}
                           for r in results if not r["eligible"]}}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Score a candidate metrics JSON file using the ADR-0003 rubric.")
    ap.add_argument("--score-json", required=True, type=str, help="path to a JSON object with candidate, metrics, gates")
    args = ap.parse_args(argv)
    try:
        doc = _strict_json_loads(_read_regular_text(args.score_json))
        if not isinstance(doc, dict):
            raise ValueError("input JSON must be an object")
        scored = score_candidate(doc.get("candidate", ""), doc.get("metrics", {}), doc.get("gates", {}))
        print(json.dumps(scored, indent=1, allow_nan=False))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
