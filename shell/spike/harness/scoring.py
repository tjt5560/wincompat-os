#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Scoring for the ADR-0003 toolkit spike, implementing shell/spike/RUBRIC.md section 3-4.

Pure functions over plain dicts, so it runs offline without any toolkit installed.
A metric that was not measured is "untested": it scores 0 points and is listed as a gap.
"""
from __future__ import annotations

import math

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


def band_points(crit: str, value):
    if value is None:
        return 0
    for threshold, pts in BANDS[crit]:
        if value <= threshold:
            return pts
    return 0


def median(values):
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    n = len(vals)
    mid = n // 2
    return vals[mid] if n % 2 else (vals[mid - 1] + vals[mid]) / 2.0


def p95(values):
    """Nearest-rank 95th percentile."""
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    rank = max(1, math.ceil(0.95 * len(vals)))
    return vals[rank - 1]


def summary(values):
    vals = [v for v in values if v is not None]
    return {"n": len(vals), "median": median(vals), "p95": p95(vals),
            "min": min(vals) if vals else None, "max": max(vals) if vals else None}


def share_points(share):
    if share is None:
        return 0
    return int(round(10 * max(0.0, min(1.0, share))))


def criterion_points(crit: str, m: dict):
    """Points (0-10) for one criterion from the candidate's metrics dict.

    Returns (points, tested)."""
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
        return max(0, min(10, v)), True
    raise KeyError(crit)


def gate_status(gates: dict) -> dict:
    """Each gate is True (pass), False (fail) or None (untested)."""
    return {g: gates.get(g) for g in GATES}


def score_candidate(name: str, metrics: dict, gates: dict) -> dict:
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
    return {"candidate": name, "criteria": crits, "weighted_total": round(total, 2),
            "gates": gs, "gates_failed": failed, "gates_untested": untested,
            "eligible": not failed and not untested, "untested_criteria": gaps,
            "accessibility_subtotal": a11y, "pss_mib_median": metrics.get("pss_mib_median")}


def rank(results: list) -> dict:
    """Rank eligible candidates. Ties within 3 weighted points: higher accessibility
    subtotal (C7+C8+C9), then lower PSS (RUBRIC.md section 4)."""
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
