#!/usr/bin/env python3
"""Smoke trend and flake report (offline, stdlib only).

Reads the smoke runner's results and the test PC job records, and reports per-test trends:

  testing/smoke/trend_report.py [--results-dir testing/results] [--recent N] [--runner NAME]
                                [--format md|json|both] [--json-out PATH] [--md-out PATH]
                                [--fail-on-flaky]

Inputs
  <results-dir>/*/summary.json          one smoke run each (schemas 2, 3 and the oldest schema-less form).
                                        Symlinked directories (testing/results/latest) are skipped so a run
                                        is not counted twice. Nested copies (ci-local results) are not scanned.
  <results-dir>/pc-jobs/*/result.json   one test PC job record each.

Runs are ordered chronologically by "started" (then "finished"), falling back to the YYYYmmdd-HHMMSS
stamp in the run directory name, then to the directory name. --runner NAME keeps only runs whose
runner_label equals NAME (case-insensitive); for older runs without runner_label the runner part of the
directory name <YYYYmmdd-HHMMSS>-<runner>-<hex> is used.

Per test (over all scanned runs unless noted)
  runs, pass/fail/skip/xfail/xpass counts and rates (count / runs). "timeout" and any unknown status are
  counted separately and shown in the "other" column.
  p50 / p95 runtime in seconds over runs with a numeric "seconds": linear interpolation between closest
  ranks (the same as numpy's default): index = (n - 1) * p, value = x[floor] + frac * (x[ceil] - x[floor]).
  recent outcome sequence: the test's outcomes in the last N scanned runs (--recent, default 20), oldest
  first, written with one letter each: P pass, F fail, S skip, X xfail, Y xpass, T timeout, ? other.

Flaky rule
  A test is flaky when its recent outcome sequence contains at least one pass and at least one fail.
  timeout counts as a fail; skip, xfail and xpass are ignored. So a steady pass, a steady fail, a steady
  xfail, or pass mixed only with skip/xfail/xpass is not flaky. "transitions" counts how often the outcome
  changes between pass and fail among the pass/fail/timeout outcomes of the recent sequence.

Malformed, truncated or wrongly shaped JSON files are skipped with a warning on stderr; the report is
still produced. Exit: 0 ok | 1 --fail-on-flaky and at least one flaky test | 2 usage error or missing
results dir.
"""
import argparse
import datetime as dt
import json
import math
import pathlib
import re
import sys

STATUSES = ("pass", "fail", "skip", "xfail", "xpass")
LETTERS = {"pass": "P", "fail": "F", "skip": "S", "xfail": "X", "xpass": "Y", "timeout": "T"}
STAMP_RE = re.compile(r"^(\d{8})-(\d{6})(?:-(.+)-[0-9A-Za-z]+)?$")
RUN_ID_RUNNER_RE = re.compile(r"^\d{8}-\d{6}-(.+)-[0-9A-Za-z]+$")


def load_json(path, warnings):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        warnings.append(f"{path}: unreadable or malformed JSON ({e.__class__.__name__}: {e}); skipped")
        return None


def parse_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    # Drop the offset without converting: run directory stamps are local Eastern time, and every
    # summary.json "started" value seen so far carries the -05:00/-04:00 Eastern offset.
    return t.replace(tzinfo=None)


def stamp_time(name):
    m = STAMP_RE.match(name)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
    except ValueError:
        return None


def run_runner(summary, dirname):
    label = summary.get("runner_label")
    if isinstance(label, str) and label:
        return label
    machine = summary.get("machine")
    if isinstance(machine, dict) and isinstance(machine.get("runner"), str) and machine["runner"]:
        return machine["runner"]
    m = RUN_ID_RUNNER_RE.match(dirname)
    return m.group(1) if m else ""


def num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) and math.isfinite(v):
        return float(v)
    return None


def percentile(values, p):
    """Linear interpolation between closest ranks; None for no values."""
    xs = sorted(values)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    lo = math.floor(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (k - lo) * (xs[hi] - xs[lo])


def scan_runs(results_dir, runner, warnings):
    runs = []
    no_summary = 0
    for d in sorted(p for p in results_dir.iterdir() if p.is_dir()):
        if d.is_symlink() or d.name == "pc-jobs":
            continue
        f = d / "summary.json"
        if not f.is_file():
            no_summary += 1
            continue
        data = load_json(f, warnings)
        if data is None:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            warnings.append(f"{f}: no 'results' list; skipped")
            continue
        label = run_runner(data, d.name)
        if runner and label.lower() != runner.lower():
            continue
        when = parse_time(data.get("started")) or parse_time(data.get("finished")) or stamp_time(d.name)
        results = []
        for t in data["results"]:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                warnings.append(f"{f}: result entry without a name; ignored")
                continue
            status = t.get("status")
            results.append((t["name"], status if isinstance(status, str) else "unknown", num(t.get("seconds"))))
        runs.append({
            "dir": d.name,
            "time": when,
            "runner": label,
            "git": data.get("git") if isinstance(data.get("git"), str) else "",
            "results": results,
        })
    runs.sort(key=lambda r: (r["time"] is None, r["time"] or dt.datetime.min, r["dir"]))
    return runs, no_summary


def is_fail(status):
    return status in ("fail", "timeout")


def per_test(runs, recent):
    window_start = max(0, len(runs) - recent) if recent else 0
    stats = {}
    for i, run in enumerate(runs):
        for name, status, secs in run["results"]:
            s = stats.setdefault(name, {"runs": 0, "counts": {}, "seconds": [], "recent": []})
            s["runs"] += 1
            s["counts"][status] = s["counts"].get(status, 0) + 1
            if secs is not None:
                s["seconds"].append(secs)
            if i >= window_start:
                s["recent"].append(status)
    out = []
    for name in sorted(stats):
        s = stats[name]
        c = s["counts"]
        n = s["runs"]
        row = {"name": name, "runs": n}
        for st in STATUSES:
            row[st] = c.get(st, 0)
            row[st + "_rate"] = round(c.get(st, 0) / n, 4) if n else 0.0
        row["other"] = n - sum(c.get(st, 0) for st in STATUSES)
        p50, p95 = percentile(s["seconds"], 0.5), percentile(s["seconds"], 0.95)
        row["p50_seconds"] = None if p50 is None else round(p50, 3)
        row["p95_seconds"] = None if p95 is None else round(p95, 3)
        seq = s["recent"]
        pf = ["pass" if x == "pass" else "fail" for x in seq if x == "pass" or is_fail(x)]
        rp, rf = pf.count("pass"), pf.count("fail")
        row["recent_sequence"] = "".join(LETTERS.get(x, "?") for x in seq)
        row["recent_pass"] = rp
        row["recent_fail"] = rf
        row["transitions"] = sum(1 for a, b in zip(pf, pf[1:]) if a != b)
        row["flaky"] = rp > 0 and rf > 0
        out.append(row)
    return out


def scan_pc_jobs(results_dir, warnings):
    jobs = []
    base = results_dir / "pc-jobs"
    if not base.is_dir():
        return jobs
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        f = d / "result.json"
        if not f.is_file():
            warnings.append(f"{d}: no result.json; skipped")
            continue
        data = load_json(f, warnings)
        if data is None:
            continue
        if not isinstance(data, dict):
            warnings.append(f"{f}: not a JSON object; skipped")
            continue

        def s(key):
            v = data.get(key)
            return v if isinstance(v, str) else ""

        jobs.append({
            "dir": d.name,
            "commit": s("short_sha") or s("commit")[:12],
            "team": s("team"),
            "job": s("job"),
            "status": s("status") or "unknown",
            "recorded_et": s("recorded_et"),
        })
    jobs.sort(key=lambda j: (j["recorded_et"], j["dir"]))
    return jobs


def build_report(results_dir, recent, runner):
    warnings = []
    runs, no_summary = scan_runs(results_dir, runner, warnings)
    tests = per_test(runs, recent)
    jobs = scan_pc_jobs(results_dir, warnings)
    job_counts = {}
    for j in jobs:
        job_counts[j["status"]] = job_counts.get(j["status"], 0) + 1
    fmt = lambda t: t.isoformat() if t else None
    return {
        "tool": "testing/smoke/trend_report.py",
        "results_dir": str(results_dir),
        "runner_filter": runner or None,
        "recent_window": recent,
        "runs_scanned": len(runs),
        "run_dirs_without_summary": no_summary,
        "first_run": runs[0]["dir"] if runs else None,
        "last_run": runs[-1]["dir"] if runs else None,
        "first_run_time": fmt(runs[0]["time"]) if runs else None,
        "last_run_time": fmt(runs[-1]["time"]) if runs else None,
        "tests_tracked": len(tests),
        "flaky_tests": [t["name"] for t in tests if t["flaky"]],
        "tests": tests,
        "pc_jobs": {"scanned": len(jobs), "status_counts": dict(sorted(job_counts.items())), "jobs": jobs},
        "warnings": warnings,
    }


# ---------------------------------------------------------------- Phase 2 check

WINE_IMAGE = "kernel/boot/work/rootfs-wine.ext4"
STREAK = 3


def phase2_runs(results_dir, warnings):
    """Chronological list of runs with the fields the Phase 2 checks use."""
    runs = []
    for d in sorted(p for p in results_dir.iterdir() if p.is_dir()):
        if d.is_symlink() or d.name == "pc-jobs":
            continue
        f = d / "summary.json"
        if not f.is_file():
            continue
        data = load_json(f, warnings)
        if data is None:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            warnings.append(f"{f}: no 'results' list; skipped")
            continue
        machine = data.get("machine") if isinstance(data.get("machine"), dict) else {}
        images = data.get("images") if isinstance(data.get("images"), dict) else {}
        img = images.get(WINE_IMAGE) if isinstance(images.get(WINE_IMAGE), dict) else {}
        results = {}
        for t in data["results"]:
            if isinstance(t, dict) and isinstance(t.get("name"), str):
                results[t["name"]] = t
        runs.append({
            "dir": d.name,
            "time": parse_time(data.get("started")) or parse_time(data.get("finished")) or stamp_time(d.name),
            "runner": run_runner(data, d.name),
            "git": data.get("git") if isinstance(data.get("git"), str) else "",
            "dirty": data.get("dirty") if isinstance(data.get("dirty"), bool) else None,
            "tags": data.get("tags") if isinstance(data.get("tags"), list) else [],
            "only": data.get("only") if isinstance(data.get("only"), str) else "",
            "counts": data.get("counts") if isinstance(data.get("counts"), dict) else {},
            "non_root": machine.get("non_root") if isinstance(machine.get("non_root"), bool) else None,
            "machine_accel": machine.get("qemu_accel") if isinstance(machine.get("qemu_accel"), str) else None,
            "wine_image": img.get("sha256")[:8] if isinstance(img.get("sha256"), str) else None,
            "results": results,
        })
    runs.sort(key=lambda r: (r["time"] is None, r["time"] or dt.datetime.min, r["dir"]))
    return runs


def run_accel(run, test):
    """Accelerator recorded for a test: the result's own "accel", else machine.qemu_accel, else None."""
    a = test.get("accel")
    if isinstance(a, str) and a:
        return a
    return run["machine_accel"]


def describe_run(run, test=None, image=False):
    info = {"run": run["dir"], "commit": run["git"] or None, "dirty": run["dirty"],
            "non_root": run["non_root"]}
    if test is not None:
        info["status"] = test.get("status")
        info["accel"] = run_accel(run, test)
        if image:
            info["wine_image"] = run["wine_image"]
    return info


def streak_check(runs, runner, require_kvm_nonroot):
    """Latest STREAK non-skipped boot.qemu.wine-7zip runs on runner are all pass."""
    name = "boot.qemu.wine-7zip"
    seen = []
    for run in runs:
        if run["runner"].lower() != runner:
            continue
        t = run["results"].get(name)
        if t is None or t.get("status") == "skip":
            continue
        seen.append((run, t))
    latest = seen[-STREAK:]
    problems = []
    streak = 0
    for run, t in reversed(seen):
        if t.get("status") == "pass":
            streak += 1
        else:
            break
    if len(latest) < STREAK:
        problems.append(f"only {len(latest)} non-skipped run(s) on {runner}")
    for run, t in latest:
        if t.get("status") != "pass":
            problems.append(f"{run['dir']}: {t.get('status')}")
        if require_kvm_nonroot:
            accel = run_accel(run, t)
            if accel is not None and accel != "kvm":
                problems.append(f"{run['dir']}: accel={accel}, not kvm")
            if run["non_root"] is False:
                problems.append(f"{run['dir']}: non_root=false")
    images = sorted({run["wine_image"] or "not recorded" for run, _ in latest})
    commits = sorted({run["git"] or "not recorded" for run, _ in latest})
    detail = ""
    if latest:
        detail = (f"image rootfs-wine.ext4 {', '.join(images)}"
                  f"{' (same image)' if len(images) == 1 else ' (different images)'}; "
                  f"commit {', '.join(commits)}{'' if len(commits) == 1 else ' (different commits)'}")
    return {
        "criterion": f"{STREAK} consecutive green {name} on {runner}"
                     + (" with accel=kvm and non_root=true when recorded" if require_kvm_nonroot else ""),
        "status": "PASS" if not problems else "FAIL",
        "streak": streak,
        "runs": [describe_run(run, t, image=True) for run, t in latest],
        "detail": "; ".join(problems + ([detail] if detail else [])),
    }


def latest_result_check(runs, name, label):
    """Latest non-skipped result of one test, across all runners, is pass."""
    found = None
    for run in runs:
        t = run["results"].get(name)
        if t is not None and t.get("status") != "skip":
            found = (run, t)
    if found is None:
        return {"criterion": label, "status": "FAIL", "streak": None, "runs": [],
                "detail": f"no non-skipped {name} result recorded"}
    run, t = found
    info = describe_run(run, t, image=(name == "boot.qemu.wine-7zip"))
    info["runner"] = run["runner"] or None
    return {"criterion": label, "status": "PASS" if t.get("status") == "pass" else "FAIL", "streak": None,
            "runs": [info], "detail": f"{run['dir']} ({run['runner'] or 'runner not recorded'}): {t.get('status')}"}


def latest_fast_smoke_check(runs):
    """Latest full fast smoke run (tags == ["fast"], no --only) has 0 failed and 0 timeout."""
    label = "latest full fast smoke run (make smoke) has 0 failed"
    found = None
    for run in runs:
        if run["tags"] == ["fast"] and not run["only"]:
            found = run
    if found is None:
        return {"criterion": label, "status": "FAIL", "streak": None, "runs": [],
                "detail": "no full fast smoke run recorded"}
    c = found["counts"]
    fail = sum(v for k, v in c.items() if k in ("fail", "timeout") and isinstance(v, int))
    info = describe_run(found)
    info["runner"] = found["runner"] or None
    info["counts"] = {k: c.get(k) for k in ("pass", "fail", "skip", "timeout") if k in c}
    return {"criterion": label, "status": "PASS" if fail == 0 and c else "FAIL", "streak": None,
            "runs": [info],
            "detail": f"{found['dir']} ({found['runner'] or 'runner not recorded'}): "
                      + ", ".join(f"{c.get(k, 0)} {k}" for k in ("pass", "fail", "skip"))}


def phase2_check(results_dir):
    warnings = []
    runs = phase2_runs(results_dir, warnings)
    criteria = [
        streak_check(runs, "box", False),
        streak_check(runs, "minipc-kvm", True),
        latest_result_check(runs, "boot.qemu.wine-7zip", "latest boot.qemu.wine-7zip run passes (Phase 2 exit 1)"),
        latest_fast_smoke_check(runs),
        latest_result_check(runs, "compat.corpus", "latest compat.corpus result passes (Phase 2 exit 5)"),
        latest_result_check(runs, "compat.launcher-unit", "latest compat.launcher-unit result passes (Phase 2 exit 5)"),
        latest_result_check(runs, "compat.compat-center",
                            "latest compat.compat-center result passes (Phase 2 exit 4 staleness test)"),
        latest_result_check(runs, "boot.qemu.systemd-image", "latest boot.qemu.systemd-image run passes"),
    ]
    failed = [c["criterion"] for c in criteria if c["status"] != "PASS"]
    return {
        "tool": "testing/smoke/trend_report.py --phase2-check",
        "results_dir": str(results_dir),
        "runs_scanned": len(runs),
        "criteria": criteria,
        "failed_criteria": failed,
        "overall": "PASS" if not failed else "FAIL",
        "not_checked": [
            "per-app 3-run streaks for 5 to 10 apps (Phase 2 exit 2): summary.json records boot.qemu.wine-7zip as one test, not per app",
            "32-bit GUI and console app passes (Phase 2 exit 3): not recorded as separate smoke results",
        ],
        "warnings": warnings,
    }


def fmt_val(v):
    if v is None:
        return "n/r"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def phase2_run_text(info):
    parts = [info["run"]]
    if "status" in info:
        parts.append(str(info["status"]))
    if info.get("runner"):
        parts.append(f"runner={info['runner']}")
    parts.append(f"commit={fmt_val(info.get('commit'))}")
    if "accel" in info:
        parts.append(f"accel={fmt_val(info.get('accel'))}")
    parts.append(f"non_root={fmt_val(info.get('non_root'))}")
    if "wine_image" in info:
        parts.append(f"image={fmt_val(info.get('wine_image'))}")
    if "counts" in info:
        parts.append(", ".join(f"{v} {k}" for k, v in info["counts"].items()))
    return " ".join(parts)


def render_phase2(rep, fmt):
    L = []
    if fmt == "md":
        L += ["# Phase 2 automated check", "",
              f"- Results dir: {code(rep['results_dir'])}",
              f"- Runs scanned: {rep['runs_scanned']}",
              f"- Overall: **{rep['overall']}** ({len(rep['failed_criteria'])} failing criterion/criteria)", "",
              "| # | Criterion | Status | Streak | Runs (oldest first) | Detail |",
              "|---:|---|---|---:|---|---|"]
        for i, c in enumerate(rep["criteria"], 1):
            runs = "<br>".join(md_escape(phase2_run_text(r)) for r in c["runs"]) or "-"
            streak = "-" if c["streak"] is None else str(c["streak"])
            L.append(f"| {i} | {md_escape(c['criterion'])} | {c['status']} | {streak} | {runs} | {md_escape(c['detail'])} |")
        L += ["", "n/r = not recorded in summary.json.", "", "Not checked automatically:", ""]
        L += [f"- {x}" for x in rep["not_checked"]]
    else:
        L += ["Phase 2 automated check",
              f"results dir: {rep['results_dir']}",
              f"runs scanned: {rep['runs_scanned']}",
              f"overall: {rep['overall']} ({len(rep['failed_criteria'])} failing criterion/criteria)", ""]
        for i, c in enumerate(rep["criteria"], 1):
            streak = "" if c["streak"] is None else f" streak={c['streak']}"
            L.append(f"[{c['status']}] {i}. {c['criterion']}{streak}")
            for r in c["runs"]:
                L.append(f"       {phase2_run_text(r)}")
            if c["detail"]:
                L.append(f"       detail: {c['detail']}")
        L += ["", "n/r = not recorded in summary.json.", "Not checked automatically:"]
        L += [f"  - {x}" for x in rep["not_checked"]]
    if rep["warnings"]:
        L += ["", "Warnings:"] + [f"- {w}" if fmt == "md" else f"  - {w}" for w in rep["warnings"]]
    L.append("")
    return "\n".join(L)


def md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def code(s):
    return chr(96) + str(s) + chr(96)


def fmt_secs(v):
    return "-" if v is None else f"{v:.2f}"


def render_md(rep):
    q = code
    L = ["# Smoke trend and flake report", ""]
    flt = f", runner {q(rep['runner_filter'])}" if rep["runner_filter"] else ""
    L.append(f"- Results dir: {q(rep['results_dir'])}{flt}")
    span = f" ({rep['first_run']} .. {rep['last_run']})" if rep["runs_scanned"] else ""
    L.append(f"- Runs scanned: {rep['runs_scanned']}{span}")
    L.append(f"- Run dirs without summary.json (ignored): {rep['run_dirs_without_summary']}")
    L.append(f"- Tests tracked: {rep['tests_tracked']}")
    L.append(f"- Recent window: last {rep['recent_window']} scanned runs" if rep["recent_window"]
             else "- Recent window: all scanned runs")
    L.append(f"- Flaky tests: {len(rep['flaky_tests'])}")
    pc = rep["pc_jobs"]
    counts = " (" + ", ".join(f"{k} {v}" for k, v in pc["status_counts"].items()) + ")" if pc["scanned"] else ""
    L.append(f"- PC jobs scanned: {pc['scanned']}{counts}")
    L.append(f"- Warnings: {len(rep['warnings'])}")
    L += ["", "## Flaky Tests", ""]
    L.append("Rule: a test is flaky when its outcomes in the recent window contain at least one pass and at "
             "least one fail (timeout counts as fail; skip, xfail and xpass are ignored). Sequence letters: "
             "P pass, F fail, S skip, X xfail, Y xpass, T timeout, ? other; oldest first.")
    L.append("")
    flaky = [t for t in rep["tests"] if t["flaky"]]
    if flaky:
        L.append("| Test | Recent sequence | Recent pass | Recent fail | Transitions |")
        L.append("|---|---|---:|---:|---:|")
        for t in flaky:
            L.append(f"| {md_escape(t['name'])} | {q(t['recent_sequence'])} | {t['recent_pass']} | "
                     f"{t['recent_fail']} | {t['transitions']} |")
    else:
        L.append("None.")
    L += ["", "## Per-Test Summary", ""]
    if rep["tests"]:
        L.append("| Test | Runs | Pass | Fail | Skip | XFail | XPass | Other | Pass rate | p50 s | p95 s | Recent | Flaky |")
        L.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|")
        for t in rep["tests"]:
            L.append(f"| {md_escape(t['name'])} | {t['runs']} | {t['pass']} | {t['fail']} | {t['skip']} | {t['xfail']} | "
                     f"{t['xpass']} | {t['other']} | {t['pass_rate'] * 100:.1f}% | {fmt_secs(t['p50_seconds'])} | "
                     f"{fmt_secs(t['p95_seconds'])} | {q(t['recent_sequence'])} | {'yes' if t['flaky'] else ''} |")
    else:
        L.append("No smoke runs found.")
    L += ["", "## PC Jobs Summary", ""]
    if pc["jobs"]:
        L.append("| Recorded (ET) | Dir | Commit | Team | Job | Status |")
        L.append("|---|---|---|---|---|---|")
        for j in reversed(pc["jobs"]):
            L.append(f"| {md_escape(j['recorded_et'])} | {md_escape(j['dir'])} | {q(md_escape(j['commit']))} | "
                     f"{md_escape(j['team'])} | {md_escape(j['job'])} | {md_escape(j['status'])} |")
    else:
        L.append("No PC job records found.")
    L.append("")
    if rep["warnings"]:
        L += ["## Warnings", ""]
        L += [f"- {md_escape(w)}" for w in rep["warnings"]]
        L.append("")
    return "\n".join(L)


def non_negative_int(v):
    try:
        n = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {v}")
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline smoke trend and flake report (stdlib only).")
    ap.add_argument("--results-dir", default="testing/results")
    ap.add_argument("--recent", type=non_negative_int, default=20,
                    help="recent window in scanned runs for flakiness (default 20; 0 = all runs)")
    ap.add_argument("--runner", default=None, help="only runs with this runner_label (e.g. box, minipc-kvm)")
    ap.add_argument("--format", choices=("md", "json", "both", "text"), default=None,
                    help="default md; text is only for --phase2-check")
    ap.add_argument("--phase2-check", action="store_true",
                    help="check Phase 2 automated exit criteria from the recorded smoke results")
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--md-out", default=None)
    ap.add_argument("--fail-on-flaky", action="store_true", help="exit 1 if any test is flaky")
    args = ap.parse_args(argv)

    results_dir = pathlib.Path(args.results_dir)
    if not results_dir.is_dir():
        print(f"trend_report: results dir not found: {results_dir}", file=sys.stderr)
        return 2
    fmt = args.format or ("text" if args.phase2_check else "md")
    if fmt == "text" and not args.phase2_check:
        print("trend_report: --format text is only supported with --phase2-check", file=sys.stderr)
        return 2
    if args.phase2_check:
        if fmt == "both":
            print("trend_report: --phase2-check supports --format text, md or json", file=sys.stderr)
            return 2
        rep = phase2_check(results_dir)
        for w in rep["warnings"]:
            print(f"trend_report: warning: {w}", file=sys.stderr)
        out = json.dumps(rep, indent=2, sort_keys=True) + "\n" if fmt == "json" else render_phase2(rep, fmt)
        target = args.json_out if fmt == "json" else args.md_out
        if target:
            pathlib.Path(target).write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)
        return 0 if rep["overall"] == "PASS" else 1
    rep = build_report(results_dir, args.recent, args.runner)
    for w in rep["warnings"]:
        print(f"trend_report: warning: {w}", file=sys.stderr)
    js = json.dumps(rep, indent=2, sort_keys=True) + "\n"
    md = render_md(rep)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(js, encoding="utf-8")
    if args.md_out:
        pathlib.Path(args.md_out).write_text(md, encoding="utf-8")
    if fmt in ("json", "both") and not args.json_out:
        sys.stdout.write(js)
    if fmt in ("md", "both") and not args.md_out:
        sys.stdout.write(md)
    if fmt == "both" and not args.json_out and not args.md_out:
        sys.stdout.write("\n")
    return 1 if args.fail_on_flaky and rep["flaky_tests"] else 0


if __name__ == "__main__":
    sys.exit(main())
