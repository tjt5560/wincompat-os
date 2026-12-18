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
    ap.add_argument("--format", choices=("md", "json", "both"), default="md")
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--md-out", default=None)
    ap.add_argument("--fail-on-flaky", action="store_true", help="exit 1 if any test is flaky")
    args = ap.parse_args(argv)

    results_dir = pathlib.Path(args.results_dir)
    if not results_dir.is_dir():
        print(f"trend_report: results dir not found: {results_dir}", file=sys.stderr)
        return 2
    rep = build_report(results_dir, args.recent, args.runner)
    for w in rep["warnings"]:
        print(f"trend_report: warning: {w}", file=sys.stderr)
    js = json.dumps(rep, indent=2, sort_keys=True) + "\n"
    md = render_md(rep)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(js, encoding="utf-8")
    if args.md_out:
        pathlib.Path(args.md_out).write_text(md, encoding="utf-8")
    if args.format in ("json", "both") and not args.json_out:
        sys.stdout.write(js)
    if args.format in ("md", "both") and not args.md_out:
        sys.stdout.write(md)
    if args.format == "both" and not args.json_out and not args.md_out:
        sys.stdout.write("\n")
    return 1 if args.fail_on_flaky and rep["flaky_tests"] else 0


if __name__ == "__main__":
    sys.exit(main())
