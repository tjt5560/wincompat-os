#!/usr/bin/env python3
"""WCOS smoke-test runner (Testing M1 seed).

Runs the [[test]] entries of suite.toml, prints a table, and writes
testing/results/<run-id>/{summary.json,junit.xml,<test>.log}.

  smoke.py [--tags fast,slow] [--only NAME_SUBSTRING] [--suite FILE]

Exit code: 0 if no test failed (skips are allowed), 1 otherwise.
"""
import argparse, datetime, json, pathlib, shutil, subprocess, sys, time, tomllib
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]


def run_test(t, outdir):
    name = t["name"]
    missing = [r for r in t.get("requires", []) if not shutil.which(r)]
    if missing:
        return {"name": name, "status": "skip", "reason": "missing " + ", ".join(missing), "seconds": 0.0}
    start = time.monotonic()
    try:
        p = subprocess.run(["bash", "-c", t["cmd"]], cwd=ROOT, capture_output=True, text=True,
                           timeout=t.get("timeout", 120), stdin=subprocess.DEVNULL)
        out, code = p.stdout + p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        code, out = None, out + f"\n[smoke] TIMEOUT after {t.get('timeout', 120)}s"
    secs = round(time.monotonic() - start, 2)
    (outdir / f"{name}.log").write_text(out)
    problems = []
    if code is None:
        problems.append("timeout")
    elif code != t.get("expect_exit", 0):
        problems.append(f"exit {code} != {t.get('expect_exit', 0)}")
    for s in t.get("expect_stdout", []):
        if s not in out:
            problems.append(f"missing output {s!r}")
    return {"name": name, "status": "fail" if problems else "pass", "reason": "; ".join(problems),
            "seconds": secs, "exit": code}


def write_junit(results, path):
    suite = ET.Element("testsuite", name="wcos-smoke", tests=str(len(results)),
                       failures=str(sum(r["status"] == "fail" for r in results)),
                       skipped=str(sum(r["status"] == "skip" for r in results)))
    for r in results:
        tc = ET.SubElement(suite, "testcase", classname="smoke", name=r["name"], time=str(r["seconds"]))
        if r["status"] == "fail":
            ET.SubElement(tc, "failure", message=r["reason"])
        elif r["status"] == "skip":
            ET.SubElement(tc, "skipped", message=r["reason"])
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tags", default="fast")
    ap.add_argument("--only", default="")
    ap.add_argument("--suite", default=str(ROOT / "testing/smoke/suite.toml"))
    a = ap.parse_args()
    tags = set(a.tags.split(","))
    tests = [t for t in tomllib.loads(pathlib.Path(a.suite).read_text())["test"]
             if tags & set(t.get("tags", [])) and a.only in t["name"]]
    run_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = ROOT / "testing/results" / run_id
    outdir.mkdir(parents=True, exist_ok=True)
    results = []
    for t in tests:
        r = run_test(t, outdir)
        results.append(r)
        print(f"{r['status'].upper():5} {r['name']:<36} {r['seconds']:7.2f}s  {r['reason']}", flush=True)
    write_junit(results, outdir / "junit.xml")
    summary = {"run_id": run_id, "tags": sorted(tags), "git": subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        "counts": {s: sum(r["status"] == s for r in results) for s in ("pass", "fail", "skip")}, "results": results}
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
    latest = ROOT / "testing/results/latest"
    if latest.is_symlink() or latest.exists():
        latest.unlink()
    latest.symlink_to(run_id)
    c = summary["counts"]
    print(f"smoke: {c['pass']} passed, {c['fail']} failed, {c['skip']} skipped  -> {outdir.relative_to(ROOT)}")
    return 1 if c["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
