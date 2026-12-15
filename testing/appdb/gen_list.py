#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""App Compatibility Center list generator (skeleton, Phase 2; docs/roadmap/PHASES.md).

Builds one row per corpus app and bundle (compat/apps/corpus.toml) with its latest guest status, taken from the
newest local smoke run that executed boot.qemu.wine-7zip (testing/results/*/summary.json and the
entry's log). Per app: pass if every mapped CHECK passed, fail if any failed, skip if any skipped and
none failed, not-run if none of its checks appear, no-check if no check is mapped (testing/appdb/
checks.toml, or a corpus `checks` field). Output is Markdown (default) or JSON.

Launcher path: a separate column "Launcher path" shows the result of the app launched through
wcos-run and the scan hook (boot.qemu.launch-scan.*). It is read only from the corpus fields
launch_scan_status, launch_scan_image_sha256, launch_scan_log, launch_scan_first_launch_s and
launch_scan_record (compat/apps), never from the plain-Wine CHECK lines, so the two results are
never merged. launch_scan_log may be a file or a directory (evidence folder). An app without
launch_scan_status shows "not run", never pass. An unrecognised launch_scan_status shows "unknown".
The corpus records the result, so the column does not depend on git-ignored local runs.

  python3 testing/appdb/gen_list.py [--run RUN_ID] [--json] [--out FILE] [--check FILE]

--check FILE regenerates from the run named in FILE's header and exits 1 if FILE differs (stale).
Not yet in suite.toml: results are git-ignored, so a committed list needs a pinned source first.
"""
import argparse, json, pathlib, re, sys, tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRY = "boot.qemu.wine-7zip"
CHECK_RE = re.compile(r"^WCOS-WINE: CHECK (\S+) (PASS|FAIL|SKIP)\b", re.M)
RUN_HDR = re.compile(r"^Source run: `([^`]+)`", re.M)


def latest_run(results, run_id=None):
    """(run_dir, summary) of run_id, or the newest run whose summary has ENTRY with a log."""
    dirs = [results / run_id] if run_id else sorted((p for p in results.iterdir() if p.is_dir()), reverse=True)
    for d in dirs:
        try:
            s = json.loads((d / "summary.json").read_text())
        except (OSError, ValueError):
            continue
        if any(r.get("name") == ENTRY for r in s.get("results", [])) and (d / f"{ENTRY}.log").is_file():
            return d, s
    return None, None


def parse_checks(log_text):
    out = {}
    for name, st in CHECK_RE.findall(log_text.replace("\r", "")):
        out[name] = "FAIL" if out.get(name) == "FAIL" else st  # a repeated check that failed once stays failed
    return out


def app_status(checks, seen):
    if not checks:
        return "no-check"
    sts = [seen[c] for c in checks if c in seen]
    if not sts:
        return "not-run"
    if "FAIL" in sts:
        return "fail"
    if "SKIP" in sts or len(sts) < len(checks):
        return "skip" if "SKIP" in sts else "partial"
    return "pass"


LS_KEYS = ("launch_scan_status", "launch_scan_image_sha256", "launch_scan_log",
           "launch_scan_first_launch_s", "launch_scan_record")


def launch_scan(app, root=ROOT):
    """Launcher-path result from the corpus launch_scan_* fields, or None if the app has none."""
    if not any(k in app for k in LS_KEYS):
        return None
    raw = str(app.get("launch_scan_status", "")).strip()
    low = raw.lower()
    if low.startswith("passes-in-guest"):
        status = "pass"
    elif low.startswith("fails-in-guest"):
        status = "fail"
    elif low.startswith("skip"):
        status = "skip"
    elif not raw or low.startswith("not run") or low.startswith("not-run") or low.startswith("not tested"):
        status = "not run"
    else:
        status = "unknown"

    def path_info(value):
        if not value:
            return None
        rel = str(value).split(" (")[0].strip()  # corpus notes after the path, e.g. "(git-ignored ...)"
        q = root / rel
        kind = "dir" if q.is_dir() else "file" if q.is_file() else "missing"
        return {"path": rel, "kind": kind}

    return {"status": status, "raw": raw or None,
            "image_sha256": app.get("launch_scan_image_sha256"),
            "first_launch_s": app.get("launch_scan_first_launch_s"),
            "log": path_info(app.get("launch_scan_log")),
            "record": path_info(app.get("launch_scan_record"))}


def launch_scan_cell(ls):
    if ls is None or ls["status"] == "not run":
        return "not run"
    parts = [ls["status"]]
    if ls["status"] == "unknown" and ls["raw"]:
        parts[0] = "unknown (" + ls["raw"].replace("|", "/") + ")"
    if ls["image_sha256"]:
        parts.append("image " + str(ls["image_sha256"])[:8])
    if ls["first_launch_s"] is not None:
        parts.append("first launch %s s" % ls["first_launch_s"])
    for key, label in (("log", "log"), ("record", "record")):
        info = ls[key]
        if info:
            note = "" if info["kind"] != "missing" else " (not on this box)"
            parts.append("%s `%s`%s%s" % (label, info["path"], "/" if info["kind"] == "dir" and not info["path"].endswith("/") else "", note))
    return "; ".join(parts)


def build(corpus, mapping, run_dir, summary):
    seen = parse_checks((run_dir / f"{ENTRY}.log").read_text(errors="replace")) if run_dir else {}
    rows = []
    for app in corpus.get("app", []) + corpus.get("bundle", []):  # Windows apps; [[tool]]/[[helper]] are not
        checks = app.get("checks") or mapping.get(app["id"], [])
        rows.append({"id": app["id"], "name": app.get("name", ""), "arch": app.get("arch", ""),
                     "kind": app.get("kind", ""), "status": app_status(checks, seen),
                     "checks": {c: seen.get(c, "not-run") for c in checks},
                     "launch_scan": launch_scan(app)})
    src = None
    if run_dir:
        src = {"run": run_dir.name, "git": summary.get("git_full") or summary.get("git"),
               "rootfs_sha256": summary.get("build_artifacts", {}).get("rootfs", {}).get("sha256")}
    return {"source": src, "apps": rows}


def to_markdown(doc):
    s = doc["source"]
    lines = ["# App Compatibility Center (generated by testing/appdb/gen_list.py; do not edit)", ""]
    lines.append(f"Source run: `{s['run']}`, git `{s['git']}`, rootfs sha256 `{s['rootfs_sha256']}`" if s
                 else "Source run: `none` (no local run of boot.qemu.wine-7zip found)")
    lines += ["", "Status and Checks are the plain-Wine result. Launcher path is the separate launch-scan result "
              "(corpus launch_scan_* fields); not run means no launcher-path result is recorded.",
              "", "| App | Arch | Kind | Status | Checks | Launcher path |", "|---|---|---|---|---|---|"]
    for r in doc["apps"]:
        ch = ", ".join(f"{c} {v}" for c, v in r["checks"].items()) or "none mapped"
        lines.append(f"| {r['id']} | {r['arch']} | {r['kind']} | {r['status']} | {ch} | {launch_scan_cell(r['launch_scan'])} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", default=str(ROOT / "compat/apps/corpus.toml"))
    ap.add_argument("--map", default=str(ROOT / "testing/appdb/checks.toml"))
    ap.add_argument("--results-dir", default=str(ROOT / "testing/results"))
    ap.add_argument("--run")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--check")
    a = ap.parse_args(argv)
    corpus = tomllib.loads(pathlib.Path(a.corpus).read_text())
    mapping = tomllib.loads(pathlib.Path(a.map).read_text()).get("map", {})
    run = a.run
    if a.check:
        m = RUN_HDR.search(pathlib.Path(a.check).read_text())
        run = m.group(1) if m and m.group(1) != "none" else None
    results = pathlib.Path(a.results_dir)
    run_dir, summary = latest_run(results, run) if results.is_dir() else (None, None)
    if run and not run_dir:
        print(f"appdb: run {run} not found or has no {ENTRY} log", file=sys.stderr)
        return 2
    doc = build(corpus, mapping, run_dir, summary or {})
    text = json.dumps(doc, indent=2) + "\n" if a.json else to_markdown(doc)
    if a.check:
        stale = pathlib.Path(a.check).read_text() != text
        print(f"appdb: {a.check} is {'STALE' if stale else 'up to date'}")
        return 1 if stale else 0
    if a.out:
        pathlib.Path(a.out).write_text(text)
    else:
        sys.stdout.write(text)
    c, lc = {}, {}
    for r in doc["apps"]:
        c[r["status"]] = c.get(r["status"], 0) + 1
        s = r["launch_scan"]["status"] if r["launch_scan"] else "not run"
        lc[s] = lc.get(s, 0) + 1
    print("appdb: " + ", ".join(f"{v} {k}" for k, v in sorted(c.items())), file=sys.stderr)
    print("appdb launcher path: " + ", ".join(f"{v} {k}" for k, v in sorted(lc.items())), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
