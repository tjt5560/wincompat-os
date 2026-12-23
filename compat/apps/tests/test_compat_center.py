#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Freshness and honesty checks for the App Compatibility Center skeleton (Phase 2 exit 4).

- gen_compat_center.py --check passes on the committed docs/compat/COMPATIBILITY_STATUS.md
- a modified copy (and a copy generated from a changed corpus) makes --check fail with a diff
- every [[app]] and [[bundle]] in corpus.toml appears in the generated list
- status tiers: passes-in-guest -> Works, not-run -> Not tested yet, unknown -> Not tested yet,
  and unknown is never shown as Works
- the desktop's compat_center.json is fresh, agrees with the page, and only suggests an app that passed every image run
Run: python3 compat/apps/tests/test_compat_center.py
"""
import copy, importlib.util, json, pathlib, shutil, subprocess, sys, tempfile, tomllib

ROOT = pathlib.Path(__file__).resolve().parents[3]
GEN = ROOT / "compat/apps/gen_compat_center.py"
CORPUS = ROOT / "compat/apps/corpus.toml"
STATUS = ROOT / "docs/compat/COMPATIBILITY_STATUS.md"
fails = 0


def ok(cond, msg):
    global fails
    print(("  ok   " if cond else "  FAIL ") + msg)
    fails += not cond


def run(*args):
    p = subprocess.run([sys.executable, str(GEN), *map(str, args)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


spec = importlib.util.spec_from_file_location("gen_compat_center", GEN)
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

ok(GEN.read_text().splitlines()[1] == "# SPDX-License-Identifier: MPL-2.0", "generator carries SPDX MPL-2.0")

# 1. committed file is fresh
rc, out = run("--check")
ok(rc == 0 and "is up to date" in out, f"--check passes on committed docs/compat/COMPATIBILITY_STATUS.md (rc={rc})")

corpus = tomllib.loads(CORPUS.read_text())
entries = corpus.get("app", []) + corpus.get("bundle", [])
text = STATUS.read_text() if STATUS.is_file() else ""

# 3a. every entry appears
for e in entries:
    ok(f"| `{e['id']}` |" in text, f"{e['id']}: listed in COMPATIBILITY_STATUS.md")
rows = [l for l in text.splitlines() if l.startswith("| `")]
ok(len(rows) == len(entries), f"one row per [[app]]/[[bundle]] ({len(rows)} rows, {len(entries)} entries)")
for tool in corpus.get("tool", []) + corpus.get("helper", []):
    ok(f"| `{tool['id']}` |" not in text, f"{tool['id']}: [[tool]]/[[helper]] not listed as an app")

with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    # 2a. modified copy of the status file is stale
    mod = td / "COMPATIBILITY_STATUS.md"
    shutil.copy(STATUS, mod)
    mod.write_text(mod.read_text().replace("| Works |", "| Not working |", 1))
    rc, out = run("--check", "--out", mod)
    ok(rc != 0 and "STALE" in out and "---" in out and "-|" in out.replace(" ", ""),
       f"--check fails on a hand-edited copy with a diff and STALE message (rc={rc})")

    # 2b. corpus changed but list not regenerated is stale
    c2 = td / "corpus.toml"
    c2.write_text(CORPUS.read_text() + '\n[[app]]\nid = "example-new-app"\nname = "Example"\nversion = "1"\n'
                  'kind = "console"\narch = "x64"\nstatus = "not-run"\n')
    rc, out = run("--check", "--corpus", c2)
    ok(rc != 0 and "STALE" in out and "example-new-app" in out,
       f"--check fails when corpus.toml gains an app that the list lacks (rc={rc})")

    # missing file is stale, not a crash
    rc, out = run("--check", "--out", td / "missing.md")
    ok(rc == 1 and "STALE" in out, f"--check fails clearly when the status file is missing (rc={rc})")

    # --write into a temp path then --check it
    w = td / "written.md"
    rc, _ = run("--write", "--out", w)
    rc2, _ = run("--check", "--out", w)
    ok(rc == 0 and rc2 == 0 and w.read_text() == text, "--write output matches the committed list")

    # 3b. tier mapping on a synthetic corpus
    c3 = td / "tiers.toml"
    c3.write_text(
        '[[app]]\nid = "t-pass"\nname = "P"\nversion = "1"\narch = "x64"\nkind = "console"\n'
        'status = "passes-in-guest (x: a PASS)"\nguest_rootfs_sha256 = "' + "a" * 64 + '"\n'
        '[[app]]\nid = "t-notrun"\nname = "N"\nversion = "1"\narch = "x86"\nkind = "gui"\nstatus = "not-run"\n'
        '[[app]]\nid = "t-unknown"\nname = "U"\nversion = "1"\narch = "x64"\nkind = "gui"\nstatus = "mostly fine?"\n'
        '[[app]]\nid = "t-fail"\nname = "F"\nversion = "1"\narch = "x86"\nkind = "console"\nstatus = "fails-in-guest (crash)"\n'
        '[[bundle]]\nid = "t-bundle"\nname = "B"\nversion = "1"\narch = "x86"\nkind = "gui"\nstatus = "not-run"\n')
    o3 = td / "tiers.md"
    run("--write", "--corpus", c3, "--out", o3)
    t3 = o3.read_text()

    def row(i):
        return next((l for l in t3.splitlines() if l.startswith(f"| `{i}` |")), "")

    ok("| Works |" in row("t-pass"), "passes-in-guest maps to Works")
    ok("| Not tested yet |" in row("t-notrun"), "not-run maps to Not tested yet")
    ok("| Not tested yet (unrecognised status) |" in row("t-unknown") and "mostly fine?" in row("t-unknown"),
       "unknown status maps to Not tested yet (unrecognised status) and shows the raw status")
    ok("| Works |" not in row("t-unknown"), "unknown status is never shown as Works")
    ok("| Not working |" in row("t-fail"), "fails-in-guest maps to Not working")
    ok("| Not tested yet |" in row("t-bundle"), "[[bundle]] rows are listed and mapped")
    ok("- Works: 1" in t3 and "- Not tested yet: 3" in t3 and "- Not working: 1" in t3, "summary counts by tier")

# tier function directly
ok(gen.tier_for("passes-in-guest (x)")[0] == "works", "tier_for passes-in-guest")
ok(gen.tier_for("not-run")[0] == "unknown", "tier_for not-run")
ok(gen.tier_for("")[0] == "unknown" and gen.tier_for(None)[0] == "unknown", "tier_for empty/missing")
ok(gen.tier_for("PASS")[0] == "unknown" and gen.tier_for("works?")[0] == "unknown", "tier_for unknown words")

# honesty on the real corpus: Works only where the corpus status starts with passes-in-guest
for e in entries:
    line = next((l for l in rows if l.startswith(f"| `{e['id']}` |")), "")
    if "| Works |" in line:
        ok(str(e.get("status", "")).startswith("passes-in-guest"), f"{e['id']}: Works only with a passes-in-guest status")
    if e.get("status") == "not-run":
        ok("| Not tested yet |" in line, f"{e['id']}: not-run shown as Not tested yet")

# open issues: a passing app with a recorded problem has it listed, and no section appears without one
_base = {"id": "t-open", "status": "passes-in-guest (x)"}
_issue = gen.generate({"app": [dict(_base, open_issue="crashes when emulated", open_issue_record="README.md")]})
ok("## Open issues" in _issue and "- `t-open`: crashes when emulated Record: [README.md]" in _issue, "open_issue is listed with its record")
ok("## Open issues" not in gen.generate({"app": [_base]}), "no Open issues section without an open_issue")
for e in entries:
    if e.get("open_issue"):
        ok((ROOT / e.get("open_issue_record", "missing")).is_file(), f"{e['id']}: open_issue names a record that exists")

# image runs: each app shows its own count, a failure is visible, and an unlisted app is never shown as passed
_run = {"label": "Box", "date": "2026-01-01", "image": "x.img", "image_sha256": "b" * 64, "commit": "abc", "runs": 3,
        "record": "README.md", "passed": {"t-open": 1}}
_page = gen.generate({"app": [_base, dict(_base, id="t-new")], "image_run": [_run]})
_line = {i: next(l for l in _page.splitlines() if l.startswith(f"| `{i}` |")) for i in ("t-open", "t-new")}
ok("| 1 of 3 passed |" in _line["t-open"], "image run shows how many runs an app passed")
ok("| not run |" in _line["t-new"] and "passed |" not in _line["t-new"], "an app missing from an image run shows as not run")
ok("Box, `bbbbbbbb`" in _page and "## Image runs" in _page, "image run names its image")
ok("## Image runs" not in gen.generate({"app": [_base]}), "no Image runs section without an image_run")
_ids = {e["id"] for e in entries}
for x in corpus.get("image_run", []):
    ok((ROOT / x["record"]).is_file() and len(x["image_sha256"]) == 64, f"{x['label']} {x['date']}: names a record and an image hash")
    ok(set(x["passed"]) <= _ids and all(0 <= n <= x["runs"] for n in x["passed"].values()), f"{x['label']}: known apps, counts within runs")

    # "Works" can't hide a failure: an app that failed any run of a listed image needs another status
    for e in entries:
        if x["passed"].get(e["id"], x["runs"]) < x["runs"]:
            ok(gen.tier_for(e.get("status"))[0] != "works", f"{e['id']}: failed in {x['label']}, so not shown as Works")
            ok(bool(e.get("open_issue")), f"{e['id']}: failed in {x['label']}, so it has an open issue")

# the desktop's data: fresh, same labels as the page, and no alternative that our runs don't back up
DATA = ROOT / "compat/apps/compat_center.json"
data = json.loads(DATA.read_text())
apps = {a["id"]: a for a in data["apps"]}
ok(DATA.read_text() == gen.desktop_data(corpus), "compat_center.json is up to date")
ok(data["format"] == 1 and len(apps) == len(data["apps"]) and set(apps) == _ids, "compat_center.json has every app once")
ok(all(e.get("display_name") for e in entries), "every app has a display_name for search results")
_archives = {e["sha256"] for e in entries if e.get("archive")}
_hashes = {a["sha256"] for a in apps.values()}
ok(len(_hashes) == len(apps) and all(len(h) == 64 for h in _hashes) and not _hashes & _archives, "every app has its program's own SHA-256")
ok(len({a["name"].casefold() for a in apps.values()}) == len(apps), "no two apps share a display name")
for i, a in apps.items():
    line = next((l for l in rows if l.startswith(f"| `{i}` |")), "")
    ok(f"| {a['label']} |" in line and all(a[k] for k in ("name", "version", "exe", "summary")), f"{i}: same label as the page, no empty text")
with tempfile.TemporaryDirectory() as td:
    old = pathlib.Path(td) / "old.json"
    old.write_text(DATA.read_text().replace('"label": "Unstable"', '"label": "Works"'))
    rc, out = run("--check", "--data", old)
    ok(rc == 1 and "STALE" in out and '+   "label": "Unstable"' in out, "--check fails when only the desktop data is stale")
    rc, out = run("--check", "--data", old.with_name("missing.json"))
    ok(rc == 1 and "STALE" in out, "--check fails when the desktop data is missing")


def _refused(change):
    c = copy.deepcopy({"app": [
        {"id": "bad", "display_name": "Bad", "version": "1", "file": "bad.exe", "status": "unstable (x)",
         "status_summary": "It crashes.", "alternative": {"app": "good", "reason": "Same job."}},
        {"id": "good", "display_name": "Good", "version": "1", "file": "good.exe", "status": "passes-in-guest (x)"}],
        "image_run": [{"runs": 3, "passed": {"good": 3}}]})
    change(c)
    try:
        return json.loads(gen.desktop_data(c))["apps"]
    except ValueError:
        return "refused"


_good = _refused(lambda c: None)
ok(_good != "refused" and _good[0]["alternative"] == {"id": "good", "name": "Good", "reason": "Same job."}, "a tested alternative is listed")
for what, change in (
        ("that failed a run", lambda c: c["image_run"][0]["passed"].update(good=2)),
        ("missing from a run", lambda c: c["image_run"][0]["passed"].clear()),
        ("with no image run", lambda c: c.pop("image_run")),
        ("that was never tested", lambda c: c["app"][1].update(status="not-run")),
        ("we don't know", lambda c: c["app"].pop()),
        ("for an app that Works", lambda c: c["app"][0].update(status="passes-in-guest (x)"))):
    ok(_refused(change) == "refused", f"an alternative {what} is refused")
ok(_refused(lambda c: c["app"][0].pop("status_summary")) == "refused", "an app with problems needs a summary for users")

# GPU-tier metadata in compat_center.json and COMPATIBILITY_STATUS.md
gpu_tiers = data.get("gpu_tiers")
ok(isinstance(gpu_tiers, list) and [t["tier"] for t in gpu_tiers] == ["Full", "virtual-kms", "Desktop-only", "virtual-basic", "Unsupported"],
   "compat_center.json carries canonical wcos-hwcheck GPU tiers in rank order")
ok("## GPU tiers (DXVK vs WineD3D)" in text and "| **Full** |" in text and "| **Desktop-only** |" in text,
   "COMPATIBILITY_STATUS.md includes GPU tiers (DXVK vs WineD3D) table")
for i, a in apps.items():
    expected_min = "Desktop-only" if a["kind"] == "gui" else "none"
    expected_backend = "wined3d" if a["kind"] == "gui" else "none"
    ok(a.get("min_gpu_tier") == expected_min and a.get("d3d_backend") == expected_backend,
       f"{i}: valid GPU tier metadata ({a.get('min_gpu_tier')}/{a.get('d3d_backend')})")
    if a["kind"] == "gui":
        ok(bool(a.get("gpu_fallback_note")), f"{i}: GUI app has plain-language gpu_fallback_note")
    else:
        ok(a.get("gpu_fallback_note") == "", f"{i}: non-GUI app has empty gpu_fallback_note")

print(f"test_compat_center: {'OK' if not fails else str(fails) + ' failed'}")
sys.exit(1 if fails else 0)
