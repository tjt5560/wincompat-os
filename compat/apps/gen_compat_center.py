#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""App Compatibility Center skeleton (Phase 2 exit 4; docs/roadmap/PHASES.md).

Reads compat/apps/corpus.toml (the tracked record of each app's last verified guest result) and
writes docs/compat/COMPATIBILITY_STATUS.md: one row per [[app]] and [[bundle]] with the
user-facing status tier from docs/compat/COMPATIBILITY_CENTER.md section 2 (Works, Works with
issues, Unstable, Not working, Not tested yet), the latest verified guest check summary and the
evidence record.

It also writes compat/apps/compat_center.json, the same labels for the desktop's Start search and
Compatibility Center (fields: docs/compat/COMPATIBILITY_CENTER.md section 7.2). --write and --check cover both.

The output depends only on corpus.toml, so it is the same on every machine (no git-ignored run
logs). testing/appdb/gen_list.py is Testing's separate list built from local smoke runs.

  python3 compat/apps/gen_compat_center.py --write   # regenerate docs/compat/COMPATIBILITY_STATUS.md
  python3 compat/apps/gen_compat_center.py --check   # exit 1 if the committed file is stale
  python3 compat/apps/gen_compat_center.py           # print the generated list

Status mapping (honest: an app is only "Works" if its recorded status says it passed in the guest):
  passes-in-guest...        -> Works
  passes-with-issues...     -> Works with issues
  unstable...               -> Unstable
  fails-in-guest...         -> Not working
  not-run, skip, no-check   -> Not tested yet
  anything else             -> Not tested yet (unrecognised status), shown with the raw status
"""
import argparse, difflib, json, os, pathlib, re, sys, tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = ROOT / "compat/apps/corpus.toml"
OUT = ROOT / "docs/compat/COMPATIBILITY_STATUS.md"
DATA = ROOT / "compat/apps/compat_center.json"

TIERS = [  # (key, label) in display order
    ("works", "Works"),
    ("works_with_issues", "Works with issues"),
    ("unstable", "Unstable"),
    ("not_working", "Not working"),
    ("unknown", "Not tested yet"),
]
LABEL = dict(TIERS)


def tier_for(status):
    """(tier key, note) for a corpus status string. Never returns 'works' without a pass."""
    s = str(status or "").strip()
    low = s.lower()
    if low.startswith("passes-in-guest"):
        return "works", ""
    if low.startswith(("passes-with-issues", "works-with-issues", "works_with_issues")):
        return "works_with_issues", ""
    if low.startswith("unstable"):
        return "unstable", ""
    if low.startswith("fails-in-guest"):
        return "not_working", ""
    if low in ("", "not-run", "not run", "not tested", "not tested yet") or low.startswith(("skip", "no-check")):
        return "unknown", ""
    return "unknown", "unrecognised status"


def check_summary(entry, tier):
    """The recorded guest result, trimmed to the summary and the checks that passed."""
    s = str(entry.get("status", "")).strip()
    if tier == "unknown" and not s.lower().startswith(("skip", "no-check")) and tier_for(s)[1] == "":
        return "no guest run recorded"
    # "passes-in-guest (2026-12-15 08:11 ..., summary 24 passed 0 failed: a, b PASS)" -> keep the detail
    m = re.match(r"^[^(]*\((.*)\)\s*$", s)
    text = m.group(1) if m else s
    rootfs = entry.get("guest_rootfs_sha256")
    if rootfs and tier != "unknown":
        text += f"; rootfs {str(rootfs)[:8]}"
    return text


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def record_link(entry, out_path):
    rec = entry.get("guest_record")
    if not rec:
        return "none recorded"
    rec = str(rec).split(" (")[0].strip()
    if "\\" in rec or re.match(r"^[A-Za-z]:", rec) or rec.startswith("/"):
        return "(path withheld)"
    try:
        rel = os.path.relpath(ROOT / rec, ROOT / "docs/compat").replace(os.sep, "/")
    except ValueError:
        rel = rec
    missing = "" if (ROOT / rec).is_file() else " (missing)"
    return f"[{rec}]({rel}){missing}"


def rows(corpus):
    out = []
    for section in ("app", "bundle"):
        for e in corpus.get(section, []):
            tier, note = tier_for(e.get("status"))
            out.append({
                "section": section, "id": e["id"], "name": e.get("name", ""),
                "version": e.get("version", ""), "arch": e.get("arch", ""), "kind": e.get("kind", ""),
                "tier": tier, "note": note, "summary": check_summary(e, tier), "entry": e,
            })
    return out


def coverage(rs, arch, kind):
    hits = [r for r in rs if r["arch"] == arch and r["kind"] == kind]
    if not hits:
        return "no corpus entry"
    return "; ".join(f"`{r['id']}` {LABEL[r['tier']]}" for r in hits)


def image_result(run, app_id):
    """How many of an image's corpus runs the app passed. An app the run doesn't list was not run."""
    n = run.get("passed", {}).get(app_id)
    return "not run" if n is None else f"{n} of {run['runs']} passed"


def generate(corpus, out_path=OUT):
    rs = rows(corpus)
    runs = corpus.get("image_run", [])
    counts = {k: 0 for k, _ in TIERS}
    for r in rs:
        counts[r["tier"]] += 1
    n_app = sum(r["section"] == "app" for r in rs)
    n_bundle = sum(r["section"] == "bundle" for r in rs)
    lines = [
        "# WCOS App Compatibility Status",
        "",
        "<!-- Generated by compat/apps/gen_compat_center.py from compat/apps/corpus.toml. Do not edit by hand;",
        "     run: python3 compat/apps/gen_compat_center.py --write -->",
        "",
        "Generated by `compat/apps/gen_compat_center.py` from `compat/apps/corpus.toml`. Status tiers are the",
        "user-facing labels from [COMPATIBILITY_CENTER.md](COMPATIBILITY_CENTER.md) section 2. An app is only",
        "labelled **Works** when its recorded corpus status says it passed in the QEMU guest.",
        "",
        "## Summary",
        "",
        f"- Entries: {len(rs)} ({n_app} `[[app]]`, {n_bundle} `[[bundle]]`)",
    ]
    for k, label in TIERS:
        lines.append(f"- {label}: {counts[k]}")
    lines += [
        f"- 32-bit GUI coverage: {coverage(rs, 'x86', 'gui')}",
        f"- 32-bit console coverage: {coverage(rs, 'x86', 'console')}",
        "- The \"Latest verified guest check\" column can cite an older run on an older test disk (named by its rootfs hash).",
        "  Runs of the whole corpus on a system image have their own columns, described under \"Image runs\".",
        "",
        "## Apps",
        "",
        "| App ID | Name | Version | Arch | Kind | Status | " + "".join(f"{cell(x['label'])}, `{x['image_sha256'][:8]}` | " for x in runs)
        + "Latest verified guest check | Evidence |",
        "|---|---|---|---|---|---|---|---|" + "---|" * len(runs),
    ]
    for r in rs:
        label = LABEL[r["tier"]] + (f" ({r['note']})" if r["note"] else "")
        lines.append("| " + " | ".join([
            f"`{cell(r['id'])}`", cell(r["name"]), cell(r["version"]), cell(r["arch"]), cell(r["kind"]),
            label, *(image_result(x, r["id"]) for x in runs), cell(r["summary"]), record_link(r["entry"], out_path)]) + " |")
    if runs:
        lines += ["", "## Image runs", ""]
        for x in runs:
            lines.append(f"- **{cell(x['label'])}, {x['date']}:** {x['runs']} runs of the whole corpus on `{cell(x['image'])}` "
                         f"`{x['image_sha256'][:8]}`, commit `{x['commit']}`. "
                         f"{cell(x.get('note', ''))} Record: {record_link({'guest_record': x['record']}, out_path)}")
    issues = [r for r in rs if r["entry"].get("open_issue")]
    if issues:
        lines += ["", "## Open issues", ""]
        for r in issues:
            e = {"guest_record": r["entry"].get("open_issue_record")}
            lines.append(f"- `{r['id']}`: {cell(r['entry']['open_issue'])} Record: {record_link(e, out_path)}")
    return "\n".join(lines) + "\n"


def alternative(corpus, r, by_id):
    """The one app to suggest instead. Raises ValueError unless our own runs back it up."""
    alt = r["entry"].get("alternative")
    if not alt:
        return None
    a = by_id.get(alt["app"])
    if r["tier"] in ("works", "unknown"):
        raise ValueError(f"{r['id']}: has an alternative, but its status is {LABEL[r['tier']]}")
    if not a or a["tier"] != "works":
        raise ValueError(f"{r['id']}: the alternative {alt['app']} isn't a corpus app that Works")
    runs = corpus.get("image_run", [])
    if not runs or any(x["passed"].get(a["id"]) != x["runs"] for x in runs):
        raise ValueError(f"{r['id']}: the alternative {alt['app']} didn't pass every recorded image run")
    return {"id": a["id"], "name": a["entry"].get("display_name") or a["name"], "reason": alt["reason"]}


def desktop_data(corpus):
    """compat_center.json: what the desktop shows for each app. No paths, logs or machine names."""
    rs = rows(corpus)
    by_id, apps = {r["id"]: r for r in rs}, []
    for r in rs:
        e, v = r["entry"], r["version"]
        if r["tier"] not in ("works", "unknown") and not e.get("status_summary"):
            raise ValueError(f"{r['id']}: is {LABEL[r['tier']]}, so it needs a status_summary for users")
        default = {"works": f"Version {v} passed our automatic checks.", "unknown": "WCOS hasn't tested this app yet."}
        apps.append({
            "id": r["id"], "name": e.get("display_name") or r["name"], "version": v, "arch": r["arch"], "kind": r["kind"],
            "exe": pathlib.PurePosixPath(e.get("exe") or e.get("file", "")).name,
            "sha256": e.get("exe_sha256") or e.get("member_sha256") or e.get("sha256", ""),
            "status": r["tier"], "label": LABEL[r["tier"]],
            "summary": e.get("status_summary") or default[r["tier"]],
            "alternative": alternative(corpus, r, by_id)})
    apps.sort(key=lambda a: (a["name"].casefold(), a["id"]))
    return json.dumps({"format": 1, "source": "compat/apps/corpus.toml", "apps": apps}, indent=1, ensure_ascii=False) + "\n"


def stale(path, text):
    """True if the file differs from what corpus.toml gives, after saying how."""
    try:
        have = path.read_text()
    except FileNotFoundError:
        print(f"compat-center: STALE: {path} does not exist; run gen_compat_center.py --write", file=sys.stderr)
        return True
    if have == text:
        print(f"compat-center: {path} is up to date")
        return False
    sys.stdout.writelines(difflib.unified_diff(have.splitlines(True), text.splitlines(True),
                                               fromfile=f"{path} (committed)", tofile="generated from corpus.toml"))
    print(f"compat-center: STALE: {path} differs from corpus.toml (see diff above); "
          "run python3 compat/apps/gen_compat_center.py --write", file=sys.stderr)
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate the App Compatibility Center files from corpus.toml")
    ap.add_argument("--corpus", default=str(CORPUS))
    ap.add_argument("--out", help="status page to write or check, instead of both committed files")
    ap.add_argument("--data", help="desktop data file to write or check, instead of both committed files")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true", help="write the generated files")
    g.add_argument("--check", action="store_true", help="exit 1 if a file differs from what would be generated")
    a = ap.parse_args(argv)
    corpus = tomllib.loads(pathlib.Path(a.corpus).read_text())
    both = not (a.out or a.data)
    files = []
    if both or a.out:
        out = pathlib.Path(a.out or OUT)
        files.append((out, generate(corpus, out)))
    if both or a.data:
        files.append((pathlib.Path(a.data or DATA), desktop_data(corpus)))
    if a.check:
        return 1 if any([stale(p, text) for p, text in files]) else 0
    for p, text in files:
        if a.write:
            p.write_text(text)
            print(f"compat-center: wrote {p}")
        elif p != DATA:
            sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
