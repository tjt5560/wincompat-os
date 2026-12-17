#!/usr/bin/env python3
"""Unit and freshness tests for compat/peloader/tools/corpus_coverage.py."""
import json, os, shutil, subprocess, sys, tempfile, tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
PELOAD_DIR = os.path.abspath(os.path.join(HERE, ".."))
ROOT = os.path.abspath(os.path.join(PELOAD_DIR, "..", ".."))
TOOL = os.path.join(PELOAD_DIR, "tools", "corpus_coverage.py")
PELOAD = os.path.join(PELOAD_DIR, "build", "wcos-peload")
FIXTURES = os.path.join(PELOAD_DIR, "fixtures", "bin")
CORPUS = os.path.join(ROOT, "compat", "apps", "corpus.toml")
REPORT = os.path.join(ROOT, "docs", "compat", "PE_COVERAGE_REPORT.md")

failures = 0


def ok(cond, msg):
    global failures
    if cond:
        print("  ok   %s" % msg)
    else:
        print("  FAIL %s" % msg)
        failures += 1


def run_tool(*args):
    return subprocess.run([sys.executable, TOOL, "--peload", PELOAD, *args],
                          capture_output=True, text=True, timeout=60)


def main():
    ok(os.access(PELOAD, os.X_OK), "wcos-peload binary is built and executable")
    ok(os.path.isfile(REPORT), "docs/compat/PE_COVERAGE_REPORT.md exists")

    # 1. Offline fixture tests (work in CI with zero fetched corpus binaries)
    with tempfile.TemporaryDirectory() as td:
        apps_dir = os.path.join(td, "apps")
        os.makedirs(apps_dir)
        for fn in ("hello_min.exe", "hello_crt.exe"):
            shutil.copy2(os.path.join(FIXTURES, fn), os.path.join(apps_dir, fn))
        mini_corpus = os.path.join(td, "corpus.toml")
        open(mini_corpus, "w", encoding="utf-8").write(
            '[[app]]\nid = "fx-min"\nname = "Fixture Min"\nfile = "hello_min.exe"\n\n'
            '[[app]]\nid = "fx-crt"\nname = "Fixture CRT"\nfile = "hello_crt.exe"\n\n'
            '[[app]]\nid = "fx-absent"\nname = "Fixture Absent"\nfile = "not-here.exe"\n'
        )

        # --json schema & summary
        r = run_tool("--work", td, "--corpus", mini_corpus, "--json")
        ok(r.returncode == 0, "--json exits 0 on fixture corpus")
        data = json.loads(r.stdout)
        ok(data.get("schema") == "wcos-peload/corpus-coverage-v1", "--json schema is corpus-coverage-v1")
        s = data.get("summary", {})
        ok(s.get("parsed") == 2 and s.get("skipped") == 1 and s.get("parse_errors") == 0,
           "--json summary counts parsed=2 skipped=1 parse_errors=0: %r" % s)
        ok(s.get("unique_dlls", 0) >= 1 and s.get("unique_apis", 0) >= 1,
           "--json summary aggregates unique DLLs and APIs")
        by_id = {a["id"]: a for a in data["apps"]}
        ok(by_id["fx-min"]["status"] == "ok" and len(by_id["fx-min"]["sha256"]) == 64,
           "fx-min parsed with 64-hex sha256")
        ok(by_id["fx-absent"]["status"].startswith("skipped"), "absent file marked skipped")

        # --write and --check (fresh vs stale)
        out_md = os.path.join(td, "PE_COVERAGE_REPORT.md")
        rw = run_tool("--work", td, "--corpus", mini_corpus, "--write", "--out", out_md)
        ok(rw.returncode == 0 and os.path.isfile(out_md), "--write creates report")
        md = open(out_md, encoding="utf-8").read()
        ok("## Per-binary import and directory summary" in md
           and "## Imported DLLs across the corpus" in md
           and "## Most frequently imported Win32 APIs (top 30)" in md,
           "report includes per-binary, DLL, and top-API sections")
        ok("`kernel32.dll`" in md and "`fx-min`" in md and "`fx-crt`" in md,
           "report includes fixture IDs and kernel32.dll")

        rc_ok = run_tool("--work", td, "--corpus", mini_corpus, "--check", "--out", out_md)
        ok(rc_ok.returncode == 0, "--check passes on freshly written report")

        open(out_md, "a", encoding="utf-8").write("\n<!-- stale -->\n")
        rc_stale = run_tool("--work", td, "--corpus", mini_corpus, "--check", "--out", out_md)
        ok(rc_stale.returncode == 1 and "is stale" in rc_stale.stderr,
           "--check fails with diff when report is stale")

        # --check returns 77 SKIP when work dir has zero fetched binaries
        empty_work = os.path.join(td, "empty-work")
        os.makedirs(empty_work)
        rc_skip = run_tool("--work", empty_work, "--corpus", mini_corpus, "--check", "--out", out_md)
        ok(rc_skip.returncode == 77, "--check returns 77 SKIP when no binaries are fetched")

    # 2. Structural check on committed docs/compat/PE_COVERAGE_REPORT.md (always runs, even in CI)
    corpus = tomllib.load(open(CORPUS, "rb"))
    rep_text = open(REPORT, encoding="utf-8").read()
    expected_ids = (
        [e["id"] for e in corpus.get("app", [])]
        + [e["id"] for e in corpus.get("bundle", [])]
        + [e.get("id", e["file"]) for e in corpus.get("helper", [])]
    )
    missing = [eid for eid in expected_ids if ("`%s`" % eid) not in rep_text]
    ok(not missing, "committed PE_COVERAGE_REPORT.md lists every corpus.toml entry (missing=%r)" % missing)

    # 3. Live freshness check against committed report when fetched corpus binaries exist on disk
    r_live = run_tool("--check")
    if r_live.returncode == 77:
        print("  skip live --check (corpus binaries not fetched in kernel/boot/work)")
    else:
        ok(r_live.returncode == 0, "committed PE_COVERAGE_REPORT.md matches live corpus_coverage.py --check")

    if failures:
        print("test_corpus_coverage: %d failed" % failures)
        return 1
    print("test_corpus_coverage: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
