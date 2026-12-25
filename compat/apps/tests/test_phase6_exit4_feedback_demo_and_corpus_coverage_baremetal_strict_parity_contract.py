#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""End-to-end offline Phase 6 Exit 4 tester-feedback & bundle dry-run parity contract.

Verifies bare-metal Live USB / offline fail-closed parity across:
  - compat/apps/feedback_triage.py (+ tester_bundle.py + compat_report.py dry-run flow)
  - compat/apps/demo_smoke_plan.py
  - compat/peloader/tools/corpus_coverage.py

Covers:
  1. Read-only 0o555 Live USB input trees (zero writes / zero residue on USB media).
  2. Byte-identical deterministic JSON & Markdown outputs across repeated runs.
  3. PII-scrubbed stdout/output and stderr (/home, /Users, /run/media, /media).
  4. Fail-closed rc=2 refusal on 0o555 read-only output targets (zero .tmp residue),
     0o000 unreadable inputs, symlinks, and tampered raw-PII feedback reports.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SENTINEL = "alice_p6e4_secret"


def _run(cmd: list[str], *, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _lock_tree_ro(root: Path) -> None:
    for dirpath, _, filenames in os.walk(root, topdown=False):
        for fn in filenames:
            os.chmod(Path(dirpath) / fn, 0o444)
        os.chmod(dirpath, 0o555)


def _unlock_tree_rw(root: Path) -> None:
    for dirpath, _, filenames in os.walk(root):
        os.chmod(dirpath, 0o755)
        for fn in filenames:
            os.chmod(Path(dirpath) / fn, 0o644)


class TestPhase6Exit4FeedbackDemoAndCorpusCoverageParity(unittest.TestCase):
    def test_end_to_end_readonly_usb_bundle_feedback_demo_and_corpus_determinism(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6e4-parity-") as td:
            tdp = Path(td)
            usb = tdp / "ro_usb"
            usb.mkdir()
            out_rw = tdp / "out_rw"
            out_rw.mkdir()
            out_ro = tdp / "out_ro"
            out_ro.mkdir()

            bundle_dir = usb / "bundle"
            r_stage = _run([sys.executable, str(REPO / "compat/apps/tester_bundle.py"), "stage", str(bundle_dir)])
            self.assertEqual(r_stage.returncode, 0, r_stage.stderr)

            rep1 = usb / "rep1.json"
            rep2 = usb / "rep2.json"
            r_p1 = _run([
                sys.executable, str(REPO / "compat/apps/compat_report.py"), "preview",
                "--app-id", "7zip-7zr-26.06", "--status", "works",
                "--comment", "Worked cleanly on Live USB",
                "--write", str(rep1), "--opt-in",
            ])
            r_p2 = _run([
                sys.executable, str(REPO / "compat/apps/compat_report.py"), "preview",
                "--app-id", "sqlitebrowser-3.13.1-x86", "--status", "unstable",
                "--comment", f"Crashed at /home/{SENTINEL}/app.exe contact {SENTINEL}@example.org",
                "--write", str(rep2), "--opt-in",
            ])
            self.assertEqual(r_p1.returncode, 0, r_p1.stderr)
            self.assertEqual(r_p2.returncode, 0, r_p2.stderr)

            corpus_ro = usb / "corpus.toml"
            shutil.copy2(REPO / "compat/apps/corpus.toml", corpus_ro)

            _lock_tree_ro(usb)
            os.chmod(out_ro, 0o555)
            try:
                usb_before = sorted(str(p.relative_to(usb)) for p in usb.rglob("*"))

                # 1. Verify staged bundle directly from read-only 0o555 USB
                r_ver = _run([sys.executable, str(REPO / "compat/apps/tester_bundle.py"), "verify", str(bundle_dir)])
                self.assertEqual(r_ver.returncode, 0, r_ver.stdout + r_ver.stderr)

                cc_ro = bundle_dir / "compat_center.json"

                # 2. feedback_triage.py: deterministic JSON + Markdown from 0o555 USB, zero PII
                ft1 = _run([
                    sys.executable, str(REPO / "compat/apps/feedback_triage.py"),
                    str(rep1), str(rep2), "--compat-center", str(cc_ro),
                    "--out-json", str(out_rw / "ft1.json"), "--out-md", str(out_rw / "ft1.md"),
                ])
                ft2 = _run([
                    sys.executable, str(REPO / "compat/apps/feedback_triage.py"),
                    str(rep1), str(rep2), "--compat-center", str(cc_ro),
                    "--out-json", str(out_rw / "ft2.json"), "--out-md", str(out_rw / "ft2.md"),
                ])
                self.assertEqual(ft1.returncode, 0, ft1.stderr)
                self.assertEqual(ft2.returncode, 0, ft2.stderr)
                ft_json = (out_rw / "ft1.json").read_text(encoding="utf-8")
                ft_md = (out_rw / "ft1.md").read_text(encoding="utf-8")
                self.assertEqual(ft_json, (out_rw / "ft2.json").read_text(encoding="utf-8"))
                self.assertEqual(ft_md, (out_rw / "ft2.md").read_text(encoding="utf-8"))
                self.assertNotIn(SENTINEL, ft_json + ft_md + ft1.stdout + ft1.stderr)

                # 3. demo_smoke_plan.py: deterministic JSON + Markdown from 0o555 USB
                dm1 = _run([
                    sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"),
                    "--compat-center", str(cc_ro),
                    "--out-json", str(out_rw / "dm1.json"), "--out-md", str(out_rw / "dm1.md"),
                ])
                dm2 = _run([
                    sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"),
                    "--compat-center", str(cc_ro),
                    "--out-json", str(out_rw / "dm2.json"), "--out-md", str(out_rw / "dm2.md"),
                ])
                self.assertEqual(dm1.returncode, 0, dm1.stderr)
                self.assertEqual(dm2.returncode, 0, dm2.stderr)
                self.assertEqual((out_rw / "dm1.json").read_text(encoding="utf-8"), (out_rw / "dm2.json").read_text(encoding="utf-8"))
                self.assertEqual((out_rw / "dm1.md").read_text(encoding="utf-8"), (out_rw / "dm2.md").read_text(encoding="utf-8"))

                # 4. corpus_coverage.py: deterministic --json and --report from 0o555 USB
                cj1 = _run([sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(corpus_ro), "--json"])
                cj2 = _run([sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(corpus_ro), "--json"])
                cr1 = _run([sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(corpus_ro), "--report"])
                cr2 = _run([sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(corpus_ro), "--report"])
                self.assertEqual(cj1.returncode, 0, cj1.stderr)
                self.assertEqual(cj2.returncode, 0, cj2.stderr)
                self.assertEqual(cj1.stdout, cj2.stdout)
                self.assertEqual(cr1.returncode, 0, cr1.stderr)
                self.assertEqual(cr2.returncode, 0, cr2.stderr)
                self.assertEqual(cr1.stdout, cr2.stdout)

                # 5. Read-only 0o555 output target refusal with zero .tmp/partial residue
                ro_cmds = [
                    [sys.executable, str(REPO / "compat/apps/feedback_triage.py"), str(rep1), "--compat-center", str(cc_ro), "--out-json", str(out_ro / "ft.json"), "--out-md", str(out_ro / "ft.md")],
                    [sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"), "--compat-center", str(cc_ro), "--out-json", str(out_ro / "dm.json"), "--out-md", str(out_ro / "dm.md")],
                    [sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"), "--compat-center", str(cc_ro), "--write-compat-list", str(out_ro / "CL.md")],
                    [sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(corpus_ro), "--write", "--out", str(out_ro / "cov.md")],
                ]
                for cmd in ro_cmds:
                    r_ro = _run(cmd)
                    self.assertEqual(r_ro.returncode, 2, f"{cmd[1]} expected rc=2, got {r_ro.returncode}: {r_ro.stderr!r}")
                    self.assertEqual(list(out_ro.iterdir()), [], f"{cmd[1]} left residue in 0o555 output dir")
                    self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)

                # Verify read-only USB tree itself was untouched
                usb_after = sorted(str(p.relative_to(usb)) for p in usb.rglob("*"))
                self.assertEqual(usb_before, usb_after)
            finally:
                _unlock_tree_rw(usb)
                os.chmod(out_ro, 0o755)

    def test_tampered_pii_symlinks_unreadable_and_stderr_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6e4-failclosed-") as td:
            tdp = Path(td)

            # Tampered raw-PII feedback report must fail closed with zero leak
            rep = tdp / "rep_pii.json"
            r_pre = _run([
                sys.executable, str(REPO / "compat/apps/compat_report.py"), "preview",
                "--app-id", "7zip-7zr-26.06", "--status", "works",
                "--comment", "clean", "--write", str(rep), "--opt-in",
            ])
            self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
            d = json.loads(rep.read_text(encoding="utf-8"))
            d["comment"] = f"Leak /home/{SENTINEL}/secret.exe {SENTINEL}@example.org"
            rep.write_text(json.dumps(d), encoding="utf-8")
            r_tamp = _run([sys.executable, str(REPO / "compat/apps/feedback_triage.py"), str(rep), "--json"])
            self.assertEqual(r_tamp.returncode, 2)
            self.assertNotIn(SENTINEL, r_tamp.stdout + r_tamp.stderr)

            # Symlinks refused fail-closed across all 3 tools
            sym_rep = tdp / "sym_rep.json"
            sym_rep.symlink_to(rep)
            sym_cc = tdp / "sym_cc.json"
            sym_cc.symlink_to(REPO / "compat/apps/compat_center.json")
            sym_cor = tdp / "sym_corpus.toml"
            sym_cor.symlink_to(REPO / "compat/apps/corpus.toml")
            for cmd in (
                [sys.executable, str(REPO / "compat/apps/feedback_triage.py"), str(sym_rep)],
                [sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"), "--compat-center", str(sym_cc)],
                [sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(sym_cor), "--json"],
            ):
                res = _run(cmd)
                self.assertEqual(res.returncode, 2, f"symlink not refused for {cmd[1]}: {res.stderr!r}")
                self.assertNotIn("Traceback", res.stdout + res.stderr)

            # 0o000 unreadable files refused fail-closed across all 3 tools
            unr = tdp / "unreadable.dat"
            unr.write_text("{}", encoding="utf-8")
            os.chmod(unr, 0o000)
            try:
                for cmd in (
                    [sys.executable, str(REPO / "compat/apps/feedback_triage.py"), str(unr)],
                    [sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"), "--compat-center", str(unr)],
                    [sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(unr), "--json"],
                ):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"0o000 not refused for {cmd[1]}: {res.stderr!r}")
                    self.assertNotIn("Traceback", res.stdout + res.stderr)
            finally:
                os.chmod(unr, 0o600)

            # PII path scrubbing on stderr across /home, /Users, /run/media, /media
            for prefix in (f"/home/{SENTINEL}", f"/Users/{SENTINEL}", f"/run/media/{SENTINEL}", f"/media/{SENTINEL}"):
                for cmd, expected_rcs in (
                    ([sys.executable, str(REPO / "compat/apps/feedback_triage.py"), f"{prefix}/missing.json"], {2}),
                    ([sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"), "--compat-center", f"{prefix}/cc.json"], {2}),
                    ([sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--peload", f"{prefix}/peload"], {77, 2}),
                    ([sys.executable, str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--corpus", f"{prefix}/corpus.toml", "--json"], {2}),
                ):
                    res = _run(cmd)
                    self.assertIn(res.returncode, expected_rcs, f"{cmd[1]} rc={res.returncode}")
                    self.assertNotIn(SENTINEL, res.stdout + res.stderr, f"{cmd[1]} leaked {prefix}: {res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
