#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract for Phase 6/7 exit checkers and Phase 7 sign-off generator."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
P6_SCRIPT = REPO / "testing/phase6/check_phase6_exits.py"
P7_SCRIPT = REPO / "testing/phase7/check_phase7_exits.py"
P7_GEN = REPO / "testing/phase7/generate_phase7_signoff.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "aiohttp",
    "httpx",
}


def _offline_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
    }


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(REPO),
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestPhase6And7ExitsAndSignoffFailClosedContract(unittest.TestCase):
    def test_01_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for script in (P6_SCRIPT, P7_SCRIPT, P7_GEN):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text[:300], script.name)
            tree = ast.parse(text, filename=str(script))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
            self.assertFalse(
                imports & FORBIDDEN_NET_IMPORTS,
                f"{script.name} imported forbidden network modules: {imports & FORBIDDEN_NET_IMPORTS}",
            )
        self.assertEqual(
            (REPO / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO / "shell/native/src/json.rs").read_bytes(),
        )

    def test_02_check_phase6_exits_fail_closed_negative_and_bool_counts(self) -> None:
        p6 = _load_module("wcos_p6_exits_neg", P6_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-p6-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "dir"
            real_dir.mkdir()
            sym = root / "sym_dir"
            sym.symlink_to(real_dir)
            fifo = root / "pipe"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "bad\x01path",
                str(root / "../escape"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel",
                str(sym),
                str(sym / "child"),
                str(reg / "nested/ev.json"),
                str(fifo),
            ):
                r = _run(P6_SCRIPT, "--dry-run", "--feedback-evidence", bp)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bp!r}, got {r.returncode}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Boolean counts in feedback evidence must NOT coerce to 1/0 and pass Exit 4
            bool_fb = root / "bool_fb.json"
            bool_fb.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-feedback-triage-v1",
                        "total_reports": True,
                        "counts": {"total": True, "confirmed_works": True, "new_regression": False},
                        "outside_tester_desktop_reached": True,
                    }
                ),
                encoding="utf-8",
            )
            res = p6.check_exit4_tester_feedback(REPO, bool_fb, dry_run=False)
            self.assertFalse(res["passed"])

            # Non-dict counts / NaN / duplicate keys fail closed cleanly
            for bad_name, content in (
                ("nondict.json", '{"schema":"wcos-compat-feedback-triage-v1","counts":[1,2,3]}'),
                ("nan.json", '{"schema":"wcos-compat-feedback-triage-v1","total_reports":NaN}'),
                ("dup.json", '{"schema":"wcos-compat-feedback-triage-v1","schema":"wcos-compat-feedback-triage-v1"}'),
            ):
                fp = root / bad_name
                fp.write_text(content, encoding="utf-8")
                self.assertFalse(p6.check_exit4_tester_feedback(REPO, fp, dry_run=False)["passed"])

            # Case-insensitive PII scrubbing
            win_sample = "c:" + "\\" + "users" + "\\alice\\fb.json"
            self.assertNotIn("alice", p6._scrub_pii("/users/alice/fb.json"))
            self.assertNotIn("alice", p6._scrub_pii(win_sample))
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")

    def test_03_check_phase7_exits_fail_closed_negative_and_readonly_dest(self) -> None:
        p7 = _load_module("wcos_p7_exits_neg", P7_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-p7-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "dir"
            real_dir.mkdir()
            sym = root / "sym_plan"
            sym.symlink_to(reg)
            fifo = root / "pipe"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "x\x07y",
                str(root / "../escape"),
                "/proc/version",
                "/dev/zero",
                "/sys/class",
                str(sym),
                str(reg / "nested/plan.md"),
                str(fifo),
            ):
                r = _run(P7_SCRIPT, "--dry-run", "--plan", bp)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bp!r}, got {r.returncode}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Mode-0000 plan fails closed with rc=2
            noread = root / "noread.md"
            noread.write_text("# plan\n", encoding="utf-8")
            noread.chmod(0o000)
            try:
                r = _run(P7_SCRIPT, "--dry-run", "--plan", str(noread))
                self.assertEqual(r.returncode, 2)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                noread.chmod(0o600)

            # Read-only evidence destination dir fails closed with rc=2
            ro_dir = root / "ro"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            try:
                r = _run(P7_SCRIPT, "--dry-run", "--write-evidence", str(ro_dir / "ev.json"))
                self.assertEqual(r.returncode, 2)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                ro_dir.chmod(0o700)

            win_sample = "c:" + "\\" + "users" + "\\bob\\plan.md"
            self.assertNotIn("bob", p7._scrub_pii("/users/bob/plan.md"))
            self.assertNotIn("bob", p7._scrub_pii(win_sample))
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")

    def test_04_generate_phase7_signoff_fail_closed_negative_and_markdown_safety(self) -> None:
        pg = _load_module("wcos_p7_gen_neg", P7_GEN)
        with tempfile.TemporaryDirectory(prefix="wcos-p7-gen-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            out_ok = root / "out.md"
            sym = root / "sym_ev.json"
            sym.symlink_to(reg)
            fifo = root / "fifo.json"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "a\x1fb",
                str(root / "../escape"),
                "/proc/self/status",
                "/dev/null",
                "/sys/devices",
                str(sym),
                str(reg / "nested/ev.json"),
                str(fifo),
            ):
                r = _run(P7_GEN, "--evidence", bp, "--out", str(out_ok))
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bp!r}, got {r.returncode}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Non-dict exit entries rejected cleanly in load_evidence (even with --allow-pending)
            bad_exits = root / "bad_exits.json"
            bad_exits.write_text(
                json.dumps(
                    {
                        "schema": "wcos-phase7-exit-evidence-v1",
                        "passed": False,
                        "dry_run": True,
                        "strict_spdx": False,
                        "passed_count": 0,
                        "total_count": 5,
                        "exits": ["not-a-dict"] * 5,
                    }
                ),
                encoding="utf-8",
            )
            r_bad = _run(P7_GEN, "--evidence", str(bad_exits), "--out", str(out_ok), "--allow-pending")
            self.assertEqual(r_bad.returncode, 1)
            self.assertNotIn("Traceback", r_bad.stderr)
            self.assertFalse(out_ok.exists())

            # Non-finite JSON / duplicate keys rejected cleanly
            for name, body in (
                ("nan.json", '{"schema":"wcos-phase7-exit-evidence-v1","passed_count":NaN,"exits":[{},{},{},{},{}]}'),
                ("dup.json", '{"schema":"wcos-phase7-exit-evidence-v1","passed":true,"passed":false,"exits":[{},{},{},{},{}]}'),
            ):
                fp = root / name
                fp.write_text(body, encoding="utf-8")
                r_j = _run(P7_GEN, "--evidence", str(fp), "--out", str(out_ok), "--allow-pending")
                self.assertEqual(r_j.returncode, 1)
                self.assertNotIn("Traceback", r_j.stderr)

            # Valid live evidence with multiline/PII detail gets scrubbed and single-lined
            win_sample = "c:" + "\\" + "users" + "\\carol\\secret"
            good_ev = {
                "schema": "wcos-phase7-exit-evidence-v1",
                "generated_at_utc": "2026-12-26T00:00:00Z",
                "git_commit": "deadbeef",
                "plan": "docs/roadmap/PHASE7_PLAN.md",
                "dry_run": False,
                "strict_spdx": True,
                "passed": True,
                "passed_count": 5,
                "total_count": 5,
                "exits": [
                    {"number": i, "id": f"exit_{i}", "passed": True, "detail": f"line1 {win_sample}\nline2|pipe"}
                    for i in range(1, 6)
                ],
            }
            md = pg.render_signoff_markdown(good_ev)
            self.assertNotIn("carol", md)
            self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", md)
            self.assertIn("line1 /<user-dir>\\secret line2\\|pipe", md)
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")


if __name__ == "__main__":
    unittest.main()
