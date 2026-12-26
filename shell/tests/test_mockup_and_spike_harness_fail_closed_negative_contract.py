#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for the 4
remaining Python helper/harness scripts under shell/:
  - shell/mockup/fonts.py
  - shell/mockup/screenshot.py
  - shell/spike/harness/scoring.py
  - shell/spike/harness/spike_harness.py

Exercises temp dirs only under HOME=/nonexistent with zero PYTHONPATH, zero
QEMU, zero cargo build, and zero external network calls.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FONTS_PY = ROOT / "shell/mockup/fonts.py"
SCREENSHOT_PY = ROOT / "shell/mockup/screenshot.py"
SCORING_PY = ROOT / "shell/spike/harness/scoring.py"
SPIKE_HARNESS_PY = ROOT / "shell/spike/harness/spike_harness.py"

TARGET_SCRIPTS = (FONTS_PY, SCREENSHOT_PY, SCORING_PY, SPIKE_HARNESS_PY)
FORBIDDEN_REMOTE_IMPORTS = {
    "urllib", "urllib3", "requests", "httpx", "aiohttp",
    "socket", "ssl", "ftplib", "smtplib", "xmlrpc", "paramiko",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class MockupAndSpikeHarnessFailClosedNegativeTests(unittest.TestCase):
    def test_spdx_zero_remote_network_imports_and_json_rs_parity(self) -> None:
        for script in TARGET_SCRIPTS:
            self.assertTrue(script.is_file(), f"Missing script: {script}")
            text = script.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", header, f"Missing MPL-2.0 SPDX in {script}")

            tree = ast.parse(text, filename=str(script))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])

            bad = imports & FORBIDDEN_REMOTE_IMPORTS
            self.assertEqual(bad, set(), f"{script} must not import remote network modules: {bad}")
            if script != SCREENSHOT_PY:
                self.assertNotIn("http", imports, f"{script} must not import http")
            else:
                # screenshot.py serves only a throwaway 127.0.0.1 HTTP server for the local mockup
                self.assertIn('("127.0.0.1", 0)', text)

        shell_json = (ROOT / "shell/native/src/json.rs").read_bytes()
        sec_json = (ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        self.assertEqual(
            shell_json,
            sec_json,
            "shell/native/src/json.rs must stay byte-identical to security/rust-verifier/src/json.rs",
        )

    def test_mockup_fonts_fail_closed_and_pii_scrubbing(self) -> None:
        fonts = _load_module("wcos_test_mockup_fonts", FONTS_PY)

        # Bad font names fail closed without executing fc-match with flag injection
        for bad_name in ("", "   ", "-rf", "Inter\n--evil", "Inter\x00x", "A" * 200, 123):
            fams, digest = fonts.fc_match(bad_name)
            self.assertEqual((fams, digest), ([""], ""), f"bad font name not rejected: {bad_name!r}")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            reg = td_p / "font.ttf"
            reg.write_bytes(b"clean-font-bytes")
            self.assertEqual(len(fonts._sha256_regular_file(str(reg))), 64)

            sym = td_p / "font.sym"
            sym.symlink_to(reg)
            sym_dir = td_p / "symdir"
            sym_dir.symlink_to(td_p)
            sub_dir = td_p / "subdir"
            sub_dir.mkdir()
            unreadable = td_p / "no_read.ttf"
            unreadable.write_bytes(b"secret")
            unreadable.chmod(0o000)

            try:
                bad_paths = [
                    "",
                    "   ",
                    str(td_p / ".." / "etc" / "passwd"),
                    "/proc/version",
                    "/dev/null",
                    "/sys/kernel/osrelease",
                    str(sym),
                    str(sym_dir / "font.ttf"),
                    str(reg / "nested.ttf"),
                    str(sub_dir),
                    str(td_p / "bad\x07.ttf"),
                    str(td_p / "bad\n.ttf"),
                    "/" + "a" * 4200,
                ]
                for bp in bad_paths:
                    with self.assertRaises((ValueError, OSError), msg=f"path should fail closed: {bp!r}"):
                        fonts._sha256_regular_file(bp)

                with self.assertRaises(PermissionError):
                    fonts._sha256_regular_file(str(unreadable))

                # Oversized cap
                with self.assertRaises(ValueError):
                    fonts._sha256_regular_file(str(reg), max_bytes=4)
            finally:
                unreadable.chmod(0o600)

        # problem() scrubs user paths from synthetic fontconfig output
        msg = fonts.problem(match=lambda _n: (["/home/alice/custom.ttf"], "deadbeef"))
        self.assertIsNotNone(msg)
        self.assertNotIn("/home/alice", msg)
        self.assertIn("<user-path>", msg)

    def test_mockup_screenshot_cli_fail_closed_without_browser(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sentinel = td_p / "sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH", encoding="utf-8")

            sym_out = td_p / "sym_out"
            sym_out.symlink_to(td_p)
            ro_dir = td_p / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)

            try:
                bad_outs = [
                    "",
                    "   ",
                    str(td_p / ".." / "escape"),
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                    str(sentinel),
                    str(sym_out),
                    str(sym_out / "nested"),
                    str(sentinel / "child"),
                    str(ro_dir / "out"),
                    str(td_p / "bad\x07dir"),
                    str(td_p / "bad\ndir"),
                ]
                for out_arg in bad_outs:
                    res = _run_py(SCREENSHOT_PY, "--out", out_arg)
                    self.assertEqual(
                        res.returncode,
                        2,
                        f"screenshot.py --out {out_arg!r} should exit 2, got {res.returncode}: {res.stderr}",
                    )
                    self.assertNotIn("Traceback", res.stderr)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")
            finally:
                ro_dir.chmod(0o755)

    def test_scoring_and_spike_harness_fail_closed_negative_paths_and_json(self) -> None:
        scoring = _load_module("wcos_test_spike_scoring", SCORING_PY)

        # NaN / Inf / bool / bad candidate name fail closed in scoring library
        for bad_num in (float("nan"), float("inf"), float("-inf"), True, False, "12"):
            with self.assertRaises(ValueError):
                scoring.band_points("C1", bad_num)
        with self.assertRaises(ValueError):
            scoring.score_candidate("bad\nname", {}, {})
        with self.assertRaises(ValueError):
            scoring.gate_status({"G1": "yes"})

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sentinel = td_p / "sentinel.json"
            sentinel.write_text('{"sentinel": true}\n', encoding="utf-8")

            # Clean baseline for scoring.py CLI
            good_score = td_p / "good_score.json"
            good_score.write_text(
                json.dumps({
                    "candidate": "gtk4",
                    "metrics": {"startup_ms_median": 250.0, "pss_mib_median": 45.0},
                    "gates": {"G1": True, "G2": True, "G3": True, "G4": True, "G5": True, "G6": True},
                }),
                encoding="utf-8",
            )
            ok_res = _run_py(SCORING_PY, "--score-json", str(good_score))
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            parsed = json.loads(ok_res.stdout)
            self.assertTrue(parsed["eligible"])

            # Malformed/corrupt/duplicate-key/NaN/symlink/traversal/virtual inputs for scoring.py
            bad_payloads = {
                "truncated.json": '{"candidate": "gtk4"',
                "dup.json": '{"candidate": "gtk4", "candidate": "qt"}',
                "nan.json": '{"candidate": "gtk4", "metrics": {"startup_ms_median": NaN}, "gates": {}}',
                "inf.json": '{"candidate": "gtk4", "metrics": {"startup_ms_median": Infinity}, "gates": {}}',
                "list.json": "[1, 2, 3]",
                "bad_utf8.json": b"\xff\xfe\xfd",
            }
            for fname, payload in bad_payloads.items():
                fp = td_p / fname
                if isinstance(payload, bytes):
                    fp.write_bytes(payload)
                else:
                    fp.write_text(payload, encoding="utf-8")
                r = _run_py(SCORING_PY, "--score-json", str(fp))
                self.assertEqual(r.returncode, 2, f"scoring.py should reject {fname}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            sym_json = td_p / "sym.json"
            sym_json.symlink_to(good_score)
            unreadable = td_p / "unreadable.json"
            unreadable.write_text(good_score.read_text(encoding="utf-8"), encoding="utf-8")
            unreadable.chmod(0o000)

            try:
                for bad_path in (
                    str(sym_json),
                    str(unreadable),
                    str(td_p / "missing.json"),
                    str(td_p / ".." / "escape.json"),
                    "/proc/version",
                    "/dev/null",
                    "/sys/kernel/osrelease",
                    str(td_p),
                    str(good_score / "nested.json"),
                    str(td_p / "bad\x07.json"),
                ):
                    r = _run_py(SCORING_PY, "--score-json", bad_path)
                    self.assertEqual(r.returncode, 2, f"scoring.py should reject path {bad_path!r}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                unreadable.chmod(0o600)

            # spike_harness.py CLI negative args + --score fail-closed tests (zero QEMU / zero launch)
            for bad_args in (
                ("--candidates", "unknown_toolkit"),
                ("--candidates", ""),
                ("--startup-runs", "0"),
                ("--repeats", "0"),
                ("--idle-seconds", "nan"),
                ("--scroll-seconds", "0"),
                ("--search-script", "bad\x07cmd"),
                ("--out", "/proc/self"),
                ("--out", str(td_p / ".." / "escape")),
                ("--out", str(sentinel)),
            ):
                r = _run_py(SPIKE_HARNESS_PY, *bad_args)
                self.assertEqual(r.returncode, 2, f"spike_harness.py {bad_args} should exit 2: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # spike_harness.py --score clean baseline + malformed candidate/manual JSON + read-only dir
            clean_dir = td_p / "clean_results"
            clean_dir.mkdir()
            (clean_dir / "gtk.json").write_text(
                json.dumps({
                    "startup": [{"startup_ms": 200.0}],
                    "mem_idle": [{"pss_mib": 40.0, "rss_mib": 60.0, "idle_cpu_pct": 0.1}],
                    "scroll": [{"frames_ms": [16.0, 16.5]}],
                    "search": [{"search_ms": [20.0]}],
                    "non_final": False,
                }),
                encoding="utf-8",
            )
            clean_manual = td_p / "manual.json"
            clean_manual.write_text(
                json.dumps({"gtk": {"gates": {"G1": True, "G2": True, "G3": True, "G4": True, "G5": True, "G6": True}}}),
                encoding="utf-8",
            )
            ok_score = _run_py(SPIKE_HARNESS_PY, "--score", str(clean_dir), "--manual", str(clean_manual))
            self.assertEqual(ok_score.returncode, 0, ok_score.stderr)
            scores_out = clean_dir / "scores.json"
            self.assertTrue(scores_out.is_file())
            self.assertEqual(stat.S_IMODE(scores_out.stat().st_mode) & 0o077, 0)
            self.assertEqual([p.name for p in clean_dir.glob("*.tmp*")], [])

            # Malformed candidate structure (previously caused uncaught TypeError/KeyError)
            bad_res_dir = td_p / "bad_results"
            bad_res_dir.mkdir()
            for payload in (
                '{"startup": "not-a-list"}',
                '{"startup": [123]}',
                '{"startup": [{"startup_ms": NaN}]}',
                '{"startup": [], "startup": []}',
                '{"scroll": [{"frames_ms": ["bad"]}]}',
            ):
                (bad_res_dir / "gtk.json").write_text(payload, encoding="utf-8")
                r = _run_py(SPIKE_HARNESS_PY, "--score", str(bad_res_dir), "--manual", str(clean_manual))
                self.assertEqual(r.returncode, 2, f"spike_harness --score should reject {payload}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Malformed manual JSON & symlinked/traversal/virtual --score and --manual
            bad_manual = td_p / "bad_manual.json"
            bad_manual.write_text('{"gtk": "not-a-dict"}', encoding="utf-8")
            r = _run_py(SPIKE_HARNESS_PY, "--score", str(clean_dir), "--manual", str(bad_manual))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn("Traceback", r.stderr)

            sym_dir = td_p / "sym_results"
            sym_dir.symlink_to(clean_dir)
            for bad_score_args in (
                ("--score", str(sym_dir), "--manual", str(clean_manual)),
                ("--score", str(td_p / ".." / "escape"), "--manual", str(clean_manual)),
                ("--score", "/proc/self", "--manual", str(clean_manual)),
                ("--score", str(clean_dir), "--manual", str(sym_json)),
                ("--score", str(clean_dir), "--manual", "/proc/version"),
            ):
                r = _run_py(SPIKE_HARNESS_PY, *bad_score_args)
                self.assertEqual(r.returncode, 2, f"spike_harness {bad_score_args} should exit 2: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            self.assertEqual(sentinel.read_text(encoding="utf-8"), '{"sentinel": true}\n')


if __name__ == "__main__":
    unittest.main()
