#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - testing/appdb/gen_list.py
  - testing/phase7/generate_phase7_signoff.py
  - testing/smoke/corpus_signoff.py

Zero QEMU, zero network, temp dirs only, HOME=/nonexistent env -u PYTHONPATH.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GEN_LIST = REPO_ROOT / "testing" / "appdb" / "gen_list.py"
GEN_P7_SIGNOFF = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"
CORPUS_SIGNOFF = REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py"
SECURITY_JSON_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
        "paramiko",
    }
)


def _offline_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


def _valid_p7_evidence(*, passed: bool = True, dry_run: bool = False, strict_spdx: bool = True) -> dict[str, object]:
    return {
        "schema": "wcos-phase7-exit-evidence-v1",
        "generated_at": "2026-12-26T10:15:00-05:00",
        "git_head": "000000000000",
        "passed": passed,
        "dry_run": dry_run,
        "strict_spdx": strict_spdx,
        "passed_count": 5 if passed else 4,
        "total_count": 5,
        "exits": [
            {"id": i, "name": f"exit_{i}", "passed": (passed or i < 5), "detail": "synthetic ok"}
            for i in range(1, 6)
        ],
    }


class TestAppdbPhase7AndCorpusSignoffFailClosedContract(unittest.TestCase):
    def test_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for script in (GEN_LIST, GEN_P7_SIGNOFF, CORPUS_SIGNOFF):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", "\n".join(text.splitlines()[:5]), script.name)
            tree = ast.parse(text, filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{script.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{script.name} imports {node.module}")
        self.assertEqual(
            SECURITY_JSON_RS.read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs and shell/native/src/json.rs must stay byte-identical",
        )

    def test_gen_list_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gen-list-neg-") as td:
            root = Path(td)
            win_drive = "C:" + "\\" + "temp" + "\\" + "app.log"
            corpus = root / "corpus.toml"
            corpus.write_text(
                '[[app]]\n'
                'id = "demo-app"\n'
                'name = "Demo App"\n'
                'arch = "x86_64"\n'
                'kind = "cli"\n'
                'checks = ["demo-check"]\n'
                'launch_scan_status = "passes-in-guest"\n'
                f'launch_scan_log = "{win_drive.replace(chr(92), chr(92) * 2)}"\n',
                encoding="utf-8",
            )
            mapping = root / "checks.toml"
            mapping.write_text("[map]\n", encoding="utf-8")

            results = root / "results"
            run_ok = results / "20261226-101000-box-ok"
            run_ok.mkdir(parents=True)
            (run_ok / "summary.json").write_text(
                json.dumps({"git": "abc12345", "results": [{"name": "boot.qemu.wine-7zip", "status": "PASS"}]}),
                encoding="utf-8",
            )
            (run_ok / "boot.qemu.wine-7zip.log").write_text("WCOS-WINE: CHECK demo-check PASS\n", encoding="utf-8")

            # Clean baseline Markdown + --check up-to-date & stale + --json + path withholding
            out_md = root / "appdb.md"
            r = _run(
                GEN_LIST,
                "--corpus", str(corpus),
                "--map", str(mapping),
                "--results-dir", str(results),
                "--run", run_ok.name,
                "--out", str(out_md),
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("demo-app", md_text)
            self.assertIn("(path withheld)", md_text)
            self.assertNotIn("C:", md_text)
            self.assertEqual(list(root.glob(".appdb-*.tmp")), [])

            r_chk_ok = _run(
                GEN_LIST,
                "--corpus", str(corpus),
                "--map", str(mapping),
                "--results-dir", str(results),
                "--check", str(out_md),
            )
            self.assertEqual(r_chk_ok.returncode, 0, r_chk_ok.stderr)

            stale_md = root / "stale.md"
            stale_md.write_text(md_text + "extra-stale-line\n", encoding="utf-8")
            r_chk_stale = _run(
                GEN_LIST,
                "--corpus", str(corpus),
                "--map", str(mapping),
                "--results-dir", str(results),
                "--check", str(stale_md),
            )
            self.assertEqual(r_chk_stale.returncode, 1, r_chk_stale.stdout + r_chk_stale.stderr)

            # Corrupt/truncated TOML on --corpus and --map
            bad_toml = root / "bad.toml"
            bad_toml.write_text("[[app]\nid = 'unterminated\n", encoding="utf-8")
            self.assertEqual(
                _run(GEN_LIST, "--corpus", str(bad_toml), "--map", str(mapping), "--results-dir", str(results)).returncode,
                2,
            )
            self.assertEqual(
                _run(GEN_LIST, "--corpus", str(corpus), "--map", str(bad_toml), "--results-dir", str(results)).returncode,
                2,
            )

            # Corrupt/truncated, duplicate-key, and NaN summary.json -> run rejected (rc=2)
            for tag, payload in (
                ("trunc", '{"results": ['),
                ("dup", '{"git": "a", "git": "b", "results": [{"name": "boot.qemu.wine-7zip"}]}'),
                ("nan", '{"git": NaN, "results": [{"name": "boot.qemu.wine-7zip"}]}'),
            ):
                rdir = results / f"20261226-101000-{tag}"
                rdir.mkdir()
                (rdir / "summary.json").write_text(payload, encoding="utf-8")
                (rdir / "boot.qemu.wine-7zip.log").write_text("WCOS-WINE: CHECK demo-check PASS\n", encoding="utf-8")
                res = _run(
                    GEN_LIST,
                    "--corpus", str(corpus),
                    "--map", str(mapping),
                    "--results-dir", str(results),
                    "--run", rdir.name,
                )
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {tag} summary.json")

            # Symlinked inputs & --out (sentinel untouched)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_corpus = root / "sym_corpus.toml"
            sym_corpus.symlink_to(corpus)
            sym_out = root / "sym_out.md"
            sym_out.symlink_to(sentinel)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(root)

            self.assertEqual(
                _run(GEN_LIST, "--corpus", str(sym_corpus), "--map", str(mapping), "--results-dir", str(results)).returncode,
                2,
            )
            self.assertEqual(
                _run(
                    GEN_LIST,
                    "--corpus", str(corpus),
                    "--map", str(mapping),
                    "--results-dir", str(results),
                    "--out", str(sym_out),
                ).returncode,
                2,
            )
            self.assertEqual(
                _run(
                    GEN_LIST,
                    "--corpus", str(corpus),
                    "--map", str(mapping),
                    "--results-dir", str(results),
                    "--out", str(sym_dir / "nested.md"),
                ).returncode,
                2,
            )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")

            # Traversal, virtual paths, control chars, unsafe --run, directory --out, read-only dir
            ro_dir = root / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                bad_invocations = [
                    ("--corpus", str(root / ".." / "etc" / "passwd")),
                    ("--corpus", "/proc/version"),
                    ("--corpus", "/dev/null"),
                    ("--corpus", "   "),
                    ("--corpus", "bad\x07path.toml"),
                    ("--out", str(root / ".." / "escape.md")),
                    ("--out", "/proc/self/cmdline"),
                    ("--out", str(results)),
                    ("--out", str(ro_dir / "out.md")),
                    ("--run", "../escape"),
                    ("--run", "a/b"),
                    ("--run", "bad\x07run"),
                ]
                for flag, val in bad_invocations:
                    base = ["--corpus", str(corpus), "--map", str(mapping), "--results-dir", str(results)]
                    if flag == "--corpus":
                        cmd = [flag, val, "--map", str(mapping), "--results-dir", str(results)]
                    else:
                        cmd = [*base, flag, val]
                    res = _run(GEN_LIST, *cmd)
                    self.assertEqual(res.returncode, 2, f"expected rc=2 for {flag}={val!r}, got {res.returncode}")
            finally:
                ro_dir.chmod(0o755)

            # PII scrubbing on stderr
            pii_res = _run(GEN_LIST, "--corpus", "/home/fakeuser/secret/corpus.toml")
            self.assertEqual(pii_res.returncode, 2)
            self.assertNotIn("/home/fakeuser", pii_res.stderr)

    def test_generate_phase7_signoff_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p7-signoff-neg-") as td:
            root = Path(td)
            ev_ok = root / "ev_ok.json"
            ev_ok.write_text(json.dumps(_valid_p7_evidence()), encoding="utf-8")
            out_ok = root / "PHASE7_SIGNOFF.md"

            # Clean baseline
            r = _run(GEN_P7_SIGNOFF, "--evidence", str(ev_ok), "--out", str(out_ok))
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = out_ok.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 2)
            self.assertIn("SPDX-License-Identifier: MPL-2.0", lines[1])
            self.assertEqual(list(root.glob(".phase7-*.tmp")), [])

            sentinel = root / "sentinel.md"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")

            # Fail-closed semantic rejections (dry_run, strict_spdx=false, passed=false, bad schema)
            for tag, obj in (
                ("dry_run", _valid_p7_evidence(dry_run=True)),
                ("no_spdx", _valid_p7_evidence(strict_spdx=False)),
                ("failed", _valid_p7_evidence(passed=False)),
                ("bad_schema", {**_valid_p7_evidence(), "schema": "wrong-schema-v0"}),
            ):
                p = root / f"ev_{tag}.json"
                p.write_text(json.dumps(obj), encoding="utf-8")
                res = _run(GEN_P7_SIGNOFF, "--evidence", str(p), "--out", str(sentinel))
                self.assertEqual(res.returncode, 1, f"expected rc=1 for {tag}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

            # --allow-pending succeeds on dry_run preview
            pending_out = root / "pending.md"
            r_pend = _run(
                GEN_P7_SIGNOFF,
                "--evidence", str(root / "ev_dry_run.json"),
                "--out", str(pending_out),
                "--allow-pending",
            )
            self.assertEqual(r_pend.returncode, 0, r_pend.stderr)
            self.assertIn("PENDING", pending_out.read_text(encoding="utf-8"))

            # Corrupt/truncated, invalid UTF-8, duplicate-key, NaN JSON evidence
            raw_bad = [
                ("trunc", b'{"schema": "wcos-phase7-exit-evidence-v1"'),
                ("utf8", b"\xff\xfe\xfd"),
                ("dup", b'{"schema": "wcos-phase7-exit-evidence-v1", "schema": "dup"}'),
                ("nan", b'{"schema": "wcos-phase7-exit-evidence-v1", "passed": NaN}'),
            ]
            for tag, data in raw_bad:
                p = root / f"raw_{tag}.json"
                p.write_bytes(data)
                res = _run(GEN_P7_SIGNOFF, "--evidence", str(p), "--out", str(sentinel))
                self.assertEqual(res.returncode, 1, f"expected rc=1 for raw_{tag}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

            # Symlinks, traversal, virtual paths, control chars, dir target, read-only dir
            sym_ev = root / "sym_ev.json"
            sym_ev.symlink_to(ev_ok)
            sym_out = root / "sym_out.md"
            sym_out.symlink_to(sentinel)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(root)
            for ev_arg, out_arg in (
                (str(sym_ev), str(root / "x1.md")),
                (str(ev_ok), str(sym_out)),
                (str(ev_ok), str(sym_dir / "x2.md")),
                (str(root / ".." / "ev.json"), str(root / "x3.md")),
                (str(ev_ok), str(root / ".." / "escape.md")),
                ("/proc/version", str(root / "x4.md")),
                (str(ev_ok), "/dev/null"),
                ("bad\x07path.json", str(root / "x5.md")),
                ("   ", str(root / "x6.md")),
            ):
                res = _run(GEN_P7_SIGNOFF, "--evidence", ev_arg, "--out", out_arg)
                self.assertEqual(res.returncode, 2, f"expected rc=2 for ev={ev_arg!r} out={out_arg!r}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

            ro_dir = root / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                self.assertNotEqual(_run(GEN_P7_SIGNOFF, "--evidence", str(ev_ok), "--out", str(ro_dir)).returncode, 0)
                self.assertNotEqual(
                    _run(GEN_P7_SIGNOFF, "--evidence", str(ev_ok), "--out", str(ro_dir / "out.md")).returncode, 0
                )
            finally:
                ro_dir.chmod(0o755)

            # PII scrubbing on stderr
            pii_res = _run(GEN_P7_SIGNOFF, "--evidence", "/home/fakeuser/private/ev.json", "--out", str(out_ok))
            self.assertNotEqual(pii_res.returncode, 0)
            self.assertNotIn("/home/fakeuser", pii_res.stderr)

    def test_corpus_signoff_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-corpus-signoff-neg-") as td:
            root = Path(td)
            empty_log = root / "empty.log"
            empty_log.write_text("incomplete boot log\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(empty_log)

            # --verdict-only on incomplete log -> rc=1 (FAIL, never PASS)
            r_fail = _run(CORPUS_SIGNOFF, "--verdict-only", str(empty_log))
            self.assertEqual(r_fail.returncode, 1, r_fail.stdout + r_fail.stderr)
            self.assertIn("CORPUS-SIGNOFF: FAIL", r_fail.stdout)

            # --verdict-only invalid paths -> rc=2
            for bad in (
                str(root / "missing.log"),
                str(sym_log),
                str(root),
                str(root / ".." / "escape.log"),
                "/proc/version",
                "/dev/null",
                "   ",
                "bad\x07log",
            ):
                res = _run(CORPUS_SIGNOFF, "--verdict-only", bad)
                self.assertEqual(res.returncode, 2, f"expected rc=2 for --verdict-only {bad!r}")

            # --criterion2 with symlink/traversal/virtual paths -> rc=2
            sym_dir = root / "sym_run"
            sym_dir.symlink_to(root)
            for bad_dir in (str(sym_dir), str(root / ".." / "escape"), "/proc/self"):
                res = _run(CORPUS_SIGNOFF, "--criterion2", bad_dir)
                self.assertEqual(res.returncode, 2, f"expected rc=2 for --criterion2 {bad_dir!r}")

            # --criterion2 with 3 synthetic runs carrying truncated, duplicate-key, and NaN run.json -> rc=1
            runs_parent = root / "runs"
            runs_parent.mkdir()
            c2_dirs: list[str] = []
            for idx, payload in enumerate(
                (
                    '{"image_sha256": ',
                    '{"image_sha256": "a", "image_sha256": "b", "image_unchanged": true}',
                    '{"image_sha256": NaN, "image_unchanged": true}',
                ),
                start=1,
            ):
                d = runs_parent / f"20261226-10100{idx}"
                d.mkdir()
                (d / "run.json").write_text(payload, encoding="utf-8")
                (d / "serial.log").write_text("incomplete\n", encoding="utf-8")
                c2_dirs.append(str(d))
            r_c2 = _run(CORPUS_SIGNOFF, "--criterion2", *c2_dirs)
            self.assertEqual(r_c2.returncode, 1, r_c2.stdout + r_c2.stderr)
            self.assertIn("CORPUS-CRITERION2: FAIL", r_c2.stdout)
            self.assertIn("unreadable", r_c2.stdout)

            # --image-sha256 and --image fail-closed (no QEMU)
            sym_img = root / "sym.img"
            sym_img.symlink_to(empty_log)
            for extra in (
                ("--image-sha256", "not-hex"),
                ("--image-sha256", "a" * 63),
                ("--image-sha256", "a" * 63 + "\x07"),
                ("--image", str(sym_img)),
                ("--image", str(root / ".." / "escape.img")),
                ("--image", "/proc/version"),
            ):
                res = _run(CORPUS_SIGNOFF, *extra)
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {extra!r}")

            # PII scrubbing on stderr
            pii_res = _run(CORPUS_SIGNOFF, "--verdict-only", "/home/fakeuser/private/serial.log")
            self.assertEqual(pii_res.returncode, 2)
            self.assertNotIn("/home/fakeuser", pii_res.stderr)


if __name__ == "__main__":
    unittest.main()
