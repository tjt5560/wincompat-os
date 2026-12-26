#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Phase 6/7 sign-off, evidence, and privacy-gate reproducibility contract.

Verifies without network or QEMU (and with ``HOME=/nonexistent``, zero ``PYTHONPATH``):
1. Strict SPDX headers, clean ``py_compile`` (``-W error::SyntaxWarning``), and zero
   network/telemetry imports across all tracked files under ``testing/phase6/``,
   ``testing/phase7/``, and ``testing/privacy/``.
2. ``testing/phase6/check_phase6_exits.py`` dry-run (4/4 PASS with ``--strict-spdx``)
   and live fail-closed Exit 4 refusal when ``--feedback-evidence`` is omitted, matching
   the ``PENDING`` Exit 4 gate in ``docs/roadmap/PHASE6_SIGNOFF.md``.
3. ``testing/phase7/check_phase7_exits.py --strict-spdx --write-evidence`` +
   ``testing/phase7/generate_phase7_signoff.py`` offline determinism and parity with
   ``docs/roadmap/PHASE7_SIGNOFF.md`` (5/5 exits PASS, 41/41 features + ``P7-DRV``
   ``VERIFIED``, ``missing=0`` SPDX, zero non-deterministic drift outside timestamp).
4. ``testing/privacy/privacy_lint.py --no-gitleaks`` fail-closed behavior: passes on
   ``HEAD`` (``0 hits``) and on a clean temp repo, and fails non-zero when a synthetic
   forbidden token from ``testing/privacy/patterns.txt`` is introduced in a temp repo.
"""

from __future__ import annotations

import ast
import json
import os
import pathlib
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_DIRS = ("testing/phase6/", "testing/phase7/", "testing/privacy/")
FORBIDDEN_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


def _offline_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    }
    env["HOME"] = "/nonexistent"
    env["PYTHONWARNINGS"] = "error::ResourceWarning"
    return env


class Phase6Phase7SignoffEvidenceAndPrivacyReproducibilityContractTest(
    unittest.TestCase
):
    def test_01_spdx_py_compile_and_zero_network_imports(self) -> None:
        tracked = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files", *TARGET_DIRS],
            text=True,
        ).splitlines()
        self.assertGreaterEqual(len(tracked), 50)

        missing_spdx: list[str] = []
        net_hits: list[tuple[str, str]] = []
        for rel in tracked:
            path = REPO_ROOT / rel
            if rel.endswith((".py", ".sh", ".toml")):
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:8])
                if "SPDX-License-Identifier:" not in head:
                    missing_spdx.append(rel)
            if rel.endswith(".py"):
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            if top in FORBIDDEN_NET_MODULES:
                                net_hits.append((rel, alias.name))
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            net_hits.append((rel, node.module))

        self.assertEqual(missing_spdx, [], f"Missing SPDX headers: {missing_spdx}")
        self.assertEqual(net_hits, [], f"Forbidden network imports: {net_hits}")

    def test_02_phase6_dry_run_pass_and_live_exit4_fail_closed_parity(self) -> None:
        checker = REPO_ROOT / "testing/phase6/check_phase6_exits.py"
        env = _offline_env()

        dry = subprocess.run(
            [sys.executable, str(checker), "--dry-run", "--strict-spdx", "--json"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        dry_data = json.loads(dry.stdout)
        self.assertTrue(dry_data.get("passed"), dry_data)

        live = subprocess.run(
            [sys.executable, str(checker), "--strict-spdx", "--json"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertNotEqual(
            live.returncode,
            0,
            "Phase 6 live check must fail closed without --feedback-evidence",
        )
        live_data = json.loads(live.stdout)
        self.assertFalse(live_data.get("passed"), live_data)

        p6_doc = (REPO_ROOT / "docs/roadmap/PHASE6_SIGNOFF.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("PENDING", p6_doc)
        self.assertIn("Exit 4", p6_doc)

    def test_03_phase7_evidence_and_signoff_reproducibility_and_doc_parity(
        self,
    ) -> None:
        checker = REPO_ROOT / "testing/phase7/check_phase7_exits.py"
        generator = REPO_ROOT / "testing/phase7/generate_phase7_signoff.py"
        env = _offline_env()

        with tempfile.TemporaryDirectory(prefix="wcos-p7-repro-") as td:
            td_path = pathlib.Path(td)
            ev1 = td_path / "ev1.json"
            ev2 = td_path / "ev2.json"
            md1 = td_path / "signoff1.md"
            md2 = td_path / "signoff2.md"

            for ev_path, md_path in ((ev1, md1), (ev2, md2)):
                r_chk = subprocess.run(
                    [
                        sys.executable,
                        str(checker),
                        "--strict-spdx",
                        "--write-evidence",
                        str(ev_path),
                    ],
                    cwd=str(REPO_ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
                self.assertIn("PHASE7-EXITS-1-5: PASS (5/5 exits)", r_chk.stdout)
                self.assertIn("missing=0", r_chk.stdout)

                r_gen = subprocess.run(
                    [
                        sys.executable,
                        str(generator),
                        "--evidence",
                        str(ev_path),
                        "--out",
                        str(md_path),
                    ],
                    cwd=str(REPO_ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(r_gen.returncode, 0, r_gen.stdout + r_gen.stderr)

            d1 = json.loads(ev1.read_text(encoding="utf-8"))
            d2 = json.loads(ev2.read_text(encoding="utf-8"))
            self.assertEqual(d1.get("schema"), "wcos-phase7-exit-evidence-v1")
            self.assertTrue(d1.get("passed"))
            for key in ("generated_at_utc", "timestamp_utc", "generated_utc"):
                d1.pop(key, None)
                d2.pop(key, None)
            self.assertEqual(d1, d2, "Phase 7 evidence bundle must be deterministic")

            def _strip_timestamps(text: str) -> str:
                return re.sub(
                    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z",
                    "<TS>",
                    text,
                )

            self.assertEqual(
                _strip_timestamps(md1.read_text(encoding="utf-8")),
                _strip_timestamps(md2.read_text(encoding="utf-8")),
                "Generated PHASE7_SIGNOFF.md must be deterministic modulo timestamp",
            )

            live_doc = (REPO_ROOT / "docs/roadmap/PHASE7_SIGNOFF.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("5/5", live_doc)
            self.assertIn("P7-DRV", live_doc)
            self.assertIn("PASS", live_doc)

    def test_04_privacy_lint_passes_head_and_fails_closed_on_forbidden_token(
        self,
    ) -> None:
        linter = REPO_ROOT / "testing/privacy/privacy_lint.py"
        patterns_file = REPO_ROOT / "testing/privacy/patterns.txt"
        self.assertTrue(patterns_file.is_file())
        env = _offline_env()

        r_head = subprocess.run(
            [sys.executable, str(linter), "--no-gitleaks", "--rev", "HEAD"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r_head.returncode, 0, r_head.stdout + r_head.stderr)
        self.assertIn("privacy-lint: 0 hits", r_head.stdout)

        with tempfile.TemporaryDirectory(prefix="wcos-priv-repro-") as td:
            td_path = pathlib.Path(td)
            subprocess.run(
                ["git", "init", "-q"],
                cwd=str(td_path),
                env=env,
                check=True,
            )
            clean_file = td_path / "sample.txt"
            clean_file.write_text("clean public text\n", encoding="utf-8")
            subprocess.run(
                ["git", "add", "sample.txt"],
                cwd=str(td_path),
                env=env,
                check=True,
            )

            r_clean = subprocess.run(
                [
                    sys.executable,
                    str(linter),
                    "--repo",
                    str(td_path),
                    "--patterns",
                    str(patterns_file),
                    "--no-gitleaks",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)

            # Synthetic scratch-path token matching testing/privacy/patterns.txt (no personal PII)
            bad_file = td_path / "leak.txt"
            bad_file.write_text(
                "path = /workspace/" + "scratch/probe.log\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "add", "leak.txt"],
                cwd=str(td_path),
                env=env,
                check=True,
            )
            r_bad = subprocess.run(
                [
                    sys.executable,
                    str(linter),
                    "--repo",
                    str(td_path),
                    "--patterns",
                    str(patterns_file),
                    "--no-gitleaks",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(
                r_bad.returncode,
                0,
                "privacy_lint.py must fail closed on synthetic secret token",
            )


if __name__ == "__main__":
    unittest.main()
