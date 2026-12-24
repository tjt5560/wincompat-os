#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for testing/phase6/check_phase6_exits.py."""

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
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))
import check_phase6_exits as p6  # noqa: E402

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "http",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "aiohttp",
}


def _make_synthetic_repo(root: Path, *, with_licenses: bool = True, with_spdx: bool = True) -> None:
    (root / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
    if with_licenses:
        (root / "LICENSES").mkdir(parents=True, exist_ok=True)
        (root / "LICENSES" / "MPL-2.0.txt").write_text("Mozilla Public License 2.0\n", encoding="utf-8")
    (root / "compat" / "apps").mkdir(parents=True, exist_ok=True)
    apps = [{"id": f"app-{i}", "status": "Works"} for i in range(12)]
    (root / "compat" / "apps" / "compat_center.json").write_text(
        json.dumps({"format": "wcos-compat-center-v1", "apps": apps}),
        encoding="utf-8",
    )
    (root / "installer").mkdir(parents=True, exist_ok=True)
    (root / "installer" / "README.md").write_text("# Installer guide\n", encoding="utf-8")
    (root / "src").mkdir(parents=True, exist_ok=True)
    header = "# SPDX-License-Identifier: MPL-2.0\n" if with_spdx else ""
    (root / "src" / "tool.py").write_text(f"{header}print('ok')\n", encoding="utf-8")


class Phase6ExitsTests(unittest.TestCase):
    def test_dry_run_passes_against_live_repo(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"), "--dry-run"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
        self.assertIn("PHASE6-EXITS-1-4-DRYRUN: PASS (4/4 exits)", cp.stdout)

    def test_live_mode_fails_closed_without_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-empty-") as td:
            root = Path(td)
            _make_synthetic_repo(root, with_licenses=True, with_spdx=True)
            rep = p6.evaluate_phase6(root, dry_run=False, strict_spdx=True)
            self.assertFalse(rep["passed"])
            by_exit = {e["exit"]: e["passed"] for e in rep["exits"]}
            self.assertTrue(by_exit[1])
            self.assertFalse(by_exit[2])
            self.assertTrue(by_exit[3])
            self.assertFalse(by_exit[4])

    def test_live_mode_passes_with_valid_evidence_and_strict_spdx(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-pass-") as td:
            root = Path(td)
            _make_synthetic_repo(root, with_licenses=True, with_spdx=True)
            demo = root / "demo.json"
            demo.write_text(
                json.dumps(
                    {
                        "schema": "wcos-phase6-demo-evidence-v1",
                        "boot_passed": True,
                        "qemu_accel": "kvm",
                        "demo_apps_passed": 3,
                        "demo_apps_failed": 0,
                        "recorded_artifact": "demo-run-01.log",
                    }
                ),
                encoding="utf-8",
            )
            fb = root / "feedback.json"
            fb.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-feedback-triage-v1",
                        "total_reports": 2,
                        "outside_tester_desktop_reached": True,
                        "counts": {
                            "confirmed_works": 2,
                            "known_unstable": 0,
                            "new_regression": 0,
                            "unknown_app": 0,
                        },
                    }
                ),
                encoding="utf-8",
            )
            rep = p6.evaluate_phase6(
                root,
                dry_run=False,
                demo_evidence=demo,
                feedback_evidence=fb,
                strict_spdx=True,
            )
            self.assertTrue(rep["passed"], msg=rep)
            self.assertEqual(rep["passed_count"], 4)

    def test_strict_spdx_and_missing_licenses_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-spdx-") as td:
            root = Path(td)
            _make_synthetic_repo(root, with_licenses=False, with_spdx=False)
            rep = p6.evaluate_phase6(root, dry_run=False, strict_spdx=True)
            e3 = next(e for e in rep["exits"] if e["exit"] == 3)
            self.assertFalse(e3["passed"])
            self.assertGreaterEqual(e3["spdx_audit"]["missing_count"], 1)

    def test_rejects_symlink_and_dev_null(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-sym-") as td:
            d = Path(td)
            real = d / "real.json"
            real.write_text("{}", encoding="utf-8")
            sym = d / "sym.json"
            os.symlink(real, sym)
            with self.assertRaises(ValueError):
                p6._load_json_safe(sym)
            with self.assertRaises(ValueError):
                p6._load_json_safe(Path("/dev/null"))

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NET_IMPORTS, set())



    def test_spdx_audit_handles_large_files_and_excludes_vendor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-large-") as td:
            root = Path(td)
            _make_synthetic_repo(root, with_licenses=True, with_spdx=True)
            # File larger than 4 KiB with SPDX header must pass
            big = root / "src" / "big_module.py"
            big.write_text("#!/usr/bin/env python3\n# SPDX-License-Identifier: MPL-2.0\n" + ("x = 1\n" * 2000), encoding="utf-8")
            # Vendored files without SPDX headers must be excluded
            for vpath in (
                root / "security" / "rust-verifier" / "vendor" / "crate_a" / "lib.rs",
                root / "shell" / "native" / "vendor" / "crate_b" / "lib.rs",
            ):
                vpath.parent.mkdir(parents=True, exist_ok=True)
                vpath.write_text("pub fn vendored() {}\n", encoding="utf-8")

            audit = p6.audit_spdx_headers(root)
            self.assertEqual(audit["missing_count"], 0, msg=audit)
            self.assertEqual(audit["covered"], 2, msg=audit)
            self.assertEqual(audit["total_source_files"], 2, msg=audit)


if __name__ == "__main__":
    unittest.main()
