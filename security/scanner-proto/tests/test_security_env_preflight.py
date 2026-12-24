# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for security/scanner-proto/security_env_preflight.py."""

from __future__ import annotations

import ast
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PROTO_DIR.parent.parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import release_security_audit as rel_audit  # noqa: E402
import security_env_preflight as env_preflight  # noqa: E402


class SecurityEnvPreflightTests(unittest.TestCase):
    def test_live_preflight_passes_all_required_host_checks(self) -> None:
        report = env_preflight.run_security_env_preflight(REPO_ROOT)

        self.assertEqual(report["schema"], env_preflight.SCHEMA)
        self.assertTrue(report["offline_only"])
        self.assertFalse(report["telemetry_enabled"])
        self.assertTrue(report["passed"], f"unexpected failures: {report['remediation']}")
        self.assertEqual(report["failing_checks"], [])
        self.assertEqual(report["remediation"], [])

        checks = report["checks"]
        self.assertTrue(checks["yara_runtime"]["passed"])
        self.assertTrue(checks["yara_runtime"]["installed"])
        self.assertTrue(checks["yara_runtime"]["version"])

        self.assertTrue(checks["cpio_tool"]["passed"])
        self.assertTrue(checks["cpio_tool"]["path"])

        self.assertTrue(checks["busybox_static"]["passed"])
        self.assertTrue(checks["busybox_static"]["static"])

        self.assertTrue(checks["openssl_tool"]["passed"])
        self.assertTrue(checks["openssl_tool"]["path"])

        self.assertTrue(checks["compiled_yara_rules"]["passed"])
        self.assertGreaterEqual(checks["compiled_yara_rules"]["rule_files"], 1)
        self.assertTrue(checks["compiled_yara_rules"]["memfd_roundtrip_ok"])
        self.assertGreater(checks["compiled_yara_rules"]["compiled_bytes"], 0)

        self.assertTrue(checks["vendored_crate_inventory"]["passed"])
        self.assertEqual(checks["vendored_crate_inventory"]["vendored_crate_count"], 125)
        self.assertEqual(checks["vendored_crate_inventory"]["bundled_notice_components"], 4)
        self.assertEqual(checks["vendored_crate_inventory"]["finding_count"], 0)

        self.assertIn("gitleaks", report["optional_tools"])
        self.assertIn("nft", report["optional_tools"])

    def test_missing_dependencies_fail_closed_with_exact_remediation_hints(self) -> None:
        report = env_preflight.run_security_env_preflight(
            REPO_ROOT,
            yara_mod=False,
            which_fn=lambda _name: None,
        )
        self.assertFalse(report["passed"])
        expected_missing = {
            "yara_runtime",
            "cpio_tool",
            "busybox_static",
            "openssl_tool",
            "compiled_yara_rules",
        }
        self.assertTrue(expected_missing.issubset(set(report["failing_checks"])))
        hints_by_check = {item["check"]: item["hint"] for item in report["remediation"]}
        self.assertIn("python3-yara", hints_by_check["yara_runtime"])
        self.assertIn("cpio", hints_by_check["cpio_tool"])
        self.assertIn("busybox-static", hints_by_check["busybox_static"])
        self.assertIn("openssl", hints_by_check["openssl_tool"])
        self.assertIn("python3-yara", hints_by_check["compiled_yara_rules"])

    def test_dynamic_busybox_rejected_fail_closed(self) -> None:
        res = env_preflight.check_binary_tool(
            "busybox_static",
            "busybox",
            ["--help"],
            which_fn=lambda _b: "/usr/bin/busybox",
            run_fn=lambda _argv: (0, "BusyBox v1.37.0"),
            require_static=True,
            static_fn=lambda _path: False,
        )
        self.assertFalse(res["passed"])
        self.assertFalse(res["static"])
        self.assertIn("dynamically linked", res["error"])
        self.assertIn("busybox-static", res["remediation"])

    def test_missing_rules_dir_and_bad_vendor_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-env-empty-") as td:
            empty_root = Path(td)
            r_rules = env_preflight.check_compiled_yara_rules(empty_root)
            self.assertFalse(r_rules["passed"])
            self.assertIn("missing", r_rules["error"])
            self.assertIn("rules/*.yar", r_rules["remediation"])

            r_inv = env_preflight.check_vendored_crate_inventory(empty_root)
            self.assertFalse(r_inv["passed"])
            self.assertIn("license_inventory.py", r_inv["remediation"])

    def test_cli_atomic_0600_output_and_unsafe_path_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-env-cli-") as td:
            out_path = Path(td) / "env-preflight.json"
            rc = env_preflight.main(["--repo-root", str(REPO_ROOT), "--out", str(out_path)])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema"], env_preflight.SCHEMA)
            self.assertTrue(parsed["passed"])

            # Symlink target must be refused fail-closed.
            real = Path(td) / "real.json"
            real.write_text("{}", encoding="utf-8")
            link = Path(td) / "link.json"
            os.symlink(real, link)
            self.assertEqual(env_preflight.main(["--repo-root", str(REPO_ROOT), "--out", str(link)]), 2)

            # /dev/null must be refused fail-closed.
            self.assertEqual(env_preflight.main(["--repo-root", str(REPO_ROOT), "--out", "/dev/null"]), 2)

            # Failing repo root must exit 2.
            self.assertEqual(env_preflight.main(["--repo-root", td]), 2)

    def test_spdx_header_and_zero_network_imports(self) -> None:
        for path in (PROTO_DIR / "security_env_preflight.py", Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200])
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], rel_audit.FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], rel_audit.FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
