# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for security/scanner-proto/release_security_preflight.py."""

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

import release_security_preflight as preflight  # noqa: E402


class ReleaseSecurityPreflightTests(unittest.TestCase):
    def test_live_preflight_passes_automated_gates_and_tracks_human_gates(self) -> None:
        report = preflight.run_release_security_preflight(REPO_ROOT)

        self.assertEqual(report["schema"], preflight.SCHEMA)
        self.assertTrue(report["offline_only"])
        self.assertFalse(report["telemetry_enabled"])
        self.assertTrue(report["all_automated_gates_passed"])
        self.assertTrue(report["preview_usb_ready"])
        self.assertFalse(report["public_release_ready"])
        self.assertEqual(report["failing_automated_gates"], [])

        gates = report["automated_gates"]
        self.assertTrue(gates["checklist_doc"]["passed"])
        self.assertEqual(gates["checklist_doc"]["missing_tokens"], [])

        sla_gate = gates["secret_leak_audit"]
        self.assertTrue(sla_gate["passed"])
        self.assertTrue(sla_gate["secret_leak_audit_passed"])
        self.assertEqual(sla_gate["finding_count"], 0)
        self.assertGreater(sla_gate["files_scanned"], 50)
        self.assertTrue(sla_gate["gitleaks_config"]["passed"])
        self.assertTrue(sla_gate["gitleaks_config"]["use_default_rules"])

        lic_gate = gates["license_and_spdx_parity"]
        self.assertTrue(lic_gate["passed"])
        self.assertTrue(lic_gate["license_inventory_passed"])
        self.assertEqual(lic_gate["vendored_crate_count"], 125)
        self.assertEqual(lic_gate["bundled_notice_components"], 4)
        self.assertTrue(lic_gate["public_release_human_review_still_required"])
        self.assertTrue(lic_gate["spdx_passed"])
        self.assertEqual(lic_gate["spdx_missing_count"], 0)
        self.assertGreater(lic_gate["spdx_total_files"], 100)
        self.assertEqual(lic_gate["spdx_covered_files"], lic_gate["spdx_total_files"])

        sd_gate = gates["standing_defaults"]
        self.assertTrue(sd_gate["passed"])
        self.assertEqual(sd_gate["finding_count"], 0)

        yara_gate = gates["precompiled_yara_loader"]
        self.assertTrue(yara_gate["passed"])
        self.assertTrue(yara_gate["domain_separated"])
        self.assertEqual(yara_gate["engine_load_budget_ms"], 10_000.0)
        self.assertEqual(yara_gate["max_pack_rules_bytes"], 128 << 20)
        self.assertIsInstance(yara_gate["yara_python_installed"], bool)

        human_gates = report["remaining_human_gates"]
        self.assertEqual(report["pending_human_gate_count"], 4)
        self.assertEqual(
            tuple(g["id"] for g in human_gates),
            preflight.EXPECTED_HUMAN_GATE_IDS,
        )
        for gate in human_gates:
            self.assertFalse(gate["automated"])
            self.assertTrue(
                gate["status"].startswith("PENDING_") or gate["status"] == "TOOL_AVAILABLE_UNRUN",
                f"unexpected human gate status: {gate}",
            )
            self.assertTrue(gate["summary"].strip())

    def test_cli_writes_atomic_0600_json_and_require_public_ready_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-preflight-cli-") as td:
            out_path = Path(td) / "preflight.json"
            rc = preflight.main(["--repo-root", str(REPO_ROOT), "--out", str(out_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.is_file())
            mode = stat.S_IMODE(out_path.stat().st_mode)
            self.assertEqual(mode, 0o600)
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema"], preflight.SCHEMA)
            self.assertTrue(parsed["all_automated_gates_passed"])
            self.assertFalse(parsed["public_release_ready"])

            # --require-public-ready must fail closed (exit 2) while human gates remain pending.
            rc_pub = preflight.main(["--repo-root", str(REPO_ROOT), "--require-public-ready"])
            self.assertEqual(rc_pub, 2)

            # Symlink output path must be refused fail-closed.
            target = Path(td) / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(td) / "link.json"
            os.symlink(target, link)
            rc_sym = preflight.main(["--repo-root", str(REPO_ROOT), "--out", str(link)])
            self.assertEqual(rc_sym, 2)

            # System path (/dev/null) must be refused fail-closed.
            rc_dev = preflight.main(["--repo-root", str(REPO_ROOT), "--out", "/dev/null"])
            self.assertEqual(rc_dev, 2)

    def test_checklist_doc_fails_closed_on_missing_gate_or_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-preflight-doc-") as td:
            root = Path(td)
            doc_dir = root / "docs" / "security"
            doc_dir.mkdir(parents=True)
            doc = doc_dir / "PHASE6_RELEASE_SECURITY_CHECKLIST.md"
            doc.write_text("## 1. Verified for Preview USB Testers\nIncomplete\n", encoding="utf-8")

            res = preflight.check_checklist_doc(root)
            self.assertFalse(res["passed"])
            self.assertIn("Official Update Server Decision", res["missing_tokens"])

            # Symlinked checklist file must be rejected.
            real = root / "real.md"
            real.write_text("anything", encoding="utf-8")
            doc.unlink()
            os.symlink(real, doc)
            res_sym = preflight.check_checklist_doc(root)
            self.assertFalse(res_sym["passed"])
            self.assertTrue(any("symlink" in e for e in res_sym["errors"]))

    def test_gitleaks_config_fails_closed_on_bad_rules_blanket_or_stale_regex(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-preflight-gl-") as td:
            root = Path(td)
            (root / "security").mkdir()
            (root / "security" / "demo.txt").write_text("ok\n", encoding="utf-8")

            # 1. extend.useDefault = false
            (root / ".gitleaks.toml").write_text(
                '[extend]\nuseDefault = false\n[[allowlists]]\ndescription = "x"\npaths = ["security/demo\\\\.txt"]\n',
                encoding="utf-8",
            )
            r1 = preflight.check_gitleaks_config(root)
            self.assertFalse(r1["passed"])

            # 2. Blanket wildcard allowlist
            (root / ".gitleaks.toml").write_text(
                '[extend]\nuseDefault = true\n[[allowlists]]\ndescription = "bad"\npaths = [".*"]\n',
                encoding="utf-8",
            )
            r2 = preflight.check_gitleaks_config(root)
            self.assertFalse(r2["passed"])
            self.assertTrue(any("blanket" in e for e in r2["errors"]))

            # 3. Stale regex matching 0 files
            (root / ".gitleaks.toml").write_text(
                '[extend]\nuseDefault = true\n[[allowlists]]\ndescription = "stale"\npaths = ["security/does_not_exist\\\\.txt"]\n',
                encoding="utf-8",
            )
            r3 = preflight.check_gitleaks_config(root)
            self.assertFalse(r3["passed"])
            self.assertTrue(any("stale" in e for e in r3["errors"]))

    def test_spdx_header_and_zero_network_imports(self) -> None:
        for path in (PROTO_DIR / "release_security_preflight.py", Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200])
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], preflight.rel_audit.FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], preflight.rel_audit.FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
