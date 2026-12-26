#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: core security/scanner-proto/ Python modules (ab_slot_policy.py
through event_consumer.py), security/firewall/{fw_policy.py,wcos_fw.py}, and
docs/security/ offline/bare-metal fail-closed parity, doc-to-code consistency,
SPDX headers, and PII-scrub/zero-telemetry hygiene.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

CORE_PYTHON_MODULES = (
    "security/scanner-proto/ab_slot_policy.py",
    "security/scanner-proto/amsi_stub.py",
    "security/scanner-proto/app_permissions.py",
    "security/scanner-proto/app_receipts.py",
    "security/scanner-proto/archive_scan.py",
    "security/scanner-proto/archive_scan_hook.py",
    "security/scanner-proto/behavioural_cli.py",
    "security/scanner-proto/behavioural_rules.py",
    "security/scanner-proto/crash_rollback.py",
    "security/scanner-proto/definitions.py",
    "security/scanner-proto/disposable_sandbox.py",
    "security/scanner-proto/engine_worker.py",
    "security/scanner-proto/event_consumer.py",
    "security/firewall/fw_policy.py",
    "security/firewall/wcos_fw.py",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
HOST_HOME_RE = re.compile(r"/home/(?!wcos-user\b|u\b|<user>\b)[A-Za-z0-9._-]+")


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestCoreModulesFirewallAndDocsSecurityParityContract(unittest.TestCase):
    def test_core_fifteen_modules_spdx_py_compile_and_zero_network_ast(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in CORE_PYTHON_MODULES:
                path = REPO_ROOT / rel
                self.assertTrue(path.is_file(), f"missing core module: {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertIn(
                    "SPDX-License-Identifier: MPL-2.0",
                    text[:512],
                    f"missing MPL-2.0 SPDX header in {rel}",
                )
                tree = ast.parse(text, filename=str(path))
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])
                forbidden = imported & FORBIDDEN_NETWORK_IMPORTS
                self.assertEqual(
                    forbidden,
                    set(),
                    f"outbound network imports in offline module {rel}: {sorted(forbidden)}",
                )
                out_pyc = Path(tmpdir) / (rel.replace("/", "_") + ".pyc")
                py_compile.compile(str(path), cfile=str(out_pyc), doraise=True)

    def test_app_permissions_and_receipts_case_insensitive_pii_scrubbing(self) -> None:
        perms = _load_module("_wcos_audit_app_permissions", "security/scanner-proto/app_permissions.py")
        receipts = _load_module("_wcos_audit_app_receipts", "security/scanner-proto/app_receipts.py")

        self.assertTrue(perms.DEFAULT_CAPABILITIES)
        self.assertTrue(
            all(state == "deny" for state in perms.DEFAULT_CAPABILITIES.values()),
            "all default sensitive app capabilities must be deny-by-default",
        )

        synth_token = "gh" + "p_" + "AbCdEf1234567890"
        synth_samples = (
            "/HOME/alice/Desktop/app",
            "/Users/bob/Downloads/tool",
            "/run/media/carol/usb",
            "D:\\Users\\dave\\file.exe",
            "c:/users/erin/file.exe",
            "alice@example.org",
            "192.168.1.42",
            synth_token,
        )
        for sample in synth_samples:
            cleaned_label = perms.sanitize_label(f"App {sample}")
            cleaned_receipt = receipts.scrub_text(f"Event {sample}")
            self.assertNotIn(sample, cleaned_label, f"unscrubbed label PII: {sample}")
            self.assertNotIn(sample, cleaned_receipt, f"unscrubbed receipt PII: {sample}")

        self.assertIn("/rootfs-wine/drive_c", receipts.scrub_text("Scanned /rootfs-wine/drive_c"))
        self.assertLessEqual(len(perms.sanitize_label("A" * 300)), 128)

    def test_firewall_and_core_policy_doc_to_code_consistency(self) -> None:
        fw_doc = (REPO_ROOT / "docs/security/FIREWALL.md").read_text(encoding="utf-8")
        fw_cli_src = (REPO_ROOT / "security/firewall/wcos_fw.py").read_text(encoding="utf-8")
        self.assertIn("wcos_fw", fw_doc)
        self.assertIn('TABLE_FAMILY = "inet"', fw_cli_src)
        self.assertIn('TABLE_NAME = "wcos_fw"', fw_cli_src)
        self.assertIn("WCOS-FW-OUT-DEFAULT-DENY", fw_cli_src)

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        fb = subprocess.run(
            [sys.executable, str(REPO_ROOT / "security/firewall/wcos_fw.py"), "generate-fallback"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(fb.returncode, 0, fb.stderr)
        self.assertIn("table inet wcos_fw", fb.stdout)
        self.assertIn("policy drop", fb.stdout)

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_policy = Path(tmpdir) / "bad.toml"
            bad_policy.write_text("not = [valid toml\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "security/firewall/wcos_fw.py"), "validate", str(bad_policy)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, "wcos_fw.py validate must fail closed (exit 2) on malformed policy")

        defs_doc = (REPO_ROOT / "docs/security/DEFINITIONS_UPDATE.md").read_text(encoding="utf-8")
        defs_src = (REPO_ROOT / "security/scanner-proto/definitions.py").read_text(encoding="utf-8")
        self.assertIn("WCOS-DEFS-MANIFEST-v1", defs_doc)
        self.assertIn("WCOS-DEFS-MANIFEST-v1", defs_src)
        self.assertIn("wcos-sig-v1", defs_doc)
        self.assertIn("wcos-sig-v1", defs_src)

        ab_doc = (REPO_ROOT / "docs/security/AB_SLOT_TRUST.md").read_text(encoding="utf-8")
        ab_src = (REPO_ROOT / "security/scanner-proto/ab_slot_policy.py").read_text(encoding="utf-8")
        self.assertIn("ab_slot_policy.py", ab_doc)
        self.assertIn("rollback", ab_src.lower())

        ev_doc = (REPO_ROOT / "docs/security/EVENT_PRODUCER_CONTRACT.md").read_text(encoding="utf-8")
        ev_src = (REPO_ROOT / "security/scanner-proto/event_consumer.py").read_text(encoding="utf-8")
        self.assertIn("JSONL", ev_doc)
        self.assertIn("behavioural_rules", ev_src)

        p7_spec = (REPO_ROOT / "docs/security/PHASE7_PERMISSIONS_SANDBOX_RECEIPTS_SPEC.md").read_text(encoding="utf-8")
        self.assertIn("wcos-app-permissions-v1", p7_spec)
        self.assertIn("wcos-app-permissions-v1", (REPO_ROOT / "security/scanner-proto/app_permissions.py").read_text(encoding="utf-8"))
        self.assertIn("wcos-app-receipt-v1", p7_spec)
        self.assertIn("wcos-app-receipt-v1", (REPO_ROOT / "security/scanner-proto/app_receipts.py").read_text(encoding="utf-8"))
        self.assertIn("--unshare-net", p7_spec)
        self.assertIn("--unshare-net", (REPO_ROOT / "security/scanner-proto/disposable_sandbox.py").read_text(encoding="utf-8"))

    def test_docs_security_spdx_links_privacy_and_json_rs_parity(self) -> None:
        cfg = REPO_ROOT / "docs/security/security-suite.proposed.config"
        self.assertTrue(cfg.is_file())
        self.assertIn("SPDX-License-Identifier: MPL-2.0", cfg.read_text(encoding="utf-8")[:256])

        md_files = sorted((REPO_ROOT / "docs/security").glob("*.md"))
        self.assertGreaterEqual(len(md_files), 20)
        for md in md_files:
            text = md.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"empty doc: {md.name}")
            self.assertIsNone(
                HOST_HOME_RE.search(text),
                f"unexpected host /home/<user> path in docs/security/{md.name}",
            )
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (md.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link in docs/security/{md.name}: {target}",
                )

        sec_json = (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        sh_json = (REPO_ROOT / "shell/native/src/json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json, "security and shell json.rs must remain byte-identical")


if __name__ == "__main__":
    unittest.main()
