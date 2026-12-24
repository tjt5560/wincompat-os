#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for verdict format, packaging, and roadmap docs.

Covers:
  - security/scanner-proto/VERDICT_FORMAT.md
  - security/scanner-proto/README.md
  - security/scanner-proto/packaging.json
  - security/scanner-proto/install-extras.sh
  - security/rust-verifier/DESIGN.md
  - security/M1_SPEC.md
  - security/M2_M4_ROADMAP.md
"""

from __future__ import annotations

import ast
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
SECURITY_DIR = PROTO_DIR.parent
REPO_ROOT = SECURITY_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402

VERDICT_DOC = PROTO_DIR / "VERDICT_FORMAT.md"
PROTO_README = PROTO_DIR / "README.md"
PACKAGING_JSON = PROTO_DIR / "packaging.json"
INSTALL_EXTRAS = PROTO_DIR / "install-extras.sh"
VERIFIER_DESIGN = SECURITY_DIR / "rust-verifier" / "DESIGN.md"
M1_SPEC = SECURITY_DIR / "M1_SPEC.md"
M2_M4_ROADMAP = SECURITY_DIR / "M2_M4_ROADMAP.md"

IPC_PY = PROTO_DIR / "ipc.py"
BROKER_PY = PROTO_DIR / "wcos_broker.py"

FORBIDDEN_NET_IMPORTS = {
    "socket",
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


class VerdictFormatPackagingAndRoadmapDocsContractTests(unittest.TestCase):
    def test_packaging_json_schema_and_src_paths(self) -> None:
        data = json.loads(PACKAGING_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema"), 1)
        comps = data.get("components", {})
        self.assertIn("update_installer", comps)
        self.assertIn("open_gate", comps)

        upd = comps["update_installer"]
        self.assertTrue(upd["enabled_by_default"])
        self.assertEqual(
            upd["enable_units"],
            ["wcos-update-check.path", "wcos-update-install.path"],
        )

        gate = comps["open_gate"]
        self.assertFalse(gate["enabled_by_default"])
        self.assertEqual(gate["enable_units"], [])

        for cname, comp in comps.items():
            for entry in comp["files"]:
                src = PROTO_DIR / entry["src"]
                self.assertTrue(src.is_file(), f"missing packaging src for {cname}: {src}")
                dest = entry["dest"]
                self.assertTrue(
                    dest.startswith("/usr/lib/") or dest.startswith("/etc/wcos/"),
                    f"unexpected dest for {cname}: {dest}",
                )
                self.assertEqual(entry["mode"], "0644")

    def test_install_extras_sh_syntax_and_live_staging_parity(self) -> None:
        self.assertTrue(INSTALL_EXTRAS.is_file())
        self.assertTrue(os.access(INSTALL_EXTRAS, os.X_OK))
        txt = INSTALL_EXTRAS.read_text(encoding="utf-8")
        self.assertTrue(txt.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("set -euo pipefail", txt)

        syn = subprocess.run(
            ["bash", "-n", str(INSTALL_EXTRAS)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(syn.returncode, 0, f"bash -n failed: {syn.stderr}")

        pkg = json.loads(PACKAGING_JSON.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="wcos-extras-test-") as td:
            root_default = Path(td) / "rootfs_default"
            root_default.mkdir()
            r1 = subprocess.run(
                [str(INSTALL_EXTRAS), str(root_default)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(r1.returncode, 0, f"default install failed: {r1.stderr}")
            for entry in pkg["components"]["update_installer"]["files"]:
                staged = root_default / entry["dest"].lstrip("/")
                self.assertTrue(staged.is_file(), f"not staged: {staged}")
                self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o644)
            for entry in pkg["components"]["open_gate"]["files"]:
                staged = root_default / entry["dest"].lstrip("/")
                self.assertFalse(staged.exists(), f"open_gate should not stage by default: {staged}")

            root_gate = Path(td) / "rootfs_gate"
            root_gate.mkdir()
            r2 = subprocess.run(
                [str(INSTALL_EXTRAS), str(root_gate), "--with-open-gate"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(r2.returncode, 0, f"--with-open-gate failed: {r2.stderr}")
            for comp in pkg["components"].values():
                for entry in comp["files"]:
                    staged = root_gate / entry["dest"].lstrip("/")
                    self.assertTrue(staged.is_file(), f"not staged with gate: {staged}")
                    self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o644)
            gate_cfg = json.loads(
                (root_gate / "etc/wcos/security/open-gate.json").read_text(encoding="utf-8")
            )
            self.assertFalse(gate_cfg.get("enabled"))
            self.assertEqual(list(root_gate.rglob("*.wants")), [])

            r_bad = subprocess.run(
                [str(INSTALL_EXTRAS), str(root_default), "--bogus"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(r_bad.returncode, 2)

    def test_verdict_format_and_design_roadmap_parity(self) -> None:
        vf = VERDICT_DOC.read_text(encoding="utf-8")
        ipc = IPC_PY.read_text(encoding="utf-8")
        broker = BROKER_PY.read_text(encoding="utf-8")

        self.assertIn("version 1 (frozen)", vf)
        for heading in (
            "## Result object",
            "## Verdicts",
            "## Exit codes",
            "## Archive limits and reason codes",
            "## Safety properties",
        ):
            self.assertIn(heading, vf)

        for verdict in ("clean", "malicious", "error", "not_inspected"):
            self.assertIn(verdict, vf)
            self.assertIn(verdict, broker)
        self.assertIn("error", ipc)

        design = VERIFIER_DESIGN.read_text(encoding="utf-8")
        self.assertIn("ed25519", design.lower())
        self.assertIn("wcos-verify", design)

        readme = PROTO_README.read_text(encoding="utf-8")
        self.assertIn("wcos_broker", readme)

        m1 = M1_SPEC.read_text(encoding="utf-8")
        self.assertIn("VERDICT_FORMAT.md", m1)

        roadmap = M2_M4_ROADMAP.read_text(encoding="utf-8")
        self.assertIn("M1_SPEC.md", roadmap)

    def test_local_relative_markdown_links_resolve(self) -> None:
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for doc in (VERDICT_DOC, PROTO_README, VERIFIER_DESIGN, M1_SPEC, M2_M4_ROADMAP):
            txt = doc.read_text(encoding="utf-8")
            for raw_target in link_re.findall(txt):
                target = raw_target.strip().split("#", 1)[0]
                if not target or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"link escapes repo in {doc.name}: {raw_target}",
                )
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link in {doc.name}: {raw_target} -> {resolved}",
                )

    def test_zero_secrets_pii_spdx_and_zero_network_ast(self) -> None:
        all_files = (
            VERDICT_DOC,
            PROTO_README,
            PACKAGING_JSON,
            INSTALL_EXTRAS,
            VERIFIER_DESIGN,
            M1_SPEC,
            M2_M4_ROADMAP,
        )
        for p in all_files:
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")

        sh_txt = INSTALL_EXTRAS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", sh_txt[:160])
        for cmd in ("curl ", "wget ", "http://", "https://"):
            self.assertNotIn(cmd, sh_txt.lower(), f"network token {cmd!r} in install-extras.sh")

        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:120])
        tree = ast.parse(src, filename=str(self_path))
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                    found.append(node.module)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
