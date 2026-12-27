#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: security/firewall/{fw_policy.py,wcos_fw.py,examples/,guest/}
and security/rust-verifier/{Cargo.toml,DESIGN.md,.cargo/,tools/} offline SPDX,
syntax/TOML cleanliness, default-deny inbound policy parity, and zero host/PII
hygiene.
"""

from __future__ import annotations

import ast
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FW_ROOT = REPO_ROOT / "security/firewall"
RV_ROOT = REPO_ROOT / "security/rust-verifier"

FORBIDDEN_PY_NET = frozenset(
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


def _tracked_scope() -> list[str]:
    out = subprocess.check_output(
        [
            "git",
            "-C",
            str(REPO_ROOT),
            "ls-files",
            "security/firewall/fw_policy.py",
            "security/firewall/wcos_fw.py",
            "security/firewall/examples/",
            "security/firewall/guest/",
            "security/rust-verifier/Cargo.toml",
            "security/rust-verifier/DESIGN.md",
            "security/rust-verifier/.cargo/",
            "security/rust-verifier/tools/",
        ],
        text=True,
    )
    return [line for line in out.splitlines() if line]


class TestFirewallGuestExamplesAndRustVerifierToolsParityContract(unittest.TestCase):
    def test_all_26_files_spdx_modes_syntax_toml_and_zero_host_paths(self) -> None:
        files = _tracked_scope()
        self.assertGreaterEqual(len(files), 26)
        host_token = "/home/" + "box"

        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in files:
                path = REPO_ROOT / rel
                self.assertTrue(path.is_file(), f"missing file: {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertIn(
                    "SPDX-License-Identifier: MPL-2.0",
                    text[:512],
                    f"missing MPL-2.0 SPDX header in {rel}",
                )
                self.assertNotIn(host_token, text, f"host path leaked in {rel}")

                if text.startswith("#!"):
                    mode = path.stat().st_mode & 0o777
                    self.assertEqual(mode, 0o755, f"shebang script {rel} has mode {oct(mode)}")

                if rel.endswith(".toml"):
                    tomllib.loads(text)
                elif rel.endswith(".py"):
                    tree = ast.parse(text, filename=str(path))
                    imported: set[str] = set()
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                imported.add(alias.name.split(".")[0])
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            imported.add(node.module.split(".")[0])
                    self.assertEqual(
                        imported & FORBIDDEN_PY_NET,
                        set(),
                        f"outbound network import in {rel}",
                    )
                    out_pyc = Path(tmpdir) / (rel.replace("/", "_") + ".pyc")
                    py_compile.compile(str(path), cfile=str(out_pyc), doraise=True)
                elif rel.endswith(".sh") or text.startswith("#!/bin/sh") or text.startswith("#!/usr/bin/env bash"):
                    shell_bin = "bash" if "bash" in text.splitlines()[0] else "sh"
                    if rel == "security/firewall/guest/common.sh":
                        # This sourced library is used only by the Bash firewall scripts.
                        self.assertIn("# shellcheck shell=bash", text.splitlines())
                        shell_bin = "bash"
                        for caller in sorted((FW_ROOT / "guest").glob("*.sh")):
                            caller_text = caller.read_text(encoding="utf-8")
                            if caller != path and re.search(r"(?m)^\s*(?:\.|source)\s+.*common\.sh", caller_text):
                                self.assertEqual(caller_text.splitlines()[0], "#!/usr/bin/env bash", str(caller))
                    proc = subprocess.run([shell_bin, "-n", str(path)], capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 0, f"{shell_bin} -n failed on {rel}: {proc.stderr}")
                elif rel.endswith(".md"):
                    for target in MD_LINK_RE.findall(text):
                        if target.startswith(("http://", "https://", "mailto:")):
                            continue
                        resolved = (path.parent / target).resolve()
                        self.assertTrue(resolved.exists(), f"broken relative link in {rel}: {target}")

    def test_firewall_example_and_guest_policies_enforce_default_deny_inbound(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        for name in ("default-allow", "default-deny"):
            policy_path = FW_ROOT / "examples" / f"{name}.toml"
            data = tomllib.loads(policy_path.read_text(encoding="utf-8"))
            self.assertEqual(data.get("inbound", {}).get("default", "deny"), "deny")

            proc = subprocess.run(
                [sys.executable, str(FW_ROOT / "wcos_fw.py"), "generate", str(policy_path)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("table inet wcos_fw", proc.stdout)
            self.assertIn("policy drop;", proc.stdout)
            golden = (FW_ROOT / "tests/golden" / f"{name}.nft").read_text(encoding="utf-8")
            self.assertEqual(proc.stdout, golden, f"rendered {name}.toml diverged from golden/{name}.nft")

        fb_proc = subprocess.run(
            [sys.executable, str(FW_ROOT / "wcos_fw.py"), "generate-fallback"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(fb_proc.returncode, 0, fb_proc.stderr)
        self.assertEqual(
            fb_proc.stdout,
            (FW_ROOT / "tests/golden/fallback.nft").read_text(encoding="utf-8"),
            "generate-fallback diverged from golden/fallback.nft",
        )

        missing_proc = subprocess.run(
            [sys.executable, str(FW_ROOT / "wcos_fw.py"), "validate", "/nonexistent/policy.toml"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertNotEqual(missing_proc.returncode, 0, "missing policy must fail closed")

    def test_rust_verifier_cargo_config_design_and_json_rs_byte_parity(self) -> None:
        cargo_data = tomllib.loads((RV_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo_data["package"]["license"], "MPL-2.0")
        self.assertIs(cargo_data["package"]["publish"], False)

        cfg_data = tomllib.loads((RV_ROOT / ".cargo/config.toml").read_text(encoding="utf-8"))
        self.assertEqual(cfg_data["source"]["crates-io"]["replace-with"], "vendored-sources")
        self.assertEqual(cfg_data["source"]["vendored-sources"]["directory"], "vendor")

        self.assertEqual(
            (RV_ROOT / "src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
