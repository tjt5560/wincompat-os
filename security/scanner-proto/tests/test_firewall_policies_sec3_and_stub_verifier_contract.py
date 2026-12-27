#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for firewall policies, sec3/selfcheck units & stub_vendored_crate.

Covers:
  - security/firewall/examples/default-allow.toml
  - security/firewall/guest/policies/{allow,denyunset,wsallow,wstest}.toml
  - security/scanner-proto/guest/sec3-units/etc/systemd/system/wcos-sec3.service
  - security/scanner-proto/guest/selfcheck-units/etc/systemd/system/wcos-selfcheck-time.service
  - security/rust-verifier/tools/stub_vendored_crate.py
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
SECURITY_DIR = PROTO_DIR.parent
FW_DIR = SECURITY_DIR / "firewall"

for p in (PROTO_DIR, FW_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import fw_policy  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

POLICY_FILES = (
    FW_DIR / "examples" / "default-allow.toml",
    FW_DIR / "guest" / "policies" / "allow.toml",
    FW_DIR / "guest" / "policies" / "denyunset.toml",
    FW_DIR / "guest" / "policies" / "wsallow.toml",
    FW_DIR / "guest" / "policies" / "wstest.toml",
)

SEC3_UNIT = PROTO_DIR / "guest" / "sec3-units" / "etc" / "systemd" / "system" / "wcos-sec3.service"
SELFCHECK_UNIT = (
    PROTO_DIR / "guest" / "selfcheck-units" / "etc" / "systemd" / "system" / "wcos-selfcheck-time.service"
)
STUB_TOOL = SECURITY_DIR / "rust-verifier" / "tools" / "stub_vendored_crate.py"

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


class FirewallPoliciesSec3AndStubVerifierContractTests(unittest.TestCase):
    def test_firewall_policies_toml_schema_and_live_fw_policy_parse(self) -> None:
        parsed_raw = {}
        parsed_pol = {}
        for path in POLICY_FILES:
            self.assertTrue(path.is_file(), f"missing {path}")
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(raw.get("version"), 1, f"bad version in {path.name}")
            with self.assertRaises(fw_policy.PolicyError):
                fw_policy.load_policy(path)  # The loader accepts string paths only.
            pol = fw_policy.load_policy(str(path))
            parsed_raw[path.name] = raw
            parsed_pol[path.name] = pol

        da = parsed_raw["default-allow.toml"]
        self.assertEqual(da.get("unlisted_apps"), "allow")
        self.assertEqual(da["outbound"]["default"], "allow")
        self.assertEqual(da["outbound"]["deny_mode"], "reject")
        self.assertEqual(da["wineserver"]["network"], "deny")
        self.assertTrue(da["logging"]["log_drops"])
        da_apps = {a["id"]: a for a in da["app"]}
        self.assertEqual(da_apps["telemetry-probe"]["action"], "deny")
        self.assertEqual(da_apps["browser"]["action"], "allow")
        self.assertEqual(da_apps["installer"]["action"], "prompt")
        self.assertEqual(da_apps["installer"]["cgroup"], "wcos.slice/app-installer.scope")

        allow = parsed_raw["allow.toml"]
        self.assertEqual(allow["outbound"]["default"], "allow")
        allow_apps = {a["id"]: a for a in allow["app"]}
        self.assertEqual(allow_apps["probe"]["action"], "deny")
        self.assertEqual(allow_apps["other"]["action"], "allow")

        denyunset = parsed_raw["denyunset.toml"]
        self.assertEqual(denyunset["outbound"]["default"], "deny")
        self.assertNotIn("unlisted_apps", denyunset)
        self.assertEqual(parsed_pol["denyunset.toml"].unlisted_apps, "deny")

        wsallow = parsed_raw["wsallow.toml"]
        self.assertEqual(wsallow["outbound"]["default"], "allow")
        self.assertEqual(parsed_pol["wsallow.toml"].wineserver_network, "deny")

        wstest = parsed_raw["wstest.toml"]
        self.assertEqual(wstest.get("unlisted_apps"), "deny")
        self.assertEqual(wstest["outbound"]["default"], "allow")
        self.assertEqual(wstest["app"][0]["id"], "7z-exe-0000000000000000")
        self.assertEqual(wstest["app"][0]["action"], "allow")
        self.assertEqual(wstest["app"][0]["cgroup"], "wcos.slice/app-other.scope")

    def test_sec3_and_selfcheck_systemd_units_ordering_and_execstart(self) -> None:
        unit_expectations = (
            (SEC3_UNIT, "/usr/local/sbin/wcos-sec3", ("wcos-firewall.service",)),
            (SELFCHECK_UNIT, "/usr/bin/python3 -B /usr/local/sbin/wcos-selfcheck-time", ()),
        )
        for unit, expected_exec, extra_after in unit_expectations:
            self.assertTrue(unit.is_file(), f"missing {unit}")
            txt = unit.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:120])

            cp = configparser.ConfigParser(interpolation=None, strict=False)
            cp.read_string(txt)
            self.assertTrue(cp.has_section("Unit"))
            self.assertTrue(cp.has_section("Service"))
            self.assertIn("--extra-units", cp.get("Unit", "Description"))

            after = cp.get("Unit", "After")
            for req in (
                "dbus.service",
                "multi-user.target",
                "wcos-boot-check.service",
                "boot-complete.target",
                "systemd-bless-boot.service",
                *extra_after,
            ):
                self.assertIn(req, after, f"{req} missing from After= in {unit.name}")
            self.assertEqual(cp.get("Unit", "Before"), "wcos-selftest.service")

            self.assertEqual(cp.get("Service", "Type"), "oneshot")
            self.assertEqual(cp.get("Service", "ExecStart"), expected_exec)
            self.assertEqual(cp.get("Service", "StandardOutput"), "journal+console")
            self.assertEqual(cp.get("Service", "StandardError"), "journal+console")
            self.assertEqual(cp.get("Service", "TimeoutStartSec"), "600")

    def test_stub_vendored_crate_live_behavior_and_checksum_integrity(self) -> None:
        self.assertTrue(STUB_TOOL.is_file())
        self.assertTrue(os.access(STUB_TOOL, os.X_OK))
        first_lines = "\n".join(STUB_TOOL.read_text(encoding="utf-8").splitlines()[:3])
        self.assertIn("python3", first_lines)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", first_lines)

        with tempfile.TemporaryDirectory() as td:
            crate = Path(td) / "demo-crate-0.1.0"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "demo-crate"\nversion = "0.1.0"\n', encoding="utf-8")
            (crate / "LICENSE-MIT").write_text("MIT License\n", encoding="utf-8")
            (crate / "README.md").write_text("drop me\n", encoding="utf-8")
            (crate / "src" / "extra.rs").write_text("pub fn unused() {}\n", encoding="utf-8")
            (crate / ".cargo-checksum.json").write_text(
                json.dumps({"files": {}, "package": "deadbeef1234"}),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(STUB_TOOL), str(crate)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("stubbed demo-crate-0.1.0", proc.stdout)

            self.assertTrue((crate / "Cargo.toml").is_file())
            self.assertTrue((crate / "LICENSE-MIT").is_file())
            self.assertFalse((crate / "README.md").exists())
            self.assertFalse((crate / "src" / "extra.rs").exists())

            lib_rs = (crate / "src" / "lib.rs").read_text(encoding="utf-8")
            self.assertIn("compile_error!", lib_rs)

            ck = json.loads((crate / ".cargo-checksum.json").read_text(encoding="utf-8"))
            self.assertEqual(ck["package"], "deadbeef1234")
            self.assertEqual(sorted(ck["files"].keys()), ["Cargo.toml", "LICENSE-MIT", "src/lib.rs"])
            for rel, digest in ck["files"].items():
                actual = hashlib.sha256((crate / rel).read_bytes()).hexdigest()
                self.assertEqual(digest, actual, f"checksum mismatch for {rel}")

    def test_zero_secrets_pii_and_urls_across_all_eight_files(self) -> None:
        all_files = (*POLICY_FILES, SEC3_UNIT, SELFCHECK_UNIT, STUB_TOOL)
        for p in all_files:
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")
            low = txt.lower()
            for scheme in ("http://", "https://", "ftp://"):
                self.assertNotIn(scheme, low, f"URL scheme {scheme} in {p.name}")

    def test_spdx_headers_py_compile_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        for p in (SEC3_UNIT, SELFCHECK_UNIT, STUB_TOOL, self_path):
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                p.read_text(encoding="utf-8")[:120],
                f"missing SPDX in {p.name}",
            )

        for py_path in (STUB_TOOL, self_path):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"forbidden network imports in {py_path.name}: {found}")


if __name__ == "__main__":
    unittest.main()
