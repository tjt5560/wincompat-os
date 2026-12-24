#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for rust-verifier src modules, DESIGN.md, ab_slot_policy & crash_rollback.

Covers:
  - security/rust-verifier/src/{b64.rs,error.rs,json.rs,keys.rs,lib.rs,main.rs,manifest.rs,verify.rs}
  - security/rust-verifier/DESIGN.md
  - security/scanner-proto/ab_slot_policy.py
  - security/scanner-proto/crash_rollback.py
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
SECURITY_DIR = PROTO_DIR.parent
RV_DIR = SECURITY_DIR / "rust-verifier"
RV_SRC = RV_DIR / "src"

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import ab_slot_policy as abp  # noqa: E402
import crash_rollback as crb  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

RS_MODULES = (
    "b64.rs",
    "error.rs",
    "json.rs",
    "keys.rs",
    "lib.rs",
    "main.rs",
    "manifest.rs",
    "verify.rs",
)
DESIGN_MD = RV_DIR / "DESIGN.md"
AB_POLICY_PY = PROTO_DIR / "ab_slot_policy.py"
CRASH_ROLLBACK_PY = PROTO_DIR / "crash_rollback.py"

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


class RustVerifierModulesAndAbPolicyContractTests(unittest.TestCase):
    def test_rust_verifier_modules_zero_unsafe_bounds_and_spdx(self) -> None:
        texts: dict[str, str] = {}
        for name in RS_MODULES:
            p = RV_SRC / name
            self.assertTrue(p.is_file(), f"missing {p}")
            txt = p.read_text(encoding="utf-8")
            texts[name] = txt
            self.assertIn("// SPDX-License-Identifier: MPL-2.0", txt[:120], f"missing SPDX in {name}")
            # Zero unsafe tokens anywhere in the crate (outside forbid(unsafe_code) itself)
            without_forbid = txt.replace("#![forbid(unsafe_code)]", "")
            self.assertNotRegex(without_forbid, r"\bunsafe\b", f"unsafe token in {name}")
            for net_tok in ("std::net", "TcpStream", "UdpSocket", "reqwest"):
                self.assertNotIn(net_tok, txt, f"network ref {net_tok} in {name}")

        self.assertIn("#![forbid(unsafe_code)]", texts["lib.rs"])
        self.assertIn("#![forbid(unsafe_code)]", texts["main.rs"])

        self.assertIn("pub const MAX_DEPTH: usize = 32;", texts["json.rs"])
        self.assertIn("pub fn decode_canonical(", texts["b64.rs"])
        self.assertIn("pub struct VerifyError", texts["error.rs"])
        self.assertIn('pub const DEFAULT_KEYS_DIR: &str = "/usr/lib/wcos/security/keys";', texts["keys.rs"])

        for marker in (
            "pub const FORMAT: i64 = 1;",
            "pub const ENGINE_API: i64 = 1;",
            'pub const DOMAIN: &[u8] = b"WCOS-DEFS-MANIFEST-v1\\0";',
            'pub const SIG_MAGIC: &str = "wcos-sig-v1";',
            "pub const MAX_MANIFEST: usize = 1 << 20;",
            "pub const MAX_SIG: usize = 512;",
            "pub const MAX_KEYFILE: usize = 256;",
            "pub const MAX_FILES: usize = 1000;",
            "pub const MAX_FILE_SIZE: u64 = 64 << 20;",
            "pub const MAX_TOTAL: u64 = 256 << 20;",
            "pub const MAX_VALIDITY: i64 = 120 * 86400;",
            "pub const CLOCK_SKEW: i64 = 86400;",
        ):
            self.assertIn(marker, texts["manifest.rs"], f"missing {marker} in manifest.rs")

        self.assertGreaterEqual(len(re.findall(r"#\[test\]", texts["b64.rs"])), 3)
        self.assertGreaterEqual(len(re.findall(r"#\[test\]", texts["json.rs"])), 2)
        self.assertGreaterEqual(len(re.findall(r"#\[test\]", texts["manifest.rs"])), 5)

    def test_rust_verifier_design_doc_parity(self) -> None:
        self.assertTrue(DESIGN_MD.is_file())
        txt = DESIGN_MD.read_text(encoding="utf-8")
        for heading in (
            "## 1. Scope",
            "## 2. Input formats",
            "## 3. Key handling",
            "## 4. Threat model",
            "## 5. API and CLI surface",
            "## 6. Dependency plan",
            "## 7. Testing",
        ):
            self.assertIn(heading, txt, f"missing heading {heading} in DESIGN.md")
        self.assertIn("definitions.py", txt)
        self.assertIn("ed25519", txt.lower())
        self.assertIn("WCOS-DEFS-MANIFEST-v1", txt)

    def test_ab_slot_policy_invariants_and_fail_closed_cli(self) -> None:
        self.assertTrue(AB_POLICY_PY.is_file())
        self.assertTrue(os.access(AB_POLICY_PY, os.X_OK))
        self.assertEqual(abp.AB_STATE_FORMAT, 1)
        self.assertEqual(abp.SLOT_NAMES, ("a", "b"))
        self.assertGreater(abp.MAX_STATE_BYTES, 0)
        self.assertEqual(abp.other_slot("a"), "b")
        self.assertEqual(abp.other_slot("b"), "a")

        with self.assertRaises(abp.ABSlotPolicyError):
            abp.other_slot("C")
        with self.assertRaises(abp.ABSlotPolicyError):
            abp.validate_ab_state({})

        help_proc = subprocess.run(
            [sys.executable, str(AB_POLICY_PY), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        for sub in ("validate-state", "check-transition", "stage", "boot-attempt", "commit-healthy", "fail-trial"):
            self.assertIn(sub, help_proc.stdout)

        bad_proc = subprocess.run(
            [sys.executable, str(AB_POLICY_PY), "validate-state", "/nonexistent/wcos-ab-state.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_proc.returncode, 0)

    def test_crash_rollback_invariants_and_fail_closed_cli(self) -> None:
        self.assertTrue(CRASH_ROLLBACK_PY.is_file())
        self.assertTrue(os.access(CRASH_ROLLBACK_PY, os.X_OK))
        self.assertEqual(crb.SCHEMA_VERSION, "wcos.crash_rollback.state.v1")
        self.assertGreater(crb.DEFAULT_PROBATION_SECONDS, 0)
        self.assertGreaterEqual(crb.DEFAULT_CRASH_THRESHOLD, 2)
        self.assertGreater(crb.MAX_STATE_BYTES, 0)
        self.assertGreater(crb.MAX_REASON_LEN, 0)

        sanitized = crb._sanitize_reason("boom\n\r\x00" + "x" * (crb.MAX_REASON_LEN + 50))
        self.assertLessEqual(len(sanitized), crb.MAX_REASON_LEN)
        self.assertNotIn("\n", sanitized)
        self.assertNotIn("\x00", sanitized)

        help_proc = subprocess.run(
            [sys.executable, str(CRASH_ROLLBACK_PY), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        for sub in ("record-crash", "record-healthy", "status"):
            self.assertIn(sub, help_proc.stdout)

        bad = subprocess.run(
            [sys.executable, str(CRASH_ROLLBACK_PY), "status"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            keys = Path(td) / "keys"
            store.mkdir()
            keys.mkdir()
            st = subprocess.run(
                [sys.executable, str(CRASH_ROLLBACK_PY), "status", "--store", str(store), "--keys-dir", str(keys)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(st.returncode, 0)
            self.assertIn("no usable trusted keys", st.stderr)

    def test_spdx_zero_secrets_urls_and_zero_network_ast(self) -> None:
        all_files = [RV_SRC / name for name in RS_MODULES] + [DESIGN_MD, AB_POLICY_PY, CRASH_ROLLBACK_PY]
        for p in all_files:
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")
            low = txt.lower()
            for scheme in ("http://", "https://", "ftp://"):
                self.assertNotIn(scheme, low, f"URL scheme {scheme} in {p.name}")

        self_path = Path(__file__).resolve()
        for py_path in (AB_POLICY_PY, CRASH_ROLLBACK_PY, self_path):
            txt = py_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:120], f"missing SPDX in {py_path.name}")
            tree = ast.parse(txt, filename=str(py_path))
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
