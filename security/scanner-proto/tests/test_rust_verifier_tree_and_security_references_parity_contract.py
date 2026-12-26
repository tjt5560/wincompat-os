#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: security/rust-verifier/ (Cargo.toml, Cargo.lock, DESIGN.md,
fuzz/, tools/, tests/, src/, vendor/ vs docs/LICENSE_ALLOWLIST.md) and
docs/research/security-references.md offline parity, SPDX, and zero-network/PII hygiene.
"""

from __future__ import annotations

import ast
import py_compile
import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RV_ROOT = REPO_ROOT / "security/rust-verifier"

FIRST_PARTY_SPDX_FILES = (
    "docs/research/security-references.md",
    "security/rust-verifier/.cargo/config.toml",
    "security/rust-verifier/Cargo.toml",
    "security/rust-verifier/DESIGN.md",
    "security/rust-verifier/fuzz/Cargo.toml",
    "security/rust-verifier/fuzz/fuzz_targets/fuzz_manifest.rs",
    "security/rust-verifier/src/b64.rs",
    "security/rust-verifier/src/error.rs",
    "security/rust-verifier/src/json.rs",
    "security/rust-verifier/src/keys.rs",
    "security/rust-verifier/src/lib.rs",
    "security/rust-verifier/src/main.rs",
    "security/rust-verifier/src/manifest.rs",
    "security/rust-verifier/src/verify.rs",
    "security/rust-verifier/tests/bundle.rs",
    "security/rust-verifier/tests/cli.rs",
    "security/rust-verifier/tests/common/mod.rs",
    "security/rust-verifier/tests/parity.py",
    "security/rust-verifier/tests/test_rust_verifier_baremetal_strict_parity_contract.py",
    "security/rust-verifier/tools/stub_vendored_crate.py",
)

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
FORBIDDEN_RS_NET_RE = re.compile(r"\b(?:std::net|TcpStream|UdpSocket|reqwest|hyper|ureq)\b")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
CRATE_ROW_RE = re.compile(
    r"^\|\s*([A-Za-z0-9_-]+)\s*\|\s*([0-9]+\.[0-9]+\.[0-9]+[^|]*?)\s*\|\s*([^|]+?)\s*\|\s*([0-9a-f]{64})\s*\|"
)


class TestRustVerifierTreeAndSecurityReferencesParityContract(unittest.TestCase):
    def test_first_party_rust_verifier_and_security_references_spdx_links_and_hygiene(self) -> None:
        host_token = "/home/" + "box"
        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in FIRST_PARTY_SPDX_FILES:
                path = REPO_ROOT / rel
                self.assertTrue(path.is_file(), f"missing first-party file: {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertIn(
                    "SPDX-License-Identifier: MPL-2.0",
                    text[:512],
                    f"missing MPL-2.0 SPDX header in {rel}",
                )
                self.assertNotIn(host_token, text, f"host path leaked in {rel}")
                if rel.endswith(".rs"):
                    self.assertIsNone(
                        FORBIDDEN_RS_NET_RE.search(text),
                        f"outbound network token in {rel}",
                    )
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
                elif rel.endswith(".md"):
                    for target in MD_LINK_RE.findall(text):
                        if target.startswith(("http://", "https://", "mailto:")):
                            continue
                        resolved = (path.parent / target).resolve()
                        self.assertTrue(resolved.exists(), f"broken relative link in {rel}: {target}")

    def test_rust_verifier_vendor_crates_match_license_allowlist_and_cargo_locks(self) -> None:
        self.assertTrue((RV_ROOT / "Cargo.lock").is_file())
        self.assertTrue((RV_ROOT / "fuzz/Cargo.lock").is_file())

        cargo_cfg = (RV_ROOT / ".cargo/config.toml").read_text(encoding="utf-8")
        self.assertIn('replace-with = "vendored-sources"', cargo_cfg)
        self.assertIn('directory = "vendor"', cargo_cfg)

        allow_text = (REPO_ROOT / "docs/LICENSE_ALLOWLIST.md").read_text(encoding="utf-8")
        allow_crates: set[str] = set()
        for line in allow_text.splitlines():
            m = CRATE_ROW_RE.match(line)
            if m:
                allow_crates.add(f"{m.group(1)}-{m.group(2).strip()}")

        vendor_dirs = sorted(p for p in (RV_ROOT / "vendor").iterdir() if p.is_dir())
        self.assertEqual(len(vendor_dirs), 31)
        for vdir in vendor_dirs:
            self.assertTrue((vdir / "Cargo.toml").is_file(), f"missing Cargo.toml in {vdir.name}")
            self.assertTrue((vdir / ".cargo-checksum.json").is_file(), f"missing checksum in {vdir.name}")
            ct = (vdir / "Cargo.toml").read_text(encoding="utf-8")
            nm = re.search(r'^name\s*=\s*"([^"]+)"', ct, re.M)
            vm = re.search(r'^version\s*=\s*"([^"]+)"', ct, re.M)
            self.assertIsNotNone(nm)
            self.assertIsNotNone(vm)
            key = f"{nm.group(1)}-{vm.group(1)}"
            self.assertIn(key, allow_crates, f"vendored crate {key} missing from docs/LICENSE_ALLOWLIST.md")

    def test_rust_verifier_fuzz_corpus_forbid_unsafe_and_json_rs_byte_parity(self) -> None:
        corpus_files = sorted(p for p in (RV_ROOT / "fuzz/corpus/fuzz_manifest").iterdir() if p.is_file())
        self.assertGreaterEqual(len(corpus_files), 22)

        for entry in ("src/lib.rs", "src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (RV_ROOT / entry).read_text(encoding="utf-8"))

        for rs_file in sorted((RV_ROOT / "src").glob("*.rs")):
            scrubbed = rs_file.read_text(encoding="utf-8").replace("#![forbid(unsafe_code)]", "")
            self.assertIsNone(re.search(r"\bunsafe\b", scrubbed), f"unexpected unsafe token in {rs_file.name}")

        self.assertEqual(
            (RV_ROOT / "src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
