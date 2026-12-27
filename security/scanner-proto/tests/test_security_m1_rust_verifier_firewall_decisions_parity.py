#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity test verifying security/M1_SPEC.md,
security/firewall/guest/README.md, security/rust-verifier/DESIGN.md, and
docs/decisions/D-0030..D-0033 against security/rust-verifier/,
security/firewall/guest/, and security/scanner-proto/.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
FW_DIR = REPO_ROOT / "security" / "firewall"
FW_GUEST_DIR = FW_DIR / "guest"
RUST_DIR = REPO_ROOT / "security" / "rust-verifier"

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import definitions  # noqa: E402
import wcos_broker  # noqa: E402
import wcos_dbus  # noqa: E402

M1_SPEC = REPO_ROOT / "security" / "M1_SPEC.md"
FW_GUEST_README = FW_GUEST_DIR / "README.md"
RUST_DESIGN = RUST_DIR / "DESIGN.md"
DECISION_DOCS = [
    REPO_ROOT / "docs" / "decisions" / "D-0030-rust-approved.md",
    REPO_ROOT / "docs" / "decisions" / "D-0031-rust-vendoring-and-corpora.md",
    REPO_ROOT / "docs" / "decisions" / "D-0032-verifier-verdicts-broker-store.md",
    REPO_ROOT / "docs" / "decisions" / "D-0033-verifier-exit-codes.md",
]
ALL_DOCS = [M1_SPEC, FW_GUEST_README, RUST_DESIGN] + DECISION_DOCS

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "ftplib", "smtplib"}
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _rust_production_source(text: str) -> str:
    """Exclude only top-level #[cfg(test)] modules; keep all production code."""
    pattern = re.compile(r"(?m)^#\[cfg\(test\)\]\nmod [A-Za-z_][A-Za-z0-9_]* \{")
    out = []
    pos = 0
    while True:
        m = pattern.search(text, pos)
        if not m:
            out.append(text[pos:])
            return "".join(out)
        out.append(text[pos:m.start()])
        i = m.end()
        depth = 1
        while i < len(text) and depth:
            if text.startswith("//", i):
                end = text.find("\n", i)
                i = len(text) if end < 0 else end + 1
                continue
            if text.startswith("/*", i):
                nesting = 1
                i += 2
                while i < len(text) and nesting:
                    if text.startswith("/*", i):
                        nesting += 1
                        i += 2
                    elif text.startswith("*/", i):
                        nesting -= 1
                        i += 2
                    else:
                        i += 1
                continue
            raw = re.match(r'(?:b|c)?r(#*)"', text[i:]) if text[i] in "bcr" else None
            if raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                terminator = '"' + raw.group(1)
                end = text.find(terminator, i + raw.end())
                if end < 0:
                    raise AssertionError("unterminated raw string in Rust test module")
                i = end + len(terminator)
                continue
            if text[i] == '"':
                i += 1
                while i < len(text) and text[i] != '"':
                    i += 2 if text[i] == "\\" else 1
                i += 1
                continue
            if text[i] == "'":
                char = re.match(r"'(?:\\(?:u\{[0-9A-Fa-f]+\}|x[0-9A-Fa-f]{2}|.)|[^\\'\n])'", text[i:])
                if char:
                    i += char.end()
                    continue
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        if depth:
            raise AssertionError("unterminated Rust test module")
        pos = i


class SecurityM1RustVerifierFirewallDecisionsParityTests(unittest.TestCase):
    def test_security_m1_spec_and_deliverables_parity(self) -> None:
        doc = M1_SPEC.read_text(encoding="utf-8")
        for token in (
            "Secure Boot",
            "on-demand scanner",
            "quarantine",
            "nftables",
            "fail-closed",
            "D-Bus",
            "YARA",
            "SHA-256",
            "ClamAV deferred",
            "deny inbound, allow outbound",
            "no malware-lab budget",
            "anonymous update checks",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in security/M1_SPEC.md")

        self.assertEqual(wcos_broker.ENGINES, {"yara", "sha256"})
        self.assertEqual(wcos_dbus.NAME, "org.wcos.Security1")
        self.assertTrue(hasattr(definitions, "RustVerifier"))
        for fuzz_file in ("fuzz_archive.py", "fuzz_ipc.py", "fuzz_manifest.py", "fuzz_rules.py"):
            self.assertTrue((PROTO_DIR / "tests" / fuzz_file).is_file(), f"Missing {fuzz_file}")

    def test_firewall_guest_readme_and_probe_layout_parity(self) -> None:
        doc = FW_GUEST_README.read_text(encoding="utf-8")
        for token in (
            "boot.qemu.fwcheck",
            "FWCHECK-DONE",
            "EXPECTED_PASSED",
            "WCOS_KERNEL",
            "WCOS_FW_STAGE",
            "WCOS_FW_WORK",
            "53 passed, 0 failed, 0 skipped",
            "cgroup2_fs.py --probe",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in firewall/guest/README.md")

        for rel in (
            "init",
            "fwprobe.c",
            "gen.sh",
            "build.sh",
            "preflight.sh",
            "boot.sh",
            "parse-result.sh",
            "common.sh",
            "tests/test_guest_build.sh",
        ):
            self.assertTrue((FW_GUEST_DIR / rel).is_file(), f"Missing firewall guest file: {rel}")

        for pol in ("allow.toml", "deny.toml", "denyunset.toml", "wsallow.toml", "wstest.toml", "bad.toml"):
            self.assertTrue((FW_GUEST_DIR / "policies" / pol).is_file(), f"Missing policy: {pol}")

        deny_cfg = tomllib.loads((FW_GUEST_DIR / "policies" / "deny.toml").read_text(encoding="utf-8"))
        self.assertEqual(deny_cfg["unlisted_apps"], "deny")
        denyunset_cfg = tomllib.loads((FW_GUEST_DIR / "policies" / "denyunset.toml").read_text(encoding="utf-8"))
        self.assertNotIn("unlisted_apps", denyunset_cfg)

        common_sh = (FW_GUEST_DIR / "common.sh").read_text(encoding="utf-8")
        self.assertIn("EXPECTED_PASSED=53", common_sh)
        self.assertIn("WCOS_FW_WORK", common_sh)
        self.assertIn("kernel/boot/work/bzImage-wcos", common_sh)

        boot_sh = (FW_GUEST_DIR / "boot.sh").read_text(encoding="utf-8")
        parse_sh = (FW_GUEST_DIR / "parse-result.sh").read_text(encoding="utf-8")
        self.assertIn("qemu-system", boot_sh)
        self.assertIn("FWCHECK-DONE", parse_sh)
        self.assertTrue((FW_DIR / "tests" / "cgroup2_fs.py").is_file())

    def test_rust_verifier_design_and_crate_parity(self) -> None:
        doc = RUST_DESIGN.read_text(encoding="utf-8")
        for token in (
            "wcos-verify",
            "WCOS-DEFS-MANIFEST-v1\\0",
            "wcos-sig-v1",
            "O_DIRECTORY|O_NOFOLLOW",
            "definitions.RustVerifier",
            "verifier_unavailable",
            "verifier_disagree",
            "test_rust_verifier_backend.py",
            "stub_vendored_crate.py",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in rust-verifier/DESIGN.md")

        cargo = tomllib.loads((RUST_DIR / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo["package"]["name"], "wcos-verify")
        self.assertEqual(cargo["package"]["license"], "MPL-2.0")
        self.assertIs(cargo["package"]["publish"], False)
        self.assertIs(cargo["profile"]["release"]["overflow-checks"], True)
        self.assertEqual(set(cargo["dependencies"].keys()), {"ed25519-dalek", "sha2", "libc"})

        for rs in ("lib.rs", "main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (RUST_DIR / "src" / rs).read_text(encoding="utf-8"))

        err_rs = (RUST_DIR / "src" / "error.rs").read_text(encoding="utf-8")
        for code in (
            "bad_signature_file",
            "unknown_key",
            "bad_signature",
            "bad_manifest",
            "unsupported_engine",
            "rollback",
            "expired",
            "not_yet_valid",
            "clock",
            "file_mismatch",
            "corrupt",
            "io",
        ):
            self.assertIn(f'"{code}"', err_rs, f"Missing error code {code!r} in error.rs")

        verify_rs = (RUST_DIR / "src" / "verify.rs").read_text(encoding="utf-8")
        self.assertIn("O_DIRECTORY", verify_rs)
        self.assertIn("O_NOFOLLOW", verify_rs)

        defs_src = (PROTO_DIR / "definitions.py").read_text(encoding="utf-8")
        self.assertIn("class RustVerifier", defs_src)
        self.assertIn("verifier_unavailable", defs_src)
        self.assertIn("verifier_disagree", defs_src)

        self.assertTrue((PROTO_DIR / "tests" / "test_rust_verifier_backend.py").is_file())
        self.assertTrue((RUST_DIR / "tests" / "parity.py").is_file())
        self.assertTrue((RUST_DIR / "tools" / "stub_vendored_crate.py").is_file())

    def test_decisions_d0030_to_d0033_parity(self) -> None:
        expected_owners = {
            "D-0030-rust-approved.md": "tjt5560",
            "D-0031-rust-vendoring-and-corpora.md": "Coordinator",
            "D-0032-verifier-verdicts-broker-store.md": "Coordinator",
            "D-0033-verifier-exit-codes.md": "Coordinator",
        }
        for doc in DECISION_DOCS:
            text = doc.read_text(encoding="utf-8")
            self.assertIn("- status: accepted", text, f"Not accepted: {doc.name}")
            self.assertIn(f"- owner: {expected_owners[doc.name]}", text, f"Owner mismatch: {doc.name}")

        # D-0031: vendoring & corpus <= 1 MB.
        self.assertTrue((RUST_DIR / "vendor").is_dir())
        self.assertTrue((REPO_ROOT / "docs" / "LICENSE_ALLOWLIST.md").is_file())
        corpus_dir = RUST_DIR / "fuzz" / "corpus"
        if corpus_dir.is_dir():
            for sample in corpus_dir.rglob("*"):
                if sample.is_file():
                    self.assertLessEqual(
                        sample.stat().st_size,
                        1 << 20,
                        f"Fuzz corpus sample exceeds 1 MiB (D-0031): {sample}",
                    )

        # D-0032: verifier returns verdicts only (no filesystem writes in src/*.rs); broker keeps A/B store.
        # Unit-test modules create temporary fixtures and are excluded from production builds.
        sample = (
            "fn before() {}\n#[cfg(test)]\nmod tests {\n"
            + 'let a = "}"; /* } */ fs::write(a, b);\n'
            + "}\nfn after() { fs::write(a, b); }\n"
        )
        filtered = _rust_production_source(sample)
        self.assertEqual(filtered.count("fs::write"), 1)
        self.assertIn("fn before()", filtered)
        self.assertIn("fn after()", filtered)
        for rs_file in sorted((RUST_DIR / "src").glob("*.rs")):
            rs_text = _rust_production_source(rs_file.read_text(encoding="utf-8"))
            for forbidden_write in ("fs::write", "create_dir", "remove_file", "remove_dir"):
                self.assertNotIn(forbidden_write, rs_text, f"Write API {forbidden_write} in {rs_file.name}")
        self.assertTrue(hasattr(definitions, "DefinitionStore"))

        # D-0033: CLI exit codes 0 (verified), 1 (rejected), 2 (usage/internal error).
        main_rs = (RUST_DIR / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("Exit 0:", main_rs)
        self.assertIn("Exit 1:", main_rs)
        self.assertIn("Exit 2:", main_rs)
        self.assertIn("ExitCode::from(1)", main_rs)
        self.assertIn("ExitCode::from(2)", main_rs)
        err_rs = (RUST_DIR / "src" / "error.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn is_operational", err_rs)

    def test_docs_relative_links_and_zero_network_imports(self) -> None:
        for doc in ALL_DOCS:
            text = doc.read_text(encoding="utf-8")
            for raw_target in MD_LINK_RE.findall(text):
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel = raw_target.split("#", 1)[0].strip()
                if not rel:
                    continue
                resolved = (doc.parent / rel).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link {raw_target!r} in {doc.relative_to(REPO_ROOT)}",
                )

        checked_py = [
            Path(__file__).resolve(),
            PROTO_DIR / "definitions.py",
            RUST_DIR / "tests" / "parity.py",
            RUST_DIR / "tools" / "stub_vendored_crate.py",
            FW_DIR / "tests" / "cgroup2_fs.py",
        ]
        for py_file in checked_py:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Network import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Network import {node.module} in {py_file.name}")


if __name__ == "__main__":
    unittest.main()
