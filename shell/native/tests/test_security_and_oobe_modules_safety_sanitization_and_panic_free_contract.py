#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only static/functional safety contract for Shell security & OOBE modules.

Audits:
  - shell/native/src/security_panel.rs
  - shell/native/src/security_status.rs
  - shell/native/src/privacy_tray.rs
  - shell/native/src/oobe.rs
  - shell/native/src/setup_migration.rs

Locks:
  1. MPL-2.0 SPDX headers, zero unsafe blocks, zero shell-spawning Command::new
     calls, and zero .unwrap()/.expect()/panic!() outside #[cfg(test)].
  2. Explicit path validation, symlink/system-path/traversal/NUL rejection, and
     PII path scrubbing in security, privacy, OOBE, and setup-migration helpers.
  3. Zero external network/telemetry URLs, zero host-path/PII leaks, byte-identical
     json.rs parity with security/rust-verifier/src/json.rs, and zero PYTHONPATH=
     entries in testing/smoke/suite.toml.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

MODULES = (
    "shell/native/src/security_panel.rs",
    "shell/native/src/security_status.rs",
    "shell/native/src/privacy_tray.rs",
    "shell/native/src/oobe.rs",
    "shell/native/src/setup_migration.rs",
)

FORBIDDEN_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://", re.IGNORECASE)
SHELL_CMD_RE = re.compile(
    r'Command::new\s*\(\s*"(?:sh|bash|dash|zsh|ash|ksh|cmd|powershell|/bin/sh|/bin/bash)"\s*\)'
)
PANIC_RE = re.compile(r"(?:\.unwrap\s*\(|\.expect\s*\(|\bpanic!\s*\()")
UNSAFE_RE = re.compile(r"\bunsafe\b")

# Split forbidden host-path/PII tokens so this test never triggers self-scans.
FORBIDDEN_HOST_TOKENS = (
    "/" + "workspace/wincompat-os",
    "/" + "home/box",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)


def _strip_comments_and_prod_only(text: str) -> list[tuple[int, str]]:
    """Return (line_no, code_without_line_comments) before #[cfg(test)]."""
    prod: list[tuple[int, str]] = []
    in_block_comment = False
    for idx, raw_line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*#\[cfg\(test\)\]", raw_line):
            break
        line = raw_line
        if in_block_comment:
            end = line.find("*/")
            if end == -1:
                continue
            line = line[end + 2 :]
            in_block_comment = False
        while "/*" in line:
            start = line.find("/*")
            end = line.find("*/", start + 2)
            if end == -1:
                line = line[:start]
                in_block_comment = True
                break
            line = line[:start] + line[end + 2 :]
        code = line.split("//", 1)[0]
        prod.append((idx, code))
    return prod


class SecurityAndOobeSafetyContractTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_shell_cmd_and_panic_free_prod(self) -> None:
        total_prod_lines = 0
        for rel in MODULES:
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target module: {rel}")
            text = path.read_text(encoding="utf-8")
            first_line = text.splitlines()[0] if text.splitlines() else ""
            self.assertEqual(
                first_line.strip(),
                "// SPDX-License-Identifier: MPL-2.0",
                f"{rel} must start with MPL-2.0 SPDX header",
            )

            prod_lines = _strip_comments_and_prod_only(text)
            self.assertGreater(len(prod_lines), 100, f"{rel} production body unexpectedly small")
            total_prod_lines += len(prod_lines)

            unsafe_hits = [(n, ln.strip()) for n, ln in prod_lines if UNSAFE_RE.search(ln)]
            self.assertEqual(unsafe_hits, [], f"{rel} must contain zero unsafe blocks: {unsafe_hits}")

            shell_cmd_hits = [(n, ln.strip()) for n, ln in prod_lines if SHELL_CMD_RE.search(ln)]
            self.assertEqual(
                shell_cmd_hits,
                [],
                f"{rel} must not invoke a shell via Command::new: {shell_cmd_hits}",
            )

            any_cmd_hits = [(n, ln.strip()) for n, ln in prod_lines if "Command::new" in ln]
            self.assertEqual(
                any_cmd_hits,
                [],
                f"{rel} must not spawn subprocesses directly in production code: {any_cmd_hits}",
            )

            panic_hits = [(n, ln.strip()) for n, ln in prod_lines if PANIC_RE.search(ln)]
            self.assertEqual(
                panic_hits,
                [],
                f"{rel} must have zero .unwrap()/.expect()/panic!() in prod code: {panic_hits}",
            )

        self.assertGreater(total_prod_lines, 3500)

    def test_explicit_path_validation_sanitization_and_privacy_defaults(self) -> None:
        # setup_migration.rs: explicit user-path validation, symlink/system-path rejection,
        # filename validation, SHA-256 hex check, and PII path scrubbing.
        mig_prod = "\n".join(
            ln
            for _, ln in _strip_comments_and_prod_only(
                (ROOT / "shell/native/src/setup_migration.rs").read_text(encoding="utf-8")
            )
        )
        for required in (
            "fn scrub_user_path(",
            "fn has_symlink_ancestor(",
            "fn validate_safe_user_path(",
            "fn validate_source_filename(",
            "fn validate_safe_cli_path(",
            "fn is_hex_sha256(",
            "pub fn check_export_output_writable(",
            "Component::ParentDir",
            "'\\0'",
            "is_control()",
            "symlink_metadata",
            "is_symlink()",
            '"/dev/"',
            '"/proc/"',
            '"/sys/"',
            "create_new(true)",
            "O_NOFOLLOW_LOCAL",
        ):
            self.assertIn(
                required,
                mig_prod,
                f"setup_migration.rs missing required safety guard: {required}",
            )

        # oobe.rs: username validation, symlink/traversal/NUL guards, and privacy-off defaults.
        oobe_prod = "\n".join(
            ln
            for _, ln in _strip_comments_and_prod_only(
                (ROOT / "shell/native/src/oobe.rs").read_text(encoding="utf-8")
            )
        )
        for required in (
            "pub fn validate_local_username(",
            "fn has_symlink_ancestor(",
            "fn is_forbidden_oobe_path(",
            "all_data_sharing_off",
            "Component::ParentDir",
            "'\\0'",
            "symlink_metadata",
            "is_symlink()",
        ):
            self.assertIn(required, oobe_prod, f"oobe.rs missing required safety guard: {required}")

        # security_panel.rs and privacy_tray.rs: snapshot path safety (traversal, NUL, symlink, VFS).
        for rel in ("shell/native/src/security_panel.rs", "shell/native/src/privacy_tray.rs"):
            prod = "\n".join(
                ln for _, ln in _strip_comments_and_prod_only((ROOT / rel).read_text(encoding="utf-8"))
            )
            for required in (
                "fn is_safe_snapshot_path(",
                "Component::ParentDir",
                "'\\0'",
                "is_control()",
                "symlink_metadata",
                "is_symlink()",
            ):
                self.assertIn(required, prod, f"{rel} missing required snapshot path guard: {required}")

    def test_zero_network_urls_host_path_leaks_and_repo_guardrails(self) -> None:
        for rel in MODULES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            prod_text = "\n".join(ln for _, ln in _strip_comments_and_prod_only(text))
            urls = FORBIDDEN_URL_RE.findall(prod_text)
            self.assertEqual(urls, [], f"{rel} must not contain external URLs in prod code: {urls}")
            for tok in FORBIDDEN_HOST_TOKENS:
                self.assertNotIn(tok, text, f"{rel} must not leak host/PII path token {tok!r}")

        shell_json = (ROOT / "shell/native/src/json.rs").read_bytes()
        sec_json = (ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        self.assertEqual(
            shell_json,
            sec_json,
            "shell/native/src/json.rs must remain byte-identical to security/rust-verifier/src/json.rs",
        )

        suite_toml = (ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml, "suite.toml must keep zero PYTHONPATH= entries")


if __name__ == "__main__":
    unittest.main()
