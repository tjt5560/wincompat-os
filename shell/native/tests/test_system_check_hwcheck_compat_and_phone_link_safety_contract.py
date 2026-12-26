#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only safety contract for Shell system_check, hwcheck, install_handoff,
compat, compat_report, and phone_link_ui modules.

Audits:
  - shell/native/src/system_check.rs
  - shell/native/src/hwcheck.rs
  - shell/native/src/install_handoff.rs
  - shell/native/src/compat.rs
  - shell/native/src/compat_report.rs
  - shell/native/src/phone_link_ui.rs

Locks:
  1. MPL-2.0 SPDX headers, zero unsafe blocks, zero Command::new shell/subprocess
     spawns, zero .expect()/panic!() outside #[cfg(test)], zero .unwrap() in
     the 5 clean modules, and strict ceiling + audited-pattern lock on the 10
     existing UTF-8/banner .unwrap() sites in compat_report.rs.
  2. Explicit path/input validation, symlink/system-path/traversal/NUL rejection,
     and PII/host-path scrubbing across all 6 modules.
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
    "shell/native/src/system_check.rs",
    "shell/native/src/hwcheck.rs",
    "shell/native/src/install_handoff.rs",
    "shell/native/src/compat.rs",
    "shell/native/src/compat_report.rs",
    "shell/native/src/phone_link_ui.rs",
)

STRICT_ZERO_UNWRAP_MODULES = (
    "shell/native/src/system_check.rs",
    "shell/native/src/hwcheck.rs",
    "shell/native/src/install_handoff.rs",
    "shell/native/src/compat.rs",
    "shell/native/src/phone_link_ui.rs",
)

FORBIDDEN_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://", re.IGNORECASE)
UNSAFE_RE = re.compile(r"\bunsafe\b")
EXPECT_OR_PANIC_RE = re.compile(r"(?:\.expect\s*\(|\bpanic!\s*\()")
UNWRAP_RE = re.compile(r"\.unwrap\s*\(")
AUDITED_COMPAT_REPORT_UNWRAP_RE = re.compile(
    r"(?:chars\(\)\.next\(\)\.unwrap\(\)|report_path_recovery_banner\(&ReportPathStatus::[A-Za-z0-9_().,:\s]+\)\.unwrap\(\))"
)

# Split forbidden host-path tokens so this test never triggers self-scans.
FORBIDDEN_HOST_TOKENS = (
    "/" + "workspace/wincompat-os",
    "/" + "home/box",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)


def _strip_comments_and_prod_only(text: str) -> list[tuple[int, str]]:
    """Return (line_no, code_without_comments) before #[cfg(test)]."""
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


class SystemCheckHwcheckCompatAndPhoneLinkSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_cmd_and_panic_free_invariants(self) -> None:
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
            self.assertGreater(len(prod_lines), 300, f"{rel} production body unexpectedly small")
            total_prod_lines += len(prod_lines)

            unsafe_hits = [(n, ln.strip()) for n, ln in prod_lines if UNSAFE_RE.search(ln)]
            self.assertEqual(unsafe_hits, [], f"{rel} must contain zero unsafe blocks: {unsafe_hits}")

            cmd_hits = [(n, ln.strip()) for n, ln in prod_lines if "Command::new" in ln]
            self.assertEqual(
                cmd_hits,
                [],
                f"{rel} must not invoke Command::new directly in prod code: {cmd_hits}",
            )

            exp_panic = [(n, ln.strip()) for n, ln in prod_lines if EXPECT_OR_PANIC_RE.search(ln)]
            self.assertEqual(
                exp_panic,
                [],
                f"{rel} must contain zero .expect()/panic!() in prod code: {exp_panic}",
            )

            unwrap_hits = [(n, ln.strip()) for n, ln in prod_lines if UNWRAP_RE.search(ln)]
            if rel in STRICT_ZERO_UNWRAP_MODULES:
                self.assertEqual(
                    unwrap_hits,
                    [],
                    f"{rel} must contain zero .unwrap() in prod code: {unwrap_hits}",
                )
            else:
                # compat_report.rs has 10 audited non-I/O .unwrap() sites (7 UTF-8 loop
                # chars().next().unwrap() and 3 non-Ready recovery banner lookups); lock
                # strict ceiling and pattern so zero new .unwrap() sites can ever enter.
                self.assertLessEqual(
                    len(unwrap_hits),
                    10,
                    f"{rel} .unwrap() count regressed above audited baseline (10): {unwrap_hits}",
                )
                for line_no, code in unwrap_hits:
                    self.assertRegex(
                        code,
                        AUDITED_COMPAT_REPORT_UNWRAP_RE,
                        f"{rel}:{line_no} introduced unaudited .unwrap(): {code}",
                    )

        self.assertGreater(total_prod_lines, 3800)

    def test_explicit_path_input_sanitization_and_pii_scrubbing(self) -> None:
        required_by_module = {
            "shell/native/src/system_check.rs": (
                "fn has_symlink_ancestor(",
                "fn validate_safe_local_path(",
                "pub fn authorized_system_check_argv(",
                "pub fn privacy_confirmation_prompt(",
                "Component::ParentDir",
                "'\\0'",
                "symlink_metadata",
                "is_symlink()",
                '"/dev/"',
                '"/proc/"',
                '"/sys/"',
                "O_NOFOLLOW_LOCAL",
            ),
            "shell/native/src/hwcheck.rs": (
                "fn is_safe_hwcheck_path(",
                "Component::ParentDir",
                "'\\0'",
                '"/dev/"',
                '"/proc/"',
                '"/sys/"',
                "scrub_user_path",
                "MAX_HWCHECK_BYTES",
            ),
            "shell/native/src/install_handoff.rs": (
                "fn is_forbidden_system_path(",
                "fn save_answer_atomic(",
                "fn json_escape(",
                "Component::ParentDir",
                "'\\0'",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/compat.rs": (
                "fn valid_wm_class(",
                "fn valid_mime_type(",
                "fn optional_clean_note(",
                "fn load_records_from_file(",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/compat_report.rs": (
                "fn redact_emails(",
                "fn redact_unix_paths(",
                "fn redact_windows_paths(",
                "fn redact_tokens_and_addrs(",
                "fn redact_local_user_tokens(",
                "fn has_disallowed_path_component(",
                "fn has_symlink_ancestor(",
                "fn is_forbidden_system_path(",
                "pub fn save_report_opt_in(",
                "Component::ParentDir",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/phone_link_ui.rs": (
                "pub fn is_lan_only_bind_address(",
                "fn is_safe_abs_local_path(",
                "fn validate_device_id(",
                "fn has_symlink_ancestor_phone_link(",
                "fn is_safe_phone_link_path(",
                "Component::ParentDir",
                "'\\0'",
                "symlink_metadata",
                "is_symlink()",
            ),
        }

        for rel, needles in required_by_module.items():
            prod = "\n".join(
                ln for _, ln in _strip_comments_and_prod_only((ROOT / rel).read_text(encoding="utf-8"))
            )
            for needle in needles:
                self.assertIn(needle, prod, f"{rel} missing required safety/scrubbing guard: {needle}")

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
