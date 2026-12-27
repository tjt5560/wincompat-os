#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for the Phase 6/7 Live-USB WCOS System Check
pre-export preview model in shell/native/src/system_check.rs.

Verifies:
1. Per-subsystem pass/warn/fail badges in fixed deterministic order for all 6
   bare-metal subsystems: GPU, Wi-Fi/Ethernet, Audio, Storage, Input, ACPI,
   including fail-closed WARN fallback when a subsystem has zero reported items.
2. Explicit pre-export trust-notice acknowledgement state (fail-closed default
   Unacknowledged, Acknowledged, Declined) covering local PII scrubbing, local
   storage, and manual-only sharing.
3. Deterministic plain-language export summary gated fail-closed on
   pii_scrubbed + Acknowledged, with user-path scrubbing on report_path and
   subsystem notes, plus SystemCheckUiState::build_pre_export_preview gating.
4. Production-code safety invariants (zero unsafe, zero unwrap/expect/panic/
   split_at in production code), strict MPL-2.0 SPDX headers, zero network
   access, embedded Rust unit tests, and byte-for-byte json.rs parity.
"""

from __future__ import annotations

import ast
import filecmp
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SYSTEM_CHECK_RS = REPO / "shell" / "native" / "src" / "system_check.rs"
SHELL_JSON_RS = REPO / "shell" / "native" / "src" / "json.rs"
SEC_JSON_RS = REPO / "security" / "rust-verifier" / "src" / "json.rs"

FORBIDDEN_NET_PATTERNS = (
    r"\bstd::net\b",
    r"\breqwest\b",
    r"\bhyper\b",
    r"\bureq\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"https?://",
)
FORBIDDEN_PY_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}
FORBIDDEN_PROD_RUST_PATTERNS = (
    r"\bunsafe\b",
    r"\.unwrap\s*\(",
    r"\.expect\s*\(",
    r"\bpanic!\s*\(",
    r"\bunreachable!\s*\(",
    r"\btodo!\s*\(",
    r"\bunimplemented!\s*\(",
    r"\.split_at(?:_mut)?\s*\(",
)


def _split_prod_and_tests(src: str) -> tuple[str, str]:
    marker = "#[cfg(test)]"
    idx = src.find(marker)
    if idx == -1:
        return src, ""
    return src[:idx], src[idx:]


class SystemCheckPreExportPreviewContractTest(unittest.TestCase):
    def test_01_six_subsystem_badges_and_deterministic_classification(self) -> None:
        prod, _ = _split_prod_and_tests(SYSTEM_CHECK_RS.read_text(encoding="utf-8"))
        for tok in (
            "pub enum HardwareSubsystem",
            "pub const ALL: [Self; 6]",
            'Self::Gpu => "GPU"',
            'Self::Network => "Wi-Fi/Ethernet"',
            'Self::Audio => "Audio"',
            'Self::Storage => "Storage"',
            'Self::Input => "Input"',
            'Self::Acpi => "ACPI"',
            "pub fn classify_item(item: &SystemCheckItem) -> Option<Self>",
            "pub struct SubsystemBadge",
            "pub fn badge_for(&self, subsystem: HardwareSubsystem) -> Option<&SubsystemBadge>",
            "No checks reported for this subsystem.",
        ):
            self.assertIn(tok, prod, f"missing subsystem preview token: {tok}")

    def test_02_fail_closed_trust_notice_ack_and_plain_language_export_summary(self) -> None:
        prod, _ = _split_prod_and_tests(SYSTEM_CHECK_RS.read_text(encoding="utf-8"))
        for tok in (
            "pub const PRE_EXPORT_TRUST_NOTICE_TITLE:",
            "pub const PRE_EXPORT_TRUST_POINTS: [&str; 3]",
            "scrubbed locally",
            "stored locally",
            "manual only",
            "pub enum ExportTrustAckState",
            "#[default]\n    Unacknowledged,",
            "Acknowledged,",
            "Declined,",
            "pub struct PreExportPreview",
            "pub fn from_summary(summary: &SystemCheckSummary) -> Result<Self, String>",
            "pub fn acknowledge_trust_notice(&mut self)",
            "pub fn decline_trust_notice(&mut self)",
            "pub fn reset_trust_notice(&mut self)",
            "pub fn can_export(&self) -> bool",
            "pub fn render_plain_language_export_summary(&self) -> Result<String, String>",
            "WCOS System Check — Pre-Export Summary",
            "Private data scrubbed locally; stored locally; manual share only (100% offline).",
            "text::scrub_user_path(",
            "pub fn build_pre_export_preview(&self) -> Result<PreExportPreview, String>",
        ):
            self.assertIn(tok, prod, f"missing trust-ack / export summary token: {tok}")

    def test_03_production_safety_embedded_tests_spdx_zero_network_and_json_parity(self) -> None:
        raw = SYSTEM_CHECK_RS.read_text(encoding="utf-8")
        prod, tests = _split_prod_and_tests(raw)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(raw.splitlines()[:5]))

        prod_code = "\n".join(
            line for line in prod.splitlines() if not line.lstrip().startswith("//")
        )
        for pat in FORBIDDEN_PROD_RUST_PATTERNS:
            self.assertIsNone(
                re.search(pat, prod_code),
                f"forbidden production Rust pattern {pat} found in system_check.rs",
            )
        for pat in FORBIDDEN_NET_PATTERNS:
            self.assertIsNone(
                re.search(pat, raw),
                f"forbidden network pattern {pat} found in system_check.rs",
            )

        for test_fn in (
            "fn pre_export_preview_aggregates_six_subsystem_badges_and_scrubs_paths(",
            "fn pre_export_trust_notice_is_fail_closed_and_renders_deterministic_summary(",
            "fn pre_export_preview_warns_fail_closed_for_missing_subsystems_and_blocks_unconfirmed_ui(",
        ):
            self.assertIn(test_fn, tests, f"missing embedded Rust unit test: {test_fn}")

        self.assertTrue(
            filecmp.cmp(SHELL_JSON_RS, SEC_JSON_RS, shallow=False),
            "shell/native/src/json.rs drifted from security/rust-verifier/src/json.rs",
        )

        self_src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(self_src.splitlines()[:5]))
        tree = ast.parse(self_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
