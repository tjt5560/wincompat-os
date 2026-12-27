#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract for the host-testable WCOS System Check window view model."""

from __future__ import annotations

import ast
import filecmp
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
VIEW = REPO / "shell/native/src/system_check_view.rs"
LIB = REPO / "shell/native/src/lib.rs"


def production() -> str:
    return VIEW.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def function_body(src: str, signature: str) -> str:
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    raise AssertionError(f"unterminated function: {signature}")


class SystemCheckViewSafetyContractTest(unittest.TestCase):
    def test_01_library_exposes_view_model_using_pre_export_preview(self) -> None:
        lib = LIB.read_text(encoding="utf-8")
        self.assertIn('#[path = "system_check_view.rs"]\npub mod system_check_view;', lib)
        prod = production()
        self.assertIn("use crate::system_check::{", prod)
        self.assertIn("PreExportPreview", prod)
        self.assertIn("pub struct SystemCheckViewModel", prod)
        self.assertIn("preview: Option<PreExportPreview>", prod)
        snapshot = function_body(prod, "pub fn snapshot(")
        self.assertIn("HardwareSubsystem::ALL", snapshot)
        self.assertIn("preview.badge_for(subsystem)", snapshot)
        self.assertIn("accessible_name", snapshot)
        self.assertIn("PRE_EXPORT_TRUST_POINTS", snapshot)
        self.assertIn("CheckVerdict::Warn", snapshot)

    def test_02_export_requires_explicit_acknowledgement(self) -> None:
        prod = production()
        gate = function_body(prod, "fn export_disabled_reason(")
        for token in (
            "ExportTrustAckState::Unacknowledged",
            "ExportTrustAckState::Declined",
            "ExportTrustAckState::Acknowledged",
            "preview.can_export()",
            "!preview.pii_scrubbed",
            "self.closed",
        ):
            self.assertIn(token, gate)
        dispatch = function_body(prod, "pub fn dispatch(")
        export = dispatch.split("SystemCheckViewEvent::Export =>", 1)[1]
        export = export.split("SystemCheckViewEvent::AcknowledgeTrustNotice", 1)[0]
        self.assertLess(
            export.index("self.export_disabled_reason()"),
            export.index("preview.render_plain_language_export_summary()"),
        )
        self.assertIn("self.exported_summary = None", dispatch)

    def test_03_loading_requires_consent_and_resets_previous_report(self) -> None:
        prod = production()
        consent = function_body(prod, "fn require_consent(")
        self.assertIn("SystemCheckConsentStage::Confirmed", consent)
        for name, loader in (
            ("load_summary", "PreExportPreview::from_summary"),
            ("load_json", "parse_system_check_report_json"),
            ("load_file", "load_report_from_path"),
        ):
            body = function_body(prod, f"pub fn {name}(")
            self.assertLess(body.index("require_consent(consent)"), body.index(loader))
            self.assertIn("self.replace_report(result)", body)
        replace = function_body(prod, "fn replace_report(")
        self.assertLess(replace.index("self.clear_report()"), replace.index("match result"))
        self.assertIn("ui.running", function_body(prod, "pub fn load_from_ui("))

    def test_04_safe_offline_code_and_embedded_tests(self) -> None:
        raw = VIEW.read_text(encoding="utf-8")
        prod, tests = raw.split("#[cfg(test)]", 1)
        code = "\n".join(
            line for line in prod.splitlines() if not line.lstrip().startswith("//")
        )
        for pattern in (
            r"\bunsafe\b",
            r"\.unwrap\s*\(",
            r"\.expect\s*\(",
            r"\b(?:panic|unreachable|todo|unimplemented)!\s*\(",
            r"\.split_at(?:_mut)?\s*\(",
            r"\bstd::net\b",
            r"\bstd::process\b",
            r"\bfs::(?:write|remove_file|remove_dir_all)\b",
            r"\bgtk4?\b",
            r"https?://",
        ):
            self.assertIsNone(re.search(pattern, code), pattern)
        for name in (
            "view_shows_six_badges_trust_notice_and_scrubbed_location",
            "export_requires_acknowledgement_and_revocation_disables_it",
            "reloading_and_failed_loads_clear_previous_acknowledgement",
            "consent_is_required_and_closing_clears_the_view",
            "missing_subsystems_warn_and_keyboard_selection_is_bounded",
            "local_file_loads_only_after_confirmation",
        ):
            self.assertIn(f"fn {name}(", tests)
        self.assertTrue(
            filecmp.cmp(
                REPO / "shell/native/src/json.rs",
                REPO / "security/rust-verifier/src/json.rs",
                shallow=False,
            )
        )

    def test_05_licenses_and_offline_test_imports(self) -> None:
        for path in (VIEW, LIB, Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
