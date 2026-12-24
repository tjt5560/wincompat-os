#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6: optional-AI boundary (D-0013..D-0028 & LOCAL_MODELS.md) shell parity tests.

Host-only, offline, zero-network verification that:
1. Decisions `D-0013` through `D-0028` and `docs/research/LOCAL_MODELS.md` all exist, are
   accepted, and preserve the optional, off-by-default, never-pre-selected, no-Windows-app-access
   AI boundary rules.
2. `shell/native/src/`, `shell/native/Cargo.toml`, and `shell/session/wcos-desktop-session`
   ship zero bundled AI runtimes, assistant panels, inference crates, or Windows-app AI hooks
   (D-0013, D-0016, D-0021, D-0023).
3. `shell/native/src/settings.rs` and `start.rs` keep Settings and Start search strictly
   local-only and free of AI keys or pre-selected opt-ins (`show_recommended: false`,
   `search_provider: SearchProvider::None`).
4. `shell/native/src/oobe.rs` and `install_handoff.rs` keep First-Boot OOBE and the
   Live-Session Install wizard strictly offline with all data-sharing switches off by default
   and zero pre-selected AI or optional packages (D-0014, D-0016, D-0019).
5. Static AST checks confirm zero network imports in this test module and zero remote URL
   schemes in the inspected offline Shell settings/OOBE/install-handoff production code.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
DECISIONS_DIR = REPO / "docs" / "decisions"
LOCAL_MODELS_DOC = REPO / "docs" / "research" / "LOCAL_MODELS.md"
SHELL_SRC = REPO / "shell" / "native" / "src"
SHELL_CARGO = REPO / "shell" / "native" / "Cargo.toml"
SESSION_SCRIPT = REPO / "shell" / "session" / "wcos-desktop-session"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "socket",
    "requests",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
    "aiohttp",
    "httpx",
}

EXPECTED_DECISIONS = (
    ("D-0013", "D-0013-local-ai-optional-package.md", ("not part of the base install", "off by default", "trust notice")),
    ("D-0014", "D-0014-installer-recommends-optional-packages.md", ("never pre-selected", "nothing sent off the PC")),
    ("D-0015", "D-0015-friendly-assistant-interface.md", ("friendly, built-in interface", "clear on, off and pause controls")),
    ("D-0016", "D-0016-live-usb-ai-off-by-default.md", ("AI model is off by default when the live USB boots",)),
    ("D-0017", "D-0017-ai-addon-sysext-format.md", ("systemd system extension (sysext)",)),
    ("D-0018", "D-0018-ai-addon-data-partition.md", ("shared data partition outside the A/B slots",)),
    ("D-0019", "D-0019-ai-addon-first-run-page.md", ("first-run page after first boot", "nothing pre-selected")),
    ("D-0020", "D-0020-ai-addon-vault-encryption.md", ("Per-user vault encryption",)),
    ("D-0021", "D-0021-ai-addon-distribution.md", ("stay off the main ISO", "separate add-on image")),
    ("D-0022", "D-0022-ai-addon-models-and-licences.md", ("One model per tier", "MIT/Apache-only")),
    ("D-0023", "D-0023-ai-addon-no-windows-app-access.md", ("no access", "no exceptions")),
    ("D-0024", "D-0024-ai-addon-assistant-or-memory-only.md", ("assistant-only and memory-only",)),
    ("D-0025", "D-0025-ai-addon-notes-retention-backup.md", ("kept until the user deletes them", "encrypted only")),
    ("D-0026", "D-0026-ai-addon-signing-key.md", ("separate signing key",)),
    ("D-0027", "D-0027-ai-low-tier-memory-only-trial.md", ("memory-only search", "no local model")),
    ("D-0028", "D-0028-ai-top-tier-model-open.md", ("top-tier model choice stays open",)),
)

FORBIDDEN_SHELL_AI_TOKENS = (
    "llama.cpp",
    "llama_cpp",
    "gguf",
    "copilot",
    "ai_assistant",
    "ai_memory",
    "ai_vault",
    "ai_model",
    "wcos-ai",
    "org.wcos.ai",
)

FORBIDDEN_CARGO_CRATES = (
    "reqwest",
    "hyper",
    "ort",
    "candle",
    "llama",
    "openai",
)


class TestOptionalAiBoundaryAndDefaultsParity(unittest.TestCase):
    def test_d0013_to_d0028_decisions_and_local_models_doc_parity(self) -> None:
        self.assertTrue(LOCAL_MODELS_DOC.is_file(), "docs/research/LOCAL_MODELS.md must exist")
        local_models = LOCAL_MODELS_DOC.read_text(encoding="utf-8")
        for marker in (
            "optional, off-by-default AI memory",
            "llama.cpp",
            "nothing AI is installed on the default path",
            "separate unticked cards",
            '"Install" and "Skip" equal in weight',
        ):
            self.assertIn(marker, local_models, f"LOCAL_MODELS.md missing boundary rule: {marker!r}")

        for dec_id, filename, markers in EXPECTED_DECISIONS:
            path = DECISIONS_DIR / filename
            self.assertTrue(path.is_file(), f"missing decision file {filename}")
            text = path.read_text(encoding="utf-8")
            self.assertIn(f"- id: {dec_id}", text, f"{filename} missing id header")
            self.assertIn("- status: accepted", text, f"{filename} must be accepted")
            for marker in markers:
                self.assertIn(marker, text, f"{filename} missing boundary invariant: {marker!r}")

    def test_shell_codebase_has_no_bundled_ai_or_windows_app_ai_hooks(self) -> None:
        rs_files = sorted(SHELL_SRC.rglob("*.rs"))
        self.assertGreater(len(rs_files), 10, "expected native Shell Rust sources under shell/native/src/")

        for path in (*rs_files, SESSION_SCRIPT):
            low = path.read_text(encoding="utf-8").lower()
            for token in FORBIDDEN_SHELL_AI_TOKENS:
                self.assertNotIn(
                    token,
                    low,
                    f"optional-AI boundary violation: {token!r} found in {path.relative_to(REPO)}",
                )

        cargo_low = SHELL_CARGO.read_text(encoding="utf-8").lower()
        for crate in FORBIDDEN_CARGO_CRATES:
            self.assertNotRegex(
                cargo_low,
                rf"(?m)^\s*{re.escape(crate)}[\w-]*\s*=",
                f"shell/native/Cargo.toml must not depend on AI/network crate {crate!r}",
            )

    def test_settings_and_start_search_defaults_exclude_ai_and_preselected_optins(self) -> None:
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")

        struct_match = re.search(
            r"pub struct Settings\s*\{(?P<body>.*?)\n\}",
            settings_rs,
            re.DOTALL,
        )
        self.assertIsNotNone(struct_match, "settings.rs must define pub struct Settings")
        fields = re.findall(r"pub\s+([a-z0-9_]+)\s*:", struct_match.group("body"))
        self.assertEqual(
            fields,
            [
                "taskbar",
                "theme",
                "pinned",
                "reduce_motion",
                "combine_buttons",
                "show_recommended",
                "hide_recent_files",
                "search_provider",
                "wallpaper",
                "clipboard_retention",
                "night_light",
                "night_light_kelvin",
                "night_light_schedule",
                "auto_dark_theme",
                "do_not_disturb",
            ],
            "Settings struct must stay free of bundled AI toggles",
        )

        for default_token in (
            "show_recommended: false,",
            "hide_recent_files: false,",
            "search_provider: SearchProvider::None,",
        ):
            self.assertIn(default_token, settings_rs, f"settings.rs missing safe default: {default_token}")

        # Start search uses SearchProvider::None by default (local-only, no AI assistant hook).
        self.assertIn("search_provider: Rc<RefCell<SearchProvider>>,", start_rs)
        self.assertIn("let Some(url) = self.search_provider.borrow().build_url(&query) else {", start_rs)

    def test_oobe_and_install_handoff_have_no_preselected_ai_or_data_sharing_optins(self) -> None:
        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        install_rs = (SHELL_SRC / "install_handoff.rs").read_text(encoding="utf-8")

        # First-boot OOBE: all data-sharing off by default, neutral search (None), no AI opt-ins.
        for token in (
            "diagnostic_reports: false,",
            "security_cloud_lookups: false,",
            "location_services: false,",
            "oobe_completed: false,",
            "search_provider: SearchProvider::None,",
            "never asks for email or online sign-in",
        ):
            self.assertIn(token, oobe_rs, f"oobe.rs missing expected default/invariant: {token}")

        # Live-session offline install wizard: exact 5-section schema, no online account, no AI packages.
        for token in (
            'install_type: "alongside",',
            "No online account, email address, or internet connection is required.",
            'vec!["meta", "install", "account", "privacy", "search"]',
            "Install WCOS (Offline)",
        ):
            self.assertIn(token, install_rs, f"install_handoff.rs missing expected invariant: {token}")

    def test_zero_network_static_checks(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        forbidden_schemes = ("http" + "://", "https" + "://", "ws" + "://", "wss" + "://")
        for path in (
            SHELL_SRC / "settings.rs",
            SHELL_SRC / "oobe.rs",
            SHELL_SRC / "install_handoff.rs",
            SHELL_SRC / "start.rs",
            SESSION_SCRIPT,
        ):
            raw = path.read_text(encoding="utf-8")
            if path.suffix == ".rs":
                raw = raw.split("#[cfg(test)]", 1)[0]
            low = raw.lower()
            for scheme in forbidden_schemes:
                self.assertNotIn(scheme, low, f"unexpected network URL scheme {scheme!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
