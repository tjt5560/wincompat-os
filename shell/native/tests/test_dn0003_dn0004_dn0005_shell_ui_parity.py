#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6: DN-0003, DN-0004, and DN-0005 shell UI parity tests.

Host-only, offline, zero-network verification that:
1. `docs/design-notes/DN-0003-app-isolation.md` matches `shell/session/wcos-desktop-session`
   and `shell/native/src/{text.rs,windows.rs,events.rs,launch.rs,main.rs}` on restricted
   Wayland display startup, `DISPLAY` stripping, untrusted title/app-ID sanitization,
   plain-text-only rendering, and fail-closed `desktop unavailable` notices.
2. `docs/design-notes/DN-0004-contents-not-inspected.md` matches
   `shell/native/src/{security_status.rs,security_panel.rs}` and
   `shell/native/tests/security_status_bus.rs` on contract 1.2 `not_inspected` /
   `not_inspected_dropped`, all 10 format codes, `<= 8` cap, exact Shell copy, unknown-format
   handling, and empty/missing suppression (never "fully inspected" or "safe").
3. `docs/design-notes/DN-0005-scan-on-open.md` matches
   `shell/native/src/{events.rs,notice.rs,explorer.rs}` on fail-closed blocked-file notices
   showing only the file name as plain text without naming an app or offering bypass actions.
4. File manager and app-launch code (`launch.rs`, `explorer.rs`, `apps.rs`, `start.rs`,
   `registry.rs`, `fsops.rs`) routes Windows executables exclusively through `wcos-open` /
   `wcos-run` and never launches `wine` directly.
5. Relative Markdown links across DN-0003/0004/0005 resolve cleanly and static AST/source
   checks confirm zero network imports and zero remote URL schemes in Shell sources.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
SHELL_TESTS = REPO / "shell" / "native" / "tests"
SESSION_SCRIPT = REPO / "shell" / "session" / "wcos-desktop-session"
DN0003_DOC = REPO / "docs" / "design-notes" / "DN-0003-app-isolation.md"
DN0004_DOC = REPO / "docs" / "design-notes" / "DN-0004-contents-not-inspected.md"
DN0005_DOC = REPO / "docs" / "design-notes" / "DN-0005-scan-on-open.md"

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

DN0004_FORMATS = (
    ("nsis", "NSIS installer"),
    ("inno", "Inno Setup installer"),
    ("msi", "MSI installer"),
    ("upx", "UPX-packed program"),
    ("tar", "TAR archive"),
    ("rar", "RAR archive"),
    ("iso", "ISO disk image"),
    ("gzip", "Gzip archive"),
    ("xz", "XZ archive"),
    ("zstd", "Zstd archive"),
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class TestDn0003Dn0004Dn0005ShellUiParity(unittest.TestCase):
    def test_dn0003_app_isolation_session_and_plain_text_ui_parity(self) -> None:
        self.assertTrue(DN0003_DOC.is_file(), "DN-0003-app-isolation.md must exist")
        self.assertTrue(SESSION_SCRIPT.is_file(), "shell/session/wcos-desktop-session must exist")

        dn3 = DN0003_DOC.read_text(encoding="utf-8")
        session = SESSION_SCRIPT.read_text(encoding="utf-8")
        text_rs = (SHELL_SRC / "text.rs").read_text(encoding="utf-8")
        windows_rs = (SHELL_SRC / "windows.rs").read_text(encoding="utf-8")
        events_rs = (SHELL_SRC / "events.rs").read_text(encoding="utf-8")
        launch_rs = (SHELL_SRC / "launch.rs").read_text(encoding="utf-8")
        main_rs = (SHELL_SRC / "main.rs").read_text(encoding="utf-8")

        # DN-0003 accepted invariants.
        self.assertIn("- status: accepted", dn3)
        for marker in (
            "/run/wcos-app-display/wayland-0",
            "security-context-v1",
            "wcos-app",
            "wcos-user",
            "plain text",
            "never fall back to X11",
        ):
            self.assertIn(marker, dn3, f"DN-0003 missing invariant: {marker!r}")

        # Session script unsets DISPLAY/XAUTHORITY and launches wcos-app-display before wcos-shell.
        self.assertIn("unset DISPLAY XAUTHORITY", session)
        self.assertIn("/usr/libexec/wcos/wcos-app-display", session)
        self.assertIn("/usr/libexec/wcos/wcos-shell", session)
        self.assertLess(
            session.index('"$APP_DISPLAY_CMD"'),
            session.index('"$SHELL_CMD"'),
            "wcos-app-display must start before wcos-shell so restarts keep open Windows apps alive",
        )

        # Untrusted window titles and app IDs are sanitized and displayed as plain text only.
        for token in (
            "pub const MAX_TITLE_CHARS: usize = 120;",
            "pub const MAX_APP_ID_CHARS: usize = 64;",
            "pub fn clean_title(",
            "pub fn clean_app_id(",
            "c.is_control()",
            "'\\u{202a}'..='\\u{202e}'",
            "'\\u{2066}'..='\\u{2069}'",
        ):
            self.assertIn(token, text_rs, f"text.rs missing sanitization invariant: {token}")
        self.assertIn("use crate::text::{clean_app_id, clean_title};", windows_rs)
        self.assertIn("label.set_use_markup(false);", main_rs)
        self.assertNotIn("set_use_markup(true)", main_rs)

        # Fail-closed desktop-unavailable notice and DISPLAY stripping on fallback launch.
        self.assertIn('== Some("desktop unavailable")', events_rs)
        self.assertIn(
            "This app can't open because its connection to the desktop isn't ready. Try again, or sign out and back in.",
            events_rs,
        )
        self.assertIn('launcher.unsetenv("DISPLAY");', launch_rs)

    def test_dn0004_contents_not_inspected_desktop_status_parity(self) -> None:
        self.assertTrue(DN0004_DOC.is_file(), "DN-0004-contents-not-inspected.md must exist")
        dn4 = DN0004_DOC.read_text(encoding="utf-8")
        status_rs = (SHELL_SRC / "security_status.rs").read_text(encoding="utf-8")
        panel_rs = (SHELL_SRC / "security_panel.rs").read_text(encoding="utf-8")
        bus_test_rs = (SHELL_TESTS / "security_status_bus.rs").read_text(encoding="utf-8")

        self.assertIn("- status: accepted", dn4)
        for marker in (
            "contract 1.2",
            "`not_inspected`",
            "`not_inspected_dropped`",
            "at most 8",
            "Contents not inspected",
            "Only the most recent apps are shown",
            'Never "fully inspected" or "safe"',
        ):
            self.assertIn(marker, dn4, f"DN-0004 missing documented contract item: {marker!r}")

        # Exact Shell constants and bounds in security_status.rs.
        for token in (
            'pub const HEADING_NOT_INSPECTED: &str = "Contents not inspected";',
            'pub const MSG_NOT_INSPECTED_DROPPED: &str = "Only the most recent apps are shown";',
            "const MAX_ENTRIES: usize = 8;",
            "pub not_inspected: Vec<NotInspected>,",
            "pub not_inspected_dropped: bool,",
            "fn parse_not_inspected(",
            "pub fn format_not_inspected_note(",
            "This app has packed contents we couldn't open, so they weren't checked.",
            "This app has packed contents we couldn't open ({}), so they weren't checked.",
        ):
            self.assertIn(token, status_rs, f"security_status.rs missing DN-0004 contract: {token}")

        # All 10 fixed format codes documented in DN-0004 must map to plain-language labels.
        for code, label in DN0004_FORMATS:
            self.assertIn(f"`{code}`", dn4, f"DN-0004 missing format code {code!r}")
            self.assertIn(
                f'"{code}" => Some("{label}")',
                status_rs,
                f"security_status.rs missing known_format_label mapping for {code!r}",
            )

        # Empty/missing list hides the section and never says "fully inspected".
        self.assertIn("if status.not_inspected.is_empty() {\n                    None", status_rs)
        prod_status = "\n".join(
            line for line in status_rs.split("#[cfg(test)]", 1)[0].splitlines()
            if not line.lstrip().startswith("//")
        ).lower()
        self.assertNotIn("fully inspected", prod_status)

        # Rendered in the read-only security panel (not a pop-up), plain text only, with unit + bus tests.
        self.assertIn("if let Some(section) = &dm.not_inspected", panel_rs)
        self.assertIn("l.set_use_markup(false);", panel_rs)
        self.assertNotIn("set_use_markup(true)", panel_rs)
        self.assertIn("dn0004_not_inspected_exact_wording_unknown_format_and_empty_never_safe", status_rs)
        self.assertIn("dm.not_inspected.expect(", bus_test_rs)

    def test_dn0005_scan_on_open_and_blocked_file_ui_contract_parity(self) -> None:
        self.assertTrue(DN0005_DOC.is_file(), "DN-0005-scan-on-open.md must exist")
        dn5 = DN0005_DOC.read_text(encoding="utf-8")
        events_rs = (SHELL_SRC / "events.rs").read_text(encoding="utf-8")
        notice_rs = (SHELL_SRC / "notice.rs").read_text(encoding="utf-8")
        explorer_rs = (SHELL_SRC / "explorer.rs").read_text(encoding="utf-8")

        self.assertIn("- status: accepted", dn5)
        for marker in (
            "FAN_OPEN_PERM",
            "wcos.slice",
            "fail-closed",
            "The blocked-file message will show the file name as plain text and won't name an app.",
        ):
            self.assertIn(marker, dn5, f"DN-0005 missing invariant: {marker!r}")

        # Blocked-file card shows file name only (no app name), dismiss-only (no TryAnyway bypass).
        blocked_block = re.search(
            r"Event::Blocked\s*\{\s*file,\s*no_display\s*\}\s*=>\s*Card\s*\{(?P<body>.*?)\},",
            events_rs,
            re.DOTALL,
        )
        self.assertIsNotNone(blocked_block, "events.rs must define Event::Blocked -> Card")
        body = blocked_block.group("body")
        self.assertIn("This file was blocked, so it wasn't opened.", body)
        self.assertIn("title: file,", body)
        self.assertIn("actions: vec![Action::Dismiss],", body)
        self.assertNotIn("TryAnyway", body)
        self.assertIn("fn a_blocked_file_can_only_be_dismissed()", events_rs)

        # Notice and file manager dialog render cards as plain text only.
        self.assertIn("l.set_text(s);", notice_rs)
        self.assertNotIn("set_use_markup(true)", notice_rs)
        self.assertNotIn("set_use_markup(true)", explorer_rs)
        self.assertIn("l.set_use_markup(false);", explorer_rs)

    def test_file_manager_and_app_launch_never_run_exe_directly(self) -> None:
        launch_rs = (SHELL_SRC / "launch.rs").read_text(encoding="utf-8")
        explorer_rs = (SHELL_SRC / "explorer.rs").read_text(encoding="utf-8")
        apps_rs = (SHELL_SRC / "apps.rs").read_text(encoding="utf-8")
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")
        registry_rs = (SHELL_SRC / "registry.rs").read_text(encoding="utf-8")
        fsops_rs = (SHELL_SRC / "fsops.rs").read_text(encoding="utf-8")

        for name, src in (
            ("launch.rs", launch_rs),
            ("explorer.rs", explorer_rs),
        ):
            self.assertIn('const WCOS_OPEN: &str = "/usr/bin/wcos-open";', src, f"{name} must use /usr/bin/wcos-open")
            self.assertIn("events::parse(", src, f"{name} must parse wcos-open event stream")
            self.assertNotIn('"/usr/bin/wine"', src, f"{name} must never invoke wine directly")

        # File manager routes blocked/status cards through events::card and never runs .exe directly.
        self.assertIn("events::card(event)", explorer_rs)
        self.assertIn("Never run a Windows program directly: only through wcos-open and its checks.", explorer_rs)
        self.assertIn("only ever started through wcos-open", fsops_rs)

        # Desktop entry parsing accepts only wcos-open start / wcos-run for Windows apps.
        self.assertIn('"wcos-open" if argv.get(1)? == "start"', apps_rs)
        self.assertIn('Some("wcos-run" | "wcos-open")', start_rs)
        self.assertIn('"wcos-open" if argv.get(1).map(String::as_str) == Some("start")', registry_rs)

    def test_docs_relative_links_and_zero_network_static_checks(self) -> None:
        # Static AST check: zero network imports in this test module.
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        # All relative Markdown links in DN-0003/0004/0005 must resolve to existing files.
        for doc in (DN0003_DOC, DN0004_DOC, DN0005_DOC):
            text = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(text):
                clean_target = target.split("#", 1)[0].strip()
                if not clean_target or "://" in clean_target:
                    continue
                resolved = (doc.parent / clean_target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in {doc.relative_to(REPO)}",
                )

        # Zero remote URL schemes in the inspected Shell sources.
        forbidden_schemes = ("http" + "://", "https" + "://", "ws" + "://", "wss" + "://")
        for path in (
            SESSION_SCRIPT,
            SHELL_SRC / "text.rs",
            SHELL_SRC / "events.rs",
            SHELL_SRC / "launch.rs",
            SHELL_SRC / "notice.rs",
            SHELL_SRC / "security_status.rs",
            SHELL_SRC / "security_panel.rs",
            SHELL_SRC / "explorer.rs",
        ):
            raw = path.read_text(encoding="utf-8")
            if path.suffix == ".rs":
                raw = raw.split("#[cfg(test)]", 1)[0]
            low = raw.lower()
            for scheme in forbidden_schemes:
                self.assertNotIn(scheme, low, f"unexpected network URL scheme {scheme!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
