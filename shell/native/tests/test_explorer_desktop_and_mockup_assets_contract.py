#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 host-only unit & contract tests for org.wcos.Explorer.desktop and mockup CSS/JS assets.

Covers:
  - shell/session/applications/org.wcos.Explorer.desktop (.desktop validity, Exec, StartupWMClass, no-network)
  - shell/mockup/shell.css (MPL-2.0, brace balance, zero @import/external URLs/MS fonts, 4-edge & combine rules)
  - shell/mockup/shell.js (MPL-2.0, zero network APIs/eval, neutral alphabetical search providers, default none, sanitizeSettings)
  - shell/mockup/index.html cross-checks (local-only assets, zero external URLs/CDNs, DOM ID parity with shell.js)

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import configparser
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]

FORBIDDEN_NET_MODULES = frozenset(
    {
        "http",
        "urllib",
        "requests",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "aiohttp",
        "httpx",
        "websocket",
    }
)


def _ast_imported_roots(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestExplorerDesktopAndMockupAssetsContract(unittest.TestCase):
    def test_explorer_desktop_entry_contract(self) -> None:
        desktop_path = REPO / "shell/session/applications/org.wcos.Explorer.desktop"
        raw = desktop_path.read_text(encoding="utf-8")

        cfg = configparser.ConfigParser(interpolation=None)
        cfg.optionxform = str  # preserve exact freedesktop key case
        cfg.read_string(raw)

        self.assertEqual(cfg.sections(), ["Desktop Entry"])
        entry = cfg["Desktop Entry"]
        self.assertEqual(entry.get("Type"), "Application")
        self.assertEqual(entry.get("Version"), "1.0")
        self.assertEqual(entry.get("Name"), "Files")
        self.assertTrue(entry.get("Comment", "").strip())
        self.assertEqual(entry.get("Exec"), "wcos-explorer %U")
        self.assertEqual(entry.get("Icon"), "system-file-manager")
        self.assertEqual(entry.get("Terminal"), "false")
        self.assertEqual(entry.get("StartupNotify"), "true")
        self.assertEqual(entry.get("StartupWMClass"), "org.wcos.Explorer")

        cats = entry.get("Categories", "")
        self.assertTrue(cats.endswith(";"), "Categories must be semicolon-terminated")
        self.assertTrue({"System", "FileTools", "FileManager"}.issubset(set(cats.split(";"))))

        mimes = entry.get("MimeType", "")
        self.assertTrue(mimes.endswith(";"), "MimeType must be semicolon-terminated")
        self.assertIn("inode/directory", mimes.split(";"))

        # No network URLs or shell subcommand tricks in the desktop entry.
        for bad in ("http://", "https://", "ws://", "wss://", "curl", "wget"):
            self.assertNotIn(bad, raw.lower())

        # Cross-check auto-discovered Cargo binary src/bin/wcos-explorer.rs and explorer::ID.
        explorer_bin = REPO / "shell/native/src/bin/wcos-explorer.rs"
        self.assertTrue(explorer_bin.is_file())
        self.assertIn(".application_id(explorer::ID)", explorer_bin.read_text(encoding="utf-8"))
        explorer_mod = (REPO / "shell/native/src/explorer.rs").read_text(encoding="utf-8")
        self.assertIn('"org.wcos.Explorer"', explorer_mod)

    def test_mockup_shell_css_hygiene_tokens_and_personalisation(self) -> None:
        css_path = REPO / "shell/mockup/shell.css"
        css = css_path.read_text(encoding="utf-8")

        self.assertTrue(css.splitlines()[0].startswith("/* SPDX-License-Identifier: MPL-2.0 */"))
        self.assertEqual(css.count("{"), css.count("}"), "unbalanced CSS braces in shell.css")

        # Zero @import, zero external URLs/CDNs, zero Microsoft font names.
        lower = css.lower()
        for forbidden in (
            "@import",
            "http://",
            "https://",
            "url(//",
            "fonts.googleapis",
            "cdnjs",
            "unpkg",
            "jsdelivr",
            "segoe",
            "calibri",
            "tahoma",
            "consolas",
        ):
            self.assertNotIn(forbidden, lower, f"forbidden token {forbidden!r} in shell.css")

        # Original theme tokens & clean-room font stack.
        for token in (
            ":root{",
            "--accent:",
            "--glass:",
            "--ink:",
            "--muted:",
            "--tb-h:",
            "--tb-w:",
            '"Inter","Noto Sans","DejaVu Sans",system-ui,sans-serif',
        ):
            self.assertIn(token, css)

        # M1 personalisation rules: all 4 edges, combine/never-combine, removable Recommended.
        for rule in (
            "html[data-combine=never]",
            "[data-combine=always]",
            "html[data-taskbar=top]",
            "html[data-taskbar=left]",
            "html[data-taskbar=right]",
            ".start.no-recommended",
        ):
            self.assertIn(rule, css)

    def test_mockup_shell_js_hygiene_defaults_and_neutral_providers(self) -> None:
        js_path = REPO / "shell/mockup/shell.js"
        js = js_path.read_text(encoding="utf-8")

        self.assertTrue(js.splitlines()[0].startswith("// SPDX-License-Identifier: MPL-2.0"))

        # Zero network APIs or dynamic code execution.
        for forbidden in (
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "EventSource",
            "sendBeacon",
            "eval(",
            "new Function",
            "document.write",
        ):
            self.assertNotIn(forbidden, js, f"forbidden JS API {forbidden!r} in shell.js")

        # Defaults: bottom taskbar, search = "none" (no default search engine).
        self.assertIn(
            'const DEFAULTS = { taskbar: "bottom", combine: "always", recommended: true, search: "none" };',
            js,
        )
        self.assertIn('const STORE_KEY = "wcos.shell.settings.v1";', js)
        self.assertIn("function sanitizeSettings(raw)", js)
        self.assertIn('["bottom", "top", "left", "right"]', js)
        self.assertIn('["always", "never"]', js)
        self.assertIn('a.rel = "noopener noreferrer";', js)

        # Neutral alphabetical search provider list; only provider templates contain https://.
        providers_block = re.search(r"const providers = \[(.*?)\];", js, re.DOTALL)
        self.assertIsNotNone(providers_block)
        entries = re.findall(r'\["([a-z0-9]+)",\s*"([^"]+)",\s*"(https://[^"]+)"\]', providers_block.group(1))
        self.assertEqual(len(entries), 8)
        display_names = [name for _, name, _ in entries]
        self.assertEqual(display_names, sorted(display_names), "providers must be alphabetically ordered")

        # Outside the providers array, zero external URLs or CDNs appear anywhere in shell.js.
        outside_providers = js[: providers_block.start()] + js[providers_block.end() :]
        # Allow only the scheme check that restricts provider links to HTTPS.
        scheme_check = 'p[2].startsWith("https://")'
        self.assertEqual(outside_providers.count(scheme_check), 1)
        outside_providers = outside_providers.replace(scheme_check, "", 1)
        for scheme in ("http://", "https://", "ws://", "wss://", "//cdn"):
            self.assertNotIn(scheme, outside_providers.lower())

    def test_mockup_index_html_local_only_and_dom_id_parity(self) -> None:
        html = (REPO / "shell/mockup/index.html").read_text(encoding="utf-8")
        js = (REPO / "shell/mockup/shell.js").read_text(encoding="utf-8")

        self.assertIn('<link rel="stylesheet" href="shell.css">', html)
        self.assertIn('<link rel="icon" href="data:,">', html)
        self.assertIn('<script src="shell.js"></script>', html)

        # Zero external URLs/CDNs in index.html.
        for bad in ("http://", "https://", "ws://", "wss://", "://"):
            self.assertNotIn(bad, html.lower())

        # Every static `#id` queried via $("#id") in shell.js must exist in index.html.
        html_ids = set(re.findall(r'\bid="([^"]+)"', html))
        js_ids = set(re.findall(r'\$\("#([a-zA-Z0-9_-]+)"\)', js))
        self.assertTrue(js_ids, 'expected $("#id") selectors in shell.js')
        missing = sorted(js_ids - html_ids)
        self.assertEqual(missing, [], f"DOM IDs referenced by shell.js missing in index.html: {missing}")

    def test_zero_network_and_spdx_static_checks(self) -> None:
        self_path = pathlib.Path(__file__)
        head = "\n".join(self_path.read_text(encoding="utf-8").splitlines()[:3])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        bad = _ast_imported_roots(self_path) & FORBIDDEN_NET_MODULES
        self.assertEqual(bad, set(), f"forbidden network imports in {self_path}: {bad}")


if __name__ == "__main__":
    unittest.main()
