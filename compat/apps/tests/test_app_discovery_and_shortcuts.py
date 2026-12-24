#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Areas 1 & 4: app discovery & safe shortcuts.

Verifies every `Works` app in `compat/apps/corpus.toml` and
`compat/apps/compat_center.json`:
  - Exposes plain-language names, concise summaries, and searchable keywords
  - Has safe shortcut metadata (basename-only `exe`, clean `startup_wm_class`,
    valid `mime_types`, accurate `terminal` flag)
  - Leaks zero Wine prefixes, `drive_c`, or internal host/system paths
  - Generates safe `.desktop` shortcuts via `wcos-open register` routing through
    `wcos-open` (never raw `wine` or leaked `WINEPREFIX`)
  - Uses zero network imports (static AST check)
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import contextlib
import io
from importlib.machinery import SourceFileLoader
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
CORPUS_TOML = APPS_DIR / "corpus.toml"
COMPAT_CENTER_JSON = APPS_DIR / "compat_center.json"
COMPAT_CLI_PY = APPS_DIR / "compat_cli.py"
WCOS_OPEN = LAUNCHER_DIR / "wcos-open"

FORBIDDEN_LEAK_TOKENS = (
    "wineprefix",
    ".wine",
    "drive_c",
    "c:\\",
    "z:\\",
    "/workspace",
    "/home/",
    "/users/",
    "/var/lib/wcos-app",
    "/usr/libexec/",
    "wcos-run-helper",
    "binfmt_misc",
    "fanotify",
    "traceback",
    "syscall",
    "errno",
)

FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}

MIME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")


def _load_compat_cli():
    spec = importlib.util.spec_from_file_location("compat_cli_discovery_test", COMPAT_CLI_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


class AppDiscoveryAndShortcutsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with CORPUS_TOML.open("rb") as fh:
            cls.corpus = tomllib.load(fh)
        with COMPAT_CENTER_JSON.open(encoding="utf-8") as fh:
            cls.center = json.load(fh)
        cls.apps = cls.center["apps"]
        cls.works_apps = [a for a in cls.apps if a.get("status") == "works"]
        cls.cli = _load_compat_cli()

    def test_works_apps_corpus_and_compat_center_parity(self) -> None:
        corpus_ids = {
            entry["id"]
            for section in ("app", "bundle")
            for entry in self.corpus.get(section, [])
        }
        center_ids = {a["id"] for a in self.apps}
        self.assertEqual(corpus_ids, center_ids)
        self.assertGreaterEqual(len(self.works_apps), 10)
        self.assertEqual(len(self.works_apps), 23)

    def test_works_apps_plain_language_names_and_safe_shortcut_metadata(self) -> None:
        for app in self.works_apps:
            app_id = app["id"]
            name = app.get("name", "")
            label = app.get("label", "")
            summary = app.get("summary", "")
            exe = app.get("exe", "")
            wm_class = app.get("startup_wm_class", "")
            mime_types = app.get("mime_types", [])
            kind = app.get("kind", "")
            terminal = app.get("terminal")

            # Plain-language user-facing fields (Areas 1 & 4)
            for field_name, val in (("name", name), ("label", label), ("summary", summary)):
                self.assertIsInstance(val, str, f"{app_id}.{field_name} must be str")
                self.assertTrue(val.strip(), f"{app_id}.{field_name} must be non-empty")
                self.assertFalse(_has_control_chars(val), f"{app_id}.{field_name} has control chars")
                low = val.lower()
                for token in FORBIDDEN_LEAK_TOKENS:
                    self.assertNotIn(token, low, f"{app_id}.{field_name} leaks {token!r}: {val!r}")

            self.assertEqual(label, "Works", f"{app_id} label mismatch")
            self.assertLessEqual(len(summary), 140, f"{app_id} summary too verbose for default view")

            # Safe shortcut metadata: basename-only exe, clean WM class, valid MIME types
            self.assertIsInstance(exe, str)
            self.assertTrue(exe.lower().endswith(".exe"), f"{app_id}.exe must end with .exe: {exe!r}")
            self.assertNotIn("/", exe, f"{app_id}.exe must be basename only")
            self.assertNotIn("\\", exe, f"{app_id}.exe must be basename only")
            self.assertNotIn("..", exe, f"{app_id}.exe must not contain traversal")
            self.assertFalse(_has_control_chars(exe))

            self.assertIsInstance(wm_class, str)
            self.assertTrue(wm_class.strip(), f"{app_id}.startup_wm_class must be non-empty")
            self.assertNotIn("/", wm_class)
            self.assertNotIn("\\", wm_class)
            self.assertFalse(_has_control_chars(wm_class))

            self.assertIsInstance(mime_types, list)
            for mt in mime_types:
                self.assertIsInstance(mt, str)
                self.assertRegex(mt, MIME_RE, f"{app_id} has invalid MIME type {mt!r}")

            self.assertIsInstance(terminal, bool)
            if kind == "console":
                self.assertTrue(terminal, f"{app_id} console app must have terminal=True")
            elif kind == "gui":
                self.assertFalse(terminal, f"{app_id} gui app must have terminal=False")

    def test_works_apps_discoverable_by_plain_language_name_and_keywords(self) -> None:
        # Every Works app must match its own plain-language name in offline search
        for app in self.works_apps:
            hits = self.cli.search_apps(app["name"], compat_center_path=COMPAT_CENTER_JSON)
            hit_ids = [h["id"] for h in hits]
            self.assertIn(app["id"], hit_ids, f"search({app['name']!r}) missed {app['id']}")

        # Common plain-language user queries find expected Works apps
        keyword_expectations = {
            "7-Zip": "7zip-7zr-26.06",
            "Notepad++": "notepadpp-x64-8.9.9.1",
            "SumatraPDF": "sumatrapdf-3.6.1-x64",
            "KeePassXC": "keepassxc-portable-2.7.12",
            "PeaZip": "peazip-portable-11.5.0",
            "PuTTY": "putty-0.85",
            "WinSCP": "winscp-portable-6.7.2",
            "qView": "qview-7.1-x64",
            "SQLite": "sqlite-tools-3.55.0",
            "Python": "cpython-3.13.17-x64",
            "WinDirStat": "windirstat-2.9.3-x64",
        }
        for query, expected_id in keyword_expectations.items():
            hits = self.cli.search_apps(query, compat_center_path=COMPAT_CENTER_JSON)
            self.assertIn(expected_id, [h["id"] for h in hits], f"keyword {query!r} missed {expected_id}")

    def test_wcos_open_register_creates_safe_desktop_shortcuts_without_leaks(self) -> None:
        loader = SourceFileLoader("wcos_open_discovery_test", str(WCOS_OPEN))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec and spec.loader
        wcos_open = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wcos_open)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            xdg_data = tmp_dir / "xdg-data"
            xdg_data.mkdir()
            prev_xdg = os.environ.get("XDG_DATA_HOME")
            os.environ["XDG_DATA_HOME"] = str(xdg_data)
            try:
                # Build synthetic test binaries and pin their SHA-256 in a temp copy of compat_center.json
                center_copy = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
                test_cases = (
                    ("sumatrapdf-3.6.1-x64", "SumatraPDF.exe", "SumatraPDF", "application/pdf"),
                    ("notepadpp-x64-8.9.9.1", "notepad++.exe", "Notepad++", "text/plain"),
                )
                exe_paths = {}
                for idx, (app_id, exe_name, _name, _mime) in enumerate(test_cases):
                    exe_path = tmp_dir / exe_name
                    blob = b"MZ" + bytes([idx + 1]) * 128
                    exe_path.write_bytes(blob)
                    digest = hashlib.sha256(blob).hexdigest()
                    exe_paths[app_id] = exe_path
                    for entry in center_copy["apps"]:
                        if entry["id"] == app_id:
                            entry["sha256"] = digest
                            break

                # Fail-closed check against real compat_center.json (wrong SHA-256 rejected)
                wcos_open.DATA = str(COMPAT_CENTER_JSON)
                with self.assertRaises(ValueError):
                    wcos_open.register_app(str(exe_paths["sumatrapdf-3.6.1-x64"]), compat_id="sumatrapdf-3.6.1-x64")

                temp_center = tmp_dir / "compat_center.json"
                temp_center.write_text(json.dumps(center_copy), encoding="utf-8")
                wcos_open.DATA = str(temp_center)

                for app_id, exe_name, expected_name, expected_mime in test_cases:
                    exe_path = exe_paths[app_id]

                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        rc = wcos_open.register_app(str(exe_path), compat_id=app_id)
                    self.assertEqual(rc, 0)
                    payload = json.loads(out.getvalue().strip().splitlines()[-1])
                    self.assertEqual(payload["event"], "registered")

                    desktop_file = Path(payload["desktop_file"])
                    self.assertTrue(desktop_file.is_file())
                    content = desktop_file.read_text(encoding="utf-8")

                    self.assertIn("[Desktop Entry]", content)
                    self.assertIn("Type=Application", content)
                    self.assertIn(f"Name={expected_name}", content)
                    self.assertIn(expected_mime, content)
                    self.assertIn("wcos-open", content)

                    # Must never invoke raw wine or leak Wine prefix / internal system paths
                    low = content.lower()
                    for forbidden in ("wineprefix", ".wine", "drive_c", "/var/lib/wcos-app", "wcos-run-helper"):
                        self.assertNotIn(forbidden, low, f"Desktop shortcut leaked {forbidden!r}:\n{content}")
                    self.assertNotRegex(content, r"(?m)^Exec=.*\bwine(64)?\b")

                    # Cleanly unregisters
                    out2 = io.StringIO()
                    with contextlib.redirect_stdout(out2):
                        rc2 = wcos_open.unregister_app(app_id)
                    self.assertEqual(rc2, 0)
                    self.assertFalse(desktop_file.exists())
            finally:
                if prev_xdg is None:
                    os.environ.pop("XDG_DATA_HOME", None)
                else:
                    os.environ["XDG_DATA_HOME"] = prev_xdg

    def test_zero_network_imports_ast(self) -> None:
        for path in (COMPAT_CLI_PY, WCOS_OPEN, Path(__file__).resolve()):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {root}")


if __name__ == "__main__":
    unittest.main()
