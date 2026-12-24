#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 tests for Compatibility Center reporting, UI copy, and format-1 metadata.

Covers docs/compat/COMPATIBILITY_CENTER.md Phase 6 deliverables:
  - Section 6.2: Opt-in one-click compatibility report preview/payload schema
    (exact field preview before send, redaction of usernames/paths/emails/IPs/tokens,
    fixed failed_checks allow-list, strictly offline opt-in default).
  - Sections 2 & 6.1: Calm, non-blaming status-tier UI copy review across
    compat_center.json and desktop metadata.
  - Section 7.2: Format-1 desktop metadata contract (compat_center.json +
    desktop_metadata.py + gpu_tiers.py).
  - Static AST zero-network import verification.
"""

from __future__ import annotations

import ast
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import types
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_APPS_DIR = REPO_ROOT / "compat" / "apps"
COMPAT_CENTER_JSON = COMPAT_APPS_DIR / "compat_center.json"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PERSONAL_PATH_RE = re.compile(r"(/home/[a-zA-Z0-9._-]+|/Users/[a-zA-Z0-9._-]+|[A-Za-z]:\\Users\\)")

CANONICAL_TIER_LABELS = {
    "works": "Works",
    "works_with_issues": "Works with issues",
    "unstable": "Unstable",
    "not_working": "Not working",
    "unknown": "Not tested yet",
}

# Section 6.1 copy rules: never use blaming, scare, misleading, CLI, or ad wording.
FORBIDDEN_COPY_PHRASES = (
    "broken",
    "wrong choice",
    "the same as",
    "sponsored",
    "buy now",
    "upgrade to pro",
    "sudo ",
    "systemctl ",
)
FORBIDDEN_COPY_WORDS = re.compile(r"\b(bad|trash|garbage|stupid|fatal)\b", re.IGNORECASE)

REQUIRED_FORMAT1_APP_KEYS = frozenset({
    "id",
    "name",
    "version",
    "arch",
    "kind",
    "exe",
    "sha256",
    "status",
    "label",
    "summary",
    "alternative",
    "min_gpu_tier",
    "d3d_backend",
    "gpu_fallback_note",
    "startup_wm_class",
    "mime_types",
    "terminal",
    "wayland_ready",
})

NETWORK_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httplib",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
})


def _load_py(name: str, path: Path) -> types.ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CompatCenterReportingAndCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = _load_py("compat_report", COMPAT_APPS_DIR / "compat_report.py")
        cls.dm = _load_py("desktop_metadata", COMPAT_APPS_DIR / "desktop_metadata.py")
        cls.gt = _load_py("gpu_tiers", COMPAT_APPS_DIR / "gpu_tiers.py")
        cls.compat_center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cls.apps_by_id = {str(a["id"]): a for a in cls.compat_center["apps"]}

    def test_opt_in_report_preview_schema_and_offline_default(self) -> None:
        """One-click report shows exact fields before send, enforces allow-lists, and stays offline by default."""
        preview = self.report.build_report_preview(
            app_id="sqlitebrowser-3.13.1-x86",
            app_version="3.13.1",
            wcos_version="0.6.0-phase6",
            wine_version="wine-10.0",
            observed_status="unstable",
            failed_checks=("crash",),
            alternative_installed=True,
            gpu_tier="Desktop-only",
            comment="Opened a local database and switched tabs cleanly before exit.",
        )

        # Exact schema and field allow-list (Section 6.2).
        self.assertEqual(preview["schema"], "wcos-compat-report-v1")
        self.assertEqual(set(preview.keys()), set(self.report.ALLOWED_KEYS))
        self.assertEqual(self.report.verify_report_privacy(preview), [])

        # Preview JSON renders every field transparently for user review before export.
        rendered = self.report.format_preview_json(preview)
        parsed = json.loads(rendered)
        self.assertEqual(parsed, preview)

        # Strict opt-in default: export_opt_in_report refuses unless opt_in=True and writes nothing.
        with tempfile.TemporaryDirectory(prefix="wcos-report-optin-") as td:
            out_path = Path(td) / "report.json"
            with self.assertRaises(PermissionError):
                self.report.export_opt_in_report(preview, out_path)
            self.assertFalse(out_path.exists())

            with self.assertRaises(PermissionError):
                self.report.export_opt_in_report(preview, out_path, opt_in=False)
            self.assertFalse(out_path.exists())

            # Explicit opt_in=True writes a verified offline JSON file.
            self.report.export_opt_in_report(preview, out_path, opt_in=True)
            self.assertTrue(out_path.is_file())
            loaded, problems = self.report.load_and_verify_report_file(out_path)
            self.assertEqual(problems, [])
            self.assertEqual(loaded, preview)

        # Non-allow-listed failed_checks and statuses fail closed.
        with self.assertRaises(ValueError):
            self.report.build_report_preview(
                app_id="7zip-7zr-26.06",
                app_version="26.06",
                wcos_version="0.6.0",
                wine_version="wine-10.0",
                observed_status="works",
                failed_checks=("arbitrary_unlisted_check",),
            )
        with self.assertRaises(ValueError):
            self.report.build_report_preview(
                app_id="7zip-7zr-26.06",
                app_version="26.06",
                wcos_version="0.6.0",
                wine_version="wine-10.0",
                observed_status="completely_broken",
            )

    def test_report_redacts_usernames_paths_emails_ips_and_forbids_device_ids(self) -> None:
        """Report preview redacts local PII/paths/tokens and privacy verifier rejects extra PII keys."""
        noisy_comment = (
            "Tester alice-local at /home/alice-local/Documents/secret.db and "
            "C:\\Users\\Alice\\Desktop\\notes.txt emailed alice@example.com "
            "from 192.168.1.42 with token ghp_FAKE1234567890TOKEN."
        )
        preview = self.report.build_report_preview(
            app_id="notepadpp-x64-8.9.9.1",
            app_version="8.9.9.1",
            wcos_version="0.6.0",
            wine_version="wine-10.0",
            observed_status="works",
            comment=noisy_comment,
            extra_sensitive=("alice-local", "ghp_FAKE1234567890TOKEN"),
        )
        comment = preview["comment"]
        for leaked in (
            "alice-local",
            "/home/alice-local",
            "C:\\Users\\Alice",
            "alice@example.com",
            "192.168.1.42",
            "ghp_FAKE1234567890TOKEN",
        ):
            self.assertNotIn(leaked, comment)
        self.assertEqual(
            self.report.verify_report_privacy(
                preview, extra_sensitive=("alice-local", "ghp_FAKE1234567890TOKEN")
            ),
            [],
        )

        # Forbidden telemetry/identifier keys (device_id, hostname, username, file_contents) must fail.
        for bad_key in ("device_id", "machine_id", "hostname", "username", "hardware_serial", "file_contents"):
            tampered = dict(preview)
            tampered[bad_key] = "forbidden-value"
            problems = self.report.verify_report_privacy(tampered)
            self.assertTrue(problems, f"expected privacy violation for extra key {bad_key!r}")

    def test_calm_non_blaming_status_tier_ui_copy_review(self) -> None:
        """All compat_center.json tiers, labels, summaries, and alternative reasons follow Section 6.1."""
        for app in self.compat_center["apps"]:
            aid = app["id"]
            status = app["status"]
            label = app["label"]
            self.assertIn(status, CANONICAL_TIER_LABELS, f"{aid}: unknown tier {status!r}")
            self.assertEqual(label, CANONICAL_TIER_LABELS[status], f"{aid}: label mismatch")

            summary = str(app.get("summary", "")).strip()
            self.assertTrue(summary, f"{aid}: summary must be non-empty")
            self.assertLessEqual(len(summary), 280, f"{aid}: summary should stay concise")

            # Works entries do not push alternatives (Section 2).
            alt = app.get("alternative")
            if status == "works":
                self.assertIsNone(alt, f"{aid}: Works entry must not push an alternative")
            elif alt is not None:
                self.assertIsInstance(alt, dict)
                self.assertEqual(set(alt.keys()), {"id", "name", "reason"})
                self.assertIn(alt["id"], self.apps_by_id)
                self.assertEqual(self.apps_by_id[alt["id"]]["status"], "works")

            texts_to_review = [summary, str(app.get("gpu_fallback_note", ""))]
            if isinstance(alt, dict):
                texts_to_review.append(str(alt.get("reason", "")))

            for text in texts_to_review:
                low = text.lower()
                for phrase in FORBIDDEN_COPY_PHRASES:
                    self.assertNotIn(phrase, low, f"{aid}: forbidden copy phrase {phrase!r} in {text!r}")
                self.assertIsNone(
                    FORBIDDEN_COPY_WORDS.search(text),
                    f"{aid}: forbidden blaming/scare word in {text!r}",
                )
                self.assertIsNone(PERSONAL_PATH_RE.search(text), f"{aid}: personal path leak in {text!r}")

    def test_format1_desktop_metadata_contract(self) -> None:
        """compat_center.json satisfies Section 7.2 format-1 schema and desktop_metadata validation."""
        self.assertEqual(self.compat_center.get("format"), 1)
        self.assertEqual(self.compat_center.get("source"), "compat/apps/corpus.toml")
        self.assertIsInstance(self.compat_center.get("gpu_tiers"), list)
        self.assertGreaterEqual(len(self.compat_center["gpu_tiers"]), 3)

        apps = self.compat_center.get("apps", [])
        self.assertEqual(len(apps), 24)

        for app in apps:
            aid = app["id"]
            missing = REQUIRED_FORMAT1_APP_KEYS - set(app.keys())
            self.assertEqual(missing, set(), f"{aid}: missing format-1 keys {sorted(missing)}")

            self.assertIn(app["arch"], ("x64", "x86"))
            self.assertIn(app["kind"], ("gui", "console", "installer"))
            self.assertRegex(str(app["sha256"]), SHA256_RE, f"{aid}: invalid sha256")
            self.assertIn(app["min_gpu_tier"], self.gt.VALID_APP_MIN_TIERS)
            self.assertIn(app["d3d_backend"], self.gt.VALID_D3D_BACKENDS)
            self.assertIsInstance(app["mime_types"], list)
            self.assertEqual(app["terminal"], app["kind"] == "console")
            self.assertEqual(app["wayland_ready"], app["kind"] == "gui" and app["status"] == "works")

            if app["kind"] != "gui":
                self.assertEqual(app["mime_types"], [], f"{aid}: non-GUI app cannot declare MIME types")

            if app["exe"]:
                rendered = self.dm.render_desktop_entry(app, f"/opt/wcos/app/{app['exe']}")
                problems = self.dm.validate_desktop_entry(rendered, self.apps_by_id)
                self.assertEqual(problems, [], f"{aid}: invalid rendered .desktop entry: {problems}")

    def test_zero_network_imports_ast(self) -> None:
        """Static AST check confirms zero network imports across reporting and metadata modules."""
        targets = (
            Path(__file__).resolve(),
            COMPAT_APPS_DIR / "compat_report.py",
            COMPAT_APPS_DIR / "desktop_metadata.py",
            COMPAT_APPS_DIR / "gpu_tiers.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, NETWORK_IMPORTS, f"{path.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, NETWORK_IMPORTS, f"{path.name} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
