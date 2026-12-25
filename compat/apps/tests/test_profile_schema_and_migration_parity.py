#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Area 6: profile schema & migration parity.

Verifies:
  - `compat/apps/corpus.toml` and `compat/apps/compat_center.json` maintain
    strict versioned schema parity with valid SHA-256 hashes, allowed enums,
    and zero hardcoded user paths.
  - `compat/apps/compat_report.py` (`wcos-compat-report-v1`) validates valid
    reports and fails closed cleanly on malformed, unknown-key, bad-schema,
    oversized, or non-object payloads.
  - `compat/launcher/firstboot_migrate.py` (`wcos-firstboot-migrate-v1`)
    refuses forbidden system paths and handles missing/malformed inputs
    fail-closed without crashing or mutating source folders.
  - Static AST checks confirm zero network imports across all schema and
    migration modules.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
CORPUS_TOML = APPS_DIR / "corpus.toml"
COMPAT_CENTER_JSON = APPS_DIR / "compat_center.json"
GEN_COMPAT_CENTER_PY = APPS_DIR / "gen_compat_center.py"
COMPAT_REPORT_PY = APPS_DIR / "compat_report.py"
FIRSTBOOT_MIGRATE_PY = LAUNCHER_DIR / "firstboot_migrate.py"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_ARCHES = {"x86", "x64"}
ALLOWED_KINDS = {"console", "gui", "installer"}
ALLOWED_CENTER_STATUSES = {"works", "unstable", "not_working", "untested"}
EXPECTED_GPU_TIER_KEYS = {"tier", "rank", "d3d_backend", "vulkan_dxvk", "label", "fallback_note"}
EXPECTED_APP_KEYS = {
    "alternative",
    "arch",
    "d3d_backend",
    "exe",
    "gpu_fallback_note",
    "id",
    "kind",
    "label",
    "mime_types",
    "min_gpu_tier",
    "name",
    "sha256",
    "startup_wm_class",
    "status",
    "summary",
    "terminal",
    "version",
    "wayland_ready",
}

FORBIDDEN_USER_PATH_TOKENS = (
    "/home/",
    "/users/",
    "c:\\users\\",
    "/workspace/",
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


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ProfileSchemaAndMigrationParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with CORPUS_TOML.open("rb") as fh:
            cls.corpus = tomllib.load(fh)
        with COMPAT_CENTER_JSON.open(encoding="utf-8") as fh:
            cls.center = json.load(fh)
        cls.compat_report = _load_module("compat_report_schema_test", COMPAT_REPORT_PY)
        cls.firstboot = _load_module("firstboot_migrate_schema_test", FIRSTBOOT_MIGRATE_PY)

    def test_corpus_toml_and_compat_center_versioned_schema_parity(self) -> None:
        self.assertEqual(self.center.get("format"), 1)
        self.assertEqual(self.center.get("source"), "compat/apps/corpus.toml")
        gpu_tiers = self.center.get("gpu_tiers")
        self.assertIsInstance(gpu_tiers, list)
        self.assertGreaterEqual(len(gpu_tiers), 3)
        valid_gpu_tiers: set[str] = {"none"}
        for tier_row in gpu_tiers:
            self.assertEqual(set(tier_row.keys()), EXPECTED_GPU_TIER_KEYS)
            valid_gpu_tiers.add(tier_row["tier"])

        self.assertIsInstance(self.center.get("apps"), list)
        corpus_entries = list(self.corpus.get("app", [])) + list(self.corpus.get("bundle", []))
        self.assertEqual(len(corpus_entries), len(self.center["apps"]))

        seen_ids: set[str] = set()
        for entry in corpus_entries:
            app_id = entry["id"]
            self.assertNotIn(app_id, seen_ids, f"Duplicate corpus id: {app_id}")
            seen_ids.add(app_id)
            self.assertTrue(entry["name"].strip())
            self.assertTrue(str(entry["version"]).strip())
            self.assertIn(entry["arch"], ALLOWED_ARCHES)
            self.assertIn(entry["kind"], ALLOWED_KINDS)
            self.assertRegex(entry["sha256"], SHA256_RE, f"Bad sha256 on {app_id}")

        center_ids = {a["id"] for a in self.center["apps"]}
        self.assertEqual(seen_ids, center_ids)

        for app in self.center["apps"]:
            self.assertEqual(set(app.keys()), EXPECTED_APP_KEYS, f"Key drift on {app['id']}")
            self.assertIn(app["arch"], ALLOWED_ARCHES)
            self.assertIn(app["kind"], ALLOWED_KINDS)
            self.assertIn(app["status"], ALLOWED_CENTER_STATUSES)
            self.assertRegex(app["sha256"], SHA256_RE)
            self.assertIn(app["min_gpu_tier"], valid_gpu_tiers)
            self.assertIsInstance(app["terminal"], bool)
            self.assertIsInstance(app["wayland_ready"], bool)
            self.assertIsInstance(app["mime_types"], list)

    def test_compat_report_schema_validates_strictly_and_rejects_malformed(self) -> None:
        cr = self.compat_report
        self.assertEqual(cr.SCHEMA, "wcos-compat-report-v1")

        valid = cr.build_report_preview(
            app_id="7zip-7zr-26.06",
            app_version="26.06",
            wcos_version="0.6.0",
            wine_version="9.0",
            observed_status="works",
            failed_checks=[],
            gpu_tier="Desktop-only",
            comment="Runs cleanly in offline check.",
        )
        errs = cr.verify_report_privacy(valid)
        self.assertEqual(errs, [], f"Valid report rejected: {errs}")

        # 1. Wrong schema version
        bad_schema = dict(valid, schema="wcos-compat-report-v99")
        self.assertTrue(cr.verify_report_privacy(bad_schema))

        # 2. Unknown extra field
        extra_key = dict(valid, unexpected_field="boom")
        self.assertTrue(cr.verify_report_privacy(extra_key))

        # 3. Invalid status enum
        bad_status = dict(valid, observed_status="definitely_broken")
        self.assertTrue(cr.verify_report_privacy(bad_status))

        # 4. Path-traversal app_id
        bad_id = dict(valid, app_id="../etc/passwd")
        self.assertTrue(cr.verify_report_privacy(bad_id))

        # 5. Malformed JSON, array root, and oversized report files fail closed cleanly
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            trunc = tmp_dir / "truncated.json"
            trunc.write_text('{"schema": "wcos-compat-report-v1"', encoding="utf-8")
            parsed, errs = cr.load_and_verify_report_file(trunc)
            self.assertIsNone(parsed)
            self.assertTrue(errs)

            arr = tmp_dir / "array.json"
            arr.write_text("[]", encoding="utf-8")
            _parsed, errs = cr.load_and_verify_report_file(arr)
            self.assertTrue(errs)

            huge = tmp_dir / "huge.json"
            huge.write_text(" " * (cr.MAX_REPORT_BYTES + 128), encoding="utf-8")
            parsed, errs = cr.load_and_verify_report_file(huge)
            self.assertIsNone(parsed)
            self.assertTrue(errs)

    def test_firstboot_migration_schema_and_malformed_input_safety(self) -> None:
        fb = self.firstboot
        self.assertEqual(fb.SCHEMA, "wcos-firstboot-migrate-v1")

        # Forbidden system paths are refused fail-closed
        for bad_sys in ("/dev", "/proc", "/sys"):
            res_sys = fb.inspect_windows_user_data(Path(bad_sys))
            self.assertFalse(res_sys["ok"])
            self.assertTrue(res_sys["read_only"])
            self.assertTrue(res_sys["errors"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # Malformed compat_center.json fails closed cleanly
            bad_center = tmp_dir / "bad_center.json"
            bad_center.write_text("{not-json", encoding="utf-8")
            work_dir = tmp_dir / "work"
            work_dir.mkdir()
            res_bad = fb.verify_core_corpus_prefix(work_dir, compat_center_path=bad_center)
            self.assertFalse(res_bad["ok"])
            self.assertTrue(res_bad["errors"])

            empty_center = tmp_dir / "empty_center.json"
            empty_center.write_text("{}", encoding="utf-8")
            res_empty = fb.verify_core_corpus_prefix(work_dir, compat_center_path=empty_center)
            self.assertFalse(res_empty["ok"])

            # Valid read-only synthetic Windows folder produces versioned schema
            win_root = tmp_dir / "win-ro"
            (win_root / "Documents").mkdir(parents=True)
            (win_root / "Documents" / "notes.txt").write_text("hello", encoding="utf-8")
            handoff = fb.build_firstboot_handoff(
                windows_profile_dir=win_root,
                compat_center_path=COMPAT_CENTER_JSON,
            )
            self.assertEqual(handoff["schema"], fb.SCHEMA)
            self.assertTrue(handoff["windows_user_data"]["ok"])
            self.assertTrue(handoff["windows_user_data"]["read_only"])
            self.assertEqual(handoff["windows_user_data"]["folders"]["Documents"]["files"], 1)

    def test_zero_hardcoded_user_paths_and_zero_network_imports_ast(self) -> None:
        for data_path in (CORPUS_TOML, COMPAT_CENTER_JSON):
            low = data_path.read_text(encoding="utf-8").lower()
            for token in FORBIDDEN_USER_PATH_TOKENS:
                self.assertNotIn(token, low, f"{data_path.name} contains hardcoded path token {token!r}")

        for py_path in (
            GEN_COMPAT_CENTER_PY,
            COMPAT_REPORT_PY,
            FIRSTBOOT_MIGRATE_PY,
            Path(__file__).resolve(),
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")


if __name__ == "__main__":
    unittest.main()
