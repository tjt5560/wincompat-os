#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the offline corresponding-source bundle manifest (Gate #2)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
GENERATOR = PROTO / "source_bundle_manifest.py"
AUDIT = PROTO / "source_offer_audit.py"


def _run(script: Path, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        check=False,
        timeout=60,
    )


class TestSecuritySourceBundleManifestContract(unittest.TestCase):
    def test_offline_generator_without_signing_or_runtime_dependency(self) -> None:
        tree = ast.parse(GENERATOR.read_text(encoding="utf-8"))
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        forbidden = {
            "socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp",
            "ftplib", "smtplib", "subprocess", "cryptography", "nacl", "secrets",
        }
        self.assertEqual(imports & forbidden, set())
        self.assertTrue(os.access(GENERATOR, os.X_OK))
        for runtime in ("wcos_dbus.py", "engine_worker.py"):
            self.assertNotIn("source_bundle_manifest", (PROTO / runtime).read_text(encoding="utf-8"))

    def test_cli_manifest_passes_existing_audit_and_keeps_human_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            out = tmp / "manifest.json"
            generated = _run(GENERATOR, "--repo-root", str(REPO_ROOT), "--out", str(out), cwd=tmp)
            self.assertEqual(generated.returncode, 0, generated.stderr)
            self.assertIn("SOURCE-BUNDLE-MANIFEST: PASS", generated.stdout)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            doc = json.loads(out.read_text(encoding="utf-8"))

            self.assertEqual(
                {name: rec["spdx"] for name, rec in doc["components"].items()},
                {
                    "linux-kernel": "GPL-2.0-only",
                    "wine": "LGPL-2.1-or-later",
                    "gtk4": "LGPL-2.1-or-later",
                },
            )
            self.assertIs(doc["public_release_human_review_still_required"], True)
            self.assertIs(doc["source_offer_bundle_packaged"], False)
            self.assertEqual(doc["legal_review"]["status"], "PENDING_HUMAN_SIGNOFF")
            self.assertGreaterEqual(doc["written_offer"]["valid_years"], 3)
            for rec in doc["components"].values():
                self.assertIn(rec["version"], doc["written_offer"]["text"])
                self.assertIn(rec["spdx"], doc["written_offer"]["text"])
                self.assertTrue(rec["licence"]["files"])

            audited = _run(
                AUDIT, "--repo-root", str(REPO_ROOT),
                "--source-offer-manifest", str(out), "--json", cwd=tmp,
            )
            self.assertEqual(audited.returncode, 0, audited.stderr)
            report = json.loads(audited.stdout)
            self.assertTrue(report["source_offer_manifest"]["provided"])
            self.assertTrue(report["source_offer_manifest"]["passed"])
            self.assertIs(report["public_release_human_review_still_required"], True)

            verified = _run(GENERATOR, "--repo-root", str(REPO_ROOT), "--verify", str(out), cwd=tmp)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            stdout = _run(GENERATOR, "--repo-root", str(REPO_ROOT), cwd=tmp)
            self.assertEqual(stdout.returncode, 0, stdout.stderr)
            self.assertEqual(json.loads(stdout.stdout), doc)

    def test_modified_manifests_are_rejected_even_with_recomputed_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            out = tmp / "manifest.json"
            generated = _run(GENERATOR, "--out", str(out))
            self.assertEqual(generated.returncode, 0, generated.stderr)
            original = out.read_text(encoding="utf-8")

            def clear_review(d):
                d["public_release_human_review_still_required"] = False

            def change_licence(d):
                d["components"]["linux-kernel"]["spdx"] = "MIT"

            def change_version(d):
                d["components"]["wine"]["version"] = "0.0"

            def shorten_offer(d):
                d["components"]["gtk4"]["written_offer_valid_years"] = 2

            def remove_offer(d):
                d["written_offer"]["text"] = ""

            def claim_packaged(d):
                d["source_offer_bundle_packaged"] = True

            for mutate in (
                clear_review, change_licence, change_version,
                shorten_offer, remove_offer, claim_packaged,
            ):
                with self.subTest(mutation=mutate.__name__):
                    doc = json.loads(original)
                    mutate(doc)
                    doc.pop("manifest_sha256")
                    canon = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)
                    doc["manifest_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
                    out.write_text(json.dumps(doc), encoding="utf-8")
                    result = _run(GENERATOR, "--verify", str(out))
                    self.assertEqual(result.returncode, 2, result.stdout)
                    self.assertIn("SOURCE-BUNDLE-MANIFEST: FAIL", result.stderr)

            duplicate = original.replace(
                '"public_release_human_review_still_required": true',
                '"public_release_human_review_still_required": false, '
                '"public_release_human_review_still_required": true',
                1,
            )
            self.assertNotEqual(duplicate, original)
            out.write_text(duplicate, encoding="utf-8")
            self.assertEqual(_run(GENERATOR, "--verify", str(out)).returncode, 2)

            user = "al" + "ice"
            missing = "/" + "ho" + "me%u005c" + user + "/x"
            result = _run(GENERATOR, "--repo-root", missing)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(user, result.stderr)


if __name__ == "__main__":
    unittest.main()
