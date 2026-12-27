#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for security/scanner-proto/source_bundle_manifest.py."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "security" / "scanner-proto" / "source_bundle_manifest.py"


def _load():
    spec = importlib.util.spec_from_file_location("wcos_unit_source_bundle_manifest", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


class TestSourceBundleManifest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load()
        cls.live = cls.mod.generate_manifest(REPO_ROOT)

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name).resolve()

    def _copy_repo(self) -> Path:
        dst = self.tmp / "repo"
        rels = {
            "docs/security/THIRD_PARTY_REDISTRIBUTION.md",
            "kernel/config/wcos.config",
            "kernel/boot/build-kernel.sh",
            "docs/compat/WINE_INTEGRATION.md",
            "kernel/preview/verify-preview-release.sh",
            "compat/peloader/Makefile",
            "shell/native/Cargo.toml",
            "shell/native/Cargo.lock",
            "shell/native/.cargo/config.toml",
            self.mod.LINUX_PIN,
            self.mod.WINE_PIN,
            self.mod.GTK_PIN,
        }
        for comp in self.live["components"].values():
            rels.update(item["repository_path"] for item in comp["repository_files"])
        rels.update(item["repository_path"] for item in self.live["project_licence_files"])
        for rel in sorted(rels):
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, target)
        return dst

    def _replace(self, root: Path, rel: str, old: str, new: str) -> None:
        path = root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def test_lists_recorded_sources_licences_and_draft_offer(self) -> None:
        doc = self.live
        self.assertEqual(doc["schema"], "wcos-phase6-source-bundle-manifest-v1")
        comps = doc["components"]
        self.assertEqual(set(comps), {"linux-kernel", "wine", "gtk4"})
        self.assertEqual(comps["linux-kernel"]["spdx"], "GPL-2.0-only")
        self.assertEqual(comps["wine"]["spdx"], "LGPL-2.1-or-later")
        self.assertEqual(comps["gtk4"]["spdx"], "LGPL-2.1-or-later")
        self.assertEqual(
            comps["linux-kernel"]["config_sha256"],
            hashlib.sha256((REPO_ROOT / "kernel/config/wcos.config").read_bytes()).hexdigest(),
        )
        for comp, rec in comps.items():
            with self.subTest(component=comp):
                record = (REPO_ROOT / rec["version_record"]["path"]).read_text(encoding="utf-8")
                self.assertIn(rec["version"], record)
                self.assertTrue(rec["upstream_url"].startswith("https://"))
                self.assertIn(rec["version"], rec["upstream_url"])
                self.assertEqual(rec["licence"]["spdx"], rec["spdx"])
                self.assertTrue(rec["licence"]["files"])
                self.assertIsNone(rec["source_archive"]["sha256"])
                self.assertEqual(rec["source_archive"]["status"], "TO_COLLECT")
                self.assertIn(rec["version"], doc["written_offer"]["text"])
        self.assertEqual(doc["written_offer"]["valid_years"], 3)
        self.assertEqual(doc["written_offer"]["status"], "DRAFT")
        self.assertTrue(doc["written_offer"]["contact_required"])
        self.assertIs(doc["public_release_human_review_still_required"], True)
        self.assertIs(doc["source_offer_bundle_packaged"], False)
        self.assertIs(doc["signed"], False)

    def test_deterministic_private_output_and_existing_audit(self) -> None:
        out = self.tmp / "manifest.json"
        with mock.patch.object(
            self.mod.audit, "run_source_offer_audit", wraps=self.mod.audit.run_source_offer_audit
        ) as spy:
            doc = self.mod.generate_manifest(REPO_ROOT, out_path=out)
        self.assertTrue(any(call.kwargs.get("source_offer_manifest") is not None for call in spy.call_args_list))
        self.assertEqual(doc, self.live)
        self.assertEqual(stat.S_IMODE(os.lstat(out).st_mode), 0o600)
        first = out.read_bytes()
        self.mod.generate_manifest(REPO_ROOT, out_path=out)
        self.assertEqual(first, out.read_bytes())
        self.assertEqual(self.mod.verify_manifest(REPO_ROOT, out), doc)

    def test_local_archives_are_hashed_and_rechecked(self) -> None:
        archive = self.tmp / "wine-source.tar"
        archive.write_bytes(b"synthetic source archive")
        out = self.tmp / "manifest.json"
        doc = self.mod.generate_manifest(REPO_ROOT, out_path=out, archives={"wine": archive})
        wine = doc["components"]["wine"]
        self.assertEqual(wine["source_tarball_sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertNotIn(str(self.tmp), out.read_text(encoding="utf-8"))
        self.assertIs(doc["source_offer_bundle_packaged"], False)
        self.mod.verify_manifest(REPO_ROOT, out, archives={"wine": archive})
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(REPO_ROOT, out_path=archive, archives={"wine": archive})
        archive.write_bytes(b"changed synthetic source archive")
        with self.assertRaises(self.mod.Error):
            self.mod.verify_manifest(REPO_ROOT, out, archives={"wine": archive})
        archive.write_bytes(b"")
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(REPO_ROOT, archives={"wine": archive})

    def test_missing_ambiguous_and_mismatched_versions_fail(self) -> None:
        root = self._copy_repo()
        self.assertEqual(self.mod.generate_manifest(root), self.live)
        pin = root / self.mod.LINUX_PIN
        original = pin.read_text(encoding="utf-8")
        version = self.live["components"]["linux-kernel"]["version"]
        line = f'KVER="{version}"'
        for replacement in ("KVER=", line + "\n" + line):
            with self.subTest(replacement=replacement):
                pin.write_text(original.replace(line, replacement, 1), encoding="utf-8")
                with self.assertRaises(self.mod.Error):
                    self.mod.generate_manifest(root)
        pin.write_text(original, encoding="utf-8")

        wine = self.live["components"]["wine"]["version"]
        self._replace(root, self.mod.WINE_PIN, f"| {wine} |", "| 99.0-1 |")
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root)

    def test_failed_audit_does_not_replace_existing_output(self) -> None:
        root = self._copy_repo()
        out = self.tmp / "manifest.json"
        self.mod.generate_manifest(root, out_path=out)
        before = out.read_bytes()
        cfg = root / "shell/native/.cargo/config.toml"
        with cfg.open("a", encoding="utf-8") as fh:
            fh.write("\n# static=gtk4\n")
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root, out_path=out)
        self.assertEqual(out.read_bytes(), before)

    def test_manifest_validation_failure_is_propagated(self) -> None:
        real = self.mod.audit.run_source_offer_audit

        def reject(root, **kwargs):
            result = real(root, **kwargs)
            if kwargs.get("source_offer_manifest") is not None:
                result["passed"] = False
                result["findings"] = ["synthetic manifest rejection"]
            return result

        out = self.tmp / "manifest.json"
        with mock.patch.object(self.mod.audit, "run_source_offer_audit", side_effect=reject):
            with self.assertRaisesRegex(self.mod.Error, "synthetic manifest rejection"):
                self.mod.generate_manifest(REPO_ROOT, out_path=out)
        self.assertFalse(out.exists())

    def test_stale_manifest_and_kernel_patches(self) -> None:
        root = self._copy_repo()
        out = self.tmp / "manifest.json"
        self.mod.generate_manifest(root, out_path=out)
        patches = root / "kernel" / "patches"
        patches.mkdir(parents=True, exist_ok=True)
        (patches / "0001-synthetic.patch").write_text("synthetic patch\n", encoding="utf-8")
        with self.assertRaises(self.mod.Error):
            self.mod.verify_manifest(root, out)
        doc = self.mod.generate_manifest(root, out_path=out)
        paths = [f["repository_path"] for f in doc["components"]["linux-kernel"]["repository_files"]]
        self.assertIn("kernel/patches/0001-synthetic.patch", paths)
        (patches / "link.patch").symlink_to(patches / "0001-synthetic.patch")
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root)

    def test_unsafe_outputs_and_inputs_are_refused(self) -> None:
        root = self._copy_repo()
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root, out_path=root / "LICENSE")
        unrelated = self.tmp / "unrelated.json"
        unrelated.write_text(json.dumps({"keep": True}), encoding="utf-8")
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root, out_path=unrelated)
        self.assertEqual(json.loads(unrelated.read_text(encoding="utf-8")), {"keep": True})

        link = self.tmp / "link.json"
        link.symlink_to(unrelated)
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root, out_path=link)
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root, archives={"linux-kernel": link})
        with self.assertRaises(self.mod.Error):
            self.mod.generate_manifest(root, out_path=Path("/proc/wcos-manifest.json"))


if __name__ == "__main__":
    unittest.main()
