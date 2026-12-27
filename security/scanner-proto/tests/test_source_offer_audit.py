#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for security/scanner-proto/source_offer_audit.py."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
AUDIT_SCRIPT = REPO_ROOT / "security" / "scanner-proto" / "source_offer_audit.py"


def _load_audit():
    spec = importlib.util.spec_from_file_location("wcos_unit_source_offer_audit", AUDIT_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _copy_minimal_repo(dst: Path) -> None:
    rel_files = (
        "docs/security/THIRD_PARTY_REDISTRIBUTION.md",
        "kernel/config/wcos.config",
        "kernel/boot/build-kernel.sh",
        "docs/compat/WINE_INTEGRATION.md",
        "kernel/preview/verify-preview-release.sh",
        "compat/peloader/Makefile",
        "shell/native/Cargo.toml",
        "shell/native/Cargo.lock",
        "shell/native/.cargo/config.toml",
    )
    for rel in rel_files:
        src = REPO_ROOT / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)


class TestSourceOfferAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_audit()

    def test_live_repo_passes_and_writes_0600_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_audit = Path(td) / "audit.json"
            out_chk = Path(td) / "checklist.json"
            doc1 = self.mod.run_source_offer_audit(
                REPO_ROOT, out_path=out_audit, checklist_out_path=out_chk
            )
            doc2 = self.mod.run_source_offer_audit(REPO_ROOT)
            self.assertTrue(doc1["passed"], doc1["findings"])
            self.assertEqual(doc1["schema"], "wcos-phase6-source-offer-audit-v1")
            self.assertEqual(doc1["audit_sha256"], doc2["audit_sha256"])
            self.assertTrue(doc1["public_release_human_review_still_required"])
            self.assertFalse(doc1["source_offer_bundle_packaged"])
            self.assertEqual(stat.S_IMODE(os.lstat(out_audit).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_chk).st_mode), 0o600)

            chk = json.loads(out_chk.read_text(encoding="utf-8"))
            self.assertEqual(chk["schema"], "wcos-phase6-legal-review-checklist-v1")
            self.assertTrue(chk["public_release_human_review_still_required"])
            ids = [i["id"] for i in chk["items"]]
            self.assertEqual(
                ids,
                [
                    "GATE2-DOC-01",
                    "GATE2-LINUX-01",
                    "GATE2-WINE-01",
                    "GATE2-GTK4-01",
                    "GATE2-OFFER-01",
                ],
            )
            self.assertEqual(chk["items"][-1]["status"], "PENDING_HUMAN_SIGNOFF")

    def test_valid_and_invalid_source_offer_manifest(self) -> None:
        base = self.mod.run_source_offer_audit(REPO_ROOT)
        cfg_sha = base["components"]["linux-kernel"]["config_sha256"]
        good_manifest = {
            "components": {
                "linux-kernel": {
                    "spdx": "GPL-2.0-only",
                    "version": "7.3.9",
                    "upstream_url": "https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.9.tar.xz",
                    "written_offer_valid_years": 3,
                    "config_sha256": cfg_sha,
                },
                "wine": {
                    "spdx": "LGPL-2.1-or-later",
                    "version": "10.0",
                    "upstream_url": "https://dl.winehq.org/wine/source/10.x/wine-10.0.tar.xz",
                    "source_tarball_sha256": "a" * 64,
                },
                "gtk4": {
                    "spdx": "LGPL-2.1-or-later",
                    "version": "4.18.0",
                    "upstream_url": "https://download.gnome.org/sources/gtk/4.18/gtk-4.18.0.tar.xz",
                    "written_offer_valid_years": 3,
                },
            }
        }
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "offer.json"
            mp.write_text(json.dumps(good_manifest), encoding="utf-8")
            ok_doc = self.mod.run_source_offer_audit(REPO_ROOT, source_offer_manifest=mp)
            self.assertTrue(ok_doc["passed"], ok_doc["findings"])
            self.assertTrue(ok_doc["source_offer_bundle_packaged"])
            self.assertTrue(ok_doc["public_release_human_review_still_required"])

            # Tamper config_sha256 and shorten written offer below 3 years -> fail-closed
            bad_manifest = json.loads(json.dumps(good_manifest))
            bad_manifest["components"]["linux-kernel"]["config_sha256"] = "0" * 64
            bad_manifest["components"]["gtk4"]["written_offer_valid_years"] = 2
            mp.write_text(json.dumps(bad_manifest), encoding="utf-8")
            bad_doc = self.mod.run_source_offer_audit(REPO_ROOT, source_offer_manifest=mp)
            self.assertFalse(bad_doc["passed"])
            self.assertFalse(bad_doc["source_offer_bundle_packaged"])
            self.assertEqual(bad_doc["legal_review_checklist"]["items"][-1]["status"], "FAIL")

    def test_static_linking_and_unpinned_gtk4_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_repo = Path(td) / "repo"
            _copy_minimal_repo(fake_repo)
            self.assertTrue(self.mod.run_source_offer_audit(fake_repo)["passed"])

            # Inject static GTK 4 linkage
            cfg = fake_repo / "shell/native/.cargo/config.toml"
            cfg.write_text(
                cfg.read_text(encoding="utf-8") + '\n# bad: static=gtk4\n',
                encoding="utf-8",
            )
            doc_gtk = self.mod.run_source_offer_audit(fake_repo)
            self.assertFalse(doc_gtk["passed"])
            self.assertFalse(doc_gtk["components"]["gtk4"]["dynamic_linking_ok"])

            # Restore config, inject static libwine.a linkage
            shutil.copy2(REPO_ROOT / "shell/native/.cargo/config.toml", cfg)
            mk = fake_repo / "compat/peloader/Makefile"
            mk.write_text(mk.read_text(encoding="utf-8") + "\n# bad: -l:libwine.a\n", encoding="utf-8")
            doc_wine = self.mod.run_source_offer_audit(fake_repo)
            self.assertFalse(doc_wine["passed"])
            self.assertFalse(doc_wine["components"]["wine"]["dynamic_linking_ok"])

    def test_symlink_and_special_fs_refused_with_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sym = Path(td) / "out.json"
            sym.symlink_to(Path(td) / "target.json")
            with self.assertRaises(self.mod.SourceOfferAuditError):
                self.mod.run_source_offer_audit(REPO_ROOT, out_path=sym)
            with self.assertRaises(self.mod.SourceOfferAuditError):
                self.mod.run_source_offer_audit(REPO_ROOT, out_path=Path("/proc/self/environ"))

        # CLI fails closed on missing repo with scrubbed encoded PII path
        pii = "/" + "ho" + "me%u005c" + "al" + "ice/x"
        res = subprocess.run(
            [sys.executable, str(AUDIT_SCRIPT), "--repo-root", pii],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)
        self.assertNotIn("al" + "ice", res.stderr)


if __name__ == "__main__":
    unittest.main()
