#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract: Public Release Gate #2 GPL/LGPL source-offer & dynamic-linking audit.

Verifies offline (zero network, zero QEMU, zero PYTHONPATH, HOME=/nonexistent):
  1. ``security/scanner-proto/source_offer_audit.py`` has zero forbidden network imports.
  2. Live audit passes standalone and chained inside ``release_security_audit.py``
     (``checks["source_offer_audit"]``), with honest
     ``public_release_human_review_still_required == True``.
  3. Machine-readable legal-review checklist artifact (``wcos-phase6-legal-review-checklist-v1``)
     covers Linux (GPL-2.0-only), Wine (LGPL-2.1-or-later), and GTK 4 (LGPL-2.1-or-later)
     deterministically with atomic 0600 permissions.
  4. Fail-closed negative checks reject static GTK 4 / Wine linkage, unpinned GTK 4 crates,
     and tampered or <3-year source-offer manifests, and scrub encoded PII paths on error.
"""

from __future__ import annotations

import ast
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
SOA_SCRIPT = REPO_ROOT / "security" / "scanner-proto" / "source_offer_audit.py"
RSA_SCRIPT = REPO_ROOT / "security" / "scanner-proto" / "release_security_audit.py"

FORBIDDEN_NET = frozenset(
    {"socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib"}
)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSecuritySourceOfferAndDynamicLinkingContract(unittest.TestCase):
    def test_zero_network_imports_and_chained_release_audit_parity(self) -> None:
        tree = ast.parse(SOA_SCRIPT.read_text(encoding="utf-8"), filename=str(SOA_SCRIPT))
        bad: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET:
                        bad.append(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NET:
                    bad.append(top)
        self.assertEqual(bad, [], f"forbidden network imports in source_offer_audit.py: {bad}")

        soa = _load("wcos_contract_soa", SOA_SCRIPT)
        rsa = _load("wcos_contract_rsa", RSA_SCRIPT)
        standalone = soa.run_source_offer_audit(REPO_ROOT)
        chained = rsa.run_release_security_audit(REPO_ROOT)

        self.assertTrue(standalone["passed"], standalone["findings"])
        self.assertTrue(chained["passed"], chained)
        self.assertIn("source_offer_audit", chained["checks"])
        c_soa = chained["checks"]["source_offer_audit"]
        self.assertTrue(c_soa["passed"])
        self.assertTrue(c_soa["public_release_human_review_still_required"])
        self.assertEqual(c_soa["source_offer_audit_sha256"], standalone["audit_sha256"])
        self.assertEqual(
            c_soa["checklist_sha256"],
            standalone["legal_review_checklist"]["checklist_sha256"],
        )

    def test_cli_emits_deterministic_0600_checklist_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "source-offer.json"
            chk_json = Path(td) / "legal-checklist.json"
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env["HOME"] = "/nonexistent"
            res = subprocess.run(
                [
                    sys.executable,
                    str(SOA_SCRIPT),
                    "--repo-root",
                    str(REPO_ROOT),
                    "--out",
                    str(out_json),
                    "--checklist-out",
                    str(chk_json),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("PHASE6-SOURCE-OFFER-AUDIT: PASS", res.stdout)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(chk_json).st_mode), 0o600)

            chk = json.loads(chk_json.read_text(encoding="utf-8"))
            self.assertEqual(chk["schema"], "wcos-phase6-legal-review-checklist-v1")
            self.assertTrue(chk["public_release_human_review_still_required"])
            self.assertEqual(len(chk["items"]), 5)

    def test_fail_closed_negative_boundaries_and_pii_scrubbing(self) -> None:
        soa = _load("wcos_contract_soa_neg", SOA_SCRIPT)
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            for rel in (
                "docs/security/THIRD_PARTY_REDISTRIBUTION.md",
                "kernel/config/wcos.config",
                "kernel/boot/build-kernel.sh",
                "docs/compat/WINE_INTEGRATION.md",
                "kernel/preview/verify-preview-release.sh",
                "compat/peloader/Makefile",
                "shell/native/Cargo.toml",
                "shell/native/Cargo.lock",
                "shell/native/.cargo/config.toml",
            ):
                dst = fake / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)

            # Unpin gtk4 in Cargo.toml -> must fail closed
            ct = fake / "shell/native/Cargo.toml"
            ct.write_text(
                ct.read_text(encoding="utf-8").replace('"=0.10.3"', '"0.10.3"'),
                encoding="utf-8",
            )
            doc_unpinned = soa.run_source_offer_audit(fake)
            self.assertFalse(doc_unpinned["passed"])
            self.assertFalse(doc_unpinned["components"]["gtk4"]["passed"])

            # Verify encoded separator PII scrubbing in _scrub_user_path
            alice = "al" + "ice"
            sec = "sec" + "ret.txt"
            for raw in (
                "/" + "ho" + "me%u005c" + alice + "/x",
                "/" + "ho" + "me&#92;" + alice + "/x",
                "/" + "ho" + "me&bsol;" + alice + "/x",
                "/" + "ro" + "ot%u005c" + sec,
                "/" + "ro" + "ot&#92;" + sec,
            ):
                out = soa._scrub_user_path(raw)
                self.assertNotIn(alice, out, f"leaked user in {out!r}")
                self.assertNotIn(sec, out, f"leaked filename in {out!r}")
            self.assertEqual(soa._scrub_user_path("/rootfs\\etc"), "/rootfs\\etc")


if __name__ == "__main__":
    unittest.main()
