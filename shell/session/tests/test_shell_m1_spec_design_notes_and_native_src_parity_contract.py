#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/M1_SPEC.md, docs/design-notes/, and shell/native/src/.

Locks:
1. 100% MPL-2.0 SPDX, zero broken relative links, and zero /home/box or
   /workspace/ host path leaks across shell/M1_SPEC.md and all 8 files in
   docs/design-notes/ (README.md, TEMPLATE.md, DN-0001..DN-0006), plus
   read-only existence of docs/adr/0003-shell-on-wayland.md.
2. 1:1 index parity between docs/design-notes/README.md and DN-0001..DN-0006.
3. 100% MPL-2.0 SPDX, zero outbound network tokens, zero /home/box leaks,
   and json.rs byte-identity across all Rust source files in shell/native/src/.
4. Offline execution of testing/smoke/shell_quiet.py --scan-only under
   HOME=/nonexistent passes with SHELL-QUIET-TEXT: PASS.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_M1_SPEC = REPO_ROOT / "shell" / "M1_SPEC.md"
DESIGN_NOTES_DIR = REPO_ROOT / "docs" / "design-notes"
ADR_0003 = REPO_ROOT / "docs" / "adr" / "0003-shell-on-wayland.md"
SHELL_NATIVE_SRC = REPO_ROOT / "shell" / "native" / "src"
SHELL_QUIET = REPO_ROOT / "testing" / "smoke" / "shell_quiet.py"

DOC_HOST_RE = re.compile(r"(/workspace/|/home/box\b)", re.IGNORECASE)
RS_NET_RE = re.compile(
    r"\b(std::net|TcpStream|TcpListener|UdpSocket|reqwest|hyper|ureq|curl|wget)\b"
)


class ShellM1SpecDesignNotesAndNativeSrcParityContractTest(unittest.TestCase):
    def test_shell_m1_spec_and_design_notes_spdx_links_and_index_parity(self) -> None:
        self.assertTrue(SHELL_M1_SPEC.is_file())
        self.assertTrue(ADR_0003.is_file(), "Read-only ADR-0003 must exist")

        dn_files = sorted(DESIGN_NOTES_DIR.glob("*.md"))
        dn_names = [p.name for p in dn_files]
        self.assertIn("README.md", dn_names)
        self.assertIn("TEMPLATE.md", dn_names)
        dn_numbered = [n for n in dn_names if n.startswith("DN-")]
        self.assertEqual(
            dn_numbered,
            [
                "DN-0001-desktop-security-status.md",
                "DN-0002-desktop-image.md",
                "DN-0003-app-isolation.md",
                "DN-0004-contents-not-inspected.md",
                "DN-0005-scan-on-open.md",
                "DN-0006-app-data-partition.md",
            ],
        )

        readme_txt = (DESIGN_NOTES_DIR / "README.md").read_text(encoding="utf-8")
        for dn in dn_numbered:
            self.assertIn(dn, readme_txt, f"Design note {dn} missing from docs/design-notes/README.md")

        for doc in (SHELL_M1_SPEC, *dn_files):
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:250], f"Missing SPDX in {doc}")
            self.assertIsNone(DOC_HOST_RE.search(txt), f"Unexpected host path in {doc}")
            for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if lnk.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                target = (doc.parent / lnk.split("#")[0]).resolve()
                self.assertTrue(target.exists(), f"Broken relative link {lnk!r} in {doc}")

        spec_txt = SHELL_M1_SPEC.read_text(encoding="utf-8")
        self.assertIn("wcos-explorer", spec_txt)

    def test_shell_native_rust_src_spdx_zero_network_and_json_rs_parity(self) -> None:
        rs_files = sorted(SHELL_NATIVE_SRC.rglob("*.rs"))
        self.assertGreaterEqual(len(rs_files), 60)

        for p in rs_files:
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:250], f"Missing SPDX in {p}")
            self.assertIsNone(RS_NET_RE.search(txt), f"Unexpected network token in {p}")
            self.assertNotIn("/home/box", txt, f"Unexpected /home/box path in {p}")

        self.assertEqual(
            (SHELL_NATIVE_SRC / "json.rs").read_bytes(),
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

    def test_shell_quiet_scan_only_passes_offline(self) -> None:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
        res = subprocess.run(
            [sys.executable, str(SHELL_QUIET), "--scan-only"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("SHELL-QUIET-TEXT: PASS", res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
