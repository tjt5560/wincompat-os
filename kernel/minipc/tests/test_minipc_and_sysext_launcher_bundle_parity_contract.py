#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only kernel/minipc and kernel/sysext launcher, bundle, and sysext parity contract.

Verifies across kernel/minipc/{make-bundle.sh,run-wcos.sh,run-wcos.ps1,setup-check.ps1,README.md}
and kernel/sysext/{build-gpu-sysext.py,verify-gpu-sysext.py,README.md} in a clean non-.git archive
(HOME=/nonexistent, zero network, zero QEMU, zero PYTHONPATH):
- Strict MPL-2.0 SPDX headers, valid bash/python syntax, Set-StrictMode, and zero #g' PII sed rules.
- Linux run-wcos.sh vs Windows run-wcos.ps1 offline-by-default (-nic none) and CLI/QEMU parity.
- README doc accuracy, zero broken relative links, and zero hardcoded personal paths.
- Clean-archive runtime PII scrub (preserving /rootfs-wine) and verify-gpu-sysext.py fail-closed guard.
"""
from __future__ import annotations

import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
MINIPC = REPO / "kernel" / "minipc"
SYSEXT = REPO / "kernel" / "sysext"


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


class TestMinipcAndSysextLauncherBundleParity(unittest.TestCase):
    def test_spdx_syntax_and_safe_hygiene(self) -> None:
        sh_files = [MINIPC / "make-bundle.sh", MINIPC / "run-wcos.sh"]
        ps_files = [MINIPC / "run-wcos.ps1", MINIPC / "setup-check.ps1"]
        py_files = [SYSEXT / "build-gpu-sysext.py", SYSEXT / "verify-gpu-sysext.py"]

        for p in (*sh_files, *ps_files, *py_files):
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:400], str(p))

        for sh in sh_files:
            txt = sh.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", txt, str(sh))
            bad_sed = re.findall(r"s#[^\n]*(?:Users|home|/root)[^\n]*#g'", txt)
            self.assertEqual(bad_sed, [], f"{sh.name}: case-sensitive PII sed rule(s): {bad_sed}")
            if "mktemp" in txt:
                self.assertIn("trap ", txt, f"{sh.name}: uses mktemp without trap cleanup")
            r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, env=_clean_env(), timeout=15)
            self.assertEqual(r.returncode, 0, f"{sh.name}: {r.stderr}")

        for ps in ps_files:
            txt = ps.read_text(encoding="utf-8")
            self.assertIn("Set-StrictMode -Version Latest", txt, str(ps))
            self.assertIn("$ErrorActionPreference", txt, str(ps))
        self.assertRegex(
            (MINIPC / "run-wcos.ps1").read_text(encoding="utf-8"),
            r"\$ErrorActionPreference\s*=\s*['\"]Stop['\"]",
        )

        for py in py_files:
            py_compile.compile(str(py), doraise=True)
            txt = py.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"^\s*(?:import|from)\s+(?:urllib|requests|httpx|aiohttp|http\.client)\b", txt, re.M),
                f"{py.name}: unexpected outbound network import",
            )

    def test_linux_sh_and_windows_ps1_offline_and_flag_parity(self) -> None:
        sh_txt = (MINIPC / "run-wcos.sh").read_text(encoding="utf-8")
        ps_txt = (MINIPC / "run-wcos.ps1").read_text(encoding="utf-8")

        # Offline-by-default QEMU isolation in BOTH launchers
        self.assertIn("-nic none", sh_txt)
        self.assertRegex(ps_txt, r"['\"]-nic['\"],\s*['\"]none['\"]")

        # Machine, reboot, default SMP, boot/wine RAM, and SHA256SUMS parity
        self.assertIn("q35,accel=", sh_txt)
        self.assertRegex(ps_txt, r"['\"]-machine['\"],\s*['\"]q35['\"]")
        self.assertIn("-no-reboot", sh_txt)
        self.assertIn("-no-reboot", ps_txt)
        self.assertIn("512M", sh_txt)
        self.assertIn("3G", sh_txt)
        self.assertIn("512M", ps_txt)
        self.assertIn("3G", ps_txt)
        self.assertIn("SHA256SUMS", sh_txt)
        self.assertIn("SHA256SUMS", ps_txt)

        for sh_flag, ps_param in (
            ("--smp", "$Smp"),
            ("--mem", "$Mem"),
            ("--accel", "$Accel"),
            ("--skip-hash", "$SkipHash"),
            ("--bundle", "$BundleDir"),
        ):
            self.assertIn(sh_flag, sh_txt, f"run-wcos.sh missing {sh_flag}")
            self.assertIn(ps_param, ps_txt, f"run-wcos.ps1 missing {ps_param}")

    def test_readmes_accuracy_and_privacy(self) -> None:
        m_readme = (MINIPC / "README.md").read_text(encoding="utf-8")
        s_readme = (SYSEXT / "README.md").read_text(encoding="utf-8")

        for tok in ("make-bundle.sh", "run-wcos.sh", "run-wcos.ps1", "setup-check.ps1", "SHA256SUMS"):
            self.assertIn(tok, m_readme, f"kernel/minipc/README.md missing {tok}")
        for tok in ("build-gpu-sysext.py", "verify-gpu-sysext.py"):
            self.assertIn(tok, s_readme, f"kernel/sysext/README.md missing {tok}")

        personal_re = re.compile(r"(/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)")
        allowed = ("/home/wcos", "/home/user", "/home/" + "box", "C:\\Users\\<", "[REDACTED]")
        for p in (MINIPC / "README.md", SYSEXT / "README.md"):
            txt = p.read_text(encoding="utf-8")
            for m in re.finditer(r"\[[^\]]+\]\(([^)#]+?)(?:#[^)]*)?\)", txt):
                target = m.group(1).strip()
                if not target.startswith(("http://", "https://", "mailto:")):
                    self.assertTrue((p.parent / target).resolve().exists(), f"{p}: broken link {target}")
            for m in personal_re.finditer(txt):
                val = m.group(0)
                if not any(ok in val for ok in allowed):
                    self.fail(f"{p}: hardcoded personal path {val!r}")

    def test_clean_archive_pii_scrub_and_sysext_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            arch = Path(td) / "archive"
            arch.mkdir()
            self.assertFalse((arch / ".git").exists())

            for sh in (MINIPC / "make-bundle.sh", MINIPC / "run-wcos.sh"):
                txt = sh.read_text(encoding="utf-8")
                m = re.search(r"(_scrub_path\(\)\s*\{.*?\n\})", txt, re.S)
                self.assertIsNotNone(m, f"{sh.name}: _scrub_path() not found")
                probe = arch / (sh.stem + "_probe.sh")
                probe.write_text(
                    "#!/usr/bin/env bash\nset -euo pipefail\n" + m.group(1) + '\n_scrub_path "$1"\n',
                    encoding="utf-8",
                )
                sample = r"/HOME/Alice/dir /ROOT/secret /rootfs-wine/drive_c C:\USERS\Bob\x"
                r = subprocess.run(["bash", str(probe), sample], capture_output=True, text=True, env=_clean_env(), timeout=15)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("Alice", r.stdout)
                self.assertNotIn("Bob", r.stdout)
                self.assertNotIn("/ROOT/", r.stdout)
                self.assertIn("/rootfs-wine/drive_c", r.stdout)

            vgs = arch / "verify-gpu-sysext.py"
            shutil.copy2(SYSEXT / "verify-gpu-sysext.py", vgs)
            r_bad = subprocess.run(
                [sys.executable, str(vgs), "///proc/self/cmdline"],
                capture_output=True, text=True, env=_clean_env(), timeout=15,
            )
            self.assertNotEqual(r_bad.returncode, 0, "verify-gpu-sysext.py must fail closed on virtual-fs path")


if __name__ == "__main__":
    unittest.main()
