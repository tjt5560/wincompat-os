#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the host-only staged Security Center status check."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
CHECK = PROTO / "security_center_install_check.py"


class TestSecurityCenterInstallCheckContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.td = tempfile.TemporaryDirectory(prefix="wcos-install-contract-")
        cls.addClassCleanup(cls.td.cleanup)
        cls.base = Path(cls.td.name).resolve()
        cls.initial = cls._run_at(CHECK, cls.base)
        cls.initial_doc = json.loads(cls.initial.stdout)

    @staticmethod
    def _run_at(script: Path, cwd: Path, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *args],
            cwd=str(cwd), env=env, capture_output=True, text=True, timeout=120, check=False,
        )

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="case-", dir=self.base)
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)

    def run_check(self, *args: str, script: Path = CHECK) -> tuple[int, dict]:
        cp = self._run_at(script, self.tmp, *args)
        self.assertEqual(cp.stderr, "", cp.stdout + cp.stderr)
        return cp.returncode, json.loads(cp.stdout)

    def staged(self) -> tuple[Path, Path]:
        root = self.tmp / "root"
        installed = root / "usr" / "lib" / "wcos" / "security"
        installed.mkdir(parents=True)
        for name in self.initial_doc["files"]:
            filename = Path(name).name
            shutil.copyfile(PROTO / filename, installed / filename)
        return root, installed

    def test_default_check_publishes_bounded_protected_and_degraded_reports(self) -> None:
        self.assertEqual(self.initial.returncode, 0, self.initial.stdout + self.initial.stderr)
        self.assertEqual(self.initial.stderr, "")
        doc = self.initial_doc
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["missing_dependencies"], [])
        self.assertEqual(doc["install_dir"], "/usr/lib/wcos/security")
        self.assertEqual(doc["status_file"], "/run/wcos/security-status/status.json")
        for name in ("security_center_status.py", "app_permissions.py", "app_receipts.py"):
            self.assertIn("/usr/lib/wcos/security/" + name, doc["files"])
        checks = doc["checks"]
        self.assertEqual(checks["protected"]["overall"], "protected")
        self.assertEqual(checks["restored"]["overall"], "protected")
        for name in ("degraded", "tampered_definitions", "oversized"):
            self.assertEqual(checks[name]["overall"], "degraded")
        for name in ("protected", "restored", "degraded", "tampered_definitions", "oversized"):
            self.assertGreater(checks[name]["bytes"], 0)
            self.assertLessEqual(checks[name]["bytes"], 65536)
            self.assertEqual(checks[name]["mode"], "0640")
        self.assertTrue(checks["unsafe_outputs"]["refused"])

    def test_existing_staged_root_is_checked_without_changes(self) -> None:
        root, installed = self.staged()
        existing = root / "run" / "wcos" / "security-status" / "status.json"
        existing.parent.mkdir(parents=True)
        existing.write_text("existing report\n", encoding="utf-8")
        launcher = root / "usr" / "libexec" / "wcos" / "wcos_scan.py"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("# separate launcher\n", encoding="utf-8")

        def snapshot() -> dict:
            return {
                str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mode)
                for p in root.rglob("*") if p.is_file()
            }

        before = snapshot()
        code, doc = self.run_check("--installed-root", str(root))
        self.assertEqual(code, 0, doc)
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(snapshot(), before)

    def test_missing_dependencies_are_listed(self) -> None:
        root, installed = self.staged()
        for name in ("app_permissions.py", "app_receipts.py", "definitions.py"):
            (installed / name).unlink()
        code, doc = self.run_check("--installed-root", str(root))
        self.assertEqual(code, 1, doc)
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["missing_dependencies"], [
            "/usr/lib/wcos/security/app_permissions.py",
            "/usr/lib/wcos/security/app_receipts.py",
            "/usr/lib/wcos/security/definitions.py",
        ])
        self.assertEqual(doc["checks"], {})

    def test_new_missing_import_is_reported(self) -> None:
        _, installed = self.staged()
        with (installed / "app_permissions.py").open("a", encoding="utf-8") as out:
            out.write("\nimport wcos_nonexistent_dependency\n")
        code, doc = self.run_check("--source-dir", str(installed))
        self.assertEqual(code, 1, doc)
        self.assertIn("wcos_nonexistent_dependency", doc["missing_dependencies"])

    def test_broken_installed_module_does_not_fall_back_to_source(self) -> None:
        root, installed = self.staged()
        (installed / "app_receipts.py").write_text(
            'raise RuntimeError("broken staged receipts module")\n', encoding="utf-8"
        )
        code, doc = self.run_check("--installed-root", str(root))
        self.assertEqual(code, 1, doc)
        self.assertEqual(doc["result"], "fail")
        self.assertIn("broken staged receipts module", doc["error"])

    def test_incorrect_publication_fails_the_check(self) -> None:
        root, installed = self.staged()
        status = installed / "security_center_status.py"
        # Keep the module importable, but make its command-line entry publish nothing.
        text = status.read_text(encoding="utf-8")
        marker = 'if __name__ == "__main__":'
        self.assertIn(marker, text)
        text = text.replace(marker, 'if False:')
        text += '\nif __name__ == "__main__":\n    raise SystemExit(0)\n'
        status.write_text(text, encoding="utf-8")
        code, doc = self.run_check("--installed-root", str(root))
        self.assertEqual(code, 1, doc)
        self.assertEqual(doc["result"], "fail")

    def test_symlinks_and_host_root_are_refused(self) -> None:
        root, installed = self.staged()
        target = installed / "app_permissions.py"
        target.unlink()
        target.symlink_to(PROTO / "app_permissions.py")
        code, doc = self.run_check("--installed-root", str(root))
        self.assertEqual(code, 1, doc)
        self.assertIn("symlink", doc["error"])

        link = self.tmp / "root-link"
        link.symlink_to(root, target_is_directory=True)
        code, doc = self.run_check("--installed-root", str(link))
        self.assertEqual(code, 1, doc)
        self.assertIn("symlink", doc["error"])

        code, doc = self.run_check("--installed-root", "/")
        self.assertEqual(code, 1, doc)
        self.assertIn("host root", doc["error"])

    def test_reports_files_missing_from_guest_installer(self) -> None:
        _, installed = self.staged()
        repo = self.tmp / "repo"
        proto = repo / "security" / "scanner-proto"
        shutil.copytree(installed, proto)
        checker = proto / CHECK.name
        shutil.copyfile(CHECK, checker)
        installer = repo / "kernel" / "boot" / "install-security.sh"
        installer.parent.mkdir(parents=True)
        names = [Path(p).stem for p in self.initial_doc["files"]]
        absent = {"security_center_status", "app_permissions", "app_receipts"}
        content = 'MODS="' + " ".join(n for n in names if n not in absent) + '"\n'
        installer.write_text(content, encoding="utf-8")

        # A missing dependency makes the check stop early, but it still reports installer gaps.
        (proto / "app_receipts.py").unlink()
        code, doc = self.run_check(script=checker)
        self.assertEqual(code, 1, doc)
        self.assertEqual(doc["guest_installer"], {
            "checked": True,
            "missing": ["/usr/lib/wcos/security/" + n + ".py" for n in sorted(absent)],
        })
        self.assertEqual(installer.read_text(encoding="utf-8"), content)

        installer.write_text('MODS="' + " ".join(names) + '"\n', encoding="utf-8")
        _, doc = self.run_check(script=checker)
        self.assertEqual(doc["guest_installer"], {"checked": True, "missing": []})

        installer.unlink()
        _, doc = self.run_check(script=checker)
        self.assertEqual(doc["guest_installer"], {"checked": False, "missing": []})


if __name__ == "__main__":
    unittest.main()
