# SPDX-License-Identifier: MPL-2.0
"""The security broker must load from exactly the files the image installs (no image, sudo or QEMU needed).

Kernel's test_units.py compares import lines with install-security.sh. This test runs the code: it copies
only the installed modules to an empty folder, imports each one there and runs 'wcos_dbus.py serve --help'.
It does not start the service or boot an image.
"""
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SP = ROOT / "security" / "scanner-proto"
INSTALLER = ROOT / "kernel" / "boot" / "install-security.sh"
_spec = importlib.util.spec_from_file_location("check_image_contents",
                                               ROOT / "testing" / "preview" / "check_image_contents.py")
cic = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cic)


def installed_modules():
    return re.search(r'^MODS="([^"]+)"', INSTALLER.read_text(), re.M)[1].split()


def load_failures(modules):
    """Import each module, then run the service entry point, from a folder holding only these modules."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    bad = []
    with tempfile.TemporaryDirectory() as t:
        for m in modules:
            shutil.copy(SP / f"{m}.py", t)
        runs = [(m, ["-c", f"import {m}"]) for m in modules]
        runs.append(("wcos_dbus serve --help", ["wcos_dbus.py", "serve", "--help"]))
        for label, args in runs:
            r = subprocess.run([sys.executable, *args], cwd=t, env=env, capture_output=True, text=True, timeout=60)
            if r.returncode:
                bad.append(f"{label}: {(r.stderr.strip().splitlines() or ['no output'])[-1]}")
    return bad


class BrokerInstall(unittest.TestCase):
    def test_broker_loads_from_the_installed_modules_only(self):
        self.assertEqual(load_failures(installed_modules()), [])

    def test_a_module_left_out_is_noticed(self):
        bad = load_failures([m for m in installed_modules() if m != "amsi_stub"])
        self.assertIn("wcos_dbus serve --help: ModuleNotFoundError: No module named 'amsi_stub'", bad)

    def test_later_imports_are_installed_too(self):
        mods = set(installed_modules())
        ours = {p.stem for p in SP.glob("*.py")}
        gaps = {(m, i) for m in mods for i in cic.sibling_imports((SP / f"{m}.py").read_bytes()) if i in ours - mods}
        self.assertEqual(gaps, set())


class InstallList(unittest.TestCase):
    def test_current_image_scripts_are_understood(self):
        if not (ROOT / ".git").exists():
            with self.assertRaises(cic.CheckError):
                cic.expected_files(ROOT, "HEAD", "wine")
            return
        wanted, _ = cic.expected_files(ROOT, "HEAD", "wine")
        for path in (f"{cic.BROKER_DIR}/wcos_dbus.py", f"{cic.BROKER_DIR}/wcos_scan.py", "/usr/bin/wcos-run",
                     "/usr/libexec/wcos/wcos_fw.py", "/usr/bin/wcos-hwcheck", "/etc/wcos/security/broker.json"):
            self.assertIn(path, wanted)
        self.assertNotIn("/usr/bin/wcos-run", cic.expected_files(ROOT, "HEAD", "systemd")[0])


class StagedInstallForm(unittest.TestCase):
    """build-image.sh stages some files with '"${_inst[@]}" ... "$dst/..." || return $?'."""

    def test_inst_array_lines_are_installs(self):
        script = ('  "${_inst[@]}" -m 0755 "$ROOT/security/firewall/wcos_fw.py" '
                  '"$dst/usr/libexec/wcos/wcos_fw.py" || return $?\n')
        env = {"ROOT": "@ROOT@", "dst": "@DIR@"}
        wanted, unchecked = cic.parse_installs(script, env, {"@ROOT@/security/firewall/wcos_fw.py"})
        self.assertEqual(wanted, {"/usr/libexec/wcos/wcos_fw.py": "@ROOT@/security/firewall/wcos_fw.py"})
        self.assertEqual(unchecked, [])

    def test_untracked_source_stays_unchecked(self):
        script = '  "${_inst[@]}" -m 0644 "$ROOT/not/tracked.py" "$dst/usr/libexec/wcos/tracked.py" || return $?\n'
        wanted, unchecked = cic.parse_installs(script, {"ROOT": "@ROOT@", "dst": "@DIR@"}, set())
        self.assertEqual(wanted, {})
        self.assertEqual(unchecked, ["@ROOT@/not/tracked.py"])


if __name__ == "__main__":
    unittest.main()
