# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host contract: System Check continues when a non-root user cannot read boot data."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "kernel/systemd-image"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


AB = load("unprivileged_boot_ab", BASE / "wcos_ab_rollback.py")
HW = load("unprivileged_boot_hw", BASE / "wcos_hw_report.py")
SC = load("unprivileged_boot_sc", BASE / "wcos_system_check.py")
COMPARE = load("unprivileged_boot_compare", BASE / "wcos_system_check_compare.py")

WRAPPER = r"""
import importlib.util, os, sys
from pathlib import Path

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

cli, esp = sys.argv[1], Path(sys.argv[2])
if os.geteuid() != 0:
    print("non-root", file=sys.stderr)
else:
    raise SystemExit("test must run as non-root")
sc = load("system_check_under_test", cli)
original = sc._load_python_module

def redirected(path, name):
    module = original(path, name)
    if Path(path).name == "wcos_hw_report.py":
        collect = module.collect_hw_report
        def collect_fixture(**kwargs):
            kwargs["esp_dir"] = esp
            return collect(**kwargs)
        module.collect_hw_report = collect_fixture
    return module

sc._load_python_module = redirected
raise SystemExit(sc.main(sys.argv[3:]))
"""


class UnprivilegedBootContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.root.chmod(0o755)
        self.esp = self.root / "efi"
        (self.esp / "loader/entries").mkdir(parents=True)
        (self.esp / "loader/loader.conf").write_text("default wcos-a.conf\n", encoding="utf-8")
        for slot, version in (("a", 2), ("b", 1)):
            (self.esp / f"bzImage-{slot}").write_bytes(b"synthetic kernel")
            (self.esp / f"loader/entries/wcos-{slot}.conf").write_text(
                f"title WCOS Slot {slot.upper()}\nversion {version}\n"
                f"linux /bzImage-{slot}\n"
                f"options root=PARTUUID={AB.SLOT_PARTUUIDS[slot]} ro quiet\n",
                encoding="utf-8",
            )
        for name in ("proc", "sys", "dev", "firmware"):
            (self.root / name).mkdir()
        self.cmdline = f"root=PARTUUID={AB.SLOT_PARTUUIDS['a']} ro quiet\n"
        (self.root / "proc/cmdline").write_text(self.cmdline, encoding="utf-8")
        (self.root / "proc/meminfo").write_text("MemTotal:       8388608 kB\n", encoding="utf-8")
        (self.root / "proc/modules").write_text("", encoding="utf-8")
        self.hook = self.root / "hook.py"
        self.hook.write_text('print(\'{"status": "pass"}\')\n', encoding="utf-8")
        self.count = 0
        self.changed = []
        self.addCleanup(self.restore)

    def restore(self):
        while self.changed:
            path, mode = self.changed.pop()
            path.chmod(mode)

    def restrict(self, relative):
        path = self.esp / relative if relative else self.esp
        self.changed.append((path, stat.S_IMODE(path.stat().st_mode)))
        path.chmod(0)
        return path

    def run_cli(self, *extra, explicit=True):
        self.count += 1
        out = self.root / f"out-{self.count}"
        out.mkdir()
        kwargs = {}
        if os.geteuid() == 0:
            os.chown(out, 65534, 65534)

            def drop():
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)

            kwargs["preexec_fn"] = drop
        args = [
            sys.executable, "-B", "-W", "error::ResourceWarning",
            "-c", WRAPPER, str(BASE / "wcos_system_check.py"), str(self.esp),
            "--out-dir", str(out), "--tmp-dir", str(out),
            "--desktop-dir", str(out / "desktop"),
            "--timestamp", "20261228T120000Z",
            "--sysfs-root", str(self.root / "sys"),
            "--proc-root", str(self.root / "proc"),
            "--dev-root", str(self.root / "dev"),
            "--firmware-root", str(self.root / "firmware"),
            "--no-live-dmesg",
            "--compat-hook", str(self.hook),
            "--security-hook", str(ROOT / "security/scanner-proto/security_system_check.py"),
            "--json",
        ]
        if explicit:
            args += ["--esp-dir", str(self.esp)]
        args.extend(extra)
        env = dict(os.environ, HOME=str(out))
        env.pop("PYTHONPATH", None)
        result = subprocess.run(args, capture_output=True, text=True, timeout=60, env=env, **kwargs)
        self.assertIn("non-root", result.stderr, result.stdout + result.stderr)
        bundle = out / "wcos-system-check-20261228T120000Z"
        return result, bundle

    def report(self, *extra, **kwargs):
        result, bundle = self.run_cli(*extra, **kwargs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        if os.geteuid() != 0:
            self.assertEqual(report, json.loads((bundle / "report.json").read_text(encoding="utf-8")))
            summary = (bundle / "summary.txt").read_text(encoding="utf-8")
        else:
            summary = SC.render_summary_text(report, bundle_dir_display=report["bundle_dir"])
        COMPARE.validate(report, "report")
        return report, summary

    def test_readable_boot_information_is_unchanged(self):
        report, _ = self.report()
        boot = report["details"]["hw_report"]["sections"]["ab_rollback"]
        expected = AB.build_status(self.esp, cmdline=self.cmdline.strip())
        self.assertEqual(boot, SC.scrub_obj(expected, extra_tokens=SC._runtime_pii_tokens()))
        self.assertNotIn("status", boot)
        self.assertNotIn("boot_information", report["checks"])
        self.assertEqual(set(boot["slots"]), {"a", "b"})
        self.assertTrue(boot["rollback_available"])

    def test_unreadable_boot_partition_default_and_optional(self):
        baseline, _ = self.report()
        path = self.restrict("")
        for extra in ((), ("--hardware-diagnostics", "--hardware-root", str(self.root))):
            with self.subTest(extra=extra):
                report, summary = self.report(*extra)
                sections = report["details"]["hw_report"]["sections"]
                boot = sections["ab_rollback"]
                self.assertEqual(boot["status"], "unknown")
                self.assertEqual(boot["reason"], "permission_denied")
                self.assertEqual(boot["slots"], {})
                self.assertIsNone(boot["rollback_available"])
                self.assertIsNone(boot["rollback_armed"])
                self.assertEqual(boot["active_slot"], "a")
                driver = report["details"]["ab_driver_readiness"]
                self.assertEqual(driver["readiness"], "unknown")
                self.assertFalse(driver["verified"])
                self.assertEqual(report["checks"]["boot_information"]["status"], "warn")
                self.assertIn("unknown", report["checks"]["boot_information"]["summary"])
                self.assertIn("boot_information", summary)
                self.assertIn(report["overall_status"], ("warn", "fail"))
                for name, check in baseline["checks"].items():
                    self.assertEqual(report["checks"][name], check, name)
                for name in ("hwcheck", "sleep", "display", "firmware"):
                    actual = dict(sections[name])
                    expected = dict(baseline["details"]["hw_report"]["sections"][name])
                    if name == "hwcheck":
                        # Free disk space on the host can change between runs.
                        self.assertIn("disk", actual)
                        actual.pop("disk")
                        expected.pop("disk")
                    self.assertEqual(actual, expected, name)
                for name in ("modules_and_firmware", "peripherals", "dmesg_errors", "compat", "security"):
                    self.assertEqual(report["details"][name], baseline["details"][name], name)
                if extra:
                    self.assertEqual(len(report["hardware_diagnostics"]["checks"]), 5)
                else:
                    self.assertNotIn("hardware_diagnostics", report)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0)

    def test_unreadable_individual_boot_files_and_directories(self):
        for relative in (
            "loader",
            "loader/entries",
            "loader/entries/wcos-a.conf",
            "loader/loader.conf",
        ):
            with self.subTest(relative=relative):
                path = self.restrict(relative)
                try:
                    report, _ = self.report()
                    boot = report["details"]["hw_report"]["sections"]["ab_rollback"]
                    self.assertEqual(boot["status"], "unknown")
                    self.assertIsNone(boot["rollback_available"])
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0)
                    if relative == "loader/loader.conf":
                        self.assertEqual(set(boot["slots"]), {"a", "b"})
                        self.assertIsNone(boot["loader_default"])
                finally:
                    self.restore()

    def test_unknown_active_slot_without_command_line(self):
        (self.root / "proc/cmdline").write_text("", encoding="utf-8")
        self.restrict("")
        report, _ = self.report(explicit=False)
        boot = report["details"]["hw_report"]["sections"]["ab_rollback"]
        self.assertEqual(boot["status"], "unknown")
        self.assertIsNone(boot["active_slot"])
        self.assertIsNone(boot["previous_slot"])

    def test_live_discovery_reports_unknown_instead_of_skipping(self):
        self.restrict("")
        original = os.lstat

        def redirected(path, *args, **kwargs):
            if os.fspath(path) == "/efi/loader":
                return original(self.esp / "loader", *args, **kwargs)
            return original(path, *args, **kwargs)

        if os.geteuid() == 0:
            def redirected(path, *args, **kwargs):
                if os.fspath(path) == "/efi/loader":
                    raise PermissionError(13, "Permission denied", "/efi/loader")
                return original(path, *args, **kwargs)

        with mock.patch.object(SC.os, "lstat", side_effect=redirected):
            result = SC.inspect_ab_driver_readiness(proc_root=Path("/proc"))
        self.assertEqual(result["status"], "warn")
        self.assertEqual(result["readiness"], "unknown")
        self.assertFalse(result["verified"])
        self.assertIn("permission", result["summary"])

    def test_symlinks_and_unrelated_permission_errors_still_fail(self):
        loader = self.esp / "loader"
        moved = self.esp / "moved"
        loader.rename(moved)
        loader.symlink_to(moved, target_is_directory=True)
        result, _ = self.run_cli()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        loader.unlink()
        moved.rename(loader)

        state_dir = self.root / "private-state"
        state_dir.mkdir()
        state = state_dir / "state.json"
        state.write_text("{}", encoding="utf-8")
        self.changed.append((state, stat.S_IMODE(state.stat().st_mode)))
        state.chmod(0)
        if os.geteuid() != 0:
            with self.assertRaises((ValueError, OSError)):
                HW.collect_hw_report(
                    sysfs_dir=self.root / "sys",
                    proc_dir=self.root / "proc",
                    dev_dir=self.root / "dev",
                    esp_dir=self.esp,
                    ab_state_file=state,
                    allow_unreadable_esp=True,
                )
            self.restrict("")
            with self.assertRaises(PermissionError):
                HW.collect_hw_report(
                    sysfs_dir=self.root / "sys",
                    proc_dir=self.root / "proc",
                    dev_dir=self.root / "dev",
                    esp_dir=self.esp,
                )

    def test_output_to_unreadable_boot_partition_is_refused(self):
        self.restrict("")
        result, _ = self.run_cli("--out-dir", str(self.esp))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(stat.S_IMODE(self.esp.stat().st_mode), 0)


if __name__ == "__main__":
    unittest.main()
