#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional hardware security diagnostics using synthetic fixtures."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
MODULE = Path(__file__).resolve().parents[1] / "security_system_check.py"
spec = importlib.util.spec_from_file_location("security_system_check_hardware", MODULE)
assert spec and spec.loader
ssc = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = ssc
spec.loader.exec_module(ssc)

ASLR = "proc/sys/kernel/randomize_va_space"
KPTR = "proc/sys/kernel/kptr_restrict"
PTRACE = "proc/sys/kernel/yama/ptrace_scope"
LOCKDOWN = "sys/kernel/security/lockdown"
CPU = "sys/devices/system/cpu/vulnerabilities"
PRIVATE = "synthetic-private-device-1234"


class HardwareDiagnosticsContract(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="wcos-hardware-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "root"
        self.root.mkdir()
        for path, value in {
            ASLR: "2",
            KPTR: "2",
            PTRACE: "1",
            LOCKDOWN: "none [integrity] confidentiality",
            CPU + "/meltdown": "Mitigation: PTI",
            CPU + "/spectre_v1": "Not affected",
        }.items():
            self.write(path, value)

    def write(self, relative: str, value: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        data = value.encode() + b"\n" if isinstance(value, str) else value
        path.write_bytes(data)
        path.chmod(0o644)
        return path

    def report(self) -> dict:
        return ssc.check_hardware_diagnostics(self.root)

    def checks(self) -> dict:
        return {c["id"]: c for c in self.report()["checks"]}

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("WCOS_DATA", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", str(MODULE), *args],
            cwd=self.base, env=env, capture_output=True, text=True, timeout=30, check=False,
        )

    def snapshot(self) -> dict:
        result = {}
        for path in sorted(self.root.rglob("*")):
            st = path.lstat()
            content = path.read_bytes() if path.is_file() and not path.is_symlink() else None
            result[str(path.relative_to(self.root))] = (st.st_mode, st.st_mtime_ns, content)
        return result

    def test_protected_fixture_and_read_only_behavior(self) -> None:
        before = self.snapshot()
        real_open = os.open

        def guarded_open(path, flags, *args, **kwargs):
            self.assertEqual(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND), 0)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(ssc.os, "open", side_effect=guarded_open):
            report = self.report()
        self.assertEqual(before, self.snapshot())
        self.assertEqual(report["schema"], "wcos.security_hardware_diagnostics.v1")
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["counts"], {"pass": 5, "warn": 0, "unknown": 0})
        self.assertEqual(
            [(c["id"], c["value"]) for c in report["checks"]],
            [
                ("address_space_randomization", "full"),
                ("kernel_pointer_restriction", "hidden"),
                ("ptrace_restriction", "restricted"),
                ("kernel_lockdown", "integrity"),
                ("cpu_vulnerabilities", "mitigated"),
            ],
        )

    def test_numeric_settings(self) -> None:
        cases = (
            (ASLR, "address_space_randomization", [("0", "warn", "disabled"), ("1", "warn", "partial"), ("2", "pass", "full")]),
            (KPTR, "kernel_pointer_restriction", [("0", "warn", "unrestricted"), ("1", "pass", "restricted"), ("2", "pass", "hidden")]),
            (PTRACE, "ptrace_restriction", [("0", "warn", "classic"), ("1", "pass", "restricted"), ("2", "pass", "admin_only"), ("3", "pass", "no_attach")]),
        )
        for path, check_id, values in cases:
            for raw, status, value in values:
                with self.subTest(path=path, raw=raw):
                    self.write(path, raw)
                    check = self.checks()[check_id]
                    self.assertEqual((check["status"], check["value"]), (status, value))
            self.write(path, "9")
            self.assertEqual(self.checks()[check_id]["status"], "unknown")

    def test_lockdown_modes(self) -> None:
        for raw, status, value in (
            ("[none] integrity confidentiality", "warn", "none"),
            ("none [integrity] confidentiality", "pass", "integrity"),
            ("none integrity [confidentiality]", "pass", "confidentiality"),
            ("none integrity confidentiality", "unknown", "unknown"),
            ("[none] [integrity] confidentiality", "unknown", "unknown"),
            ("[none] integrity confidentiality extra", "unknown", "unknown"),
        ):
            with self.subTest(raw=raw):
                self.write(LOCKDOWN, raw)
                check = self.checks()["kernel_lockdown"]
                self.assertEqual((check["status"], check["value"]), (status, value))

    def test_cpu_mitigation_states(self) -> None:
        for raw, state, status in (
            ("Not affected", "not_affected", "pass"),
            ("Mitigation: PTI", "mitigated", "pass"),
            ("Vulnerable", "vulnerable", "warn"),
            ("Vulnerable: No microcode", "vulnerable", "warn"),
            ("Mitigation: Clear CPU buffers; SMT vulnerable", "vulnerable", "warn"),
            ("Mitigation: partial; state unknown", "unknown", "unknown"),
            ("Unknown: No mitigations", "unknown", "unknown"),
            ("Mitigation:", "unknown", "unknown"),
            ("unexpected", "unknown", "unknown"),
        ):
            with self.subTest(raw=raw):
                self.write(CPU + "/meltdown", raw)
                check = self.checks()["cpu_vulnerabilities"]
                self.assertEqual(check["status"], status)
                self.assertEqual(check["vulnerabilities"][0]["state"], state)

        self.write(CPU + "/meltdown", "Not affected")
        self.assertEqual(self.checks()["cpu_vulnerabilities"]["value"], "not_affected")
        self.write(CPU + "/private_" + PRIVATE.replace("-", "_"), "Not affected")
        check = self.checks()["cpu_vulnerabilities"]
        self.assertEqual(check["status"], "unknown")
        self.assertEqual(check["unrecognized_count"], 1)
        self.assertNotIn("private_", json.dumps(check))

    def test_missing_and_empty_interfaces(self) -> None:
        empty = self.base / "empty"
        empty.mkdir()
        for root in (empty, self.base / "absent"):
            report = ssc.check_hardware_diagnostics(root)
            self.assertEqual(report["status"], "unknown")
            self.assertEqual(report["counts"], {"pass": 0, "warn": 0, "unknown": 5})
            for check in report["checks"]:
                self.assertEqual(check["value"], "unknown")
                self.assertEqual(check["reason"], "missing")
        for path in (self.root / CPU).iterdir():
            path.unlink()
        self.assertEqual(self.checks()["cpu_vulnerabilities"]["status"], "unknown")

    def test_unreadable_and_invalid_values(self) -> None:
        for data in (b"", b"\xff", b"2\x00", b"2\n2\n", b"2" * 4097):
            with self.subTest(data=data[:10]):
                self.write(ASLR, data)
                check = self.checks()["address_space_randomization"]
                self.assertEqual((check["status"], check["reason"]), ("unknown", "invalid"))
        self.write(ASLR, "2").chmod(0)
        self.assertEqual(self.checks()["address_space_randomization"]["status"], "unknown")

        real_open = os.open

        def denied(path, flags, *args, **kwargs):
            if path in ("kptr_restrict", "meltdown"):
                raise PermissionError(13, PRIVATE)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(ssc.os, "open", side_effect=denied):
            checks = self.checks()
        self.assertEqual(checks["kernel_pointer_restriction"]["reason"], "unreadable")
        self.assertEqual(checks["cpu_vulnerabilities"]["vulnerabilities"][0]["state"], "unknown")
        self.assertNotIn(PRIVATE, json.dumps(checks))

        with mock.patch.object(ssc.os, "scandir", side_effect=PermissionError(13, PRIVATE)):
            self.assertEqual(self.checks()["cpu_vulnerabilities"]["status"], "unknown")

    def test_symlinks_and_special_files_are_not_followed(self) -> None:
        target = self.base / "outside"
        target.write_text("2\n")
        path = self.root / ASLR
        path.unlink()
        path.symlink_to(target)
        self.assertEqual(self.checks()["address_space_randomization"]["status"], "unknown")

        fifo = self.root / KPTR
        fifo.unlink()
        os.mkfifo(fifo)
        self.assertEqual(self.checks()["kernel_pointer_restriction"]["status"], "unknown")

        yama = self.root / "proc/sys/kernel/yama"
        moved = self.base / "yama"
        yama.rename(moved)
        yama.symlink_to(moved, target_is_directory=True)
        self.assertEqual(self.checks()["ptrace_restriction"]["status"], "unknown")

        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        for bad in (str(link), str(self.root / ".." / "root"), "/proc", "/sys", "/dev", ""):
            with self.subTest(root=bad):
                result = self.cli("--json", "--hardware-diagnostics", "--hardware-root", bad)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn(str(self.base), result.stderr)

    def test_excessive_cpu_entries_are_unknown(self) -> None:
        for i in range(129):
            self.write(f"{CPU}/extra_{i}", "Not affected")
        check = self.checks()["cpu_vulnerabilities"]
        self.assertEqual((check["status"], check["reason"]), ("unknown", "too_many_entries"))

    def test_default_report_unchanged_and_optional_fields_separate(self) -> None:
        baseline = ssc.run_security_system_check(env={})
        with mock.patch.object(ssc, "check_hardware_diagnostics", side_effect=AssertionError("unexpected diagnostic")):
            self.assertEqual(ssc.run_security_system_check(env={}), baseline)
            self.assertEqual(ssc.run_security_system_check(env={}, hardware_diagnostics=False), baseline)
        self.assertNotIn("hardware_diagnostics", baseline)

        self.write(ASLR, "0")
        self.write(KPTR, b"")
        optional = ssc.run_security_system_check(env={}, hardware_diagnostics=True, hardware_root=self.root)
        hardware = optional.pop("hardware_diagnostics")
        self.assertEqual(optional, baseline)
        self.assertEqual(hardware["status"], "warn")
        self.assertEqual(hardware["counts"]["unknown"], 1)

        default_cli = self.cli("--json")
        optional_cli = self.cli("--json", "--hardware-diagnostics", "--hardware-root", str(self.root))
        self.assertEqual(default_cli.returncode, optional_cli.returncode)
        cli_report = json.loads(optional_cli.stdout)
        self.assertEqual(cli_report.pop("hardware_diagnostics"), hardware)
        self.assertEqual(cli_report, json.loads(default_cli.stdout))

        default_text = self.cli()
        optional_text = self.cli("--hardware-diagnostics", "--hardware-root", str(self.root))
        self.assertNotIn("Hardware diagnostics", default_text.stdout)
        self.assertTrue(optional_text.stdout.startswith(default_text.stdout))
        self.assertIn("Hardware diagnostics: WARN", optional_text.stdout)
        self.assertIn("kernel_pointer_restriction: unknown", optional_text.stdout)

        orphan = self.cli("--hardware-root", str(self.root))
        self.assertEqual(orphan.returncode, 2)
        with self.assertRaises(ssc.SecuritySystemCheckError):
            ssc.run_security_system_check(hardware_root=self.root)

    def test_live_option_uses_fixed_system_root(self) -> None:
        seen = []
        real_read = ssc._hw_read

        def fixture_read(root, relative):
            seen.append((root, relative))
            return real_read(str(self.root), relative)

        real_cpu = ssc._hw_cpu_check
        with mock.patch.object(ssc, "_hw_read", side_effect=fixture_read), \
             mock.patch.object(ssc, "_hw_cpu_check", side_effect=lambda root: real_cpu(str(self.root))):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = ssc.main(["--json", "--hardware-diagnostics"])
        self.assertIn(rc, (0, 1))
        self.assertEqual(json.loads(out.getvalue())["hardware_diagnostics"]["status"], "pass")
        self.assertEqual(seen, [("/", ASLR), ("/", KPTR), ("/", PTRACE), ("/", LOCKDOWN)])

    def test_private_data_is_never_reported(self) -> None:
        self.write("proc/cmdline", "BOOT_IMAGE=" + PRIVATE)
        self.write("sys/class/dmi/id/product_serial", PRIVATE)
        self.write(CPU + "/meltdown", "Mitigation: PTI " + PRIVATE)
        self.write(ASLR, PRIVATE)
        for args in (("--json",), ()):
            result = self.cli(*args, "--hardware-diagnostics", "--hardware-root", str(self.root))
            self.assertIn(result.returncode, (0, 1), result.stderr)
            combined = result.stdout + result.stderr
            self.assertNotIn(PRIVATE, combined)
            self.assertNotIn(str(self.root), combined)
            self.assertNotIn("BOOT_IMAGE", combined)

        real_open = os.open
        opened = []

        def track(path, flags, *args, **kwargs):
            opened.append(os.fspath(path))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(ssc.os, "open", side_effect=track):
            self.report()
        self.assertNotIn("cmdline", opened)
        self.assertNotIn("product_serial", opened)


if __name__ == "__main__":
    unittest.main()
