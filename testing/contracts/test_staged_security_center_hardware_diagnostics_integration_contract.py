# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: staged Security Center optional --hardware-diagnostics."""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
IMAGE_DIR = ROOT / "kernel/systemd-image"
DESKTOP = IMAGE_DIR / "desktop"
STAGER = DESKTOP / "stage_security_status.py"
BUILD_IMAGE = IMAGE_DIR / "build-image.sh"
SCANNER_PROTO = ROOT / "security/scanner-proto"

UNPRIVILEGED_EXEC = r"""
import os, sys
if os.geteuid() == 0:
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
if os.geteuid() == 0:
    raise SystemExit("test must run as non-root")
os.execvp(sys.argv[1], sys.argv[1:])
"""


def write_fixture_file(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    target.chmod(0o644)
    return target


def populate_hw_root(
    root: Path,
    *,
    aslr: str | None = "2\n",
    kptr: str | None = "2\n",
    ptrace: str | None = "1\n",
    lockdown: str | None = "none [integrity] confidentiality\n",
    vulns: dict[str, str] | None = None,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o755)
    if aslr is not None:
        write_fixture_file(root, "proc/sys/kernel/randomize_va_space", aslr)
    if kptr is not None:
        write_fixture_file(root, "proc/sys/kernel/kptr_restrict", kptr)
    if ptrace is not None:
        write_fixture_file(root, "proc/sys/kernel/yama/ptrace_scope", ptrace)
    if lockdown is not None:
        write_fixture_file(root, "sys/kernel/security/lockdown", lockdown)
    cpu_vulns = (
        {"meltdown": "Not affected\n", "spectre_v2": "Mitigation: Enhanced / Automatic IBRS\n"}
        if vulns is None
        else vulns
    )
    for name, value in cpu_vulns.items():
        write_fixture_file(root, f"sys/devices/system/cpu/vulnerabilities/{name}", value)
    return root


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def healthy_core(mod):
    with contextlib.ExitStack() as stack:
        for name, value in (
            ("summarize_protection", {"state": "ready", "degraded": False, "degraded_reason": ""}),
            ("summarize_definitions", {"status": "ok"}),
            ("summarize_quarantine", {"corrupt_count": 0}),
            ("summarize_behavioural_alerts", {"by_severity": {}}),
            ("summarize_exclusions", {"status": "ok"}),
        ):
            stack.enter_context(mock.patch.object(mod, name, return_value=value))
        yield


class StagedSecurityCenterHardwareDiagnosticsIntegration(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-staged-sc-hw-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.tmp.chmod(0o755)
        self.root = self.tmp / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()
        self.root.chmod(0o755)

        gid = os.getgid()
        app_gid = gid + 1
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{app_gid}:\n",
            encoding="utf-8",
        )
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{app_gid}::/:/bin/false\n",
            encoding="utf-8",
        )
        shutil.copyfile(
            SCANNER_PROTO / "dbus/broker.guest.json",
            self.root / "etc/wcos/security/broker.json",
        )
        launcher = self.root / "usr/libexec/wcos/wcos_scan.py"
        launcher.parent.mkdir(parents=True)
        launcher.write_bytes(b"separate launcher client\n")

        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self._chmod_restore: list[tuple[Path, int]] = []
        self.addCleanup(self._restore_modes)

        self._stage_both()
        self.center = self.root / "usr/lib/wcos/security/security_center_status.py"
        self.sys_check = self.root / "usr/libexec/wcos/security_system_check.py"
        self.publisher = self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"
        self.status_out = self.root / "run/wcos/security-status/status.json"

    def _restore_modes(self) -> None:
        for path, mode in reversed(self._chmod_restore):
            if path.exists():
                path.chmod(mode)

    def _stage_both(self) -> None:
        res1 = subprocess.run(
            [sys.executable, "-B", str(STAGER), str(self.root)],
            cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)

        res2 = subprocess.run(
            ["bash", str(BUILD_IMAGE), "--stage-system-check-only", str(self.root)],
            cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertIn("STAGE-SYSTEM-CHECK:", res2.stdout)

        # Verify staged copies match sources and security_system_check.py lives only in libexec.
        center = self.root / "usr/lib/wcos/security/security_center_status.py"
        sys_check = self.root / "usr/libexec/wcos/security_system_check.py"
        self.assertEqual(center.read_bytes(), (SCANNER_PROTO / "security_center_status.py").read_bytes())
        self.assertEqual(sys_check.read_bytes(), (SCANNER_PROTO / "security_system_check.py").read_bytes())
        self.assertFalse((center.parent / "security_system_check.py").exists())

    def _redirect_installed_fallback(self) -> Path:
        """Redirect only the two absolute installed paths inside summarize_hardware_diagnostics."""
        original = self.tmp / "security_center_status_original.py"
        if not original.exists():
            original.write_bytes(self.center.read_bytes())
            original.chmod(0o644)
        self.center.write_text(
            "from pathlib import Path as _Path\n"
            f"_src = _Path({str(original)!r}).read_text(encoding='utf-8')\n"
            "_start = _src.index('def summarize_hardware_diagnostics(')\n"
            "_end = _src.index('\\ndef ', _start + 1)\n"
            "_part = _src[_start:_end]\n"
            f"_part = _part.replace('Path(\"/usr/lib/wcos/security\")', {('Path(' + repr(str(self.center.parent)) + ')')!r})\n"
            f"_part = _part.replace('Path(\"/usr/libexec/wcos/security_system_check.py\")', {('Path(' + repr(str(self.sys_check)) + ')')!r})\n"
            "_src = _src[:_start] + _part + _src[_end:]\n"
            "exec(compile(_src, __file__, 'exec'), globals())\n",
            encoding="utf-8",
        )
        self.center.chmod(0o644)
        return self.center

    def run_python(self, *args: str, unprivileged: bool = False) -> subprocess.CompletedProcess:
        cmd = [sys.executable, "-B", "-W", "error::ResourceWarning", *args]
        if unprivileged:
            cmd = [sys.executable, "-B", "-c", UNPRIVILEGED_EXEC, *cmd]
        return subprocess.run(
            cmd, cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=60,
        )

    def test_default_omits_hardware_diagnostics_and_opt_in_matches_system_check(self) -> None:
        self._redirect_installed_fallback()

        # Default desktop publisher output omits hardware_diagnostics.
        pub_res = self.run_python(
            str(self.publisher), "run", "--once", "--test-root", str(self.root)
        )
        self.assertEqual(pub_res.returncode, 0, pub_res.stdout + pub_res.stderr)
        pub_doc = json.loads(self.status_out.read_text(encoding="utf-8"))
        self.assertNotIn("hardware_diagnostics", pub_doc)
        self.assertFalse(any(r.startswith("hardware_diagnostics_") for r in pub_doc["reasons"]))

        # Default Security Center CLI output omits hardware_diagnostics.
        default_cli = self.run_python(str(self.center))
        self.assertEqual(default_cli.returncode, 0, default_cli.stdout + default_cli.stderr)
        default_doc = json.loads(default_cli.stdout)
        self.assertNotIn("hardware_diagnostics", default_doc)
        self.assertFalse(any(r.startswith("hardware_diagnostics_") for r in default_doc["reasons"]))

        # Simulated all-pass /proc and /sys fixture: Security Center matches security_system_check.py.
        pass_root = populate_hw_root(self.tmp / "hw-pass")
        sc_pass = self.run_python(
            str(self.center), "--hardware-diagnostics", "--hardware-root", str(pass_root)
        )
        self.assertEqual(sc_pass.returncode, 0, sc_pass.stdout + sc_pass.stderr)
        sc_pass_doc = json.loads(sc_pass.stdout)

        ssc_pass = self.run_python(
            str(self.sys_check), "--json", "--hardware-diagnostics", "--hardware-root", str(pass_root)
        )
        self.assertIn(ssc_pass.returncode, (0, 1), ssc_pass.stdout + ssc_pass.stderr)
        ssc_pass_doc = json.loads(ssc_pass.stdout)

        self.assertEqual(sc_pass_doc["hardware_diagnostics"], ssc_pass_doc["hardware_diagnostics"])
        self.assertEqual(sc_pass_doc["hardware_diagnostics"]["status"], "pass")
        self.assertEqual(
            sc_pass_doc["hardware_diagnostics"]["counts"], {"pass": 5, "warn": 0, "unknown": 0}
        )

        # Simulated warning fixture: Security Center matches security_system_check.py and flags
        # attention (never degraded) when core protection is healthy.
        warn_root = populate_hw_root(
            self.tmp / "hw-warn",
            aslr="0\n",
            vulns={"meltdown": "Vulnerable\n", "spectre_v2": "Not affected\n"},
        )
        sc_warn = self.run_python(
            str(self.center), "--hardware-diagnostics", "--hardware-root", str(warn_root)
        )
        self.assertEqual(sc_warn.returncode, 0, sc_warn.stdout + sc_warn.stderr)
        sc_warn_doc = json.loads(sc_warn.stdout)

        ssc_warn = self.run_python(
            str(self.sys_check), "--json", "--hardware-diagnostics", "--hardware-root", str(warn_root)
        )
        self.assertIn(ssc_warn.returncode, (0, 1), ssc_warn.stdout + ssc_warn.stderr)
        ssc_warn_doc = json.loads(ssc_warn.stdout)

        self.assertEqual(sc_warn_doc["hardware_diagnostics"], ssc_warn_doc["hardware_diagnostics"])
        self.assertEqual(sc_warn_doc["hardware_diagnostics"]["status"], "warn")

        mod = load_module("staged_sc_hw_parity_mod", self.center)
        with healthy_core(mod):
            warn_status = mod.build_status(
                now_fn=lambda: 2000, hardware_diagnostics=True, hardware_root=warn_root
            )
        self.assertEqual(warn_status["overall"], "attention")
        self.assertNotEqual(warn_status["overall"], "degraded")
        self.assertIn("hardware_diagnostics_warn", warn_status["reasons"])

    def test_missing_and_unreadable_kernel_files_report_unknown_without_degrading(self) -> None:
        self._redirect_installed_fallback()

        # Fixture with missing kptr_restrict & lockdown, plus an unreadable randomize_va_space.
        broken_root = populate_hw_root(
            self.tmp / "hw-missing-unreadable",
            aslr="2\n",
            kptr=None,
            ptrace="1\n",
            lockdown=None,
            vulns={"meltdown": "Not affected\n"},
        )
        unreadable = broken_root / "proc/sys/kernel/randomize_va_space"
        self._chmod_restore.append((unreadable, 0o644))
        unreadable.chmod(0o000)

        sc_res = self.run_python(
            str(self.center), "--hardware-diagnostics", "--hardware-root", str(broken_root),
            unprivileged=True,
        )
        self.assertEqual(sc_res.returncode, 0, sc_res.stdout + sc_res.stderr)
        sc_doc = json.loads(sc_res.stdout)

        ssc_res = self.run_python(
            str(self.sys_check), "--json", "--hardware-diagnostics", "--hardware-root", str(broken_root),
            unprivileged=True,
        )
        self.assertIn(ssc_res.returncode, (0, 1), ssc_res.stdout + ssc_res.stderr)
        ssc_doc = json.loads(ssc_res.stdout)

        self.assertEqual(sc_doc["hardware_diagnostics"], ssc_doc["hardware_diagnostics"])
        hw = sc_doc["hardware_diagnostics"]
        self.assertEqual(hw["status"], "unknown")
        self.assertEqual(hw["counts"]["unknown"], 3)
        by_id = {entry["id"]: entry for entry in hw["checks"]}
        self.assertEqual(by_id["address_space_randomization"]["status"], "unknown")
        self.assertEqual(by_id["address_space_randomization"]["reason"], "unreadable")
        self.assertEqual(by_id["kernel_pointer_restriction"]["status"], "unknown")
        self.assertEqual(by_id["kernel_pointer_restriction"]["reason"], "missing")
        self.assertEqual(by_id["kernel_lockdown"]["status"], "unknown")
        self.assertEqual(by_id["kernel_lockdown"]["reason"], "missing")

        # Healthy core protection stays attention (never degraded) on unknown hardware checks.
        mod = load_module("staged_sc_hw_unknown_mod", self.center)
        # Restore mode only after verifying API call with missing-file root (safe even if running as root).
        missing_only = populate_hw_root(
            self.tmp / "hw-missing-only",
            aslr=None,
            kptr=None,
            ptrace="1\n",
            lockdown=None,
            vulns={},
        )
        with healthy_core(mod):
            unknown_status = mod.build_status(
                now_fn=lambda: 2000, hardware_diagnostics=True, hardware_root=missing_only
            )
        self.assertEqual(unknown_status["hardware_diagnostics"]["status"], "unknown")
        self.assertEqual(unknown_status["overall"], "attention")
        self.assertNotEqual(unknown_status["overall"], "degraded")
        self.assertIn("hardware_diagnostics_unknown", unknown_status["reasons"])

        # Removing the staged helper fails closed to hardware_module_unavailable without degrading.
        self.sys_check.unlink()
        with healthy_core(mod):
            unavailable_status = mod.build_status(
                now_fn=lambda: 2000, hardware_diagnostics=True, hardware_root=missing_only
            )
        self.assertEqual(unavailable_status["hardware_diagnostics"]["status"], "unknown")
        self.assertEqual(
            unavailable_status["hardware_diagnostics"]["reason"], "hardware_module_unavailable"
        )
        self.assertEqual(unavailable_status["overall"], "attention")
        self.assertNotEqual(unavailable_status["overall"], "degraded")


if __name__ == "__main__":
    unittest.main()
