#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for GPU sysext tools and guest hwcheck/slice/watchdog units.

Covers:
  - kernel/sysext/build-gpu-sysext.py
  - kernel/sysext/verify-gpu-sysext.py
  - kernel/sysext/README.md
  - kernel/systemd-image/guest/wcos-hwcheck-boot
  - kernel/systemd-image/guest/wcos-hwcheck.service
  - kernel/systemd-image/guest/wcos.slice
  - kernel/systemd-image/guest/10-wcos-privatetmp.conf
  - kernel/systemd-image/guest/10-wcos-watchdog.conf

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import configparser
import os
import py_compile
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_SYSEXT = REPO_ROOT / "kernel/sysext/build-gpu-sysext.py"
VERIFY_SYSEXT = REPO_ROOT / "kernel/sysext/verify-gpu-sysext.py"
SYSEXT_README = REPO_ROOT / "kernel/sysext/README.md"
HWCHECK_BOOT = REPO_ROOT / "kernel/systemd-image/guest/wcos-hwcheck-boot"
HWCHECK_SERVICE = REPO_ROOT / "kernel/systemd-image/guest/wcos-hwcheck.service"
WCOS_SLICE = REPO_ROOT / "kernel/systemd-image/guest/wcos.slice"
PRIVATETMP_CONF = REPO_ROOT / "kernel/systemd-image/guest/10-wcos-privatetmp.conf"
WATCHDOG_CONF = REPO_ROOT / "kernel/systemd-image/guest/10-wcos-watchdog.conf"

ALL_TARGETS = (
    BUILD_SYSEXT,
    VERIFY_SYSEXT,
    SYSEXT_README,
    HWCHECK_BOOT,
    HWCHECK_SERVICE,
    WCOS_SLICE,
    PRIVATETMP_CONF,
    WATCHDOG_CONF,
)

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    cfg.optionxform = str  # preserve exact systemd key casing
    cfg.read_string(path.read_text(encoding="utf-8"))
    return cfg


def _extract_embedded_python(script_text: str) -> str:
    m = re.search(r"<<'PY'\n(.*?)\nPY\n", script_text, flags=re.DOTALL)
    if not m:
        raise AssertionError("embedded python block <<'PY' ... PY not found")
    return m.group(1)


class TestGpuSysextAndGuestHwcheckUnitsContract(unittest.TestCase):
    def test_sysext_scripts_executable_syntax_spdx_and_help(self) -> None:
        """Verify executable bits, syntax, MPL-2.0 SPDX, --help, and fail-closed CLI errors."""
        for script in (BUILD_SYSEXT, VERIFY_SYSEXT, HWCHECK_BOOT):
            rel = script.relative_to(REPO_ROOT)
            self.assertTrue(script.is_file(), f"missing {rel}")
            self.assertTrue(os.access(script, os.X_OK), f"{rel} must be executable")

        for py_script in (BUILD_SYSEXT, VERIFY_SYSEXT, Path(__file__)):
            text = py_script.read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(text.splitlines()[:5]),
                f"{py_script.name} missing MPL-2.0 SPDX header",
            )
            py_compile.compile(str(py_script), doraise=True)

        boot_text = HWCHECK_BOOT.read_text(encoding="utf-8")
        self.assertEqual(boot_text.splitlines()[0], "#!/usr/bin/env bash")
        self.assertRegex(boot_text, r"(?m)^set -euo pipefail$")
        bash_chk = subprocess.run(
            ["bash", "-n", str(HWCHECK_BOOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bash_chk.returncode, 0, bash_chk.stderr)

        for py_script in (BUILD_SYSEXT, VERIFY_SYSEXT):
            res = subprocess.run(
                [sys.executable, str(py_script), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{py_script.name} --help failed: {res.stderr}")

        # Fail-closed CLI checks (no disk writes, no network)
        bad_build = subprocess.run(
            [sys.executable, str(BUILD_SYSEXT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_build.returncode, 2)

        with tempfile.TemporaryDirectory() as tmp:
            missing_art = Path(tmp) / "missing.raw"
            missing_abi = Path(tmp) / "missing.symvers"
            bad_verify = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SYSEXT),
                    str(missing_art),
                    "--expected-kernel-release",
                    "7.3.9-wcos",
                    "--abi-file",
                    str(missing_abi),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_verify.returncode, 2)
            self.assertTrue(
                "abi-file not found" in bad_verify.stderr
                or "unsafe or unreadable abi-file" in bad_verify.stderr,
                bad_verify.stderr,
            )

    def test_sysext_readme_and_branch_module_parity(self) -> None:
        """Verify README links and branch/module/cmdline parity between build and verify scripts."""
        readme_text = SYSEXT_README.read_text(encoding="utf-8")
        for raw_target in MD_LINK_RE.findall(readme_text):
            target = raw_target.strip()
            if not target or target.startswith(("#", "http://", "https://")):
                continue
            resolved = (SYSEXT_README.parent / target.split("#", 1)[0]).resolve()
            self.assertTrue(resolved.is_relative_to(REPO_ROOT), f"link escapes repo: {target}")
            self.assertTrue(resolved.exists(), f"broken README link: {target}")

        self.assertTrue((REPO_ROOT / "kernel/sysext/tests/test_gpu_sysext.py").is_file())

        build_text = BUILD_SYSEXT.read_text(encoding="utf-8")
        verify_text = VERIFY_SYSEXT.read_text(encoding="utf-8")

        for token in (
            "nvidia-open",
            "nvidia-open-wcos",
            "nvidia-580",
            "nvidia-580-wcos",
            "nvidia-modeset",
            "nvidia-drm",
            "nvidia-uvm",
        ):
            self.assertIn(token, build_text, f"build-gpu-sysext.py missing {token}")
            self.assertIn(token, verify_text, f"verify-gpu-sysext.py missing {token}")
            self.assertIn(token, readme_text, f"kernel/sysext/README.md missing {token}")

        self.assertIn("modprobe.blacklist=nouveau nvidia_drm.modeset=1", build_text)
        self.assertIn("No proprietary binaries", readme_text)
        self.assertIn("7.3.9-wcos", readme_text)
        self.assertIn("WCOS Safe Graphics (nouveau)", readme_text)

    def test_wcos_hwcheck_service_and_boot_runner_contract(self) -> None:
        """Verify wcos-hwcheck.service hardening and live wcos-hwcheck-boot JSON/fail-closed paths."""
        cfg = _parse_unit(HWCHECK_SERVICE)
        self.assertEqual(cfg["Unit"]["Before"], "multi-user.target")
        self.assertIn("local-fs.target", cfg["Unit"]["After"])
        self.assertIn("systemd-udevd.service", cfg["Unit"]["After"])
        self.assertEqual(cfg["Install"]["WantedBy"], "multi-user.target")

        svc = cfg["Service"]
        expected_svc = {
            "Type": "oneshot",
            "RemainAfterExit": "yes",
            "ExecStart": "/usr/libexec/wcos/wcos-hwcheck-boot",
            "StandardOutput": "journal+console",
            "StandardError": "journal+console",
            "TimeoutStartSec": "30",
            "NoNewPrivileges": "yes",
            "ProtectSystem": "strict",
            "ProtectHome": "yes",
            "PrivateTmp": "disconnected",
            "PrivateNetwork": "yes",
            "CapabilityBoundingSet": "",
            "ReadWritePaths": "/run/wcos",
        }
        for key, want in expected_svc.items():
            self.assertEqual(svc.get(key), want, f"wcos-hwcheck.service [Service] {key} mismatch")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "out"
            stub_ok = tmp_path / "stub-hwcheck-fail-json.sh"
            stub_ok.write_text(
                '#!/usr/bin/env bash\n'
                'echo \'{"preflight_status":"fail","cpu":{"x86_64_v2":false},'
                '"firmware":{"mode":"uefi"},"gpus":{"best_tier":"none","count":0}}\'\n'
                'exit 1\n',
                encoding="utf-8",
            )
            stub_ok.chmod(0o755)

            env = os.environ.copy()
            env["WCOS_HWCHECK_BIN"] = str(stub_ok)
            env["WCOS_HWCHECK_OUT_DIR"] = str(out_dir)
            env["WCOS_HWCHECK_VM_MODE"] = "0"
            proc_ok = subprocess.run(
                [str(HWCHECK_BOOT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertIn(
                "WCOS-HWCHECK: status=FAIL cpu_v2=False fw=uefi gpu_count=0 gpu_tier=none",
                proc_ok.stdout,
            )
            out_file = out_dir / "hwcheck.json"
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o644)

            out_dir_empty = tmp_path / "out-empty"
            stub_empty = tmp_path / "stub-hwcheck-empty.sh"
            stub_empty.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            stub_empty.chmod(0o755)
            env["WCOS_HWCHECK_BIN"] = str(stub_empty)
            env["WCOS_HWCHECK_OUT_DIR"] = str(out_dir_empty)
            proc_empty = subprocess.run(
                [str(HWCHECK_BOOT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_empty.returncode, 1)
            self.assertIn("WCOS-HWCHECK: ERROR empty output", proc_empty.stderr)
            self.assertFalse((out_dir_empty / "hwcheck.json").exists())

    def test_wcos_slice_privatetmp_and_watchdog_units_contract(self) -> None:
        """Verify wcos.slice limits/no-Delegate, PrivateTmp drop-in, and ADR-0004 watchdog drop-in."""
        slice_cfg = _parse_unit(WCOS_SLICE)
        self.assertEqual(slice_cfg["Unit"]["Before"], "slices.target")
        self.assertEqual(slice_cfg["Slice"]["TasksMax"], "2048")
        self.assertEqual(slice_cfg["Slice"]["MemoryHigh"], "80%")
        self.assertEqual(slice_cfg["Slice"]["MemoryMax"], "90%")
        self.assertEqual(slice_cfg["Slice"]["CPUWeight"], "100")
        self.assertNotIn("Delegate", slice_cfg["Slice"], "wcos.slice must not enable Delegate=")

        tmp_cfg = _parse_unit(PRIVATETMP_CONF)
        self.assertEqual(tmp_cfg["Service"]["PrivateTmp"], "disconnected")

        wd_cfg = _parse_unit(WATCHDOG_CONF)
        self.assertEqual(wd_cfg["Manager"]["WatchdogDevice"], "/dev/watchdog0")
        self.assertEqual(wd_cfg["Manager"]["RuntimeWatchdogSec"], "30s")
        self.assertEqual(wd_cfg["Manager"]["RebootWatchdogSec"], "2min")

    def test_zero_network_ast_and_secret_hygiene(self) -> None:
        """Verify zero network AST imports and zero URLs/secrets across all covered targets."""
        sources: list[tuple[str, str]] = [
            (BUILD_SYSEXT.name, BUILD_SYSEXT.read_text(encoding="utf-8")),
            (VERIFY_SYSEXT.name, VERIFY_SYSEXT.read_text(encoding="utf-8")),
            (
                f"{HWCHECK_BOOT.name}:embedded-py",
                _extract_embedded_python(HWCHECK_BOOT.read_text(encoding="utf-8")),
            ),
            (Path(__file__).name, Path(__file__).read_text(encoding="utf-8")),
        ]
        for label, src in sources:
            tree = ast.parse(src, filename=label)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(
                            alias.name.split(".")[0],
                            FORBIDDEN_NET_IMPORTS,
                            f"{label} imports forbidden network module {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(
                        node.module.split(".")[0],
                        FORBIDDEN_NET_IMPORTS,
                        f"{label} imports from forbidden network module {node.module}",
                    )

        for path in ALL_TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{path.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{path.name} must not invoke curl/wget")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
