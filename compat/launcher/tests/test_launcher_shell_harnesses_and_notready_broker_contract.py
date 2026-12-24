#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for launcher shell harnesses, notready_broker, and peloader tools.

Covers:
  - compat/launcher/tests/child-start-guest-test.sh
  - compat/launcher/tests/launch-scan-test.sh
  - compat/launcher/tests/two-scope-test.sh
  - compat/launcher/tests/notready_broker.py
  - compat/peloader/tools/ (corpus_coverage.py)

Complements test_launcher_scripts_and_hung_helper_contract.py without duplication.
Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO / "compat" / "launcher"
LAUNCHER_TESTS = LAUNCHER_DIR / "tests"
PELOADER_TOOLS = REPO / "compat" / "peloader" / "tools"

CHILD_START_SH = LAUNCHER_TESTS / "child-start-guest-test.sh"
LAUNCH_SCAN_SH = LAUNCHER_TESTS / "launch-scan-test.sh"
TWO_SCOPE_SH = LAUNCHER_TESTS / "two-scope-test.sh"
NOTREADY_BROKER = LAUNCHER_TESTS / "notready_broker.py"
CORPUS_COVERAGE = PELOADER_TOOLS / "corpus_coverage.py"

SHELL_HARNESSES = (CHILD_START_SH, LAUNCH_SCAN_SH, TWO_SCOPE_SH)
MIT_TARGETS = (*SHELL_HARNESSES, NOTREADY_BROKER)
MPL_TARGETS = (CORPUS_COVERAGE, Path(__file__))

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)
FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ftp://", "file://")
FORBIDDEN_NET_CMDS = ("curl ", "wget ", '"curl"', "'curl'", '"wget"', "'wget'")


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


class TestLauncherShellHarnessesAndNotreadyBrokerContract(unittest.TestCase):
    def test_shell_harnesses_executable_syntax_usage_and_verdict_judging(self) -> None:
        for sh in SHELL_HARNESSES:
            self.assertTrue(sh.is_file(), f"missing {sh}")
            self.assertTrue(_is_executable(sh), f"{sh.name} must be executable")
            src = sh.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env bash\n"), f"{sh.name} shebang")
            self.assertRegex(
                src,
                re.compile(r"^set -e?uo pipefail$", re.MULTILINE),
                f"{sh.name} missing strict pipefail",
            )
            chk = subprocess.run(
                ["bash", "-n", str(sh)], capture_output=True, text=True, check=False
            )
            self.assertEqual(chk.returncode, 0, f"bash -n {sh.name} failed: {chk.stderr}")

        # Usage exit code 2 on bad arguments (no QEMU).
        r_cs = subprocess.run([str(CHILD_START_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(r_cs.returncode, 2)
        self.assertIn("usage:", r_cs.stderr.lower())

        for bad_args in (
            ["--bogus-flag"],
            ["--mode", "invalid"],
            ["--block-defs", "invalid"],
        ):
            r_ls = subprocess.run(
                [str(LAUNCH_SCAN_SH), *bad_args], capture_output=True, text=True, check=False
            )
            self.assertEqual(r_ls.returncode, 2, f"launch-scan-test.sh {bad_args}")

        r_ts = subprocess.run(
            [str(TWO_SCOPE_SH), "--bogus-flag"], capture_output=True, text=True, check=False
        )
        self.assertEqual(r_ts.returncode, 2)
        self.assertIn("usage:", r_ts.stderr.lower())

        # Live --verdict-only PASS & FAIL judging + --stage-only offline staging (no QEMU).
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # two-scope-test.sh --verdict-only
            ts_good = t / "ts-good.log"
            ts_good.write_text(
                "\n".join(
                    [
                        "WCOS-EXTRA: started wcos-phase1-scopes.service",
                        "PHASE1-SCOPES-GUEST: RESULT 2 apps, 2 scopes PASS",
                        "PHASE1-SCOPES-GUEST: DONE",
                        "WCOS-BOOTCHECK: OK",
                        "WCOS-SYSTEMD-OK",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            r_ts_ok = subprocess.run(
                [str(TWO_SCOPE_SH), "--verdict-only", str(ts_good)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ts_ok.returncode, 0, r_ts_ok.stdout + r_ts_ok.stderr)
            self.assertIn("PHASE1-SCOPES: 2 apps, 2 scopes PASS", r_ts_ok.stdout)

            ts_bad = t / "ts-bad.log"
            ts_bad.write_text("PHASE1-SCOPES-GUEST: RESULT FAIL\n", encoding="utf-8")
            r_ts_fail = subprocess.run(
                [str(TWO_SCOPE_SH), "--verdict-only", str(ts_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ts_fail.returncode, 1)
            self.assertIn("PHASE1-SCOPES: 2 apps, 2 scopes FAIL", r_ts_fail.stdout)

            # launch-scan-test.sh --verdict-only (standin mode)
            ls_good = t / "ls-good.log"
            ls_good.write_text(
                "\n".join(
                    [
                        "WCOS-EXTRA: started wcos-launch-scan.service",
                        "LAUNCHSCAN-GUEST: hash defs: defs_version before=1",
                        "LAUNCHSCAN-GUEST: hash defs: bind mount removed",
                        "LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=standin-app reason=scope peer_pid=42 uid=1001 outcome=clean",
                        "LAUNCHSCAN-GUEST: RESULT launch-scan standin via=direct PASS",
                        "LAUNCHSCAN-GUEST: DONE",
                        "WCOS-BOOTCHECK: OK",
                        "WCOS-SYSTEMD-OK",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            r_ls_ok = subprocess.run(
                [str(LAUNCH_SCAN_SH), "--verdict-only", str(ls_good)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ls_ok.returncode, 0, r_ls_ok.stdout + r_ls_ok.stderr)
            self.assertIn("LAUNCHSCAN: standin PASS", r_ls_ok.stdout)

            # launch-scan-test.sh --stage-only for standin and 7zip modes
            for mode in ("standin", "7zip"):
                out_dir = t / f"stage-{mode}"
                env = dict(os.environ, WCOS_LAUNCHSCAN_OUT=str(out_dir))
                r_st = subprocess.run(
                    [str(LAUNCH_SCAN_SH), "--mode", mode, "--stage-only"],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r_st.returncode, 0, r_st.stdout + r_st.stderr)
                payload = out_dir / "payload"
                for libexec_file in ("wcos-run-helper", "wcos-scan-step", "wcos-gate", "wcos_scan.py"):
                    self.assertTrue(
                        (payload / "usr" / "libexec" / "wcos" / libexec_file).is_file(),
                        f"{mode}: missing staged {libexec_file}",
                    )
                if mode == "standin":
                    self.assertTrue((payload / "usr" / "bin" / "wcos-run").is_file())
                else:
                    self.assertFalse((payload / "usr" / "bin" / "wcos-run").exists())
                    self.assertTrue(
                        (payload / "etc" / "wcos-launch-scan.wcos-run-sha256").is_file()
                    )

    def test_harness_parity_with_wcos_run_gate_scan_step_and_guest_payloads(self) -> None:
        # Referenced launcher & guest payload files must exist on disk.
        for req in (
            LAUNCHER_DIR / "wcos-run",
            LAUNCHER_DIR / "wcos-run-helper",
            LAUNCHER_DIR / "wcos-scan-step",
            LAUNCHER_DIR / "wcos-gate",
            LAUNCHER_DIR / "wcos_scan.py",
            LAUNCHER_DIR / "guest" / "launch-scan-units",
            LAUNCHER_DIR / "guest" / "phase1-scopes-units",
            LAUNCHER_DIR / "guest" / "child-start" / "watch_opens.py",
            LAUNCHER_DIR / "guest" / "child-start" / "guest-root",
        ):
            self.assertTrue(req.exists(), f"missing referenced launcher path: {req}")

        ls_src = LAUNCH_SCAN_SH.read_text(encoding="utf-8")
        for token in (
            "exit 77",
            "wcos-run-helper",
            "wcos-scan-step",
            "wcos-gate",
            "wcos_scan.py",
            "wcos-run",
            "7zip-7zr-26.06",
            "yara:WCOS_EICAR_Test_File",
            "AccessDenied",
            "app_id=unknown",
            "uid=1002",
            "sha256sum",
        ):
            self.assertIn(token, ls_src, f"launch-scan-test.sh missing {token!r}")

        ts_src = TWO_SCOPE_SH.read_text(encoding="utf-8")
        for token in ("exit 77", "wcos-run-helper", "wcos.slice", "sha256sum", "--extra-units"):
            self.assertIn(token, ts_src, f"two-scope-test.sh missing {token!r}")

        cs_src = CHILD_START_SH.read_text(encoding="utf-8")
        for token in ("--extra-units", "watch_opens.py", "sha256sum", "CHILDSTART-GUEST: RESULT PASS"):
            self.assertIn(token, cs_src, f"child-start-guest-test.sh missing {token!r}")

    def test_notready_broker_and_peloader_tools_contracts(self) -> None:
        # notready_broker.py contract
        self.assertTrue(NOTREADY_BROKER.is_file())
        self.assertTrue(_is_executable(NOTREADY_BROKER))
        py_compile.compile(str(NOTREADY_BROKER), doraise=True)

        fake_broker = REPO / "security" / "scanner-proto" / "tests" / "fake_broker.py"
        self.assertTrue(fake_broker.is_file(), "notready_broker.py target fake_broker.py missing")

        nr_src = NOTREADY_BROKER.read_text(encoding="utf-8")
        for token in ('"not-ready"', 'fb.ERR + "NotReady"', "fb.FakeBroker._scan = _scan", "fb.main()"):
            self.assertIn(token, nr_src, f"notready_broker.py missing {token!r}")

        # Parity with wcos_scan.py NotReady handling
        wcos_scan_src = (LAUNCHER_DIR / "wcos_scan.py").read_text(encoding="utf-8")
        self.assertIn("NotReady", wcos_scan_src, "wcos_scan.py must handle NotReady error")

        # compat/peloader/tools/ contract
        self.assertTrue(PELOADER_TOOLS.is_dir())
        tool_scripts = sorted(p for p in PELOADER_TOOLS.glob("*.py") if p.is_file())
        self.assertEqual([p.name for p in tool_scripts], ["corpus_coverage.py"])

        for script in tool_scripts:
            self.assertTrue(_is_executable(script), f"{script.name} must be executable")
            py_compile.compile(str(script), doraise=True)

        r_help = subprocess.run(
            [sys.executable, str(CORPUS_COVERAGE), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_help.returncode, 0, r_help.stderr)
        for flag in ("--peload", "--work", "--corpus", "--json", "--report", "--all-images", "--out", "--write", "--check"):
            self.assertIn(flag, r_help.stdout, f"corpus_coverage.py --help missing {flag}")

        # Fail-closed exit 77 SKIP when peload binary is not built.
        r_skip = subprocess.run(
            [sys.executable, str(CORPUS_COVERAGE), "--peload", "/nonexistent/wcos-peload"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_skip.returncode, 77, r_skip.stdout + r_skip.stderr)
        self.assertIn("SKIP:", r_skip.stderr)

    def test_spdx_headers_and_zero_urls_or_secrets(self) -> None:
        for path in MIT_TARGETS:
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MIT",
                head,
                f"{path.relative_to(REPO)} missing MIT SPDX header",
            )
        for path in MPL_TARGETS:
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )

        for path in (*MIT_TARGETS, CORPUS_COVERAGE):
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            for scheme in FORBIDDEN_URL_SCHEMES:
                self.assertNotIn(scheme, lower, f"{path.name} contains URL scheme {scheme!r}")
            for cmd in FORBIDDEN_NET_CMDS:
                self.assertNotIn(cmd, lower, f"{path.name} contains network command {cmd!r}")
            self.assertNotIn("BEGIN PRIVATE KEY", text, path.name)
            self.assertNotIn("BEGIN RSA PRIVATE KEY", text, path.name)

    def test_zero_network_ast_invariants(self) -> None:
        py_files = (
            NOTREADY_BROKER,
            *sorted(PELOADER_TOOLS.glob("*.py")),
            Path(__file__),
        )
        for py_path in py_files:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(
                            root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(
                        root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}"
                    )


if __name__ == "__main__":
    unittest.main()
