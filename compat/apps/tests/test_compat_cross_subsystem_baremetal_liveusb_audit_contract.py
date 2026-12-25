#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Cross-subsystem host-only bare-metal Live USB / offline fail-closed audit contract.

Verifies end-to-end parity across compat/apps/corpus.toml, compat/apps/,
compat/launcher/, compat/peloader/, and docs/compat/:
  1. corpus.toml, compat_center.json, and manifests/*.files.sha256 integrity.
  2. Cross-subsystem CLI exit-code parity and PII-scrubbed stderr (Python, shell, C).
  3. 0o555 read-only target refusal with zero partial/.tmp residue.
  4. docs/compat/ consistency with hardened flags, exit codes, and tracked paths.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SENTINEL_USER = "alice_audit_secret"
SENTINEL_HOME = f"/home/{SENTINEL_USER}"


def _run(cmd: list[str], *, cwd: Path = REPO, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class TestCompatCrossSubsystemBaremetalLiveUsbAuditContract(unittest.TestCase):
    def test_corpus_toml_compat_center_and_manifests_parity(self) -> None:
        corpus = tomllib.loads((REPO / "compat/apps/corpus.toml").read_text(encoding="utf-8"))
        apps = corpus.get("app", [])
        bundles = corpus.get("bundle", [])
        entries = apps + bundles
        self.assertEqual(len(apps), 15)
        self.assertEqual(len(bundles), 9)
        self.assertEqual(len(entries), 24)

        for entry in entries:
            self.assertRegex(entry.get("sha256", ""), r"^[0-9a-f]{64}$", f"bad sha256 on {entry.get('id')}")
            self.assertTrue(
                entry.get("url", "").startswith("https://"),
                f"non-https url on {entry.get('id')}",
            )

        cc = json.loads((REPO / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        cc_apps = cc.get("apps", cc) if isinstance(cc, dict) else cc
        self.assertEqual({e["id"] for e in entries}, {e["id"] for e in cc_apps})

        manifests = sorted((REPO / "compat/apps/manifests").glob("*.files.sha256"))
        self.assertGreaterEqual(len(manifests), 9)
        for manifest in manifests:
            lines = [ln for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertTrue(lines, f"empty manifest {manifest.name}")
            for ln in lines:
                self.assertRegex(ln, r"^[0-9a-f]{64}\s+\S+", f"bad line in {manifest.name}")

    def test_python_clis_exit_cleanly_with_pii_scrubbed_stderr(self) -> None:
        cases: list[tuple[str, list[str], set[int]]] = [
            ("compat/apps/feedback_triage.py", [f"{SENTINEL_HOME}/missing.json"], {2}),
            ("compat/apps/compat_gate.py", ["--corpus", f"{SENTINEL_HOME}/corpus.toml"], {1, 2}),
            ("compat/apps/compat_system_check.py", ["--out", f"{SENTINEL_HOME}/out.json"], {2}),
            ("compat/apps/demo_smoke_plan.py", ["--compat-center", f"{SENTINEL_HOME}/cc.json"], {2}),
            ("compat/apps/desktop_metadata.py", ["--compat-center", f"{SENTINEL_HOME}/cc.json"], {2}),
            ("compat/apps/gen_compat_center.py", ["--corpus", f"{SENTINEL_HOME}/corpus.toml", "--check"], {2}),
            ("compat/apps/wayland_readiness.py", ["--rootfs", f"{SENTINEL_HOME}/rootfs"], {2}),
            ("compat/apps/tester_bundle.py", ["verify", f"{SENTINEL_HOME}/bundle"], {1, 2}),
            ("compat/apps/compat_report.py", ["verify", f"{SENTINEL_HOME}/rep.json"], {1, 2}),
            ("compat/launcher/firstboot_migrate.py", ["--windows-profile", f"{SENTINEL_HOME}/prof"], {1, 2}),
            ("compat/launcher/live_compat_check.py", ["--compat-center", f"{SENTINEL_HOME}/cc.json"], {2}),
            ("compat/launcher/phase5_compat_preflight.py", ["--windows-profile", f"{SENTINEL_HOME}/prof"], {1, 2}),
            ("compat/peloader/tools/corpus_coverage.py", ["--corpus", f"{SENTINEL_HOME}/corpus.toml"], {2}),
        ]
        for rel, args, expected_rcs in cases:
            with self.subTest(script=rel):
                res = _run([sys.executable, str(REPO / rel)] + args)
                self.assertIn(res.returncode, expected_rcs, f"{rel} rc={res.returncode} stderr={res.stderr!r}")
                combined = res.stdout + res.stderr
                self.assertNotIn("Traceback", combined, f"{rel} emitted traceback")
                self.assertNotIn(SENTINEL_USER, combined, f"{rel} leaked raw user path: {combined!r}")

    def test_shell_clis_exit_code_parity_and_pii_scrubbed_stderr(self) -> None:
        cases: list[tuple[str, list[str], int]] = [
            ("compat/launcher/wcos-run", [f"{SENTINEL_HOME}/missing.exe"], 1),
            ("compat/launcher/wcos-open", [f"{SENTINEL_HOME}/missing.exe"], 2),
            ("compat/launcher/wcos-gate", [f"{SENTINEL_HOME}/missing.exe"], 126),
            ("compat/launcher/wcos-scan-step", [f"{SENTINEL_HOME}/missing.exe"], 2),
            ("compat/apps/fetch-apps.sh", ["--check", f"{SENTINEL_HOME}/missing"], 2),
            ("compat/apps/overlay-boot.sh", ["--unknown-audit-flag"], 2),
        ]
        for rel, args, expected_rc in cases:
            with self.subTest(script=rel):
                res = _run([str(REPO / rel)] + args)
                self.assertEqual(res.returncode, expected_rc, f"{rel} rc={res.returncode} stderr={res.stderr!r}")
                combined = res.stdout + res.stderr
                self.assertNotIn(SENTINEL_USER, combined, f"{rel} leaked raw user path: {combined!r}")

    def test_readonly_0o555_targets_fail_closed_with_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-compat-ro-") as td:
            ro = Path(td) / "ro_out"
            ro.mkdir()
            os.chmod(ro, 0o555)
            try:
                ro_cases: list[tuple[str, list[str]]] = [
                    ("compat/apps/compat_system_check.py", ["--out", str(ro / "report.json")]),
                    ("compat/apps/demo_smoke_plan.py", ["--out-json", str(ro / "plan.json")]),
                    ("compat/apps/gen_compat_center.py", ["--out", str(ro / "LIST.md"), "--data", str(ro / "cc.json"), "--write"]),
                    ("compat/apps/feedback_triage.py", [str(REPO / "compat/apps/fixtures/phase6_feedback_triage_dryrun.json"), "--out", str(ro / "triage.md")]),
                    ("compat/apps/tester_bundle.py", ["stage", "--out", str(ro / "bundle")]),
                    ("compat/launcher/firstboot_migrate.py", ["--windows-profile", td, "--out", str(ro / "mig.json")]),
                    ("compat/launcher/phase5_compat_preflight.py", ["--windows-profile", td, "--out", str(ro / "pf.json")]),
                    ("compat/peloader/tools/corpus_coverage.py", ["--write", "--out", str(ro / "cov.md")]),
                    ("compat/apps/compat_profile.py", ["--profiles-dir", str(ro), "set", "demo-app", "--dpi", "120"]),
                    ("compat/apps/shader_cache.py", ["--cache-root", str(ro), "prune"]),
                    ("compat/apps/prefix_undo.py", ["--state-root", str(ro), "create", "demo-app"]),
                    ("compat/apps/setup_manifest.py", ["--state-root", str(ro), "export", "--out", str(ro / "m.json")]),
                    ("compat/apps/controller_launch.py", ["--state-root", str(ro), "--controller-dir", str(ro), "launch", "demo-app"]),
                    ("compat/apps/triage_bridge.py", ["export", "--out", str(ro / "tb.json")]),
                    ("compat/apps/compat_report.py", ["preview", "--app", "7zip", "--out", str(ro / "rep.json")]),
                ]
                for rel, args in ro_cases:
                    with self.subTest(script=rel):
                        res = _run([sys.executable, str(REPO / rel)] + args)
                        self.assertEqual(res.returncode, 2, f"{rel} expected rc=2, got {res.returncode}: {res.stderr!r}")
                        self.assertEqual(list(ro.iterdir()), [], f"{rel} left residue in 0o555 dir")
                        self.assertNotIn("Traceback", res.stdout + res.stderr)
            finally:
                os.chmod(ro, 0o755)

    def test_peloader_host_binary_fail_closed_and_pii_free(self) -> None:
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory(prefix="wcos-peload-audit-") as td:
            bin_path = Path(td) / "wcos-peloader"
            srcs = [
                str(REPO / "compat/peloader/src/main.c"),
                str(REPO / "compat/peloader/src/pe.c"),
                str(REPO / "compat/peloader/src/loader.c"),
                str(REPO / "compat/peloader/src/win32.c"),
            ]
            build = _run([gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(REPO / "compat/peloader/src"), "-o", str(bin_path)] + srcs)
            self.assertEqual(build.returncode, 0, f"peloader compile failed: {build.stderr}")

            # Missing path with /home/<user> must fail closed with zero PII leak
            res_missing = _run([str(bin_path), f"{SENTINEL_HOME}/missing.exe"])
            self.assertNotEqual(res_missing.returncode, 0)
            self.assertNotIn(SENTINEL_USER, res_missing.stdout + res_missing.stderr)

            # 0o000 unreadable file must fail closed
            unreadable = Path(td) / "unreadable.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(unreadable, 0o000)
            try:
                res_unr = _run([str(bin_path), str(unreadable)])
                self.assertNotEqual(res_unr.returncode, 0)
            finally:
                os.chmod(unreadable, 0o600)

            # Symlink must be refused
            sym = Path(td) / "sym.exe"
            sym.symlink_to(REPO / "compat/peloader/fixtures/bin/hello_min.exe")
            res_sym = _run([str(bin_path), str(sym)])
            self.assertNotEqual(res_sym.returncode, 0)

    def test_docs_compat_consistency_with_hardened_flags_and_exit_codes(self) -> None:
        launcher_md = (REPO / "docs/compat/LAUNCHER.md").read_text(encoding="utf-8")
        for token in ("wcos-run", "wcos-run-helper", "wcos-gate", "wcos-scan-step", "126"):
            self.assertIn(token, launcher_md, f"LAUNCHER.md missing {token}")

        scan_md = (REPO / "docs/compat/SCAN_HOOK.md").read_text(encoding="utf-8")
        for token in ("126", "exits 2", "exits 77"):
            self.assertIn(token, scan_md, f"SCAN_HOOK.md missing {token}")

        report_md = (REPO / "docs/compat/HOW_TO_REPORT_APP_COMPAT.md").read_text(encoding="utf-8")
        for token in ("compat_cli.py", "triage", "exit `2`", "53"):
            self.assertIn(token, report_md, f"HOW_TO_REPORT_APP_COMPAT.md missing {token}")

        cc_md = (REPO / "docs/compat/COMPATIBILITY_CENTER.md").read_text(encoding="utf-8")
        self.assertIn("126", cc_md)
        self.assertIn("wcos-open", cc_md)

        firstboot_md = (REPO / "docs/compat/OFFLINE_FIRST_BOOT.md").read_text(encoding="utf-8")
        self.assertIn("2", firstboot_md)

        # Every tracked compat/ path referenced in docs/compat/*.md must exist
        # (except the documented future LGPL Wine subtree path compat/wine).
        allowed_future = {"compat/wine"}
        for md in sorted((REPO / "docs/compat").glob("*.md")):
            txt = md.read_text(encoding="utf-8")
            refs = set(re.findall(r"`(compat/[A-Za-z0-9_./-]+)`", txt))
            for ref in sorted(refs):
                if any(ch in ref for ch in "*<>") or ref in allowed_future:
                    continue
                target = REPO / ref
                if ref.endswith("/"):
                    self.assertTrue(target.is_dir(), f"{md.name} references missing dir `{ref}`")
                else:
                    self.assertTrue(target.exists(), f"{md.name} references missing path `{ref}`")


    def test_compat_shell_scripts_have_no_set_e_trailing_and_break_before_done(self) -> None:
        tracked = subprocess.check_output(
            ["git", "ls-files", "compat/*.sh", "compat/**/*.sh"],
            cwd=str(REPO),
            text=True,
        ).splitlines()
        self.assertGreater(len(tracked), 0)
        for rel in tracked:
            lines = (REPO / rel).read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                self.assertNotIn("&& break", line, f"{rel}:{idx + 1} uses unsafe set -e '&& break'")
                if idx + 1 < len(lines) and lines[idx + 1].strip() == "done":
                    self.assertNotRegex(
                        line,
                        r"\]\s*&&\s+",
                        f"{rel}:{idx + 1} has unsafe set -e trailing '&&' before 'done'",
                    )

if __name__ == "__main__":
    unittest.main()
