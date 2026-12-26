#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-subsystem clean git-archive (zero .git) + 0o555 read-only Live USB +
HOME=/nonexistent + 0o000 unreadable-input offline E2E parity contract covering
`compat/apps/`, `compat/launcher/`, and `compat/peloader/`.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
COMPAT = REPO / "compat"
DOCS_COMPAT = REPO / "docs" / "compat"
TESTING_REGRESSION = REPO / "testing" / "regression"


def _minimal_live_usb_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent/config",
        "XDG_DATA_HOME": "/nonexistent/data",
        "XDG_CACHE_HOME": "/nonexistent/cache",
        "XDG_RUNTIME_DIR": "/nonexistent/runtime",
        "XDG_STATE_HOME": "/nonexistent/state",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _copy_clean_compat_tree(dst_root: pathlib.Path) -> None:
    """Create a clean non-.git copy of compat/, docs/compat/, and testing/regression/."""
    def _ignore(_src: str, names: list[str]) -> set[str]:
        ignored = {"__pycache__", ".git", "build", "work"}
        return {n for n in names if n in ignored or n.endswith(".pyc")}

    shutil.copytree(COMPAT, dst_root / "compat", ignore=_ignore)
    if DOCS_COMPAT.is_dir():
        shutil.copytree(DOCS_COMPAT, dst_root / "docs" / "compat", ignore=_ignore)
    if TESTING_REGRESSION.is_dir():
        shutil.copytree(TESTING_REGRESSION, dst_root / "testing" / "regression", ignore=_ignore)


def _run(cmd: list[str], cwd: pathlib.Path, env: dict[str, str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class TestCompatCleanArchiveAndReadonlyLiveUsbE2eParity(unittest.TestCase):
    def test_all_compat_python_modules_and_wcos_open_scrub_posix_and_windows_pii(self) -> None:
        bs = chr(92)
        samples = [
            "/home/alice/secret.exe",
            "/Users/bob/secret.exe",
            "/run/media/carol/usb/secret.exe",
            "/media/dave/usb/secret.exe",
            "/mnt/erin/secret.exe",
            f"C:{bs}Users{bs}frank{bs}Desktop{bs}secret.exe",
            f"[Errno 2] No such file or directory: 'C:{bs}{bs}Users{bs}{bs}frank{bs}{bs}Desktop{bs}{bs}secret.exe'",
        ]
        paths = [p for p in sorted(COMPAT.rglob("*.py")) if "tests" not in p.parts]
        paths.append(COMPAT / "launcher" / "wcos-open")

        checked = 0
        for path in paths:
            text = path.read_text(encoding="utf-8", errors="replace")
            if "_USER_PATH" not in text:
                continue
            loader = importlib.machinery.SourceFileLoader(
                "compat_pii_audit_" + path.stem.replace("-", "_"),
                str(path),
            )
            spec = importlib.util.spec_from_loader(loader.name, loader)
            self.assertIsNotNone(spec, f"spec missing for {path}")
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)
            fn = getattr(mod, "_scrub_user_path", None) or getattr(mod, "_scrub_user_paths", None)
            self.assertIsNotNone(fn, f"missing scrub helper in {path}")
            for sample in samples:
                scrubbed = fn(sample)
                for tok in ("alice", "bob", "carol", "dave", "erin", "frank"):
                    self.assertNotIn(tok, scrubbed, f"PII leak {tok!r} in {path}: {scrubbed!r}")
            checked += 1
        self.assertGreaterEqual(checked, 28)

    def test_clean_non_git_archive_apps_launcher_and_peloader_e2e_under_nonexistent_home(self) -> None:
        bs = chr(92)
        posix_pii = "/home/alice/secret.exe"
        win_pii = f"C:{bs}Users{bs}frank{bs}Desktop{bs}secret.exe"
        trav = f"a{bs}..{bs}b.exe"

        with tempfile.TemporaryDirectory(prefix="wcos-compat-clean-e2e-") as td:
            td_p = pathlib.Path(td)
            root = td_p / "archive"
            root.mkdir()
            _copy_clean_compat_tree(root)
            self.assertFalse((root / ".git").exists())

            env = _minimal_live_usb_env()

            # --- 1. Clean archive functional checks under HOME=/nonexistent ---
            for label, cmd in (
                ("compat_cli summary", [sys.executable, str(root / "compat/apps/compat_cli.py"), "summary"]),
                ("compat_cli search", [sys.executable, str(root / "compat/apps/compat_cli.py"), "search", "7-Zip"]),
                ("compat_cli alternatives", [sys.executable, str(root / "compat/apps/compat_cli.py"), "alternatives", "sqlitebrowser"]),
                ("gen_compat_center --check", [sys.executable, str(root / "compat/apps/gen_compat_center.py"), "--check"]),
                ("demo_smoke_plan --json", [sys.executable, str(root / "compat/apps/demo_smoke_plan.py"), "--json"]),
                ("gpu_tiers --json", [sys.executable, str(root / "compat/apps/gpu_tiers.py"), "--json"]),
                ("wcos_d3d --json", [sys.executable, str(root / "compat/launcher/wcos_d3d.py"), "--json"]),
                ("wcos-run --help", [str(root / "compat/launcher/wcos-run"), "--help"]),
            ):
                p = _run(cmd, root, env)
                self.assertEqual(p.returncode, 0, f"{label} failed: stdout={p.stdout!r} stderr={p.stderr!r}")

            # Build wcos-peload directly from the clean non-.git archive.
            peload_bin = root / "compat/peloader/build/wcos-peload"
            peload_bin.parent.mkdir(parents=True, exist_ok=True)
            p_cc = _run(
                [
                    "gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(root / "compat/peloader/src"),
                    str(root / "compat/peloader/src/main.c"),
                    str(root / "compat/peloader/src/pe.c"),
                    str(root / "compat/peloader/src/loader.c"),
                    str(root / "compat/peloader/src/win32.c"),
                    "-o", str(peload_bin),
                ],
                root,
                env,
            )
            self.assertEqual(p_cc.returncode, 0, f"wcos-peload build failed: {p_cc.stderr}")

            # Prepare 0o555 read-only Live USB dir and 0o000 unreadable files.
            ro_dir = td_p / "ro_usb"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            locked_json = td_p / "locked.json"
            locked_json.write_text('{"ok": true}\n', encoding="utf-8")
            os.chmod(locked_json, 0o000)

            locked_pe = td_p / "locked.exe"
            locked_pe.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(locked_pe, 0o000)

            try:
                # --- 2. 0o555 read-only Live USB writes: fail closed with ZERO residue ---
                ro_cmds = [
                    (
                        "gen_compat_center --write",
                        [
                            sys.executable,
                            str(root / "compat/apps/gen_compat_center.py"),
                            "--write",
                            "--out", str(ro_dir / "nested/cc.md"),
                            "--data", str(ro_dir / "nested/cc.json"),
                        ],
                        env,
                    ),
                    (
                        "compat_system_check --out",
                        [
                            sys.executable,
                            str(root / "compat/apps/compat_system_check.py"),
                            "--out", str(ro_dir / "nested/sys.json"),
                        ],
                        env,
                    ),
                    (
                        "corpus_coverage --out",
                        [
                            sys.executable,
                            str(root / "compat/peloader/tools/corpus_coverage.py"),
                            "--json",
                            "--out", str(ro_dir / "nested/cov.json"),
                        ],
                        env,
                    ),
                    (
                        "wcos-open later with 0o555 XDG_STATE_HOME",
                        [
                            str(root / "compat/launcher/wcos-open"),
                            "later",
                            str(root / "compat/apps/compat_center.json"),
                        ],
                        _minimal_live_usb_env({"XDG_STATE_HOME": str(ro_dir / "nested/state")}),
                    ),
                ]
                for label, cmd, cmd_env in ro_cmds:
                    p = _run(cmd, root, cmd_env)
                    self.assertNotEqual(p.returncode, 0, f"{label} unexpectedly succeeded on 0o555 dir")
                    self.assertNotIn("Traceback", p.stdout + p.stderr, f"{label} raised traceback")
                    self.assertEqual(list(ro_dir.iterdir()), [], f"{label} left residue in 0o555 dir")

                # --- 3. 0o000 unreadable input refusal across all three subsystems ---
                u_cmds = [
                    ("compat_cli --compat-center", [sys.executable, str(root / "compat/apps/compat_cli.py"), "--compat-center", str(locked_json), "search", "7-Zip"]),
                    ("compat_gate --compat-center", [sys.executable, str(root / "compat/apps/compat_gate.py"), "--compat-center", str(locked_json)]),
                    ("compat_gate --corpus", [sys.executable, str(root / "compat/apps/compat_gate.py"), "--corpus", str(locked_json)]),
                    ("compat_report verify", [sys.executable, str(root / "compat/apps/compat_report.py"), "verify", str(locked_json)]),
                    ("triage_bridge --compat-report", [sys.executable, str(root / "compat/apps/triage_bridge.py"), "--compat-report", str(locked_json)]),
                    ("installer_preflight", [sys.executable, str(root / "compat/launcher/installer_preflight.py"), str(locked_pe)]),
                    ("wcos-peload --report", [str(peload_bin), "--report", str(locked_pe)]),
                    ("wcos-peload --json", [str(peload_bin), "--json", str(locked_pe)]),
                    ("corpus_coverage --corpus", [sys.executable, str(root / "compat/peloader/tools/corpus_coverage.py"), "--corpus", str(locked_json)]),
                ]
                for label, cmd in u_cmds:
                    p = _run(cmd, root, env)
                    self.assertNotEqual(p.returncode, 0, f"{label} unexpectedly accepted 0o000 file")
                    self.assertNotIn("Traceback", p.stdout + p.stderr, f"{label} raised traceback on 0o000")

                # --- 4. PII scrubbing & backslash-normalized .. traversal across all three subsystems ---
                pii_and_trav_cmds = [
                    ("compat_cli posix PII", [sys.executable, str(root / "compat/apps/compat_cli.py"), "--compat-center", posix_pii, "search", "7-Zip"]),
                    ("compat_cli win PII", [sys.executable, str(root / "compat/apps/compat_cli.py"), "--compat-center", win_pii, "search", "7-Zip"]),
                    ("compat_gate posix PII", [sys.executable, str(root / "compat/apps/compat_gate.py"), "--corpus", posix_pii]),
                    ("compat_gate win PII", [sys.executable, str(root / "compat/apps/compat_gate.py"), "--corpus", win_pii]),
                    ("compat_gate trav", [sys.executable, str(root / "compat/apps/compat_gate.py"), "--corpus", trav]),
                    ("triage_bridge posix PII", [sys.executable, str(root / "compat/apps/triage_bridge.py"), "--compat-report", posix_pii]),
                    ("triage_bridge win PII", [sys.executable, str(root / "compat/apps/triage_bridge.py"), "--compat-report", win_pii]),
                    ("installer_preflight posix PII", [sys.executable, str(root / "compat/launcher/installer_preflight.py"), posix_pii]),
                    ("installer_preflight win PII", [sys.executable, str(root / "compat/launcher/installer_preflight.py"), win_pii]),
                    ("installer_preflight win PII --json", [sys.executable, str(root / "compat/launcher/installer_preflight.py"), "--json", win_pii]),
                    ("installer_preflight trav", [sys.executable, str(root / "compat/launcher/installer_preflight.py"), trav]),
                    ("wcos-open posix PII", [str(root / "compat/launcher/wcos-open"), "start", posix_pii]),
                    ("wcos-open win PII", [str(root / "compat/launcher/wcos-open"), "start", win_pii]),
                    ("wcos-open trav", [str(root / "compat/launcher/wcos-open"), "start", trav]),
                    ("wcos-peload --report posix PII", [str(peload_bin), "--report", posix_pii]),
                    ("wcos-peload --report win PII", [str(peload_bin), "--report", win_pii]),
                    ("wcos-peload --json posix PII", [str(peload_bin), "--json", posix_pii]),
                    ("wcos-peload --json win PII", [str(peload_bin), "--json", win_pii]),
                    ("wcos-peload --report trav", [str(peload_bin), "--report", trav]),
                    ("corpus_coverage posix PII", [sys.executable, str(root / "compat/peloader/tools/corpus_coverage.py"), "--corpus", posix_pii]),
                    ("corpus_coverage win PII", [sys.executable, str(root / "compat/peloader/tools/corpus_coverage.py"), "--corpus", win_pii]),
                    ("corpus_coverage trav", [sys.executable, str(root / "compat/peloader/tools/corpus_coverage.py"), "--corpus", trav]),
                ]
                for label, cmd in pii_and_trav_cmds:
                    p = _run(cmd, root, env)
                    combined = p.stdout + "\n" + p.stderr
                    self.assertNotEqual(p.returncode, 0, f"{label} unexpectedly succeeded")
                    self.assertNotIn("Traceback", combined, f"{label} raised traceback")
                    for tok in ("alice", "frank"):
                        self.assertNotIn(tok, combined, f"{label} leaked PII {tok!r}: {combined!r}")

                # Confirm installer_preflight --json returns valid scrubbed JSON.
                p_pf = _run(
                    [sys.executable, str(root / "compat/launcher/installer_preflight.py"), "--json", win_pii],
                    root,
                    env,
                )
                pf_data = json.loads(p_pf.stdout)
                self.assertFalse(pf_data["ok"])
                self.assertNotIn("frank", json.dumps(pf_data))
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(locked_json, 0o600)
                os.chmod(locked_pe, 0o600)


if __name__ == "__main__":
    unittest.main()
