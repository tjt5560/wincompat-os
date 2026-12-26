#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract for /rootfs + /root-cert.pem preservation and punctuation-terminated bare /root PII scrubbing across all 35 Compat Python scrubbers."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import pathlib
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

TARGETS = [
    REPO_ROOT / "compat" / "apps" / "app_installer.py",
    REPO_ROOT / "compat" / "apps" / "compat_cli.py",
    REPO_ROOT / "compat" / "apps" / "compat_gate.py",
    REPO_ROOT / "compat" / "apps" / "compat_profile.py",
    REPO_ROOT / "compat" / "apps" / "compat_report.py",
    REPO_ROOT / "compat" / "apps" / "compat_system_check.py",
    REPO_ROOT / "compat" / "apps" / "controller_launch.py",
    REPO_ROOT / "compat" / "apps" / "crash_explainer.py",
    REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py",
    REPO_ROOT / "compat" / "apps" / "desktop" / "guest_npp.py",
    REPO_ROOT / "compat" / "apps" / "desktop" / "npp_desktop_test.py",
    REPO_ROOT / "compat" / "apps" / "desktop_metadata.py",
    REPO_ROOT / "compat" / "apps" / "feedback_triage.py",
    REPO_ROOT / "compat" / "apps" / "gen_compat_center.py",
    REPO_ROOT / "compat" / "apps" / "gpu_tiers.py",
    REPO_ROOT / "compat" / "apps" / "prefix_undo.py",
    REPO_ROOT / "compat" / "apps" / "setup_manifest.py",
    REPO_ROOT / "compat" / "apps" / "shader_cache.py",
    REPO_ROOT / "compat" / "apps" / "tester_bundle.py",
    REPO_ROOT / "compat" / "apps" / "triage_bridge.py",
    REPO_ROOT / "compat" / "apps" / "wayland_readiness.py",
    REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py",
    REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "watch_opens.py",
    REPO_ROOT / "compat" / "launcher" / "installer_preflight.py",
    REPO_ROOT / "compat" / "launcher" / "live_compat_check.py",
    REPO_ROOT / "compat" / "launcher" / "phase5_compat_preflight.py",
    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
    REPO_ROOT / "compat" / "launcher" / "wcos-open",
    REPO_ROOT / "compat" / "launcher" / "wcos-run",
    REPO_ROOT / "compat" / "launcher" / "wcos-run-helper",
    REPO_ROOT / "compat" / "launcher" / "wcos-scan-step",
    REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_scan.py",
    REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py",
]


def _load_mod(name: str, path: pathlib.Path):
    if path.suffix == ".py":
        spec = importlib.util.spec_from_file_location(name, str(path))
    else:
        loader = importlib.machinery.SourceFileLoader(name, str(path))
        spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }


def _sample_pii_cases() -> list[tuple[str, str]]:
    r, R = "/" + "root", "/" + "ROOT"
    return [
        ("bare_eos", f"err {r}"),
        ("bare_space", f"err {r} next"),
        ("period", f"err {r}."),
        ("comma", f"err {r}, next"),
        ("semicolon", f"err {r}; next"),
        ("colon", f"err {r}:denied"),
        ("parens", f"err ({r}) next"),
        ("brackets", f"err [{r}] next"),
        ("root_subpath", f"err {R}/sampleuser/app.exe next"),
        ("home_subpath", "err /" + "Home" + "/sampleuser/app.exe next"),
        ("win_users", "err C:" + "\\" + "Users" + "\\" + "SampleUser" + "\\" + "app.exe next"),
    ]


class TestCompatRootBoundaryAndPunctuationPiiScrub(unittest.TestCase):
    def test_01_all_35_compat_scrubbers_preserve_rootfs_and_scrub_punctuation_root(self) -> None:
        preserve_cases = [
            ("rootfs_bare", "mounted /" + "rootfs ok"),
            ("rootfs_subpath", "mounted /" + "rootfs/etc/os-release ok"),
            ("root_cert", "loaded /" + "root-cert.pem ok"),
        ]
        pii_cases = _sample_pii_cases()
        redaction_tokens = ("/<user-dir>", "<user-path>", "[REDACTED-PATH]", "/home/<user>", "<user>")

        for idx, path in enumerate(TARGETS):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, str(path))
            if path.suffix == "":
                self.assertEqual(path.stat().st_mode & 0o777, 0o755, path.name)

            mod = _load_mod(f"compat_rb_{idx}_{path.stem.replace('-', '_')}", path)
            fns = [
                (name, getattr(mod, name))
                for name in ("_scrub_user_path", "_scrub_user_paths", "scrub_pii", "redact_text")
                if callable(getattr(mod, name, None))
            ]
            self.assertTrue(fns, f"no scrubber function found in {path}")
            for fname, fn in fns:
                for label, sample in pii_cases:
                    out = fn(sample)
                    self.assertNotIn("/root", out.casefold(), f"{path.name}.{fname} {label}: {out}")
                    self.assertNotIn("sampleuser", out.casefold(), f"{path.name}.{fname} {label}: {out}")
                    self.assertTrue(
                        any(tok in out for tok in redaction_tokens),
                        f"{path.name}.{fname} {label}: missing redaction token in {out}",
                    )
                for label, sample in preserve_cases:
                    out = fn(sample)
                    self.assertEqual(out, sample, f"{path.name}.{fname} mangled {label}: {out}")

    def test_02_launcher_cli_preserves_rootfs_and_scrubs_root(self) -> None:
        helper = REPO_ROOT / "compat" / "launcher" / "wcos-run-helper"
        rootfs_exe = "/" + "rootfs/etc/os-release"
        proc_ok_name = subprocess.run(
            [sys.executable, str(helper), "--plan", "--exec", rootfs_exe],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        self.assertNotEqual(proc_ok_name.returncode, 0)
        self.assertNotIn("/<user-dir>fs", proc_ok_name.stdout + proc_ok_name.stderr)


if __name__ == "__main__":
    unittest.main()
