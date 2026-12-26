#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract for bare /root PII scrubbing (preserving /rootfs) across 11 compat/apps modules.

Covers:
  - compat/apps/compat_system_check.py
  - compat/apps/controller_launch.py
  - compat/apps/desktop_metadata.py
  - compat/apps/feedback_triage.py
  - compat/apps/gpu_tiers.py
  - compat/apps/prefix_undo.py
  - compat/apps/shader_cache.py
  - compat/apps/tester_bundle.py
  - compat/apps/triage_bridge.py
  - compat/apps/wayland_readiness.py
  - compat/apps/desktop/npp_desktop_test.py
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"

TARGETS = [
    APPS_DIR / "compat_system_check.py",
    APPS_DIR / "controller_launch.py",
    APPS_DIR / "desktop_metadata.py",
    APPS_DIR / "feedback_triage.py",
    APPS_DIR / "gpu_tiers.py",
    APPS_DIR / "prefix_undo.py",
    APPS_DIR / "shader_cache.py",
    APPS_DIR / "tester_bundle.py",
    APPS_DIR / "triage_bridge.py",
    APPS_DIR / "wayland_readiness.py",
    APPS_DIR / "desktop" / "npp_desktop_test.py",
]


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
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


def _run_py(script: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )


def _sample_pii_cases() -> list[tuple[str, str]]:
    r = "/" + "root"
    R = "/" + "ROOT"
    return [
        ("bare_root_eos", f"failed at {r}"),
        ("bare_ROOT_eos", f"failed at {R}"),
        ("bare_root_space", f"failed at {r} next"),
        ("bare_ROOT_space", f"failed at {R} next"),
        ("root_slash_space", f"failed at {r}/ next"),
        ("root_colon", f"failed at {r}:denied"),
        ("root_bracket", f"failed at [{r}] end"),
        ("root_subpath", f"failed at {r}/sampleuser/app.exe next"),
        ("ROOT_subpath", f"failed at {R}/sampleuser/app.exe next"),
        ("home_subpath", "failed at /" + "Home" + "/sampleuser/app.exe next"),
        ("win_users", "failed at C:" + "\\" + "Users" + "\\" + "SampleUser" + "\\" + "app.exe next"),
    ]


class TestCompatAppsBareRootPiiScrub(unittest.TestCase):
    def test_01_all_eleven_modules_scrub_bare_root_and_preserve_rootfs(self) -> None:
        rootfs_token = "/" + "rootfs/etc/os-release"
        rootfs_bare = "/" + "rootfs"
        for idx, script in enumerate(TARGETS):
            head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, script.name)

            mod = _load_mod(f"bare_root_mod_{idx}_{script.stem}", script)
            scrub = getattr(mod, "_scrub_user_path", None) or getattr(mod, "_scrub_user_paths")
            self.assertIsNotNone(scrub, script.name)

            for label, sample in _sample_pii_cases():
                out = scrub(sample)
                self.assertNotIn("/root", out.casefold(), f"{script.name} {label}: {out}")
                self.assertNotIn("sampleuser", out.casefold(), f"{script.name} {label}: {out}")
                self.assertTrue(any(tok in out for tok in ("/<user-dir>", "<user-path>", "<redacted>")), f"{script.name} {label}: {out}")

            # Must NOT mangle /rootfs or /rootfs/...
            self.assertEqual(scrub(f"mounted {rootfs_token} ok"), f"mounted {rootfs_token} ok", script.name)
            self.assertEqual(scrub(f"mounted {rootfs_bare} ok"), f"mounted {rootfs_bare} ok", script.name)

    def test_02_cli_error_output_scrubs_bare_root(self) -> None:
        bare_root = "/" + "root"
        cli_cases = [
            (APPS_DIR / "compat_system_check.py", ["--out", bare_root]),
            (APPS_DIR / "feedback_triage.py", ["--input", bare_root]),
            (APPS_DIR / "desktop" / "npp_desktop_test.py", ["--image", bare_root]),
        ]
        for script, args in cli_cases:
            proc = _run_py(script, args)
            self.assertNotEqual(proc.returncode, 0, f"{script.name} should fail on bare /root")
            combined = (proc.stdout + "\n" + proc.stderr).casefold()
            self.assertNotIn("/root", combined, f"{script.name} leaked bare /root: {combined}")


if __name__ == "__main__":
    unittest.main()
