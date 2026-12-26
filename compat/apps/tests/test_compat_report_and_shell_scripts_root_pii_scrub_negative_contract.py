#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract for bare /root + /root/<subpath> PII scrubbing (preserving /rootfs).

Covers:
  - compat/apps/compat_report.py (redact_text & _scrub_user_path)
  - compat/apps/fetch-apps.sh (scrub_path)
  - compat/apps/overlay-boot.sh (scrub_path)
  - compat/peloader/tests/cli_tests.sh (_scrub_path)
  - compat/peloader/tests/fuzz_run.sh (_scrub_path)
  - compat/launcher/tests/child-start-guest-test.sh (_scrub_path)
  - compat/launcher/tests/launch-scan-test.sh (_scrub_path)
  - compat/launcher/tests/two-scope-test.sh (_scrub_path)
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_REPORT = REPO_ROOT / "compat" / "apps" / "compat_report.py"

SHELL_SCRUBBERS: list[tuple[pathlib.Path, str]] = [
    (REPO_ROOT / "compat" / "apps" / "fetch-apps.sh", "scrub_path"),
    (REPO_ROOT / "compat" / "apps" / "overlay-boot.sh", "scrub_path"),
    (REPO_ROOT / "compat" / "peloader" / "tests" / "cli_tests.sh", "_scrub_path"),
    (REPO_ROOT / "compat" / "peloader" / "tests" / "fuzz_run.sh", "_scrub_path"),
    (REPO_ROOT / "compat" / "launcher" / "tests" / "child-start-guest-test.sh", "_scrub_path"),
    (REPO_ROOT / "compat" / "launcher" / "tests" / "launch-scan-test.sh", "_scrub_path"),
    (REPO_ROOT / "compat" / "launcher" / "tests" / "two-scope-test.sh", "_scrub_path"),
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


def _extract_sh_func(script: pathlib.Path, fn_name: str) -> str:
    txt = script.read_text(encoding="utf-8")
    m = re.search(rf"(^{re.escape(fn_name)}\(\)\s*\{{.*?^\}})", txt, re.M | re.S)
    assert m is not None, f"function {fn_name}() not found in {script}"
    return m.group(1)


class TestCompatReportAndShellScriptsRootPiiScrub(unittest.TestCase):
    def test_01_compat_report_redact_text_and_scrub_user_path(self) -> None:
        head = "\n".join(COMPAT_REPORT.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        mod = _load_mod("compat_report_root_pii", COMPAT_REPORT)
        rootfs_token = "/" + "rootfs/etc/os-release"
        rootfs_bare = "/" + "rootfs"

        for label, sample in _sample_pii_cases():
            out_red = mod.redact_text(sample)
            self.assertNotIn("/root", out_red.casefold(), f"redact_text {label}: {out_red}")
            self.assertNotIn("sampleuser", out_red.casefold(), f"redact_text {label}: {out_red}")
            self.assertIn("[REDACTED-PATH]", out_red, f"redact_text {label}: {out_red}")

            out_scr = mod._scrub_user_path(sample)
            self.assertNotIn("/root", out_scr.casefold(), f"_scrub_user_path {label}: {out_scr}")
            self.assertNotIn("sampleuser", out_scr.casefold(), f"_scrub_user_path {label}: {out_scr}")
            self.assertIn("/<user-dir>", out_scr, f"_scrub_user_path {label}: {out_scr}")

        self.assertEqual(mod.redact_text(f"mounted {rootfs_token} ok"), f"mounted {rootfs_token} ok")
        self.assertEqual(mod.redact_text(f"mounted {rootfs_bare} ok"), f"mounted {rootfs_bare} ok")
        self.assertEqual(mod._scrub_user_path(f"mounted {rootfs_token} ok"), f"mounted {rootfs_token} ok")
        self.assertEqual(mod._scrub_user_path(f"mounted {rootfs_bare} ok"), f"mounted {rootfs_bare} ok")

    def test_02_seven_compat_shell_scripts_scrub_root_and_preserve_rootfs(self) -> None:
        rootfs_token = "/" + "rootfs/etc/os-release"
        rootfs_bare = "/" + "rootfs"
        cases = _sample_pii_cases()

        for script, fn_name in SHELL_SCRUBBERS:
            head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, script.name)

            syntax = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(syntax.returncode, 0, f"bash -n failed on {script.name}: {syntax.stderr}")

            fn_src = _extract_sh_func(script, fn_name)
            runner = fn_src + f'\nfor arg in "$@"; do\n  printf "%s\\n" "$({fn_name} "$arg")"\ndone\n'
            inputs = [sample for _, sample in cases] + [
                f"mounted {rootfs_token} ok",
                f"mounted {rootfs_bare} ok",
            ]
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", runner, "_", *inputs],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{script.name} {fn_name} failed: {proc.stderr}")
            outs = proc.stdout.splitlines()
            self.assertEqual(len(outs), len(inputs), f"{script.name}: unexpected line count")

            for (label, _), out in zip(cases, outs[: len(cases)]):
                self.assertNotIn("/root", out.casefold(), f"{script.name} {label}: {out}")
                self.assertNotIn("sampleuser", out.casefold(), f"{script.name} {label}: {out}")
                self.assertIn("/<user-dir>", out, f"{script.name} {label}: {out}")

            self.assertEqual(outs[-2], f"mounted {rootfs_token} ok", f"{script.name} mangled /rootfs/...")
            self.assertEqual(outs[-1], f"mounted {rootfs_bare} ok", f"{script.name} mangled /rootfs")


if __name__ == "__main__":
    unittest.main()
