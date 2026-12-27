#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for Compat behaviour on a clean checkout (no prebuilt wcos-peload).

Covers:
  * the win32.c privacy scrubber block extracted by the C scrubber contracts compiles on its own;
  * corpus_coverage.py and compat_system_check.py build the default wcos-peload from tracked
    sources when it is missing, while explicit missing --peload paths are never created;
  * an unsafe sample_pe still fails closed in the system check when no loader is built;
  * demo_smoke_plan.py redacts user paths with the shared /<user-dir> placeholder;
  * Compat shell scrubbers use `if ...; then break; fi` instead of a set -e unsafe `&& break`.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WIN32_C = ROOT / "compat" / "peloader" / "src" / "win32.c"
COVERAGE = ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py"
SYSCHECK = ROOT / "compat" / "apps" / "compat_system_check.py"
DEMO = ROOT / "compat" / "apps" / "demo_smoke_plan.py"
SHELL_SCRIPTS = (
    "compat/apps/fetch-apps.sh",
    "compat/apps/overlay-boot.sh",
    "compat/launcher/tests/child-start-guest-test.sh",
    "compat/launcher/tests/launch-scan-test.sh",
    "compat/launcher/tests/two-scope-test.sh",
    "compat/peloader/tests/cli_tests.sh",
    "compat/peloader/tests/fuzz_run.sh",
)


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _copy_loader_tree(dst: Path) -> Path:
    src = dst / "compat" / "peloader" / "src"
    src.mkdir(parents=True)
    for n in ("pe.c", "pe.h", "loader.c", "win32.c", "win32.h", "main.c"):
        shutil.copy2(ROOT / "compat" / "peloader" / "src" / n, src / n)
    tools = dst / "compat" / "peloader" / "tools"
    tools.mkdir(parents=True)
    shutil.copy2(COVERAGE, tools / COVERAGE.name)
    apps = dst / "compat" / "apps"
    apps.mkdir(parents=True)
    shutil.copy2(ROOT / "compat" / "apps" / "corpus.toml", apps / "corpus.toml")
    return dst


class CleanCheckoutHostSmokeContract(unittest.TestCase):
    def test_extracted_win32_scrubber_compiles_standalone(self) -> None:
        text = WIN32_C.read_text(encoding="utf-8")
        i = text.index("static int win32_is_path_delim(")
        j = text.index("/* user32!MessageBoxA", i)
        snippet = text[i:j]
        self.assertIn("win32_scrub_text", snippet)
        with tempfile.TemporaryDirectory(prefix="wcos-clean-scrub-") as td:
            harness = Path(td) / "harness.c"
            harness.write_text(
                "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <strings.h>\n"
                + snippet
                + "\nint main(void) { char out[256]; win32_scrub_text(\"mounted /rootfs ok\", out, sizeof out);"
                " fputs(out, stdout); return 0; }\n",
                encoding="utf-8",
            )
            exe = Path(td) / "harness"
            cp = subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-std=c11", "-D_POSIX_C_SOURCE=200809L",
                 str(harness), "-o", str(exe)],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0)
            self.assertEqual(run.stdout, "mounted /rootfs ok")

    def test_corpus_coverage_builds_default_loader_but_not_explicit_paths(self) -> None:
        if shutil.which("gcc") is None:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory(prefix="wcos-clean-cov-") as td:
            tree = _copy_loader_tree(Path(td) / "tree")
            tool = tree / "compat" / "peloader" / "tools" / "corpus_coverage.py"
            built = tree / "compat" / "peloader" / "build" / "wcos-peload"
            self.assertFalse(built.exists())
            work = Path(td) / "work"
            work.mkdir()
            cp = subprocess.run(
                [sys.executable, str(tool), "--work", str(work), "--json"],
                capture_output=True, text=True, timeout=300,
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertTrue(built.is_file() and os.access(built, os.X_OK))
            self.assertEqual([p.name for p in built.parent.iterdir()], ["wcos-peload"])

            missing = Path(td) / "custom-peload"
            cp = subprocess.run(
                [sys.executable, str(tool), "--peload", str(missing), "--work", str(work), "--json"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(cp.returncode, 77, cp.stdout + cp.stderr)
            self.assertFalse(missing.exists())

            # Fail-closed input checks still run once the loader exists.
            bad = Path(td) / "bad.toml"
            bad.write_text("[[app]\n broken", encoding="utf-8")
            cp = subprocess.run(
                [sys.executable, str(tool), "--work", str(work), "--corpus", str(bad)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(cp.returncode, 2, cp.stdout + cp.stderr)

    def test_system_check_builds_default_loader_and_fails_closed_on_unsafe_sample(self) -> None:
        mod = _load(SYSCHECK, "_wcos_clean_syscheck")
        if shutil.which("gcc") is None:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory(prefix="wcos-clean-sys-") as td:
            tree = _copy_loader_tree(Path(td) / "tree")
            mod.REPO_ROOT = tree
            built = tree / "compat" / "peloader" / "build" / "wcos-peload"
            old_paths = mod.DEFAULT_PELOAD_PATHS
            mod.DEFAULT_PELOAD_PATHS = (str(built),)
            try:
                chk = mod._check_peloader_sanity()
                self.assertEqual(chk["status"], "pass", chk)
                self.assertTrue(built.is_file())

                built.unlink()
                target = Path(td) / "real.exe"
                target.write_bytes(b"MZ" + b"\x00" * 64)
                link = Path(td) / "sym_sample.exe"
                link.symlink_to(target)
                chk = mod._check_peloader_sanity(sample_pe=str(link))
                self.assertEqual(chk["status"], "fail", chk)

                chk = mod._check_peloader_sanity(peload_bin=str(Path(td) / "missing-peload"))
                self.assertEqual(chk["status"], "fail", chk)
                self.assertFalse((Path(td) / "missing-peload").exists())
            finally:
                mod.DEFAULT_PELOAD_PATHS = old_paths

    def test_demo_smoke_plan_uses_shared_user_dir_placeholder(self) -> None:
        mod = _load(DEMO, "_wcos_clean_demo")
        user = "sample" + "user"
        for sample in ("/home/" + user + "/wcos/app.exe", "/media/" + user + "/USB/app.exe"):
            out = mod._scrub_user_path("path: " + sample)
            self.assertIn("/<user-dir>", out)
            self.assertNotIn(user, out)

    def test_shell_scrubbers_break_without_set_e_trap(self) -> None:
        for rel in SHELL_SCRIPTS:
            lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                if line.strip() == "done" and idx > 0:
                    prev = lines[idx - 1].strip()
                    self.assertNotRegex(prev, r"&&\s*(?:break|continue|return)\b", f"{rel}:{idx}")
            self.assertIn('if [ "$dec" = "$prev" ]; then', "\n".join(lines), rel)


if __name__ == "__main__":
    unittest.main()
