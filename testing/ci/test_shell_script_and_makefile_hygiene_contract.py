# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only shell-script & Makefile hygiene contract tests.

Verifies across all tracked non-vendor shell scripts and the top-level Makefile:
- Valid shell syntax (sh -n / bash -n) and approved SPDX headers (MPL-2.0 or MIT).
- Strict error-handling headers (set -eu / set -euo pipefail) on all non-vendor
  shell scripts, with an explicit pinned allowlist for existing harness/test
  scripts that use set -u / set -uo pipefail to capture exit codes and 3 pinned
  sourced/guest exceptions. Any new .sh script without set -eu fails closed.
- Zero hardcoded personal paths or secret token patterns in tracked shell
  scripts and Makefile.
- Top-level Makefile test-target parity (.PHONY declarations, existing script
  paths, and --tags parity with testing/smoke/suite.toml and KNOWN_TAGS).
"""

from __future__ import annotations

import ast
import importlib.util
import re
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MAKEFILE = REPO_ROOT / "Makefile"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
SUITE_LINT_PY = REPO_ROOT / "testing" / "ci" / "test_suite_lint.py"

APPROVED_SPDX = (
    "SPDX-License-Identifier: MPL-2.0",
    "SPDX-License-Identifier: MIT",
)

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)

SET_FLAG_RE = re.compile(r"^\s*set\s+(-[A-Za-z]+(?:\s+-o\s+pipefail)?)", re.MULTILINE)

# Pinned pre-existing test/harness scripts that intentionally use `set -u` or
# `set -uo pipefail` (omitting `-e`) so they can inspect `$?` and print diagnostics.
ALLOWED_SET_U_ONLY_SCRIPTS = frozenset(
    {
        "compat/apps/overlay-boot.sh",
        "compat/launcher/tests/launch-scan-test.sh",
        "compat/launcher/tests/two-scope-test.sh",
        "compat/peloader/tests/cli_tests.sh",
        "kernel/boot/boot-test.sh",
        "kernel/boot/tests/test-boot-test-console.sh",
        "kernel/boot/tests/test-boot-test-initrd-line.sh",
        "kernel/boot/tests/test-initramfs-distro-module.sh",
        "kernel/boot/tests/test-initramfs-no-stale-ko.sh",
        "kernel/boot/tests/test-nonroot-guest.sh",
        "kernel/boot/tests/test-wine-prefix-template.sh",
        "kernel/boot/verify-config.sh",
        "kernel/boot/wine-boot-test.sh",
        "kernel/minipc/run-wcos.sh",
        "kernel/minipc/tests/test-run-wcos.sh",
        "kernel/preview/tests/test_package_vm_preview.sh",
        "kernel/systemd-image/ab-rollback-test.sh",
        "kernel/systemd-image/late-efi-test.sh",
        "kernel/systemd-image/pstore-test.sh",
        "kernel/systemd-image/systemd-boot-test.sh",
        "kernel/systemd-image/tests/test_nonroot_prebuilt.sh",
        "security/firewall/guest/boot.sh",
        "security/firewall/guest/parse-result.sh",
        "security/firewall/guest/preflight.sh",
        "security/firewall/guest/tests/test_guest_build.sh",
        "security/firewall/tests/boot-firewall-test.sh",
        "security/firewall/tests/test_boot_firewall.sh",
        "testing/ci/ci_local.sh",
        "testing/ci/container/run-job.sh",
        "testing/ci/fuzz.sh",
        "testing/ci/fuzz_tools.sh",
        "testing/ci/python_fuzz.sh",
        "testing/ci/tsan.sh",
        "testing/ci_local.sh",
        "testing/smoke/desktop_reference.sh",
        "testing/smoke/phase1/pending.sh",
    }
)

# Pinned sourced library and guest PID-1 diagnostic/test scripts without `set`.
ALLOWED_NO_SET_SCRIPTS = frozenset(
    {
        "kernel/boot/guest/wcos-diag.sh",
        "kernel/boot/guest/wcos-wine-tests.sh",
        "security/firewall/guest/common.sh",
    }
)

PERSONAL_OR_SECRET_RE = re.compile(
    r"(/Users/[A-Za-z0-9_.-]+"
    r"|C:\\Users\\[A-Za-z0-9_.-]+"
    r"|/home/(?!box\b|wcos\b|runner\b|user\b|ci\b)[A-Za-z0-9_.-]+"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|sk-[A-Za-z0-9]{20,}"
    r"|BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY)"
)

REQUIRED_MAKEFILE_TEST_TARGETS = (
    "test",
    "smoke",
    "smoke-all",
    "smoke-trend",
    "phase2-check",
    "phase7-check",
    "check",
    "test-ci",
    "test-contracts",
    "change-gate",
    "rust-check",
    "rust-fuzz",
    "tsan",
    "fuzz",
    "fuzz-python",
    "ci-local",
)


def _tracked_shell_scripts() -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "ls-files", "*.sh"],
        text=True,
        timeout=20,
    )
    files: list[str] = []
    for rel in out.splitlines():
        if "/vendor/" in rel:
            continue
        p = REPO_ROOT / rel
        if not p.is_file() or p.is_symlink():
            continue
        files.append(rel)
    return sorted(files)


def _load_known_tags() -> set[str]:
    spec = importlib.util.spec_from_file_location("wcos_suite_lint", SUITE_LINT_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return set(mod.KNOWN_TAGS)


class ShellScriptAndMakefileHygieneContractTests(unittest.TestCase):
    def test_tracked_shell_scripts_strict_headers_spdx_and_syntax(self) -> None:
        files = _tracked_shell_scripts()
        self.assertGreaterEqual(len(files), 60)

        syntax_failures: list[str] = []
        missing_spdx: list[str] = []
        header_failures: list[str] = []

        for rel in files:
            p = REPO_ROOT / rel
            text = p.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            shebang = lines[0] if lines else ""
            head = "\n".join(lines[:6])

            if not any(tag in head for tag in APPROVED_SPDX):
                missing_spdx.append(rel)

            shell_bin = "sh" if shebang.startswith("#!/bin/sh") else "bash"
            res = subprocess.run(
                [shell_bin, "-n", str(p)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode != 0:
                syntax_failures.append(f"{rel}: {res.stderr.strip()}")

            flags = [m.split()[0] for m in SET_FLAG_RE.findall(text)]
            has_e = any("e" in f for f in flags)
            has_u = any("u" in f for f in flags)

            if rel in ALLOWED_NO_SET_SCRIPTS:
                continue
            if rel in ALLOWED_SET_U_ONLY_SCRIPTS:
                if not has_u:
                    header_failures.append(f"{rel}: expected set -u/-uo pipefail")
                continue
            if not (has_e and has_u):
                header_failures.append(f"{rel}: missing strict 'set -eu' / 'set -euo pipefail'")

        self.assertEqual(syntax_failures, [], f"Shell syntax failures: {syntax_failures}")
        self.assertEqual(missing_spdx, [], f"Missing approved SPDX header: {missing_spdx}")
        self.assertEqual(header_failures, [], f"Shell strict error-handling failures: {header_failures}")

    def test_zero_hardcoded_personal_paths_or_secrets_in_shell_scripts_and_makefile(self) -> None:
        targets = _tracked_shell_scripts() + ["Makefile"]
        hits: list[str] = []
        for rel in targets:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for match in PERSONAL_OR_SECRET_RE.finditer(text):
                hits.append(f"{rel}: {match.group(0)}")
        self.assertEqual(hits, [], f"Forbidden hardcoded personal paths or secrets: {hits}")

    def test_makefile_test_targets_and_suite_toml_tag_parity(self) -> None:
        makefile_text = MAKEFILE.read_text(encoding="utf-8")

        defined_targets = set(re.findall(r"(?m)^([A-Za-z0-9_.-]+)\s*:", makefile_text))
        phony_targets: set[str] = set()
        for line in makefile_text.splitlines():
            if line.startswith(".PHONY:"):
                phony_targets.update(line.split(":", 1)[1].split())

        for target in REQUIRED_MAKEFILE_TEST_TARGETS:
            with self.subTest(target=target):
                self.assertIn(target, defined_targets, f"Makefile missing target '{target}'")
                self.assertIn(target, phony_targets, f"Makefile .PHONY missing target '{target}'")

        with SUITE_TOML.open("rb") as fh:
            suite_data = tomllib.load(fh)
        suite_tags: set[str] = set()
        for entry in suite_data.get("test", []):
            suite_tags.update(entry.get("tags", []))
        known_tags = _load_known_tags()

        smoke_tag_args = re.findall(r"smoke\.py\s+[^\n]*--tags?\s+([A-Za-z0-9_,-]+)", makefile_text)
        self.assertTrue(smoke_tag_args, "Expected Makefile to invoke smoke.py with --tags")
        for arg in smoke_tag_args:
            for tag in arg.split(","):
                self.assertIn(tag, suite_tags, f"Makefile --tags '{tag}' not present in suite.toml")
                self.assertIn(tag, known_tags, f"Makefile --tags '{tag}' not in KNOWN_TAGS")

        # Every repo-relative .sh or .py script invoked in Makefile recipes must exist on disk.
        recipe_lines = [ln for ln in makefile_text.splitlines() if ln.startswith("\t")]
        script_refs = re.findall(r"\b([A-Za-z0-9_./-]+\.(?:sh|py))\b", "\n".join(recipe_lines))
        self.assertTrue(script_refs, "Expected Makefile recipes to reference .sh/.py scripts")
        for rel in sorted(set(script_refs)):
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file() and not p.is_symlink(), f"Makefile references missing script: {rel}")

    def test_tracked_shell_scripts_have_no_set_e_trailing_and_jump_before_done(self) -> None:
        """Catch the set -e trap where `[ cond ] && break` right before `done` returns 1."""
        trailing_and_jump_re = re.compile(r"&&\s*(?:break|continue|return)\b")
        offenders: list[str] = []
        for rel in _tracked_shell_scripts():
            lines = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            for idx, line in enumerate(lines):
                if line.strip() != "done":
                    continue
                prev_idx = idx - 1
                while prev_idx >= 0 and (
                    not lines[prev_idx].strip() or lines[prev_idx].lstrip().startswith("#")
                ):
                    prev_idx -= 1
                if prev_idx < 0:
                    continue
                prev = lines[prev_idx].strip()
                if prev.startswith(("if ", "elif ", "while ", "until ")):
                    continue
                if "||" in prev:
                    continue
                if trailing_and_jump_re.search(prev):
                    offenders.append(f"{rel}:{prev_idx + 1}: {prev}")
        self.assertEqual(
            offenders,
            [],
            f"Shell loops with set -e trailing && break/continue/return before done: {offenders}",
        )

    def test_self_strict_mpl2_spdx_and_zero_network_imports(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        head = "\n".join(src.splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        tree = ast.parse(src, filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
