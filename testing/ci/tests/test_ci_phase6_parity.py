#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""CI parity tests aligning suite.toml fast tests with testing/ci/container/Dockerfile, run-job.sh, and ci.yml."""
from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
DOCKERFILE = REPO_ROOT / "testing" / "ci" / "container" / "Dockerfile"
RUN_JOB = REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"

FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "ftplib", "smtplib"}
HEADLESS_WAYLAND_TOOLS = ("labwc", "wtype", "wlr-randr", "grim", "strace", "dbus-daemon", "dbus-run-session")

# Map of Debian apt package names in Dockerfile -> CLI binaries they provide.
APT_PKG_TO_BINS = {
    "build-essential": {"gcc", "g++", "make"},
    "gcc-mingw-w64-x86-64": {"x86_64-w64-mingw32-gcc"},
    "gcc-mingw-w64-i686": {"i686-w64-mingw32-gcc"},
    "python3": {"python3"},
    "qemu-system-x86": {"qemu-system-x86_64", "qemu-img"},
    "clang": {"clang"},
    "clang-18": {"clang-18"},
    "clang-19": {"clang-19"},
    "pkg-config": {"pkg-config"},
    "dbus": {"dbus-daemon", "dbus-run-session"},
    "git": {"git"},
    "curl": {"curl"},
    "wget": {"wget"},
    "rsync": {"rsync"},
    "zstd": {"zstd"},
    "file": {"file"},
}
# Base Debian coreutils/essential binaries always present in debian:trixie.
BASE_DEBIAN_BINS = {"bash", "sh", "env", "tar", "gzip", "sha256sum"}


def _dockerfile_provided_bins() -> set[str]:
    text = DOCKERFILE.read_text(encoding="utf-8")
    apt_pkgs = set(
        " ".join(re.findall(r"apt-get install -y --no-install-recommends(.*?);", text, re.S)).split()
    )
    bins = set(BASE_DEBIAN_BINS)
    for pkg, provided in APT_PKG_TO_BINS.items():
        if pkg in apt_pkgs:
            bins.update(provided)
    if "sh.rustup.rs" in text:
        bins.update({"cargo", "rustc"})
    if "cargo-deny" in text:
        bins.add("cargo-deny")
    return bins


class CiPhase6ParityTests(unittest.TestCase):
    def test_no_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

    def test_build_test_compat_smoke_requires_satisfied_by_dockerfile(self) -> None:
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        ci_bins = _dockerfile_provided_bins()
        compat_tests = [
            t
            for t in suite.get("test", [])
            if "compat" in t.get("tags", []) and "needs-image" not in t.get("tags", [])
        ]
        self.assertGreaterEqual(len(compat_tests), 30)
        for entry in compat_tests:
            missing = [r for r in entry.get("requires", []) if r not in ci_bins]
            self.assertEqual(
                missing,
                [],
                f"build-test compat entry {entry['name']} requires tools absent from Dockerfile: {missing}",
            )

    def test_non_shell_fast_tests_requires_satisfied_by_dockerfile(self) -> None:
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        ci_bins = _dockerfile_provided_bins()
        for entry in suite.get("test", []):
            tags = entry.get("tags", [])
            if "fast" not in tags or "shell" in tags:
                continue
            missing = [r for r in entry.get("requires", []) if r not in ci_bins]
            self.assertEqual(
                missing,
                [],
                f"fast entry {entry['name']} requires tools absent from Dockerfile: {missing}",
            )

    def test_shell_live_fast_tests_declare_headless_wayland_requires(self) -> None:
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        checked = 0
        for entry in suite.get("test", []):
            name = entry["name"]
            if not (name.startswith("shell.native.") and name.endswith("-live")):
                continue
            m = re.search(r"(shell/native/tests/test_[^\s']+\.py)", entry["cmd"])
            self.assertIsNotNone(m, f"{name} cmd does not reference a shell/native/tests/ script")
            src = (REPO_ROOT / m.group(1)).read_text(encoding="utf-8")
            declared = set(entry.get("requires", []))
            needed = [tool for tool in HEADLESS_WAYLAND_TOOLS if re.search(rf"\b{re.escape(tool)}\b", src)]
            missing = [tool for tool in needed if tool not in declared]
            self.assertEqual(
                missing,
                [],
                f"{name} invokes {missing} without declaring them in suite.toml requires (breaks smoke.py skip in CI containers)",
            )
            checked += 1
        self.assertGreaterEqual(checked, 14)

    def test_run_job_build_test_wires_phase6_dry_run_and_ci_yml_calls_it(self) -> None:
        rj = RUN_JOB.read_text(encoding="utf-8")
        build_test = rj.split("  build-test)\n", 1)[1].split("    ;;", 1)[0]
        self.assertIn("python3 testing/smoke/smoke.py --tags compat --exclude-tags needs-image", build_test)
        self.assertIn("python3 testing/phase6/check_phase6_exits.py --dry-run", build_test)

        ci_yml = CI_YML.read_text(encoding="utf-8")
        self.assertIn("testing/ci/container/run-job.sh build-test", ci_yml)


if __name__ == "__main__":
    unittest.main()
