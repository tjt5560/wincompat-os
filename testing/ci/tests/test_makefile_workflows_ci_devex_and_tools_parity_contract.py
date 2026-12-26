#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline workflow, CI, PR template, devex, and bootstrap tools parity contract for
Makefile, .github/workflows/ci.yml, .github/pull_request_template.md,
ci/README.md, devex/M1_SPEC.md, and tools/install-deps.sh.
"""

import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
TARGETS = (
    "Makefile",
    ".github/workflows/ci.yml",
    ".github/pull_request_template.md",
    "ci/README.md",
    "devex/M1_SPEC.md",
    "tools/install-deps.sh",
)
FORBIDDEN_PATH_PATTERNS = (
    re.compile("/" + "workspace" + "/" + "scratch" + "/"),
    re.compile("C:" + "\\\\" + "Users" + "\\\\", re.IGNORECASE),
    re.compile("C:" + "\\\\" + "WCOS" + "-VM", re.IGNORECASE),
    re.compile("WCOS" + "-Stage"),
)


class TestMakefileWorkflowsCiDevexAndToolsParityContract(unittest.TestCase):
    def test_spdx_headers_and_zero_host_paths(self):
        for rel in TARGETS:
            p = REPO / rel
            self.assertTrue(p.is_file(), f"Missing target: {rel}")
            txt = p.read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:6])
            self.assertIn("SPDX-License-Identifier:", head, f"Missing SPDX in {rel}")
            for pat in FORBIDDEN_PATH_PATTERNS:
                self.assertIsNone(pat.search(txt), f"Forbidden host path pattern {pat.pattern} in {rel}")

    def test_pr_template_and_docs_hygiene(self):
        pr_txt = (REPO / ".github/pull_request_template.md").read_text(encoding="utf-8")
        self.assertIn("CONTRIBUTING.md", pr_txt)
        self.assertNotIn("CONTRI`UTING.md", pr_txt)
        self.assertIn("docs/CLEAN_ROOM_AND_IP_GUIDELINES.md", pr_txt)
        self.assertIn("Signed-off-by:", pr_txt)
        self.assertTrue((REPO / "CONTRIBUTING.md").is_file())
        self.assertTrue((REPO / "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md").is_file())

        for rel in (".github/pull_request_template.md", "ci/README.md", "devex/M1_SPEC.md"):
            p = REPO / rel
            txt = p.read_text(encoding="utf-8")
            for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", txt):
                href = m.group(1).split("#")[0].strip()
                if not href or href.startswith(("http://", "https://", "mailto:")):
                    continue
                self.assertTrue((p.parent / href).resolve().exists(), f"Broken link {href} in {rel}")

    def test_makefile_ci_yml_and_install_deps_parity(self):
        mk = (REPO / "Makefile").read_text(encoding="utf-8")
        for target in ("test:", "smoke:", "smoke-all:", "check:", "ci-local:", "rust-check:"):
            self.assertIn(target, mk, f"Missing Makefile target {target}")
        self.assertNotIn("git add -A", mk)

        ci = (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("testing/ci/container/run-job.sh", ci)
        self.assertIn("WCOS_REQUIRE_DBUS", ci)
        self.assertNotIn("git add -A", ci)

        deps = REPO / "tools/install-deps.sh"
        mode = deps.stat().st_mode & 0o777
        self.assertTrue(mode & 0o111, f"tools/install-deps.sh must be executable, got {oct(mode)}")
        deps_txt = deps.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", deps_txt)
        self.assertIn("DEBIAN_FRONTEND=noninteractive", deps_txt)
        proc = subprocess.run(["bash", "-n", str(deps)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
