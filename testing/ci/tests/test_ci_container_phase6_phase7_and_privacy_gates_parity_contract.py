#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline/bare-metal fail-closed parity, SPDX, and zero-PII/telemetry contract for
testing/ci/container/, testing/phase6/check_phase6_exits.py, testing/phase7/ gates,
and testing/privacy/{privacy_lint.py,patterns.txt}.
"""

import ast
import base64
import codecs
import os
import pathlib
import re
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
TARGETS = (
    "testing/ci/container/Dockerfile",
    "testing/ci/container/run-job.sh",
    "testing/phase6/check_phase6_exits.py",
    "testing/phase7/check_phase7_exits.py",
    "testing/phase7/generate_phase7_signoff.py",
    "testing/privacy/patterns.txt",
    "testing/privacy/privacy_lint.py",
)
EXECUTABLES = (
    "testing/ci/container/run-job.sh",
    "testing/phase6/check_phase6_exits.py",
    "testing/phase7/check_phase7_exits.py",
    "testing/phase7/generate_phase7_signoff.py",
    "testing/privacy/privacy_lint.py",
)
FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "xmlrpc",
})


def _clean_env():
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


class TestCiContainerPhase6Phase7AndPrivacyGatesParityContract(unittest.TestCase):
    def test_spdx_headers_and_modes(self):
        for rel in TARGETS:
            p = REPO / rel
            self.assertTrue(p.is_file(), f"Missing target: {rel}")
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:6])
            self.assertIn("SPDX-License-Identifier:", head, f"Missing SPDX in {rel}")
        for rel in EXECUTABLES:
            mode = (REPO / rel).stat().st_mode & 0o777
            self.assertTrue(mode & 0o111, f"Expected executable mode on {rel}, got {oct(mode)}")

    def test_ast_zero_network_and_dockerfile_pins(self):
        for rel in TARGETS:
            if rel.endswith(".py"):
                txt = (REPO / rel).read_text(encoding="utf-8")
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    mods = []
                    if isinstance(node, ast.Import):
                        mods = [a.name.split(".")[0] for a in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        mods = [node.module.split(".")[0]]
                    for m in mods:
                        self.assertNotIn(m, FORBIDDEN_NET_IMPORTS, f"Forbidden network import {m} in {rel}")

        dockerfile = (REPO / "testing/ci/container/Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(dockerfile, r"FROM\s+\S+@sha256:[0-9a-f]{64}")
        self.assertIn("ARG DEBIAN_SNAPSHOT=", dockerfile)
        self.assertIn("ARG RUST_VERSION=", dockerfile)
        self.assertIn("ARG CARGO_DENY_VERSION=", dockerfile)
        self.assertIn("WCOS_CI_CONTAINER=1", dockerfile)

        run_job = REPO / "testing/ci/container/run-job.sh"
        run_job_txt = run_job.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", run_job_txt)
        self.assertIn("umask 077", run_job_txt)
        self.assertIn("_scrub_pii()", run_job_txt)
        syn = subprocess.run(["bash", "-n", str(run_job)], capture_output=True, text=True)
        self.assertEqual(syn.returncode, 0, syn.stderr)
        bad = subprocess.run(
            ["bash", str(run_job), "nonexistent-job-name"],
            cwd=REPO,
            env=_clean_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad.returncode, 2, f"Expected fail-closed exit 2, got {bad.returncode}: {bad.stderr}")

    def test_phase6_and_phase7_exit_gates_offline(self):
        env = _clean_env()
        p6 = subprocess.run(
            [sys.executable, str(REPO / "testing/phase6/check_phase6_exits.py"), "--dry-run", "--strict-spdx"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p6.returncode, 0, p6.stdout + p6.stderr)

        p7 = subprocess.run(
            [sys.executable, str(REPO / "testing/phase7/check_phase7_exits.py"), "--dry-run", "--strict-spdx"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p7.returncode, 0, p7.stdout + p7.stderr)
        self.assertIn("PHASE7-EXITS-1-5-DRYRUN: PASS (5/5 exits)", p7.stdout)

        gen = subprocess.run(
            [sys.executable, str(REPO / "testing/phase7/generate_phase7_signoff.py"), "--help"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr)

    def test_privacy_patterns_and_lint_offline(self):
        patterns_path = REPO / "testing/privacy/patterns.txt"
        count = 0
        for lineno, raw in enumerate(patterns_path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("|", 2)
            self.assertEqual(len(parts), 3, f"Malformed pattern line {lineno}")
            label, enc, payload = parts
            self.assertTrue(label, f"Empty label on line {lineno}")
            self.assertIn(enc, {"plain", "b64", "rot13"}, f"Unknown encoding {enc} on line {lineno}")
            if enc == "plain":
                decoded = payload
            elif enc == "b64":
                decoded = base64.b64decode(payload).decode("utf-8")
            else:
                decoded = codecs.decode(payload, "rot_13")
            re.compile(decoded, re.IGNORECASE)
            count += 1
        self.assertGreaterEqual(count, 5)

        lint = subprocess.run(
            [sys.executable, str(REPO / "testing/privacy/privacy_lint.py"), "--no-gitleaks", "--rev", "HEAD"],
            cwd=REPO,
            env=_clean_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)


if __name__ == "__main__":
    unittest.main()
