# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only CI container & suite.toml dependency parity contract tests.

Verifies:
- testing/ci/container/Dockerfile installs every host package required by
  security/scanner-proto/security_env_preflight.py (python3-yara, cpio,
  busybox-static, openssl).
- Every [[test]] entry in testing/smoke/suite.toml has a unique ID, valid
  owner prefix, valid non-empty tags, bounded positive timeout, and existing
  target paths referenced in cmd.
- Zero network imports.
"""

from __future__ import annotations

import ast
import re
import shlex
import tomllib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testing.ci.test_suite_lint import KNOWN_TAGS
from testing.phase6.tests.test_fast_suite_hygiene_and_budgets import ALLOWED_FAST_TAGS

REQUIRED_SECURITY_PREFLIGHT_PACKAGES = ("python3-yara", "cpio", "busybox-static", "openssl")
VALID_OWNER_PREFIXES = (
    "boot.", "compat.", "contracts.", "installer.", "kernel.", "peloader.",
    "phase1.", "repo.", "security.", "shell.", "testing.",
)  # contracts.: entries for testing/contracts/ (cross-team contracts kept by Testing)
MAX_TIMEOUT_SECONDS = 7200

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)

REPO_PATH_TOKEN_RE = re.compile(
    r"^(kernel|compat|security|shell|installer|testing|docs)/[A-Za-z0-9_./-]+\.(py|sh)$"
)


class CIContainerAndSuiteParityContractTests(unittest.TestCase):
    def test_ci_container_installs_security_env_preflight_packages(self) -> None:
        dockerfile = REPO_ROOT / "testing" / "ci" / "container" / "Dockerfile"
        preflight = REPO_ROOT / "security" / "scanner-proto" / "security_env_preflight.py"
        self.assertTrue(dockerfile.is_file())
        self.assertTrue(preflight.is_file())

        df_text = dockerfile.read_text(encoding="utf-8")
        pf_text = preflight.read_text(encoding="utf-8")

        m = re.search(r"apt-get install -y --no-install-recommends\s+(.*?);", df_text, re.DOTALL)
        self.assertIsNotNone(m, "Main apt-get install block not found in Dockerfile")
        # Find the main package block (second apt-get install after ca-certificates)
        blocks = re.findall(r"apt-get install -y --no-install-recommends\s+(.*?);", df_text, re.DOTALL)
        installed_tokens: set[str] = set()
        for blk in blocks:
            cleaned = blk.replace("\\\n", " ")
            installed_tokens.update(cleaned.split())

        for pkg in REQUIRED_SECURITY_PREFLIGHT_PACKAGES:
            self.assertIn(pkg, installed_tokens, f"Dockerfile missing required security_env_preflight package {pkg!r}")
            self.assertIn(pkg, pf_text, f"security_env_preflight.py no longer references {pkg!r}")

    def test_owner_prefix_rule_rejects_unknown_prefixes(self) -> None:
        for good in ("contracts.compat-corpus-7za-evidence", "testing.guest-smoke-runner-contract",
                     "security.pe-scan-service-contract"):
            self.assertTrue(good.startswith(VALID_OWNER_PREFIXES), good)
        for bad in ("ci.prerun-gate-strict-contract", "contract.typo", "contractsx.no-dot",
                    "Contracts.case", "misc.thing", "contracts"):
            self.assertFalse(bad.startswith(VALID_OWNER_PREFIXES), bad)

    def test_suite_toml_entries_have_valid_owners_tags_timeouts_unique_ids_and_paths(self) -> None:
        suite_path = REPO_ROOT / "testing" / "smoke" / "suite.toml"
        data = tomllib.loads(suite_path.read_text(encoding="utf-8"))
        tests = data.get("test", [])
        self.assertGreater(len(tests), 300)

        seen_names: set[str] = set()
        for idx, entry in enumerate(tests):
            name = entry.get("name", "")
            self.assertIsInstance(name, str)
            self.assertTrue(name.strip(), f"Empty test name at index {idx}")
            self.assertNotIn(name, seen_names, f"Duplicate test name in suite.toml: {name!r}")
            seen_names.add(name)

            self.assertTrue(
                name.startswith(VALID_OWNER_PREFIXES),
                f"Test {name!r} does not start with a valid owner prefix {VALID_OWNER_PREFIXES}",
            )

            tags = entry.get("tags")
            self.assertIsInstance(tags, list, f"Test {name!r} must have a tags list")
            self.assertGreater(len(tags), 0, f"Test {name!r} must have at least one tag")
            self.assertTrue(ALLOWED_FAST_TAGS <= KNOWN_TAGS, f"ALLOWED_FAST_TAGS drift: {ALLOWED_FAST_TAGS - KNOWN_TAGS}")
            for tag in tags:
                self.assertIsInstance(tag, str)
                self.assertRegex(tag, r"^[a-z0-9][a-z0-9_-]*$", f"Invalid tag {tag!r} on {name!r}")
                self.assertIn(tag, KNOWN_TAGS, f"Test {name!r} uses unknown tag {tag!r} (not in suite-lint KNOWN_TAGS)")
                if "fast" in tags:
                    self.assertIn(tag, ALLOWED_FAST_TAGS, f"Fast test {name!r} uses disallowed fast tag {tag!r}")

            if "timeout" in entry:
                timeout = entry["timeout"]
                self.assertIsInstance(timeout, int, f"Non-int timeout on {name!r}")
                self.assertGreaterEqual(timeout, 1, f"Timeout < 1s on {name!r}")
                self.assertLessEqual(timeout, MAX_TIMEOUT_SECONDS, f"Timeout > {MAX_TIMEOUT_SECONDS}s on {name!r}")

            cmd = entry.get("cmd", "")
            self.assertIsInstance(cmd, str)
            self.assertTrue(cmd.strip(), f"Empty cmd on {name!r}")
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                tokens = cmd.split()
            for tok in tokens:
                clean_tok = tok.strip("'\"(),;")
                if REPO_PATH_TOKEN_RE.match(clean_tok):
                    target = REPO_ROOT / clean_tok
                    self.assertTrue(
                        target.is_file(),
                        f"Test {name!r} references missing target path {clean_tok!r}",
                    )

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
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
