#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract guard for CI requirements, Phase 2 corpus pins, and Phase 7 sign-off parity."""

from __future__ import annotations

import ast
import importlib.util
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REQ_CI = REPO_ROOT / "testing/ci/requirements-ci.txt"
REQ_FUZZ = REPO_ROOT / "testing/ci/requirements-fuzz.txt"
CRITERION2 = REPO_ROOT / "testing/smoke/corpus/criterion2.txt"
SIGNOFF_IMAGE = REPO_ROOT / "testing/smoke/corpus/signoff-image.txt"
PHASE7_SIGNOFF = REPO_ROOT / "docs/roadmap/PHASE7_SIGNOFF.md"
PHASE7_GEN = REPO_ROOT / "testing/phase7/generate_phase7_signoff.py"
CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"

PIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9._+-]*$")
SHA256_IMAGE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+\.img)$")
HOST_PATH_RE = re.compile(
    r"(?:"
    + "/" + "home/" + r"[a-zA-Z0-9._-]+"
    + r"|" + "/" + "Users/" + r"[a-zA-Z0-9._-]+"
    + r"|" + r"[A-Za-z]:\\" + "Users" + r"\\"
    + r"|" + r"[A-Za-z]:/" + "Users/"
    + r")"
)
FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "urllib3", "requests", "httpx", "aiohttp", "http", "socket", "ftplib", "smtplib"}
)


def _active_lines(path: Path) -> list[str]:
    return [
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]


class RequirementsCorpusAndPhase7SignoffParityContractTest(unittest.TestCase):
    def test_ci_and_fuzz_requirements_strict_pins_and_hygiene(self) -> None:
        for path, expected_pkgs in (
            (REQ_CI, {"dbus-next"}),
            (REQ_FUZZ, {"hypothesis", "sortedcontainers", "atheris"}),
        ):
            self.assertTrue(path.is_file(), f"Missing {path}")
            raw = path.read_text(encoding="utf-8")
            first_lines = raw.splitlines()[:5]
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln for ln in first_lines),
                f"{path} missing MPL-2.0 SPDX header",
            )
            self.assertIsNone(HOST_PATH_RE.search(raw), f"Host path leak in {path}")
            pins = _active_lines(path)
            self.assertGreater(len(pins), 0, f"{path} must list at least one pinned package")
            seen: set[str] = set()
            for pin in pins:
                self.assertRegex(pin, PIN_RE, f"Unpinned or malformed requirement in {path}: {pin!r}")
                pkg = pin.split("==", 1)[0].lower()
                self.assertNotIn(pkg, seen, f"Duplicate package pin {pkg!r} in {path}")
                seen.add(pkg)
            self.assertTrue(expected_pkgs.issubset(seen), f"{path} missing expected pins {expected_pkgs - seen}")

    def test_corpus_criterion2_and_signoff_image_parity_and_hygiene(self) -> None:
        self.assertTrue(CRITERION2.is_file())
        self.assertTrue(SIGNOFF_IMAGE.is_file())
        self.assertTrue(CORPUS_TOML.is_file())

        c2_raw = CRITERION2.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(c2_raw.splitlines()[:5]))
        self.assertIsNone(HOST_PATH_RE.search(c2_raw), "Host path leak in criterion2.txt")
        apps = _active_lines(CRITERION2)
        self.assertEqual(len(apps), 10, f"criterion2.txt must list exactly 10 fixed apps, got {len(apps)}")
        self.assertEqual(len(set(apps)), 10, "Duplicate app IDs in criterion2.txt")

        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        known_ids = {entry["id"] for sec in ("app", "bundle") for entry in corpus.get(sec, []) if isinstance(entry, dict) and "id" in entry}
        missing = [app_id for app_id in apps if app_id not in known_ids]
        self.assertEqual(missing, [], f"criterion2.txt apps missing from corpus.toml: {missing}")

        img_raw = SIGNOFF_IMAGE.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(img_raw.splitlines()[:5]))
        self.assertIsNone(HOST_PATH_RE.search(img_raw), "Host path leak in signoff-image.txt")
        pins = _active_lines(SIGNOFF_IMAGE)
        self.assertEqual(len(pins), 1, f"signoff-image.txt must pin exactly 1 image, got {len(pins)}")
        m = SHA256_IMAGE_RE.match(pins[0])
        self.assertIsNotNone(m, f"Malformed SHA-256 image pin: {pins[0]!r}")
        assert m is not None
        self.assertEqual(m.group(2), "wcos-systemd-wine.img")

    def test_phase7_signoff_and_generator_spdx_parity_and_offline_hygiene(self) -> None:
        self.assertTrue(PHASE7_SIGNOFF.is_file())
        self.assertTrue(PHASE7_GEN.is_file())

        doc = PHASE7_SIGNOFF.read_text(encoding="utf-8")
        lines = doc.splitlines()
        self.assertGreaterEqual(len(lines), 10)
        self.assertTrue(lines[0].startswith("# Phase 7 Sign-Off"), f"Unexpected line 1: {lines[0]!r}")
        self.assertEqual(lines[1].strip(), "<!-- SPDX-License-Identifier: MPL-2.0 -->")
        self.assertIn("**VERIFIED (5/5 exits PASS, strict SPDX, live mode)**", doc)
        self.assertIn("**Strict SPDX:** `True`", doc)
        self.assertEqual(doc.count("| PASS |"), 5, "Expected 5 PASS rows in PHASE7_SIGNOFF.md")
        self.assertIsNone(HOST_PATH_RE.search(doc), "Host path leak in PHASE7_SIGNOFF.md")

        gen_src = PHASE7_GEN.read_text(encoding="utf-8")
        tree = ast.parse(gen_src, filename=str(PHASE7_GEN))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        spec = importlib.util.spec_from_file_location("wcos_gen_p7_signoff", PHASE7_GEN)
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sample_ev = {
            "schema": "wcos-phase7-exit-evidence-v1",
            "passed": True,
            "dry_run": False,
            "strict_spdx": True,
            "passed_count": 5,
            "total_count": 5,
            "generated_at_utc": "2026-12-26T00:00:00Z",
            "git_commit": "00000000",
            "plan": "docs/roadmap/PHASE7_PLAN.md",
            "exits": [
                {"number": i, "id": f"exit_{i}", "passed": True, "detail": "ok"}
                for i in range(1, 6)
            ],
        }
        rendered = mod.render_signoff_markdown(sample_ev).splitlines()
        self.assertTrue(rendered[0].startswith("# Phase 7 Sign-Off"))
        self.assertEqual(rendered[1].strip(), "<!-- SPDX-License-Identifier: MPL-2.0 -->")


if __name__ == "__main__":
    unittest.main()
