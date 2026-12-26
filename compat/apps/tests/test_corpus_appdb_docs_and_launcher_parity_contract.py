#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline corpus, AppDB, docs/compat/, and launcher isolation parity contract test."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
CORPUS_TOML = REPO / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON = REPO / "compat/apps/compat_center.json"
COMPAT_LIST_MD = REPO / "docs/compat/COMPATIBILITY_LIST.md"
APPDB_CHECKS_TOML = REPO / "testing/appdb/checks.toml"
DOCS_COMPAT_DIR = REPO / "docs/compat"
LAUNCHER_DIR = REPO / "compat/launcher"

ALLOWED_PLANNED_DOC_REFS = {
    ("docs/compat/WINE_INTEGRATION.md", "compat/wine"),
}

FORBIDDEN_NET_IMPORTS = re.compile(
    r"^\s*(?:import|from)\s+(?:urllib|requests|http\.client|httpx|aiohttp)\b",
    re.M,
)
FORBIDDEN_INET = re.compile(r"socket\s*\(\s*(?:socket\.)?AF_INET6?")


class TestCorpusAppdbDocsAndLauncherParityContract(unittest.TestCase):
    def test_corpus_toml_metadata_arch_sha256_and_compat_center_parity(self) -> None:
        corpus_text = CORPUS_TOML.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", corpus_text[:200])

        corpus = tomllib.loads(corpus_text)
        apps = corpus.get("app", [])
        bundles = corpus.get("bundle", [])
        self.assertEqual(len(apps), 15)
        self.assertEqual(len(bundles), 9)

        all_entries = apps + bundles
        ids = [e["id"] for e in all_entries]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate corpus entry IDs")

        arch_counts = {"x86": 0, "x64": 0}
        corpus_by_id = {}
        for kind_group, group_items in (("app", apps), ("bundle", bundles)):
            for it in group_items:
                cid = it["id"]
                corpus_by_id[cid] = it
                for req in ("id", "name", "version", "arch", "kind", "url", "sha256", "status"):
                    self.assertIn(req, it, f"{cid} missing required field {req}")
                if kind_group == "bundle":
                    self.assertIn("exe_sha256", it, f"bundle {cid} missing exe_sha256")

                arch = it["arch"]
                self.assertIn(arch, ("x86", "x64"), f"{cid} invalid arch {arch!r}")
                arch_counts[arch] += 1
                if "-x86" in cid:
                    self.assertEqual(arch, "x86", f"{cid} arch mismatch")
                if "-x64" in cid:
                    self.assertEqual(arch, "x64", f"{cid} arch mismatch")

                self.assertIn(it["kind"], ("console", "gui", "installer"), f"{cid} invalid kind")
                self.assertTrue(
                    str(it["url"]).startswith("https://"),
                    f"{cid} URL must use https://",
                )
                for sha_key in ("sha256", "member_sha256", "exe_sha256"):
                    if sha_key in it:
                        self.assertRegex(
                            str(it[sha_key]),
                            r"^[0-9a-f]{64}$",
                            f"{cid}.{sha_key} must be 64 lowercase hex chars",
                        )

        self.assertEqual(arch_counts, {"x86": 4, "x64": 20})

        # 1:1 parity with compat/apps/compat_center.json
        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cc_apps = cc["apps"]
        self.assertEqual(len(cc_apps), len(all_entries))
        cc_by_id = {a["id"]: a for a in cc_apps}
        self.assertEqual(set(cc_by_id.keys()), set(corpus_by_id.keys()))

        works = 0
        unstable = 0
        for cid, c in corpus_by_id.items():
            cc_it = cc_by_id[cid]
            self.assertEqual(cc_it["arch"], c["arch"], f"{cid} arch drift")
            self.assertEqual(cc_it["kind"], c["kind"], f"{cid} kind drift")
            pinned_shas = {
                c[k] for k in ("sha256", "member_sha256", "exe_sha256") if k in c
            }
            self.assertIn(cc_it["sha256"], pinned_shas, f"{cid} sha256 drift")
            expected_status = "unstable" if str(c["status"]).startswith("unstable") else "works"
            self.assertEqual(cc_it["status"], expected_status, f"{cid} status drift")
            if expected_status == "works":
                works += 1
            else:
                unstable += 1
        self.assertEqual((works, unstable), (23, 1))
        self.assertEqual(cc_by_id["sqlitebrowser-3.13.1-x86"]["status"], "unstable")

        # AppDB checks.toml [map] must have zero orphan IDs outside corpus.toml
        checks = tomllib.loads(APPDB_CHECKS_TOML.read_text(encoding="utf-8"))
        appdb_ids = set(checks.get("map", {}).keys())
        self.assertTrue(appdb_ids, "testing/appdb/checks.toml [map] is empty")
        self.assertEqual(
            appdb_ids - set(corpus_by_id.keys()),
            set(),
            "Orphan IDs in testing/appdb/checks.toml not present in corpus.toml",
        )

        # Offline generator parity checks with HOME=/nonexistent
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        r1 = subprocess.run(
            [sys.executable, str(REPO / "compat/apps/gen_compat_center.py"), "--check"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r1.returncode, 0, f"gen_compat_center --check failed: {r1.stdout}{r1.stderr}")

        r2 = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/apps/demo_smoke_plan.py"),
                "--check-compat-list",
                str(COMPAT_LIST_MD),
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(r2.returncode, 0, f"demo_smoke_plan --check-compat-list failed: {r2.stdout}{r2.stderr}")

    def test_launcher_non_root_isolation_and_zero_network_defaults(self) -> None:
        helper_path = LAUNCHER_DIR / "wcos-run-helper"
        helper_src = helper_path.read_text(encoding="utf-8")
        tree = ast.parse(helper_src, filename=str(helper_path))
        defaults_dict = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "DEFAULTS":
                        defaults_dict = ast.literal_eval(node.value)
                        break
        self.assertIsInstance(defaults_dict, dict, "DEFAULTS dict not found in wcos-run-helper")
        self.assertEqual(defaults_dict["run_as"], "wcos-app")
        self.assertGreaterEqual(defaults_dict["min_uid"], 1000)
        self.assertIs(defaults_dict["use_gate"], True)
        self.assertEqual(defaults_dict["on_firewall_failure"], "block")
        self.assertIs(defaults_dict["allow_world_writable_dirs"], False)
        self.assertEqual(defaults_dict["display"], "none")
        self.assertEqual(defaults_dict["display_socket"], "/run/wcos-app-display/wayland-0")
        self.assertEqual(defaults_dict["display_user"], "wcos-user")

        # wcos-run-helper may use AF_UNIX only, never AF_INET/AF_INET6
        self.assertIn("AF_UNIX", helper_src)
        self.assertIsNone(FORBIDDEN_INET.search(helper_src))

        # All launcher entrypoints carry SPDX and zero outbound network imports
        for name in ("wcos-run", "wcos-open", "wcos-gate", "wcos-run-helper", "wcos-scan-step"):
            p = LAUNCHER_DIR / name
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:300], f"{p} missing SPDX")
            self.assertIsNone(FORBIDDEN_NET_IMPORTS.search(txt), f"{p} imports network library")
            self.assertIsNone(FORBIDDEN_INET.search(txt), f"{p} uses AF_INET")

        # Zero network imports across tracked non-test Python files under compat/launcher and compat/apps
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "compat/launcher", "compat/apps"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        for rel in tracked:
            p = REPO / rel
            if "tests" in p.parts or p.suffix != ".py":
                continue
            txt = p.read_text(encoding="utf-8")
            self.assertIsNone(FORBIDDEN_NET_IMPORTS.search(txt), f"{rel} imports network library")
            self.assertIsNone(FORBIDDEN_INET.search(txt), f"{rel} uses AF_INET")

    def test_docs_compat_cross_references_spdx_and_privacy_compliance(self) -> None:
        md_files = sorted(DOCS_COMPAT_DIR.glob("*.md"))
        self.assertGreaterEqual(len(md_files), 15)

        md_link_re = re.compile(r"\]\(([^)#\s]+)\)")
        code_path_re = re.compile(r"`((?:compat|docs/compat)/[A-Za-z0-9_./-]+)`")

        for md in md_files:
            rel_md = str(md.relative_to(REPO))
            txt = md.read_text(encoding="utf-8")
            for m in md_link_re.finditer(txt):
                target = m.group(1)
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                resolved = (md.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"Broken link in {rel_md}: {target}")

            for m in code_path_re.finditer(txt):
                ref = m.group(1).rstrip("/")
                if any(ch in ref for ch in "*<>{}..."):
                    continue
                if (rel_md, ref) in ALLOWED_PLANNED_DOC_REFS:
                    continue
                self.assertTrue(
                    (REPO / ref).exists(),
                    f"Broken backticked path ref in {rel_md}: {ref}",
                )

        # Strict SPDX on all tracked code/script/TOML files under compat/
        tracked_compat = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "compat"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        code_exts = {".py", ".sh", ".c", ".h", ".rs", ".toml"}
        for rel in tracked_compat:
            p = REPO / rel
            if p.suffix in code_exts or (p.parent == LAUNCHER_DIR and p.suffix == ""):
                head = p.read_text(encoding="utf-8", errors="replace")[:500]
                self.assertIn("SPDX-License-Identifier:", head, f"{rel} missing SPDX header")


if __name__ == "__main__":
    unittest.main()
