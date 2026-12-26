#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for compat_gate.py and prefix_undo.py.

Verifies under HOME=/nonexistent and unset PYTHONPATH (using temp dirs only, zero host mutation,
zero network calls):
1. Zero outbound network imports in compat/apps/compat_gate.py and compat/apps/prefix_undo.py.
2. compat_gate.py fails closed (rc=1, deterministic ok=False JSON with non-empty errors) on
   missing corpus/compat_center/status-doc inputs and on truncated/malformed JSON/TOML manifests,
   while passing cleanly on the real repo baseline (rc=0, ok=True).
3. prefix_undo.py fails closed on path-traversal app_id and snapshot_id values across create,
   list, verify, restore, and delete; fails closed on truncated/corrupt manifest.json, tampered
   payloads (SHA-256 mismatch), and path-traversal entries inside manifest.json, with zero
   escaped writes and zero mutation to the live prefix on failed restore.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_GATE = REPO_ROOT / "compat/apps/compat_gate.py"
PREFIX_UNDO = REPO_ROOT / "compat/apps/prefix_undo.py"

FORBIDDEN_NET_ROOTS = {
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
}


def _offline_env() -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
    env.pop("PYTHONPATH", None)
    return env


def _run_py(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestCompatGateAndPrefixUndoFailClosedContract(unittest.TestCase):
    def test_zero_outbound_network_imports(self) -> None:
        for script in (COMPAT_GATE, PREFIX_UNDO):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".", 1)[0]
                        if root in FORBIDDEN_NET_ROOTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".", 1)[0]
                    if root in FORBIDDEN_NET_ROOTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"{script.name} imported forbidden network modules: {found}")

    def test_compat_gate_fail_closed_on_missing_and_malformed_manifests(self) -> None:
        base = _run_py(str(COMPAT_GATE), "--json")
        self.assertEqual(base.returncode, 0, f"baseline compat_gate failed: {base.stdout} {base.stderr}")
        base_doc = json.loads(base.stdout)
        self.assertTrue(base_doc.get("ok"))
        self.assertEqual(base_doc.get("errors"), [])

        with tempfile.TemporaryDirectory(prefix="wcos-gate-neg-") as td:
            tp = Path(td)
            bad_json = tp / "truncated_compat_center.json"
            bad_json.write_text('{"apps": [', encoding="utf-8")
            bad_toml = tp / "truncated_corpus.toml"
            bad_toml.write_text('[[app]\nid = "broken', encoding="utf-8")

            cases = (
                ("missing_corpus", ["--corpus", str(tp / "missing.toml"), "--json"]),
                ("missing_compat_center", ["--compat-center", str(tp / "missing.json"), "--json"]),
                ("missing_status_doc", ["--status-doc", str(tp / "missing.md"), "--json"]),
                ("truncated_json", ["--compat-center", str(bad_json), "--json"]),
                ("truncated_toml", ["--corpus", str(bad_toml), "--json"]),
            )
            for label, flags in cases:
                r1 = _run_py(str(COMPAT_GATE), *flags)
                r2 = _run_py(str(COMPAT_GATE), *flags)
                self.assertEqual(r1.returncode, 1, f"{label}: expected rc=1, got {r1.returncode}")
                self.assertEqual(r1.stdout, r2.stdout, f"{label}: non-deterministic stdout")
                self.assertEqual(r1.stderr, r2.stderr, f"{label}: non-deterministic stderr")
                doc = json.loads(r1.stdout)
                self.assertFalse(doc.get("ok"), f"{label}: expected ok=False")
                self.assertTrue(doc.get("errors"), f"{label}: expected non-empty errors list")

    def test_prefix_undo_fail_closed_on_traversal_truncated_and_tampered_metadata(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-undo-neg-") as td:
            state = Path(td) / "state"
            pfx = state / "prefixes" / "demo-app"
            pfx.mkdir(parents=True)
            (pfx / "hello.txt").write_text("v1", encoding="utf-8")

            created = _run_py(
                str(PREFIX_UNDO), "--state-root", str(state), "create", "demo-app", "--snapshot-id", "snap-001"
            )
            self.assertEqual(created.returncode, 0, f"create failed: {created.stderr}")

            # 1. Path traversal in app_id and snapshot_id across subcommands
            traversal_cmds = (
                ["create", "../escape"],
                ["create", "sub/../../pwn"],
                ["create", "/etc/passwd"],
                ["list", "../escape"],
                ["create", "demo-app", "--snapshot-id", "../escape"],
                ["verify", "demo-app", "../escape"],
                ["restore", "demo-app", "../../etc"],
                ["delete", "demo-app", "../escape"],
            )
            for args in traversal_cmds:
                r1 = _run_py(str(PREFIX_UNDO), "--state-root", str(state), *args)
                r2 = _run_py(str(PREFIX_UNDO), "--state-root", str(state), *args)
                self.assertGreater(r1.returncode, 0, f"{args}: expected fail-closed rc>0, got {r1.returncode}")
                self.assertEqual(r1.returncode, r2.returncode, f"{args}: non-deterministic rc")
                self.assertEqual(r1.stderr, r2.stderr, f"{args}: non-deterministic stderr")

            # Mutate live prefix to v2 so failed restores must leave v2 untouched
            (pfx / "hello.txt").write_text("v2", encoding="utf-8")
            snap_dir = state / "snapshots" / "demo-app" / "snap-001"
            mpath = snap_dir / "manifest.json"
            orig_manifest = mpath.read_text(encoding="utf-8")

            # 2. Truncated undo metadata (manifest.json)
            mpath.write_text('{"snapshot_id": ', encoding="utf-8")
            rv = _run_py(str(PREFIX_UNDO), "--state-root", str(state), "verify", "demo-app", "snap-001")
            rr = _run_py(str(PREFIX_UNDO), "--state-root", str(state), "restore", "demo-app", "snap-001")
            self.assertEqual(rv.returncode, 2, f"truncated verify expected rc=2, got {rv.returncode}")
            self.assertEqual(rr.returncode, 2, f"truncated restore expected rc=2, got {rr.returncode}")
            self.assertEqual((pfx / "hello.txt").read_text(encoding="utf-8"), "v2")

            # 3. Path-traversal target injected inside manifest.json
            doc = json.loads(orig_manifest)
            first_hash = next(iter(doc["files"].values()))
            doc["files"] = {"../escaped.txt": first_hash}
            mpath.write_text(json.dumps(doc), encoding="utf-8")
            rv = _run_py(str(PREFIX_UNDO), "--state-root", str(state), "verify", "demo-app", "snap-001")
            rr = _run_py(str(PREFIX_UNDO), "--state-root", str(state), "restore", "demo-app", "snap-001")
            self.assertEqual(rv.returncode, 1, f"traversal verify expected rc=1, got {rv.returncode}")
            self.assertFalse(json.loads(rv.stdout).get("ok"))
            self.assertEqual(rr.returncode, 2, f"traversal restore expected rc=2, got {rr.returncode}")
            self.assertFalse((pfx.parent / "escaped.txt").exists(), "path traversal escaped prefix dir")
            self.assertEqual((pfx / "hello.txt").read_text(encoding="utf-8"), "v2")

            # 4. Tampered snapshot payload (SHA-256 mismatch)
            mpath.write_text(orig_manifest, encoding="utf-8")
            payload_file = snap_dir / "payload" / "hello.txt"
            payload_file.write_text("tampered-bytes", encoding="utf-8")
            rv = _run_py(str(PREFIX_UNDO), "--state-root", str(state), "verify", "demo-app", "snap-001")
            rr = _run_py(str(PREFIX_UNDO), "--state-root", str(state), "restore", "demo-app", "snap-001")
            self.assertEqual(rv.returncode, 1, f"tampered verify expected rc=1, got {rv.returncode}")
            self.assertFalse(json.loads(rv.stdout).get("ok"))
            self.assertEqual(rr.returncode, 2, f"tampered restore expected rc=2, got {rr.returncode}")
            self.assertEqual((pfx / "hello.txt").read_text(encoding="utf-8"), "v2")


if __name__ == "__main__":
    unittest.main()
