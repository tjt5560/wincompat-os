#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for pinned app file manifests and compat architecture docs.

Covers:
  - All 9 manifests in compat/apps/manifests/*.files.sha256 (format, safe relpaths, corpus.toml parity)
  - docs/compat/{COMPATIBILITY_CENTER.md,GPU_TIER_COMPATIBILITY.md,LAUNCHER.md,OFFLINE_FIRST_BOOT.md,SCAN_HOOK.md}

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
MANIFESTS_DIR = REPO / "compat" / "apps" / "manifests"
EXPECTED_MANIFESTS = (
    "flac-1.5.0-win.files.sha256",
    "keepassxc-2.7.12-win64.files.sha256",
    "npp.8.9.9.1.portable.files.sha256",
    "npp.8.9.9.1.portable.x64.files.sha256",
    "peazip-11.5.0-win64.files.sha256",
    "python-3.13.17-embed-amd64.files.sha256",
    "qview-7.1-win64.files.sha256",
    "sqlitebrowser-3.13.1-win32.files.sha256",
    "winscp-6.7.2-portable.files.sha256",
)
CORPUS_TOML = REPO / "compat" / "apps" / "corpus.toml"
DOCS_COMPAT = REPO / "docs" / "compat"
SECRET_AUDIT_PY = REPO / "security" / "scanner-proto" / "secret_leak_audit.py"

DOC_COMPAT_CENTER = DOCS_COMPAT / "COMPATIBILITY_CENTER.md"
DOC_GPU_TIER = DOCS_COMPAT / "GPU_TIER_COMPATIBILITY.md"
DOC_LAUNCHER = DOCS_COMPAT / "LAUNCHER.md"
DOC_OFFLINE_FIRSTBOOT = DOCS_COMPAT / "OFFLINE_FIRST_BOOT.md"
DOC_SCAN_HOOK = DOCS_COMPAT / "SCAN_HOOK.md"

ARCH_DOCS = (
    DOC_COMPAT_CENTER,
    DOC_GPU_TIER,
    DOC_LAUNCHER,
    DOC_OFFLINE_FIRSTBOOT,
    DOC_SCAN_HOOK,
)

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]*)?\)")

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)
EICAR_PREFIX = "".join(("X5O!P%@", "AP[4\\PZX54(P^)", "7CC)7}$EICAR"))


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAppManifestsAndCompatArchitectureDocsContract(unittest.TestCase):
    def test_all_nine_app_manifests_strict_sha256_format_and_safe_relpaths(self) -> None:
        manifests = sorted(MANIFESTS_DIR.glob("*.files.sha256"))
        self.assertEqual(tuple(m.name for m in manifests), EXPECTED_MANIFESTS)

        total_lines = 0
        for mpath in manifests:
            self.assertTrue(mpath.is_file() and not mpath.is_symlink(), f"invalid manifest {mpath}")
            lines = mpath.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 4, f"{mpath.name} unexpectedly short")
            seen_paths: set[str] = set()
            for lineno, line in enumerate(lines, start=1):
                m = SHA256_LINE_RE.match(line)
                self.assertIsNotNone(m, f"{mpath.name}:{lineno}: malformed sha256 line")
                assert m is not None
                relpath = m.group(2)
                self.assertFalse(relpath.startswith(("/", "\\", "./")), f"{mpath.name}:{lineno}: unsafe prefix {relpath!r}")
                self.assertIsNone(DRIVE_PREFIX_RE.match(relpath), f"{mpath.name}:{lineno}: drive prefix {relpath!r}")
                self.assertNotIn("..", relpath.split("/"), f"{mpath.name}:{lineno}: parent traversal {relpath!r}")
                self.assertNotIn("\\", relpath, f"{mpath.name}:{lineno}: backslash in relpath {relpath!r}")
                self.assertFalse(
                    any(ord(c) < 0x20 or ord(c) == 0x7F for c in relpath),
                    f"{mpath.name}:{lineno}: control char in relpath",
                )
                self.assertNotIn(relpath, seen_paths, f"{mpath.name}:{lineno}: duplicate path {relpath!r}")
                seen_paths.add(relpath)
                total_lines += 1

        self.assertGreaterEqual(total_lines, 1000)

    def test_manifests_one_to_one_parity_with_corpus_toml(self) -> None:
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        apps = corpus.get("app", [])
        bundles = corpus.get("bundle", [])
        self.assertGreaterEqual(len(apps) + len(bundles), 24)
        self.assertEqual(len(bundles), 9)

        disk_rel = {str(p.relative_to(REPO)) for p in MANIFESTS_DIR.glob("*.files.sha256")}
        corpus_rel: set[str] = set()

        for entry in list(apps) + list(bundles):
            mf = entry.get("files_manifest")
            if not mf:
                continue
            corpus_rel.add(mf)
            mpath = REPO / mf
            self.assertTrue(mpath.is_file(), f"corpus entry {entry.get('id')} missing manifest {mf}")

            # Verify the entry's executable basename is pinned inside its own manifest.
            exe_val = entry.get("exe") or entry.get("run_exe") or entry.get("bin") or ""
            if exe_val:
                exe_base = Path(str(exe_val).replace("\\", "/")).name.casefold()
                manifest_bases = {
                    Path(SHA256_LINE_RE.match(line).group(2)).name.casefold()  # type: ignore[union-attr]
                    for line in mpath.read_text(encoding="utf-8").splitlines()
                }
                self.assertIn(
                    exe_base,
                    manifest_bases,
                    f"entry {entry.get('id')}: exe {exe_base!r} not found in {mf}",
                )

        self.assertEqual(corpus_rel, disk_rel, "corpus.toml files_manifest must match manifests/*.files.sha256 1:1")

    def test_compat_architecture_docs_relative_links_and_invariants(self) -> None:
        required_tokens = {
            DOC_COMPAT_CENTER: (
                "compat/apps/corpus.toml",
                "testing/appdb/gen_list.py",
                "graceful alternative",
                "CLEAN_ROOM_AND_IP_GUIDELINES.md",
            ),
            DOC_GPU_TIER: (
                "Full",
                "virtual-kms",
                "Desktop-only",
                "virtual-basic",
                "Unsupported",
                "DXVK",
                "WineD3D",
                "compat/apps/gpu_tiers.py",
            ),
            DOC_LAUNCHER: (
                "wcos-run",
                "wcos-run-helper",
                "wcos-gate",
                "wcos.slice",
                "systemd-run",
                "app-",
            ),
            DOC_OFFLINE_FIRSTBOOT: (
                "wcos_firstboot.py",
                "OFFLINE_WINEDLLOVERRIDES",
                "mscoree",
                "mshtml",
                "winemenubuilder.exe",
                ".wcos-offline",
                "0700",
            ),
            DOC_SCAN_HOOK: (
                "D-Bus",
                "wcos-run",
                "wcos-run-helper",
                "wcos-gate",
                "ENGINE_BROKER_IPC.md",
            ),
        }

        for doc, tokens in required_tokens.items():
            self.assertTrue(doc.is_file(), f"missing {doc}")
            text = doc.read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{doc.name} missing required token {tok!r}")

            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists() and str(resolved).startswith(str(REPO.resolve())),
                    f"{doc.name}: broken relative Markdown link {target!r}",
                )

    def test_docs_and_manifests_zero_secrets_personal_paths_and_spdx(self) -> None:
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            Path(__file__).read_text(encoding="utf-8")[:300],
        )

        secret_audit = _load_module("wcos_secret_audit_compat_docs", SECRET_AUDIT_PY)
        for doc in ARCH_DOCS:
            text = doc.read_text(encoding="utf-8")
            findings = secret_audit.scan_text_for_secrets(str(doc.relative_to(REPO)), text)
            self.assertEqual(findings, [], f"{doc.name} secret_leak_audit hits: {findings}")
            for bad in ("/home/box", "/Users/", "C:\\Users\\", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", EICAR_PREFIX):
                self.assertNotIn(bad, text, f"{doc.name} contains forbidden string {bad!r}")

        for mpath in sorted(MANIFESTS_DIR.glob("*.files.sha256")):
            text = mpath.read_text(encoding="utf-8")
            for bad in ("/home/box", "/Users/", "C:\\Users\\", "BEGIN PRIVATE KEY", EICAR_PREFIX):
                self.assertNotIn(bad, text, f"{mpath.name} contains forbidden string {bad!r}")

    def test_zero_network_ast_invariants(self) -> None:
        py_path = Path(__file__)
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}")


if __name__ == "__main__":
    unittest.main()
