#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone CLI contract for the offline source-bundle layout check (Gate #2)."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
SCRIPT = PROTO / "source_bundle_manifest.py"


def _run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd),
        check=False,
        timeout=60,
    )


def _write_tar(path: Path, files: dict[str, str]) -> None:
    with tarfile.open(path, "w:xz") as tf:
        for name, text in files.items():
            data = text.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


class TestSecuritySourceBundleLayoutContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name).resolve()
        self.manifest = self.tmp / "manifest.json"
        result = _run("--repo-root", str(REPO_ROOT), cwd=self.tmp)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.components = json.loads(result.stdout)["components"]
        self.archives: dict[str, Path] = {}
        self.dsc: dict[str, Path] = {}
        for comp, rec in self.components.items():
            pinned = rec["version"]
            files: dict[str, str] = {}
            if comp == "linux-kernel":
                parts = pinned.split(".")
                sub = parts[2] if len(parts) > 2 else "0"
                files["Makefile"] = (
                    f"VERSION = {parts[0]}\nPATCHLEVEL = {parts[1]}\n"
                    f"SUBLEVEL = {sub}\nEXTRAVERSION =\n"
                )
            else:
                upstream = re.sub(r"(?:~repack|\+ds|\+dfsg)[0-9.]*$", "", pinned.rsplit("-", 1)[0])
                if comp == "wine":
                    files["VERSION"] = f"Wine version {upstream}\n"
                else:
                    files["meson.build"] = f"project('gtk', 'c', version: '{upstream}')\n"
            debian: dict[str, str] = {}
            for item in rec["licence"]["files"]:
                name = item["bundle_path"].removeprefix(f"licenses/{comp}/")
                target = debian if name.startswith("debian/") else files
                target[name] = "Synthetic licence for contract testing.\n"
            archive = self.tmp / f"{comp}.orig.tar.xz"
            _write_tar(archive, {f"{comp}-source/{k}": v for k, v in files.items()})
            self.archives[comp] = archive
            if comp != "linux-kernel":
                debian["debian/changelog"] = f"{comp} ({pinned}) unstable; urgency=medium\n"
                deb = self.tmp / f"{comp}.debian.tar.xz"
                _write_tar(deb, debian)
                lines = [
                    "Format: 3.0 (quilt)",
                    f"Source: {comp}",
                    f"Version: {pinned}",
                    "Checksums-Sha256:",
                ]
                for path in (archive, deb):
                    data = path.read_bytes()
                    lines.append(f" {hashlib.sha256(data).hexdigest()} {len(data)} {path.name}")
                dsc = self.tmp / f"{comp}.dsc"
                dsc.write_text("\n".join(lines) + "\n", encoding="utf-8")
                self.dsc[comp] = dsc

        self.archive_args: list[str] = []
        for comp, path in self.archives.items():
            self.archive_args += ["--source-archive", f"{comp}={path}"]
        result = _run(
            "--repo-root", str(REPO_ROOT), "--out", str(self.manifest),
            *self.archive_args, cwd=self.tmp,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.check_args = [
            "--repo-root", str(REPO_ROOT), "--check-layout", str(self.manifest),
            *self.archive_args,
        ]
        for comp, path in self.dsc.items():
            self.check_args += ["--distribution-dsc", f"{comp}={path}"]

    def test_cli_checks_archives_and_writes_private_offer(self) -> None:
        before = {p: p.read_bytes() for p in self.tmp.iterdir()}
        result = _run(*self.check_args, cwd=self.tmp)
        self.assertEqual(result.returncode, 0, result.stderr)
        draft = json.loads(result.stdout)
        self.assertEqual(draft["schema"], "wcos-phase6-source-bundle-layout-v1")
        self.assertEqual(draft["written_offer"]["status"], "DRAFT")
        self.assertIs(draft["public_release_human_review_still_required"], True)

        layout = self.tmp / "layout.json"
        offer = self.tmp / "WRITTEN-OFFER.txt"
        contact = "WCOS source distribution desk"
        result = _run(
            *self.check_args, "--offer-contact", contact,
            "--layout-out", str(layout), "--offer-out", str(offer), cwd=self.tmp,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SOURCE-BUNDLE-LAYOUT: PASS", result.stdout)
        report = json.loads(layout.read_text(encoding="utf-8"))
        self.assertIs(report["public_release_human_review_still_required"], True)
        self.assertIs(report["signed"], False)
        self.assertIs(report["source_offer_bundle_packaged"], False)
        self.assertEqual(report["written_offer"]["text"], offer.read_text(encoding="utf-8"))
        self.assertIn(contact, offer.read_text(encoding="utf-8"))
        for comp, rec in self.components.items():
            self.assertEqual(report["components"][comp]["version"], rec["version"])
            self.assertIn(rec["version"], offer.read_text(encoding="utf-8"))
            self.assertEqual(
                report["components"][comp]["sha256"],
                hashlib.sha256(self.archives[comp].read_bytes()).hexdigest(),
            )
        for path in (layout, offer):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(before, {p: p.read_bytes() for p in before})

        saved = offer.read_bytes()
        for target in (offer, self.manifest, self.archives["wine"], REPO_ROOT / "LICENSE"):
            with self.subTest(target=target.name):
                result = _run(*self.check_args, "--offer-out", str(target), cwd=self.tmp)
                self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(offer.read_bytes(), saved)

    def test_cli_failure_writes_no_offer(self) -> None:
        path = self.archives["gtk4"]
        with path.open("ab") as fh:
            fh.write(b"changed")
        layout = self.tmp / "layout.json"
        offer = self.tmp / "offer.txt"
        result = _run(
            *self.check_args, "--layout-out", str(layout), "--offer-out", str(offer),
            cwd=self.tmp,
        )
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("FAIL", result.stderr)
        self.assertFalse(layout.exists())
        self.assertFalse(offer.exists())

        result = _run(
            "--repo-root", str(REPO_ROOT), "--check-layout", str(self.manifest), cwd=self.tmp
        )
        self.assertEqual(result.returncode, 2, result.stdout)
        result = _run(
            "--repo-root", str(REPO_ROOT), "--offer-contact", "WCOS source desk", cwd=self.tmp
        )
        self.assertEqual(result.returncode, 2, result.stdout)

    def test_offline_standalone_implementation(self) -> None:
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {"extract", "extractall"})
        forbidden = {
            "socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp",
            "ftplib", "smtplib", "subprocess", "cryptography", "nacl", "secrets",
        }
        self.assertEqual(imports & forbidden, set())
        for runtime in ("wcos_dbus.py", "engine_worker.py"):
            self.assertNotIn("source_bundle_manifest", (PROTO / runtime).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
