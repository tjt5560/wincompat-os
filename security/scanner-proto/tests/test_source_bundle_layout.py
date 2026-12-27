#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for the corresponding-source bundle layout check."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "security" / "scanner-proto" / "source_bundle_manifest.py"


def _load():
    spec = importlib.util.spec_from_file_location("wcos_unit_source_bundle_layout", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


def _tar(path: Path, entries: list[tuple[str, bytes]], mode: str = "w:gz", links=()) -> None:
    with tarfile.open(path, mode) as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)


class TestSourceBundleLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load()
        cls.base = cls.mod.generate_manifest(REPO_ROOT)

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name).resolve()
        self.manifest = self.tmp / "manifest.json"
        self.files: dict[str, dict[str, bytes]] = {}
        self.archives: dict[str, Path] = {}
        for comp in self.mod.COMPONENTS:
            rec = self.base["components"][comp]
            pinned = rec["version"]
            upstream = self.mod._upstream_version(comp, pinned)
            files: dict[str, bytes] = {}
            for item in rec["licence"]["files"]:
                name = item["bundle_path"].removeprefix(f"licenses/{comp}/")
                files[name] = b"Synthetic licence text for testing.\n"
            if comp == "linux-kernel":
                parts = (pinned.split(".") + ["0"])[:3]
                files["Makefile"] = (
                    f"VERSION = {parts[0]}\nPATCHLEVEL = {parts[1]}\n"
                    f"SUBLEVEL = {parts[2]}\nEXTRAVERSION =\n"
                ).encode()
            elif comp == "wine":
                files["VERSION"] = f"Wine version {upstream}\n".encode()
            else:
                files["meson.build"] = (
                    f"project('gtk', 'c',\n  version: '{upstream}',\n"
                    "  license: 'LGPL-2.1-or-later')\n"
                ).encode()
            if comp != "linux-kernel":
                files["debian/changelog"] = f"{comp} ({pinned}) unstable; urgency=medium\n".encode()
            self.files[comp] = files
            self.archives[comp] = self.tmp / f"{comp}.orig.tar.gz"
            self._write(comp)
        self._pin()

    def _write(self, comp: str, extra=(), links=()) -> None:
        entries = [(f"{comp}-src/{name}", data) for name, data in self.files[comp].items()]
        _tar(self.archives[comp], entries + list(extra), links=links)

    def _pin(self) -> None:
        self.mod.generate_manifest(REPO_ROOT, out_path=self.manifest, archives=self.archives)

    def _check(self, **kwargs):
        return self.mod.check_bundle_layout(REPO_ROOT, self.manifest, self.archives, **kwargs)

    def _split(self, comp: str, *, signed: bool = False) -> Path:
        debian = {
            name: self.files[comp].pop(name)
            for name in ("debian/changelog", "debian/copyright")
        }
        self._write(comp)
        deb = self.tmp / f"{comp}.debian.tar.xz"
        _tar(deb, list(debian.items()), mode="w:xz")
        self._pin()
        return self._dsc(comp, [self.archives[comp], deb], signed=signed)

    def _dsc(self, comp: str, paths: list[Path], *, signed: bool = False) -> Path:
        pinned = self.base["components"][comp]["version"]
        lines = [
            "Format: 3.0 (quilt)",
            f"Source: {comp}",
            f"Version: {pinned}",
            "Checksums-Sha256:",
        ]
        for path in paths:
            data = path.read_bytes()
            lines.append(f" {hashlib.sha256(data).hexdigest()} {len(data)} {path.name}")
        text = "\n".join(lines) + "\n"
        if signed:
            text = (
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
                + text
                + "\n-----BEGIN PGP SIGNATURE-----\nSynthetic signature\n-----END PGP SIGNATURE-----\n"
            )
        path = self.tmp / f"{comp}.dsc"
        path.write_text(text, encoding="utf-8")
        return path

    def test_matching_archives_produce_layout_and_offer(self) -> None:
        self._write("linux-kernel", links=[("linux-kernel-src/link", "Makefile")])
        self._pin()
        report = self._check()
        self.assertTrue(report["passed"])
        self.assertEqual(set(report["components"]), set(self.mod.COMPONENTS))
        for comp, rec in report["components"].items():
            self.assertEqual(rec["version"], self.base["components"][comp]["version"])
            self.assertEqual(rec["sha256"], hashlib.sha256(self.archives[comp].read_bytes()).hexdigest())
        self.assertIs(report["public_release_human_review_still_required"], True)
        self.assertIs(report["signed"], False)
        self.assertIs(report["source_offer_bundle_packaged"], False)
        self.assertEqual(report["written_offer"]["status"], "DRAFT")
        self.assertNotIn(str(self.tmp), json.dumps(report))
        self.assertEqual(report, self._check())
        body = dict(report)
        digest = body.pop("layout_sha256")
        self.assertEqual(digest, self.mod._sha(self.mod._canonical(body)))

        contact = "WCOS distribution team, source requests desk"
        completed = self._check(offer_contact=contact)
        offer = completed["written_offer"]
        self.assertEqual(offer["status"], "READY_FOR_HUMAN_REVIEW")
        self.assertIn(contact, offer["text"])
        self.assertNotIn(self.mod.CONTACT_PLACEHOLDER, offer["text"])
        self.assertFalse(offer["text"].startswith("DRAFT"))
        self.assertIs(completed["public_release_human_review_still_required"], True)
        for bad in ("", " ", "first\nsecond", self.mod.CONTACT_PLACEHOLDER, "x" * 301):
            with self.subTest(contact=bad):
                with self.assertRaises(self.mod.Error):
                    self._check(offer_contact=bad)

    def test_missing_or_changed_archives_and_unrecorded_hashes_fail(self) -> None:
        with self.assertRaisesRegex(self.mod.Error, "requires local source archives"):
            self.mod.check_bundle_layout(
                REPO_ROOT, self.manifest, {"linux-kernel": self.archives["linux-kernel"]}
            )
        for comp in self.mod.COMPONENTS:
            with self.subTest(component=comp):
                original = self.archives[comp].read_bytes()
                self.archives[comp].write_bytes(original + b"changed")
                with self.assertRaisesRegex(self.mod.Error, "SHA-256"):
                    self._check()
                self.archives[comp].write_bytes(original)

        self.manifest.unlink()
        self.mod.generate_manifest(REPO_ROOT, out_path=self.manifest)
        with self.assertRaisesRegex(self.mod.Error, "no recorded source archive hash"):
            self._check()

    def test_version_and_licence_mismatches_fail(self) -> None:
        cases = [
            ("linux-kernel", "Makefile", b"VERSION = 99\nPATCHLEVEL = 0\nSUBLEVEL = 0\nEXTRAVERSION =\n"),
            ("wine", "VERSION", b"Wine version 99.0\n"),
            ("gtk4", "meson.build", b"project('gtk', 'c', version: '4.0.0')\n"),
            ("wine", "debian/changelog", b"wine (10.0-99) unstable; urgency=medium\n"),
            ("gtk4", "debian/changelog", b"other (4.18.6+ds-2) unstable; urgency=medium\n"),
            ("linux-kernel", "COPYING", None),
            ("wine", "debian/copyright", None),
            ("gtk4", "debian/changelog", None),
        ]
        for comp, name, value in cases:
            with self.subTest(component=comp, file=name):
                original = self.files[comp][name]
                if value is None:
                    del self.files[comp][name]
                else:
                    self.files[comp][name] = value
                self._write(comp)
                self._pin()
                with self.assertRaises(self.mod.Error):
                    self._check()
                self.files[comp][name] = original
                self._write(comp)
        self._pin()
        self.assertTrue(self._check()["passed"])

    def test_unsafe_duplicate_and_invalid_archives_fail(self) -> None:
        for name in ("../escape", "/absolute", "linux-kernel-src/../escape", "other-root/file"):
            with self.subTest(name=name):
                self._write("linux-kernel", extra=[(name, b"synthetic")])
                self._pin()
                with self.assertRaises(self.mod.Error):
                    self._check()
        self._write("linux-kernel", extra=[("linux-kernel-src/COPYING", b"duplicate")])
        self._pin()
        with self.assertRaisesRegex(self.mod.Error, "duplicate"):
            self._check()

        original = self.files["linux-kernel"].pop("COPYING")
        self._write("linux-kernel", links=[("linux-kernel-src/COPYING", "Makefile")])
        self._pin()
        with self.assertRaisesRegex(self.mod.Error, "not a regular file"):
            self._check()
        self.files["linux-kernel"]["COPYING"] = original

        self.archives["linux-kernel"].write_bytes(b"not a tar archive")
        self._pin()
        with self.assertRaisesRegex(self.mod.Error, "cannot read source archive"):
            self._check()

        self._write("linux-kernel")
        self._pin()
        link = self.tmp / "linked.tar.gz"
        link.symlink_to(self.archives["linux-kernel"])
        archives = dict(self.archives, **{"linux-kernel": link})
        with self.assertRaises(self.mod.Error):
            self.mod.check_bundle_layout(REPO_ROOT, self.manifest, archives)
        self.assertFalse((self.tmp / "escape").exists())

    def test_split_distribution_packages(self) -> None:
        dsc = {
            "wine": self._split("wine", signed=True),
            "gtk4": self._split("gtk4"),
        }
        with self.assertRaisesRegex(self.mod.Error, "debian/changelog"):
            self._check()
        report = self._check(distribution_dsc=dsc)
        for comp in dsc:
            self.assertIs(report["components"][comp]["distribution_dsc"]["signature_verified"], False)
        kinds = [item["kind"] for item in report["layout"]]
        self.assertEqual(kinds.count("distribution-source"), 2)
        self.assertEqual(kinds.count("distribution-dsc"), 2)

        deb = self.tmp / "wine.debian.tar.xz"
        original = deb.read_bytes()
        deb.write_bytes(original + b"changed")
        with self.assertRaisesRegex(self.mod.Error, "SHA-256"):
            self._check(distribution_dsc=dsc)
        deb.write_bytes(original)

        wine_dsc = dsc["wine"]
        original_dsc = wine_dsc.read_text(encoding="utf-8")
        mutations = [
            original_dsc.replace("Source: wine", "Source: other"),
            original_dsc.replace(" wine.debian.tar.xz", " ../wine.debian.tar.xz"),
            original_dsc.replace(self.archives["wine"].name, "renamed.orig.tar.gz"),
        ]
        for text in mutations:
            with self.subTest(text=text):
                self.assertNotEqual(text, original_dsc)
                wine_dsc.write_text(text, encoding="utf-8")
                with self.assertRaises(self.mod.Error):
                    self._check(distribution_dsc=dsc)
        wine_dsc.write_text(original_dsc, encoding="utf-8")

        self._dsc("wine", [self.archives["wine"]])
        with self.assertRaisesRegex(self.mod.Error, "does not list a Debian archive"):
            self._check(distribution_dsc=dsc)

    def test_tampered_manifest_cannot_clear_human_review(self) -> None:
        doc = json.loads(self.manifest.read_text(encoding="utf-8"))
        doc["public_release_human_review_still_required"] = False
        doc.pop("manifest_sha256")
        doc["manifest_sha256"] = self.mod._sha(self.mod._canonical(doc))
        self.manifest.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(self.mod.Error):
            self._check()


if __name__ == "__main__":
    unittest.main()
