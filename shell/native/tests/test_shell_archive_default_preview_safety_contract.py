#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files previews ZIP and TAR archives by default without running
the archive hook or writing extracted files."""
from __future__ import annotations

import io
import tarfile
import warnings
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"


HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn main() {
    use files_tabs_archive::{ArchiveExtractPreview, ARCHIVE_PREVIEW_ENV};
    let args: Vec<String> = std::env::args().collect();
    let archive = std::path::Path::new(&args[1]);
    let home = std::path::Path::new(&args[2]);
    let recorded = std::env::var_os(ARCHIVE_PREVIEW_ENV);
    let result = match args.get(3) {
        Some(hook) => ArchiveExtractPreview::from_archive_with_hook(
            archive, home, std::path::Path::new(hook)),
        None => ArchiveExtractPreview::for_selection(
            archive, home, recorded.as_deref().map(std::path::Path::new)),
    };
    match result {
        Err(e) => println!("error\t{}", hex(&e)),
        Ok(p) => {
            println!("preview\t{}", hex(p.title()));
            for (i, entry) in p.entries().iter().enumerate() {
                let item = p.select(i);
                println!("{}\t{}\t{}\t{}\t{}",
                    if item.clean { "clean" } else { "blocked" },
                    hex(item.command.as_deref().unwrap_or("")), hex(&item.status),
                    hex(&entry.name), entry.size);
            }
        }
    }
}
"""

def snapshot(base):
    out = {}
    for root, dirs, files in os.walk(base, followlinks=False):
        for name in dirs + files:
            p = Path(root) / name
            rel = str(p.relative_to(base))
            if p.is_symlink():
                out[rel] = ("link", os.readlink(p))
            elif p.is_dir():
                out[rel] = ("dir",)
            elif not p.is_file():
                out[rel] = ("special", p.lstat().st_mode)
            else:
                out[rel] = ("file", p.read_bytes())
    return out


class ArchiveDefaultPreviewContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-archive-preview-build-")
        cls.addClassCleanup(cls.build.cleanup)
        base = Path(cls.build.name)
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("files_tabs_archive", "json", "text")
        ]
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = base / "harness"
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-archive-default-preview-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.home = self.base / "profile"
        self.home.mkdir()
        self.marker = self.base / "hook-was-run"
        self.hook = self.base / "hook.py"
        self.hook.write_text(
            f"from pathlib import Path\nPath({str(self.marker)!r}).write_text('ran')\n",
            encoding="utf-8",
        )

    def read(self, archive, hook=None, recorded=None):
        env = dict(os.environ, HOME=str(self.home))
        env.pop("WCOS_ARCHIVE_PREVIEW_FILE", None)
        if recorded is not None:
            env["WCOS_ARCHIVE_PREVIEW_FILE"] = str(recorded)
        cmd = [str(self.binary), str(archive), str(self.home)]
        if hook is not None:
            cmd.append(str(hook))
        before = snapshot(self.base)
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=20, env=env, cwd=self.base
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(snapshot(self.base), before)
        self.assertFalse(self.marker.exists())
        rows = []
        for line in result.stdout.splitlines():
            p = line.split("\t")
            if p[0] in ("error", "preview"):
                rows.append([p[0], bytes.fromhex(p[1]).decode("utf-8")])
            else:
                rows.append([
                    p[0], bytes.fromhex(p[1]).decode("utf-8"),
                    bytes.fromhex(p[2]).decode("utf-8"),
                    bytes.fromhex(p[3]).decode("utf-8"), int(p[4]),
                ])
        return rows

    def zip(self, entries, name="sample archive.zip", compression=zipfile.ZIP_STORED):
        path = self.base / name
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(path, "w", compression=compression) as z:
                for member, data in entries:
                    z.writestr(member, data)
        return path

    def tar(self, entries, name="sample.tar", fmt=tarfile.PAX_FORMAT, mode="w"):
        path = self.base / name
        with tarfile.open(path, mode, format=fmt) as t:
            for member, data in entries:
                info = member if isinstance(member, tarfile.TarInfo) else tarfile.TarInfo(member)
                if info.isdir():
                    t.addfile(info)
                else:
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
        return path

    def assert_refused(self, path, **kwargs):
        rows = self.read(path, **kwargs)
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0][0], "error", rows)
        self.assertTrue(rows[0][1])

    def test_01_default_zip_preview_is_read_only_and_blocked(self):
        odd = "-odd ' $(touch injected).txt"
        path = self.zip([
            ("docs/", b""), ("docs/a.txt", b"abc"), (odd, b"x"),
            ("caf\u00e9.txt", b""),
        ])
        rows = self.read(path)
        self.assertEqual(rows[0], ["preview", path.name])
        self.assertEqual([(r[3], r[4]) for r in rows[1:]],
                         [("docs/a.txt", 3), (odd, 1), ("caf\u00e9.txt", 0)])
        staging = self.home / ".cache/wcos/archive-staging"
        for row in rows[1:]:
            self.assertEqual(row[0], "blocked")
            self.assertIn("not been scanned", row[2])
            self.assertEqual(shlex.split(row[1]), [
                "python3", "-B", "/usr/libexec/wcos/archive_scan_hook.py",
                "extract", "--staging-root", str(staging), "--", str(path), row[3],
            ])
        rows = self.read(path, hook=self.hook)
        self.assertEqual(shlex.split(rows[1][1])[2], str(self.hook))
        self.assertEqual(rows[1][0], "blocked")
        self.assertEqual(rows[1][2], "Blocked: this member has not been scanned")
        missing = self.base / "missing-hook.py"
        rows = self.read(path, hook=missing)
        self.assertIn("not installed", rows[1][2])
        self.assertTrue(rows[1][1])
        link = self.base / "hook-link.py"
        link.symlink_to(self.hook)
        rows = self.read(path, hook=link)
        self.assertEqual(rows[1][0], "blocked")
        self.assertEqual(rows[1][1], "")
        self.assertFalse(staging.exists())

    def test_02_tar_formats_and_long_names(self):
        long_name = "folder/" + "a" * 120 + "/file.txt"
        for fmt in (tarfile.PAX_FORMAT, tarfile.GNU_FORMAT, tarfile.USTAR_FORMAT):
            with self.subTest(fmt=fmt):
                directory = tarfile.TarInfo("./")
                directory.type = tarfile.DIRTYPE
                path = self.tar([
                    (directory, b""), ("short.txt", b"abc"), (long_name, b"12345"),
                ], fmt=fmt)
                rows = self.read(path, hook=self.hook)
                self.assertEqual(rows[0][0], "preview", rows)
                self.assertEqual([(r[3], r[4]) for r in rows[1:]],
                                 [("short.txt", 3), (long_name, 5)])
                self.assertTrue(all(r[0] == "blocked" for r in rows[1:]))
        path = self.tar([("\u65e5\u672c.txt", b"x")])
        self.assertEqual(self.read(path)[1][3], "\u65e5\u672c.txt")
        for path in (self.zip([], name="empty.zip"), self.tar([], name="empty.tar")):
            self.assertEqual(self.read(path), [["preview", path.name]])

    def test_03_unsafe_and_damaged_archives_are_refused(self):
        for member in ("../escape", "/absolute", "C:/drive", "bad\\..\\escape"):
            with self.subTest(member=member):
                self.assert_refused(self.zip([(member, b"x")]))
                self.assert_refused(self.tar([(member, b"x")]))
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        self.assert_refused(self.zip([(info, b"target")]))
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
            info = tarfile.TarInfo("special")
            info.type = kind
            info.linkname = "target"
            self.assert_refused(self.tar([(info, b"")]))
        self.assert_refused(self.zip([("bomb", b"0" * 100000)],
                                     compression=zipfile.ZIP_DEFLATED))
        self.assert_refused(self.zip([(f"f{i}", b"") for i in range(4097)]))
        self.assert_refused(self.tar([("a", b"x")], name="a.tar.gz", mode="w:gz"))
        for name, data in (
            ("bad.zip", b"not an archive"),
            ("empty-file.zip", b""),
            ("unsupported.7z", b"7z"),
            ("bad.tar", b"x" * 512),
        ):
            path = self.base / name
            path.write_bytes(data)
            self.assert_refused(path)
        good_zip = self.zip([("a", b"abc")]).read_bytes()
        good_tar = self.tar([("a", b"abc" * 300)]).read_bytes()
        corrupt_tar = bytearray(good_tar)
        corrupt_tar[0] ^= 1
        for name, data in (
            ("cut.zip", good_zip[:-5]),
            ("cut.tar", good_tar[:600]),
            ("corrupt.tar", bytes(corrupt_tar)),
        ):
            path = self.base / name
            path.write_bytes(data)
            self.assert_refused(path)

        good = self.zip([("same", b"a"), ("same", b"b")], name="duplicate.zip")
        rows = self.read(good, hook=self.hook)
        self.assertEqual(len(rows), 3)
        for row in rows[1:]:
            self.assertEqual(row[0], "blocked")
            self.assertEqual(row[1], "")

        link = self.base / "link.zip"
        link.symlink_to(good)
        fifo = self.base / "fifo.zip"
        os.mkfifo(fifo)
        for path in (link, fifo, self.base / "missing.zip", Path("relative.zip")):
            self.assert_refused(path)
        (self.home / ".cache").symlink_to(self.base, target_is_directory=True)
        self.assert_refused(good)

    def test_04_explicit_recorded_preview_still_fails_closed(self):
        path = self.zip([("a", b"x")])
        self.assert_refused(path, recorded=self.base / "missing.json")
        fixture = self.base / "recorded.json"
        fixture.write_text(json.dumps({
            "schema": "wcos-archive-extract-preview-v1",
            "archive": str(path),
            "hook": str(self.hook),
            "staging_root": str(self.home / "stage"),
            "listing": {
                "schema": "wcos-archive-hook-v1",
                "schema_version": 1,
                "telemetry_enabled": False,
                "format": "zip",
                "entry_count": 1,
                "total_uncompressed_bytes": 1,
                "entries": [{"name": "a", "size": 1, "compressed_size": 1}],
            },
            "results": [],
        }), encoding="utf-8")
        rows = self.read(path, recorded=fixture)
        self.assertEqual(rows[1][0], "blocked")
        self.assertIn("no recorded scan result", rows[1][2])

    def test_05_normal_context_menu_opens_default_preview(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        menu = explorer.split("fn show_menu(self: &Rc<Self>)", 1)[1]
        menu = menu.split("\n    fn ", 1)[0]
        self.assertIn('("Preview archive extraction", 14)', menu)
        self.assertIn("14 => me.archive_preview_selection()", menu)
        self.assertNotIn("ARCHIVE_PREVIEW_ENV", menu)
        self.assertIn("is_supported_archive(&row.path)", menu)
        self.assertIn("pop.set_pointing_to(", menu)
        self.assertIn("me.select_archive_at(x, y)", explorer)
        ui = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        ui = ui.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        self.assertIn("ArchiveExtractPreview::for_selection", ui)
        self.assertNotIn("let Some(input)", ui)
        model = (SRC / "files_tabs_archive.rs").read_text(encoding="utf-8")
        direct = model.split("// Default preview: read archive metadata directly", 1)[1]
        direct = direct.split("#[cfg(test)]", 1)[0]
        for text in (ui, direct):
            for pattern in (r"\bunsafe\b", r"Command::", r"std::process", r"std::net",
                            r"fs::write", r"create_dir", r"remove_file", r"set_markup",
                            r"\.unwrap\s*\(", r"\.expect\s*\("):
                self.assertIsNone(re.search(pattern, text), pattern)
        for path in (SRC / "explorer.rs", SRC / "files_tabs_archive.rs", Path(__file__)):
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]),
            )


if __name__ == "__main__":
    unittest.main()
