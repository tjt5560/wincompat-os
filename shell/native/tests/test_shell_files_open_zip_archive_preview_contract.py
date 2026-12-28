#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: opening a ZIP (including a generated EICAR ZIP) or TAR in Files
routes to the read-only Archive extraction preview instead of falling through to
'There is no app on this computer that opens ...'."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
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
    use files_tabs_archive::{is_supported_archive, ArchiveExtractPreview};
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("--check-ext") {
        let p = std::path::Path::new(&args[2]);
        println!("{}", if is_supported_archive(p) { "supported" } else { "unsupported" });
        return;
    }
    let archive = std::path::Path::new(&args[1]);
    let home = std::path::Path::new(&args[2]);
    println!("supported\t{}", if is_supported_archive(archive) { "1" } else { "0" });
    match ArchiveExtractPreview::for_selection(archive, home, None) {
        Err(e) => println!("error\t{}", hex(&e)),
        Ok(p) => {
            println!("preview\t{}", hex(p.title()));
            for (i, entry) in p.entries().iter().enumerate() {
                let item = p.select(i);
                println!(
                    "{}\t{}\t{}\t{}",
                    if item.clean { "clean" } else { "blocked" },
                    hex(&entry.name),
                    entry.size,
                    hex(&item.status)
                );
            }
        }
    }
}
"""


def _snapshot(base: Path) -> dict[str, tuple]:
    out: dict[str, tuple] = {}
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


def _build_eicar_bytes() -> bytes:
    parts = (
        "X5O!P%@AP[4\\PZX54(P^)",
        "7CC)7}$EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!",
        "$H+H*",
    )
    return "".join(parts).encode("ascii")


class FilesOpenZipArchivePreviewContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-open-zip-preview-")
        cls.addClassCleanup(cls.build.cleanup)
        base = Path(cls.build.name)
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("files_tabs_archive", "json", "text")
        ]
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules)
            + "\n"
            + HARNESS,
            encoding="utf-8",
        )
        cls.binary = base / "harness"
        res = subprocess.run(
            ["rustc", "--edition=2021", "-O", str(harness), "-o", str(cls.binary)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise AssertionError(f"rustc failed:\n{res.stderr}")

    def _run_preview(self, archive: Path, home: Path) -> list[list[str]]:
        res = subprocess.run(
            [str(self.binary), str(archive), str(home)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        rows = []
        for line in res.stdout.splitlines():
            cols = line.split("\t")
            if cols[0] in ("preview", "error"):
                rows.append([cols[0], bytes.fromhex(cols[1]).decode("utf-8")])
            elif cols[0] in ("clean", "blocked"):
                rows.append(
                    [
                        cols[0],
                        bytes.fromhex(cols[1]).decode("utf-8"),
                        cols[2],
                        bytes.fromhex(cols[3]).decode("utf-8"),
                    ]
                )
            else:
                rows.append(cols)
        return rows

    def test_01_open_file_routes_zip_and_tar_to_archive_preview_before_fallback(self) -> None:
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        activate = explorer.split("fn activate(self: &Rc<Self>, pos: u32)", 1)[1]
        activate = activate.split("fn open_file(self: &Rc<Self>, row: &Row)", 1)[0]
        self.assertIn("if self.in_trash()", activate)
        self.assertIn("if row.is_dir", activate)
        self.assertIn("self.open_file(&row);", activate)

        opening = explorer.split("fn open_file(self: &Rc<Self>, row: &Row)", 1)[1]
        opening = opening.split("\n    fn ", 1)[0]
        compressed_idx = opening.index("self.compressed_archive_browser(&row.path);")
        supported_idx = opening.index("is_supported_archive(&row.path)")
        preview_idx = opening.index("self.archive_preview_row(row);")
        win_idx = opening.index("is_windows_program_path(&row.path)")
        launch_idx = opening.index("launch_default_for_uri")
        no_app_idx = opening.index("There is no app on this computer that opens")
        self.assertLess(compressed_idx, supported_idx)
        self.assertLess(supported_idx, preview_idx)
        self.assertLess(preview_idx, win_idx)
        self.assertLess(win_idx, launch_idx)
        self.assertLess(launch_idx, no_app_idx)
        self.assertIn("!row.is_dir", opening)
        self.assertIn("!self.in_trash()", opening)

        preview_ui = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        preview_ui = preview_ui.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        self.assertIn("fn archive_preview_row(self: &Rc<Self>, row: &Row)", preview_ui)
        self.assertIn("self.archive_preview_row(row);", preview_ui)
        self.assertIn("ArchiveExtractPreview::for_selection", preview_ui)
        self.assertIn("set_use_markup(false)", preview_ui)
        for pattern in (
            r"\bunsafe\b",
            r"Command::",
            r"std::process",
            r"std::net",
            r"set_markup",
            r"launch_default_for_uri",
            r"\.unwrap\s*\(",
            r"\.expect\s*\(",
        ):
            self.assertIsNone(re.search(pattern, preview_ui), pattern)

    def test_02_clean_zip_reaches_archive_preview_without_extracting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-clean-zip-") as td:
            home = Path(td)
            archive = home / "clean.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("root.txt", "hello")
                zf.writestr("docs/readme.txt", "docs")
                zf.writestr("sub/deep/notes.txt", "notes")
            before = _snapshot(home)
            rows = self._run_preview(archive, home)
            self.assertEqual(_snapshot(home), before)
            self.assertEqual(rows[0], ["supported", "1"])
            self.assertEqual(rows[1][0], "preview")
            names = [r[1] for r in rows[2:]]
            self.assertEqual(names, ["root.txt", "docs/readme.txt", "sub/deep/notes.txt"])
            for r in rows[2:]:
                self.assertEqual(r[0], "blocked")

    def test_03_generated_eicar_zip_reaches_archive_preview_safely_without_extracting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-eicar-zip-") as td:
            home = Path(td)
            archive = home / "eicar.zip"
            payload = _build_eicar_bytes()
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("eicar.com", payload)
                zf.writestr("readme.txt", "harmless note")
            before = _snapshot(home)
            rows = self._run_preview(archive, home)
            self.assertEqual(_snapshot(home), before)
            self.assertEqual(rows[0], ["supported", "1"])
            self.assertEqual(rows[1][0], "preview")
            names = [r[1] for r in rows[2:]]
            self.assertEqual(names, ["eicar.com", "readme.txt"])
            for r in rows[2:]:
                self.assertEqual(r[0], "blocked")

    def test_04_non_archives_stay_unsupported_and_spdx_present(self) -> None:
        for name, expected in (
            ("notes.txt", "unsupported"),
            ("photo.png", "unsupported"),
            ("clean.zip.txt", "unsupported"),
            (".zip", "unsupported"),
            ("clean.zip", "supported"),
            ("eicar.ZIP", "supported"),
            ("bundle.tar", "supported"),
        ):
            res = subprocess.run(
                [str(self.binary), "--check-ext", name],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), expected, name)
        for path in (SRC / "explorer.rs", Path(__file__)):
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]),
            )


if __name__ == "__main__":
    unittest.main()
