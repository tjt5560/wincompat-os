#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files previews planned archive extraction and recorded results
without running the archive hook or writing extracted files."""
from __future__ import annotations

import copy
import hashlib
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
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    match files_tabs_archive::ArchiveExtractPreview::load(
        std::path::Path::new(&args[1]), std::path::Path::new(&args[2])) {
        Err(e) => println!("error\t{}", hex(&e)),
        Ok(p) => {
            println!("preview\t{}", hex(p.title()));
            for i in 0..=p.entries().len() {
                let item = p.select(i);
                println!("{}\t{}\t{}", if item.clean { "clean" } else { "blocked" },
                         hex(item.command.as_deref().unwrap_or("")), hex(&item.status));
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


class ArchiveExtractPreviewContractTest(unittest.TestCase):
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
        td = tempfile.TemporaryDirectory(prefix="wcos-archive-preview-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.stage = self.base / "stage"
        self.stage.mkdir()
        self.archive = self.base / "sample archive.zip"
        self.odd = "-odd ' $(touch injected).txt"
        contents = {
            "docs/clean.txt": b"synthetic clean document",
            "blocked.txt": b"synthetic blocked document",
            self.odd: b"odd name",
        }
        with zipfile.ZipFile(self.archive, "w") as z:
            for name, data in contents.items():
                z.writestr(name, data)
        env = dict(os.environ, HOME=str(self.base / "home"), PYTHONDONTWRITEBYTECODE="1")
        env.pop("PYTHONPATH", None)
        inspected = subprocess.run(
            [sys.executable, "-B", str(HOOK), "inspect", str(self.archive)],
            capture_output=True, text=True, timeout=60, env=env, cwd=self.base,
        )
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        listing = json.loads(inspected.stdout)
        extracted = subprocess.run(
            [sys.executable, "-B", str(HOOK), "extract", "--staging-root",
             str(self.stage), "--", str(self.archive), "docs/clean.txt"],
            capture_output=True, text=True, timeout=60, env=env, cwd=self.base,
        )
        self.assertEqual(extracted.returncode, 0, extracted.stderr)
        self.result = json.loads(extracted.stdout)
        self.marker = self.base / "hook-was-run"
        self.hook = self.base / "hook.py"
        self.hook.write_text(
            f"from pathlib import Path\nPath({str(self.marker)!r}).write_text('ran')\n",
            encoding="utf-8",
        )
        self.doc = {
            "schema": "wcos-archive-extract-preview-v1",
            "archive": str(self.archive),
            "hook": str(self.hook),
            "staging_root": str(self.stage),
            "listing": listing,
            "results": [
                {
                    "member": "docs/clean.txt",
                    "exit_code": 0,
                    "output": self.result,
                    "previous_staging_entries": [],
                },
                {
                    "member": "blocked.txt",
                    "exit_code": 1,
                    "output": "",
                    "previous_staging_entries": [],
                },
            ],
        }
        self.input = self.base / "preview.json"

    def read(self, data=None, archive=None, path=None):
        if data is None:
            data = self.doc
        if isinstance(data, bytes):
            self.input.write_bytes(data)
        elif isinstance(data, str):
            self.input.write_text(data, encoding="utf-8")
        else:
            self.input.write_text(json.dumps(data), encoding="utf-8")
        before = snapshot(self.base)
        result = subprocess.run(
            [str(self.binary), str(path or self.input), str(archive or self.archive)],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(snapshot(self.base), before)
        self.assertFalse(self.marker.exists())
        rows = []
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            rows.append([parts[0]] + [bytes.fromhex(p).decode("utf-8") for p in parts[1:]])
        return rows

    def assert_invalid(self, data=None, **kwargs):
        rows = self.read(data, **kwargs)
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0][0], "error", rows)
        self.assertTrue(rows[0][1])

    def test_01_preview_shows_command_clean_and_blocked_without_side_effects(self):
        rows = self.read()
        self.assertEqual(rows[0], ["preview", "sample archive.zip"])
        self.assertEqual(rows[1][0], "clean", rows)
        self.assertEqual(shlex.split(rows[1][1]), [
            "python3", "-B", str(self.hook), "extract", "--staging-root",
            str(self.stage), "--", str(self.archive), "docs/clean.txt",
        ])
        self.assertTrue(rows[1][2].startswith("Clean:"))
        self.assertEqual(rows[2][0], "blocked")
        self.assertIn("malicious", rows[2][2])
        self.assertEqual(rows[3][0], "blocked")
        self.assertIn("no recorded scan result", rows[3][2])
        self.assertEqual(shlex.split(rows[3][1])[-1], self.odd)
        self.assertEqual(rows[4][0], "blocked")
        self.assertEqual(rows[4][1], "")
        self.assertEqual(
            Path(self.result["extracted_path"]).read_bytes(), b"synthetic clean document"
        )
        self.assertEqual(
            self.result["sha256"], hashlib.sha256(b"synthetic clean document").hexdigest()
        )

    def test_02_untrusted_results_are_blocked(self):
        changes = [
            {"exit_code": 1},
            {"exit_code": 3},
            {"exit_code": None},
            {"output": ""},
            {"output": "{broken"},
            {"output": dict(self.result, verdict="malicious")},
            {"output": dict(self.result, member="blocked.txt")},
            {"output": dict(self.result, byte_size=999)},
            {"output": dict(self.result, sha256="bad")},
            {"output": dict(self.result, extracted_path=str(self.archive))},
            {"previous_staging_entries": [
                Path(self.result["extracted_path"]).parent.name
            ]},
        ]
        for change in changes:
            with self.subTest(change=change):
                data = copy.deepcopy(self.doc)
                data["results"][0].update(change)
                self.assertEqual(self.read(data)[1][0], "blocked")
        data = copy.deepcopy(self.doc)
        del data["results"][0]["previous_staging_entries"]
        self.assertEqual(self.read(data)[1][0], "blocked")
        Path(self.result["extracted_path"]).unlink()
        self.assertEqual(self.read()[1][0], "blocked")

    def test_03_invalid_fixtures_and_unsafe_paths_are_refused(self):
        mutations = [
            lambda d: d.update(schema="unknown"),
            lambda d: d.update(extra=True),
            lambda d: d.update(listing={}),
            lambda d: d.update(results={}),
            lambda d: d.update(staging_root="relative"),
            lambda d: d["results"].append(copy.deepcopy(d["results"][0])),
            lambda d: d["results"][0].update(member="missing.txt"),
            lambda d: d["results"][0].update(exit_code=True),
            lambda d: d["results"][0].update(exit_code=2**40),
            lambda d: d["results"][0].update(previous_staging_entries=["../outside"]),
            lambda d: d["results"][0].update(output=None),
        ]
        for i, mutate in enumerate(mutations):
            with self.subTest(mutation=i):
                data = copy.deepcopy(self.doc)
                mutate(data)
                self.assert_invalid(data)
        raw = json.dumps(self.doc)
        for bad in ("", "[]", b"\xff", raw + "\0",
                    raw[:-1] + ', "schema": "duplicate"}',
                    raw + " " * (4 * 1024 * 1024)):
            with self.subTest(kind=type(bad).__name__, size=len(bad)):
                self.assert_invalid(bad)

        other = self.base / "other.zip"
        shutil.copyfile(self.archive, other)
        self.assert_invalid(archive=other)
        link = self.base / "link.json"
        link.symlink_to(self.input)
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        for path in (link, fifo, self.base, self.base / "missing.json"):
            with self.subTest(path=path.name):
                self.assert_invalid(path=path)

        data = copy.deepcopy(self.doc)
        data["hook"] = str(self.base / "missing-hook.py")
        rows = self.read(data)
        self.assertEqual(rows[1][0], "blocked")
        self.assertEqual(rows[1][1], "")

    def test_04_files_menu_opens_read_only_plain_text_preview(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        menu = explorer.split("fn show_menu(self: &Rc<Self>)", 1)[1]
        menu = menu.split("fn start(self: &Rc<Self>", 1)[0]
        self.assertIn('("Preview archive extraction", 14)', menu)
        self.assertIn("14 => me.archive_preview_selection()", menu)
        self.assertNotIn("ARCHIVE_PREVIEW_ENV", menu)
        self.assertIn("if !trash {", menu)
        ui = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        ui = ui.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        self.assertIn("ArchiveExtractPreview::for_selection", ui)
        self.assertIn("preview.select(", ui)
        self.assertIn("set_use_markup(false)", ui)
        model = (SRC / "files_tabs_archive.rs").read_text(encoding="utf-8")
        model = model.split("pub const ARCHIVE_PREVIEW_ENV", 1)[1]
        model = model.split("#[cfg(test)]", 1)[0]
        self.assertIn(".plan_archive_extract(", model)
        self.assertIn("plan.evaluate(", model)
        for text in (ui, model):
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
