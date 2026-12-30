#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Doc test for docs/compat/GUI_EDITOR_WINDOW_PATH.md and the Notepad2 pin in compat/apps/candidates.toml.

Always checks the pin's shape, that the candidate stays out of the guest corpus, and that the note's
per-DLL table adds up. When the pinned download is cached (git-ignored), it also checks both pins and
compares the note's numbers with a live `wcos-peload --coverage --json` run.
"""

import hashlib
import json
import pathlib
import re
import subprocess
import tempfile
import tomllib
import unittest
import zipfile

REPO = pathlib.Path(__file__).resolve().parents[3]
CANDIDATES = REPO / "compat" / "apps" / "candidates.toml"
CORPUS = REPO / "compat" / "apps" / "corpus.toml"
DOC = REPO / "docs" / "compat" / "GUI_EDITOR_WINDOW_PATH.md"
SRC = REPO / "compat" / "peloader" / "src"
CALLED_OUT = ("USER32.dll", "GDI32.dll", "COMCTL32.dll", "COMDLG32.dll")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _candidate() -> dict:
    data = tomllib.loads(CANDIDATES.read_text(encoding="utf-8"))
    entries = data.get("candidate", [])
    match = [e for e in entries if e.get("id") == "notepad2-x64-4.2.25"]
    assert len(match) == 1, "notepad2 candidate missing or duplicated"
    return match[0]


def _doc_table() -> dict[str, tuple[int, int, int]]:
    text = DOC.read_text(encoding="utf-8")
    section = text.split("## Notepad2 unresolved imports by DLL", 1)[1].split("\n## ", 1)[0]
    rows: dict[str, tuple[int, int, int]] = {}
    for line in section.splitlines():
        m = re.match(r"^\| (\*\*)?([A-Za-z0-9_.]+?)(\*\*)? \| (\*\*)?(\d+)(\*\*)? \| (\*\*)?(\d+)(\*\*)? \| (\*\*)?(\d+)(\*\*)? \|$", line)
        if m:
            rows[m.group(2)] = (int(m.group(5)), int(m.group(8)), int(m.group(11)))
    return rows


class Notepad2PinAndGuiWindowPathDocContract(unittest.TestCase):
    def test_pin_shape_and_official_source(self) -> None:
        c = _candidate()
        self.assertEqual(c["url"], "https://www.flos-freeware.ch/zip/notepad2_4.2.25_x64.zip")
        self.assertTrue(c["release_page"].startswith("https://www.flos-freeware.ch/"))
        self.assertRegex(c["sha256"], HEX64)
        self.assertRegex(c["member_sha256"], HEX64)
        self.assertEqual((c["archive"], c["member"], c["kind"], c["arch"]), ("zip", "Notepad2.exe", "gui", "x64"))
        self.assertIn("BSD-3-Clause", c["license"])
        self.assertTrue(c["cache_file"].startswith("kernel/boot/work/app-cache/"))
        self.assertIn("SPDX-License-Identifier: MPL-2.0", CANDIDATES.read_text(encoding="utf-8").splitlines()[0])

    def test_candidate_stays_out_of_guest_corpus(self) -> None:
        corpus = tomllib.loads(CORPUS.read_text(encoding="utf-8"))
        ids = {e.get("id") for kind in corpus.values() if isinstance(kind, list) for e in kind}
        self.assertNotIn("notepad2-x64-4.2.25", ids)
        self.assertNotIn("Notepad2.exe", CORPUS.read_text(encoding="utf-8"))

    def test_doc_table_adds_up_and_calls_out_ui_dlls(self) -> None:
        rows = _doc_table()
        total = rows.pop("Total")
        self.assertEqual(len(rows), 12)
        for name, (n, impl, miss) in rows.items():
            self.assertEqual(n, impl + miss, name)
        self.assertEqual(total, (506, 88, 418))
        self.assertEqual(tuple(sum(r[i] for r in rows.values()) for i in range(3)), total)
        text = DOC.read_text(encoding="utf-8")
        for dll in CALLED_OUT:
            self.assertIn(f"| **{dll}** |", text)
        self.assertIn("## Recommendation", text)
        self.assertIn("**Use Wine's Wayland driver (A)", text)
        self.assertIn("load failed: 418 unresolved import(s)", text)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
        for banned in ("/home/", "/workspace/"):
            self.assertNotIn(banned, text)

    def test_live_pins_and_coverage_when_cached(self) -> None:
        c = _candidate()
        cached = REPO / c["cache_file"]
        if not cached.is_file():
            self.skipTest("pinned Notepad2 download is not cached on this host")
        self.assertEqual(hashlib.sha256(cached.read_bytes()).hexdigest(), c["sha256"])
        with tempfile.TemporaryDirectory(prefix="wcos-notepad2-") as td:
            work = pathlib.Path(td)
            exe = work / "Notepad2.exe"
            with zipfile.ZipFile(cached) as zf:
                exe.write_bytes(zf.read(c["member"]))
            self.assertEqual(hashlib.sha256(exe.read_bytes()).hexdigest(), c["member_sha256"])
            self.assertEqual(exe.stat().st_size, c["member_size"])
            peload = work / "wcos-peload"
            subprocess.run(
                ["gcc", "-O2", "-std=c11", f"-I{SRC}", "-o", str(peload),
                 *(str(SRC / s) for s in ("pe.c", "loader.c", "win32.c", "main.c"))],
                check=True, capture_output=True, text=True, timeout=600,
            )
            cov = json.loads(subprocess.run([str(peload), "--coverage", "--json", str(exe)], check=True,
                                            capture_output=True, text=True, timeout=60).stdout)
            run = subprocess.run([str(peload), "--run", str(exe)], capture_output=True, text=True, timeout=60)
        self.assertEqual(cov["subsystem"], "windows-gui")
        self.assertTrue(cov["is64"])
        self.assertEqual(cov["delay_imports"]["total"], 0)
        live = {d["name"]: d["functions"] for d in cov["imports"]["dlls"]}
        rows = _doc_table()
        rows.pop("Total")
        self.assertEqual(set(live), set(rows))
        for name, (n, impl, _miss) in rows.items():
            self.assertEqual(len(live[name]), n, name)
        if cov["coverage"]["resolver_exports"] == 387:
            for name, (_n, impl, _miss) in rows.items():
                self.assertEqual(sum(1 for f in live[name] if f.get("implemented")), impl, name)
            self.assertEqual(run.returncode, 2)
            self.assertIn("load failed: 418 unresolved import(s)", run.stderr + run.stdout)
        else:
            # The loader has grown; implemented counts may only go up.
            for name, (_n, impl, _miss) in rows.items():
                self.assertGreaterEqual(sum(1 for f in live[name] if f.get("implemented")), impl, name)


if __name__ == "__main__":
    unittest.main()
