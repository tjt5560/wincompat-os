# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for locating and stripping Wine PE files during an image build."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "kernel/systemd-image/build-image.sh"
DIRS = {
    "x86_64-w64-mingw32": "usr/lib/x86_64-linux-gnu/wine/x86_64-windows",
    "i686-w64-mingw32": "usr/lib/i386-linux-gnu/wine/i386-windows",
}


class BuildImageWinePEPathsContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-wine-pe-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.stage = self.root / "staged root"
        self.stage.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.jsonl"
        self.template = self.root / "template"
        self.stub(self.bin / "sudo", """
import os, sys
os.execvp(sys.argv[1], sys.argv[1:])
""")
        for tc, rel in DIRS.items():
            d = self.stage / rel
            d.mkdir(parents=True)
            (d / "debug file.dll").write_text("debug", encoding="utf-8")
            (d / "clean.dll").write_text("clean", encoding="utf-8")
            self.stub(self.bin / f"{tc}-objdump", """
import sys
from pathlib import Path
if Path(sys.argv[-1]).read_text(encoding="utf-8") == "debug":
    print("  1 .debug_info")
else:
    print("  1 .text")
""")
            self.stub(self.bin / f"{tc}-strip", f"""
import json, sys
from pathlib import Path
with open({str(self.log)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps([{tc!r}] + sys.argv[1:]) + "\\n")
assert sys.argv[1] == "--strip-debug"
for name in sys.argv[2:]:
    Path(name).write_text("clean", encoding="utf-8")
""")
        self.stub(self.template, f"""
import json, os, sys
with open({str(self.log)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps(["template", os.environ.get("FORCE_WINE_TEMPLATE")] + sys.argv[1:]) + "\\n")
""")

    def stub(self, path, body):
        path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def run_block(self, wine="1"):
        text = BUILD.read_text(encoding="utf-8")
        ifs = re.search(r"^IFS=.*$", text, re.M)
        self.assertIsNotNone(ifs)
        start = text.index("# Wine variant only: strip debug info")
        end = text.index("# 4) root ext4", start)
        script = (
            "set -euo pipefail\n" + ifs.group(0) + "\n"
            + text[start:end]
            + '\nprintf "%s" "$IFS" | od -An -tx1\n'
        )
        env = {
            "PATH": str(self.bin) + os.pathsep + "/usr/bin:/bin",
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "DIR": str(self.stage),
            "WCOS_WINE": wine,
            "WCOS_WINE_TEMPLATE": "1",
            "WINE_TPL": str(self.template),
        }
        return subprocess.run(
            ["bash", "-c", script], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_strips_both_architectures_and_skips_clean_files(self):
        p = self.run_block()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        expected = [
            [tc, "--strip-debug", str(self.stage / rel / "debug file.dll")]
            for tc, rel in DIRS.items()
        ]
        expected.append(["template", "1", str(self.stage)])
        self.assertEqual(self.calls(), expected)
        # The original newline-and-tab IFS remains in effect after the block.
        self.assertEqual(p.stdout.splitlines()[-1].split(), ["0a", "09"])

        self.log.unlink()
        p = self.run_block()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.calls(), [["template", "0", str(self.stage)]])

    def test_missing_directory_stops_before_template(self):
        for rel in DIRS.values():
            with self.subTest(rel=rel):
                d = self.stage / rel
                saved = self.root / "saved"
                d.rename(saved)
                try:
                    if self.log.exists():
                        self.log.unlink()
                    p = self.run_block()
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(
                        f"missing Wine PE directory /{rel} in the staged rootfs", p.stdout
                    )
                    self.assertFalse(any(c[0] == "template" for c in self.calls()))
                finally:
                    saved.rename(d)

    def test_non_wine_build_leaves_files_unchanged(self):
        p = self.run_block(wine="0")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.calls(), [])
        for rel in DIRS.values():
            self.assertEqual((self.stage / rel / "debug file.dll").read_text(), "debug")


if __name__ == "__main__":
    unittest.main()
