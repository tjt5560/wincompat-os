#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""rust_check.py exempts one prototype by exact path, and only until shell product code exists. Needs no cargo."""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import rust_check  # noqa: E402

PROTO = "shell/spike/gtk-rs/Cargo.toml"


class Exemption(unittest.TestCase):
    def split(self, *names):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for n in names:
                (root / n).parent.mkdir(parents=True, exist_ok=True)
                (root / n).write_text("")
            return [[m.relative_to(root).as_posix() for m in part]
                    for part in rust_check.split_exempt(root, rust_check.find_manifests(root))]

    def test_only_the_named_prototype_is_exempt(self):
        others = ["security/rust-verifier/Cargo.toml", "shell/spike/gtk-rs/sub/Cargo.toml",
                  "shell/spike/gtk-rs2/Cargo.toml", "shell/spike/other/Cargo.toml", "x/shell/spike/gtk-rs/Cargo.toml"]
        checked, exempt = self.split(PROTO, *others)
        self.assertEqual((sorted(checked), exempt), (sorted(others), [PROTO]))

    def test_product_code_ends_the_exemption(self):
        checked, exempt = self.split(PROTO, "shell/native/Cargo.toml")
        self.assertEqual((sorted(checked), exempt), (["shell/native/Cargo.toml", PROTO], []))


if __name__ == "__main__":
    unittest.main()
