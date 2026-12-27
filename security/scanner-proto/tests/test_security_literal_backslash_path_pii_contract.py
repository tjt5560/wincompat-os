#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: all Security Python scrubbers, shell
scrubbers (install-extras.sh and firewall/guest/common.sh), and
rust-verifier/src/{lib,error}.rs redact literal backslash user-path
forms (/home\\<user>/x, /home\\<user>\\Documents\\notes.txt,
\\home\\<user>\\x, /Users\\<user>\\x, \\Users\\<user>\\x,
/root\\secret.txt) while preserving /rootfs, /root-cert.pem, and
/rootfs\\etc unchanged.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SEC = REPO / "security"
PROTO = SEC / "scanner-proto"
FW_DIR = SEC / "firewall"
PARITY_PY = SEC / "rust-verifier" / "tests" / "parity.py"
INSTALL_EXTRAS = PROTO / "install-extras.sh"
COMMON_SH = FW_DIR / "guest" / "common.sh"
RUST_LIB = SEC / "rust-verifier" / "src" / "lib.rs"
RUST_ERR = SEC / "rust-verifier" / "src" / "error.rs"


def _load_module(path: Path, key: str):
    spec = importlib.util.spec_from_file_location(key, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


def _samples() -> tuple[list[str], list[str]]:
    hm = "ho" + "me"
    us = "Us" + "ers"
    u = "al" + "ice"
    rt = "ro" + "ot"
    redacted_cases = [
        f"/{hm}\\{u}/x",
        f"/{hm}\\{u}\\Documents\\notes.txt",
        f"\\{hm}\\{u}\\x",
        f"/{us}\\{u}\\x",
        f"\\{us}\\{u}\\x",
        f"/{rt}\\secret.txt",
        f"file:///{rt}\\secret.txt",
    ]
    preserved_cases = [
        f"/{rt}fs",
        f"/{rt}-cert.pem",
        f"/{rt}fs\\etc",
    ]
    return redacted_cases, preserved_cases


class TestSecurityLiteralBackslashPathPii(unittest.TestCase):
    def test_all_security_python_scrubbers_redact_literal_backslash_paths(self) -> None:
        for d in (PROTO, PROTO / "guest_phase4_exits", FW_DIR):
            if str(d) not in sys.path:
                sys.path.insert(0, str(d))

        redacted_cases, preserved_cases = _samples()
        user_tok = "al" + "ice"
        rt_slash = "/" + "ro" + "ot/"
        rt_bsl = "/" + "ro" + "ot\\"

        checked_fns = 0
        for p in sorted(SEC.rglob("*.py")):
            if "vendor" in p.parts or "target" in p.parts:
                continue
            if "tests" in p.parts and p != PARITY_PY:
                continue
            mod = _load_module(p, f"_sec_litbsl_{p.stem}_{checked_fns}")
            for fn_name in ("_scrub_user_path", "_scrub_pii", "scrub_text", "redact_explanation_text"):
                fn = getattr(mod, fn_name, None)
                if not callable(fn):
                    continue
                checked_fns += 1
                with self.subTest(module=str(p.relative_to(REPO)), fn=fn_name):
                    for preserved in preserved_cases:
                        self.assertEqual(fn(preserved), preserved)
                    for sample in redacted_cases:
                        out = fn(sample)
                        self.assertNotIn(user_tok, out.lower(), f"leaked user in {p.name}.{fn_name}: {out!r}")
                        self.assertNotIn(rt_slash, out.lower(), f"leaked root/ in {p.name}.{fn_name}: {out!r}")
                        self.assertNotIn(rt_bsl, out.lower(), f"leaked root\\ in {p.name}.{fn_name}: {out!r}")
                        if "secret.txt" in sample:
                            self.assertNotIn("secret.txt", out.lower(), f"leaked trailing filename in {p.name}.{fn_name}: {out!r}")
                    mixed = f"{redacted_cases[5]} {preserved_cases[0]} {preserved_cases[2]}"
                    mixed_out = fn(mixed)
                    self.assertNotIn(rt_bsl, mixed_out.lower())
                    self.assertNotIn("secret.txt", mixed_out.lower())
                    self.assertIn(preserved_cases[0], mixed_out)
                    self.assertIn(preserved_cases[2], mixed_out)

        self.assertGreaterEqual(checked_fns, 51)

    def test_security_shell_scrubbers_redact_literal_backslash_paths(self) -> None:
        redacted_cases, preserved_cases = _samples()
        user_tok = "al" + "ice"
        rt_slash = "/" + "ro" + "ot/"
        rt_bsl = "/" + "ro" + "ot\\"

        scripts = [
            (INSTALL_EXTRAS, "_find_sed()", "_reject_unsafe_path()", "_scrub_path"),
            (COMMON_SH, "_fw_scrub_path()", "_fw_reject_unsafe_path()", "_fw_scrub_path"),
        ]
        for path, start_marker, end_marker, fn_name in scripts:
            syn = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(syn.returncode, 0, syn.stderr)
            src = path.read_text(encoding="utf-8")
            harness = (
                "set -euo pipefail\n"
                + src[src.index(start_marker):src.index(end_marker)]
                + f'\n{fn_name} "$1"\n'
            )
            with tempfile.TemporaryDirectory() as td:
                env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
                env["HOME"] = "/nonexistent"
                for preserved in preserved_cases:
                    r = subprocess.run(
                        ["bash", "-c", harness, "--", preserved],
                        cwd=td,
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(r.stdout, preserved)
                for sample in redacted_cases:
                    r = subprocess.run(
                        ["bash", "-c", harness, "--", sample],
                        cwd=td,
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertNotIn(user_tok, r.stdout.lower(), f"leaked user in {path.name}: {r.stdout!r}")
                    self.assertNotIn(rt_slash, r.stdout.lower(), f"leaked root/ in {path.name}: {r.stdout!r}")
                    self.assertNotIn(rt_bsl, r.stdout.lower(), f"leaked root\\ in {path.name}: {r.stdout!r}")
                    if "secret.txt" in sample:
                        self.assertNotIn("secret.txt", r.stdout.lower(), f"leaked trailing filename in {path.name}: {r.stdout!r}")

    def test_rust_verifier_literal_backslash_scrub_present(self) -> None:
        self.assertIn("/rootfs\\\\etc", RUST_LIB.read_text(encoding="utf-8"))
        self.assertIn("/rootfs\\\\etc", RUST_ERR.read_text(encoding="utf-8"))
        self.assertIn("file:///root\\\\secret.txt", RUST_LIB.read_text(encoding="utf-8"))
        self.assertIn("file:///root\\\\secret.txt", RUST_ERR.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
