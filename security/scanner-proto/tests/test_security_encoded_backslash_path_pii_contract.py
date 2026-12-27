#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: all Security Python scrubbers, shell
scrubbers (install-extras.sh and firewall/guest/common.sh), and
rust-verifier/src/{lib,error}.rs redact percent-encoded backslash
user-path forms (/home%5C<user>/x, /home%5c<user>/x,
%5Chome%5C<user>%5Cx, file:///%5Croot%5Csecret.txt,
/home%255C<user>/x) while preserving /rootfs, /root-cert.pem,
/%5Crootfs, and /rootfs%5Cetc unchanged.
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
    u = "al" + "ice"
    rt = "ro" + "ot"
    redacted_cases = [
        f"/{hm}%5C{u}/x",
        f"/{hm}%5c{u}/x",
        f"%5C{hm}%5C{u}%5Cx",
        f"file:///%5C{rt}%5Csecret.txt",
        f"/{hm}%255C{u}/x",
        f"/{rt}%5csecret.txt",
        f"/{rt}%5Csecret.txt",
        f"/{rt}%2fsecret.txt",
        f"/{rt}%2Fsecret.txt",
        f"/{rt}%255csecret.txt",
        f"/{rt}%252fsecret.txt",
    ]
    preserved_cases = [
        f"/{rt}fs",
        f"/{rt}-cert.pem",
        f"/%5C{rt}fs",
        f"/{rt}fs%5Cetc",
        f"/{rt}fs%5cetc",
    ]
    return redacted_cases, preserved_cases


class TestSecurityEncodedBackslashPathPii(unittest.TestCase):
    def test_all_security_python_scrubbers_redact_encoded_backslash_paths(self) -> None:
        for d in (PROTO, PROTO / "guest_phase4_exits", FW_DIR):
            if str(d) not in sys.path:
                sys.path.insert(0, str(d))

        redacted_cases, preserved_cases = _samples()
        user_tok = "al" + "ice"
        rt_tok = "/" + "ro" + "ot"

        checked_fns = 0
        for p in sorted(SEC.rglob("*.py")):
            if "vendor" in p.parts or "target" in p.parts:
                continue
            if "tests" in p.parts and p != PARITY_PY:
                continue
            mod = _load_module(p, f"_sec_bsl_{p.stem}_{checked_fns}")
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
                        self.assertNotIn("%5c" + "ro" + "ot", out.lower(), f"leaked bsl root in {p.name}.{fn_name}: {out!r}")
                        self.assertNotIn(rt_tok, out.lower(), f"leaked root in {p.name}.{fn_name}: {out!r}")
                        if "secret.txt" in sample:
                            self.assertNotIn("secret.txt", out.lower(), f"leaked trailing filename in {p.name}.{fn_name}: {out!r}")
                    mixed = f"{redacted_cases[3]} {preserved_cases[2]} {preserved_cases[3]}"
                    mixed_out = fn(mixed)
                    self.assertNotIn("%5c" + "ro" + "ot%5c", mixed_out.lower())
                    self.assertIn(preserved_cases[2], mixed_out)
                    self.assertIn(preserved_cases[3], mixed_out)

        self.assertGreaterEqual(checked_fns, 51)

    def test_security_shell_scrubbers_redact_encoded_backslash_paths(self) -> None:
        redacted_cases, preserved_cases = _samples()
        user_tok = "al" + "ice"
        rt_tok = "/" + "ro" + "ot"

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
                    self.assertNotIn("%5c" + "ro" + "ot", r.stdout.lower(), f"leaked bsl root in {path.name}: {r.stdout!r}")
                    self.assertNotIn(rt_tok, r.stdout.lower(), f"leaked root in {path.name}: {r.stdout!r}")
                    if "secret.txt" in sample:
                        self.assertNotIn("secret.txt", r.stdout.lower(), f"leaked trailing filename in {path.name}: {r.stdout!r}")

    def test_rust_verifier_encoded_backslash_scrub_present(self) -> None:
        self.assertIn("/%5Crootfs", RUST_LIB.read_text(encoding="utf-8"))
        self.assertIn("/%5Crootfs", RUST_ERR.read_text(encoding="utf-8"))
        self.assertIn("/root%255csecret.txt", RUST_LIB.read_text(encoding="utf-8"))
        self.assertIn("/root%255csecret.txt", RUST_ERR.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
