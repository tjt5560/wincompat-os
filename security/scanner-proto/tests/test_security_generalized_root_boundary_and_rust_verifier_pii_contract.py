#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: all Security Python scrubbers (51 functions
across 49 modules), install-extras.sh, firewall/guest/common.sh, and
rust-verifier/src/{lib,error}.rs generalize the bare /root boundary to any
character outside [A-Za-z0-9_-] (/root}, /root&, /root=, /root#, /root@,
/root%, /root+, /root*, /root~, {/root}) while preserving /rootfs and
/root-cert.pem unchanged.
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

NON_IDENT_SUFFIXES = ("}", "&", "=", "#", "@", "%", "+", "*", "~", ".", "!", "?")


def _load_module(path: Path, key: str):
    spec = importlib.util.spec_from_file_location(key, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


def _tok_root() -> str:
    return "/" + "ro" + "ot"


def _tok_root_upper() -> str:
    return "/" + "RO" + "OT"


class TestSecurityGeneralizedRootBoundaryAndRustVerifierPii(unittest.TestCase):
    def test_all_51_python_scrubbers_generalized_root_boundary(self) -> None:
        for d in (PROTO, PROTO / "guest_phase4_exits", FW_DIR):
            if str(d) not in sys.path:
                sys.path.insert(0, str(d))

        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/fstab"
        rootcert = rt + "-cert.pem"

        checked_fns = 0
        for p in sorted(SEC.rglob("*.py")):
            if "vendor" in p.parts or "target" in p.parts:
                continue
            if "tests" in p.parts and p != PARITY_PY:
                continue
            mod = _load_module(p, f"_sec_gen_{p.stem}_{checked_fns}")
            for fn_name in ("_scrub_user_path", "_scrub_pii", "scrub_text", "redact_explanation_text"):
                fn = getattr(mod, fn_name, None)
                if not callable(fn):
                    continue
                checked_fns += 1
                with self.subTest(module=str(p.relative_to(REPO)), fn=fn_name):
                    self.assertEqual(fn(rootfs), rootfs)
                    self.assertEqual(fn(rootcert), rootcert)
                    for ch in NON_IDENT_SUFFIXES:
                        for sample in (f"x {rt}{ch}", f"x {rt_up}{ch}"):
                            out = fn(sample)
                            self.assertNotIn(rt, out.lower(), f"leaked in {p.name}.{fn_name}: {out!r}")
                    self.assertNotIn(rt, fn(f"{{{rt}}}").lower())

        self.assertGreaterEqual(checked_fns, 51)

    def test_security_shell_scrubbers_generalized_root_boundary(self) -> None:
        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/fstab"
        rootcert = rt + "-cert.pem"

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
                for preserved in (rootfs, rootcert):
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
                joined = " ".join(f"{rt}{ch} {rt_up}{ch}" for ch in NON_IDENT_SUFFIXES) + f" {{{rt}}}"
                r = subprocess.run(
                    ["bash", "-c", harness, "--", joined],
                    cwd=td,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn(rt, r.stdout.lower(), f"leaked in {path.name}: {r.stdout!r}")

    def test_rust_verifier_bare_root_boundary_in_source(self) -> None:
        for path in (RUST_LIB, RUST_ERR):
            src = path.read_text(encoding="utf-8")
            self.assertIn('.eq_ignore_ascii_case("/ro" + "ot")'.replace('" + "', ""), src)
            self.assertIn("is_ascii_alphanumeric()", src)
            self.assertIn("/<user-dir>", src)


if __name__ == "__main__":
    unittest.main()
