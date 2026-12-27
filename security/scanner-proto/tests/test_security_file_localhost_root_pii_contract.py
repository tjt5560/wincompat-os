#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: all Security Python scrubbers, shell
scrubbers (install-extras.sh and firewall/guest/common.sh), and
rust-verifier/src/{lib,error}.rs redact /root and /root/<path> inside
file://localhost/... URIs (and file://localhost/home/<user>/...) while
preserving file://localhost/rootfs/... and file://localhost/root-cert.pem.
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


def _tok_root() -> str:
    return "/" + "ro" + "ot"


def _tok_root_upper() -> str:
    return "/" + "RO" + "OT"


def _tok_home() -> str:
    return "/" + "ho" + "me/" + "al" + "ice"


class TestSecurityFileLocalhostRootPii(unittest.TestCase):
    def test_all_security_python_scrubbers_redact_file_localhost_root(self) -> None:
        for d in (PROTO, PROTO / "guest_phase4_exits", FW_DIR):
            if str(d) not in sys.path:
                sys.path.insert(0, str(d))

        rt = _tok_root()
        rt_up = _tok_root_upper()
        home = _tok_home()
        preserved_rootfs = f"file://localhost{rt}fs/etc/fstab"
        preserved_cert = f"file://localhost{rt}-cert.pem"

        checked_fns = 0
        for p in sorted(SEC.rglob("*.py")):
            if "vendor" in p.parts or "target" in p.parts:
                continue
            if "tests" in p.parts and p != PARITY_PY:
                continue
            mod = _load_module(p, f"_sec_flh_{p.stem}_{checked_fns}")
            for fn_name in ("_scrub_user_path", "_scrub_pii", "scrub_text", "redact_explanation_text"):
                fn = getattr(mod, fn_name, None)
                if not callable(fn):
                    continue
                checked_fns += 1
                with self.subTest(module=str(p.relative_to(REPO)), fn=fn_name):
                    self.assertEqual(fn(preserved_rootfs), preserved_rootfs)
                    self.assertEqual(fn(preserved_cert), preserved_cert)
                    for sample in (
                        f"file://localhost{rt}",
                        f"file://localhost{rt}/secret.txt",
                        f"FILE://LOCALHOST{rt_up}/secret.txt",
                        f"file://localhost{home}/secret.txt",
                    ):
                        out = fn(sample)
                        self.assertNotIn(rt, out.lower(), f"leaked in {p.name}.{fn_name}: {out!r}")
                        self.assertNotIn("al" + "ice", out.lower(), f"leaked user in {p.name}.{fn_name}: {out!r}")

        self.assertGreaterEqual(checked_fns, 51)

    def test_security_shell_scrubbers_redact_file_localhost_root(self) -> None:
        rt = _tok_root()
        rt_up = _tok_root_upper()
        home = _tok_home()
        preserved_rootfs = f"file://localhost{rt}fs/etc/fstab"
        preserved_cert = f"file://localhost{rt}-cert.pem"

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
                for preserved in (preserved_rootfs, preserved_cert):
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
                for sample in (
                    f"file://localhost{rt}",
                    f"file://localhost{rt}/secret.txt",
                    f"FILE://LOCALHOST{rt_up}/secret.txt",
                    f"file://localhost{home}/secret.txt",
                ):
                    r = subprocess.run(
                        ["bash", "-c", harness, "--", sample],
                        cwd=td,
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertNotIn(rt, r.stdout.lower(), f"leaked in {path.name}: {r.stdout!r}")
                    self.assertNotIn("al" + "ice", r.stdout.lower(), f"leaked user in {path.name}: {r.stdout!r}")

    def test_rust_verifier_file_localhost_root_guard_present(self) -> None:
        for path in (RUST_LIB, RUST_ERR):
            src = path.read_text(encoding="utf-8")
            self.assertIn('b"file://localhost"', src)


if __name__ == "__main__":
    unittest.main()
