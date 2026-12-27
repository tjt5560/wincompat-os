#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: security/firewall/{fw_policy,wcos_fw}.py,
security/rust-verifier/tools/stub_vendored_crate.py, and
security/firewall/guest/common.sh redact punctuation-terminated bare /root
(/root., (/root), [/root], /root], /root , /ROOT/<subpath>) while preserving
/rootfs, /rootfs/..., and /root-cert.pem.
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
FW_DIR = REPO / "security" / "firewall"
FW_POLICY = FW_DIR / "fw_policy.py"
WCOS_FW = FW_DIR / "wcos_fw.py"
COMMON_SH = FW_DIR / "guest" / "common.sh"
STUB_CRATE = REPO / "security" / "rust-verifier" / "tools" / "stub_vendored_crate.py"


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


def _tok_win() -> str:
    return "C:\\" + "Us" + "ers\\" + "al" + "ice"


class TestFirewallAndStubVendoredCrateRootPunctPii(unittest.TestCase):
    def test_python_scrubbers_redact_period_root_and_preserve_rootfs(self) -> None:
        if str(FW_DIR) not in sys.path:
            sys.path.insert(0, str(FW_DIR))

        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/fstab"
        rootcert = rt + "-cert.pem"

        targets = [
            (FW_POLICY, "_scrub_user_path"),
            (WCOS_FW, "_scrub_user_path"),
            (STUB_CRATE, "_scrub_pii"),
        ]
        for path, fn_name in targets:
            mod = _load_module(path, f"_fw_root_punct_{path.stem}")
            scrub = getattr(mod, fn_name)
            with self.subTest(module=str(path.relative_to(REPO))):
                self.assertEqual(scrub(rootfs), rootfs)
                self.assertEqual(scrub(rootcert), rootcert)
                for sample in (
                    f"err {rt}",
                    f"err {rt}.",
                    f"err {rt} done",
                    f"({rt})",
                    f"[{rt}]",
                    f"{rt}]",
                    f"err {rt_up}/secret.key",
                    f"err {_tok_home()}/doc.txt",
                    f"err {_tok_win()}\\doc.txt",
                ):
                    out = scrub(sample)
                    self.assertNotIn(rt, out.lower(), f"leaked in {path.name}: {out!r}")
                    self.assertNotIn("al" + "ice", out.lower(), f"leaked user in {path.name}: {out!r}")

    def test_firewall_guest_common_sh_redacts_period_and_bracket_root(self) -> None:
        self.assertTrue(COMMON_SH.is_file())
        syn = subprocess.run(
            ["bash", "-n", str(COMMON_SH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syn.returncode, 0, syn.stderr)

        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/fstab"
        rootcert = rt + "-cert.pem"

        src = COMMON_SH.read_text(encoding="utf-8")
        harness = (
            "set -euo pipefail\n"
            + src[src.index("_fw_scrub_path()"):src.index("_fw_reject_unsafe_path()")]
            + '\n_fw_scrub_path "$1"\n'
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

            for sample in (
                f"{rt}",
                f"err {rt}.",
                f"err {rt} done",
                f"({rt})",
                f"[{rt}]",
                f"err {rt}]",
                f"err {rt_up}/secret.key",
                f"err {_tok_home()}/doc.txt",
                f"err {_tok_win()}\\doc.txt",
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
                self.assertNotIn(rt, r.stdout.lower(), f"leaked in common.sh: {r.stdout!r}")
                self.assertNotIn("al" + "ice", r.stdout.lower(), f"leaked user: {r.stdout!r}")


if __name__ == "__main__":
    unittest.main()
