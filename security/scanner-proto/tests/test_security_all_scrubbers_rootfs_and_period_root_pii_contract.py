#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: all Security Python scrubbers and
install-extras.sh preserve /rootfs and /root-cert.pem while redacting
period-, space-, and bracket-terminated bare /root and case-insensitive
/ROOT/<subpath> tokens.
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
PROTO = REPO / "security" / "scanner-proto"
INSTALL_EXTRAS = PROTO / "install-extras.sh"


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


class TestAllSecurityScrubbersRootfsAndPeriodRootPii(unittest.TestCase):
    def test_all_45_python_scrubbers_preserve_rootfs_and_redact_period_root(self) -> None:
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        exits_dir = PROTO / "guest_phase4_exits"
        if str(exits_dir) not in sys.path:
            sys.path.insert(0, str(exits_dir))

        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/fstab"
        rootcert = rt + "-cert.pem"

        checked = 0
        for p in sorted(PROTO.rglob("*.py")):
            if "tests" in p.parts:
                continue
            mod = _load_module(p, f"_sec_all_scrub_{p.stem}")
            scrub = getattr(mod, "_scrub_user_path", None)
            if scrub is None:
                continue
            checked += 1
            with self.subTest(module=str(p.relative_to(REPO))):
                self.assertEqual(scrub(rootfs), rootfs)
                self.assertEqual(scrub(rootcert), rootcert)
                for sample in (
                    f"err {rt}",
                    f"err {rt}.",
                    f"err {rt} done",
                    f"({rt})",
                    f"[{rt}]",
                    f"err {rt_up}/secret.key",
                    f"err {_tok_home()}/doc.txt",
                    f"err {_tok_win()}\\doc.txt",
                ):
                    out = scrub(sample)
                    self.assertNotIn(rt, out.lower(), f"leaked in {p.name}: {out!r}")
                    self.assertNotIn("al" + "ice", out.lower(), f"leaked user in {p.name}: {out!r}")

        self.assertGreaterEqual(checked, 45)

    def test_secondary_scrubbers_preserve_rootfs_and_redact_period_root(self) -> None:
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/os-release"
        rootcert = rt + "-cert.pem"

        ar = _load_module(PROTO / "app_receipts.py", "_sec_all_scrub_app_receipts_sec")
        self.assertEqual(ar.scrub_text(rootfs), rootfs)
        self.assertEqual(ar.scrub_text(rootcert), rootcert)
        for sample in (f"see {rt}.", f"see {rt} ok", f"see {rt_up}/bin/tool"):
            self.assertNotIn(rt, ar.scrub_text(sample).lower())

        scs = _load_module(PROTO / "security_center_status.py", "_sec_all_scrub_scs_sec")
        self.assertEqual(scs.redact_explanation_text(rootfs), rootfs)
        self.assertEqual(scs.redact_explanation_text(rootcert), rootcert)
        for sample in (f"see {rt}.", f"see {rt} ok", f"see {rt_up}/bin/tool"):
            self.assertNotIn(rt, scs.redact_explanation_text(sample).lower())

    def test_install_extras_sh_scrub_path_and_cli_negative_contract(self) -> None:
        self.assertTrue(INSTALL_EXTRAS.is_file())
        syn = subprocess.run(
            ["bash", "-n", str(INSTALL_EXTRAS)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syn.returncode, 0, syn.stderr)

        rt = _tok_root()
        rt_up = _tok_root_upper()
        rootfs = rt + "fs/etc/fstab"
        rootcert = rt + "-cert.pem"

        # Extract _find_sed and _scrub_path from install-extras.sh and test directly
        src = INSTALL_EXTRAS.read_text(encoding="utf-8")
        harness = (
            "set -euo pipefail\n"
            + src[src.index("_find_sed()"):src.index("_reject_unsafe_path()")]
            + '\n_scrub_path "$1"\n'
        )

        with tempfile.TemporaryDirectory() as td:
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env["HOME"] = "/nonexistent"
            # Preserved tokens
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

            # Redacted tokens
            for sample in (
                f"{rt}",
                f"bad {rt} arg",
                f"bad {rt}.",
                f"bad ({rt})",
                f"bad [{rt}]",
                f"bad {rt_up}/secret.key",
                f"bad {_tok_home()}/doc.txt",
                f"bad {_tok_win()}\\doc.txt",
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
                self.assertNotIn(rt, r.stdout.lower(), f"leaked in install-extras.sh: {r.stdout!r}")
                self.assertNotIn("al" + "ice", r.stdout.lower(), f"leaked user: {r.stdout!r}")

            # Live CLI negative check: unknown option carrying /ROOT/... and /root.
            r_cli = subprocess.run(
                ["bash", str(INSTALL_EXTRAS), td, f"--opt={rt_up}/secret.key"],
                cwd=td,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_cli.returncode, 2)
            self.assertNotIn(rt, r_cli.stderr.lower(), r_cli.stderr)


if __name__ == "__main__":
    unittest.main()
