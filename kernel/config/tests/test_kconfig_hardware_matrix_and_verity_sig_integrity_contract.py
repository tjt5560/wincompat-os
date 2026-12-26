#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Kconfig, HARDWARE_DRIVER_MATRIX.md parity, deterministic merge,
and check_verity_sig.py integrity contract in a clean non-.git archive.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CFG_DIR = REPO / "kernel" / "config"
MATRIX_DOC = REPO / "docs" / "kernel" / "HARDWARE_DRIVER_MATRIX.md"

SYM_SET = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
SYM_UNSET = re.compile(r"^#\s*(CONFIG_[A-Z0-9_]+)\s+is not set$")


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


def _parse_kconfig(path: Path) -> tuple[dict[str, str], list[tuple[int, str]]]:
    syms: dict[str, str] = {}
    dups: list[tuple[int, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        m = SYM_SET.match(s)
        if m:
            k, v = m.group(1), m.group(2)
            if k in syms:
                dups.append((lineno, k))
            syms[k] = v
            continue
        m2 = SYM_UNSET.match(s)
        if m2:
            k, v = m2.group(1), "n"
            if k in syms:
                dups.append((lineno, k))
            syms[k] = v
    return syms, dups


class TestKconfigHardwareMatrixAndVeritySigIntegrity(unittest.TestCase):
    def test_spdx_zero_duplicates_and_gpu_hardware_parity(self) -> None:
        base = CFG_DIR / "wcos.config"
        gpu_legacy = CFG_DIR / "gpu-hardware.config"
        frags = sorted((CFG_DIR / "hardware").glob("*.config"))
        self.assertEqual(len(frags), 8)

        for p in (base, gpu_legacy, *frags, CFG_DIR / "merge_hardware_config.py", CFG_DIR / "check_verity_sig.py"):
            self.assertIn("SPDX-License-Identifier: MPL-2.0", p.read_text(encoding="utf-8")[:300], str(p))

        base_syms, base_dups = _parse_kconfig(base)
        self.assertEqual(base_dups, [], f"duplicate symbols in wcos.config: {base_dups}")

        merged = dict(base_syms)
        seen_frag: dict[str, tuple[str, str]] = {}
        for f in frags:
            syms, dups = _parse_kconfig(f)
            self.assertEqual(dups, [], f"duplicate symbols in {f.name}: {dups}")
            for k, v in syms.items():
                if k in seen_frag:
                    self.assertEqual(seen_frag[k][1], v, f"conflict {k}: {seen_frag[k][0]} vs {f.name}")
                if k in base_syms:
                    self.assertEqual(base_syms[k], v, f"conflict {k}: wcos.config vs {f.name}")
                seen_frag[k] = (f.name, v)
                merged[k] = v

        gpu_syms, gpu_dups = _parse_kconfig(gpu_legacy)
        self.assertEqual(gpu_dups, [], f"duplicate symbols in gpu-hardware.config: {gpu_dups}")
        for k, v in gpu_syms.items():
            if k in merged:
                self.assertEqual(merged[k], v, f"gpu-hardware.config conflicts with merged on {k}")

    def test_matrix_doc_parity_deterministic_merge_and_verity_sig_in_clean_archive(self) -> None:
        matrix_txt = MATRIX_DOC.read_text(encoding="utf-8")
        doc_frags = sorted(set(re.findall(r"\b[0-9]{2}-[a-z0-9-]+\.config\b", matrix_txt)))
        actual_frags = sorted(p.name for p in (CFG_DIR / "hardware").glob("*.config"))
        self.assertEqual(doc_frags, actual_frags, "HARDWARE_DRIVER_MATRIX.md fragment list drift")

        doc_syms = sorted(set(re.findall(r"\bCONFIG_[A-Z0-9_]+\b", matrix_txt)))
        self.assertGreaterEqual(len(doc_syms), 10)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            (arch / "kernel" / "config" / "hardware").mkdir(parents=True)
            self.assertFalse((arch / ".git").exists())

            for name in ("wcos.config", "merge_hardware_config.py", "check_verity_sig.py"):
                shutil.copy2(CFG_DIR / name, arch / "kernel" / "config" / name)
            for f in (CFG_DIR / "hardware").glob("*.config"):
                shutil.copy2(f, arch / "kernel" / "config" / "hardware" / f.name)

            merge_py = arch / "kernel" / "config" / "merge_hardware_config.py"
            verity_py = arch / "kernel" / "config" / "check_verity_sig.py"
            base_cfg = arch / "kernel" / "config" / "wcos.config"
            hw_dir = arch / "kernel" / "config" / "hardware"

            m1 = root / "merged1.config"
            m2 = root / "merged2.config"
            for out in (m1, m2):
                r = subprocess.run(
                    [sys.executable, str(merge_py), "--merge",
                     "--base", str(base_cfg), "--hardware-dir", str(hw_dir), "--out", str(out)],
                    capture_output=True, text=True, env=_clean_env(), timeout=20,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            h1 = hashlib.sha256(m1.read_bytes()).hexdigest()
            h2 = hashlib.sha256(m2.read_bytes()).hexdigest()
            self.assertEqual(h1, h2, "merge_hardware_config.py --merge is non-deterministic")

            merged_syms, merged_dups = _parse_kconfig(m1)
            self.assertEqual(merged_dups, [])
            for sym in doc_syms:
                self.assertIn(merged_syms.get(sym), ("y", "m"), f"matrix symbol {sym} missing/disabled")

            # Shipped configs pass check_verity_sig.py
            frag_paths = [str(p) for p in sorted(hw_dir.glob("*.config"))]
            rv_ok = subprocess.run(
                [sys.executable, str(verity_py), "--resolved", str(m1), str(base_cfg), *frag_paths],
                capture_output=True, text=True, env=_clean_env(), timeout=20,
            )
            self.assertEqual(rv_ok.returncode, 0, rv_ok.stdout + rv_ok.stderr)

            # Requesting verity sig without required dependencies fails closed
            bad_frag = root / "99-bad-verity.config"
            bad_frag.write_text("CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n", encoding="utf-8")
            rv_fail = subprocess.run(
                [sys.executable, str(verity_py), "--resolved", str(m1), str(base_cfg), str(bad_frag)],
                capture_output=True, text=True, env=_clean_env(), timeout=20,
            )
            self.assertNotEqual(rv_fail.returncode, 0, "expected check_verity_sig.py to fail closed")


if __name__ == "__main__":
    unittest.main()
