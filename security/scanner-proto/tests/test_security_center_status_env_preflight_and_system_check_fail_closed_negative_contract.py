#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for
security_center_status.py, security_env_preflight.py, and security_system_check.py.

Standalone executable (0755, zero PYTHONPATH, HOME=/nonexistent, temp dirs only).
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
CENTER_STATUS_PY = PROTO / "security_center_status.py"
ENV_PREFLIGHT_PY = PROTO / "security_env_preflight.py"
SYS_CHECK_PY = PROTO / "security_system_check.py"


def _load_mod(name: str, path: Path):
    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.pop("PYTHONPATH", None)
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class SecurityCenterStatusFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_center_status_neg_contract", CENTER_STATUS_PY)

    def test_protection_definitions_quarantine_and_cli_fail_closed(self) -> None:
        m = self.mod
        # Case-insensitive user-path scrubbing
        self.assertNotIn("alice", m._scrub_user_path("/users/" + "alice/status.json"))
        self.assertNotIn("bob", m._scrub_user_path("c:\\users\\" + "bob\\status.json"))

        # Boolean recent_limit rejected
        with self.assertRaises(ValueError):
            m.summarize_quarantine(None, recent_limit=True)

        with tempfile.TemporaryDirectory(prefix="wcos-center-neg-") as td:
            root = Path(td)
            good_dir = root / "real"
            good_dir.mkdir()
            sym_dir = root / "sym-dir"
            sym_dir.symlink_to(good_dir)

            # Malformed, duplicate-key, NaN, and symlink broker status -> fail closed
            dup_json = root / "dup.json"
            dup_json.write_text('{"state": "ready", "state": "ready"}', encoding="utf-8")
            nan_json = root / "nan.json"
            nan_json.write_text('{"state": NaN}', encoding="utf-8")
            arr_json = root / "arr.json"
            arr_json.write_text("[]", encoding="utf-8")
            sym_json = root / "sym.json"
            sym_json.symlink_to(dup_json)
            for p in (dup_json, nan_json, arr_json, sym_json, root / "missing.json"):
                res = m.summarize_protection(broker_status_path=str(p))
                self.assertTrue(res["degraded"])
                self.assertEqual(res["state"], "unavailable")

            # summarize_definitions rejects symlink, traversal, /proc
            for bad_defs in (str(sym_dir), str(good_dir / ".." / "real"), "/proc/self"):
                dres = m.summarize_definitions(defs_dir=bad_defs, keys_dir=str(good_dir))
                self.assertEqual(dres["status"], "corrupt")
            for bad_keys in (str(sym_dir), str(good_dir / ".." / "real"), "/proc/self"):
                dres = m.summarize_definitions(defs_dir=str(good_dir), keys_dir=bad_keys)
                self.assertEqual(dres["status"], "corrupt")

            # summarize_quarantine rejects symlink, traversal, /proc
            for bad_q in (str(sym_dir), str(good_dir / ".." / "real"), "/proc/self"):
                qres = m.summarize_quarantine(bad_q)
                self.assertEqual(qres["status"], "corrupt")

            # CLI rejects out-of-range --recent-limit, symlink, /proc, and scrubs stderr
            for cli_args in (
                ["--recent-limit", "0"],
                ["--recent-limit", "101"],
                ["--broker-status", str(sym_json)],
                ["--defs-dir", "/proc/self"],
            ):
                cp = _run_cli(CENTER_STATUS_PY, cli_args)
                self.assertEqual(cp.returncode, 2)

            fake_trav = "/users/" + "carol/../status.json"
            cp_scrub = _run_cli(CENTER_STATUS_PY, ["--broker-status", fake_trav])
            self.assertEqual(cp_scrub.returncode, 2)
            self.assertNotIn("carol", cp_scrub.stderr)


class SecurityEnvPreflightFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_env_preflight_neg_contract", ENV_PREFLIGHT_PY)

    def test_safe_path_write_and_cli_fail_closed(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-envpre-neg-") as td:
            root = Path(td)
            real_repo = root / "repo"
            real_repo.mkdir()
            sym_repo = root / "repo-link"
            sym_repo.symlink_to(real_repo)
            reg = root / "plainfile"
            reg.write_text("x", encoding="utf-8")
            sym_out = root / "out-link.json"
            sym_out.symlink_to(reg)
            dir_out = root / "out-dir"
            dir_out.mkdir()
            fifo = root / "pipe"
            os.mkfifo(fifo)

            # _check_safe_path rejects control chars, .., /proc, symlink, FIFO, non-dir ancestor
            for bad in (
                Path("a\x00b"),
                Path("a\x07b"),
                root / ".." / "x",
                Path("/proc/self"),
                sym_out,
                fifo,
                reg / "nested" / "leaf",
            ):
                with self.assertRaises(m.EnvPreflightError):
                    m._check_safe_path(bad, "test")

            # run_security_env_preflight rejects symlink and non-directory repo_root
            with self.assertRaises(m.EnvPreflightError):
                m.run_security_env_preflight(sym_repo)
            with self.assertRaises(m.EnvPreflightError):
                m.run_security_env_preflight(reg)

            # _atomic_write_0600_json rejects symlink, directory, missing parent dir
            with self.assertRaises(m.EnvPreflightError):
                m._atomic_write_0600_json(sym_out, {"ok": True})
            with self.assertRaises(m.EnvPreflightError):
                m._atomic_write_0600_json(dir_out, {"ok": True})
            with self.assertRaises(m.EnvPreflightError):
                m._atomic_write_0600_json(root / "missing-dir" / "out.json", {"ok": True})

            # CLI fails closed and scrubs user paths in stderr
            for cli_args in (
                ["--repo-root", str(sym_repo)],
                ["--repo-root", "/proc/self"],
                ["--repo-root", str(real_repo), "--out", str(sym_out)],
            ):
                cp = _run_cli(ENV_PREFLIGHT_PY, cli_args)
                self.assertEqual(cp.returncode, 2)
                self.assertIn("security-env-preflight:", cp.stderr)

            fake_repo = "/users/" + "dana/missing-repo"
            cp_scrub = _run_cli(ENV_PREFLIGHT_PY, ["--repo-root", fake_repo])
            self.assertEqual(cp_scrub.returncode, 2)
            self.assertNotIn("dana", cp_scrub.stderr)


class SecuritySystemCheckFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_sys_check_neg_contract", SYS_CHECK_PY)

    def test_safe_path_private_dir_and_cli_fail_closed(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-syscheck-neg-") as td:
            root = Path(td)
            reg = root / "plainfile"
            reg.write_text("x", encoding="utf-8")
            sym = root / "link"
            sym.symlink_to(reg)
            fifo = root / "pipe"
            os.mkfifo(fifo)

            # _validate_safe_path rejects control chars, .., /proc, symlink, FIFO, non-dir ancestor
            for bad in (
                "a\x00b",
                "a\x07b",
                str(root / ".." / "x"),
                "/proc/self",
                str(sym),
                str(fifo),
                str(reg / "nested" / "leaf"),
            ):
                with self.assertRaises(m.SecuritySystemCheckError):
                    m._validate_safe_path(bad, label="test")

            # _inspect_private_dir scrubs user paths in missing dir finding
            fake_missing = Path("/users/" + "erin/missing-state")
            issues, _ = m._inspect_private_dir(fake_missing, label="state_dir")
            self.assertTrue(issues)
            self.assertNotIn("erin", issues[0])

            # Symlink YARA rule file and corrupt privacy JSON fail closed
            yara_res = m.check_yara_rules(sym)
            self.assertEqual(yara_res["status"], "fail")

            bad_priv = root / "priv.json"
            bad_priv.write_text('{"telemetry_enabled": NaN}', encoding="utf-8")
            priv_res = m.check_telemetry_off(bad_priv)
            self.assertEqual(priv_res["status"], "fail")

            # CLI rejects whitespace/control-char flags with exit 2 and symlink rules with exit 1
            for cli_args in (["--rules", "   "], ["--rules", "bad\x07path"]):
                cp = _run_cli(SYS_CHECK_PY, cli_args)
                self.assertEqual(cp.returncode, 2)
                self.assertIn("security-system-check:", cp.stderr)

            cp_fail = _run_cli(SYS_CHECK_PY, ["--json", "--rules", str(sym)])
            self.assertEqual(cp_fail.returncode, 1)
            doc = json.loads(cp_fail.stdout)
            self.assertEqual(doc["status"], "fail")


class StaticHygieneContractTests(unittest.TestCase):
    def test_spdx_and_zero_network_in_all_three_modules(self) -> None:
        for path in (CENTER_STATUS_PY, ENV_PREFLIGHT_PY, SYS_CHECK_PY):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text, f"missing SPDX in {path.name}")
            self.assertNotIn("shell=True", text, f"shell=True forbidden in {path.name}")
            for net_tok in ("import urllib", "import requests", "import http.client", "import socket"):
                self.assertNotIn(net_tok, text, f"network import {net_tok!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
