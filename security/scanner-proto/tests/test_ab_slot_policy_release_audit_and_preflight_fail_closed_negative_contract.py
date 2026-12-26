#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for
ab_slot_policy.py, release_security_audit.py, and release_security_preflight.py.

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
AB_POLICY_PY = PROTO / "ab_slot_policy.py"
REL_AUDIT_PY = PROTO / "release_security_audit.py"
REL_PREFLIGHT_PY = PROTO / "release_security_preflight.py"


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


def _valid_ab_state() -> dict:
    return {
        "format": 1,
        "type": "wcos-ab-slot-state",
        "boot_slot": "a",
        "min_security_epoch": 2,
        "last_transition": "initial-install",
        "slots": {
            "a": {
                "state": "active",
                "security_epoch": 2,
                "image_sha256": "a" * 64,
                "image_version": "0.1.0-preview",
                "tries_left": 0,
                "label": "wcos-root-a",
                "uuid": "4f68bce3-0000-4000-8000-0000000000a1",
            },
            "b": {
                "state": "empty",
                "security_epoch": 0,
                "image_sha256": None,
                "image_version": None,
                "tries_left": 0,
                "label": "wcos-root-b",
                "uuid": "4f68bce3-0000-4000-8000-0000000000b2",
            },
        },
    }


class AbSlotPolicyFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_ab_slot_policy_neg_contract", AB_POLICY_PY)

    def test_validate_state_rejects_bad_last_transition_booleans_and_downgrade(self) -> None:
        m = self.mod
        # Control chars / whitespace-only last_transition
        for bad_lt in ("", "   ", "\t", "ok\n", "ok\x00", "ok\x07", "ok\x7f"):
            st = _valid_ab_state()
            st["last_transition"] = bad_lt
            with self.assertRaises(m.ABSlotPolicyError) as ctx:
                m.validate_ab_state(st)
            self.assertEqual(ctx.exception.code, "bad_state")

        # Boolean min_security_epoch or tries_left
        st_bool = _valid_ab_state()
        st_bool["min_security_epoch"] = True
        with self.assertRaises(m.ABSlotPolicyError):
            m.validate_ab_state(st_bool)

        # Downgrade: boot_slot epoch < min_security_epoch
        st_down = _valid_ab_state()
        st_down["slots"]["a"]["security_epoch"] = 1
        with self.assertRaises(m.ABSlotPolicyError) as ctx:
            m.validate_ab_state(st_down)
        self.assertEqual(ctx.exception.code, "downgrade_blocked")

    def test_safe_path_writable_dir_and_cli_scrubbing(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-ab-neg-") as td:
            root = Path(td)
            reg = root / "plainfile"
            reg.write_text("x", encoding="utf-8")
            sym = root / "link.json"
            sym.symlink_to(reg)

            # Nested non-directory ancestor in _assert_writable_dir must raise ABSlotPolicyError (not NotADirectoryError)
            with self.assertRaises(m.ABSlotPolicyError):
                m._assert_writable_dir(str(reg / "nested" / "sub"))

            # CLI validate rejects symlink, /proc, non-finite JSON, duplicate keys
            bad_nan = root / "nan.json"
            bad_nan.write_text('{"format": NaN}', encoding="utf-8")
            bad_dup = root / "dup.json"
            bad_dup.write_text('{"format": 1, "format": 1}', encoding="utf-8")
            for target in (str(sym), "/proc/self", str(bad_nan), str(bad_dup)):
                res = _run_cli(AB_POLICY_PY, ["validate-state", "--state", target])
                self.assertEqual(res.returncode, 2)
                payload = json.loads(res.stderr)
                self.assertEqual(payload["status"], "rejected")

            # CLI stderr must scrub /mnt/<user>, /users/<user>, and Windows paths case-insensitively
            for fake in (
                "/mnt/" + "alice/state.json",
                "/users/" + "bob/state.json",
                "c:\\users\\" + "carol\\state.json",
            ):
                res = _run_cli(AB_POLICY_PY, ["validate-state", "--state", fake])
                self.assertEqual(res.returncode, 2)
                for tok in ("alice", "bob", "carol"):
                    self.assertNotIn(tok, res.stderr)


class ReleaseSecurityAuditFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_rel_audit_neg_contract", REL_AUDIT_PY)

    def test_safe_path_scrubbing_and_reject_symlink_repo_root_and_args(self) -> None:
        m = self.mod
        # Case-insensitive user-path scrubbing
        self.assertNotIn("alice", m._scrub_user_path("/users/" + "alice/report.json"))
        self.assertNotIn("bob", m._scrub_user_path("c:\\users\\" + "bob\\report.json"))

        with tempfile.TemporaryDirectory(prefix="wcos-relaudit-neg-") as td:
            root = Path(td)
            real_repo = root / "repo"
            real_repo.mkdir()
            sym_repo = root / "repo-link"
            sym_repo.symlink_to(real_repo)
            reg = root / "plainfile"
            reg.write_text("x", encoding="utf-8")
            sym_file = root / "file-link"
            sym_file.symlink_to(reg)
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
                sym_file,
                fifo,
                reg / "nested" / "leaf",
            ):
                with self.assertRaises(m.ReleaseAuditError):
                    m._check_safe_path(bad, "test")

            # run_release_security_audit must reject symlink repo_root BEFORE .resolve()
            with self.assertRaises(m.ReleaseAuditError):
                m.run_release_security_audit(sym_repo)
            with self.assertRaises(m.ReleaseAuditError):
                m.run_release_security_audit(reg)
            with self.assertRaises(m.ReleaseAuditError):
                m.run_release_security_audit(real_repo / ".." / "repo")

            # Symlink iso/sha256/sig/keys/out fail closed up front
            with self.assertRaises(m.ReleaseAuditError):
                m.run_release_security_audit(real_repo, iso_path=sym_file)
            with self.assertRaises(m.ReleaseAuditError):
                m.run_release_security_audit(real_repo, keys_dir=sym_repo)
            with self.assertRaises(m.ReleaseAuditError):
                m.run_release_security_audit(real_repo, out_path=sym_file)

            # Directory out_path fails closed with scrubbed error
            with self.assertRaises(m.ReleaseAuditError):
                m._atomic_write_0600_json(dir_out, {"ok": True})

            # CLI fails closed under HOME=/nonexistent and scrubs stderr
            for cli_args in (
                ["--repo-root", str(sym_repo)],
                ["--repo-root", "/proc/self"],
                ["--repo-root", str(real_repo), "--iso", "   "],
                ["--repo-root", str(real_repo), "--out", str(sym_file)],
            ):
                res = _run_cli(REL_AUDIT_PY, cli_args)
                self.assertEqual(res.returncode, 2)
                self.assertIn("PHASE6-RELEASE-SECURITY-AUDIT: FAIL", res.stderr)

            fake_repo = "/users/" + "dana/missing-repo"
            res_scrub = _run_cli(REL_AUDIT_PY, ["--repo-root", fake_repo])
            self.assertEqual(res_scrub.returncode, 2)
            self.assertNotIn("dana", res_scrub.stderr)


class ReleaseSecurityPreflightFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_rel_preflight_neg_contract", REL_PREFLIGHT_PY)

    def test_safe_path_scrubbing_and_reject_symlink_repo_root_and_out(self) -> None:
        m = self.mod
        self.assertNotIn("alice", m._scrub_user_path("/users/" + "alice/preflight.json"))
        self.assertNotIn("bob", m._scrub_user_path("c:\\users\\" + "bob\\preflight.json"))

        with tempfile.TemporaryDirectory(prefix="wcos-relpreflight-neg-") as td:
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
                with self.assertRaises(m.PreflightError):
                    m._check_safe_path(bad, "test")

            # run_release_security_preflight must reject symlink repo_root BEFORE .resolve()
            with self.assertRaises(m.PreflightError):
                m.run_release_security_preflight(sym_repo)
            with self.assertRaises(m.PreflightError):
                m.run_release_security_preflight(reg)
            with self.assertRaises(m.PreflightError):
                m.run_release_security_preflight(real_repo / ".." / "repo")

            # _atomic_write_0600_json rejects symlink, directory, and missing parent dir
            with self.assertRaises(m.PreflightError):
                m._atomic_write_0600_json(sym_out, {"ok": True})
            with self.assertRaises(m.PreflightError):
                m._atomic_write_0600_json(dir_out, {"ok": True})
            with self.assertRaises(m.PreflightError):
                m._atomic_write_0600_json(root / "no-such-dir" / "out.json", {"ok": True})

            # CLI fails closed under HOME=/nonexistent and scrubs stderr
            for cli_args in (
                ["--repo-root", str(sym_repo)],
                ["--repo-root", "/proc/self"],
                ["--repo-root", str(real_repo), "--out", str(sym_out)],
                ["--repo-root", str(real_repo), "--out", str(dir_out)],
            ):
                res = _run_cli(REL_PREFLIGHT_PY, cli_args)
                self.assertEqual(res.returncode, 2)
                self.assertIn("release-security-preflight:", res.stderr)

            fake_repo = "/users/" + "erin/missing-repo"
            res_scrub = _run_cli(REL_PREFLIGHT_PY, ["--repo-root", fake_repo])
            self.assertEqual(res_scrub.returncode, 2)
            self.assertNotIn("erin", res_scrub.stderr)


class StaticHygieneContractTests(unittest.TestCase):
    def test_spdx_and_zero_network_in_all_three_modules(self) -> None:
        for path in (AB_POLICY_PY, REL_AUDIT_PY, REL_PREFLIGHT_PY):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text, f"missing SPDX in {path.name}")
            self.assertNotIn("shell=True", text, f"shell=True forbidden in {path.name}")
            for net_tok in ("import urllib", "import requests", "import http.client", "import socket"):
                self.assertNotIn(net_tok, text, f"network import {net_tok!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
