#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract for
shell/spike/harness/{scoring,spike_harness}.py and the two Rust CLI entrypoints
shell/native/src/main.rs and shell/native/src/bin/wcos-explorer.rs.

Zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCORING_PY = REPO / "shell" / "spike" / "harness" / "scoring.py"
SPIKE_HARNESS_PY = REPO / "shell" / "spike" / "harness" / "spike_harness.py"
MAIN_RS = REPO / "shell" / "native" / "src" / "main.rs"
EXPLORER_BIN_RS = REPO / "shell" / "native" / "src" / "bin" / "wcos-explorer.rs"

FORBIDDEN_NET_MODULES = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "websocket",
    "websockets",
    "paramiko",
})


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class TestShellSpikeHarnessAndRustCliEntrypointsBaremetalStrictParity(unittest.TestCase):
    def test_scoring_py_unreadable_and_pii_scrubbed_cli_fail_closed(self) -> None:
        mod = _load_module("wcos_scoring_bm_strict", SCORING_PY)
        self.assertEqual(
            mod._scrub_pii("cannot read /home/alice/scores.json or /run/media/bob/USB/s.json"),
            "cannot read <user-path>/scores.json or <user-path>/USB/s.json",
        )
        with tempfile.TemporaryDirectory(prefix="wcos-scoring-bm-") as td:
            td_path = Path(td)
            unreadable = td_path / "locked.json"
            unreadable.write_text('{"candidate":"gtk","metrics":{},"gates":{}}\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                res = subprocess.run(
                    [sys.executable, str(SCORING_PY), "--score-json", str(unreadable)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("Traceback", res.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            res_pii = subprocess.run(
                [sys.executable, str(SCORING_PY), "--score-json", "/home/alice/nonexistent-score.json"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_pii.returncode, 2, res_pii.stderr)
            self.assertNotIn("Traceback", res_pii.stderr)
            self.assertNotIn("alice", res_pii.stderr)

    def test_spike_harness_py_readonly_zero_residue_unreadable_and_pii_scrubbed(self) -> None:
        mod = _load_module("wcos_spike_harness_bm_strict", SPIKE_HARNESS_PY)
        src = SPIKE_HARNESS_PY.read_text(encoding="utf-8")
        for token in (
            "_scrub_pii",
            "_assert_writable_dir",
            "_best_effort_fchmod",
            "ST_RDONLY",
            "0o444",
            "0o222",
        ):
            self.assertIn(token, src, f"spike_harness.py missing {token!r}")

        self.assertEqual(
            mod._scrub_pii("failed at /home/alice/out and /run/media/bob/LIVE"),
            "failed at <user-path>/out and <user-path>/LIVE",
        )

        with tempfile.TemporaryDirectory(prefix="wcos-harness-bm-") as td:
            td_path = Path(td)
            ro_out = td_path / "ro-out"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                # --out on read-only dir fails closed with exit 2 and zero residue
                res = subprocess.run(
                    [sys.executable, str(SPIKE_HARNESS_PY), "--out", str(ro_out / "nested")],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("Traceback", res.stderr)
                self.assertEqual(list(ro_out.iterdir()), [], "read-only --out left residue")

                # _write_json_atomic on read-only dir refuses with zero .tmp residue
                with self.assertRaises(PermissionError):
                    mod._write_json_atomic(str(ro_out / "scores.json"), {"ok": True})
                self.assertEqual(list(ro_out.iterdir()), [], "read-only _write_json_atomic left .tmp residue")
            finally:
                os.chmod(ro_out, 0o755)

            # --score on read-only results dir refuses writing scores.json with zero residue
            ro_score = td_path / "ro-score"
            ro_score.mkdir()
            (ro_score / "gtk.json").write_text(json.dumps({"startup": [], "mem_idle": []}) + "\n", encoding="utf-8")
            os.chmod(ro_score, 0o555)
            try:
                res = subprocess.run(
                    [sys.executable, str(SPIKE_HARNESS_PY), "--score", str(ro_score)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("Traceback", res.stderr)
                self.assertEqual([p.name for p in ro_score.iterdir()], ["gtk.json"])
            finally:
                os.chmod(ro_score, 0o755)

            # 0o000 unreadable manual scores file refused
            locked = td_path / "locked-manual.json"
            locked.write_text("{}\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    mod._read_regular_text(str(locked))
            finally:
                os.chmod(locked, 0o600)

            # PII path scrubbed on missing --score directory
            res_pii = subprocess.run(
                [sys.executable, str(SPIKE_HARNESS_PY), "--score", "/home/alice/missing-results"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_pii.returncode, 2, res_pii.stderr)
            self.assertNotIn("Traceback", res_pii.stderr)
            self.assertNotIn("alice", res_pii.stderr)

    def test_main_rs_cli_entrypoint_baremetal_parity(self) -> None:
        src = MAIN_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("#![forbid(unsafe_code)]", src)
        for token in (
            "MAX_CLI_ARGS",
            "MAX_CLI_ARG_BYTES",
            "validate_cli_args",
            "scrub_cli_user_path",
            "check_shell_config_dir_writable",
            "glib::ExitCode::from(2)",
            "0o222",
        ):
            self.assertIn(token, src, f"main.rs missing {token!r}")
        for net_tok in ("std::net", "TcpStream", "UdpSocket", "reqwest", "hyper"):
            self.assertNotIn(net_tok, src, f"main.rs must not reference network token {net_tok!r}")

        # Pre-GTK validation runs before gtk::Application::builder() in fn main()
        main_idx = src.index("fn main() -> glib::ExitCode")
        pre_idx = src.index("validate_cli_args(&pre_args)", main_idx)
        gtk_idx = src.index("gtk::Application::builder()", main_idx)
        self.assertLess(pre_idx, gtk_idx, "main.rs must validate CLI args before GTK init")

    def test_wcos_explorer_rs_cli_entrypoint_baremetal_parity(self) -> None:
        src = EXPLORER_BIN_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("#![forbid(unsafe_code)]", src)
        for token in (
            "MAX_CLI_ARGS",
            "MAX_PATH_BYTES",
            "scrub_user_path",
            "is_safe_folder_path",
            "is_dir_writable",
            "validate_cli_args_from",
            "0o444",
            "0o222",
            "gtk::glib::ExitCode::from(2)",
        ):
            self.assertIn(token, src, f"wcos-explorer.rs missing {token!r}")
        for net_tok in ("std::net", "TcpStream", "UdpSocket", "reqwest", "hyper"):
            self.assertNotIn(net_tok, src, f"wcos-explorer.rs must not reference network token {net_tok!r}")

    def test_spdx_and_zero_network_imports_across_targets(self) -> None:
        for path in (SCORING_PY, SPIKE_HARNESS_PY):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, f"{path.name} missing MPL-2.0 SPDX")
            bad_net = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad_net, set(), f"{path.name} imports forbidden network modules: {bad_net}")


if __name__ == "__main__":
    unittest.main()
