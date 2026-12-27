#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract audit for rust-verifier, scanner-proto/guest*, and firewall/{guest,examples}.

Covers:
  - security/rust-verifier/ (.cargo/, Cargo.toml, Cargo.lock vs vendor/, src/, tools/, fuzz/)
    while keeping security/rust-verifier/src/json.rs byte-identical to shell/native/src/json.rs
  - security/scanner-proto/{guest,guest_desktop_status,guest_phase4_exits,guest_update_check}/
  - security/firewall/{guest,examples}/

Self-contained, zero PYTHONPATH, zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import configparser
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RV_DIR = REPO_ROOT / "security" / "rust-verifier"
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
FW_DIR = REPO_ROOT / "security" / "firewall"
WCOS_FW_PY = FW_DIR / "wcos_fw.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "aiohttp",
    "ftplib",
    "httpx",
    "requests",
    "smtplib",
    "urllib3",
    "xmlrpc",
})
URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>]+", re.IGNORECASE)
TELEMETRY_WORDS_RE = re.compile(
    r"\b(?:sentry\.io|posthog|mixpanel|amplitude|datadog|segment\.io|google-analytics|appcenter)\b",
    re.IGNORECASE,
)
PERSONAL_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\+Users\\+)",
    re.IGNORECASE,
)
UNSAFE_WORD_RE = re.compile(r"\bunsafe\b")


SKIP_DIRS = frozenset({"results", "work", "out", "build", "__pycache__", "target"})
SKIP_EXTS = frozenset({".pyc", ".md", ".log", ".img", ".gz", ".cpio", ".o"})


def _iter_source_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.suffix in SKIP_EXTS:
            continue
        out.append(path)
    return out


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read_string(path.read_text(encoding="utf-8"))
    return cp


def _ast_top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    return mods


class RustVerifierGuestAndFirewallExamplesOfflineParityContractTests(unittest.TestCase):
    def test_rust_verifier_offline_vendoring_spdx_no_unsafe_and_json_parity(self) -> None:
        cargo_cfg_path = RV_DIR / ".cargo" / "config.toml"
        cargo_cfg_txt = cargo_cfg_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", cargo_cfg_txt[:512])
        self.assertEqual(URL_RE.findall(cargo_cfg_txt), [])

        cfg = tomllib.loads(cargo_cfg_txt)
        self.assertIs(cfg.get("net", {}).get("offline"), True)
        sources = cfg.get("source", {})
        self.assertEqual(sources.get("crates-io", {}).get("replace-with"), "vendored-sources")
        self.assertEqual(sources.get("vendored-sources", {}).get("directory"), "vendor")

        for toml_path in (RV_DIR / "Cargo.toml", RV_DIR / "fuzz" / "Cargo.toml"):
            txt = toml_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:512], toml_path.name)
            parsed = tomllib.loads(txt)
            self.assertIn("package", parsed)

        # Cargo.lock vs vendor/ offline completeness
        lock = tomllib.loads((RV_DIR / "Cargo.lock").read_text(encoding="utf-8"))
        vendor_dir = RV_DIR / "vendor"
        self.assertTrue(vendor_dir.is_dir())
        vendor_names = {p.name for p in vendor_dir.iterdir() if p.is_dir()}
        missing = [
            f"{pkg['name']}-{pkg['version']}"
            for pkg in lock.get("package", [])
            if "source" in pkg
            and pkg["name"] not in vendor_names
            and f"{pkg['name']}-{pkg['version']}" not in vendor_names
        ]
        self.assertEqual(missing, [], f"missing vendored crates: {missing}")

        # Rust source SPDX + no-unsafe + json.rs byte parity
        rs_files = sorted((RV_DIR / "src").glob("*.rs")) + sorted((RV_DIR / "fuzz" / "fuzz_targets").glob("*.rs"))
        self.assertGreaterEqual(len(rs_files), 8)
        for rs in rs_files:
            txt = rs.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:512], rs.name)
            if rs.parent == RV_DIR / "src":
                stripped = txt.replace("#![forbid(unsafe_code)]", "")
                self.assertIsNone(UNSAFE_WORD_RE.search(stripped), f"unexpected unsafe token in {rs.name}")

        self.assertIn("#![forbid(unsafe_code)]", (RV_DIR / "src" / "lib.rs").read_text(encoding="utf-8"))
        self.assertEqual(
            (RV_DIR / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )

        # tools/stub_vendored_crate.py
        stub_py = RV_DIR / "tools" / "stub_vendored_crate.py"
        self.assertIn("SPDX-License-Identifier: MPL-2.0", stub_py.read_text(encoding="utf-8")[:512])
        self.assertEqual(_ast_top_level_imports(stub_py) & FORBIDDEN_NET_IMPORTS, set())
        with tempfile.TemporaryDirectory() as td:
            py_compile.compile(str(stub_py), cfile=os.path.join(td, "stub.pyc"), doraise=True)

    def test_scanner_proto_guest_suites_spdx_syntax_and_offline_hygiene(self) -> None:
        guest_dirs = (
            PROTO_DIR / "guest",
            PROTO_DIR / "guest_desktop_status",
            PROTO_DIR / "guest_phase4_exits",
            PROTO_DIR / "guest_update_check",
        )
        checked = 0
        with tempfile.TemporaryDirectory() as td:
            for gdir in guest_dirs:
                self.assertTrue(gdir.is_dir(), f"missing {gdir}")
                for path in _iter_source_files(gdir):
                    checked += 1
                    txt = path.read_text(encoding="utf-8")
                    self.assertIn(
                        "SPDX-License-Identifier:",
                        txt[:512],
                        f"missing SPDX in {path.relative_to(REPO_ROOT)}",
                    )
                    if path.suffix == ".py":
                        self.assertEqual(
                            _ast_top_level_imports(path) & FORBIDDEN_NET_IMPORTS,
                            set(),
                            f"forbidden network import in {path.name}",
                        )
                        py_compile.compile(str(path), cfile=os.path.join(td, f"{checked}.pyc"), doraise=True)
                    elif path.suffix == ".service":
                        cp = _parse_unit(path)
                        self.assertTrue(cp.has_section("Unit"), path.name)
                        self.assertTrue(cp.has_section("Service"), path.name)
                        self.assertTrue(cp.has_option("Service", "ExecStart"), path.name)
                    elif txt.startswith("#!/"):
                        first = txt.splitlines()[0]
                        if "python" in first:
                            self.assertEqual(
                                _ast_top_level_imports(path) & FORBIDDEN_NET_IMPORTS,
                                set(),
                                f"forbidden network import in {path.name}",
                            )
                            py_compile.compile(str(path), cfile=os.path.join(td, f"{checked}.pyc"), doraise=True)
                        else:
                            sh = "bash" if "bash" in first else "sh"
                            cp = subprocess.run([sh, "-n", str(path)], capture_output=True, text=True, check=False)
                            self.assertEqual(cp.returncode, 0, f"{sh} -n failed on {path.name}: {cp.stderr}")

        self.assertGreaterEqual(checked, 16)

    def test_firewall_guest_and_examples_spdx_syntax_and_policy_validation(self) -> None:
        env = {**os.environ, "HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"}
        toml_files = sorted((FW_DIR / "examples").glob("*.toml")) + sorted((FW_DIR / "guest" / "policies").glob("*.toml"))
        self.assertEqual(len(toml_files), 8, [p.name for p in toml_files])

        for tf in toml_files:
            txt = tf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:512], tf.name)
            cp = subprocess.run(
                [sys.executable, "-B", str(WCOS_FW_PY), "validate", str(tf)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, f"wcos_fw validate failed on {tf.name}: {cp.stderr}")

        # Verify default-deny example compiles fail-closed
        gen = subprocess.run(
            [sys.executable, "-B", str(WCOS_FW_PY), "generate", str(FW_DIR / "examples" / "default-deny.toml")],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr)
        self.assertIn("policy drop", gen.stdout)
        self.assertIn("WCOS-FW-OUT-DEFAULT-DENY", gen.stdout)

        # Verify all firewall/guest scripts, C probe, and systemd unit carry SPDX & clean syntax
        fw_guest = FW_DIR / "guest"
        checked = 0
        for path in _iter_source_files(fw_guest):
            checked += 1
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:512], f"missing SPDX in {path.relative_to(REPO_ROOT)}")
            if path.suffix == ".sh" or txt.startswith("#!/"):
                first = txt.splitlines()[0] if txt.splitlines() else ""
                sh = "bash" if "bash" in first else "sh"
                if path == fw_guest / "common.sh":
                    # This sourced library is used only by the Bash firewall scripts.
                    self.assertIn("# shellcheck shell=bash", txt.splitlines())
                    sh = "bash"
                    for caller in sorted(fw_guest.glob("*.sh")):
                        caller_text = caller.read_text(encoding="utf-8")
                        if caller != path and re.search(r"(?m)^\s*(?:\.|source)\s+.*common\.sh", caller_text):
                            self.assertEqual(caller_text.splitlines()[0], "#!/usr/bin/env bash", str(caller))
                cp = subprocess.run([sh, "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(cp.returncode, 0, f"{sh} -n failed on {path.name}: {cp.stderr}")
            elif path.suffix == ".service":
                u = _parse_unit(path)
                self.assertTrue(u.has_section("Unit") and u.has_section("Service"), path.name)
        self.assertGreaterEqual(checked, 16)

    def test_zero_telemetry_and_no_personal_paths_across_audit_scope(self) -> None:
        scan_dirs = (
            RV_DIR / ".cargo",
            RV_DIR / "tools",
            PROTO_DIR / "guest",
            PROTO_DIR / "guest_desktop_status",
            PROTO_DIR / "guest_phase4_exits",
            PROTO_DIR / "guest_update_check",
            FW_DIR / "guest",
            FW_DIR / "examples",
        )
        for sdir in scan_dirs:
            for path in _iter_source_files(sdir):
                txt = path.read_text(encoding="utf-8")
                urls = [
                    u
                    for u in URL_RE.findall(txt)
                    if not (path.name == "guest_update_privacy.py" and u.startswith("https://127.0.0.1:"))
                ]
                self.assertEqual(urls, [], f"unexpected external URL(s) in {path.relative_to(REPO_ROOT)}: {urls}")
                self.assertIsNone(
                    TELEMETRY_WORDS_RE.search(txt),
                    f"unexpected telemetry reference in {path.relative_to(REPO_ROOT)}",
                )
                self.assertIsNone(
                    PERSONAL_PATH_RE.search(txt),
                    f"unexpected personal path in {path.relative_to(REPO_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
