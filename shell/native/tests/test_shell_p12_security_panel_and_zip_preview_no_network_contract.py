#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline P12 contract: the Security Center optional-diagnostics reader (all three sections
together) and the Files zip preview reader make no network calls.
Suggested smoke ID: shell.p12-security-panel-and-zip-preview-no-network-contract
Covers shell/native/src/security_status.rs, security_panel.rs, files_tabs_archive.rs and
archive_extract.rs. The static checks always run. The runtime checks compile small harnesses
from the real reader sources and run them under `strace -f -e trace=network` (inside a fresh
network namespace when `unshare -rn` is allowed); they skip only when strace is missing."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
READER_FILES = ("security_status.rs", "security_panel.rs", "files_tabs_archive.rs", "archive_extract.rs")
NETWORK_API = re.compile(
    r"std::net|TcpStream|TcpListener|UdpSocket|ToSocketAddrs|gio::Socket|SocketClient|"
    r"gio::Resolver|NetworkMonitor|reqwest|hyper::|ureq|\bcurl\b|\bwget\b|https?://"
)
INET_FAMILY = re.compile(r"AF_INET6?|AF_PACKET|AF_NETLINK|AF_BLUETOOTH|AF_VSOCK")
SOCKET_CALL = re.compile(r"\b(socket|socketpair|connect|bind|sendto|sendmsg)\(")

DIAG_HARNESS = r"""
fn main() {
    let path = std::env::args().nth(1).unwrap_or_default();
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let r = optional_diagnostics::parse_report(&text);
    for (name, s) in [("firewall", &r.firewall_live), ("hardware", &r.hardware_diagnostics), ("pack", &r.pack_status)] {
        match s {
            Some(sec) => println!("{name}:{}", sec.badge),
            None => println!("{name}:none"),
        }
    }
}
"""

ZIP_HARNESS = r"""
fn main() {
    let mut a = std::env::args().skip(1);
    let archive = std::path::PathBuf::from(a.next().unwrap_or_default());
    let home = std::path::PathBuf::from(a.next().unwrap_or_default());
    match files_tabs_archive::ArchiveExtractPreview::from_archive(&archive, &home) {
        Ok(p) => {
            for e in p.entries() {
                println!("entry:{}:{}", e.name, e.size);
            }
        }
        Err(e) => println!("error:{e}"),
    }
}
"""


def _combined_fixture() -> dict:
    return {
        "schema": "wcos.security_center.status.v1",
        "schema_version": 1,
        "telemetry_enabled": False,
        "network_io": False,
        "overall": "attention",
        "reasons": ["firewall_live_fallback", "hardware_diagnostics_warn", "pack_status_mismatch"],
        "firewall_live": {
            "schema": "wcos.security_firewall_live.v1",
            "status": "warn",
            "state": "fallback",
            "reason": "builtin_fallback",
        },
        "hardware_diagnostics": {
            "schema": "wcos.security_hardware_diagnostics.v1",
            "status": "warn",
            "checks": [],
            "counts": {"pass": 0, "warn": 0, "unknown": 0},
        },
        "pack_status": {
            "schema": "wcos.defs.pack_status.v1",
            "status": "mismatch",
            "reason": "yara_build_mismatch",
            "local_yara_build": "x86_64:" + "f" * 64,
            "pack_yara_build": "x86_64:" + "c" * 64,
            "yara_build_match": False,
            "rule_count": 1,
            "pack_sha256": "a" * 64,
            "pack_size": 4729,
            "skip_record_checked": False,
            "skipped": False,
            "telemetry_enabled": False,
            "offline_only": True,
            "network_io": False,
        },
    }


class P12NoNetworkContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-p12-net-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.base.chmod(0o700)
        cls.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C"}

    def _compile(self, name: str, body: str) -> Path:
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required")
        src = self.base / f"{name}.rs"
        src.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            f"#[path = {json.dumps(str(SRC / 'json.rs'))}]\nmod json;\n"
            f"#[path = {json.dumps(str(SRC / 'text.rs'))}]\nmod text;\n" + body,
            encoding="utf-8",
        )
        out = self.base / name
        cmd = ["rustc", "--edition=2021", "-o", str(out), str(src)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if res.returncode:
            raise AssertionError(res.stderr)
        return out

    def _traced(self, argv: list[str], tag: str) -> tuple[str, str]:
        if shutil.which("strace") is None:
            self.skipTest("strace is not installed; static P12 checks still ran")
        log = self.base / f"{tag}.strace"
        cmd = ["strace", "-f", "-qq", "-e", "trace=network", "-o", str(log), *argv]
        if shutil.which("unshare"):
            probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=30)
            if probe.returncode == 0:
                cmd = ["unshare", "-rn", *cmd]
        res = subprocess.run(cmd, capture_output=True, text=True, env=self.env, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        trace = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        return res.stdout, trace

    def _assert_no_network(self, trace: str, tag: str):
        bad = [l for l in trace.splitlines() if INET_FAMILY.search(l)]
        self.assertEqual(bad, [], f"{tag}: non-local socket activity")
        calls = [l for l in trace.splitlines() if SOCKET_CALL.search(l)]
        self.assertEqual(calls, [], f"{tag}: unexpected socket calls")

    def test_reader_sources_have_no_network_apis(self):
        for name in READER_FILES:
            text = (SRC / name).read_text(encoding="utf-8")
            code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))
            self.assertIsNone(NETWORK_API.search(code), f"{name} references a network API")

    def test_combined_security_center_reader_makes_no_network_calls(self):
        status_src = (SRC / "security_status.rs").read_text(encoding="utf-8")
        opt = status_src[
            status_src.index("// BEGIN optional diagnostics reader"):
            status_src.index("// END optional diagnostics reader")
        ]
        binary = self._compile("diag", opt + "\n" + DIAG_HARNESS)
        fixture = self.base / "status.json"
        fixture.write_text(json.dumps(_combined_fixture()), encoding="utf-8")
        fixture.chmod(0o600)
        out, trace = self._traced([str(binary), str(fixture)], "diag")
        self.assertIn("firewall:WARN", out)
        self.assertIn("hardware:", out)
        self.assertNotIn("hardware:none", out)
        self.assertIn("pack:WARN", out)
        self._assert_no_network(trace, "security center reader")

    def test_files_zip_preview_reader_makes_no_network_calls(self):
        body = (
            f"#[path = {json.dumps(str(SRC / 'files_tabs_archive.rs'))}]\nmod files_tabs_archive;\n"
            + ZIP_HARNESS
        )
        binary = self._compile("zip", body)
        folder = self.base / "files"
        folder.mkdir(mode=0o700)
        archive = folder / "clean.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("root.txt", "root file\n")
            zf.writestr("docs/readme.txt", "readme text\n")
        home = self.base / "home"
        home.mkdir(mode=0o700)
        out, trace = self._traced([str(binary), str(archive), str(home)], "zip")
        self.assertIn("entry:root.txt:10", out, out)
        self.assertIn("entry:docs/readme.txt:12", out, out)
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["clean.zip"])
        self._assert_no_network(trace, "files zip preview")


if __name__ == "__main__":
    unittest.main()
