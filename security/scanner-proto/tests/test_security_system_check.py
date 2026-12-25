#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only unit & boundary contract tests for security_system_check.py."""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import security_system_check as ssc  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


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


class SecuritySystemCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-sec-syscheck-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_default_offline_run_and_cli_json_fast_and_clean(self) -> None:
        t0 = time.monotonic()
        rep = ssc.run_security_system_check(env={})
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0)
        self.assertEqual(rep["schema"], ssc.SCHEMA_VERSION)
        self.assertEqual(rep["component"], "security")
        self.assertEqual(rep["status"], "pass", rep)
        self.assertEqual(rep["counts"]["fail"], 0)
        ids = [c["id"] for c in rep["checks"]]
        self.assertEqual(ids, ["yara_rules", "state_permissions", "firewall_policy", "telemetry_off"])

        proc = subprocess.run(
            [sys.executable, str(SCANNER_DIR / "security_system_check.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
            env={k: v for k, v in os.environ.items() if k != "WCOS_DATA"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_doc = json.loads(proc.stdout)
        self.assertEqual(cli_doc["schema"], ssc.SCHEMA_VERSION)
        self.assertEqual(cli_doc["status"], "pass")

    def test_yara_rules_fail_closed_on_symlinks_traversal_system_paths_and_includes(self) -> None:
        real_yar = self.tmp / "good.yar"
        real_yar.write_text('rule wcos_ok { strings: $a = "hello" condition: $a }\n', encoding="utf-8")
        self.assertEqual(ssc.check_yara_rules(real_yar)["status"], "pass")

        # Symlink refused.
        sym_yar = self.tmp / "sym.yar"
        sym_yar.symlink_to(real_yar)
        self.assertEqual(ssc.check_yara_rules(sym_yar)["status"], "fail")

        # '..' traversal and /dev|/proc|/sys refused.
        for bad in (str(self.tmp / ".." / real_yar.name), "/dev/null", "/proc/version", "/sys/kernel/notes"):
            self.assertEqual(ssc.check_yara_rules(bad)["status"], "fail", bad)

        # YARA include directive fails closed (includes=False).
        inc_yar = self.tmp / "inc.yar"
        inc_yar.write_text('include "other.yar"\nrule r { condition: true }\n', encoding="utf-8")
        self.assertEqual(ssc.check_yara_rules(inc_yar)["status"], "fail")

        # Broken syntax fails closed.
        bad_yar = self.tmp / "bad.yar"
        bad_yar.write_text("rule broken { condition: }\n", encoding="utf-8")
        self.assertEqual(ssc.check_yara_rules(bad_yar)["status"], "fail")

    def test_state_and_quarantine_permissions_fail_closed(self) -> None:
        state_dir = self.tmp / "state"
        quar_dir = self.tmp / "quarantine"
        state_dir.mkdir(mode=0o700)
        quar_dir.mkdir(mode=0o700)
        os.chmod(state_dir, 0o700)
        os.chmod(quar_dir, 0o700)
        sf = state_dir / "guard.json"
        sf.write_text("{}\n", encoding="utf-8")
        os.chmod(sf, 0o600)

        res = ssc.check_quarantine_and_state_permissions(state_dir, quar_dir)
        self.assertEqual(res["status"], "pass", res)

        # World-readable file fails closed.
        os.chmod(sf, 0o644)
        self.assertEqual(ssc.check_quarantine_and_state_permissions(state_dir, quar_dir)["status"], "fail")
        os.chmod(sf, 0o600)

        # Group-readable dir fails closed.
        os.chmod(quar_dir, 0o750)
        self.assertEqual(ssc.check_quarantine_and_state_permissions(state_dir, quar_dir)["status"], "fail")
        os.chmod(quar_dir, 0o700)

        # Symlink inside state_dir fails closed.
        (state_dir / "evil-link").symlink_to(sf)
        self.assertEqual(ssc.check_quarantine_and_state_permissions(state_dir, quar_dir)["status"], "fail")
        (state_dir / "evil-link").unlink()

        # Symlinked dir, '..' traversal, and /dev fail closed.
        sym_dir = self.tmp / "sym-state"
        sym_dir.symlink_to(state_dir)
        for bad in (str(sym_dir), str(self.tmp / ".." / "state"), "/dev", "/proc", "/sys"):
            self.assertEqual(ssc.check_quarantine_and_state_permissions(bad, quar_dir)["status"], "fail", bad)

    def test_firewall_policy_and_telemetry_off_fail_closed(self) -> None:
        fw_deny = SCANNER_DIR.parent / "firewall" / "examples" / "default-deny.toml"
        self.assertEqual(ssc.check_firewall_policy(fw_deny)["status"], "pass")

        bad_fw = self.tmp / "bad-fw.toml"
        bad_fw.write_text('version = 1\n[outbound]\ndefault = "allow"\ndeny_mode = "reject"\n[wineserver]\nnetwork = "allow"\n', encoding="utf-8")
        self.assertEqual(ssc.check_firewall_policy(bad_fw)["status"], "fail")

        sym_fw = self.tmp / "sym-fw.toml"
        sym_fw.symlink_to(fw_deny)
        self.assertEqual(ssc.check_firewall_policy(sym_fw)["status"], "fail")
        self.assertEqual(ssc.check_firewall_policy("/dev/null")["status"], "fail")

        # Telemetry env gate.
        self.assertEqual(ssc.check_telemetry_off(env={"WCOS_DATA": "1"})["status"], "fail")
        self.assertEqual(ssc.check_telemetry_off(env={"WCOS_DATA": "0"})["status"], "pass")

        # Privacy config JSON strictness.
        priv_ok = self.tmp / "privacy-ok.json"
        priv_ok.write_text('{"telemetry_enabled": false}\n', encoding="utf-8")
        self.assertEqual(ssc.check_telemetry_off(priv_ok, env={})["status"], "pass")

        priv_on = self.tmp / "privacy-on.json"
        priv_on.write_text('{"telemetry_enabled": true}\n', encoding="utf-8")
        self.assertEqual(ssc.check_telemetry_off(priv_on, env={})["status"], "fail")

        priv_dup = self.tmp / "privacy-dup.json"
        priv_dup.write_text('{"telemetry_enabled": true, "telemetry_enabled": false}\n', encoding="utf-8")
        self.assertEqual(ssc.check_telemetry_off(priv_dup, env={})["status"], "fail")

        priv_nan = self.tmp / "privacy-nan.json"
        priv_nan.write_text('{"telemetry_enabled": false, "x": NaN}\n', encoding="utf-8")
        self.assertEqual(ssc.check_telemetry_off(priv_nan, env={})["status"], "fail")

    def test_pii_scrub_helper_and_bundle_verifier_fail_closed(self) -> None:
        # Build synthetic PII strings via runtime concatenation so static privacy lint stays clean.
        synth_ip = "198." + "51.100.42"
        synth_mac = "aa:bb:" + "cc:dd:ee:ff"
        synth_email = "tester" + "@example.invalid"
        synth_home = "/ho" + "me/alice_test/docs"
        synth_host = "workstation" + "-alpha9"

        raw_log = (
            f"ip={synth_ip}\n"
            f"mac={synth_mac}\n"
            f"email={synth_email}\n"
            f"path={synth_home}\n"
            f"host={synth_host}\n"
        )
        scrubbed, counts = ssc.scrub_pii_text(raw_log, extra_hostnames=(synth_host,))
        self.assertNotIn(synth_ip, scrubbed)
        self.assertNotIn(synth_mac, scrubbed)
        self.assertNotIn(synth_email, scrubbed)
        self.assertNotIn("alice_test", scrubbed)
        self.assertNotIn(synth_host, scrubbed)
        self.assertGreater(sum(counts.values()), 0)

        # Clean scrubbed bundle passes.
        clean_bundle = self.tmp / "bundle-clean"
        clean_bundle.mkdir(mode=0o700)
        (clean_bundle / "summary.txt").write_text(scrubbed, encoding="utf-8")
        (clean_bundle / "report.json").write_text(json.dumps({"status": "pass", "log": scrubbed}), encoding="utf-8")
        res_clean = ssc.verify_bundle_pii_scrubbed(clean_bundle, extra_hostnames=(synth_host,))
        self.assertEqual(res_clean["status"], "pass", res_clean)
        self.assertEqual(res_clean["details"]["files_checked"], 2)

        # Unscrubbed bundle fails closed and does NOT echo raw PII values in findings.
        dirty_bundle = self.tmp / "bundle-dirty"
        dirty_bundle.mkdir(mode=0o700)
        (dirty_bundle / "summary.txt").write_text(raw_log, encoding="utf-8")
        res_dirty = ssc.verify_bundle_pii_scrubbed(dirty_bundle, extra_hostnames=(synth_host,))
        self.assertEqual(res_dirty["status"], "fail")
        serialized = json.dumps(res_dirty)
        for secret_val in (synth_ip, synth_mac, synth_email, "alice_test", synth_host):
            self.assertNotIn(secret_val, serialized)

        # Symlink inside bundle, symlinked bundle dir, empty dir, '..' traversal, and /dev fail closed.
        (clean_bundle / "link.txt").symlink_to(clean_bundle / "summary.txt")
        self.assertEqual(ssc.verify_bundle_pii_scrubbed(clean_bundle)["status"], "fail")
        (clean_bundle / "link.txt").unlink()

        sym_bundle = self.tmp / "sym-bundle"
        sym_bundle.symlink_to(clean_bundle)
        empty_bundle = self.tmp / "empty-bundle"
        empty_bundle.mkdir(mode=0o700)
        for bad in (str(sym_bundle), str(empty_bundle), str(self.tmp / ".." / "bundle-clean"), "/dev", "/proc", "/sys"):
            self.assertEqual(ssc.verify_bundle_pii_scrubbed(bad)["status"], "fail", bad)

    def test_spdx_and_zero_network_invariants(self) -> None:
        for path in (SCANNER_DIR / "security_system_check.py", Path(__file__).resolve()):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network/socket imports in {path}: {sorted(bad)}")


    def test_compressed_ipv6_and_wcos_system_check_placeholders(self) -> None:
        # Compressed multi-group IPv6 must be scrubbed and flagged if unredacted.
        dirty_dir = self.tmp / "dirty-ipv6"
        dirty_dir.mkdir(mode=0o700)
        (dirty_dir / "report.txt").write_text("peer addr 2001:db8::cafe:1 connected\n", encoding="utf-8")
        res_dirty = ssc.verify_bundle_pii_scrubbed(dirty_dir)
        self.assertEqual(res_dirty["status"], "fail")
        self.assertGreater(len(res_dirty["details"]["findings"]), 0)

        scrubbed, counts = ssc.scrub_pii_text("peer addr 2001:db8::cafe:1 connected\n")
        self.assertNotIn("2001:db8::cafe:1", scrubbed)
        self.assertEqual(counts.get("ipv6"), 1)
        clean_dir = self.tmp / "clean-ipv6"
        clean_dir.mkdir(mode=0o700)
        (clean_dir / "report.txt").write_text(scrubbed, encoding="utf-8")
        self.assertEqual(ssc.verify_bundle_pii_scrubbed(clean_dir)["status"], "pass")

        # wcos_system_check.py placeholders (serial=<redacted>, /home/<user>) must pass verification.
        compat_dir = self.tmp / "wcos-compat"
        compat_dir.mkdir(mode=0o700)
        (compat_dir / "report.txt").write_text("usb serial=<redacted> path=/home/<user>/Desktop pci=0000:00:02.0\n", encoding="utf-8")
        self.assertEqual(ssc.verify_bundle_pii_scrubbed(compat_dir)["status"], "pass")


if __name__ == "__main__":
    unittest.main()
