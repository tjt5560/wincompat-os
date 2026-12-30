#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Cross-component security policy & zero-telemetry defaults audit contract test.

Verifies offline across security/ and docs/security/:
  1. nftables firewall default-drop inbound / egress consistency & golden parity.
  2. Scanner, quarantine, broker D-Bus least-privilege XML policy, DN-0005 open-gate
     off-by-default, and sandbox capability/rlimit/seccomp bounds.
  3. rust-verifier fail-closed manifest/sig integration tests, zero unsafe, and
     byte-for-byte json.rs parity with shell/native/src/json.rs.
  4. Zero-telemetry & offline defaults across all non-test runtime security/ Python files.
  5. docs/security/ repo-path accuracy, policy alignment, and strict SPDX across security/.

Self-contained: zero PYTHONPATH workaround, zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tomllib
import types
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SECURITY_DIR = REPO_ROOT / "security"
DOCS_SECURITY_DIR = REPO_ROOT / "docs" / "security"
FIREWALL_DIR = SECURITY_DIR / "firewall"
SCANNER_DIR = SECURITY_DIR / "scanner-proto"
DBUS_DIR = SCANNER_DIR / "dbus"
RUST_VERIFIER_DIR = SECURITY_DIR / "rust-verifier"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
SECURITY_JSON_RS = RUST_VERIFIER_DIR / "src" / "json.rs"

FORBIDDEN_NET_TELEMETRY_MODULES = frozenset(
    {
        "requests",
        "httpx",
        "aiohttp",
        "urllib3",
        "sentry_sdk",
        "posthog",
        "mixpanel",
        "analytics",
        "boto3",
        "paramiko",
    }
)
ALLOWED_SOCKET_OR_HTTP_MODULES = frozenset(
    {
        ("security/scanner-proto/engine_worker.py", "socket"),
        ("security/scanner-proto/guest_update_check/guest_update_privacy.py", "socket"),
        ("security/scanner-proto/ipc.py", "socket"),
        ("security/scanner-proto/pe_scan_service.py", "socket"),
        ("security/scanner-proto/privacy_indicators.py", "socket"),
        ("security/scanner-proto/wcos_broker.py", "socket"),
        ("security/scanner-proto/wcos_dbus.py", "socket"),
        ("security/scanner-proto/wcos_open_gate.py", "socket"),
        ("security/scanner-proto/wcos_update_check.py", "http"),
    }
)
UPSTREAM_LINUX_PATHS_ALLOWED = frozenset(
    {
        "security/landlock/syscalls.c",
        "security/landlock/tsync.c",
    }
)


# Exact generated outputs documented as defaults or historical inspection inputs.
GENERATED_KERNEL_BUILD_OUTPUTS = frozenset(
    {
        "kernel/boot/work/bzImage-wcos",
        "kernel/boot/work/linux-7.3.9/.config",
    }
)


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CrossComponentSecurityPolicyAndZeroTelemetryAuditTest(unittest.TestCase):
    def test_firewall_default_drop_inbound_egress_consistency_and_golden_parity(self) -> None:
        fw_policy = _load_module("fw_policy", FIREWALL_DIR / "fw_policy.py")
        wcos_fw = _load_module("_wcos_audit_wcos_fw", FIREWALL_DIR / "wcos_fw.py")

        default_allow_toml = FIREWALL_DIR / "examples" / "default-allow.toml"
        default_deny_toml = FIREWALL_DIR / "examples" / "default-deny.toml"
        allow_cfg = tomllib.loads(default_allow_toml.read_text(encoding="utf-8"))
        deny_cfg = tomllib.loads(default_deny_toml.read_text(encoding="utf-8"))

        self.assertEqual(allow_cfg["outbound"]["default"], "allow")
        self.assertEqual(allow_cfg["wineserver"]["network"], "deny")
        self.assertEqual(deny_cfg["outbound"]["default"], "deny")
        self.assertEqual(deny_cfg["wineserver"]["network"], "deny")

        # Verify golden nftables files enforce default-drop inbound and expected egress policy
        for name, expected_out in (
            ("default-allow.nft", "accept"),
            ("default-deny.nft", "drop"),
            ("fallback.nft", "accept"),
        ):
            nft = (FIREWALL_DIR / "tests" / "golden" / name).read_text(encoding="utf-8")
            self.assertRegex(
                nft,
                r"chain\s+input\s*\{[^}]*policy\s+drop;",
                f"{name} missing default-drop inbound policy",
            )
            self.assertRegex(
                nft,
                rf"chain\s+output\s*\{{[^}}]*policy\s+{expected_out};",
                f"{name} missing expected output policy {expected_out}",
            )

        # Verify live fw_policy.py + wcos_fw.py render examples identically to golden .nft files
        for stem in ("default-allow", "default-deny"):
            parsed = fw_policy.load_policy(str(FIREWALL_DIR / "examples" / f"{stem}.toml"))
            rendered, _skipped = wcos_fw.generate(parsed)
            wcos_fw.lint_script(rendered)
            golden = (FIREWALL_DIR / "tests" / "golden" / f"{stem}.nft").read_text(encoding="utf-8")
            self.assertEqual(rendered, golden, f"wcos_fw.generate({stem}.toml) drifted from golden")

        fallback_rendered = wcos_fw.fallback_script()
        wcos_fw.lint_script(fallback_rendered)
        fallback_golden = (FIREWALL_DIR / "tests" / "golden" / "fallback.nft").read_text(encoding="utf-8")
        self.assertEqual(fallback_rendered, fallback_golden, "wcos_fw.fallback_script() drifted from golden")

    def test_broker_dbus_policy_open_gate_and_sandbox_bounds(self) -> None:
        # 1. D-Bus policy XML: default deny, root owns, least-privilege callers
        tree = ET.parse(DBUS_DIR / "org.wcos.Security1.conf")
        policies = tree.getroot().findall("policy")
        by_key = {tuple(sorted(p.attrib.items())): p for p in policies}

        default_pol = by_key.get((("context", "default"),))
        self.assertIsNotNone(default_pol, "missing context='default' D-Bus policy")
        default_denies = [(c.tag, c.attrib) for c in default_pol]
        self.assertIn(("deny", {"own": "org.wcos.Security1"}), default_denies)
        self.assertIn(("deny", {"send_destination": "org.wcos.Security1"}), default_denies)

        root_pol = by_key.get((("user", "root"),))
        self.assertIsNotNone(root_pol, "missing user='root' D-Bus policy")
        self.assertIn(("allow", {"own": "org.wcos.Security1"}), [(c.tag, c.attrib) for c in root_pol])

        # Non-root callers must not own the bus name or invoke privileged admin methods
        for key, pol in by_key.items():
            if key in ((("user", "root"),), (("context", "default"),)):
                continue
            for child in pol:
                self.assertNotIn("own", child.attrib, f"non-root {key} may not own bus name")
                member = child.attrib.get("send_member", "")
                self.assertNotIn(
                    member,
                    {"Quarantine", "Restore", "Delete", "Reload", "UpdateDefinitions"},
                    f"non-root {key} granted privileged member {member}",
                )

        # 2. DN-0005: FAN_OPEN_PERM open-gate must stay off by default
        open_gate = json.loads((DBUS_DIR / "open-gate.json").read_text(encoding="utf-8"))
        self.assertIs(open_gate.get("enabled"), False, "open-gate.json must keep enabled=false by default")

        # 3. Sandbox hardening invariants (PR_SET_NO_NEW_PRIVS, rlimits, seccomp allow-list)
        sandbox_src = (SCANNER_DIR / "sandbox.py").read_text(encoding="utf-8")
        for token in (
            "PR_SET_NO_NEW_PRIVS",
            "RLIMIT_AS",
            "RLIMIT_NOFILE",
            "RLIMIT_CPU",
            "RLIMIT_FSIZE",
            "seccomp",
        ):
            self.assertIn(token, sandbox_src, f"sandbox.py missing required bound {token}")

        # 4. Quarantine & YARA definition bounds (non-executable vault, includes=False)
        quarantine_src = (SCANNER_DIR / "quarantine.py").read_text(encoding="utf-8")
        self.assertIn("0o700", quarantine_src, "quarantine.py missing 0o700 vault directory mode")
        scan_src = (SCANNER_DIR / "wcos_scan.py").read_text(encoding="utf-8")
        self.assertIn("includes=False", scan_src, "wcos_scan.py must disable YARA includes")

    def test_rust_verifier_fail_closed_paths_and_json_parity(self) -> None:
        self.assertEqual(
            SECURITY_JSON_RS.read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        unsafe_word = "un" + "safe"
        forbid_directive = f"#![forbid({unsafe_word}_code)]"
        word_re = re.compile(rf"\b{unsafe_word}\b")
        for rs_file in sorted((RUST_VERIFIER_DIR / "src").glob("*.rs")):
            stripped = rs_file.read_text(encoding="utf-8").replace(forbid_directive, "")
            self.assertIsNone(word_re.search(stripped), f"forbidden keyword in {rs_file.name}")

        res = subprocess.run(
            ["cargo", "test", "--offline", "--locked", "-j2", "--test", "bundle", "--test", "cli"],
            cwd=str(RUST_VERIFIER_DIR),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"rust-verifier fail-closed integration tests failed:\n{res.stdout}\n{res.stderr}",
        )

    def test_zero_telemetry_and_offline_defaults_across_security_runtime(self) -> None:
        # OFFICIAL_SOURCE must stay empty (offline-first, no hardcoded phone-home URL)
        update_src = (SCANNER_DIR / "wcos_update_check.py").read_text(encoding="utf-8")
        self.assertRegex(
            update_src,
            r'(?m)^OFFICIAL_SOURCE\s*=\s*""',
            "wcos_update_check.py OFFICIAL_SOURCE must remain empty by default",
        )

        # AST audit of all non-test runtime Python files under security/
        unexpected: list[tuple[str, str]] = []
        for py_file in sorted(SECURITY_DIR.rglob("*.py")):
            rel = str(py_file.relative_to(REPO_ROOT))
            if "/tests/" in rel or py_file.name.startswith("test_") or py_file.name.endswith("_test.py"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for top in names:
                    if top in FORBIDDEN_NET_TELEMETRY_MODULES:
                        unexpected.append((rel, top))
                    elif top in {"urllib", "http", "socket"} and (rel, top) not in ALLOWED_SOCKET_OR_HTTP_MODULES:
                        unexpected.append((rel, top))

        self.assertEqual(unexpected, [], f"unexpected network/telemetry imports under security/: {unexpected}")

    def test_docs_security_accuracy_and_strict_spdx(self) -> None:
        md_files = sorted(DOCS_SECURITY_DIR.glob("*.md"))
        self.assertGreaterEqual(len(md_files), 20, "expected docs/security/*.md suite docs")

        path_re = re.compile(r"`((?:security|docs|kernel|compat|testing|shell)/[A-Za-z0-9_./-]+)`")
        missing_refs: list[tuple[str, str]] = []
        for md in md_files:
            txt = md.read_text(encoding="utf-8")
            self.assertTrue(txt.strip(), f"empty doc: {md.name}")
            for m in path_re.finditer(txt):
                ref = m.group(1).rstrip(".,;:")
                if "*" in ref or "<" in ref or "..." in ref or ref.endswith("/"):
                    continue
                if ref in UPSTREAM_LINUX_PATHS_ALLOWED:
                    continue
                if ref in GENERATED_KERNEL_BUILD_OUTPUTS:
                    # Build outputs are absent from a clean checkout. Require that they
                    # remain ignored and that their tracked parent directory exists.
                    ignored = subprocess.run(
                        ["git", "check-ignore", "-q", "--no-index", "--", ref],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    self.assertEqual(ignored.returncode, 0, f"generated build output is not ignored: {ref}")
                    self.assertTrue((REPO_ROOT / "kernel" / "boot").is_dir())
                    continue
                if not (REPO_ROOT / ref).exists():
                    missing_refs.append((md.name, ref))
        self.assertEqual(missing_refs, [], f"broken repo path refs in docs/security/: {missing_refs}")

        # Verify strict SPDX headers on all tracked code files under security/ (excluding vendor/)
        git_ls = subprocess.run(
            ["git", "ls-files", "--", "security/"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        missing_spdx: list[str] = []
        for rel in git_ls.stdout.splitlines():
            if not rel.strip() or "/vendor/" in f"/{rel}":
                continue
            p = REPO_ROOT / rel
            if p.is_file() and p.suffix in {".py", ".sh", ".rs", ".c", ".h"}:
                if "SPDX-License-Identifier:" not in p.read_text(encoding="utf-8", errors="replace")[:512]:
                    missing_spdx.append(rel)
        self.assertEqual(missing_spdx, [], f"missing SPDX under security/: {missing_spdx}")


if __name__ == "__main__":
    unittest.main()
