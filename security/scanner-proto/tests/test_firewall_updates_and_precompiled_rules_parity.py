#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only doc-to-code parity tests for firewall, signed definitions, update check, and precompiled rules.

Verifies fail-closed parity between:
  - docs/security/FIREWALL.md <-> security/firewall/{fw_policy,wcos_fw}.py & kernel/config/wcos.config
  - docs/security/DEFINITIONS_UPDATE.md <-> security/scanner-proto/{definitions,wcos_defs}.py
  - docs/security/UPDATE_CHECK.md <-> security/scanner-proto/{wcos_update_check,wcos_update_install}.py & systemd units
  - docs/security/PRECOMPILED_RULES_DESIGN.md <-> security/scanner-proto/precompiled_rules.py

Host-only, zero network, no QEMU, no yara-python required.
"""
from __future__ import annotations

import ast
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
SECURITY_DIR = SCANNER_DIR.parent
FIREWALL_DIR = SECURITY_DIR / "firewall"
REPO_ROOT = SECURITY_DIR.parent

for _p in (str(SCANNER_DIR), str(FIREWALL_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import definitions  # noqa: E402
import fw_policy  # noqa: E402
import precompiled_rules  # noqa: E402
import wcos_defs  # noqa: E402
import wcos_fw  # noqa: E402
import wcos_update_check  # noqa: E402
import wcos_update_install  # noqa: E402

FIREWALL_DOC = REPO_ROOT / "docs" / "security" / "FIREWALL.md"
DEFS_DOC = REPO_ROOT / "docs" / "security" / "DEFINITIONS_UPDATE.md"
UPDATE_DOC = REPO_ROOT / "docs" / "security" / "UPDATE_CHECK.md"
PRECOMPILED_DOC = REPO_ROOT / "docs" / "security" / "PRECOMPILED_RULES_DESIGN.md"
KERNEL_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"
SYSTEMD_DIR = SCANNER_DIR / "systemd"

NETWORK_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "aiohttp", "httpx", "ftplib", "smtplib", "xmlrpc"}
)
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


class FirewallUpdatesPrecompiledParityTests(unittest.TestCase):
    def test_firewall_doc_and_nftables_generator_parity(self) -> None:
        doc = FIREWALL_DOC.read_text(encoding="utf-8")
        self.assertIn("`inet wcos_fw`", doc)
        self.assertIn('`outbound.default = "allow"`', doc)
        self.assertIn('`outbound.deny_mode` defaults to `"reject"`', doc)
        self.assertIn("`wcos.slice`", doc)
        self.assertIn("`app-<id>.scope`", doc)
        self.assertIn("exit 3", doc)

        self.assertEqual(wcos_fw.TABLE, "inet wcos_fw")
        self.assertEqual(fw_policy.DEFAULT_CGROUP_BASE, "wcos.slice")
        self.assertEqual(fw_policy.DEFAULT_DENY_MODE, "reject")
        self.assertEqual(fw_policy.APP_UNIT_PREFIX, "app-")
        self.assertEqual(fw_policy.APP_SCOPE_SUFFIX, ".scope")
        self.assertEqual(fw_policy.ACTIONS, ("allow", "deny", "prompt"))
        self.assertEqual(wcos_fw.FALLBACK_EXIT, 3)

        # Kernel dependencies listed in FIREWALL.md must all be built-in (=y) in wcos.config.
        kcfg = KERNEL_CONFIG.read_text(encoding="utf-8")
        for sym in (
            "NF_TABLES",
            "NF_TABLES_INET",
            "NF_CONNTRACK",
            "NFT_CT",
            "NFT_SOCKET",
            "NFT_REJECT",
            "NFT_REJECT_INET",
            "NFT_LIMIT",
            "NFT_LOG",
            "NF_LOG_SYSLOG",
            "CGROUPS",
        ):
            self.assertIn(f"`{sym}`", doc)
            self.assertIn(f"CONFIG_{sym}=y", kcfg, f"missing CONFIG_{sym}=y in wcos.config")
        # SOCK_CGROUP_DATA is selected by CONFIG_NFT_SOCKET=y (noted in wcos.config).
        self.assertIn("`SOCK_CGROUP_DATA`", doc)
        self.assertIn("SOCK_CGROUP_DATA", kcfg)

        # Built-in fallback baseline: inbound default-deny, outbound allow, passes strict linter.
        fb_script = wcos_fw.fallback_script()
        wcos_fw.lint_script(fb_script)
        self.assertIn("add table inet wcos_fw", fb_script)
        self.assertIn("delete table inet wcos_fw", fb_script)
        self.assertIn("type filter hook input priority 0; policy drop;", fb_script)
        self.assertIn("type filter hook output priority 0; policy accept;", fb_script)
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/wineserver.scope"', fb_script)

        # Per-app deny + prompt generation with default reject mode.
        pol = fw_policy.parse_policy(
            b'version = 1\n'
            b'[outbound]\n'
            b'default = "allow"\n'
            b'[[app]]\n'
            b'id = "blocked_app"\n'
            b'action = "deny"\n'
            b'[[app]]\n'
            b'id = "ask_app"\n'
            b'action = "prompt"\n'
        )
        script, skipped = wcos_fw.generate(pol)
        self.assertEqual(skipped, [])
        wcos_fw.lint_script(script)
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/app-blocked_app.scope"', script)
        self.assertIn('WCOS-FW-OUT-DENY app=blocked_app ', script)
        self.assertIn('socket cgroupv2 level 2 "wcos.slice/app-ask_app.scope"', script)
        self.assertIn('WCOS-FW-OUT-PROMPT app=ask_app ', script)
        self.assertIn("reject with icmpx type admin-prohibited", script)
        # wineserver deny rule must appear before per-app rules.
        self.assertLess(script.index("wineserver.scope"), script.index("app-blocked_app.scope"))

        # Fail-closed policy parser & nft script linter checks.
        with self.assertRaises(fw_policy.PolicyError):
            fw_policy.parse_policy(b'version = 1\nunknown_key = true\n[outbound]\ndefault = "allow"\n')
        with self.assertRaises(fw_policy.PolicyError):
            fw_policy.validate_cgroup_path("wcos.slice/../escape")
        with self.assertRaises(wcos_fw.FirewallError):
            wcos_fw.lint_script("flush ruleset\n")
        with self.assertRaises(wcos_fw.FirewallError):
            wcos_fw.lint_script("delete table inet other_table\n")

    def test_definitions_update_doc_and_store_parity(self) -> None:
        doc = DEFS_DOC.read_text(encoding="utf-8")
        self.assertIn("wcos-sig-v1", doc)
        self.assertIn('"WCOS-DEFS-MANIFEST-v1\\0"', doc)
        self.assertIn("120 days", doc)
        self.assertIn("/usr/lib/wcos/security/keys", doc)
        self.assertIn("Every failure exits 2", doc)

        self.assertEqual(definitions.FORMAT, 1)
        self.assertEqual(definitions.ENGINE_API, 1)
        self.assertEqual(definitions.DOMAIN, b"WCOS-DEFS-MANIFEST-v1\x00")
        self.assertEqual(definitions.SIG_MAGIC, "wcos-sig-v1")
        self.assertEqual(definitions.MAX_MANIFEST, 1 << 20)
        self.assertEqual(definitions.MAX_FILES, 1000)
        self.assertEqual(definitions.MAX_FILE_SIZE, 64 << 20)
        self.assertEqual(definitions.MAX_TOTAL, 256 << 20)
        self.assertEqual(definitions.MAX_VALIDITY, 120 * 86400)
        self.assertEqual(definitions.CLOCK_SKEW, 86400)
        self.assertEqual(definitions.MAX_SEQUENCE, 2 ** 53)
        self.assertEqual(
            definitions.TOP_KEYS,
            {"format", "type", "sequence", "version", "created", "expires", "key_id", "min_engine", "files"},
        )
        self.assertEqual(
            definitions.FILE_KEYS,
            {"path", "size", "sha256", "license", "source"},
        )
        self.assertEqual(wcos_defs.DEFAULT_KEYS, "/usr/lib/wcos/security/keys")

        # Strict signature parser fails closed on bad magic or multi-line input.
        with self.assertRaises(definitions.DefinitionsError) as cm:
            definitions.parse_sig_file(b"wrong-magic 0123456789abcdef AAAA\n")
        self.assertEqual(cm.exception.code, "bad_signature_file")

        with self.assertRaises(definitions.DefinitionsError) as cm:
            definitions.parse_sig_file(b"wcos-sig-v1 0123456789abcdef AAAA\nextra\n")
        self.assertEqual(cm.exception.code, "bad_signature_file")

        # Strict manifest parser fails closed on duplicate or unknown keys.
        with self.assertRaises(definitions.DefinitionsError) as cm:
            definitions.parse_manifest(b'{"format": 1, "format": 1}')
        self.assertEqual(cm.exception.code, "bad_manifest")

        with self.assertRaises(definitions.DefinitionsError) as cm:
            definitions.parse_manifest(b'{"format": 1, "unexpected": true}')
        self.assertEqual(cm.exception.code, "bad_manifest")

        # CLI fails closed with exit code 2 and "wcos-defs: <code>:" on stderr.
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = wcos_defs.main(
                    [
                        "verify",
                        "--source",
                        os.path.join(tmp, "missing-src"),
                        "--keys",
                        os.path.join(tmp, "missing-keys"),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertTrue(err.getvalue().startswith("wcos-defs: "), err.getvalue())

    def test_update_check_doc_and_privacy_contract_parity(self) -> None:
        doc = UPDATE_DOC.read_text(encoding="utf-8")
        self.assertIn("User-Agent: WCOS-Update-Check", doc)
        self.assertIn("/var/lib/wcos-update-setting/setting.json", doc)
        self.assertIn("200 MiB", doc)
        self.assertIn("no_server_chosen", doc)
        self.assertIn("setting_unreadable", doc)

        self.assertEqual(wcos_update_check.OFFICIAL_SOURCE, "")
        self.assertEqual(wcos_update_check.USER_AGENT, "WCOS-Update-Check")
        self.assertEqual(wcos_update_check.MODES, ("automatic", "manual", "off"))
        self.assertEqual(wcos_update_check.SETTING_DIR, "/var/lib/wcos-update-setting")
        self.assertEqual(wcos_update_check.SETTING_NAME, "setting.json")
        self.assertEqual(wcos_update_check.KEYS, "/usr/lib/wcos/security/keys")
        self.assertEqual(wcos_update_check.KEEP_FREE, 200 << 20)
        self.assertEqual([name for name, _ in wcos_update_check.FILES], ["manifest.sig", "manifest.json"])

        # Wire-level request bytes match the exact anonymous template in UPDATE_CHECK.md.
        expected_req = (
            b"GET /defs/manifest.json HTTP/1.1\r\n"
            b"Host: updates.example\r\n"
            b"User-Agent: WCOS-Update-Check\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.assertEqual(
            wcos_update_check.request_bytes("updates.example", 443, "/defs", "manifest.json"),
            expected_req,
        )

        # URL parser refuses HTTP, userinfo, query strings, fragments, and traversal.
        for bad_url in (
            "http://updates.example/defs",
            "https://user@updates.example/defs",
            "https://updates.example/defs?id=123",
            "https://updates.example/defs#frag",
            "https://updates.example/../etc",
        ):
            with self.assertRaises(wcos_update_check.CheckError) as cm:
                wcos_update_check.parse_source(bad_url)
            self.assertEqual(cm.exception.code, "bad_source", bad_url)

        # Setting defaults, fail-closed unreadable setting, and zero-network check() in off / no-server modes.
        def _forbid_network(*_args, **_kwargs):
            raise AssertionError("network fetch must not be invoked")

        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "setting")
            os.mkdir(sdir)
            self.assertEqual(wcos_update_check.read_setting(sdir), {"mode": "automatic", "mirror": None})

            res = wcos_update_check.check(
                sdir, os.path.join(tmp, "store"), os.path.join(tmp, "keys"), get=_forbid_network
            )
            self.assertEqual(res, {"state": "no_server_chosen"})

            wcos_update_check.change_setting(sdir, mode="off")
            res_off = wcos_update_check.check(
                sdir, os.path.join(tmp, "store"), os.path.join(tmp, "keys"), pressed=True, get=_forbid_network
            )
            self.assertEqual(res_off, {"state": "off"})

            # Corrupt setting -> setting_unreadable (fail-closed, no request).
            Path(sdir, "setting.json").write_text("{not-json", encoding="utf-8")
            with self.assertRaises(wcos_update_check.CheckError) as cm:
                wcos_update_check.read_setting(sdir)
            self.assertEqual(cm.exception.code, "setting_unreadable")

            # Installer: nothing_to_install when absent, fail-closed on symlinked ready marker.
            dl_dir = os.path.join(tmp, "dl")
            os.mkdir(dl_dir)
            self.assertEqual(
                wcos_update_install.install(dl_dir, os.path.join(tmp, "store"), os.path.join(tmp, "keys")),
                {"state": "nothing_to_install"},
            )
            os.symlink("/nonexistent", os.path.join(dl_dir, "ready"))
            with self.assertRaises(definitions.DefinitionsError) as cm:
                wcos_update_install.install(dl_dir, os.path.join(tmp, "store"), os.path.join(tmp, "keys"))
            self.assertEqual(cm.exception.code, "bad_source")

        # Systemd unit parity: 4-hour randomized timer and networkless hardened installer.
        timer = (SYSTEMD_DIR / "wcos-update-check.timer").read_text(encoding="utf-8")
        self.assertIn("OnUnitActiveSec=4h", timer)
        self.assertIn("RandomizedDelaySec=1h", timer)

        inst_unit = (SYSTEMD_DIR / "wcos-update-install.service").read_text(encoding="utf-8")
        self.assertIn("RestrictAddressFamilies=AF_UNIX", inst_unit)
        self.assertIn("NoNewPrivileges=yes", inst_unit)
        self.assertIn("ProtectSystem=strict", inst_unit)
        self.assertIn("try-reload-or-restart wcos-security-broker.service", inst_unit)

    def test_precompiled_rules_doc_and_fail_closed_loader_parity(self) -> None:
        doc = PRECOMPILED_DOC.read_text(encoding="utf-8")
        self.assertIn("`wcos-compiled-rules`", doc)
        self.assertIn('"WCOS-COMPILED-RULES-v1\\0"', doc)
        self.assertIn("128 MiB", doc)
        self.assertIn("includes=False", doc)
        self.assertIn("pack.json", doc)
        self.assertIn("pack.sig", doc)
        self.assertIn("rules.bin", doc)

        self.assertEqual(precompiled_rules.PACK_FORMAT, 1)
        self.assertEqual(precompiled_rules.PACK_TYPE, "wcos-compiled-rules")
        self.assertEqual(precompiled_rules.PACK_DOMAIN, b"WCOS-COMPILED-RULES-v1\x00")
        self.assertNotEqual(precompiled_rules.PACK_DOMAIN, definitions.DOMAIN)
        self.assertEqual(precompiled_rules.MAX_PACK_RULES_BYTES, 128 << 20)
        self.assertEqual(
            precompiled_rules.PACK_KEYS,
            frozenset(
                {
                    "format",
                    "type",
                    "definitions_sha256",
                    "yara_build",
                    "size",
                    "sha256",
                    "rule_count",
                    "key_id",
                }
            ),
        )
        self.assertEqual(
            precompiled_rules.SKIP_RECORD_KEYS,
            frozenset({"format", "pack_sha256", "definitions_sha256", "yara_build"}),
        )

        # Confirm includes=False is enforced in source rule compilation.
        pc_src = (SCANNER_DIR / "precompiled_rules.py").read_text(encoding="utf-8")
        self.assertIn("includes=False", pc_src)

        # Fail-closed pack metadata & signature parsing.
        with self.assertRaises(precompiled_rules.PrecompiledRulesError):
            precompiled_rules._parse_pack_json(b'{"format": 1, "extra": 2}')
        with self.assertRaises(precompiled_rules.PrecompiledRulesError):
            precompiled_rules._parse_pack_json(b'{"format": 1, "format": 1}')
        with self.assertRaises(precompiled_rules.PrecompiledRulesError):
            precompiled_rules._parse_pack_sig(b"wcos-sig-v1 0123456789abcdef AAAA\n")

        # Persistent BadPackGuard: survives restart, clears on success, fails closed on corrupt record.
        p_hash = "a" * 64
        d_hash = "b" * 64
        yb = "x86_64:" + ("c" * 64)
        with tempfile.TemporaryDirectory() as tmp:
            rec_path = os.path.join(tmp, "bad-pack.json")
            guard = precompiled_rules.BadPackGuard(rec_path)
            self.assertFalse(guard.is_skipped(p_hash, d_hash, yb))

            guard.mark_trying(p_hash, d_hash, yb)
            # Re-instantiate to simulate broker/worker restart.
            guard2 = precompiled_rules.BadPackGuard(rec_path)
            self.assertTrue(guard2.is_skipped(p_hash, d_hash, yb))
            self.assertFalse(guard2.is_skipped("d" * 64, d_hash, yb))

            guard2.clear()
            self.assertFalse(guard2.is_skipped(p_hash, d_hash, yb))

            # Corrupt record fails closed (skips pack so source fallback is used).
            Path(rec_path).write_text("not-valid-json", encoding="utf-8")
            self.assertTrue(guard2.is_skipped(p_hash, d_hash, yb))

    def test_docs_links_and_zero_network_imports(self) -> None:
        for doc_path in (FIREWALL_DOC, DEFS_DOC, UPDATE_DOC, PRECOMPILED_DOC):
            text = doc_path.read_text(encoding="utf-8")
            for raw_target in MD_LINK_RE.findall(text):
                target = raw_target.strip().split()[0]
                if target.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                rel = target.split("#", 1)[0]
                if not rel:
                    continue
                resolved = (doc_path.parent / rel).resolve()
                self.assertTrue(resolved.exists(), f"Broken relative link {target!r} in {doc_path}")

        for py_path in (
            Path(__file__).resolve(),
            FIREWALL_DIR / "fw_policy.py",
            FIREWALL_DIR / "wcos_fw.py",
            SCANNER_DIR / "definitions.py",
            SCANNER_DIR / "wcos_defs.py",
            SCANNER_DIR / "wcos_update_install.py",
            SCANNER_DIR / "precompiled_rules.py",
        ):
            bad = _top_level_imports(py_path) & NETWORK_IMPORTS
            self.assertEqual(bad, set(), f"Unexpected network imports {bad} in {py_path}")


if __name__ == "__main__":
    unittest.main()
