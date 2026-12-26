#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Static offline audit & hygiene contract for kernel/config/ (.config + hardware
fragments) and kernel/tests/*.py."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import py_compile
import re
import unittest

REPO = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO / "kernel" / "config"
KERNEL_TESTS_DIR = REPO / "kernel" / "tests"
SUITE_TOML = REPO / "testing" / "smoke" / "suite.toml"

CONFIG_SET_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
CONFIG_UNSET_RE = re.compile(r"^# (CONFIG_[A-Z0-9_]+) is not set$")

REQUIRED_WCOS_HARDENING = {
    "CONFIG_SECCOMP": "y",
    "CONFIG_SECCOMP_FILTER": "y",
    "CONFIG_FANOTIFY": "y",
    "CONFIG_FANOTIFY_ACCESS_PERMISSIONS": "y",
    "CONFIG_BPF_SYSCALL": "y",
    "CONFIG_BPF_JIT": "y",
    "CONFIG_BPF_LSM": "y",
    "CONFIG_CGROUP_BPF": "y",
    "CONFIG_SECURITY_LANDLOCK": "y",
    "CONFIG_SECURITY_LOCKDOWN_LSM": "y",
    "CONFIG_SECURITY_YAMA": "y",
    "CONFIG_SECURITY_SAFESETID": "y",
    "CONFIG_NETFILTER": "y",
    "CONFIG_NF_TABLES": "y",
    "CONFIG_NF_TABLES_INET": "y",
    "CONFIG_NF_CONNTRACK": "y",
    "CONFIG_NFT_CT": "y",
    "CONFIG_NFT_SOCKET": "y",
    "CONFIG_NFT_REJECT": "y",
    "CONFIG_NFT_REJECT_INET": "y",
    "CONFIG_NFT_LIMIT": "y",
    "CONFIG_NFT_LOG": "y",
    "CONFIG_NF_LOG_SYSLOG": "y",
    "CONFIG_AUDIT": "y",
    "CONFIG_AUDITSYSCALL": "y",
    "CONFIG_X86_USER_SHADOW_STACK": "y",
    "CONFIG_INTEGRITY_SIGNATURE": "y",
    "CONFIG_IMA": "y",
    "CONFIG_EVM": "y",
    "CONFIG_MODULE_SIG": "y",
    "CONFIG_FORTIFY_SOURCE": "y",
    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON": "y",
    "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT": "y",
}

FORBIDDEN_INSECURE_DEBUG_OPTIONS = {
    "CONFIG_DEVMEM",
    "CONFIG_DEVKMEM",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
    "CONFIG_KGDB",
    "CONFIG_DEBUG_FS",
    "CONFIG_PROC_KCORE",
    "CONFIG_ACPI_CUSTOM_METHOD",
    "CONFIG_COMPAT_BRK",
    "CONFIG_DEBUG_INFO",
    "CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT",
    "CONFIG_USERFAULTFD",
}

LSM_TO_CONFIG = {
    "landlock": "CONFIG_SECURITY_LANDLOCK",
    "lockdown": "CONFIG_SECURITY_LOCKDOWN_LSM",
    "yama": "CONFIG_SECURITY_YAMA",
    "safesetid": "CONFIG_SECURITY_SAFESETID",
    "integrity": "CONFIG_INTEGRITY_SIGNATURE",
    "bpf": "CONFIG_BPF_LSM",
}

FORBIDDEN_NET_IMPORTS = {
    "http",
    "http.client",
    "urllib",
    "urllib.request",
    "socket",
    "requests",
    "aiohttp",
    "httpx",
    "ftplib",
    "smtplib",
    "xmlrpc",
}

# Split host-path tokens so this contract itself never embeds literal host paths.
FORBIDDEN_HOST_PATH_PATTERNS = (
    re.compile("/" + "home/" + "(?:box|wcos)(?=/|$)", re.IGNORECASE),
    re.compile("/" + "workspace/(?:wincompat-os|wcos-)", re.IGNORECASE),
    re.compile("/" + "cursor/stores/", re.IGNORECASE),
    re.compile(r"[A-Za-z]:\\+WCOS-(?:VM|Stage)", re.IGNORECASE),
)


def _parse_kconfig(path: Path) -> tuple[dict[str, str], list[tuple[int, str, str, str]]]:
    vals: dict[str, str] = {}
    conflicts: list[tuple[int, str, str, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = CONFIG_SET_RE.match(line)
        if m:
            key, val = m.group(1), m.group(2)
            if key in vals and vals[key] != val:
                conflicts.append((lineno, key, vals[key], val))
            vals[key] = val
            continue
        m_unset = CONFIG_UNSET_RE.match(line)
        if m_unset:
            key = m_unset.group(1)
            if key in vals and vals[key] != "n":
                conflicts.append((lineno, key, vals[key], "n"))
            vals[key] = "n"
    return vals, conflicts


class TestKernelConfigHardeningAndTestsHygieneContract(unittest.TestCase):
    def test_kernel_config_hardening_options_and_zero_insecure_debug_options(self) -> None:
        cfg_files = sorted(CONFIG_DIR.rglob("*.config"))
        self.assertGreaterEqual(len(cfg_files), 10)

        wcos_path = CONFIG_DIR / "wcos.config"
        self.assertTrue(wcos_path.is_file())
        wcos_vals, wcos_conflicts = _parse_kconfig(wcos_path)
        self.assertEqual(wcos_conflicts, [], msg=f"intra-file conflicts in wcos.config: {wcos_conflicts}")

        for opt, expected in REQUIRED_WCOS_HARDENING.items():
            self.assertEqual(
                wcos_vals.get(opt),
                expected,
                msg=f"wcos.config missing or weakened hardening option {opt}={expected}",
            )

        lsm_raw = wcos_vals.get("CONFIG_LSM", "")
        self.assertTrue(lsm_raw.startswith('"') and lsm_raw.endswith('"'))
        lsm_list = [tok.strip() for tok in lsm_raw.strip('"').split(",") if tok.strip()]
        for lsm_name, cfg_opt in LSM_TO_CONFIG.items():
            self.assertIn(lsm_name, lsm_list, msg=f"CONFIG_LSM missing {lsm_name}")
            self.assertEqual(wcos_vals.get(cfg_opt), "y", msg=f"{cfg_opt} must be =y for LSM {lsm_name}")

        hw_seen: dict[str, tuple[str, str]] = {}
        for cf in cfg_files:
            rel = str(cf.relative_to(REPO))
            head = cf.read_text(encoding="utf-8")[:300]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, msg=f"missing MPL-2.0 SPDX in {rel}")

            vals, conflicts = _parse_kconfig(cf)
            self.assertEqual(conflicts, [], msg=f"intra-file conflicts in {rel}: {conflicts}")

            for bad_opt in FORBIDDEN_INSECURE_DEBUG_OPTIONS:
                val = vals.get(bad_opt)
                self.assertNotIn(
                    val,
                    ("y", "m"),
                    msg=f"insecure debug option {bad_opt}={val} enabled in {rel}",
                )

            if cf != wcos_path:
                for opt, val in vals.items():
                    if opt in wcos_vals:
                        self.assertEqual(
                            val,
                            wcos_vals[opt],
                            msg=f"fragment {rel} conflicts with wcos.config on {opt}: {val} vs {wcos_vals[opt]}",
                        )
            if rel.startswith("kernel/config/hardware/"):
                for opt, val in vals.items():
                    if opt in hw_seen:
                        prev_rel, prev_val = hw_seen[opt]
                        self.assertEqual(
                            val,
                            prev_val,
                            msg=f"inter-fragment conflict on {opt}: {prev_rel}={prev_val} vs {rel}={val}",
                        )
                    hw_seen[opt] = (rel, val)

    def test_kernel_tests_spdx_mode_shebang_ast_and_isolation_hygiene(self) -> None:
        test_files = sorted(KERNEL_TESTS_DIR.glob("*.py"))
        self.assertGreaterEqual(len(test_files), 12)

        for tf in test_files:
            rel = str(tf.relative_to(REPO))
            mode = os.stat(tf).st_mode & 0o777
            self.assertEqual(mode, 0o755, msg=f"{rel} must have mode 0755 (got {oct(mode)})")

            src = tf.read_text(encoding="utf-8")
            lines = src.splitlines()
            self.assertTrue(lines and lines[0] == "#!/usr/bin/env python3", msg=f"{rel} missing python3 shebang")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], msg=f"{rel} missing MPL-2.0 SPDX")
            py_compile.compile(str(tf), doraise=True)

            for pat in FORBIDDEN_HOST_PATH_PATTERNS:
                self.assertIsNone(pat.search(src), msg=f"{rel} contains hardcoded host path matching {pat.pattern}")

            tree = ast.parse(src, filename=str(tf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, msg=rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, msg=rel)
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"{rel}:{node.lineno} uses forbidden shell=True")

    def test_kernel_tests_zero_pythonpath_in_suite_toml(self) -> None:
        self.assertTrue(SUITE_TOML.is_file())
        text = SUITE_TOML.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            if "kernel/tests/" in line:
                self.assertNotIn("PYTHONPATH", line, msg=f"suite.toml:{lineno} must not set PYTHONPATH")


if __name__ == "__main__":
    unittest.main()
