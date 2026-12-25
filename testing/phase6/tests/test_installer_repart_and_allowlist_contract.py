#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for installer/repart.d/*.conf,
installer/package_allowlist.toml, installer/repart_validate.py,
installer/answer_file.py, and installer/install_plan.py.

Verifies partition/allow-list parity, offline/privacy invariants, fail-closed
BitLocker and target-path guards, SPDX headers, and zero-network AST hygiene.
Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import configparser
import re
import sys
import tempfile
import tomllib
import unittest
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER_DIR = REPO_ROOT / "installer"
REPART_DIR = INSTALLER_DIR / "repart.d"
ALLOWLIST_TOML = INSTALLER_DIR / "package_allowlist.toml"
REPART_VALIDATE_PY = INSTALLER_DIR / "repart_validate.py"
ANSWER_FILE_PY = INSTALLER_DIR / "answer_file.py"
INSTALL_PLAN_PY = INSTALLER_DIR / "install_plan.py"
BUILD_IMAGE_SH = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
INSTALL_DESKTOP_SH = REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import answer_file as af  # noqa: E402
import install_plan as ip  # noqa: E402
import repart_validate as rv  # noqa: E402

EXPECTED_REPART_FILES = (
    "10-esp.conf",
    "20-root-a.conf",
    "30-root-b.conf",
    "40-data.conf",
)

EXPECTED_ALLOWLIST_GROUPS = {
    "base_os",
    "compat_wine",
    "desktop_shell",
    "wcos_first_party",
}

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _parse_repart_ini(path: Path) -> dict[str, str]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str  # preserve exact systemd-repart key casing
    parser.read_string(path.read_text(encoding="utf-8"))
    if parser.sections() != ["Partition"]:
        raise AssertionError(f"{path.name}: expected sole [Partition] section, got {parser.sections()}")
    return dict(parser.items("Partition"))


def _clean_answer_dict(*, install_type: str = "alongside", confirm_erase: bool = False) -> dict[str, object]:
    return {
        "meta": {"schema_version": 1, "mode": "unattended"},
        "install": {
            "install_type": install_type,
            "confirm_erase_disk": confirm_erase,
            "offline_mode": True,
            "locale": "en_US.UTF-8",
            "keyboard": "us",
            "timezone": "UTC",
            "theme": "aurora",
            "encryption": False,
        },
        "account": {
            "account_type": "local",
            "username": "wcosuser",
            "full_name": "WCOS Tester",
            "password_mode": "password",
            "password_hash": "$6$testsalt12345678$abcdefghijklmnopqrstuvwxyz0123456789ABCDEF",
            "acknowledge_no_password_warning": False,
        },
        "privacy": {
            "diagnostic_reports": False,
            "security_cloud_lookups": False,
            "security_sample_upload": False,
            "location_services": False,
            "ads_and_promotions": False,
            "bundled_third_party_apps": False,
            "anonymous_update_checks": False,
        },
        "search": {"choice": "none", "custom_url": ""},
    }


class TestInstallerRepartAndAllowlistContract(unittest.TestCase):
    def test_repart_conf_inventory_ab_symmetry_and_build_image_uuid_parity(self) -> None:
        actual_files = tuple(sorted(p.name for p in REPART_DIR.glob("*.conf")))
        self.assertEqual(actual_files, EXPECTED_REPART_FILES)

        parsed: dict[str, dict[str, str]] = {}
        seen_labels: set[str] = set()
        seen_uuids: set[str] = set()
        priorities: list[int] = []

        for name in EXPECTED_REPART_FILES:
            items = _parse_repart_ini(REPART_DIR / name)
            parsed[name] = items
            unknown = set(items.keys()) - rv.ALLOWED_REPART_KEYS
            self.assertEqual(unknown, set(), f"{name} has unknown repart keys: {unknown}")
            self.assertIn(items["Type"], rv.DPS_TYPE_GUIDS, f"{name} has invalid Type")
            self.assertIn(items["Format"], rv.ALLOWED_FORMATS, f"{name} has invalid Format")

            label = items["Label"]
            self.assertNotIn(label, seen_labels, f"duplicate Label {label}")
            seen_labels.add(label)

            part_uuid = str(uuid.UUID(items["UUID"]))
            self.assertEqual(part_uuid, items["UUID"].lower(), f"{name} UUID not canonical lowercase")
            self.assertNotIn(part_uuid, seen_uuids, f"duplicate UUID {part_uuid}")
            seen_uuids.add(part_uuid)

            priorities.append(int(items["Priority"]))

        self.assertEqual(priorities, sorted(priorities), "repart priorities must be non-decreasing")

        # Slot A and Slot B symmetry for atomic A/B updates.
        slot_a = parsed["20-root-a.conf"]
        slot_b = parsed["30-root-b.conf"]
        for key in ("Type", "Format", "SizeMinBytes", "SizeMaxBytes", "Minimize", "Priority"):
            self.assertEqual(slot_a.get(key), slot_b.get(key), f"A/B mismatch on {key}")
        self.assertEqual(slot_a["Type"], "root-x86-64")
        self.assertEqual(slot_a["Minimize"], "off")

        # Persistent data partition must survive factory reset and grow with Weight.
        data = parsed["40-data.conf"]
        self.assertEqual(data["Type"], "linux-generic")
        self.assertEqual(data["FactoryReset"], "no")
        self.assertGreater(int(data["Weight"]), 0)
        self.assertGreaterEqual(rv.parse_size_bytes(data["SizeMinBytes"]), rv.MIN_DATA_BYTES)

        # Cross-artifact PARTUUID parity with kernel/systemd-image/build-image.sh.
        build_sh = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn(slot_a["UUID"], build_sh, "build-image.sh missing wcos-root-a PARTUUID")
        self.assertIn(data["UUID"], build_sh, "build-image.sh missing wcos-data PARTUUID")

        # End-to-end dry-run GPT planning + CRC + A/B slot isolation on sparse temp file.
        defs, findings = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(findings, [], f"unexpected repart findings: {findings}")
        self.assertEqual(rv.validate_wcos_ab_invariants(defs), [])
        plan = rv.plan_layout(defs, 32 * 1024**3)
        self.assertEqual(len(plan.partitions), 4)
        for part in plan.partitions:
            self.assertEqual(part.first_lba % 2048, 0, f"{part.label} not 1 MiB aligned")

        with tempfile.TemporaryDirectory(prefix="wcos-phase6-repart-") as tmpdir:
            tmp_img = Path(tmpdir) / "dryrun-gpt.img"
            rv.write_dry_run_gpt(plan, tmp_img)
            rv.verify_gpt_image(tmp_img, expected_plan=plan)
            rv.verify_slot_reimage_isolation(plan, tmp_img)

    def test_package_allowlist_schema_hygiene_and_build_image_parity(self) -> None:
        raw = tomllib.loads(ALLOWLIST_TOML.read_text(encoding="utf-8"))
        self.assertEqual(raw["meta"]["schema_version"], 1)
        self.assertEqual(raw["meta"]["policy"], "ADR-0005")
        self.assertEqual(set(raw["groups"].keys()), EXPECTED_ALLOWLIST_GROUPS)

        all_allowed: set[str] = set()
        for group_name, pkgs in raw["groups"].items():
            self.assertIsInstance(pkgs, list)
            self.assertGreater(len(pkgs), 0, f"group {group_name} must not be empty")
            self.assertEqual(pkgs, sorted(set(pkgs)), f"group {group_name} must be sorted & unique")
            overlap = all_allowed & set(pkgs)
            self.assertEqual(overlap, set(), f"duplicate packages across groups: {overlap}")
            all_allowed.update(pkgs)

        forbidden_exact = set(raw["forbidden"]["exact"])
        forbidden_prefixes = tuple(raw["forbidden"]["prefixes"])
        self.assertEqual(all_allowed & forbidden_exact, set(), "allowed package in forbidden.exact")
        for pkg in all_allowed:
            for pref in forbidden_prefixes:
                self.assertFalse(pkg.startswith(pref), f"allowed pkg {pkg} matches forbidden prefix {pref}")

        for must_block in (
            "chromium",
            "firefox-esr",
            "google-chrome-stable",
            "microsoft-edge-stable",
            "popularity-contest",
            "snapd",
            "ubuntu-report",
            "whoopsie",
        ):
            self.assertIn(must_block, forbidden_exact)
        for must_prefix in ("adware-", "google-chrome", "microsoft-", "telemetry-"):
            self.assertIn(must_prefix, forbidden_prefixes)

        # Live parity against build-image.sh + install-desktop.sh.
        allowlist = af.load_package_allowlist(ALLOWLIST_TOML)
        installed = af.extract_build_image_packages(BUILD_IMAGE_SH, INSTALL_DESKTOP_SH)
        self.assertGreater(len(installed), 0)
        res = af.check_package_allowlist(installed, allowlist)
        self.assertTrue(res["ok"], f"build-image packages failed allow-list: {res}")
        self.assertEqual(res["unexpected"], [])
        self.assertEqual(res["forbidden"], [])
        self.assertEqual(res["invalid_names"], [])

        # Fail-closed check when forbidden or unexpected packages are injected.
        bad_res = af.check_package_allowlist([*installed, "snapd", "telemetry-agent", "rogue-pkg"], allowlist)
        self.assertFalse(bad_res["ok"])
        self.assertIn("snapd", bad_res["forbidden"])
        self.assertIn("telemetry-agent", bad_res["forbidden"])
        self.assertIn("rogue-pkg", bad_res["unexpected"])

    def test_answer_file_offline_privacy_and_fail_closed_defaults(self) -> None:
        self.assertEqual(af.ALLOWED_THEMES, frozenset({"aurora", "glass-silk", "dusk-ridges"}))
        self.assertTrue({"none", "decide_later"}.issubset(af.ALLOWED_SEARCH_CHOICES))
        self.assertTrue({"root", "wcos-app"}.issubset(af.RESERVED_USERNAMES))

        # Valid offline privacy-first answer file passes strict defaults check.
        cfg, findings = af.validate_answer_data(_clean_answer_dict(), require_privacy_defaults=True)
        self.assertIsNotNone(cfg)
        self.assertEqual(findings, [])

        # Fail-closed rejections for non-offline, ads/bloat, cloud account, and reserved username.
        for mutate_desc, mutator in (
            ("offline_mode=False", lambda d: d["install"].__setitem__("offline_mode", False)),
            ("ads_and_promotions=True", lambda d: d["privacy"].__setitem__("ads_and_promotions", True)),
            ("bundled_third_party_apps=True", lambda d: d["privacy"].__setitem__("bundled_third_party_apps", True)),
            ("cloud account_type", lambda d: d["account"].__setitem__("account_type", "cloud")),
            ("reserved username root", lambda d: d["account"].__setitem__("username", "root")),
        ):
            with self.subTest(case=mutate_desc):
                data = _clean_answer_dict()
                mutator(data)
                bad_cfg, bad_findings = af.validate_answer_data(data, require_privacy_defaults=True)
                self.assertIsNone(bad_cfg)
                self.assertGreater(len(bad_findings), 0)

        # Symlink refusal on load_answer_file.
        with tempfile.TemporaryDirectory(prefix="wcos-phase6-af-") as tmpdir:
            real_file = Path(tmpdir) / "real.toml"
            real_file.write_text("[meta]\nschema_version = 1\n", encoding="utf-8")
            link_file = Path(tmpdir) / "link.toml"
            link_file.symlink_to(real_file)
            with self.assertRaises(af.AnswerFileError):
                af.load_answer_file(link_file)

    def test_install_plan_safety_guards_and_bitlocker_fail_closed(self) -> None:
        for unsafe in (Path("/dev/sda"), Path("/proc/self/cmdline"), Path("/sys/kernel/notes")):
            with self.subTest(path=str(unsafe)):
                with self.assertRaises(rv.UnsafeTargetError):
                    rv.assert_safe_temp_image_path(unsafe)

        with tempfile.TemporaryDirectory(prefix="wcos-phase6-ip-") as tmpdir:
            dev_link = Path(tmpdir) / "dev_link.img"
            dev_link.symlink_to(Path("/dev/null"))
            with self.assertRaises(rv.UnsafeTargetError):
                rv.assert_safe_temp_image_path(dev_link)

            dir_link = Path(tmpdir) / "dir_link"
            dir_link.symlink_to(Path(tmpdir))
            with self.assertRaises(rv.UnsafeTargetError):
                rv.assert_safe_temp_image_path(dir_link)

            real_json = Path(tmpdir) / "fixture.json"
            real_json.write_text("{}", encoding="utf-8")
            link_json = Path(tmpdir) / "link_fixture.json"
            link_json.symlink_to(real_json)
            with self.assertRaises((ip.InstallPlanError, rv.UnsafeTargetError)):
                ip.load_disk_fixture_json(link_json)

        required_bytes = 24 * 1024**3
        clean_windows_disk = ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=40 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture("esp", "vfat", 512 * 1024**2, windows_boot=True),
                ip.DiskPartitionFixture("windows", "ntfs", 64 * 1024**3, bitlocker=False),
            ),
        )
        bitlocker_disk = ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=40 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture("esp", "vfat", 512 * 1024**2, windows_boot=True),
                ip.DiskPartitionFixture("windows", "ntfs", 64 * 1024**3, bitlocker=True),
            ),
        )

        alongside_cfg, findings = af.validate_answer_data(_clean_answer_dict(install_type="alongside"))
        self.assertEqual(findings, [])
        assert alongside_cfg is not None

        ok_res = ip.evaluate_dual_boot_preflight(clean_windows_disk, alongside_cfg, required_bytes)
        self.assertTrue(ok_res.ok, f"expected clean alongside preflight to pass: {ok_res}")
        self.assertTrue(ok_res.windows_detected)
        self.assertTrue(ok_res.windows_boot_preserved)
        self.assertFalse(ok_res.bitlocker_detected)

        # BitLocker disk must fail closed for replace_disk unless allow_bitlocker_erase=True.
        replace_cfg, r_findings = af.validate_answer_data(
            _clean_answer_dict(install_type="replace_disk", confirm_erase=True)
        )
        self.assertEqual(r_findings, [])
        assert replace_cfg is not None

        bl_blocked = ip.evaluate_dual_boot_preflight(
            bitlocker_disk, replace_cfg, required_bytes, allow_bitlocker_erase=False
        )
        self.assertFalse(bl_blocked.ok)
        self.assertTrue(bl_blocked.bitlocker_detected)
        self.assertGreater(len(bl_blocked.findings), 0)

    def test_spdx_headers_syntax_and_zero_network_invariants(self) -> None:
        py_files = (
            REPART_VALIDATE_PY,
            ANSWER_FILE_PY,
            INSTALL_PLAN_PY,
            Path(__file__).resolve(),
        )
        for py_path in py_files:
            with self.subTest(file=py_path.name):
                src = py_path.read_text(encoding="utf-8")
                head = "\n".join(src.splitlines()[:5])
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
                tree = ast.parse(src, filename=str(py_path))
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])
                self.assertEqual(imported & FORBIDDEN_NET_MODULES, set())

        # Config and allow-list files must contain zero external URLs.
        for cfg_path in (*sorted(REPART_DIR.glob("*.conf")), ALLOWLIST_TOML):
            with self.subTest(config=cfg_path.name):
                text = cfg_path.read_text(encoding="utf-8")
                self.assertIsNone(URL_RE.search(text), f"{cfg_path.name} contains an external URL")


if __name__ == "__main__":
    unittest.main()
