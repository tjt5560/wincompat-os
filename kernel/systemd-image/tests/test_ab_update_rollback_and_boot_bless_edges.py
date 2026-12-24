#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only A/B update rollback and systemd-bless-boot edge-case tests.

Covers FUTURE_STRUCTURE.md Areas 2 & 6 and ADR-0006 #10:
  - A/B slot state transitions and systemd-boot / systemd-bless-boot boot-count
    arithmetic (3-try exhaustion, partial-failure recovery on final try,
    single-try exhaustion, reverse B->A rollback, already-blessed stability).
  - Interrupted-update and missing-slot rollback edge cases (stale .tmp
    staging files, truncated/malformed loader entries, missing kernel payloads,
    duplicate bad entries, and non-default Safe Mode fallback entry).
  - Live execution of kernel/systemd-image/guest/wcos-efi-ready under fast
    mount, delayed mount recovery, persistent mount failure, and timeout.
  - Persistent user-data partition contract (/var/wcos-data and /home bind
    mount, FactoryReset=no, fixed PARTUUID parity across repart.d,
    build-image.sh, and wcos-data-mount) plus bit-for-bit user-data
    preservation across interrupted updates and rollbacks.
  - Static AST zero-network-import guarantee.
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = IMG_DIR / "guest"
REPART_DIR = REPO_ROOT / "installer" / "repart.d"

BUILD_IMAGE_SH = IMG_DIR / "build-image.sh"
EFI_READY_SH = GUEST_DIR / "wcos-efi-ready"
EFI_READY_DROPIN = GUEST_DIR / "10-wcos-efi-ready.bless-boot.conf"
BOOT_CHECK_UNIT = GUEST_DIR / "wcos-boot-check.service"
DATA_MOUNT_SH = GUEST_DIR / "wcos-data-mount"

EXPECTED_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"
EXPECTED_ROOT_A_UUID = "4f68bce3-0000-4000-8000-0000000000a1"
EXPECTED_ROOT_B_UUID = "4f68bce3-0000-4000-8000-0000000000b2"

ENTRY_RE = re.compile(
    r"^(?P<base>[A-Za-z0-9._-]+?)(?:\+(?P<left>\d+)(?:-(?P<done>\d+))?)?\.conf$"
)

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


@dataclass(frozen=True)
class LoaderEntry:
    path: Path
    base: str
    tries_left: int | None  # None => blessed (good)
    tries_done: int
    sort_key: str
    version: int
    linux: str
    options: str

    @property
    def is_blessed(self) -> bool:
        return self.tries_left is None

    @property
    def is_bad(self) -> bool:
        return self.tries_left == 0

    @property
    def is_counting(self) -> bool:
        return self.tries_left is not None and self.tries_left > 0


def parse_loader_entry(path: Path, esp_root: Path) -> LoaderEntry | None:
    """Parse a systemd-boot Type #1 loader entry; return None if malformed or incomplete."""
    if not path.is_file() or path.is_symlink():
        return None
    m = ENTRY_RE.match(path.name)
    if not m:
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if not raw.strip():
        return None

    fields: dict[str, str] = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if len(parts) != 2:
            return None
        fields[parts[0]] = parts[1].strip()

    sort_key = fields.get("sort-key", "")
    linux = fields.get("linux", "")
    options = fields.get("options", "")
    ver_raw = fields.get("version", "")
    if not sort_key or not linux or not options or not ver_raw.isdigit():
        return None

    # Kernel payload referenced by `linux` must exist on ESP and be non-empty.
    kernel_path = esp_root / linux.lstrip("/")
    if not kernel_path.is_file() or kernel_path.is_symlink() or kernel_path.stat().st_size == 0:
        return None

    left = int(m.group("left")) if m.group("left") is not None else None
    done = int(m.group("done")) if m.group("done") is not None else 0
    return LoaderEntry(
        path=path,
        base=m.group("base"),
        tries_left=left,
        tries_done=done,
        sort_key=sort_key,
        version=int(ver_raw),
        linux=linux,
        options=options,
    )


def select_default_entry(esp_root: Path, sort_key: str = "wcos") -> LoaderEntry | None:
    """Model systemd-boot automatic selection for default `wcos-*` entries.

    Bootable entries (blessed or tries_left > 0) sort ahead of bad entries
    (tries_left == 0); within bootable entries, higher version wins. Bad
    entries are never auto-selected when rolling back.
    """
    entries_dir = esp_root / "loader" / "entries"
    if not entries_dir.is_dir():
        return None
    candidates: list[LoaderEntry] = []
    for p in sorted(entries_dir.iterdir()):
        entry = parse_loader_entry(p, esp_root)
        if entry is None or entry.sort_key != sort_key:
            continue
        if entry.is_bad:
            continue
        candidates.append(entry)
    if not candidates:
        return None
    # Higher version first; if tied, prefer blessed over counting, then lexicographical base.
    candidates.sort(
        key=lambda e: (e.version, 1 if e.is_blessed else 0, e.base),
        reverse=True,
    )
    return candidates[0]


def boot_attempt(esp_root: Path, entry: LoaderEntry, health_ok: bool) -> Path:
    """Simulate systemd-boot decrement on boot + systemd-bless-boot rename on health_ok."""
    entries_dir = esp_root / "loader" / "entries"
    if entry.is_blessed:
        # Already blessed: filename is stable across healthy or unhealthy boots.
        return entry.path
    assert entry.tries_left is not None and entry.tries_left > 0
    new_left = entry.tries_left - 1
    new_done = entry.tries_done + 1
    decremented = entries_dir / f"{entry.base}+{new_left}-{new_done}.conf"
    entry.path.rename(decremented)
    if health_ok:
        blessed = entries_dir / f"{entry.base}.conf"
        decremented.rename(blessed)
        return blessed
    return decremented


def write_slot_entry(
    esp_root: Path,
    filename: str,
    *,
    sort_key: str = "wcos",
    version: int,
    slot: str,
    root_uuid: str,
    create_kernel: bool = True,
) -> Path:
    entries_dir = esp_root / "loader" / "entries"
    efi_dir = esp_root / "EFI" / "wcos"
    entries_dir.mkdir(parents=True, exist_ok=True)
    efi_dir.mkdir(parents=True, exist_ok=True)
    kernel_rel = f"/EFI/wcos/bzImage-wcos-{slot}"
    if create_kernel:
        (efi_dir / f"bzImage-wcos-{slot}").write_bytes(b"WCOS-KERNEL-" + slot.encode("ascii"))
    entry_path = entries_dir / filename
    entry_path.write_text(
        f"title    WCOS Slot {slot.upper()}\n"
        f"sort-key {sort_key}\n"
        f"version  {version}\n"
        f"linux    {kernel_rel}\n"
        f"options  root=PARTUUID={root_uuid} ro quiet\n",
        encoding="utf-8",
    )
    return entry_path


def hash_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def read_ini(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    cp.optionxform = str
    cp.read(path, encoding="utf-8")
    return cp


class TestABUpdateRollbackAndBootBlessEdges(unittest.TestCase):
    def test_ab_slot_state_transitions_and_counter_exhaustion(self) -> None:
        """Verify 3-try exhaustion, final-try recovery, 1-try exhaustion, and B->A rollback."""
        # 1) Slot A (+3, v2) fails 3 times -> marked +0-3 bad -> falls back to blessed Slot B (v1).
        with tempfile.TemporaryDirectory() as td:
            esp = Path(td)
            write_slot_entry(esp, "wcos-a+3.conf", version=2, slot="a", root_uuid=EXPECTED_ROOT_A_UUID)
            write_slot_entry(esp, "wcos-b.conf", version=1, slot="b", root_uuid=EXPECTED_ROOT_B_UUID)

            seen = []
            for _ in range(3):
                chosen = select_default_entry(esp)
                self.assertIsNotNone(chosen)
                assert chosen is not None
                self.assertEqual(chosen.base, "wcos-a")
                seen.append(boot_attempt(esp, chosen, health_ok=False).name)

            self.assertEqual(seen, ["wcos-a+2-1.conf", "wcos-a+1-2.conf", "wcos-a+0-3.conf"])
            # 4th boot automatically selects blessed Slot B.
            fallback = select_default_entry(esp)
            self.assertIsNotNone(fallback)
            assert fallback is not None
            self.assertEqual(fallback.base, "wcos-b")
            self.assertTrue(fallback.is_blessed)
            self.assertEqual(boot_attempt(esp, fallback, health_ok=True).name, "wcos-b.conf")

        # 2) Partial-failure recovery: fails twice (+2-1, +1-2), succeeds on 3rd try -> blessed!
        with tempfile.TemporaryDirectory() as td:
            esp = Path(td)
            write_slot_entry(esp, "wcos-a+3.conf", version=2, slot="a", root_uuid=EXPECTED_ROOT_A_UUID)
            write_slot_entry(esp, "wcos-b.conf", version=1, slot="b", root_uuid=EXPECTED_ROOT_B_UUID)

            for outcome in (False, False, True):
                chosen = select_default_entry(esp)
                self.assertIsNotNone(chosen)
                assert chosen is not None
                self.assertEqual(chosen.base, "wcos-a")
                res = boot_attempt(esp, chosen, health_ok=outcome)

            self.assertEqual(res.name, "wcos-a.conf")
            next_boot = select_default_entry(esp)
            self.assertIsNotNone(next_boot)
            assert next_boot is not None
            self.assertEqual(next_boot.base, "wcos-a")
            self.assertTrue(next_boot.is_blessed)

        # 3) Reverse direction: Slot B updated to v3 (+1 single try) while Slot A (v2) is blessed.
        with tempfile.TemporaryDirectory() as td:
            esp = Path(td)
            write_slot_entry(esp, "wcos-a.conf", version=2, slot="a", root_uuid=EXPECTED_ROOT_A_UUID)
            write_slot_entry(esp, "wcos-b+1.conf", version=3, slot="b", root_uuid=EXPECTED_ROOT_B_UUID)

            chosen = select_default_entry(esp)
            self.assertIsNotNone(chosen)
            assert chosen is not None
            self.assertEqual(chosen.base, "wcos-b")
            after_fail = boot_attempt(esp, chosen, health_ok=False)
            self.assertEqual(after_fail.name, "wcos-b+0-1.conf")

            # Immediately rolls back to blessed Slot A.
            rollback = select_default_entry(esp)
            self.assertIsNotNone(rollback)
            assert rollback is not None
            self.assertEqual(rollback.base, "wcos-a")
            self.assertTrue(rollback.is_blessed)

    def test_interrupted_update_and_missing_slot_rollback_edges(self) -> None:
        """Interrupted update artifacts and missing slots never break rollback or shadow good slots."""
        # 1) Interrupted update leaves .tmp staging file, truncated entry, and missing kernel payload.
        with tempfile.TemporaryDirectory() as td:
            esp = Path(td)
            write_slot_entry(esp, "wcos-a.conf", version=2, slot="a", root_uuid=EXPECTED_ROOT_A_UUID)
            entries = esp / "loader" / "entries"
            # Partial staging file left by power loss mid-write:
            (entries / "wcos-b+3.conf.tmp").write_text("title partial\n", encoding="utf-8")
            # Truncated candidate entry (missing options/linux):
            (entries / "wcos-b+3.conf").write_text("title WCOS Slot B\nsort-key wcos\nversion 3\n", encoding="utf-8")
            # Candidate pointing to a missing kernel image:
            write_slot_entry(
                esp,
                "wcos-b-new+3.conf",
                version=4,
                slot="b",
                root_uuid=EXPECTED_ROOT_B_UUID,
                create_kernel=False,
            )
            # Stale exhausted entry:
            write_slot_entry(
                esp,
                "wcos-old+0-3.conf",
                version=9,
                slot="a",
                root_uuid=EXPECTED_ROOT_A_UUID,
                create_kernel=True,
            )

            chosen = select_default_entry(esp)
            self.assertIsNotNone(chosen)
            assert chosen is not None
            self.assertEqual(chosen.base, "wcos-a")
            self.assertTrue(chosen.is_blessed)

        # 2) Missing peer slot when active slot is exhausted -> fails closed (None),
        #    while non-default Safe Mode entry (sort-key wcos-safe) remains selectable.
        with tempfile.TemporaryDirectory() as td:
            esp = Path(td)
            write_slot_entry(esp, "wcos-a+0-3.conf", version=2, slot="a", root_uuid=EXPECTED_ROOT_A_UUID)
            write_slot_entry(
                esp,
                "wcos-safe.conf",
                sort_key="wcos-safe",
                version=1,
                slot="a",
                root_uuid=EXPECTED_ROOT_A_UUID,
            )

            self.assertIsNone(select_default_entry(esp, sort_key="wcos"))
            safe = select_default_entry(esp, sort_key="wcos-safe")
            self.assertIsNotNone(safe)
            assert safe is not None
            self.assertEqual(safe.base, "wcos-safe")

        # 3) Verify build-image.sh keeps wcos-safe non-default (`sort-key wcos-safe` != `default wcos-*`).
        build_text = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn("default wcos-*", build_text)
        self.assertIn("sort-key wcos-safe", build_text)

    def test_wcos_efi_ready_and_bless_boot_unit_wiring_edges(self) -> None:
        """Exercise real wcos-efi-ready script and verify systemd-bless-boot drop-in & boot-check gate."""
        dropin = read_ini(EFI_READY_DROPIN)
        self.assertEqual(
            dropin.get("Service", "ExecStartPre", fallback=""),
            "/usr/libexec/wcos/wcos-efi-ready",
        )
        self.assertGreaterEqual(int(dropin.get("Service", "TimeoutStartSec", fallback="0")), 300)

        bc = read_ini(BOOT_CHECK_UNIT)
        self.assertIn("boot-complete.target", bc.get("Unit", "Before", fallback="").split())
        self.assertIn("boot-complete.target", bc.get("Install", "RequiredBy", fallback="").split())
        self.assertIn("wcos-firewall.service", bc.get("Unit", "Requires", fallback="").split())

        def run_efi_ready(
            mount_on_attempt: int | None,
            *,
            systemctl_state: str = "activating",
            wait_secs: int = 5,
            step_secs: int = 0,
        ) -> tuple[int, str, int]:
            with tempfile.TemporaryDirectory() as td:
                tdir = Path(td)
                bindir = tdir / "bin"
                bindir.mkdir()
                mp_count = tdir / "mp_count"
                sc_count = tdir / "sc_count"
                mp_count.write_text("0", encoding="utf-8")
                sc_count.write_text("0", encoding="utf-8")

                mp_script = bindir / "mountpoint"
                mp_script.write_text(
                    "#!/bin/sh\n"
                    f"n=$(cat {mp_count})\n"
                    "n=$((n + 1))\n"
                    f"echo $n > {mp_count}\n"
                    + (
                        f"[ $n -ge {mount_on_attempt} ] && exit 0\nexit 1\n"
                        if mount_on_attempt is not None
                        else "exit 1\n"
                    ),
                    encoding="utf-8",
                )
                mp_script.chmod(0o755)

                sc_script = bindir / "systemctl"
                sc_script.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "show" ]; then\n'
                    f"  echo {systemctl_state}\n"
                    "  exit 0\n"
                    "fi\n"
                    f"c=$(cat {sc_count})\n"
                    "c=$((c + 1))\n"
                    f"echo $c > {sc_count}\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
                sc_script.chmod(0o755)

                env = {
                    "PATH": f"{bindir}:/usr/bin:/bin",
                    "WCOS_EFI_WAIT": str(wait_secs),
                    "WCOS_EFI_STEP": str(step_secs),
                }
                proc = subprocess.run(
                    ["sh", str(EFI_READY_SH)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                return proc.returncode, proc.stdout + proc.stderr, int(sc_count.read_text().strip())

        # Fast path: already mounted on check 1 -> exit 0, zero systemctl calls.
        rc, out, calls = run_efi_ready(1)
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls, 0)

        # Delayed mount recovery: mounts on check 3 after systemctl start -> exit 0.
        rc, out, calls = run_efi_ready(3, systemctl_state="activating", wait_secs=10, step_secs=0)
        self.assertEqual(rc, 0, out)
        self.assertGreaterEqual(calls, 1)
        self.assertIn("WCOS-EFI: OK /efi mounted", out)

        # Persistent mount failure: hits LIMIT=5 failed states -> exit 1 (does not bless).
        rc, out, calls = run_efi_ready(None, systemctl_state="failed", wait_secs=60, step_secs=0)
        self.assertEqual(rc, 1, out)
        self.assertIn("WCOS-EFI: ERROR /efi can't be mounted", out)
        self.assertIn("mounting failed 5 times", out)

        # Timeout exhaustion: never mounts and never reports failed -> exit 1.
        rc, out, _ = run_efi_ready(None, systemctl_state="activating", wait_secs=1, step_secs=1)
        self.assertEqual(rc, 1, out)
        self.assertIn("WCOS-EFI: ERROR /efi can't be mounted", out)
        self.assertIn("not mounted after 1 s", out)

    def test_user_data_and_home_preserved_across_ab_reimage_and_rollback(self) -> None:
        """Verify /var/wcos-data & /home partition contract and bit-for-bit survival across rollback."""
        root_a = read_ini(REPART_DIR / "20-root-a.conf")
        root_b = read_ini(REPART_DIR / "30-root-b.conf")
        data_p = read_ini(REPART_DIR / "40-data.conf")

        self.assertEqual(root_a.get("Partition", "UUID"), EXPECTED_ROOT_A_UUID)
        self.assertEqual(root_b.get("Partition", "UUID"), EXPECTED_ROOT_B_UUID)
        self.assertNotEqual(root_a.get("Partition", "UUID"), root_b.get("Partition", "UUID"))
        self.assertEqual(
            root_a.get("Partition", "SizeMinBytes"),
            root_b.get("Partition", "SizeMinBytes"),
        )
        self.assertEqual(data_p.get("Partition", "UUID"), EXPECTED_DATA_PARTUUID)
        self.assertEqual(data_p.get("Partition", "FactoryReset"), "no")

        # Cross-check PARTUUID parity with build-image.sh and wcos-data-mount.
        build_text = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        data_mount_text = DATA_MOUNT_SH.read_text(encoding="utf-8")
        self.assertIn(f'DATA_UUID="{EXPECTED_DATA_PARTUUID}"', build_text)
        self.assertIn(EXPECTED_DATA_PARTUUID, data_mount_text)
        self.assertIn('bind_one "$DATA_ROOT/home" "$BIND_HOME"', data_mount_text)
        self.assertIn('bind_one "$DATA_ROOT/wcos-app" "$BIND_APP"', data_mount_text)
        self.assertIn("nosuid,nodev", data_mount_text)
        # Stub mountpoints on rootfs are 0555 so unmounted writes cannot leak into a system slot.
        self.assertIn('install -d -m 0555 "$DIR/var/wcos-data" "$DIR/home"', build_text)

        # Simulate A -> interrupted B re-image -> B rollback -> A re-mount on isolated directories.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            slot_a = root / "slot-a"
            slot_b = root / "slot-b"
            data_part = root / "var-wcos-data"
            esp = root / "esp"

            slot_a.mkdir()
            slot_b.mkdir()
            (slot_a / "os-release").write_text("VERSION_ID=2\n", encoding="utf-8")
            (slot_b / "os-release").write_text("VERSION_ID=1\n", encoding="utf-8")

            # Seed persistent /var/wcos-data/home and /var/wcos-data/wcos-app user artifacts.
            user_doc = data_part / "home" / "wcos-user" / "Documents" / "budget.txt"
            user_cfg = data_part / "home" / "wcos-user" / ".config" / "wcos" / "settings.toml"
            wine_file = data_part / "wcos-app" / ".wcos" / "prefix" / "drive_c" / "notes.txt"
            for f, content in (
                (user_doc, "quarterly-budget=42\n"),
                (user_cfg, "theme = \"aurora\"\n"),
                (wine_file, "portable-app-data\n"),
            ):
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(content, encoding="utf-8")

            before_hashes = hash_tree(data_part)
            self.assertEqual(len(before_hashes), 3)

            # Re-image inactive Slot B (wipe & partially rewrite), leaving data_part untouched.
            shutil.rmtree(slot_b)
            slot_b.mkdir()
            (slot_b / "os-release.partial").write_text("INCOMPLETE", encoding="utf-8")

            write_slot_entry(esp, "wcos-a.conf", version=2, slot="a", root_uuid=EXPECTED_ROOT_A_UUID)
            write_slot_entry(esp, "wcos-b+3.conf", version=3, slot="b", root_uuid=EXPECTED_ROOT_B_UUID)

            # Slot B exhausts 3 tries and rolls back to Slot A.
            for _ in range(3):
                chosen = select_default_entry(esp)
                self.assertIsNotNone(chosen)
                assert chosen is not None
                self.assertEqual(chosen.base, "wcos-b")
                boot_attempt(esp, chosen, health_ok=False)

            recovered = select_default_entry(esp)
            self.assertIsNotNone(recovered)
            assert recovered is not None
            self.assertEqual(recovered.base, "wcos-a")
            self.assertEqual((slot_a / "os-release").read_text(encoding="utf-8"), "VERSION_ID=2\n")
            self.assertEqual(hash_tree(data_part), before_hashes)

    def test_zero_network_imports_ast(self) -> None:
        """Verify this test suite has zero network module imports."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NET_MODULES:
                    found.add(top)
        self.assertEqual(found, set(), f"Forbidden network imports found: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
