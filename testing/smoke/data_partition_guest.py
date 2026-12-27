#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DN-0006 guest test driver and verdict judge for WCOS_DATA=1 images.

    python3 testing/smoke/data_partition_guest.py --list
    python3 testing/smoke/data_partition_guest.py --stage-only DIR [--case mounts]
    python3 testing/smoke/data_partition_guest.py --verdict-only DIR
    python3 testing/smoke/data_partition_guest.py --image IMAGE [--case CASE] [--results-dir DIR]

Verdict logic, GPT image mutators (missing/damaged/grow), staging layout, and guest helpers
are covered on the host by testing/ci/test_data_partition.py. Exit 0 pass, 1 fail, 77 skipped.
"""
import argparse
import hashlib
import json
import os
import stat
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

SMOKE_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SMOKE_DIR.parents[1]
GUEST_SCRIPT = SMOKE_DIR / "desktop" / "guest_data_partition.py"
QEMU_RUNNER = REPO_ROOT / "kernel" / "systemd-image" / "run-uefi-qemu.sh"

sys.path.insert(0, str(SMOKE_DIR))
import data_partition_layout as dlayout  # noqa: E402
import desktop_screenshot as shot  # noqa: E402

CHECK_RE = re.compile(r"DATA-GUEST: CHECK ([a-z0-9_-]+) (PASS|FAIL) - ([^\r\n]*)")

# Required DN-0006 guest cases (tests 1-8 + 6 Testing additions + Shell/Compat conditions).
REQUIRED_CASES = (
    "mounts",                   # Test 1: /var/wcos-data + 3 bind mounts on one ext4 dev, nosuid,nodev, no noexec
    "unwritable-root-before",   # Test 2 + Testing #5: no writable system dir for wcos-app/wcos-user before mount
    "unwritable-root-after",    # Test 2: no writable system dir for wcos-app/wcos-user after mount
    "persist-reboot-rollback",  # Test 3: file persists across reboot and A/B slot rollback
    "missing-partition",        # Test 4 + Shell + Testing #4: boot-check OK, WCOS-DATA: ERROR, app refused, empty / dirs, screenshot
    "damaged-partition",        # Testing #2 + Shell + Testing #4: corrupted ext4 -> same as Test 4, screenshot, data NOT wiped
    "late-mount-130s",          # Testing #3: partition appears at 130 s (within 300 s wait) -> desktop and apps start by themselves
    "power-loss",               # Test 5: synced file on app-data partition survives hard power-cut
    "apps-first-start",         # Test 6: Notepad++ and 7zr start; first-start time recorded vs baseline
    "grow-8gib",                # Test 7: 8 GiB disk grows on 1st start keeping files, 2nd start no-op, power-cut mid-grow recovers
    "full-by-size",             # Test 8 + Compat + Shell + Testing #1: full bytes -> boot blessed, scanner/update run, desktop opens,
                                #   app write & Wine copy fail cleanly, permanent delete frees space, next start + update work
    "full-by-inodes",           # Test 8 + Shell: full inodes -> boot blessed, scanner/update run, desktop opens, permanent delete works
    "power-cut-wine-copy",      # Test 8 + Compat: power cut mid Wine starter copy -> next start recovers cleanly
    "corpus-24-apps",           # Testing #6: all 24 pinned apps pass on WCOS_DATA=1 before default flip
)

# Security's two conditions; optional until the DN-0005 scan gate exists and is enabled.
OPTIONAL_GATE_CASES = (
    "gate-three-paths",         # Open through /home, /var/lib/wcos-app, /var/tmp reaches the scan gate
    "gate-late-mount",          # No open missed when the data partition mounts late
)

SCREENSHOT_CASES = ("missing-partition", "damaged-partition")

STAGEABLE_CASES = {
    "mounts": ("mounts", True),
    "persist-reboot-rollback": ("persist-reboot wcos-dn0006-sentinel", True),
    "missing-partition": ("missing-partition", False),
    "damaged-partition": ("damaged-partition", False),
    "grow-8gib": ("grow", True),
    "full-by-size": ("full-by-size", True),
    "full-by-inodes": ("full-by-inodes", True),
}

# Minimum QEMU timeouts (seconds): missing-partition waits 300 s per DN-0006; persist-reboot-rollback boots twice.
CASE_MIN_TIMEOUT = {
    "missing-partition": 420,
    "persist-reboot-rollback": 420,
}


def effective_timeout(case_name, timeout):
    """Enforce per-case minimum QEMU timeout so long DN-0006 waits and two-boot flows are not cut short."""
    return max(int(timeout), CASE_MIN_TIMEOUT.get(case_name, 0))


def is_blank_ppm(data):
    """True if every pixel in a P6 PPM image is identical (a blank/single-colour screen)."""
    _w, _h, rgb = shot.read_ppm(data)
    if len(rgb) < 3:
        return True
    first = rgb[:3]
    return rgb == first * (len(rgb) // 3)


def _rewrite_gpt_crcs(img_path):
    """Recompute primary GPT entry-array CRC32 and header CRC32 in place."""
    with open(img_path, "r+b") as f:
        f.seek(dlayout.SECTOR)
        hdr = bytearray(f.read(92))
        if hdr[:8] != b"EFI PART":
            raise ValueError("missing primary GPT header")
        part_lba, num_parts, entry_size = struct.unpack("<QII", hdr[72:88])
        f.seek(part_lba * dlayout.SECTOR)
        entries = f.read(num_parts * entry_size)
        part_crc = zlib.crc32(entries) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 88, part_crc)
        struct.pack_into("<I", hdr, 16, 0)
        hdr_crc = zlib.crc32(bytes(hdr)) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hdr_crc)
        f.seek(dlayout.SECTOR)
        f.write(hdr)


def hash_partition_bytes(img_path, part_index=2):
    """Return SHA-256 hex digest of raw partition bytes (0-based GPT partition index; 2 = app-data P3)."""
    _size, _first, _last, parts = dlayout.read_gpt(img_path)
    if part_index >= len(parts):
        raise ValueError(f"image has only {len(parts)} partitions, cannot hash index {part_index}")
    p = parts[part_index]
    start = p["first_lba"] * dlayout.SECTOR
    length = p["sectors"] * dlayout.SECTOR
    h = hashlib.sha256()
    with open(img_path, "rb") as f:
        f.seek(start)
        left = length
        while left > 0:
            buf = f.read(min(1024 * 1024, left))
            if not buf:
                break
            h.update(buf)
            left -= len(buf)
    return h.hexdigest()


def prepare_missing_data_image(src, dst):
    """Clone raw GPT image and remove partition 3 from the GPT entry table (for missing-partition test)."""
    src, dst = pathlib.Path(src), pathlib.Path(dst)
    shutil.copyfile(src, dst)
    _size, _first, _last, parts = dlayout.read_gpt(dst)
    if len(parts) < 3:
        raise ValueError(f"expected >= 3 partitions in {_scrub_pii(str(src))}, found {len(parts)}")
    with open(dst, "r+b") as f:
        f.seek(dlayout.SECTOR)
        hdr = f.read(92)
        part_lba, _num_parts, entry_size = struct.unpack("<QII", hdr[72:88])
        f.seek(part_lba * dlayout.SECTOR + 2 * entry_size)
        f.write(b"\x00" * entry_size)
    _rewrite_gpt_crcs(dst)
    return dst


def prepare_damaged_data_image(src, dst):
    """Clone raw GPT image, corrupt P3 ext4 superblock magic, and return (dst, sha256_before)."""
    src, dst = pathlib.Path(src), pathlib.Path(dst)
    shutil.copyfile(src, dst)
    _size, _first, _last, parts = dlayout.read_gpt(dst)
    if len(parts) < 3:
        raise ValueError(f"expected >= 3 partitions in {_scrub_pii(str(src))}, found {len(parts)}")
    p3_offset = parts[2]["first_lba"] * dlayout.SECTOR
    with open(dst, "r+b") as f:
        # Zero the ext4 superblock magic (0xEF53 at offset +1024 + 0x38) so ext4 mount fails closed.
        f.seek(p3_offset + 1024 + 0x38)
        f.write(b"\x00\x00")
    return dst, hash_partition_bytes(dst, part_index=2)


def prepare_grow_image(src, dst, target_mib=8192):
    """Clone raw GPT image and extend to target_mib MiB so trailing space triggers wcos-data-mount grow."""
    src, dst = pathlib.Path(src), pathlib.Path(dst)
    shutil.copyfile(src, dst)
    target_bytes = int(target_mib) * dlayout.MIB
    if dst.stat().st_size >= target_bytes:
        raise ValueError(f"source image already >= {target_mib} MiB")
    with open(dst, "r+b") as f:
        f.truncate(target_bytes)
    return dst


def stage_guest_unit(stage_dir, case_name):
    """Stage --extra-units guest payload for a single DN-0006 case (matches run-uefi-qemu.sh layout)."""
    if case_name not in STAGEABLE_CASES:
        raise ValueError(f"unsupported stageable case {case_name!r}; expected one of {sorted(STAGEABLE_CASES)}")
    guest_args, after_data = STAGEABLE_CASES[case_name]
    stage_dir = _assert_safe_cli_path(os.fspath(stage_dir), label="stage_dir")
    sbin = stage_dir / "usr" / "local" / "sbin"
    sysd = stage_dir / "etc" / "systemd" / "system"
    wants = sysd / "multi-user.target.wants"
    selftest_d = sysd / "wcos-selftest.service.d"
    for d in (sbin, sysd, wants, selftest_d):
        d.mkdir(parents=True, exist_ok=True)

    dst_bin = sbin / "wcos-data-guest"
    shutil.copyfile(GUEST_SCRIPT, dst_bin)
    _safe_chmod(dst_bin, 0o755)

    after_line = "After=local-fs.target wcos-data-mount.service" if after_data else "After=local-fs.target"
    unit_text = (
        "[Unit]\n"
        f"Description=WCOS DN-0006 guest check ({case_name}, test-only)\n"
        f"{after_line}\n"
        "Before=wcos-selftest.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart=/usr/bin/python3 /usr/local/sbin/wcos-data-guest {guest_args}\n"
        "StandardOutput=journal+console\n"
        "StandardError=journal+console\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    unit_path = sysd / "wcos-data-guest.service"
    unit_path.write_text(unit_text, encoding="utf-8")
    link = wants / "wcos-data-guest.service"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to("../wcos-data-guest.service")
    (selftest_d / "10-after-data-guest.conf").write_text(
        "[Unit]\nAfter=wcos-data-guest.service\n",
        encoding="utf-8",
    )
    return stage_dir


def build_qemu_invocation(image, stage_dir, log_path, timeout=300, reboot=False):
    """Return (argv, env_overrides) for run-uefi-qemu.sh."""
    argv = [
        "bash",
        str(QEMU_RUNNER),
        "--extra-units",
        str(stage_dir),
        str(image),
    ]
    env = {
        "QEMU_LOG": str(log_path),
        "QEMU_TIMEOUT": str(int(timeout)),
    }
    if reboot:
        env["QEMU_REBOOT"] = "1"
    return argv, env


def judge(log, pictures=None, host_facts=None, require_gate=False):
    """Judge a completed DN-0006 guest run directory. Returns a list of problems."""
    pictures = pictures or {}
    host_facts = host_facts or {}
    log = log.replace("\r", "")
    seen = {}
    for name, status, detail in CHECK_RE.findall(log):
        seen.setdefault(name, []).append((status, detail))

    problems = []
    expected = REQUIRED_CASES + (OPTIONAL_GATE_CASES if require_gate else ())
    for name in expected:
        got = seen.pop(name, [])
        if len(got) != 1:
            problems.append(f"case {name}: {'did not run' if not got else 'ran more than once'}")
        elif got[0][0] != "PASS":
            problems.append(f"case {name}: {got[0][1]}")
    for name in OPTIONAL_GATE_CASES:
        got = seen.pop(name, [])
        if got and (len(got) != 1 or got[0][0] != "PASS"):
            problems.append(f"optional gate case {name}: {got}")
    for unknown in sorted(seen):
        problems.append(f"unknown case: {unknown}")

    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test did not pass")
    if "WCOS-DATA: ERROR" not in log:
        problems.append("missing/damaged partition cases did not log WCOS-DATA: ERROR")

    # Shell condition: plain-text error screen must be visible (non-blank screenshot) on missing & damaged cases.
    for case in SCREENSHOT_CASES:
        pic = pictures.get(case)
        if not pic:
            problems.append(f"{case}: missing screenshot of the plain-text error message")
        else:
            try:
                if is_blank_ppm(pic):
                    problems.append(f"{case}: screenshot is blank (plain-text error message not shown)")
            except ValueError as e:
                problems.append(f"{case}: invalid screenshot: {e}")

    # Testing #2 + Shell: damaged partition must not be wiped or auto-reformatted (raw SHA-256 unchanged).
    dmg_before = host_facts.get("damaged_sha256_before")
    dmg_after = host_facts.get("damaged_sha256_after")
    if not dmg_before or not dmg_after:
        problems.append("damaged-partition: raw partition SHA-256 before/after boot not recorded")
    elif dmg_before != dmg_after:
        problems.append("damaged-partition: partition bytes changed during boot (auto-fsck or reformat?)")

    return problems


MAX_JSON_BYTES = 4 * 1024 * 1024


def _strict_json_loads(raw: str, label: str = "facts.json"):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok):
        raise ValueError(f"{label}: non-finite JSON constant {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _write_json_atomic_0600(path, payload: dict, label: str = "facts.json") -> None:
    data = (json.dumps(payload, indent=2, allow_nan=False) + "\n").encode("utf-8")
    shot._write_bytes_atomic_0600(path, data, label=label)


def verdict(out, require_gate=False):
    out = shot._assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    st = os.lstat(out)
    if (stat.S_IMODE(st.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")
    log_bytes = shot._read_regular_bytes(out / "serial.log", shot.MAX_LOG_BYTES, label="serial.log")
    log = log_bytes.decode("utf-8", errors="replace") if log_bytes is not None else ""
    facts_bytes = shot._read_regular_bytes(out / "facts.json", MAX_JSON_BYTES, label="facts.json")
    if facts_bytes is not None:
        facts = _strict_json_loads(facts_bytes.decode("utf-8"), label="facts.json")
        if not isinstance(facts, dict):
            raise ValueError("facts.json: expected a JSON object")
    else:
        facts = {}
    pics = {}
    for c in SCREENSHOT_CASES:
        raw = shot._read_regular_bytes(out / f"{c}.ppm", shot.MAX_PPM_BYTES, label=f"{c}.ppm")
        if raw is not None:
            pics[c] = raw
    problems = judge(log, pics, facts, require_gate=require_gate)
    for p in problems:
        print(f"  problem: {p}")
    print(f"DATA-PARTITION-GUEST: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def run_case(image, case_name, results_dir, timeout=300):
    """Run one stageable DN-0006 case against a WCOS_DATA=1 image in QEMU."""
    problems, _info = dlayout.check_layout(image)
    if problems:
        for p in problems:
            print(f"  preflight: {p}", file=sys.stderr)
        print("DATA-PARTITION-GUEST: FAIL (image failed DN-0006 layout preflight)")
        return 1
    out = shot._assert_safe_path(results_dir, label="results-dir")
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix=f"wcos-data-{case_name}-") as td:
        td_p = pathlib.Path(td)
        stage = stage_guest_unit(td_p / "extra-units", case_name)
        boot_img = pathlib.Path(image)
        facts = {}
        if case_name == "missing-partition":
            boot_img = prepare_missing_data_image(image, td_p / "missing.img")
        elif case_name == "damaged-partition":
            boot_img, sha_before = prepare_damaged_data_image(image, td_p / "damaged.img")
            facts["damaged_sha256_before"] = sha_before
        elif case_name == "grow-8gib":
            boot_img = prepare_grow_image(image, td_p / "grow.img", target_mib=8192)
        log_path = out / f"{case_name}.serial.log"
        eff_timeout = effective_timeout(case_name, timeout)
        reboot = case_name == "persist-reboot-rollback"
        argv, env_over = build_qemu_invocation(boot_img, stage, log_path, timeout=eff_timeout, reboot=reboot)
        env = {**os.environ, **env_over}
        rc = subprocess.run(argv, env=env, check=False).returncode
        if case_name == "damaged-partition":
            facts["damaged_sha256_after"] = hash_partition_bytes(boot_img, part_index=2)
            _write_json_atomic_0600(out / "facts.json", facts, label="facts.json")
        log_bytes = shot._read_regular_bytes(log_path, shot.MAX_LOG_BYTES, label=log_path.name) if (log_path.exists() or log_path.is_symlink()) else None
        log = log_bytes.decode("utf-8", errors="replace") if log_bytes is not None else ""
        checks = dict((n, (s, d)) for n, s, d in CHECK_RE.findall(log))
        ok = (
            rc == 0
            and case_name in checks
            and checks[case_name][0] == "PASS"
            and (case_name != "damaged-partition" or facts["damaged_sha256_before"] == facts["damaged_sha256_after"])
            and (case_name != "persist-reboot-rollback" or "DATA-GUEST: STEP persist-write done" in log)
        )
        print(f"DATA-PARTITION-GUEST[{case_name}]: {'PASS' if ok else 'FAIL'} (qemu_rc={rc})")
        return 0 if ok else 1



_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_cli_path(os.fspath(path), label=label)
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY") and isinstance(getattr(vfs, "f_flag", None), int) and (vfs.f_flag & os.ST_RDONLY):
        raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _assert_safe_cli_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path refused")
    norm_s = raw.replace("\\", "/")
    if norm_s.startswith("/"):
        norm_s = "/" + norm_s.lstrip("/")
    if any(norm_s == pref or norm_s.startswith(pref + "/") for pref in ("/dev", "/proc", "/sys")):
        raise ValueError(f"{label}: /dev, /proc, and /sys paths are refused ({_scrub_pii(raw)!r})")
    p = shot._assert_safe_path(raw, label=label)
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: symlink or non-directory ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(str(cur))})")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label}: special file refused ({_scrub_pii(str(cur))})")
    return p


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="DN-0006 guest test driver and verdict judge for WCOS_DATA=1 images.")
    ap.add_argument("--list", action="store_true", help="list required and optional guest test cases")
    ap.add_argument("--stage-only", type=str, default=None, metavar="DIR", help="stage --extra-units tree into DIR and exit")
    ap.add_argument("--case", default="mounts", help=f"case to stage/run ({', '.join(sorted(STAGEABLE_CASES))})")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DATA_IMAGE"))
    ap.add_argument("--results-dir", type=str, default="testing/results/data-partition-guest")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--verdict-only", type=str, default=None, metavar="DIR")
    ap.add_argument("--require-gate", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.timeout < 1 or args.timeout > shot.MAX_TIMEOUT_SEC:
            raise ValueError(f"--timeout must be between 1 and {shot.MAX_TIMEOUT_SEC}")
        if args.list:
            for name in REQUIRED_CASES:
                print(f"required: {name}")
            for name in OPTIONAL_GATE_CASES:
                print(f"optional-gate: {name}")
            return 0
        if args.stage_only is not None:
            stage_dir = _assert_writable_dir(args.stage_only, label="stage-only")
            stage_guest_unit(stage_dir, args.case)
            print(f"STAGED: {args.case} -> {_scrub_pii(str(stage_dir))}")
            return 0
        if args.verdict_only is not None:
            vdir = _assert_safe_cli_path(args.verdict_only, label="verdict-only")
            return verdict(vdir, require_gate=args.require_gate)
        if args.image is None:
            print("SKIP: no WCOS_DATA=1 image given (set --image or WCOS_DATA_IMAGE)")
            return 77
        img = _assert_safe_cli_path(args.image, label="image")
        if img.exists() and not img.is_file():
            raise ValueError(f"image: not a regular file ({_scrub_pii(str(img))})")
        rdir = _assert_writable_dir(args.results_dir, label="results-dir")
        return run_case(img, args.case, rdir, timeout=args.timeout)
    except (ValueError, OSError) as exc:
        print(f"data_partition_guest: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
