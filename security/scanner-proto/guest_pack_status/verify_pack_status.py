#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify wcos_defs.py pack-status and Security Center --pack-status in a disposable guest.

Stage an injection directory with --stage DIR, then pass --extra-units DIR to
run-uefi-qemu.sh on a disposable desktop image. Run without --guest for the
host-side checks.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
STAGED = (HERE / "manifest.json").exists()
PROTO = HERE if STAGED else HERE.parent
GUEST_DIR = Path("usr/local/lib/wcos-pack-status-test")
UNIT = "wcos-pack-status-test.service"
DESKTOP_SERVICE = "wcos-security-status.service"
LIVE_STATUS_PATH = Path("/run/wcos/security-status/status.json")
_EVP_PKEY_ED25519 = 1087

SCANNER_MODULES = (
    "amsi_stub",
    "archive_scan",
    "behavioural_cli",
    "behavioural_rules",
    "crash_rollback",
    "definitions",
    "installer_image_verify",
    "ipc",
    "live_usb_trust",
    "precompiled_rules",
    "quarantine",
    "sandbox",
    "security_center_status",
    "security_system_check",
    "wcos_broker",
    "wcos_dbus",
    "wcos_defs",
    "wcos_scan",
)
FILES = tuple(name + ".py" for name in SCANNER_MODULES) + (
    "verify_pack_status.py",
)

EXPECTED_SERVICE_PROPS = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateNetwork": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "LockPersonality": "yes",
}

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
}


class CheckFailed(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def say(message: str) -> None:
    print("PACK-STATUS: " + message, flush=True)


def passed(name: str) -> None:
    say(f"CHECK {name} PASS")


def is_regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        env=ENV,
        timeout=timeout,
        check=False,
    )


def _snapshot_tree(root: Path) -> list[tuple[str, int, int]]:
    snap: list[tuple[str, int, int]] = []
    for cur, dirs, files in os.walk(root):
        dirs.sort()
        files.sort()
        for name in files:
            fp = Path(cur) / name
            st = os.lstat(fp)
            snap.append((str(fp.relative_to(root)), st.st_size, st.st_mtime_ns))
    return snap


def stage_bundle(dest: Path) -> None:
    if dest.exists() or dest.is_symlink():
        raise CheckFailed(f"stage destination already exists: {dest}")
    unit_src = HERE / UNIT
    require(is_regular(unit_src), f"missing unit file: {unit_src}")
    lib_dir = dest / GUEST_DIR
    sys_dir = dest / "etc" / "systemd" / "system"
    wants_dir = sys_dir / "multi-user.target.wants"
    lib_dir.mkdir(parents=True, mode=0o755)
    wants_dir.mkdir(parents=True, mode=0o755)
    # mkdir modes are masked by the umask; keep the staged tree traversable (0755 as under 022).
    for staged_dir in (dest, dest / "usr", dest / "usr/local", dest / "usr/local/lib",
                       lib_dir,
                       dest / "etc", dest / "etc/systemd", sys_dir, wants_dir):
        os.chmod(staged_dir, 0o755)

    exec_files = {"verify_pack_status.py", "security_center_status.py", "wcos_defs.py"}
    manifest: dict[str, str] = {}
    for filename in FILES:
        src = (HERE if filename == "verify_pack_status.py" else PROTO) / filename
        require(is_regular(src), f"missing source file: {src}")
        dst = lib_dir / filename
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755 if filename in exec_files else 0o644)
        manifest[filename] = sha256_file(dst)

    manifest_path = lib_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps({"schema": "wcos.guest_pack_status.manifest.v1", "files": manifest}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.chmod(manifest_path, 0o644)

    unit_dst = sys_dir / UNIT
    shutil.copyfile(unit_src, unit_dst)
    os.chmod(unit_dst, 0o644)
    os.symlink(f"/etc/systemd/system/{UNIT}", wants_dir / UNIT)
    say(f"STAGED {dest} ({len(manifest)} files)")


def check_bundle_integrity() -> None:
    if STAGED:
        manifest_path = HERE / "manifest.json"
        require(is_regular(manifest_path), "manifest.json missing or not regular")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        require(manifest.get("schema") == "wcos.guest_pack_status.manifest.v1", "unexpected manifest schema")
        files = manifest.get("files")
        require(isinstance(files, dict) and set(files.keys()) == set(FILES), "manifest file list mismatch")
        for name, expected in files.items():
            target = HERE / name
            require(is_regular(target), f"staged file missing or symlink: {name}")
            require(sha256_file(target) == expected, f"sha256 mismatch for {name}")
    else:
        for name in FILES:
            target = (HERE if name == "verify_pack_status.py" else PROTO) / name
            require(is_regular(target), f"source file missing: {target}")
    passed("bundle-integrity")


def _snapshot_live_status() -> dict[str, object] | None:
    if not LIVE_STATUS_PATH.exists():
        return None
    require(is_regular(LIVE_STATUS_PATH), f"live status is not a regular file: {LIVE_STATUS_PATH}")
    st = os.lstat(LIVE_STATUS_PATH)
    raw = LIVE_STATUS_PATH.read_bytes()
    return {
        "ino": st.st_ino,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "doc": json.loads(raw.decode("utf-8")),
    }


def _import_proto():
    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    import definitions as d  # noqa: PLC0415
    import precompiled_rules as pr  # noqa: PLC0415
    return d, pr


class EphemeralEd25519Key:
    """Throwaway per-run Ed25519 key for synthetic guest/host verification only.

    Uses cryptography when available, falling back to libcrypto.so.3 (ctypes)
    and then the openssl CLI so lean guests without python3-cryptography work.
    """

    def __init__(self, defs_mod, *, tmp_parent: Path | None = None) -> None:
        self._backend = None
        self._priv = None
        self._seed = None
        self._lib = None
        self._tmp_dir: str | None = None
        self._pem_path: str | None = None

        try:
            from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415

            self._priv = Ed25519PrivateKey.generate()
            self.pub = self._priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            self._backend = "cryptography"
        except ImportError:
            lib = self._load_libcrypto()
            if lib is not None:
                self._lib = lib
                self._seed = os.urandom(32)
                self.pub = self._libcrypto_pub(lib, self._seed)
                self._backend = "libcrypto"
            else:
                self._tmp_dir = tempfile.mkdtemp(
                    prefix="wcos-pack-key-",
                    dir=str(tmp_parent) if tmp_parent is not None else None,
                )
                os.chmod(self._tmp_dir, 0o700)
                self._pem_path = os.path.join(self._tmp_dir, "k.pem")
                subprocess.run(
                    ["openssl", "genpkey", "-algorithm", "ed25519", "-out", self._pem_path],
                    check=True,
                    capture_output=True,
                )
                der = subprocess.run(
                    ["openssl", "pkey", "-in", self._pem_path, "-pubout", "-outform", "DER"],
                    check=True,
                    capture_output=True,
                ).stdout
                require(len(der) >= 32, "openssl pkey -pubout returned short DER")
                self.pub = der[-32:]
                self._backend = "openssl"
        self.key_id = defs_mod.key_id_of(self.pub)

    @staticmethod
    def _load_libcrypto():
        for soname in ("libcrypto.so.3", "libcrypto.so.1.1"):
            try:
                lib = ctypes.CDLL(soname)
                lib.EVP_PKEY_new_raw_private_key.argtypes = [
                    ctypes.c_int,
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                ]
                lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
                lib.EVP_PKEY_get_raw_public_key.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.POINTER(ctypes.c_size_t),
                ]
                lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
                lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
                lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
                lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
                lib.EVP_DigestSignInit.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                ]
                lib.EVP_DigestSignInit.restype = ctypes.c_int
                lib.EVP_DigestSign.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.POINTER(ctypes.c_size_t),
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                ]
                lib.EVP_DigestSign.restype = ctypes.c_int
                return lib
            except (OSError, AttributeError):
                continue
        return None

    @staticmethod
    def _libcrypto_pub(lib, seed: bytes) -> bytes:
        pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_ED25519, None, seed, len(seed))
        require(bool(pkey), "libcrypto failed to create ephemeral Ed25519 key")
        try:
            pub = ctypes.create_string_buffer(32)
            pub_len = ctypes.c_size_t(32)
            ok = lib.EVP_PKEY_get_raw_public_key(pkey, pub, ctypes.byref(pub_len))
            require(ok == 1 and pub_len.value == 32, "libcrypto failed to derive Ed25519 public key")
            return pub.raw
        finally:
            lib.EVP_PKEY_free(pkey)

    def sign(self, msg: bytes) -> bytes:
        if self._backend == "cryptography":
            return self._priv.sign(msg)
        if self._backend == "libcrypto":
            pkey = self._lib.EVP_PKEY_new_raw_private_key(
                _EVP_PKEY_ED25519, None, self._seed, len(self._seed)
            )
            require(bool(pkey), "libcrypto failed to load ephemeral Ed25519 key")
            try:
                ctx = self._lib.EVP_MD_CTX_new()
                require(bool(ctx), "libcrypto EVP_MD_CTX_new failed")
                try:
                    ok = self._lib.EVP_DigestSignInit(ctx, None, None, None, pkey)
                    require(ok == 1, "libcrypto EVP_DigestSignInit failed")
                    sig = ctypes.create_string_buffer(64)
                    sig_len = ctypes.c_size_t(64)
                    ok = self._lib.EVP_DigestSign(ctx, sig, ctypes.byref(sig_len), msg, len(msg))
                    require(ok == 1 and sig_len.value == 64, "libcrypto EVP_DigestSign failed")
                    return sig.raw
                finally:
                    self._lib.EVP_MD_CTX_free(ctx)
            finally:
                self._lib.EVP_PKEY_free(pkey)
        require(bool(self._tmp_dir and self._pem_path), "openssl key not initialized")
        msg_path = os.path.join(self._tmp_dir, "msg")
        with open(msg_path, "wb") as fh:
            fh.write(msg)
        return subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", self._pem_path, "-rawin", "-in", msg_path],
            check=True,
            capture_output=True,
        ).stdout

    def cleanup(self) -> None:
        if self._tmp_dir:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None


def _setup_fixture(base: Path):
    d, pr = _import_proto()
    priv = EphemeralEd25519Key(d, tmp_parent=base)
    pub = priv.pub
    keys_dir = base / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    kid = priv.key_id
    (keys_dir / f"{kid}.pub").write_text(
        f"ed25519 {base64.b64encode(pub).decode('ascii')}\n",
        encoding="utf-8",
    )
    store_dir = base / "store"
    quar_dir = base / "quarantine"
    quar_dir.mkdir()
    broker_json = base / "broker-status.json"
    broker_json.write_text(
        json.dumps({"state": "ready", "degraded_reason": "", "capabilities": ["scan"]}),
        encoding="utf-8",
    )

    def write_defs_src(src_dir: Path, sequence: int, rule_name: str) -> None:
        rules_dir = src_dir / "rules"
        rules_dir.mkdir(parents=True, exist_ok=True)
        rule_bytes = (
            f'rule {rule_name} {{\n'
            f'    strings:\n'
            f'        $a = "WCOS_GUEST_PACK_STATUS_SYNTHETIC_{sequence}"\n'
            f'    condition:\n'
            f'        $a\n'
            f'}}\n'
        ).encode("utf-8")
        (rules_dir / "synthetic.yar").write_bytes(rule_bytes)
        hashes_bytes = b'{"format": 1, "sha256": {}}\n'
        (src_dir / "hashes.json").write_bytes(hashes_bytes)
        files = []
        for rel, data in (("hashes.json", hashes_bytes), ("rules/synthetic.yar", rule_bytes)):
            files.append({
                "path": rel,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "license": "MPL-2.0",
                "source": "synthetic-test",
            })
        now = datetime.datetime.now(datetime.timezone.utc)
        manifest = {
            "type": "wcos-definitions",
            "format": 1,
            "min_engine": 1,
            "sequence": sequence,
            "version": f"2026.12.28-{sequence}",
            "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires": (now + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "key_id": kid,
            "files": files,
        }
        mbytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (src_dir / "manifest.json").write_bytes(mbytes)
        sig = priv.sign(d.DOMAIN + mbytes)
        (src_dir / "manifest.sig").write_text(
            f"wcos-sig-v1 {kid} {base64.b64encode(sig).decode('ascii')}\n",
            encoding="utf-8",
        )

    def apply_src(src_dir: Path) -> None:
        p = run_cmd([
            sys.executable, "-B", str(PROTO / "wcos_defs.py"), "apply",
            "--source", str(src_dir), "--store", str(store_dir), "--keys", str(keys_dir), "--json",
        ])
        require(p.returncode == 0, f"wcos_defs apply failed: {p.stderr}")

    def build_pack(pack_dir: Path, *, yara_build: str | None = None) -> dict:
        keys = d.load_keys(str(keys_dir))
        store = d.DefinitionStore(str(store_dir), keys)
        slot_dir = store.slot_path(store.load_state()["active"])
        return pr.build_pack(
            slot_dir,
            str(pack_dir),
            key_id=kid,
            sign_fn=lambda msg: priv.sign(msg),
            keys=keys,
            yara_build=yara_build,
        )

    src1 = base / "src1"
    write_defs_src(src1, 1, "SyntheticGuestPackRule1")
    apply_src(src1)
    return {
        "d": d,
        "pr": pr,
        "keys_dir": keys_dir,
        "store_dir": store_dir,
        "quar_dir": quar_dir,
        "broker_json": broker_json,
        "write_defs_src": write_defs_src,
        "apply_src": apply_src,
        "build_pack": build_pack,
    }


def check_pack_status_scenarios() -> None:
    sc = PROTO / "security_center_status.py"
    wd = PROTO / "wcos_defs.py"

    with tempfile.TemporaryDirectory(prefix="wcos-guest-pack-") as td:
        base = Path(td).resolve()
        fx = _setup_fixture(base)
        store_dir: Path = fx["store_dir"]
        keys_dir: Path = fx["keys_dir"]
        quar_dir: Path = fx["quar_dir"]
        broker_json: Path = fx["broker_json"]
        pr = fx["pr"]
        base_sc = [
            sys.executable, "-B", str(sc),
            "--broker-status", str(broker_json),
            "--defs-dir", str(store_dir),
            "--keys-dir", str(keys_dir),
            "--quarantine-dir", str(quar_dir),
        ]

        # 1. Default omitted output (both wcos_defs status and security_center_status)
        p_def_wd = run_cmd([sys.executable, "-B", str(wd), "status", "--store", str(store_dir), "--keys", str(keys_dir), "--json"])
        require(p_def_wd.returncode == 0, f"wcos_defs status failed: {p_def_wd.stderr}")
        wd_doc = json.loads(p_def_wd.stdout)
        require("pack_status" not in wd_doc, "wcos_defs status unexpectedly included pack_status")

        out_def = base / "default-status.json"
        p_def_sc = run_cmd(base_sc + ["--output", str(out_def)])
        require(p_def_sc.returncode == 0, f"default security_center_status failed: {p_def_sc.stderr}")
        sc_def = json.loads(out_def.read_text(encoding="utf-8"))
        require(sc_def["overall"] == "protected" and not sc_def["protection"]["degraded"], "default status not protected")
        require("pack_status" not in sc_def, "default status.json unexpectedly included pack_status")
        passed("default-omits-pack-status")

        # 2. Absent and valid on a read-only 0555 store
        absent_dir = base / "absent-pack"
        p_abs = run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(absent_dir)])
        require(p_abs.returncode == 0, f"absent pack-status failed: {p_abs.stderr}")
        d_abs = json.loads(p_abs.stdout)
        require(d_abs["overall"] == "protected" and not d_abs["protection"]["degraded"], "absent pack degraded protection")
        require(d_abs["pack_status"]["status"] == "absent" and d_abs["pack_status"]["reason"] == "pack_absent", "unexpected absent payload")

        valid_dir = base / "valid-pack"
        valid_meta = fx["build_pack"](valid_dir)
        before_snap = _snapshot_tree(store_dir)
        os.chmod(store_dir, 0o555)
        try:
            p_wd_v = run_cmd([
                sys.executable, "-B", str(wd), "pack-status",
                "--store", str(store_dir), "--keys", str(keys_dir),
                "--compiled-pack-dir", str(valid_dir), "--json",
            ])
            require(p_wd_v.returncode == 0, f"wcos_defs pack-status valid failed: {p_wd_v.stderr}")
            wd_v = json.loads(p_wd_v.stdout)

            p_sc_v = run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(valid_dir)])
            require(p_sc_v.returncode == 0, f"security_center_status --pack-status valid failed: {p_sc_v.stderr}")
            sc_v = json.loads(p_sc_v.stdout)
        finally:
            os.chmod(store_dir, 0o700)

        require(_snapshot_tree(store_dir) == before_snap, "read-only 0555 store was modified during pack-status")
        require(not (store_dir / "store.lock").exists(), "pack-status unexpectedly created store.lock")
        require(sc_v["overall"] == "protected" and not sc_v["protection"]["degraded"], "valid pack degraded protection")
        require(wd_v["status"] == "valid" and wd_v["reason"] == "ok" and wd_v["yara_build_match"] is True, "unexpected valid pack-status")
        for key in ("status", "reason", "rule_count", "pack_yara_build", "local_yara_build", "yara_build_match", "pack_sha256", "pack_size", "skipped"):
            require(sc_v["pack_status"][key] == wd_v[key], f"pack_status mismatch on key {key}")
        passed("absent-and-valid-readonly")

        # 3. Skipped, mismatch (yara_build + definitions), invalid (tampered rules.bin + bad sig), guardrails
        skip_file = base / "skip.json"
        pr.BadPackGuard(str(skip_file)).mark_trying(valid_meta["sha256"], valid_meta["definitions_sha256"], valid_meta["yara_build"])
        p_skip = run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(valid_dir), "--pack-skip-record", str(skip_file)])
        require(p_skip.returncode == 0, f"skipped pack-status failed: {p_skip.stderr}")
        d_skip = json.loads(p_skip.stdout)
        require(d_skip["pack_status"]["status"] == "skipped" and d_skip["pack_status"]["skipped"] is True, "expected skipped")
        require(d_skip["overall"] == "attention" and not d_skip["protection"]["degraded"], "skipped pack marked core protection degraded")

        yb_dir = base / "yb-mismatch-pack"
        fx["build_pack"](yb_dir, yara_build="x86_64:" + ("c" * 64))
        p_yb = run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(yb_dir)])
        require(p_yb.returncode == 0, f"yara_build mismatch failed: {p_yb.stderr}")
        d_yb = json.loads(p_yb.stdout)
        require(d_yb["pack_status"]["status"] == "mismatch" and d_yb["pack_status"]["yara_build_match"] is False, "expected yara_build mismatch")
        require(d_yb["overall"] == "attention" and not d_yb["protection"]["degraded"], "mismatch marked core protection degraded")

        # Definitions mismatch after applying seq 2
        src2 = base / "src2"
        fx["write_defs_src"](src2, 2, "SyntheticGuestPackRule2")
        fx["apply_src"](src2)
        p_dm = run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(valid_dir)])
        require(p_dm.returncode == 0, f"definitions mismatch failed: {p_dm.stderr}")
        d_dm = json.loads(p_dm.stdout)
        require(d_dm["pack_status"]["status"] == "mismatch" and d_dm["pack_status"]["reason"] == "definitions_mismatch", "expected definitions_mismatch")
        require(d_dm["overall"] == "attention" and not d_dm["protection"]["degraded"], "defs mismatch marked core protection degraded")

        # Invalid (tampered rules.bin)
        inv_dir = base / "invalid-pack"
        fx["build_pack"](inv_dir)
        rb = inv_dir / "rules.bin"
        raw = bytearray(rb.read_bytes())
        raw[0] ^= 0xFF
        rb.write_bytes(bytes(raw))
        p_inv = run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(inv_dir)])
        require(p_inv.returncode == 0, f"invalid pack-status failed: {p_inv.stderr}")
        d_inv = json.loads(p_inv.stdout)
        require(d_inv["pack_status"]["status"] == "invalid" and d_inv["pack_status"]["reason"] == "rules_sha256_mismatch", "expected rules_sha256_mismatch")
        require(d_inv["overall"] == "attention" and not d_inv["protection"]["degraded"], "invalid pack marked core protection degraded")

        # Guardrails
        link_dir = base / "link-pack"
        link_dir.symlink_to(inv_dir)
        require(run_cmd(base_sc + ["--compiled-pack-dir", str(inv_dir)]).returncode == 2, "missing --pack-status did not fail closed")
        require(run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(link_dir)]).returncode == 2, "symlink pack dir did not fail closed")
        require(run_cmd(base_sc + ["--pack-status", "--compiled-pack-dir", str(inv_dir), "--output", str(inv_dir / "status.json")]).returncode == 2,
                "--output inside pack dir did not fail closed")
        passed("mismatch-skipped-invalid-no-degrade")


def check_desktop_service_restrictions() -> None:
    p_show = run_cmd([
        "systemctl", "show", DESKTOP_SERVICE,
        "--property=" + ",".join(list(EXPECTED_SERVICE_PROPS.keys()) + ["ExecStart", "DropInPaths", "LoadState"]),
    ])
    require(p_show.returncode == 0, f"systemctl show failed: {p_show.stderr}")
    props: dict[str, str] = {}
    for line in p_show.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    require(props.get("LoadState") == "loaded", f"unexpected LoadState: {props.get('LoadState')}")
    for k, expected in EXPECTED_SERVICE_PROPS.items():
        actual = props.get(k)
        require(actual == expected, f"{DESKTOP_SERVICE} {k}={actual!r}, expected {expected!r}")
    exec_start = props.get("ExecStart", "")
    require("--pack-status" not in exec_start, f"{DESKTOP_SERVICE} unexpectedly enables --pack-status")
    require(not props.get("DropInPaths", "").strip(), f"unexpected drop-ins on {DESKTOP_SERVICE}: {props.get('DropInPaths')}")
    passed("desktop-service-restrictions")


def check_live_status_untouched(before: dict[str, object] | None) -> None:
    after = _snapshot_live_status()
    require(before is not None, f"live status.json missing before verification: {LIVE_STATUS_PATH}")
    require(after is not None, f"live status.json disappeared during verification: {LIVE_STATUS_PATH}")
    before_doc = before["doc"]
    after_doc = after["doc"]
    require(isinstance(before_doc, dict) and isinstance(after_doc, dict), "live status.json is not a JSON object")
    require(after_doc.get("schema") == "wcos.security_center.status.v1", "unexpected live status.json schema")
    require("pack_status" not in after_doc, "live status.json unexpectedly contains pack_status")
    require(not any(r.startswith("pack_status_") for r in after_doc.get("reasons", [])),
            "live status.json unexpectedly contains pack_status_* reason")
    if after["sha256"] != before["sha256"]:
        b_cmp = {k: v for k, v in before_doc.items() if k != "generated_at"}
        a_cmp = {k: v for k, v in after_doc.items() if k != "generated_at"}
        require(a_cmp == b_cmp, "live status.json content changed beyond generated_at")
    passed("live-status-untouched")


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    p = argparse.ArgumentParser(description="Verify wcos_defs.py pack-status and Security Center --pack-status.")
    p.add_argument("--stage", metavar="DIR", help="Stage an --extra-units injection directory at DIR")
    p.add_argument("--guest", action="store_true", help="Run full guest checks (including systemd service and live status.json)")
    args = p.parse_args(argv)

    try:
        if args.stage:
            stage_bundle(Path(args.stage))
            return 0

        before_live = _snapshot_live_status() if args.guest else None
        check_bundle_integrity()
        check_pack_status_scenarios()
        if args.guest:
            check_desktop_service_restrictions()
            check_live_status_untouched(before_live)
            say("RESULT GUEST PASS")
        else:
            say("RESULT HOST PASS")
        return 0
    except CheckFailed as exc:
        say(f"RESULT FAIL: {exc}")
        return 1
    except Exception as exc:
        say(f"RESULT ERROR: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
