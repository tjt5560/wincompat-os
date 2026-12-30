#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify optional precompiled YARA rule packs inside a disposable guest or on the host.

Stage an injection directory with --stage DIR, then inject it into a disposable
guest with kernel/systemd-image/run-uefi-qemu.sh --extra-units DIR [image].
Run without arguments for the host checks.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import hashlib
import json
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAGED = (HERE / "manifest.json").exists()
PROTO = HERE if STAGED else HERE.parent
GUEST_DIR = Path("usr/local/lib/wcos-precompiled-rules-test")
UNIT = "wcos-precompiled-rules-test.service"
GUEST_BROKER_CONFIG = Path("/etc/wcos/security/broker.json")
HOST_BROKER_CONFIG = (HERE / "broker.guest.json") if STAGED else (PROTO / "dbus" / "broker.guest.json")
SCANNER_MODULES = (
    "archive_scan",
    "definitions",
    "engine_worker",
    "ipc",
    "precompiled_rules",
    "quarantine",
    "sandbox",
    "wcos_broker",
    "wcos_scan",
)
FILES = tuple(name + ".py" for name in SCANNER_MODULES) + ("verify_precompiled_rules.py", "broker.guest.json")
_EVP_PKEY_ED25519 = 1087
_ALPHA_MARKER = b"WCOS_GUEST_PRECOMP_SYNTH_ALPHA_01"
_BETA_MARKER = b"WCOS_GUEST_PRECOMP_SYNTH_BETA_02"


class CheckFailed(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def say(message: str) -> None:
    print("PRECOMPILED-RULES: " + message, flush=True)


def passed(name: str) -> None:
    say(f"CHECK {name} PASS")


def eicar_bytes() -> bytes:
    """Assemble the harmless EICAR test string at runtime without storing it raw."""
    return b"".join(
        (
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
            b"$EICAR-STANDARD-",
            b"ANTIVIRUS-TEST-FILE!$H+H*",
        )
    )


def synthetic_yara_source(seq: int) -> str:
    """Build a small synthetic YARA rule set (3 rules) detecting generated EICAR + markers."""
    eicar_hex = " ".join(f"{b:02X}" for b in eicar_bytes())
    return (
        f"// synthetic guest precompiled test rules seq={seq}\n"
        "rule wcos_guest_synth_eicar {\n"
        f"  strings: $e = {{ {eicar_hex} }}\n"
        "  condition: $e\n"
        "}\n"
        "rule wcos_guest_synth_alpha {\n"
        f'  strings: $a = "{_ALPHA_MARKER.decode("ascii")}"\n'
        "  condition: $a\n"
        "}\n"
        "rule wcos_guest_synth_beta {\n"
        f'  strings: $b = "{_BETA_MARKER.decode("ascii")}"\n'
        "  condition: $b\n"
        "}\n"
    )


def empty_hashes_json() -> str:
    """Empty SHA-256 blocklist so EICAR detection must come strictly from YARA rules."""
    return json.dumps(
        {
            "format": "wcos-hash-list-v1",
            "note": "Empty synthetic hash list for precompiled YARA guest verification.",
            "sha256": {},
        },
        indent=2,
        sort_keys=True,
    ) + "\n"


def regular_file(path: Path) -> None:
    require(path.exists() and not path.is_symlink(), f"missing or symlink: {path.name}")
    st = os.lstat(path)
    require(stat.S_ISREG(st.st_mode), f"not a regular file: {path.name}")


def sha256_file(path: Path) -> str:
    regular_file(path)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def safe_stage_dest(raw: str) -> Path:
    require(bool(raw) and "\x00" not in raw and not any(ord(c) < 32 for c in raw), "unsafe stage path")
    parts = Path(raw).parts
    require(".." not in parts, "stage path must not contain '..'")
    dest = Path(raw)
    if dest.is_symlink():
        raise CheckFailed("stage destination must not be a symlink")
    resolved = dest.resolve()
    require(
        resolved != Path("/")
        and not str(resolved).startswith(("/dev", "/proc", "/sys")),
        "refusing system stage destination",
    )
    if dest.exists():
        require(dest.is_dir(), "stage destination exists and is not a directory")
        require(not any(dest.iterdir()), "stage destination directory must be empty")
    return dest


def stage(dest_raw: str) -> int:
    dest = safe_stage_dest(dest_raw)
    unit_src = HERE / UNIT
    regular_file(unit_src)
    sources: dict[str, Path] = {}
    for name in FILES:
        src = (HERE / name if name == "verify_precompiled_rules.py" else (PROTO / "dbus" / "broker.guest.json" if name == "broker.guest.json" else PROTO / name))
        regular_file(src)
        sources[name] = src

    lib_dir = dest / GUEST_DIR
    sys_dir = dest / "etc" / "systemd" / "system"
    dest_existed = dest.exists()
    lib_dir.mkdir(parents=True, exist_ok=True)
    sys_dir.mkdir(parents=True, exist_ok=True)
    # Keep newly staged directories traversable (0755 as under umask 022); leave a
    # caller-provided existing destination directory's own mode unchanged.
    if not dest_existed:
        os.chmod(dest, 0o755)
    for staged_dir in (dest / "usr", dest / "usr/local", dest / "usr/local/lib",
                       dest / "etc", dest / "etc/systemd"):
        os.chmod(staged_dir, 0o755)
    os.chmod(lib_dir, 0o755)
    os.chmod(sys_dir, 0o755)

    manifest: dict[str, str] = {}
    for name, src in sorted(sources.items()):
        dst = lib_dir / name
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755 if name == "verify_precompiled_rules.py" else 0o644)
        manifest[name] = sha256_file(dst)

    manifest_path = lib_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(manifest_path, 0o644)

    unit_dst = sys_dir / UNIT
    shutil.copyfile(unit_src, unit_dst)
    os.chmod(unit_dst, 0o644)
    say(f"STAGED {dest} files={len(manifest)}")
    return 0


class EphemeralEd25519Key:
    """Throwaway per-run Ed25519 key for synthetic guest/host verification only."""

    def __init__(self, defs_mod) -> None:
        self._backend = None
        self._priv = None
        self._seed = None
        self._lib = None
        self._tmp_dir: str | None = None
        self._pem_path: str | None = None

        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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
                self._tmp_dir = tempfile.mkdtemp(prefix="wcos-precomp-key-")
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
        assert self._tmp_dir and self._pem_path
        msg_path = os.path.join(self._tmp_dir, "msg")
        with open(msg_path, "wb") as fh:
            fh.write(msg)
        return subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", self._pem_path, "-rawin", "-in", msg_path],
            check=True,
            capture_output=True,
        ).stdout

    def write_pub(self, keys_dir: Path) -> None:
        keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(keys_dir, 0o755)
        pub_path = keys_dir / f"{self.key_id}.pub"
        pub_path.write_text("ed25519 " + base64.b64encode(self.pub).decode("ascii") + "\n", encoding="utf-8")
        os.chmod(pub_path, 0o644)

    def cleanup(self) -> None:
        if self._tmp_dir:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None


def write_signed_defs(defs_mod, dest: Path, key: EphemeralEd25519Key, seq: int) -> tuple[Path, Path, str]:
    """Create a small verified signed definition set (3 synthetic YARA rules + empty hashes.json)."""
    rules_dir = dest / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(dest, 0o755)
    os.chmod(rules_dir, 0o755)

    yar_bytes = synthetic_yara_source(seq).encode("utf-8")
    hashes_bytes = empty_hashes_json().encode("utf-8")
    yar_path = rules_dir / "wcos-synth.yar"
    hashes_path = dest / "hashes.json"
    yar_path.write_bytes(yar_bytes)
    hashes_path.write_bytes(hashes_bytes)
    os.chmod(yar_path, 0o644)
    os.chmod(hashes_path, 0o644)

    now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    manifest = {
        "format": 1,
        "type": "wcos-definitions",
        "sequence": seq,
        "version": f"2026.12.guest.{seq}",
        "created": defs_mod.fmt_ts(now - 3600),
        "expires": defs_mod.fmt_ts(now + 30 * 86400),
        "key_id": key.key_id,
        "min_engine": 1,
        "files": [
            {
                "path": "rules/wcos-synth.yar",
                "size": len(yar_bytes),
                "sha256": hashlib.sha256(yar_bytes).hexdigest(),
                "license": "CC0-1.0",
                "source": "WCOS guest precompiled verification synthetic rule set",
            },
            {
                "path": "hashes.json",
                "size": len(hashes_bytes),
                "sha256": hashlib.sha256(hashes_bytes).hexdigest(),
                "license": "CC0-1.0",
                "source": "WCOS guest precompiled verification synthetic hash list",
            },
        ],
    }
    manifest_bytes = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode("utf-8")
    manifest_path = dest / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    os.chmod(manifest_path, 0o644)

    sig = key.sign(defs_mod.DOMAIN + manifest_bytes)
    sig_line = f"{defs_mod.SIG_MAGIC} {key.key_id} {base64.b64encode(sig).decode('ascii')}\n"
    sig_path = dest / "manifest.sig"
    sig_path.write_text(sig_line, encoding="ascii")
    os.chmod(sig_path, 0o644)

    return yar_path, hashes_path, hashlib.sha256(manifest_bytes).hexdigest()


def write_signed_custom_pack(
    pr_mod,
    out_dir: Path,
    *,
    rules_bytes: bytes,
    defs_sha256: str,
    yara_build: str,
    rule_count: int,
    key: EphemeralEd25519Key,
) -> dict:
    """Write a signed pack directory with caller-supplied rules.bin bytes and metadata."""
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o755)
    meta = {
        "format": pr_mod.PACK_FORMAT,
        "type": pr_mod.PACK_TYPE,
        "definitions_sha256": defs_sha256,
        "yara_build": yara_build,
        "size": len(rules_bytes),
        "sha256": hashlib.sha256(rules_bytes).hexdigest(),
        "rule_count": rule_count,
        "key_id": key.key_id,
    }
    pack_json_bytes = (json.dumps(meta, indent=1, sort_keys=True) + "\n").encode("utf-8")
    sig_raw = key.sign(pr_mod.PACK_DOMAIN + pack_json_bytes)
    pack_sig_bytes = (
        f"{pr_mod.PACK_SIG_MAGIC} {key.key_id} {base64.b64encode(sig_raw).decode('ascii')}\n"
    ).encode("ascii")
    (out_dir / "rules.bin").write_bytes(rules_bytes)
    (out_dir / "pack.json").write_bytes(pack_json_bytes)
    (out_dir / "pack.sig").write_bytes(pack_sig_bytes)
    for fn in ("rules.bin", "pack.json", "pack.sig"):
        os.chmod(out_dir / fn, 0o644)
    return meta


def check_bundle_integrity() -> None:
    if STAGED:
        manifest_path = HERE / "manifest.json"
        regular_file(manifest_path)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        require(isinstance(manifest, dict), "manifest.json must be an object")
        require(set(manifest.keys()) == set(FILES), "manifest.json file list mismatch")
        for name, expected in manifest.items():
            actual = sha256_file(HERE / name)
            require(actual == expected, f"bundle hash mismatch for {name}")
    else:
        for name in FILES:
            src = (HERE / name if name == "verify_precompiled_rules.py" else (PROTO / "dbus" / "broker.guest.json" if name == "broker.guest.json" else PROTO / name))
            regular_file(src)
    passed("bundle-integrity")


def assert_sandbox_active(status: dict) -> None:
    sb = status.get("sandbox")
    require(isinstance(sb, dict), "worker status missing sandbox dictionary")
    require(sb.get("rlimits") is True, f"worker rlimits not active: {sb}")
    require(sb.get("no_new_privs") is True, f"worker no_new_privs not active: {sb}")
    require(sb.get("seccomp") is True, f"worker seccomp not active: {sb}")
    if os.geteuid() == 0:
        require(sb.get("uid_dropped") is True, f"root worker did not drop uid: {sb}")
        require(sb.get("net_ns") is True, f"root worker did not isolate net_ns: {sb}")


def _scan_path(engine, path: Path) -> dict:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    try:
        return engine.scan_fd(fd, path.name)
    finally:
        os.close(fd)


def assert_detects_eicar_and_clean(engine, eicar_path: Path, clean_path: Path, alpha_path: Path | None = None) -> None:
    res_eicar = _scan_path(engine, eicar_path)
    require(res_eicar.get("verdict") == "malicious", f"EICAR verdict not malicious: {res_eicar}")
    dets = res_eicar.get("detections") or []
    require(
        {"engine": "yara", "name": "wcos_guest_synth_eicar"} in dets,
        f"EICAR not detected by synthetic YARA rule: {dets}",
    )
    require(
        all(d.get("engine") == "yara" for d in dets),
        f"unexpected non-YARA detection engine: {dets}",
    )
    if alpha_path is not None:
        res_alpha = _scan_path(engine, alpha_path)
        require(res_alpha.get("verdict") == "malicious", f"alpha verdict not malicious: {res_alpha}")
        require(
            {"engine": "yara", "name": "wcos_guest_synth_alpha"} in (res_alpha.get("detections") or []),
            f"alpha marker not detected by YARA rule: {res_alpha}",
        )
    res_clean = _scan_path(engine, clean_path)
    require(res_clean.get("verdict") == "clean", f"clean file verdict not clean: {res_clean}")
    require(res_clean.get("detections") == [], f"clean file had detections: {res_clean}")


def make_engine(wb_mod, rules_path: Path, hashes_path: Path, provider=None):
    return wb_mod.Engine(
        rules=[str(rules_path)],
        hashes=str(hashes_path),
        worker=str(PROTO / "engine_worker.py"),
        no_sandbox=False,
        require_uid_drop=(os.geteuid() == 0),
        compiled_pack_provider=provider,
    )


def make_fail_closed_provider(
    pr_mod,
    *,
    pack_dir: Path,
    keys: dict,
    defs_sha256: str,
    skip_path: Path | None = None,
    counters: dict[str, int] | None = None,
    after_memfd_hook=None,
):
    """Build a provider matching wcos_dbus.py's fail-closed precompiled pack loader."""
    stats = counters if counters is not None else {}

    def open_pack():
        stats["provider_calls"] = stats.get("provider_calls", 0) + 1
        guard = pr_mod.BadPackGuard(str(skip_path)) if skip_path is not None else None
        try:
            meta = pr_mod.verify_pack_metadata(str(pack_dir), keys, defs_sha256)
            if guard is not None:
                if guard.is_skipped(meta["sha256"], defs_sha256, meta["yara_build"]):
                    stats["skipped"] = stats.get("skipped", 0) + 1
                    return None
                guard.mark_trying(meta["sha256"], defs_sha256, meta["yara_build"])
            mfd = pr_mod.copy_rules_to_sealed_memfd(str(pack_dir), meta)
            pr_mod.verify_memfd_seals(mfd)
            stats["memfd_opens"] = stats.get("memfd_opens", 0) + 1
            if after_memfd_hook is not None:
                after_memfd_hook(mfd, meta)
        except Exception as exc:
            stats["rejected"] = stats.get("rejected", 0) + 1
            stats["last_error"] = type(exc).__name__
            return None

        def on_result(ok: bool) -> None:
            stats["last_ok"] = int(bool(ok))
            if ok and guard is not None:
                guard.clear()

        return mfd, meta["rule_count"], on_result

    return open_pack


def run_checks(guest: bool) -> int:
    if guest:
        require(STAGED, "--guest must run from a staged bundle")
        require(os.geteuid() == 0, "--guest must run as root")
        comm = Path("/proc/1/comm").read_text(encoding="utf-8").strip()
        require(comm == "systemd", f"--guest expected systemd PID 1, got {comm!r}")

    check_bundle_integrity()

    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    import definitions as defs_mod  # noqa: E402
    import precompiled_rules as pr_mod  # noqa: E402
    import wcos_broker as wb_mod  # noqa: E402

    require(pr_mod.yara is not None, "yara-python is required inside the guest")

    broker_cfg_path = GUEST_BROKER_CONFIG if guest else HOST_BROKER_CONFIG
    broker_cfg_before = sha256_file(broker_cfg_path)
    broker_cfg = json.loads(broker_cfg_path.read_text(encoding="utf-8"))
    require(isinstance(broker_cfg, dict), "broker config must be a JSON object")
    require(
        not broker_cfg.get("compiled_pack_dir"),
        f"precompiled packs must stay disabled by default in {broker_cfg_path}",
    )

    tmp_root = Path(tempfile.mkdtemp(prefix="wcos-precomp-verify-"))
    os.chmod(tmp_root, 0o755)
    key = EphemeralEd25519Key(defs_mod)
    try:
        keys_dir = tmp_root / "keys"
        key.write_pub(keys_dir)
        keys = defs_mod.load_keys(str(keys_dir))

        samples_dir = tmp_root / "samples"
        samples_dir.mkdir(mode=0o755)
        os.chmod(samples_dir, 0o755)
        eicar_path = samples_dir / "eicar.txt"
        alpha_path = samples_dir / "alpha.txt"
        clean_path = samples_dir / "clean.txt"
        eicar_path.write_bytes(eicar_bytes())
        alpha_path.write_bytes(b"prefix " + _ALPHA_MARKER + b" suffix\n")
        clean_path.write_bytes(b"harmless verification payload\n")
        for p in (eicar_path, alpha_path, clean_path):
            os.chmod(p, 0o644)

        defs1_dir = tmp_root / "defs-seq-1"
        yar1, hashes1, defs1_sha = write_signed_defs(defs_mod, defs1_dir, key, seq=1)

        # 1. Precompiled packs optional and disabled unless present.
        _, info_none = pr_mod.load_rules_with_fallback(str(defs1_dir), keys, pack_dir=None)
        require(info_none["source"] == "source_fallback" and info_none["fallback_reason"] == "pack_missing",
                f"expected source fallback for pack_dir=None: {info_none}")
        _, info_absent = pr_mod.load_rules_with_fallback(
            str(defs1_dir), keys, pack_dir=str(tmp_root / "no-such-pack")
        )
        require(info_absent["source"] == "source_fallback" and info_absent["fallback_reason"] == "pack_missing",
                f"expected source fallback for missing pack_dir: {info_absent}")
        eng_default = make_engine(wb_mod, yar1, hashes1, provider=None)
        try:
            eng_default.start()
            require(eng_default.status.get("rules_source") == "source",
                    f"default engine should compile source rules: {eng_default.status}")
            assert_sandbox_active(eng_default.status)
            assert_detects_eicar_and_clean(eng_default, eicar_path, clean_path, alpha_path)
        finally:
            eng_default.close()
        passed("default-disabled")

        # 2. Compile synthetic rules inside the guest against the guest's own YARA build.
        yb = pr_mod.current_yara_build()
        require(bool(pr_mod.YARA_BUILD_RE.fullmatch(yb)), f"unexpected yara_build: {yb!r}")
        pack1_dir = tmp_root / "pack-seq-1"
        meta1 = pr_mod.build_pack(
            str(defs1_dir),
            str(pack1_dir),
            key_id=key.key_id,
            sign_fn=key.sign,
            keys=keys,
        )
        require(meta1["rule_count"] == 3, f"expected 3 synthetic rules, got {meta1['rule_count']}")
        require(meta1["yara_build"] == yb, "compiled pack yara_build mismatch")
        require(meta1["definitions_sha256"] == defs1_sha, "compiled pack definitions_sha256 mismatch")
        say(f"INFO yara_build={yb} rule_count={meta1['rule_count']} size={meta1['size']}")
        passed("guest-yara-compile-and-sign")

        # 3. Valid signed pack loads through sealed memfd inside sandboxed worker + TOCTOU immunity.
        toctou_pack = tmp_root / "pack-toctou"
        shutil.copytree(pack1_dir, toctou_pack)
        seals_checked = {"seals": 0}

        def tamper_on_disk_after_memfd(mfd: int, _meta: dict) -> None:
            seals_checked["seals"] = pr_mod.verify_memfd_seals(mfd)
            # Overwrite rules.bin on disk after sealing memfd; worker must still load verified copy.
            (toctou_pack / "rules.bin").write_bytes(b"corrupted-after-memfd-copy")

        stats_valid: dict[str, int] = {}
        prov_valid = make_fail_closed_provider(
            pr_mod,
            pack_dir=toctou_pack,
            keys=keys,
            defs_sha256=defs1_sha,
            counters=stats_valid,
            after_memfd_hook=tamper_on_disk_after_memfd,
        )
        eng_valid = make_engine(wb_mod, yar1, hashes1, provider=prov_valid)
        try:
            eng_valid.start()
            require(eng_valid.status.get("rules_source") == "compiled",
                    f"expected compiled rules_source: {eng_valid.status}")
            require("yara" in (eng_valid.status.get("engines") or []),
                    f"yara missing from engines: {eng_valid.status}")
            require(stats_valid.get("memfd_opens") == 1, f"expected 1 memfd open: {stats_valid}")
            require(
                (seals_checked["seals"] & pr_mod.REQUIRED_MEMFD_SEALS) == pr_mod.REQUIRED_MEMFD_SEALS,
                f"sealed memfd missing required seals: {seals_checked}",
            )
            assert_sandbox_active(eng_valid.status)
            assert_detects_eicar_and_clean(eng_valid, eicar_path, clean_path, alpha_path)
        finally:
            eng_valid.close()
        passed("valid-pack-sealed-memfd-worker")

        # 4. Tampered rules.bin falls back to compiling signed source rules and detects EICAR.
        tampered_rules_dir = tmp_root / "pack-tampered-rules"
        shutil.copytree(pack1_dir, tampered_rules_dir)
        rb = bytearray((tampered_rules_dir / "rules.bin").read_bytes())
        rb[len(rb) // 2] ^= 0xFF
        (tampered_rules_dir / "rules.bin").write_bytes(bytes(rb))
        stats_tr: dict[str, int] = {}
        eng_tr = make_engine(
            wb_mod,
            yar1,
            hashes1,
            provider=make_fail_closed_provider(
                pr_mod, pack_dir=tampered_rules_dir, keys=keys, defs_sha256=defs1_sha, counters=stats_tr
            ),
        )
        try:
            eng_tr.start()
            require(eng_tr.status.get("rules_source") == "source",
                    f"tampered rules.bin did not fall back to source: {eng_tr.status}")
            require(stats_tr.get("rejected", 0) >= 1 and stats_tr.get("memfd_opens", 0) == 0,
                    f"tampered rules.bin should be rejected before worker: {stats_tr}")
            assert_sandbox_active(eng_tr.status)
            assert_detects_eicar_and_clean(eng_tr, eicar_path, clean_path)
        finally:
            eng_tr.close()
        passed("tampered-rules-fallback")

        # 5. Tampered pack.sig falls back to signed source rules and detects EICAR.
        tampered_sig_dir = tmp_root / "pack-tampered-sig"
        shutil.copytree(pack1_dir, tampered_sig_dir)
        sig_parts = (tampered_sig_dir / "pack.sig").read_text(encoding="ascii").strip().split(" ")
        raw_sig = bytearray(base64.b64decode(sig_parts[2]))
        raw_sig[0] ^= 0x01
        sig_parts[2] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        (tampered_sig_dir / "pack.sig").write_text(" ".join(sig_parts) + "\n", encoding="ascii")
        stats_ts: dict[str, int] = {}
        eng_ts = make_engine(
            wb_mod,
            yar1,
            hashes1,
            provider=make_fail_closed_provider(
                pr_mod, pack_dir=tampered_sig_dir, keys=keys, defs_sha256=defs1_sha, counters=stats_ts
            ),
        )
        try:
            eng_ts.start()
            require(eng_ts.status.get("rules_source") == "source",
                    f"tampered signature did not fall back to source: {eng_ts.status}")
            require(stats_ts.get("rejected", 0) >= 1 and stats_ts.get("memfd_opens", 0) == 0,
                    f"tampered signature should be rejected before memfd: {stats_ts}")
            assert_sandbox_active(eng_ts.status)
            assert_detects_eicar_and_clean(eng_ts, eicar_path, clean_path)
        finally:
            eng_ts.close()
        passed("tampered-signature-fallback")

        # 6. Mismatched yara_build falls back to signed source rules and detects EICAR.
        wrong_yb_dir = tmp_root / "pack-wrong-yara-build"
        wrong_yb = f"{platform.machine()}:{'0' * 64}"
        if wrong_yb == yb:
            wrong_yb = f"{platform.machine()}:{'1' * 64}"
        pr_mod.build_pack(
            str(defs1_dir),
            str(wrong_yb_dir),
            key_id=key.key_id,
            sign_fn=key.sign,
            keys=keys,
            yara_build=wrong_yb,
        )
        stats_yb: dict[str, int] = {}
        eng_yb = make_engine(
            wb_mod,
            yar1,
            hashes1,
            provider=make_fail_closed_provider(
                pr_mod, pack_dir=wrong_yb_dir, keys=keys, defs_sha256=defs1_sha, counters=stats_yb
            ),
        )
        try:
            eng_yb.start()
            require(eng_yb.status.get("rules_source") == "source",
                    f"mismatched yara_build did not fall back to source: {eng_yb.status}")
            require(stats_yb.get("rejected", 0) >= 1 and stats_yb.get("memfd_opens", 0) == 0,
                    f"mismatched yara_build should be rejected before memfd: {stats_yb}")
            assert_sandbox_active(eng_yb.status)
            assert_detects_eicar_and_clean(eng_yb, eicar_path, clean_path)
        finally:
            eng_yb.close()
        passed("mismatched-yara-build-fallback")

        # 7. Mismatched definitions_sha256 falls back to signed source rules and detects EICAR.
        defs2_dir = tmp_root / "defs-seq-2"
        yar2, hashes2, defs2_sha = write_signed_defs(defs_mod, defs2_dir, key, seq=2)
        require(defs2_sha != defs1_sha, "seq 2 definitions hash must differ from seq 1")
        stats_dm: dict[str, int] = {}
        eng_dm = make_engine(
            wb_mod,
            yar2,
            hashes2,
            provider=make_fail_closed_provider(
                pr_mod, pack_dir=pack1_dir, keys=keys, defs_sha256=defs2_sha, counters=stats_dm
            ),
        )
        try:
            eng_dm.start()
            require(eng_dm.status.get("rules_source") == "source",
                    f"mismatched definitions did not fall back to source: {eng_dm.status}")
            require(stats_dm.get("rejected", 0) >= 1 and stats_dm.get("memfd_opens", 0) == 0,
                    f"mismatched definitions should be rejected before memfd: {stats_dm}")
            assert_sandbox_active(eng_dm.status)
            assert_detects_eicar_and_clean(eng_dm, eicar_path, clean_path)
        finally:
            eng_dm.close()
        passed("mismatched-definitions-fallback")

        # 8. Bad-pack skip record stops repeated retries until pack or definitions change.
        skip_dir = tmp_root / "skip-state"
        skip_dir.mkdir(mode=0o700)
        skip_path = skip_dir / "compiled-pack-skip.json"
        bad_pack_dir = tmp_root / "pack-bad-bytecode"
        bad_meta = write_signed_custom_pack(
            pr_mod,
            bad_pack_dir,
            rules_bytes=b"NOT_VALID_YARA_BYTECODE_FOR_SKIP_RECORD_TEST" * 4,
            defs_sha256=defs1_sha,
            yara_build=yb,
            rule_count=3,
            key=key,
        )
        # 8a: First start tries the bad pack, worker fails, broker falls back to source, skip record persists.
        stats_bad: dict[str, int] = {}
        prov_bad = make_fail_closed_provider(
            pr_mod,
            pack_dir=bad_pack_dir,
            keys=keys,
            defs_sha256=defs1_sha,
            skip_path=skip_path,
            counters=stats_bad,
        )
        eng_bad1 = make_engine(wb_mod, yar1, hashes1, provider=prov_bad)
        try:
            eng_bad1.start()
            require(eng_bad1.status.get("rules_source") == "source",
                    f"bad bytecode pack did not fall back to source: {eng_bad1.status}")
            require(stats_bad.get("memfd_opens") == 1,
                    f"first bad-pack attempt should have opened memfd once: {stats_bad}")
            require(skip_path.exists() and not skip_path.is_symlink(),
                    "bad-pack skip record was not kept on disk after worker failure")
            skip_mode = stat.S_IMODE(os.lstat(skip_path).st_mode)
            require(skip_mode == 0o600, f"expected 0600 skip record, got {oct(skip_mode)}")
            assert_detects_eicar_and_clean(eng_bad1, eicar_path, clean_path)
        finally:
            eng_bad1.close()

        # 8b: Second start with same bad pack & defs is skipped immediately (no second memfd open).
        eng_bad2 = make_engine(wb_mod, yar1, hashes1, provider=prov_bad)
        try:
            eng_bad2.start()
            require(eng_bad2.status.get("rules_source") == "source",
                    f"skipped bad pack should use source rules: {eng_bad2.status}")
            require(stats_bad.get("memfd_opens") == 1,
                    f"bad pack was retried despite skip record: {stats_bad}")
            require(stats_bad.get("skipped") == 1,
                    f"expected skip record hit count == 1: {stats_bad}")
            assert_detects_eicar_and_clean(eng_bad2, eicar_path, clean_path)
        finally:
            eng_bad2.close()

        # 8c: Pack changes (new pack_sha256 for same defs seq 1) -> skip record no longer blocks, loads compiled & clears record.
        require(meta1["sha256"] != bad_meta["sha256"], "valid pack hash must differ from bad pack hash")
        stats_pack_chg: dict[str, int] = {}
        eng_pack_chg = make_engine(
            wb_mod,
            yar1,
            hashes1,
            provider=make_fail_closed_provider(
                pr_mod,
                pack_dir=pack1_dir,
                keys=keys,
                defs_sha256=defs1_sha,
                skip_path=skip_path,
                counters=stats_pack_chg,
            ),
        )
        try:
            eng_pack_chg.start()
            require(eng_pack_chg.status.get("rules_source") == "compiled",
                    f"changed pack should load compiled rules: {eng_pack_chg.status}")
            require(stats_pack_chg.get("memfd_opens") == 1 and stats_pack_chg.get("skipped", 0) == 0,
                    f"changed pack should not be skipped: {stats_pack_chg}")
            require(not skip_path.exists(), "skip record should be cleared after successful compiled load")
            assert_detects_eicar_and_clean(eng_pack_chg, eicar_path, clean_path)
        finally:
            eng_pack_chg.close()

        # 8d: Definitions change (seq 2) -> skip record from seq 1 no longer blocks, loads seq 2 compiled pack & clears record.
        guard = pr_mod.BadPackGuard(str(skip_path))
        pack2_dir = tmp_root / "pack-seq-2"
        meta2 = pr_mod.build_pack(
            str(defs2_dir),
            str(pack2_dir),
            key_id=key.key_id,
            sign_fn=key.sign,
            keys=keys,
        )
        # Record a skip entry matching meta2's pack_sha256 & yara_build but tied to defs1_sha (old definitions).
        guard.mark_trying(meta2["sha256"], defs1_sha, yb)
        require(guard.is_skipped(meta2["sha256"], defs1_sha, yb), "guard must skip matching old defs")
        require(not guard.is_skipped(meta2["sha256"], defs2_sha, yb), "guard must allow changed defs")
        stats_defs_chg: dict[str, int] = {}
        eng_defs_chg = make_engine(
            wb_mod,
            yar2,
            hashes2,
            provider=make_fail_closed_provider(
                pr_mod,
                pack_dir=pack2_dir,
                keys=keys,
                defs_sha256=defs2_sha,
                skip_path=skip_path,
                counters=stats_defs_chg,
            ),
        )
        try:
            eng_defs_chg.start()
            require(eng_defs_chg.status.get("rules_source") == "compiled",
                    f"changed definitions should load compiled rules: {eng_defs_chg.status}")
            require(stats_defs_chg.get("memfd_opens") == 1 and stats_defs_chg.get("skipped", 0) == 0,
                    f"changed definitions should not be skipped: {stats_defs_chg}")
            require(not skip_path.exists(), "skip record should be cleared after seq 2 compiled load")
            assert_detects_eicar_and_clean(eng_defs_chg, eicar_path, clean_path)
        finally:
            eng_defs_chg.close()
        passed("bad-pack-skip-record")

        # 9. Broker config remains untouched.
        require(sha256_file(broker_cfg_path) == broker_cfg_before, "broker config changed during test")
        passed("broker-config-unchanged")
    finally:
        key.cleanup()
        shutil.rmtree(tmp_root, ignore_errors=True)

    say(f"RESULT {'GUEST' if guest else 'HOST'} PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Verify optional precompiled YARA rule packs.")
    ap.add_argument("--stage", metavar="DIR", help="Stage an --extra-units injection directory.")
    ap.add_argument("--guest", action="store_true", help="Run full guest verification inside a disposable VM.")
    args = ap.parse_args(argv)
    if args.stage and args.guest:
        say("ERROR cannot combine --stage and --guest")
        return 2

    def _on_signal(signum, _frame):
        raise CheckFailed(f"interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    try:
        if args.stage:
            return stage(args.stage)
        return run_checks(guest=args.guest)
    except CheckFailed as exc:
        say(f"FAIL {exc}")
        return 1
    except Exception as exc:
        say(f"ERROR {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
