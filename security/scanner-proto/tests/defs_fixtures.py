# SPDX-License-Identifier: MPL-2.0
"""Test-time publisher for definition sets. Keys are generated per test run and never written anywhere
except a temp directory that the test removes; nothing here is a real signing key.

The production client has no signing code; this module signs the way docs/security/DEFINITIONS_UPDATE.md
describes for the publisher (cryptography if importable, else the openssl CLI).
"""
import base64
import datetime
import hashlib
import json
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
import definitions as d  # noqa: E402

T0 = int(datetime.datetime(2026, 12, 14, 12, 0, 0, tzinfo=datetime.timezone.utc).timestamp())
DAY = 86400


class TestKey:
    """Throwaway Ed25519 key. TEST ONLY."""
    __test__ = False

    def __init__(self, use_openssl=False):
        self.use_openssl = use_openssl
        if not use_openssl:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            self._k = Ed25519PrivateKey.generate()
            self.pub = self._k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        else:
            self._dir = tempfile.mkdtemp(prefix="wcos-testkey-")
            self._pem = os.path.join(self._dir, "k.pem")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self._pem], check=True, capture_output=True)
            der = subprocess.run(["openssl", "pkey", "-in", self._pem, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
            self.pub = der[-32:]
        self.key_id = d.key_id_of(self.pub)

    def sign(self, msg: bytes) -> bytes:
        if not self.use_openssl:
            return self._k.sign(msg)
        m = os.path.join(self._dir, "m")
        with open(m, "wb") as f:
            f.write(msg)
        return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self._pem, "-rawin", "-in", m], check=True, capture_output=True).stdout

    def cleanup(self):
        if self.use_openssl:
            import shutil
            shutil.rmtree(self._dir, ignore_errors=True)

    def write_pub(self, keys_dir):
        os.makedirs(keys_dir, exist_ok=True)
        with open(os.path.join(keys_dir, self.key_id + ".pub"), "w") as f:
            f.write("ed25519 " + base64.b64encode(self.pub).decode() + "\n")


def base_rules():
    with open(os.path.join(SP, "rules", "wcos-test.yar")) as f:
        rules = f.read()
    with open(os.path.join(SP, "rules", "hashes.json")) as f:
        hashes = f.read()
    return rules, hashes


def make_set(dest, key, sequence=1, version=None, created=T0 - DAY, expires=T0 + 30 * DAY, rules=None,
             hashes=None, mutate=None, sign=True, extra_rules=None, tamper_after=None):
    """Write a definition set into dest and return its manifest dict."""
    os.makedirs(os.path.join(dest, "rules"), exist_ok=True)
    r, h = base_rules()
    files = {"rules/wcos-test.yar": (rules if rules is not None else r + f"\n// set {sequence}\n").encode(),
             "hashes.json": (hashes if hashes is not None else h).encode()}
    for n, text in (extra_rules or {}).items():
        files["rules/" + n] = text.encode()
    entries = []
    for p, data in files.items():
        with open(os.path.join(dest, p), "wb") as f:
            f.write(data)
        entries.append({"path": p, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "license": "CC0-1.0", "source": "WCOS project, original test rules"})
    m = {"format": 1, "type": "wcos-definitions", "sequence": sequence, "version": version or f"2026.12.{sequence}",
         "created": d.fmt_ts(created), "expires": d.fmt_ts(expires), "key_id": key.key_id, "min_engine": 1,
         "files": entries}
    if mutate:
        mutate(m)
    mb = json.dumps(m, indent=1).encode()
    with open(os.path.join(dest, "manifest.json"), "wb") as f:
        f.write(mb)
    sig = key.sign(d.DOMAIN + mb) if sign else bytes(64)
    with open(os.path.join(dest, "manifest.sig"), "w") as f:
        f.write(f"{d.SIG_MAGIC} {key.key_id} {base64.b64encode(sig).decode()}\n")
    if tamper_after:
        tamper_after(dest)
    return m
