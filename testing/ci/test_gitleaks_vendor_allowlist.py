#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression tests for the gitleaks allow-lists covering vendored Rust crates.

.gitleaks.toml allows two kinds of false positive under security/rust-verifier/vendor/:
the cargo vendor .cargo-checksum.json files (generic-api-key) and the PKCS#8 PEM header
line shown in two upstream rustdoc blocks (private-key). Both allow-lists are pinned to
their rule with targetRules, so other rules in those files, and every other file under
vendor/, are still scanned.

Each test exports the committed HEAD tree into a temp dir and runs gitleaks dir with the
repo's working-tree .gitleaks.toml. Fake secrets are generated at runtime and only ever
written into the temp dir; none is committed. Skipped when the gitleaks binary is missing.
"""
import json
import os
import pathlib
import random
import shutil
import string
import subprocess
import tarfile
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CONFIG = REPO / ".gitleaks.toml"
GITLEAKS = os.environ.get("PRIVACY_LINT_GITLEAKS", "/tmp/gobin/gitleaks")
VENDOR = "security/rust-verifier/vendor/"
PKCS8 = VENDOR + "ed25519-2.2.3/src/pkcs8.rs"
DALEK = VENDOR + "ed25519-dalek-2.2.0/src/lib.rs"
CHECKSUM = VENDOR + "libc-0.2.191/.cargo-checksum.json"

HAVE_GITLEAKS = os.path.isfile(GITLEAKS) and os.access(GITLEAKS, os.X_OK)


def _token(rng, n):
    alphabet = string.ascii_letters + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))


def fake_generic_api_key(rng):
    return 'api_key = "' + _token(rng, 20) + '"\n'


def fake_private_key(rng):
    begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    end = "-----END " + "RSA PRIVATE KEY-----"
    return "\n".join([begin] + [_token(rng, 64) for _ in range(6)] + [end]) + "\n"


@unittest.skipUnless(HAVE_GITLEAKS, "gitleaks binary not found")
class VendorAllowlistCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = pathlib.Path(cls.tmp.name) / "head"
        cls.base.mkdir()
        archive = pathlib.Path(cls.tmp.name) / "head.tar"
        subprocess.run(["git", "-C", str(REPO), "archive", "-o", str(archive), "HEAD"], check=True)
        with tarfile.open(archive) as tf:
            tf.extractall(cls.base, filter="data")
        cls.rng = random.SystemRandom()
        # Generate each fake at runtime and keep it only once gitleaks detects it in a neutral
        # file (outside any allow-listed path). A random token can occasionally fall below the
        # rule's entropy threshold, so retry with a fresh token instead of flaking.
        cls.generic = cls.detected_payload("probe_generic.txt", fake_generic_api_key, "generic-api-key")
        cls.private = cls.detected_payload("probe_private.txt", fake_private_key, "private-key")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def detected_payload(cls, name, make, rule, tries=20):
        for _ in range(tries):
            payload = make(cls.rng)
            tree = cls.fresh_tree()
            (tree / name).write_text(payload)
            if (name, rule) in [(f, r) for f, _, r in cls.scan(tree)]:
                return payload
        raise AssertionError(f"no generated {rule} probe was detected in {tries} tries")

    @classmethod
    def fresh_tree(cls):
        tree = pathlib.Path(tempfile.mkdtemp(dir=cls.tmp.name))
        shutil.copytree(cls.base, tree, dirs_exist_ok=True)
        return tree

    @staticmethod
    def scan(tree):
        report = tree.parent / (tree.name + "-report.json")
        subprocess.run([GITLEAKS, "dir", str(tree), "--config", str(CONFIG), "--no-banner", "--redact",
                        "--report-format", "json", "--report-path", str(report)],
                       capture_output=True, timeout=300)
        data = json.loads(report.read_text() or "[]")
        return [(f["File"].replace(str(tree) + "/", ""), f["StartLine"], f["RuleID"]) for f in data]

    def plant(self, rel, payload):
        tree = self.fresh_tree()
        p = tree / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a") as fh:
            fh.write("\n" + payload)
        return self.scan(tree)

    def assert_caught(self, found, rel, rule):
        self.assertIn((rel, rule), [(f, r) for f, _, r in found],
                      f"{rel} ({rule}) not reported; findings: {found}")

    def test_head_has_no_findings(self):
        self.assertEqual(self.scan(self.fresh_tree()), [])

    def test_generic_api_key_in_pkcs8_doc_file_is_caught(self):
        self.assert_caught(self.plant(PKCS8, self.generic), PKCS8, "generic-api-key")

    def test_generic_api_key_in_dalek_doc_file_is_caught(self):
        self.assert_caught(self.plant(DALEK, self.generic), DALEK, "generic-api-key")

    def test_private_key_in_checksum_file_is_caught(self):
        self.assert_caught(self.plant(CHECKSUM, self.private), CHECKSUM, "private-key")

    def test_secret_in_non_checksum_vendored_file_is_caught(self):
        rel = VENDOR + "libc-0.2.191/src/wcos_probe.rs"
        self.assert_caught(self.plant(rel, self.generic), rel, "generic-api-key")

    def test_secret_in_new_vendored_crate_file_is_caught(self):
        rel = VENDOR + "newcrate-0.1.0/src/lib.rs"
        self.assert_caught(self.plant(rel, self.private), rel, "private-key")

    def test_checksum_file_one_folder_deeper_is_caught(self):
        rel = VENDOR + "newcrate-0.1.0/sub/.cargo-checksum.json"
        self.assert_caught(self.plant(rel, self.generic), rel, "generic-api-key")


if __name__ == "__main__":
    unittest.main()
