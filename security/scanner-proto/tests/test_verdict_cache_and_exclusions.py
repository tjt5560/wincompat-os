#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M2 verdict cache, bounded/logged exclusions, reload invalidation, and fail-closed fault tests."""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)
sys.path.insert(0, TESTS)

import dbus_helpers as dh
import hook_client
import wcos_broker as wb
import wcos_dbus as wd
import wcos_scan as ws
from private_bus import PrivateBus
from test_dbus_broker import Host

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*")
BUS = None


def setUpModule():
    global BUS
    if not wd.HAVE_DBUS:
        raise unittest.SkipTest("python3-dbus-next is not installed")
    BUS = PrivateBus()
    BUS.start()


def tearDownModule():
    if BUS:
        BUS.stop()


class ExclusionValidationUnit(unittest.TestCase):
    def test_valid_exclusions_normalize_and_deduplicate(self):
        cfg = wd.Config(exclusions={
            "paths": ["/var/cache/build/", "/var/cache/build", "/opt/wcos/scratch"],
            "extensions": [".PDB", ".pdb", ".log"],
            "app_ids": ["trusted-builder", "trusted-builder"],
        })
        self.assertEqual(cfg.exclusions["paths"], ["/var/cache/build", "/opt/wcos/scratch"])
        self.assertEqual(cfg.exclusions["extensions"], [".pdb", ".log"])
        self.assertEqual(cfg.exclusions["app_ids"], ["trusted-builder"])

    def test_rejects_root_traversal_relative_and_oversized_exclusions(self):
        bad_specs = [
            {"unknown_key": []},
            {"paths": ["/"]},
            {"paths": ["///"]},
            {"paths": ["relative/dir"]},
            {"paths": ["/var/cache/../etc"]},
            {"paths": ["/tmp/bad\x00path"]},
            {"paths": ["/" + "a" * (wd.MAX_EXCLUSION_LEN + 1)]},
            {"paths": [f"/tmp/p{i}" for i in range(wd.MAX_EXCLUSION_PATHS + 1)]},
            {"extensions": ["*.pdb"]},
            {"extensions": ["pdb"]},
            {"extensions": [".toolongextension123"]},
            {"extensions": [f".e{i}" for i in range(wd.MAX_EXCLUSION_EXTS + 1)]},
            {"app_ids": ["unknown"]},
            {"app_ids": ["bad/app"]},
            {"app_ids": [f"app{i}" for i in range(wd.MAX_EXCLUSION_APPS + 1)]},
        ]
        for spec in bad_specs:
            with self.subTest(spec=list(spec.keys())):
                with self.assertRaises(ValueError):
                    wd.Config(exclusions=spec)

    def test_policy_matching_boundaries(self):
        pol = wd.ExclusionPolicy({
            "paths": ["/var/cache/build"],
            "extensions": [".pdb"],
            "app_ids": ["builder-app"],
        })
        self.assertEqual(pol.match(real_path="/var/cache/build/out.obj"), ("path", "/var/cache/build"))
        self.assertEqual(pol.match(real_path="/var/cache/build"), ("path", "/var/cache/build"))
        # Prefix boundary: /var/cache/build2 must NOT match /var/cache/build.
        self.assertIsNone(pol.match(real_path="/var/cache/build2/out.obj"))
        self.assertEqual(pol.match(real_path="/tmp/symbols/app.PDB"), ("extension", ".pdb"))
        # Bare dotfile ".pdb" must NOT match extension ".pdb".
        self.assertIsNone(pol.match(real_path="/tmp/.pdb"))
        self.assertEqual(pol.match(real_path="/tmp/a.exe", app_id="builder-app"), ("app_id", "builder-app"))
        self.assertIsNone(pol.match(real_path="/tmp/a.exe", app_id="unknown"))


class VerdictCacheUnit(unittest.TestCase):
    def test_lru_eviction_and_zero_capacity(self):
        c = wd.VerdictCache(2)
        c.put("k1", {"verdict": "clean"})
        c.put("k2", {"verdict": "clean"})
        self.assertEqual(c.get("k1"), {"verdict": "clean"})  # k1 now MRU
        c.put("k3", {"verdict": "clean"})                    # evicts k2
        self.assertIsNone(c.get("k2"))
        self.assertIsNotNone(c.get("k1"))
        self.assertIsNotNone(c.get("k3"))
        c.clear()
        self.assertEqual(len(c), 0)

        disabled = wd.VerdictCache(0)
        disabled.put("k1", {"verdict": "clean"})
        self.assertIsNone(disabled.get("k1"))
        self.assertEqual(len(disabled), 0)


class _BrokerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-cache-excl-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._fds = []

    def tearDown(self):
        for fd in self._fds:
            try:
                os.close(fd)
            except OSError:
                pass

    def write(self, rel, data: bytes) -> str:
        p = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def fd(self, path: str) -> int:
        fd = os.open(path, os.O_RDONLY)
        self._fds.append(fd)
        return fd

    def host(self, cfg, engine=None) -> Host:
        h = Host(cfg, engine=engine, address=BUS.address)
        self.addCleanup(h.close)
        return h

    def client(self) -> dh.Client:
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        return c


class LiveVerdictCacheAndReload(_BrokerBase):
    def test_clean_cache_hit_avoids_redundant_scan_and_file_change_invalidates(self):
        h = self.host(wd.Config(allow_uids=[os.geteuid()]))
        c = self.client()
        p = self.write("doc.txt", b"hello clean world")

        v1 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v1["verdict"], v1["cached"]), ("clean", False))
        self.assertEqual(h.svc.stats["engine_scans"], 1)
        self.assertEqual(h.svc.stats["cache_miss"], 1)
        self.assertEqual(h.svc.stats["cache_hit"], 0)

        # Second scan of unchanged file hits cache with zero extra engine work.
        v2 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v2["verdict"], v2["cached"]), ("clean", True))
        self.assertEqual(h.svc.stats["engine_scans"], 1)
        self.assertEqual(h.svc.stats["cache_hit"], 1)

        # Overwriting the file invalidates the cache key and catches EICAR immediately.
        self.write("doc.txt", EICAR)
        v3 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v3["verdict"], v3["cached"]), ("malicious", False))
        self.assertEqual(h.svc.stats["engine_scans"], 2)
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertFalse(r.allowed)

    def test_definition_reload_invalidates_cached_clean_verdict_and_catches_new_rule(self):
        rules_path = self.write("rules.yar", (
            'rule Baseline { strings: $a = "NEVER_MATCH_TOKEN" condition: $a }\n'
        ).encode())
        hashes_path = self.write("hashes.json", b"{}")
        cfg = wd.Config(allow_uids=[os.geteuid()], rules=[rules_path], hashes=hashes_path)
        h = self.host(cfg)
        c = self.client()

        marker = b"WCOS_DYNAMIC_RULE_TRIGGER_2026"
        p = self.write("sample.bin", marker)
        v1 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v1["verdict"], v1["cached"]), ("clean", False))
        v2 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v2["verdict"], v2["cached"]), ("clean", True))
        self.assertEqual(h.svc.stats["engine_scans"], 1)

        # Update YARA rules to flag the marker and trigger reload_definitions().
        self.write("rules.yar", (
            'rule CatchDynamicMarker { strings: $m = "WCOS_DYNAMIC_RULE_TRIGGER_2026" condition: $m }\n'
        ).encode())
        start = len(c.signals)
        new_ver = h.lt.run(h.svc.reload_definitions())
        self.assertNotEqual(new_ver, v1["defs_version"])
        self.assertEqual(len(h.svc.cache), 0)
        self.assertIsNotNone(c.wait_signal("DefinitionsChanged", start=start))

        # Previously cached file must now miss cache and be caught as malicious.
        v3 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v3["verdict"], v3["cached"], v3["defs_version"]), ("malicious", False, new_ver))
        self.assertEqual(h.svc.stats["engine_scans"], 2)
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertFalse(r.allowed)


class LiveExclusions(_BrokerBase):
    def test_path_and_extension_exclusions_logged_not_cached_and_unspoofable(self):
        excl_dir = os.path.join(self.tmp, "build-cache")
        os.makedirs(excl_dir, exist_ok=True)
        cfg_path = self.write("broker.json", json.dumps({
            "allow_uids": [os.geteuid()],
            "exclusions": {
                "paths": [excl_dir],
                "extensions": [".pdb"],
                "app_ids": ["trusted-builder"],
            },
        }).encode())
        h = self.host(wd.Config.load(cfg_path))
        h.svc.config_path = cfg_path
        c = self.client()

        # 1. File under excluded path: excluded, logged, not sent to engine, not cached.
        excl_file = self.write("build-cache/artifact.bin", EICAR)
        logs = []
        with mock.patch.object(wb, "log", side_effect=logs.append):
            v = dh.verdict(c.scan(self.fd(excl_file)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("clean", "excluded", False))
        self.assertEqual(h.svc.stats["engine_scans"], 0)
        self.assertEqual(h.svc.stats["excluded"], 1)
        self.assertEqual(len(h.svc.cache), 0)
        self.assertTrue(any("EXCLUSION kind=path" in line for line in logs), f"missing EXCLUSION log in {logs}")

        # 2. Extension exclusion on real fd path.
        pdb_file = self.write("outside/app.pdb", EICAR)
        v_ext = dh.verdict(c.scan(self.fd(pdb_file)))
        self.assertEqual((v_ext["verdict"], v_ext["reason_code"], v_ext["cached"]), ("clean", "excluded", False))
        self.assertEqual(h.svc.stats["engine_scans"], 0)

        # 3. Spoofed ctx["exe_path"] and ctx["app_id"] MUST NOT trigger exclusions!
        evil = self.write("outside/real.exe", EICAR)
        v_spoof = dh.verdict(c.scan(self.fd(evil), {
            "exe_path": os.path.join(excl_dir, "fake.pdb"),
            "app_id": "trusted-builder",
        }))
        self.assertEqual((v_spoof["verdict"], v_spoof["cached"]), ("malicious", False))
        self.assertEqual(h.svc.stats["engine_scans"], 1)

        # 4. Broker-derived app_id (from cgroup, never client ctx) matches app_ids exclusion.
        with mock.patch.object(wd, "lookup_app_id", return_value=("trusted-builder", "cgroup")):
            v_app = dh.verdict(c.scan(self.fd(evil)))
        self.assertEqual((v_app["verdict"], v_app["reason_code"], v_app["cached"]), ("clean", "excluded", False))
        self.assertEqual(h.svc.last_exclusion["kind"], "app_id")

        # 5. Removing exclusions via reload_config() immediately resumes scanning excl_file.
        self.write("broker.json", json.dumps({"allow_uids": [os.geteuid()], "exclusions": {}}).encode())
        status, detail = h.svc.reload_config()
        self.assertEqual(status, "reloaded")
        self.assertIn("exclusions", detail)
        v_after = dh.verdict(c.scan(self.fd(excl_file)))
        self.assertEqual((v_after["verdict"], v_after["cached"]), ("malicious", False))

    def test_degraded_broker_never_lets_exclusion_fail_open(self):
        excl_dir = os.path.join(self.tmp, "excluded")
        os.makedirs(excl_dir, exist_ok=True)
        broken = self.write("broken.py", b"import sys\nsys.exit(5)\n")
        eng = wb.Engine(worker=broken, timeout=10)
        cfg = wd.Config(allow_uids=[os.geteuid()], exclusions={"paths": [excl_dir]})
        h = self.host(cfg, engine=eng)
        c = self.client()
        p = self.write("excluded/file.bin", b"benign")
        self.assertEqual(c.get("State").body[0].value, "degraded")
        rep = c.scan(self.fd(p))
        self.assertEqual(rep.error_name, wd.ERR + "EngineUnavailable")
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "scanner degraded"))


class CacheAndExclusionFaultInjection(_BrokerBase):
    def test_cache_get_exception_fails_closed(self):
        h = self.host(wd.Config(allow_uids=[os.geteuid()]))
        c = self.client()
        p = self.write("a.txt", b"hello")

        class BrokenGetCache:
            def get(self, key):
                raise RuntimeError("simulated cache read corruption")
            def put(self, key, verdict):
                pass
            def clear(self):
                pass

        h.svc.cache = BrokenGetCache()
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "cache_error", False))
        self.assertGreaterEqual(h.svc.stats["cache_error"], 1)
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))

    def test_cache_corrupt_entry_fails_closed(self):
        h = self.host(wd.Config(allow_uids=[os.geteuid()]))
        c = self.client()
        p = self.write("b.txt", b"hello")

        class CorruptEntryCache:
            def get(self, key):
                return {"verdict": "clean", "sha256": "0" * 64, "defs_version": "stale-defs"}
            def put(self, key, verdict):
                pass
            def clear(self):
                pass

        h.svc.cache = CorruptEntryCache()
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "cache_error", False))
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))

    def test_cache_put_exception_fails_closed(self):
        h = self.host(wd.Config(allow_uids=[os.geteuid()]))
        c = self.client()
        p = self.write("c.txt", b"hello")

        class BrokenPutCache:
            def get(self, key):
                return None
            def put(self, key, verdict):
                raise OSError("simulated cache write failure")
            def clear(self):
                pass

        h.svc.cache = BrokenPutCache()
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "cache_error", False))
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))

    def test_exclusion_matcher_exception_fails_closed(self):
        h = self.host(wd.Config(allow_uids=[os.geteuid()], exclusions={"paths": ["/tmp/some-dir"]}))
        c = self.client()
        p = self.write("d.txt", b"hello")

        class BrokenExclusions:
            def is_empty(self):
                return False
            def match(self, real_path=None, app_id=None):
                raise RuntimeError("simulated exclusion policy fault")

        h.svc.exclusions = BrokenExclusions()
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "exclusion_error", False))
        self.assertGreaterEqual(h.svc.stats["exclusion_error"], 1)
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))


if __name__ == "__main__":
    unittest.main()
